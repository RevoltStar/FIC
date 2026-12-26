#include "LoginEnrollment.h"

#include "LoginEligibility.h"
#include "Provisioning.h"
#include "SystemLogin.h"
#ifdef FIC_MFA_V2_BACKEND
#include "incident/IncidentAccessGateCore.h"
#endif
#ifdef FIC_MFA_V2_SSH
#include "SshEnrollmentEligibility.h"
#include "modules/identity_access/pam/PamMfaTopology.h"
#endif

#include <fic/core/config/MultilineConfigFileHandler.h>
#include <fic/core/runtime/FicPathDefaults.h>
#include <openssl/crypto.h>
#include <security/pam_ext.h>

#include <algorithm>
#include <array>
#include <clocale>
#include <cstdlib>
#include <cstring>
#include <linux/kd.h>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
namespace otp = fic::mfa;
constexpr std::size_t messageLimit = PAM_MAX_MSG_SIZE;
constexpr char clearScreen[] = "\033[0m\033[3J\033[2J\033[H";

struct Answer {
    char* data = nullptr;
    ~Answer() {
        if (data) {
            OPENSSL_cleanse(data, std::strlen(data));
            std::free(data);
        }
    }
};

bool privateConversation() {
    struct stat input{}, output{}, error{};
    return isatty(STDOUT_FILENO) && isatty(STDERR_FILENO) &&
        fstat(STDIN_FILENO, &input) == 0 && fstat(STDOUT_FILENO, &output) == 0 &&
        fstat(STDERR_FILENO, &error) == 0 && input.st_rdev == output.st_rdev &&
        input.st_rdev == error.st_rdev;
}

std::filesystem::path languageDirectory() {
#ifdef FIC_MFA_V2_BACKEND
    return fic::core::path_defaults::LANGUAGE_DIR;
#else
    return "/usr/share/fic-mfa-v2-experiment/lang";
#endif
}

class Conversation {
public:
    explicit Conversation(pam_handle_t* handle)
        : handle_(handle), messages_((languageDirectory() /
                                     (russian() ? "ru.lang" : "en.lang")).string()) {}

    bool load() { return messages_.loadConfig(); }
    std::string message(const char* key) {
        return messages_.getValue(std::string("[mfa2:login:") + key + "]");
    }
    bool info(const std::string& message) const {
        if (message.empty() || message.size() >= messageLimit) return false;
        // Skip the formatted pam_info copy for provisioning. The same trusted
        // PAM conversation still owns the actual output.
        const void* value = nullptr;
        if (pam_get_item(handle_, PAM_CONV, &value) != PAM_SUCCESS || !value) return false;
        const auto* conv = static_cast<const pam_conv*>(value);
        if (!conv->conv) return false;
        const pam_message msg{PAM_TEXT_INFO, message.c_str()};
        const pam_message* pointer = &msg;
        pam_response* response = nullptr;
        const int result = conv->conv(1, &pointer, &response, conv->appdata_ptr);
        if (response) {
            if (response->resp) {
                OPENSSL_cleanse(response->resp, std::strlen(response->resp));
                std::free(response->resp);
            }
            std::free(response);
        }
        return result == PAM_SUCCESS;
    }
    bool readiness(const char* key) {
        const auto text = message(key);
        Answer answer;
        return !text.empty() && text.size() < messageLimit &&
            pam_prompt(handle_,PAM_PROMPT_ECHO_ON,&answer.data,"%s ",text.c_str()) == PAM_SUCCESS &&
            answer.data && std::strcmp(answer.data,"yes") == 0;
    }
    bool prompt(const char* key, Answer& answer) {
        const auto text = message(key);
        return !text.empty() && text.size() < messageLimit &&
            pam_prompt(handle_, PAM_PROMPT_ECHO_OFF, &answer.data, "%s ",text.c_str()) == PAM_SUCCESS &&
            answer.data;
    }

private:
    static bool russian() {
        const char* locale = std::setlocale(LC_MESSAGES, nullptr);
        return locale && std::string_view(locale).substr(0, 2) == "ru";
    }
    pam_handle_t* handle_;
    MultilineConfigFileHandler messages_;
};

bool incidentAllowsEnrollment([[maybe_unused]] pam_handle_t* handle,
                              [[maybe_unused]] const Subject& subject,
                              [[maybe_unused]] std::string_view expectedService) {
#ifdef FIC_MFA_V2_BACKEND
    using namespace fic::incident;
    const auto mode = IncidentResponseModeResolver::production();
    if (!mode.proven) {
        pam_syslog(handle,LOG_NOTICE,"FIC MFA v2 enrollment: incident response mode is unproven");
        return false;
    }
    const void* service = nullptr;
    const void* remote = nullptr;
    if (pam_get_item(handle,PAM_SERVICE,&service) != PAM_SUCCESS || !service ||
        expectedService != static_cast<const char*>(service) ||
        pam_get_item(handle,PAM_RHOST,&remote) != PAM_SUCCESS) {
        pam_syslog(handle,LOG_NOTICE,"FIC MFA v2 enrollment: incident access context is unproven");
        return false;
    }
    if (mode.mode == IncidentResponseMode::Active) {
        const auto decision = decideProductionIncidentAccess(
            {subject.name,static_cast<const char*>(service),remote ? static_cast<const char*>(remote) : ""},
            mode);
        if (decision.disposition != AccessGateDisposition::Pass) {
            pam_syslog(handle,LOG_NOTICE,"FIC MFA v2 enrollment: incident access denied or unproven");
            return false;
        }
    }
#endif
    return true;
}

int enrollmentDenied(pam_handle_t* handle, bool incidentRejected) {
    if (!incidentRejected) return PAM_AUTH_ERR;
    Conversation conversation(handle);
    if (conversation.load()) {
        const auto text = conversation.message("incident-denied");
        if (!text.empty()) (void)pam_error(handle,"%s",text.c_str());
    }
    return PAM_PERM_DENIED;
}

struct ClearProvisioning {
    otp::Provisioning& provisioning;
    ~ClearProvisioning() {
        OPENSSL_cleanse(provisioning.key.data(), provisioning.key.size());
        OPENSSL_cleanse(provisioning.uri.data(), provisioning.uri.size());
    }
};

otp::OtpAlgorithm algorithm(Digest value) {
    switch (value) {
    case Digest::Sha1: return otp::OtpAlgorithm::Sha1;
    case Digest::Sha256: return otp::OtpAlgorithm::Sha256;
    case Digest::Sha512: return otp::OtpAlgorithm::Sha512;
    }
    return otp::OtpAlgorithm::Sha1; // Input is a validated profile.
}

bool nativeVt() {
    int display = 0, keyboard = 0;
    return ioctl(STDIN_FILENO, KDGETMODE, &display) == 0 && display == KD_TEXT &&
           ioctl(STDIN_FILENO, KDGKBMODE, &keyboard) == 0 && keyboard == K_UNICODE;
}

bool hasQrGlyphs() {
    std::array<unipair, 4096> entries{};
    unimapdesc map{static_cast<unsigned short>(entries.size()), entries.data()};
    if (ioctl(STDIN_FILENO, GIO_UNIMAP, &map) != 0 || map.entry_ct > entries.size()) return false;
    std::array<unsigned short, 3> positions{};
    const std::array<unsigned short, 3> codepoints{0x2580, 0x2584, 0x2588};
    for (std::size_t i = 0; i < codepoints.size(); ++i) {
        const auto end = entries.begin() + map.entry_ct;
        const auto glyph = std::find_if(entries.begin(), end,
            [&](const unipair& entry) { return entry.unicode == codepoints[i]; });
        if (glyph == end) return false;
        positions[i] = glyph->fontpos;
    }
    std::sort(positions.begin(), positions.end());
    return std::adjacent_find(positions.begin(), positions.end()) == positions.end();
}

std::optional<std::vector<std::string>> qrRows(const otp::Provisioning& provisioning, bool vt) {
    winsize size{};
    if (!vt || ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) != 0 || !hasQrGlyphs()) return {};
    try {
        otp::Matrix matrix(provisioning.uri);
        auto rows = otp::terminalQrRows(matrix, size.ws_col, size.ws_row, messageLimit);
        OPENSSL_cleanse(matrix.modules.data(), matrix.modules.size());
        return rows;
    } catch (const std::runtime_error&) {
        return {};
    }
}

constexpr unsigned sshColumns = 160;
constexpr unsigned sshRows = 80;

std::optional<std::vector<std::string>> sshQrRows(const otp::Provisioning& provisioning) {
    try {
        otp::Matrix matrix(provisioning.uri);
        auto rows = otp::terminalQrRows(matrix,sshColumns-2,sshRows,messageLimit-2);
        OPENSSL_cleanse(matrix.modules.data(),matrix.modules.size());
        return rows;
    } catch (const std::runtime_error&) {
        return {};
    }
}

bool sendSshQr(Conversation& conversation, std::vector<std::string>& rows) {
    // OpenSSH displays PAM_TEXT_INFO as text. Strip the local renderer's
    // ANSI settings; the readiness contract specifies dark-on-light UTF-8.
    constexpr std::string_view prefix = "\033[30;107m", suffix = "\033[0m";
    bool complete = true;
    std::string chunk;
    chunk.reserve(messageLimit);
    for (auto& row : rows) {
        const std::string_view full(row);
        if (full.substr(0,prefix.size()) != prefix ||
            full.size() <= prefix.size()+suffix.size() ||
            full.substr(full.size()-suffix.size()) != suffix) complete = false;
        if (complete) {
            const auto body = full.substr(prefix.size(),full.size()-prefix.size()-suffix.size());
            if (!chunk.empty() && chunk.size()+3+body.size() >= messageLimit) {
                complete = conversation.info(chunk);
                OPENSSL_cleanse(chunk.data(),chunk.size());
                chunk.clear();
            }
            if (complete) {
                if (!chunk.empty()) chunk += '\n';
                // The SSH client trims leading/trailing whitespace on a
                // prompt. Frame the rows so all-blank quiet rows survive.
                chunk += '|';
                chunk.append(body);
                chunk += '|';
            }
        }
        OPENSSL_cleanse(row.data(),row.size());
    }
    if (complete && !chunk.empty()) complete = conversation.info(chunk);
    OPENSSL_cleanse(chunk.data(),chunk.size());
    return complete;
}

EnrollmentResult waitForOtp(Conversation& conversation, MfaEnrollmentFlow& flow,
                            const admin::State& state, const Subject& subject, bool ssh = false) {
    const auto secret = flow.secret();
    if (secret.empty()) return EnrollmentResult::Unauthorized;
    const auto spec = state.profile.provisioning();
    const auto* totp = std::get_if<TotpProvisioning>(&spec);
    const unsigned digits = totp ? totp->digits : std::get<HotpProvisioning>(spec).digits;
    const std::optional<unsigned> period = totp ? std::optional<unsigned>(totp->periodSeconds) : std::nullopt;
    const auto digest = totp ? totp->algorithm : Digest::Sha1;
    const std::string issuer = "FIC-" + state.rp;
    otp::Provisioning provisioning(secret, issuer, subject.name, algorithm(digest), digits, period);
    const ClearProvisioning clear{provisioning};
    const bool vt = !ssh && nativeVt();
    auto rows = ssh ? sshQrRows(provisioning) : qrRows(provisioning,vt);
    if (ssh) {
        // OpenSSH prefixes the first line of the combined prompt. Keep
        // that prefix on a heading so the entire QR grid stays aligned.
        if (!rows || !conversation.info("FIC QR:") || !sendSshQr(conversation,*rows))
            return EnrollmentResult::Cancelled;
    } else if (rows) {
        bool complete = conversation.info(clearScreen);
        for (auto& row : *rows) {
            if (complete) complete = conversation.info(row);
            OPENSSL_cleanse(row.data(), row.size());
        }
        if (!complete) {
            conversation.info(clearScreen);
            return EnrollmentResult::Cancelled;
        }
    } else if (vt && !conversation.info(clearScreen)) {
        return EnrollmentResult::Cancelled;
    }
    std::string keyLine = conversation.message("secret") + " " + provisioning.key;
    const bool keyShown = conversation.info(keyLine);
    OPENSSL_cleanse(keyLine.data(), keyLine.size());
    const auto hash = digest == Digest::Sha512 ? "SHA512" : digest == Digest::Sha256 ? "SHA256" : "SHA1";
    const std::string parameters = std::string(totp ? "TOTP" : "HOTP") + " " + hash + " / " +
        std::to_string(digits) + (totp ? " / " + std::to_string(*period) + " s" : " / counter=0");
    Answer confirmation;
    const bool answered = keyShown && conversation.info(parameters) &&
        conversation.info(issuer + ":" + subject.name) &&
        conversation.prompt("confirm", confirmation);
    const bool cleared = !vt || conversation.info(clearScreen);
    if (!answered || !cleared || !*confirmation.data) return EnrollmentResult::Cancelled;
    return flow.confirm(confirmation.data);
}
}

int enrollSystemLogin(pam_handle_t* handle, admin::Authority& authority, const admin::State& initial,
                      const MfaSubjectStore& store, const Snapshot& snapshot, const PinVerification& pin,
                      const std::function<bool()>& liveLogin, Route route) {
    const auto* grant = std::get_if<Grant>(&snapshot.record.data.state);
    const auto now = std::time(nullptr);
    const bool fido = capabilities(initial.profile).localDevice;
    const auto privateInput = [route,fido] {
        return route == Route::LoginPassword ? privateConversation() :
            (route == Route::LightDmPassword || route == Route::GdmPassword) && fido;
    };
    if (!grant || !grant->remaining || grant->activation != initial.generation || now < 0 ||
        static_cast<std::uint64_t>(now) < grant->issued || static_cast<std::uint64_t>(now) >= grant->expires ||
        !privateInput()) return PAM_AUTH_ERR;
    const auto& subject = snapshot.record.subject;
    const auto* service = route == Route::LoginPassword ? "login" :
        route == Route::LightDmPassword ? "lightdm" : "gdm-password";
    bool incidentRejected = false;
    const auto evidence = [&] {
        if (!liveLogin() || !privateInput()) return EnrollmentAuthority{};
        const auto current = authority.read();
        if (current.facts.lifecycle != Lifecycle::Applied ||
            current.generation != initial.generation || current.fingerprint != initial.fingerprint ||
            current.appliedGraph != initial.appliedGraph ||
            !admin::SystemLogin::covers(authority.root, current.generation, service) ||
            !eligibleLoginAccount(subject) || !liveLogin())
            return EnrollmentAuthority{};
        incidentRejected = !incidentAllowsEnrollment(handle,subject,service);
        if (incidentRejected) return EnrollmentAuthority{};
        return EnrollmentAuthority{subject, current.profile, current.facts.lifecycle, current.generation,
                                   Primary{route, true, true, true}};
    };
    bool admissible;
    {
        const auto lease = pin();
        admissible = lease && evidence().lifecycle == Lifecycle::Applied;
    }
    if (!admissible) return enrollmentDenied(handle,incidentRejected);
    // The publication gate acquires the lease, then calls evidence under it.
    // Reprove the full route at each gate, including both sides of the receipt.
    MfaEnrollmentFlow flow(store, {authority.barrier, evidence,
        [&authority] { return authority.lease(false); }}, initial.rp);
    Conversation conversation(handle);
    if (!conversation.load()) return PAM_CONV_ERR;
    if (fido && !conversation.info(conversation.message("create-key"))) return PAM_CONV_ERR;
    {
        Answer token;
        if (!conversation.prompt("token", token) || !*token.data) return PAM_CONV_ERR;
        const auto result = flow.begin(token.data);
        if (result != EnrollmentResult::Started) {
            syslog(LOG_NOTICE, "FIC System MFA v2 enrollment start declined (%d)", static_cast<int>(result));
            return enrollmentDenied(handle,incidentRejected);
        }
    }
    if (fido && !conversation.info(conversation.message("confirm-key"))) return PAM_CONV_ERR;
    const auto result = fido ? flow.confirm() : waitForOtp(conversation, flow, initial, subject);
    if (result == EnrollmentResult::Cancelled) return PAM_CONV_ERR;
    return result == EnrollmentResult::Verified ? PAM_SUCCESS : enrollmentDenied(handle,incidentRejected);
}

}

#ifdef FIC_MFA_V2_SSH
namespace fic::identity::pam::mfa_v2 {
int enrollSsh(pam_handle_t* handle, admin::Authority& authority, const admin::State& initial,
              const MfaSubjectStore& store, const Snapshot& snapshot, const PinVerification& pin,
              const std::function<bool()>& live, Route primary) {
    const auto* grant = std::get_if<Grant>(&snapshot.record.data.state);
    const auto now = std::time(nullptr);
    if (!grant || !grant->remaining || grant->activation != initial.generation || now < 0 ||
        static_cast<std::uint64_t>(now) < grant->issued || static_cast<std::uint64_t>(now) >= grant->expires ||
        (primary != Route::SshPassword && primary != Route::SshPublicKey) ||
        capabilities(initial.profile).localDevice || initial.appliedSshGraph.empty())
        return PAM_AUTH_ERR;
    const auto& subject = snapshot.record.subject;
    bool incidentRejected = false;
    const auto evidence = [&] {
        if (!live()) return EnrollmentAuthority{};
        const auto current = authority.read();
        if (current.facts.lifecycle != Lifecycle::Applied ||
            current.generation != initial.generation || current.fingerprint != initial.fingerprint ||
            current.appliedGraph != initial.appliedGraph ||
            current.appliedSshGraph != initial.appliedSshGraph ||
            !eligibleSshEnrollment(subject) || !live())
            return EnrollmentAuthority{};
        incidentRejected = !incidentAllowsEnrollment(handle,subject,mfaSshService);
        if (incidentRejected) return EnrollmentAuthority{};
        return EnrollmentAuthority{subject,current.profile,current.facts.lifecycle,current.generation,
                                   Primary{primary,true,true,true}};
    };
    bool admissible;
    {
        const auto lease = pin();
        admissible = lease && evidence().lifecycle == Lifecycle::Applied;
    }
    if (!admissible) return enrollmentDenied(handle,incidentRejected);
    Conversation conversation(handle);
    if (!conversation.load()) return PAM_CONV_ERR;
    const auto spec = initial.profile.provisioning();
    const auto* totp = std::get_if<TotpProvisioning>(&spec);
    const auto kind = totp ? totp->algorithm : Digest::Sha1;
    const auto seedBytes = kind == Digest::Sha512 ? 64 : kind == Digest::Sha256 ? 32 : 20;
    // Calculate fit without an issued secret. Client geometry is not known
    // before authentication; confirmation is only a conversation precondition.
    const otp::Provisioning sample(std::string(seedBytes,'\0'),"FIC-"+initial.rp,subject.name,
        algorithm(kind),totp ? totp->digits : std::get<HotpProvisioning>(spec).digits,
        totp ? std::optional<unsigned>(totp->periodSeconds) : std::nullopt);
    if (!sshQrRows(sample) || !conversation.info(conversation.message("ssh-terminal")) ||
        !conversation.readiness("ssh-ready"))
        return PAM_CONV_ERR;
    MfaEnrollmentFlow flow(store, {authority.barrier, evidence,
        [&authority] { return authority.lease(false); }}, initial.rp);
    {
        Answer token;
        if (!conversation.prompt("token",token) || !*token.data) return PAM_CONV_ERR;
        // The SSH server's existing LoginGraceTime remains an independent,
        // stricter bound when it expires first. Pending data is process-local.
        if (flow.begin(token.data,std::chrono::seconds(60)) != EnrollmentResult::Started)
            return enrollmentDenied(handle,incidentRejected);
    }
    const auto result = waitForOtp(conversation,flow,initial,subject,true);
    if (result == EnrollmentResult::Cancelled) return PAM_CONV_ERR;
    return result == EnrollmentResult::Verified ? PAM_SUCCESS : enrollmentDenied(handle,incidentRejected);
}
}
#endif
