// Privileged unlock bridge: strict duplex framing, mode selection before any
// prompt, transaction context and trust completion.
//
// Everything here is exercised through the same production components the SUID
// helper uses. Logind facts are injected through UnlockSessionSource and the
// applied/trust stores are disposable fixtures, so the rules are proven without
// a live logind, root privileges or a real unlock.
#include "pam-modules/UnlockBridgeMode.h"
#include "pam-modules/UnlockStageGuard.h"
#include "pam-modules/UnlockBridgeProtocol.h"

#include <sys/stat.h>

#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace fic::identity::pam;
using namespace fic::identity::pam::unlock;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

class FakeSource final : public UnlockSessionSource {
public:
    UnlockSessionLookup direct = UnlockSessionLookup::Found;
    std::string directSession = "7";
    std::string directError;
    std::map<std::string, UnlockSessionFacts> facts;

    UnlockSessionLookup sessionForProcess(pid_t, std::string& sessionId,
                                          std::string& error) override {
        sessionId = directSession;
        error = directError;
        return direct;
    }
    UnlockSessionLookup sessionsForUser(uid_t, std::vector<std::string>& ids,
                                        std::string& error) override {
        error.clear();
        ids.clear();
        for (const auto& entry : facts) ids.push_back(entry.first);
        return ids.empty() ? UnlockSessionLookup::Absent : UnlockSessionLookup::Found;
    }
    UnlockSessionLookup sessionFacts(const std::string& sessionId,
                                     UnlockSessionFacts& output,
                                     std::string& error) override {
        const auto found = facts.find(sessionId);
        if (found == facts.end()) return UnlockSessionLookup::Absent;
        output = found->second;
        return UnlockSessionLookup::Found;
    }
};

constexpr uid_t testUid = 4242;

UnlockSessionFacts desktopFacts(uid_t uid, std::uint64_t incarnation) {
    UnlockSessionFacts value;
    value.uid = uid;
    value.type = "x11";
    value.className = "user";
    value.state = "active";
    value.remote = false;
    value.incarnation = incarnation;
    return value;
}

struct Fixture {
    std::filesystem::path root;
    MfaAuthGraphPaths pam;
    MfaAuthGraphOptions graph;
    MfaActivationPaths activation;
    UnlockGraceStorePaths grace;

    Fixture(const std::filesystem::path& base, const std::string& name) {
        root = base / name;
        graph.enforceRootOwnership = false;
        // Debian keeps these resources in DIFFERENT directories: the packaged
        // pam-auth-update profiles are not PAM services.
        pam.packageProfiles = root / "pam-configs";
        pam.pamServices = root / "pam.d";
        pam.unlockEnvelopes = root / "unlock-pam";
        pam.unlockPasswordEnvelopes = root / "unlock-pam-password";
        for (const auto& directory : {pam.packageProfiles, pam.pamServices,
                                      pam.unlockEnvelopes, pam.unlockPasswordEnvelopes}) {
            std::filesystem::create_directories(directory);
            ::chmod(directory.c_str(), 0700);
        }
        std::filesystem::create_directories(root / "activation");
        std::filesystem::create_directories(root / "grace");
        ::chmod((root / "activation").c_str(), 0700);
        ::chmod((root / "grace").c_str(), 0700);
        write(pam.packageProfiles, "fic-mfa-before",
              "auth [success=1 ignore=ignore default=die] pam_fic_unlock_totp.so "
              "forward_pass\n");
        write(pam.packageProfiles, "fic-mfa-empty-password-guard",
              "auth required pam_deny.so\n");
        write(pam.packageProfiles, "fic-mfa-after",
              "auth [success=1 ignore=ignore default=die] pam_fic_unlock_totp.so\n");
        write(pam.pamServices, "common-auth", "@include fic-mfa-before\nauth required pam_unix.so\n");
        write(pam.pamServices, "kde", "auth required pam_fic_unlock_totp.so forward_pass\n");
        write(pam.pamServices, "xfce4-screensaver", "auth required pam_fic_unlock_totp.so\n");
        for (const auto& directory : {pam.unlockEnvelopes, pam.unlockPasswordEnvelopes}) {
            write(directory, "kde",
                  "@include /etc/pam.d/common-auth\nauth required "
                  "pam_fic_unlock_stage.so role=receipt\n");
            write(directory, "xfce4-screensaver",
                  "@include /etc/pam.d/common-auth\nauth required "
                  "pam_fic_unlock_stage.so role=receipt\n");
        }
        write(pam.unlockPasswordEnvelopes, "kde",
              "auth required pam_fic_unlock_stage.so role=skip\n"
              "@include /etc/pam.d/common-auth\n");
        write(pam.unlockPasswordEnvelopes, "xfce4-screensaver",
              "auth required pam_fic_unlock_stage.so role=skip\n"
              "@include /etc/pam.d/common-auth\n");
        write(pam.unlockEnvelopes, "fic-unlock-totp",
              "auth [success=ok default=die] pam_google_authenticator.so user=root "
              "secret=/etc/security/fic-mfa/totp-${USER} noskewadj\n");
        activation = MfaActivationPaths::production();
        activation.file = root / "activation" / "mfa-activation.state";
        activation.expectation.owner = ::geteuid();
        activation.expectation.group = ::getegid();
        activation.expectation.parentOwner = ::geteuid();
        activation.expectation.parentGroup = ::getegid();
        activation.expectation.exactParentMode = 0700;
        activation.enforceRootControlledPath = false;
        grace = UnlockGraceStorePaths::production();
        grace.directory = root / "grace";
        grace.expectation.owner = ::geteuid();
        grace.expectation.group = ::getegid();
        grace.expectation.exactMode = 0700;
        grace.expectation.parentOwner = ::geteuid();
        grace.expectation.parentGroup = ::getegid();
        grace.expectation.exactParentMode = 0700;
        grace.enforceRootControlledPath = false;
    }

    static void write(const std::filesystem::path& directory, const std::string& name,
                      const std::string& body) {
        std::ofstream stream(directory / name, std::ios::binary | std::ios::trunc);
        stream << body;
        stream.close();
        require(::chmod((directory / name).c_str(), 0644) == 0, "fixture chmod failed");
    }

    std::string digest() {
        MfaAuthGraphSnapshot snapshot;
        std::string error;
        require(readMfaAuthGraphSnapshot(pam, snapshot, error, graph),
                "fixture graph read failed: " + error);
        const auto value = mfaAuthGraphDigest(snapshot);
        require(!value.empty(), "fixture digest is empty");
        return value;
    }

    void apply(std::uint64_t identity, std::int64_t graceMinutes) {
        MfaActivationStore store(activation);
        const auto result = store.publishApplied(identity, digest(), graceMinutes);
        require(result.authoritative, "fixture activation failed: " + result.detail);
    }
};

} // namespace

namespace {

void testProtocolFraming() {
    BridgeRequest request;
    std::string error;
    require(parseBridgeRequest("123456\n", request, error) &&
                request.kind == BridgeRequestKind::OtpOnly &&
                request.otp == "123456",
            "a legacy OTP frame must parse: " + error);
    require(parseBridgeRequest("v2 mode\n", request, error) &&
                request.kind == BridgeRequestKind::Mode,
            "the mode frame must parse: " + error);
    require(parseBridgeRequest("v2 otp 654321\n", request, error) &&
                request.kind == BridgeRequestKind::Otp &&
                request.otp == "654321",
            "the OTP frame must parse: " + error);
    for (const char* rejected :
         {"12345\n", "1234567\n", "12345a\n", "123456", "123456\r\n", "",
          "\n", "v2 mode", "v2 mode \n", "v2 otp 12345\n", "V2 mode\n",
          "v2 mode\nv2 mode\n", "123456\n\n", "v2 otp 123456 \n"}) {
        BridgeRequest probe;
        std::string probeError;
        require(!parseBridgeRequest(rejected, probe, probeError),
                std::string("a malformed frame was accepted: ") + rejected);
    }

    std::vector<BridgeRequest> requests;
    require(parseBridgeRequestBody("v2 mode\n", requests, error) &&
                requests.size() == 1 &&
                requests.front().kind == BridgeRequestKind::Mode,
            "a mode-only body must parse: " + error);
    require(parseBridgeRequestBody("v2 mode\nv2 otp 111111\n", requests, error) &&
                requests.size() == 2 &&
                requests.front().kind == BridgeRequestKind::Mode &&
                requests.back().kind == BridgeRequestKind::Otp,
            "a mode+OTP body must parse: " + error);
    require(parseBridgeRequestBody("111111\n", requests, error) &&
                requests.size() == 1 &&
                requests.front().kind == BridgeRequestKind::OtpOnly,
            "a legacy body must parse: " + error);
    for (const char* rejected : {"", "v2 otp 111111\n", "v2 mode\nv2 mode\n",
                                 "v2 mode\n111111\n", "v2 mode\nv2 otp 1\n",
                                 "v2 mode\nv2 otp 111111\nv2 otp 222222\n",
                                 "v2 mode\nv2 otp 111111"}) {
        std::string probeError;
        require(!parseBridgeRequestBody(rejected, requests, probeError),
                std::string("a malformed body was accepted: ") + rejected);
    }

    require(formatModeReply(BridgeReply::Password) == "v2 mode password\n" &&
                formatModeReply(BridgeReply::FullMfa) == "v2 mode full\n" &&
                formatModeReply(BridgeReply::Deny) == "v2 mode deny\n" &&
                formatModeReply(BridgeReply::Verified).empty() &&
                formatOtpReply(true) == "v2 otp ok\n" &&
                formatOtpReply(false) == "v2 otp fail\n" &&
                formatModeRequest() == "v2 mode\n" &&
                formatOtpRequest("123456") == "v2 otp 123456\n" &&
                formatOtpRequest("12345").empty(),
            "bridge formatting is not canonical");

    BridgeReply reply = BridgeReply::Deny;
    require(parseModeReply("v2 mode full\n", reply, error) &&
                reply == BridgeReply::FullMfa,
            "a full-mode reply must parse: " + error);
    require(parseModeReply("v2 mode password\n", reply, error) &&
                reply == BridgeReply::Password,
            "a password-mode reply must parse: " + error);
    for (const char* rejected : {"v2 mode\n", "v2 otp ok\n", "v2 mode full",
                                 "v2 mode full\nv2 otp ok\n", "mode full\n"}) {
        BridgeReply probe = BridgeReply::Deny;
        require(!parseModeReply(rejected, probe, error),
                std::string("a malformed mode reply was accepted: ") + rejected);
    }
    bool verified = false;
    require(parseOtpReply("v2 otp ok\n", verified, error) && verified,
            "an OTP success reply must parse: " + error);
    require(parseOtpReply("v2 otp fail\n", verified, error) && !verified,
            "an OTP failure reply must parse: " + error);
    require(!parseOtpReply("v2 mode full\n", verified, error),
            "a mode reply must not parse as an OTP reply");
}

void testModeSelection(const std::filesystem::path& base) {
    Fixture fixture(base, "mode");
    FakeSource source;
    source.facts["7"] = desktopFacts(testUid, 900);

    auto mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                       fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa &&
                mode.reason == UnlockAuthenticationReason::AppliedStateUnproven,
            "an unproven applied state must require full MFA");

    mode = resolveUnlockBridgeMode(0, 1000, source, fixture.activation,
                                   fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa,
            "a root session must never carry grace");

    fixture.apply(41, 0);
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa &&
                mode.reason == UnlockAuthenticationReason::GraceDisabled,
            "grace 0 must require full MFA");
    require(mode.transaction.mfaApplied && mode.transaction.sessionBound &&
                mode.transaction.activationGeneration != 0 &&
                !mode.transaction.approvedGraphDigest.empty(),
            "the transaction context was not populated");

    fixture.apply(42, -1);
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::PasswordOnly &&
                mode.reason == UnlockAuthenticationReason::AlwaysGrace,
            "grace -1 must allow a password-only unlock of a bound session");

    FakeSource unbound;
    unbound.direct = UnlockSessionLookup::Absent;
    mode = resolveUnlockBridgeMode(testUid, 1000, unbound, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa &&
                mode.reason == UnlockAuthenticationReason::SessionUnbound,
            "an unbound session must require full MFA");

    fixture.apply(43, 5);
    const auto bound = resolveUnlockBridgeMode(testUid, 1000, source,
                                              fixture.activation, fixture.grace,
                                              fixture.pam, fixture.graph);
    require(bound.mode == UnlockAuthenticationMode::FullMfa,
            "without trust a positive window must require full MFA");
    require(bound.transaction.sessionBound, "fixture binding failed");
    std::string clockError;
    const auto now = boottimeNanoseconds(clockError);
    require(now.has_value(), clockError);
    UnlockGraceRecord record;
    record.session = bound.transaction.identity;
    record.activationGeneration = bound.transaction.activationGeneration;
    record.lastFullMfaNanoseconds = *now - 60ULL * 1000000000ULL;
    UnlockGraceStore store(fixture.grace);
    require(store.write(record).status == UnlockGraceWriteStatus::Written,
            "fixture trust write failed");
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::PasswordOnly &&
                mode.reason == UnlockAuthenticationReason::WithinGrace,
            "a fresh timestamp inside the window must allow password-only");

    fixture.apply(44, 5);
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa,
            "trust of a previous activation must not grant grace");

    // Approved graph proof: the published fingerprint refers to the resources
    // the daemon verified. A resource that changed afterwards is no proof, so
    // even a valid trust record no longer opens the window.
    fixture.apply(45, -1);
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::PasswordOnly,
            "a matching graph must allow the grace -1 unlock");
    Fixture::write(fixture.pam.pamServices, "common-auth",
                   "@include fic-mfa-before\nauth required pam_unix.so\n"
                   "auth optional pam_echo.so changed=1\n");
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa &&
                mode.reason == UnlockAuthenticationReason::AppliedStateUnproven,
            "a changed auth graph must be treated as no proof");
    // A missing packaged profile is likewise no proof.
    Fixture::write(fixture.pam.pamServices, "common-auth",
                   "@include fic-mfa-before\nauth required pam_unix.so\n");
    std::filesystem::remove(fixture.pam.packageProfiles / "fic-mfa-after");
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                  fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::FullMfa,
            "a missing auth resource must be treated as no proof");
}

} // namespace

namespace {

void testContextRecheckAndTrust(const std::filesystem::path& base) {
    Fixture fixture(base, "trust");
    FakeSource source;
    source.facts["7"] = desktopFacts(testUid, 900);
    fixture.apply(51, 5);

    const auto resolved = resolveUnlockBridgeMode(testUid, 1000, source,
                                                 fixture.activation, fixture.grace, fixture.pam, fixture.graph);
    require(resolved.transaction.sessionBound, "fixture binding failed");
    auto transaction = resolved.transaction;
    require(recheckUnlockBridgeContext(transaction, source, fixture.activation,
                                       fixture.pam, fixture.graph)
                .consistent,
            "an unchanged context must be consistent");

    transaction.decision.mode = UnlockAuthenticationMode::PasswordOnly;
    transaction.otpReceipt = true;
    auto trust = publishUnlockBridgeTrust(transaction, source, fixture.activation,
                                         fixture.grace, fixture.pam, fixture.graph);
    require(!trust.written && !trust.fatal,
            "password-only authentication must not create trust");

    transaction.decision.mode = UnlockAuthenticationMode::FullMfa;
    transaction.otpReceipt = false;
    trust = publishUnlockBridgeTrust(transaction, source, fixture.activation,
                                     fixture.grace, fixture.pam, fixture.graph);
    require(!trust.written && trust.fatal,
            "a full attempt without an OTP receipt must fail");

    transaction.otpReceipt = true;
    trust = publishUnlockBridgeTrust(transaction, source, fixture.activation,
                                     fixture.grace, fixture.pam, fixture.graph);
    require(trust.written && !trust.fatal, "trust write failed: " + trust.detail);
    const auto mode = resolveUnlockBridgeMode(testUid, 1000, source,
                                             fixture.activation, fixture.grace, fixture.pam, fixture.graph);
    require(mode.mode == UnlockAuthenticationMode::PasswordOnly,
            "a completed full MFA must open the window");

    MfaActivationStore store(fixture.activation);
    require(store.noteGracePeriod(9).authoritative, "fixture revision change failed");
    transaction.otpReceipt = true;
    trust = publishUnlockBridgeTrust(transaction, source, fixture.activation,
                                     fixture.grace, fixture.pam, fixture.graph);
    require(!trust.written && trust.fatal,
            "an attempt of a previous configuration revision must fail");

    fixture.apply(52, 9);
    const auto renewed = resolveUnlockBridgeMode(testUid, 1000, source,
                                                fixture.activation, fixture.grace, fixture.pam, fixture.graph);
    auto renewedTransaction = renewed.transaction;
    renewedTransaction.otpReceipt = true;
    trust = publishUnlockBridgeTrust(renewedTransaction, source, fixture.activation,
                                     fixture.grace, fixture.pam, fixture.graph);
    require(trust.written, "a full MFA of the new activation must store trust");
    transaction.otpReceipt = true;
    trust = publishUnlockBridgeTrust(transaction, source, fixture.activation,
                                     fixture.grace, fixture.pam, fixture.graph);
    require(!trust.written && trust.fatal,
            "an attempt of a previous activation generation must fail");

    FakeSource closingSource;
    auto closing = desktopFacts(testUid, 900);
    closing.state = "closing";
    closingSource.facts["7"] = closing;
    renewedTransaction.otpReceipt = true;
    trust = publishUnlockBridgeTrust(renewedTransaction, closingSource,
                                     fixture.activation, fixture.grace, fixture.pam,
                                     fixture.graph);
    require(!trust.written && trust.fatal,
            "a closing session must not receive a completed attempt");
}

// The skip decision and the OTP receipt may only be produced by the installed
// SUID helper. A normal process (this test) must never qualify, so a user
// process can neither inject a skip marker nor claim an OTP receipt.
void testStageMarkerRequiresHelperProcess() {
    std::string error;
    require(!trustedHelperProcess(error),
            "a non-helper process was accepted as the privileged unlock helper");
    require(!error.empty(), "the guard must explain its refusal");
}

// Password-only completion: the same decision must still hold when the password
// was entered. If grace is no longer applicable, the attempt is rejected instead
// of being re-interpreted as a full MFA.
void testPasswordOnlyCompletion(const std::filesystem::path& base) {
    Fixture fixture(base, "password-only");
    FakeSource source;
    source.facts["7"] = desktopFacts(testUid, 900);
    // Grace -1: a proven existing-session unlock needs no timestamp at all.
    fixture.apply(61, -1);
    const auto always = resolveUnlockBridgeMode(
        testUid, 1000, source, fixture.activation, fixture.grace, fixture.pam,
        fixture.graph);
    require(always.mode == UnlockAuthenticationMode::PasswordOnly,
            "grace -1 must allow a password-only attempt");
    require(completePasswordOnlyAttempt(always.transaction, testUid, 1000, source,
                                       fixture.activation, fixture.grace,
                                       fixture.pam, fixture.graph)
                .consistent,
            "a grace -1 attempt must complete");

    // A positive window: the attempt completes only while the window holds.
    fixture.apply(62, 1);
    const auto probe = resolveUnlockBridgeMode(
        testUid, 1000, source, fixture.activation, fixture.grace, fixture.pam,
        fixture.graph);
    require(probe.transaction.sessionBound, "fixture binding failed");
    std::string clockError;
    const auto now = boottimeNanoseconds(clockError);
    require(now.has_value(), clockError);
    UnlockGraceRecord record;
    record.session = probe.transaction.identity;
    record.activationGeneration = probe.transaction.activationGeneration;
    record.lastFullMfaNanoseconds = *now - 30ULL * 1000000000ULL;
    UnlockGraceStore windowStore(fixture.grace);
    require(windowStore.write(record).status == UnlockGraceWriteStatus::Written,
            "fixture window write failed");
    const auto resolved = resolveUnlockBridgeMode(
        testUid, 1000, source, fixture.activation, fixture.grace, fixture.pam,
        fixture.graph);
    require(resolved.mode == UnlockAuthenticationMode::PasswordOnly,
            "fixture mode is not password-only");
    auto completion = completePasswordOnlyAttempt(
        resolved.transaction, testUid, 1000, source, fixture.activation,
        fixture.grace, fixture.pam, fixture.graph);
    require(completion.consistent,
            "an unchanged password-only attempt must complete: " + completion.detail);

    // The trust record disappears while the password was being entered.
    std::string removeError;
    require(windowStore.remove(resolved.transaction.identity, removeError),
            "fixture trust removal failed: " + removeError);
    completion = completePasswordOnlyAttempt(
        resolved.transaction, testUid, 1000, source, fixture.activation,
        fixture.grace, fixture.pam, fixture.graph);
    require(!completion.consistent,
            "a password-only attempt lost its grace and must be rejected");

    // A full decision can never be completed as password-only.
    auto full = resolved.transaction;
    full.decision.mode = UnlockAuthenticationMode::FullMfa;
    completion = completePasswordOnlyAttempt(full, testUid, 1000, source,
                                             fixture.activation, fixture.grace,
                                             fixture.pam, fixture.graph);
    require(!completion.consistent,
            "a full decision must never be completed as password-only");
}

} // namespace

int main() {
    char pattern[] = "/tmp/fic-unlock-bridge-tests-XXXXXX";
    const char* created = ::mkdtemp(pattern);
    require(created != nullptr, "mkdtemp failed");
    const std::filesystem::path base(created);
    try {
        testProtocolFraming();
        testModeSelection(base);
        testContextRecheckAndTrust(base);
        testStageMarkerRequiresHelperProcess();
        testPasswordOnlyCompletion(base);
    } catch (const std::exception& failure) {
        std::cerr << "UnlockBridgeTests failed: " << failure.what() << '\n';
        std::filesystem::remove_all(base);
        return 1;
    }
    std::filesystem::remove_all(base);
    std::cout << "UnlockBridgeTests passed\n";
    return 0;
}
