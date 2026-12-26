#include "AdminClient.h"
#include <fic/ipc/MfaApplyDiagnostic.h>
#include <fic/core/config/MultilineConfigFileHandler.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/ipc/FicIpcClient.h>
#include <set>

namespace fic::mfa {
bool confirmedActivation(const Json& status) {
    // Use the independently refreshed status, including System ownership.
    // SSH ownership is optional on hosts without OpenSSH.
    return status.at("desired") == "ENABLE" && status.at("lifecycle") == "Applied" &&
           status.at("system") == true && status.at("available") == true && status.at("generation") != 0;
}

Json translations(bool russian) {
    // Use the same parser as LocalizationManager, without synchronizing
    // against the installed daemon's GLOBAL.conf.
#ifdef MFA_LANG_DIR
    const std::filesystem::path languages = MFA_LANG_DIR;
#else
    const auto languages = core::FicProductPaths::production().languageDir;
#endif
    MultilineConfigFileHandler file((languages / (russian ? "ru.lang" : "en.lang")).string());
    if (!file.loadConfig()) throw Error{"Unavailable"};
    auto result = Json::object();
    for (const auto& pair : file.entries())
        if (pair.first.find("[mfa2:") == 0) result[pair.first] = pair.second;
    return result;
}
namespace {
void check(bool valid) {
    if (!valid) throw Error{"Protocol"};
}
void number(const Json& j, const char* field, uint64_t low = 0, uint64_t high = UINT64_MAX) {
    const auto& n = j.at(field);
    check(n.is_number_unsigned() && n.get<uint64_t>() >= low && n.get<uint64_t>() <= high);
}
void hex(const Json& j, unsigned length) {
    const auto& s = j.get_ref<const std::string&>();
    check(s.size() == length && s.find_first_not_of("0123456789abcdef") == s.npos);
}
void choice(const Json& j, std::initializer_list<const char*> names) {
    check(std::find(names.begin(), names.end(), j) != names.end());
}
void subject(const Json& j) {
    number(j, "uid", 0, UINT32_MAX - 1);
    const auto& s = j.at("user").get_ref<const std::string&>();
    check(!s.empty() && s.size() <= 128 && s != "." && s != ".." &&
          s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-$") ==
              s.npos);
}
void grant(const Json& j) {
    number(j, "grant", 1);
    number(j, "expires");
    number(j, "remaining", 0, 5);
}
void entry(const Json& j) {
    number(j, "uid", 0, UINT32_MAX - 1);
    const auto& state = j.at("state");
    if (!j.contains("user")) {
        choice(state, {"Unsafe", "ReceiptOnly", "NoReceipt", "Corrupt", "Mismatch", "Unproven"});
        check(j.size() == 2);
        return;
    }
    subject(j);
    choice(state, {"Confirmed", "Empty", "Grant"});
    choice(j.at("binding"), {"Local", "Orphan", "Incompatible", "Unknown"});
    number(j, "revision", 1);
    hex(j.at("instance"), 32);
    if (state == "Grant") grant(j);
    if (state == "Confirmed") number(j, "generation", 1);
    if (j.contains("keys")) {
        const auto& keys = j.at("keys");
        check(state == "Confirmed" && keys.is_array() && !keys.empty() && keys.size() <= 2);
        for (auto& k : keys)
            hex(k, 64);
    }
}
} // namespace
void validateProfile(const Json& p) {
    choice(p.at("provider"), {"TOTP", "HOTP", "FIDO"});
    if (p.at("provider") == "FIDO") return check(p.size() == 1);
    number(p, "digits");
    check((p.at("digits") == 6 || p.at("digits") == 8) && p.at("disallow_reuse") == true);
    number(p, "interval", 30, 300);
    number(p, "limit", 1, 10);
    if (p.at("provider") == "TOTP") {
        choice(p.at("algorithm"), {"SHA1", "SHA256", "SHA512"});
        number(p, "period");
        check(p.size() == 8 && (p.at("period") == 30 || p.at("period") == 60));
        number(p, "window", 0, 1);
    } else {
        check(p.size() == 7 && p.at("algorithm") == "SHA1");
        number(p, "lookahead", 0, 10);
    }
}

Provisioning provisioningFromBegin(const Json& begin) try {
    const auto& profile = begin.at("profile");
    validateProfile(profile);
    const bool hotp = profile.at("provider") == "HOTP";
    check(profile.at("provider") != "FIDO");
    check(hotp ? begin.at("counter").is_number_unsigned() && begin.at("counter") == 0
               : !begin.contains("counter"));
    const auto& name = profile.at("algorithm");
    const auto algorithm = name == "SHA1" ? OtpAlgorithm::Sha1 :
                           name == "SHA256" ? OtpAlgorithm::Sha256 : OtpAlgorithm::Sha512;
    const auto seedBytes = name == "SHA1" ? 20u : name == "SHA256" ? 32u : 64u;
    hex(begin.at("seed_hex"), seedBytes * 2);
    const auto& encoded = begin.at("seed_hex").get_ref<const std::string&>();
    std::string seed;
    seed.reserve(seedBytes);
    const auto nibble = [](char digit) { return digit <= '9' ? digit - '0' : digit - 'a' + 10; };
    for (std::size_t i = 0; i < encoded.size(); i += 2)
        seed.push_back(static_cast<char>(16 * nibble(encoded[i]) + nibble(encoded[i + 1])));
    std::optional<unsigned> period;
    if (!hotp) period = profile.at("period").get<unsigned>();
    return {seed, begin.at("issuer").get_ref<const std::string&>(),
            begin.at("user").get_ref<const std::string&>(), algorithm,
            profile.at("digits").get<unsigned>(), period};
} catch (const std::exception&) {
    throw Error{"Protocol"};
}

Json parse(const std::string& op, const Json& fields, Json j) try {
    check(j.at("api_version").is_number_integer() && j.at("api_version") == ipc::API_VERSION &&
          j.at("message").is_string() && j.at("ok").is_boolean());
    if (!j.at("ok").get<bool>()) {
        static const std::set<std::string> errors{
            "InvalidRequest",    "InvalidProfile",  "ConfigRead",
            "ConfigInvalid",     "ConfigSave",      "DurabilityUnknown",
            "Journal",           "NotReleased",     "RetirementRequired",
            "BootstrapRequired", "Partial",         "RecoveryRequired",
            "Package",           "Authority",       "Stale",
            "LastRegistration",  "InvalidTicket",   "Busy",
            "Storage",           "Store",           "TargetOrOwnership",
            "Expired",           "Missing",         "Existing",
            "Registered",        "InvalidKey",      "EnrollmentFailed",
            "NotPending",        "Finalizing",      "Unauthorized",
            "Unavailable",       "OrphanNotProven", "RetirementFailed",
            "SystemIntent",      "Ownership",       "ReleasePreflight"};
        auto code = j.at("message").get<std::string>();
        if (code == "unknown command: mfa_v2") throw Error{"IncompatibleBackend"};
        if (code != "DurabilityUnknown" &&
            (op == "enable" || op == "disable" || op == "unlock-grace-period") &&
            j.value("saved", false) && !j.value("applied", false)) {
            // disable_policy returns a PolicyMutationResult, without apply rows.
            if (op == "disable" && code == "failed to disable mfa_required: MfaSshSessions")
                throw Error{"SavedNotApplied", {}, "MfaSshSessions"};
            if (j.contains("results") && j["results"].is_array()) {
                for (const auto& result : j["results"]) {
                    if (!result.is_object() || result.value("module", "") != "IDENTITY_ACCESS" ||
                        result.value("policy", "") != "mfa_required" || !result.contains("diagnostics") ||
                        !result["diagnostics"].is_array()) continue;
                    for (const auto& row : result["diagnostics"]) {
                        if (!row.is_object() || !row.contains("message") || !row["message"].is_string()) continue;
                        const auto& text = row["message"].get_ref<const std::string&>();
                        const auto end = text.find(']');
                        if (text.compare(0, 6, "[mfa2:") || end > 48) continue;
                        const auto cause = text.substr(6, end - 6);
                        if (applyDiagnostic(cause)) throw Error{"SavedNotApplied", {}, cause};
                    }
                }
            }
            throw Error{"SavedNotApplied", {}, errors.count(code) ? code : ""};
        }
        if (j.contains("blocking_uid")) number(j, "blocking_uid", 0, UINT32_MAX - 1);
        std::uint64_t retired = 0;
        if (j.contains("retired")) {
            number(j,"retired");
            retired = j.at("retired").get<std::uint64_t>();
        }
        throw Error{errors.count(code) ? code : "Unknown",
                    j.contains("blocking_uid") ? j.at("blocking_uid").dump() : "", {}, retired};
    }
    if (op == "status") {
        choice(j.at("desired"), {"ENABLE", "DISABLE"});
        choice(j.at("lifecycle"),
               {"Applied", "Released", "Partial", "Releasing", "RecoveryRequired", "Unavailable"});
        number(j, "generation");
        for (auto k : {"system", "ssh", "available", "editable"})
            check(j.at(k).is_boolean());
        validateProfile(j.at("profile"));
    } else if (op == "profile" && fields.value("preview",false)) {
        number(j,"affected");
        number(j,"grants");
        hex(j.at("confirmation"),64);
    } else if (op == "list") {
        check(j.at("entries").is_array());
        for (auto& row : j.at("entries"))
            entry(row);
    } else if (op == "resolve") {
        subject(j);
        check(fields.at("user") == j.at("user"));
    } else if (op == "create" || op == "replace" || op == "add-key") {
        hex(j.at("ticket"), 64);
        choice(j.at("state"), {"Pending", "Working"});
        if (j.at("state") == "Pending") {
            subject(j);
            check(op != "add-key" && fields.at("user") == j.at("user") && fields.at("uid") == j.at("uid"));
            const auto& issuer = j.at("issuer").get_ref<const std::string&>();
            check(issuer.size() <= 128 &&
                  issuer.find_first_not_of(
                      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_") == issuer.npos);
            provisioningFromBegin(j);
        } else
            check(!j.contains("seed_hex"));
    } else if (op == "poll")
        choice(j.at("state"), {"Pending", "Confirmed", "Working"});
    else if (op == "confirm")
        check(j.at("state") == (fields.contains("answer") ? "Confirmed" : "Working"));
    else if (op == "token-issue" || op == "token-status") {
        choice(j.at("state"), {"Missing", "Expired", "Active", "Exhausted", "Stale"});
        check(j.at("current") == (j.at("state") == "Active"));
        if (j.at("state") != "Missing" && j.at("state") != "Expired") {
            grant(j);
            number(j, "issued");
        }
        if (op == "token-issue") {
            const auto& s = j.at("token").get_ref<const std::string&>();
            check(j.at("state") == "Active" && s.size() == 32 &&
                  s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == s.npos);
        }
    }
    return j;
} catch (const Json::exception&) {
    throw Error{"Protocol"};
}

Json call(const std::string& op, Json fields) try {
    fields["command"] = "mfa_v2";
    fields["operation"] = op;
#ifdef MFA_ADMIN_SOCKET
    const auto socket = MFA_ADMIN_SOCKET;
    const auto timeout = ipc::DEFAULT_CLIENT_TIMEOUT;
#else
    const auto socket = ipc::DEFAULT_SOCKET_PATH;
    // Publication can outlast the ordinary request budget while the daemon
    // verifies and applies the System/SSH policy transition.
    const auto timeout = op == "enable" || op == "disable"
        ? std::chrono::seconds(120) : ipc::DEFAULT_CLIENT_TIMEOUT;
#endif
    auto r = ipc::Client(socket, timeout, 0).requestWithStatus(fields);
    if (!r.hasResponse) {
        if (r.error == "daemon response has an unsupported IPC API version")
            throw Error{"IncompatibleBackend"};
        throw Error{"Disconnected"};
    }
    return parse(op, fields, std::move(r.response));
} catch (const std::exception&) {
    throw Error{"Protocol"};
}

Json target(const std::string& op, const Json& row, std::string key) {
    Json j{{"user", row.at("user")}, {"uid", row.at("uid")}};
    if (op == "replace" || op == "revoke" || op == "add-key" || op == "remove-key" || op == "retire-orphan") {
        j["instance"] = row.at("instance");
        j["revision"] = row.at("revision");
    }
    if (op == "remove-key" || (op == "replace" && row.contains("keys"))) {
        if (!row.contains("keys") ||
            std::find(row.at("keys").begin(), row.at("keys").end(), key) == row.at("keys").end())
            throw Error{"InvalidKey"};
        j["key"] = key;
    } else if (!key.empty())
        throw Error{"InvalidKey"};
    return j;
}

bool allowed(const std::string& op, const Json& status, const Json& row) {
    if (!status.value("available", false) || !row.contains("user")) return false;
    auto binding = row.value("binding", "Local");
    if (op == "retire-orphan") return binding == "Orphan" && status.at("editable") == true;
    if (binding != "Local" && binding != "Incompatible") return false;
    auto state = row.value("state", "Missing");
    if (op == "token-status") return state != "Confirmed";
    if (op == "token-revoke") return state == "Grant";
    if (op == "revoke") return state == "Confirmed";
    if (binding != "Local") return false;
    if (op == "token-issue" && status.at("lifecycle") != "Applied") return false;
    if (op == "create" || op == "token-issue") return state == "Missing" || state == "Empty";
    if (state != "Confirmed") return false;
    const auto keys = row.contains("keys") ? row.at("keys").size() : 0;
    return op == "replace" || (op == "add-key" && keys == 1) || (op == "remove-key" && keys == 2);
}
} // namespace fic::mfa
