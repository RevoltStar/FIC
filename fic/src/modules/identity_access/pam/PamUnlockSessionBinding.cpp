#include "modules/identity_access/pam/PamUnlockSessionBinding.h"

#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <unistd.h>

namespace fic::identity::pam {
namespace {

constexpr const char* logindService = "org.freedesktop.login1";
constexpr const char* logindManagerPath = "/org/freedesktop/login1";
constexpr const char* logindManagerInterface =
    "org.freedesktop.login1.Manager";
constexpr const char* logindSessionInterface = "org.freedesktop.login1.Session";
// A PAM/unlock path must never hang on logind: the daemon's logind client uses
// the same bound for its method calls.
constexpr std::uint64_t logindCallTimeoutUsec = 500000;

// The native graphical session types Debian display managers create.
bool nativeGraphicalType(const std::string& type) {
    return type == "x11" || type == "wayland";
}

// A trust-carrying session: the user's own live local native graphical
// session. Deliberately NOT parameterised by Active, LockedHint, display
// number, tty, seat or enumeration order: those are presentation facts, not
// identity, and the research proved they must never select a session.
bool suitableSession(const UnlockSessionFacts& facts, uid_t uid,
                     std::string& reason) {
    if (!facts.uid.has_value() || *facts.uid != uid) {
        reason = "session does not belong to this user";
        return false;
    }
    if (!facts.type.has_value() || !nativeGraphicalType(*facts.type)) {
        reason = "session is not a native graphical session";
        return false;
    }
    if (!facts.className.has_value() || *facts.className != "user") {
        reason = "session class is not a user session";
        return false;
    }
    if (!facts.state.has_value() ||
        (*facts.state != "online" && *facts.state != "active")) {
        reason = "session is not live";
        return false;
    }
    if (!facts.remote.has_value()) {
        reason = "session locality is unknown";
        return false;
    }
    if (*facts.remote) {
        reason = "session is remote";
        return false;
    }
    if (!facts.incarnation.has_value() || *facts.incarnation == 0) {
        reason = "session incarnation is unavailable";
        return false;
    }
    return true;
}

UnlockSessionIdentity makeIdentity(const std::string& bootId, uid_t uid,
                                   const std::string& sessionId,
                                   const UnlockSessionFacts& facts) {
    UnlockSessionIdentity identity;
    identity.bootId = bootId;
    identity.uid = uid;
    identity.sessionId = sessionId;
    identity.sessionIncarnation = facts.incarnation.value_or(0);
    return identity;
}

std::string phrase(std::string code) {
    return code.empty() ? std::string("unknown error") : std::move(code);
}

} // namespace

bool validUnlockBootId(const std::string& bootId) {
    if (bootId.size() != unlockBootIdMaxBytes) return false;
    for (std::size_t index = 0; index < bootId.size(); ++index) {
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (bootId[index] != '-') return false;
            continue;
        }
        const char value = bootId[index];
        const bool hex = (value >= '0' && value <= '9') ||
                         (value >= 'a' && value <= 'f') ||
                         (value >= 'A' && value <= 'F');
        if (!hex) return false;
    }
    return true;
}

bool validUnlockSessionId(const std::string& sessionId) {
    if (sessionId.empty() || sessionId.size() > unlockSessionIdMaxBytes)
        return false;
    for (const char value : sessionId) {
        const bool allowed = (value >= '0' && value <= '9') ||
                             (value >= 'a' && value <= 'z') ||
                             (value >= 'A' && value <= 'Z') || value == '_' ||
                             value == '-';
        if (!allowed) return false;
    }
    return true;
}

bool validUnlockSessionIdentity(const UnlockSessionIdentity& identity,
                                std::string& error) {
    if (!validUnlockBootId(identity.bootId)) {
        error = "session identity carries an invalid boot id";
        return false;
    }
    if (identity.uid == 0) {
        // A session owned by root never carries unlock grace: root logins and
        // root-owned sessions are out of scope. A root-owned display manager
        // worker acting for a USER session is covered by that user's UID.
        error = "session identity must name a non-root user";
        return false;
    }
    if (!validUnlockSessionId(identity.sessionId)) {
        error = "session identity carries an invalid session id";
        return false;
    }
    if (identity.sessionIncarnation == 0) {
        error = "session identity carries no session incarnation";
        return false;
    }
    error.clear();
    return true;
}

bool readSystemBootId(std::string& bootId, std::string& error) {
    bootId.clear();
    const int descriptor =
        ::open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        error = std::string("boot id is unavailable: ") + std::strerror(errno);
        return false;
    }
    char buffer[unlockBootIdMaxBytes + 2]{};
    ssize_t length = 0;
    int saved = 0;
    for (;;) {
        length = ::read(descriptor, buffer, sizeof(buffer) - 1);
        if (length >= 0 || errno != EINTR) break;
    }
    saved = errno;
    ::close(descriptor);
    if (length <= 0) {
        error = std::string("boot id could not be read: ") +
                (length < 0 ? std::strerror(saved) : "empty content");
        return false;
    }
    std::string value(buffer, static_cast<std::size_t>(length));
    while (!value.empty() && (value.back() == '\n' || value.back() == '\0'))
        value.pop_back();
    if (!validUnlockBootId(value)) {
        error = "boot id has an unexpected format";
        return false;
    }
    bootId = std::move(value);
    error.clear();
    return true;
}


UnlockSessionBinding resolveUnlockSessionBinding(UnlockSessionSource& source,
                                                 pid_t pid, uid_t sessionUid,
                                                 UnlockSessionBindingScope scope) {
    UnlockSessionBinding binding;
    std::string bootId;
    std::string error;
    if (!readSystemBootId(bootId, error)) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = error;
        return binding;
    }
    if (pid <= 0 || sessionUid == 0) {
        binding.status = UnlockSessionBindingStatus::Unsuitable;
        binding.detail =
            "unlock binding requires a non-root session owner and a caller pid";
        return binding;
    }
    std::string direct;
    const UnlockSessionLookup directLookup =
        source.sessionForProcess(pid, direct, error);
    if (directLookup == UnlockSessionLookup::Error) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = "direct session lookup failed: " + phrase(error);
        return binding;
    }
    if (directLookup == UnlockSessionLookup::Found) {
        if (!validUnlockSessionId(direct)) {
            binding.status = UnlockSessionBindingStatus::Error;
            binding.detail = "direct session id is invalid";
            return binding;
        }
        UnlockSessionFacts facts;
        const UnlockSessionLookup factLookup =
            source.sessionFacts(direct, facts, error);
        if (factLookup == UnlockSessionLookup::Error) {
            binding.status = UnlockSessionBindingStatus::Error;
            binding.detail =
                "direct session properties are unavailable: " + phrase(error);
            return binding;
        }
        if (factLookup == UnlockSessionLookup::Absent) {
            binding.status = UnlockSessionBindingStatus::Error;
            binding.detail = "directly bound session disappeared";
            return binding;
        }
        std::string reason;
        if (!suitableSession(facts, sessionUid, reason)) {
            // A direct binding decides the answer. Falling back here would
            // claim a session the caller does not hold.
            binding.status = UnlockSessionBindingStatus::Unsuitable;
            binding.detail = "directly bound session is not usable: " + reason;
            return binding;
        }
        binding.status = UnlockSessionBindingStatus::Bound;
        binding.identity = makeIdentity(bootId, sessionUid, direct, facts);
        return binding;
    }

    // No direct binding (logind proved ENODATA). Only the privileged own-UID
    // unlock path may derive a session from the user's session list, and only
    // from a single suitable match.
    if (scope != UnlockSessionBindingScope::OwnUidUnlockFallback) {
        binding.status = UnlockSessionBindingStatus::Unbound;
        binding.detail = "caller has no direct session binding";
        return binding;
    }
    std::vector<std::string> sessions;
    const UnlockSessionLookup listing =
        source.sessionsForUser(sessionUid, sessions, error);
    if (listing == UnlockSessionLookup::Error) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = "session enumeration failed: " + phrase(error);
        return binding;
    }
    if (sessions.size() > unlockSessionEnumerationMax) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = "session enumeration exceeded its bound";
        return binding;
    }
    std::optional<UnlockSessionIdentity> unique;
    for (const auto& sessionId : sessions) {
        if (!validUnlockSessionId(sessionId)) {
            binding.status = UnlockSessionBindingStatus::Error;
            binding.detail = "enumerated session id is invalid";
            return binding;
        }
        UnlockSessionFacts facts;
        const UnlockSessionLookup factLookup =
            source.sessionFacts(sessionId, facts, error);
        if (factLookup == UnlockSessionLookup::Error) {
            binding.status = UnlockSessionBindingStatus::Error;
            binding.detail =
                "session properties are unavailable: " + phrase(error);
            return binding;
        }
        if (factLookup == UnlockSessionLookup::Absent) continue;
        std::string reason;
        if (!suitableSession(facts, sessionUid, reason)) continue;
        if (unique.has_value()) {
            binding.status = UnlockSessionBindingStatus::Unbound;
            binding.detail = "several suitable sessions exist for this user";
            return binding;
        }
        unique = makeIdentity(bootId, sessionUid, sessionId, facts);
    }
    if (!unique.has_value()) {
        binding.status = UnlockSessionBindingStatus::Unbound;
        binding.detail = "no suitable session exists for this user";
        return binding;
    }
    binding.status = UnlockSessionBindingStatus::Bound;
    binding.identity = *unique;
    binding.usedOwnUidFallback = true;
    return binding;
}


UnlockSessionBinding recheckUnlockSessionIdentity(
    UnlockSessionSource& source, const UnlockSessionIdentity& expected) {
    UnlockSessionBinding binding;
    std::string error;
    if (!validUnlockSessionIdentity(expected, error)) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = error;
        return binding;
    }
    std::string bootId;
    if (!readSystemBootId(bootId, error)) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = error;
        return binding;
    }
    if (bootId != expected.bootId) {
        binding.status = UnlockSessionBindingStatus::Unbound;
        binding.detail = "session identity belongs to another boot";
        return binding;
    }
    UnlockSessionFacts facts;
    const UnlockSessionLookup lookup =
        source.sessionFacts(expected.sessionId, facts, error);
    if (lookup == UnlockSessionLookup::Error) {
        binding.status = UnlockSessionBindingStatus::Error;
        binding.detail = "session properties are unavailable: " + phrase(error);
        return binding;
    }
    if (lookup == UnlockSessionLookup::Absent) {
        binding.status = UnlockSessionBindingStatus::Unbound;
        binding.detail = "session no longer exists";
        return binding;
    }
    if (!facts.uid.has_value() || *facts.uid != expected.uid) {
        binding.status = UnlockSessionBindingStatus::Unbound;
        binding.detail = "session now belongs to another user";
        return binding;
    }
    if (!facts.incarnation.has_value() ||
        *facts.incarnation != expected.sessionIncarnation) {
        binding.status = UnlockSessionBindingStatus::Unbound;
        binding.detail = "session was recreated";
        return binding;
    }
    std::string reason;
    if (!suitableSession(facts, expected.uid, reason)) {
        binding.status = UnlockSessionBindingStatus::Unsuitable;
        binding.detail = "session is no longer usable: " + reason;
        return binding;
    }
    binding.status = UnlockSessionBindingStatus::Bound;
    binding.identity = expected;
    return binding;
}


namespace {

int querySessionString(const char* sessionId,
                       int (*query)(const char*, char**),
                       std::string& value) {
    char* raw = nullptr;
    const int result = query(sessionId, &raw);
    if (result < 0) return result;
    value = raw ? raw : "";
    std::free(raw);
    return 0;
}

UnlockSessionLookup lookupFailure(const char* call, int result,
                                  std::string& error) {
    error = std::string(call) + ": " + std::strerror(-result);
    return result == -ENOENT ? UnlockSessionLookup::Absent
                             : UnlockSessionLookup::Error;
}

// sd-login backed source. Only reachable from the privileged helper and the
// display manager routes; every property failure fails the session closed.
class SystemdUnlockSessionSource final : public UnlockSessionSource {
public:
    UnlockSessionLookup sessionForProcess(pid_t pid, std::string& sessionId,
                                          std::string& error) override {
        char* value = nullptr;
        const int result = ::sd_pid_get_session(pid, &value);
        if (result == -ENODATA) return UnlockSessionLookup::Absent;
        if (result < 0) return lookupFailure("sd_pid_get_session", result, error);
        sessionId = value ? value : "";
        std::free(value);
        return UnlockSessionLookup::Found;
    }

    UnlockSessionLookup sessionsForUser(uid_t uid,
                                        std::vector<std::string>& sessionIds,
                                        std::string& error) override {
        sessionIds.clear();
        char** list = nullptr;
        const int count = ::sd_uid_get_sessions(uid, 0, &list);
        if (count < 0)
            return lookupFailure("sd_uid_get_sessions", count, error);
        for (int index = 0; index < count && list; ++index) {
            if (list[index]) sessionIds.emplace_back(list[index]);
        }
        for (int index = 0; index < count && list; ++index) std::free(list[index]);
        std::free(list);
        if (sessionIds.size() > unlockSessionEnumerationMax) {
            sessionIds.clear();
            error = "sd_uid_get_sessions returned an oversized list";
            return UnlockSessionLookup::Error;
        }
        error.clear();
        return UnlockSessionLookup::Found;
    }


    UnlockSessionLookup sessionFacts(const std::string& sessionId,
                                     UnlockSessionFacts& facts,
                                     std::string& error) override {
        facts = UnlockSessionFacts{};
        uid_t uid = 0;
        const int uidResult = ::sd_session_get_uid(sessionId.c_str(), &uid);
        if (uidResult < 0)
            return lookupFailure("sd_session_get_uid", uidResult, error);
        facts.uid = uid;
        std::string type;
        const int typeResult =
            querySessionString(sessionId.c_str(), ::sd_session_get_type, type);
        if (typeResult < 0)
            return lookupFailure("sd_session_get_type", typeResult, error);
        facts.type = std::move(type);
        std::string className;
        const int classResult = querySessionString(
            sessionId.c_str(), ::sd_session_get_class, className);
        if (classResult < 0)
            return lookupFailure("sd_session_get_class", classResult, error);
        facts.className = std::move(className);
        std::string state;
        const int stateResult =
            querySessionString(sessionId.c_str(), ::sd_session_get_state, state);
        if (stateResult < 0)
            return lookupFailure("sd_session_get_state", stateResult, error);
        facts.state = std::move(state);
        const int remote = ::sd_session_is_remote(sessionId.c_str());
        if (remote < 0)
            return lookupFailure("sd_session_is_remote", remote, error);
        facts.remote = remote == 1;
        // The incarnation is logind's TimestampMonotonic (CLOCK_MONOTONIC
        // microseconds). It is not available through sd-login on the
        // supported libsystemd versions, so it is read over the system bus.
        sd_bus* raw = nullptr;
        const int opened = ::sd_bus_open_system(&raw);
        if (opened < 0) {
            error = std::string("system bus is unavailable: ") +
                    std::strerror(-opened);
            return UnlockSessionLookup::Error;
        }
        const std::unique_ptr<sd_bus, decltype(&::sd_bus_unref)> bus(
            raw, &::sd_bus_unref);
        ::sd_bus_set_method_call_timeout(bus.get(), logindCallTimeoutUsec);
        std::uint64_t incarnation = 0;
        const UnlockSessionLookup incarnationLookup =
            readUnlockSessionIncarnation(bus.get(), sessionId, incarnation,
                                         error);
        if (incarnationLookup != UnlockSessionLookup::Found)
            return incarnationLookup;
        facts.incarnation = incarnation;
        error.clear();
        return UnlockSessionLookup::Found;
    }
};

} // namespace

UnlockSessionLookup readUnlockSessionIncarnation(sd_bus* bus,
                                                 const std::string& sessionId,
                                                 std::uint64_t& microseconds,
                                                 std::string& error) {
    microseconds = 0;
    if (bus == nullptr) {
        error = "logind bus is unavailable";
        return UnlockSessionLookup::Error;
    }
    if (!validUnlockSessionId(sessionId)) {
        error = "session id is invalid";
        return UnlockSessionLookup::Error;
    }
    sd_bus_error callError = SD_BUS_ERROR_NULL;
    sd_bus_message* reply = nullptr;
    const int called = ::sd_bus_call_method(
        bus, logindService, logindManagerPath, logindManagerInterface,
        "GetSession", &callError, &reply, "s", sessionId.c_str());
    if (called < 0) {
        const bool missing =
            callError.name &&
            (std::strcmp(callError.name,
                         "org.freedesktop.login1.NoSuchSession") == 0 ||
             std::strcmp(callError.name,
                         "org.freedesktop.DBus.Error.UnknownObject") == 0);
        error = std::string("GetSession: ") +
                (callError.message ? callError.message : std::strerror(-called));
        sd_bus_error_free(&callError);
        return missing ? UnlockSessionLookup::Absent
                       : UnlockSessionLookup::Error;
    }
    sd_bus_error_free(&callError);
    const char* path = nullptr;
    const int readPath = ::sd_bus_message_read(reply, "o", &path);
    const std::string sessionPath =
        readPath >= 0 && path ? std::string(path) : std::string();
    ::sd_bus_message_unref(reply);
    if (sessionPath.empty()) {
        error = "GetSession reply carries no object path";
        return UnlockSessionLookup::Error;
    }
    sd_bus_error propertyError = SD_BUS_ERROR_NULL;
    std::uint64_t value = 0;
    const int readProperty = ::sd_bus_get_property_trivial(
        bus, logindService, sessionPath.c_str(), logindSessionInterface,
        "TimestampMonotonic", &propertyError, 't', &value);
    if (readProperty < 0) {
        // The session existed a moment ago: a failed mandatory property read is
        // a race against teardown, never proof of absence, and never a binding.
        error = std::string("TimestampMonotonic: ") +
                (propertyError.message ? propertyError.message
                                       : std::strerror(-readProperty));
        sd_bus_error_free(&propertyError);
        return UnlockSessionLookup::Error;
    }
    sd_bus_error_free(&propertyError);
    if (value == 0) {
        error = "logind returned a zero TimestampMonotonic";
        return UnlockSessionLookup::Error;
    }
    microseconds = value;
    error.clear();
    return UnlockSessionLookup::Found;
}

std::unique_ptr<UnlockSessionSource> makeSystemdUnlockSessionSource() {
    return std::make_unique<SystemdUnlockSessionSource>();
}

} // namespace fic::identity::pam
