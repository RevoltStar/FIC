#ifndef FIC_PAM_UNLOCK_SESSION_BINDING_H
#define FIC_PAM_UNLOCK_SESSION_BINDING_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

struct sd_bus;  // systemd/sd-bus.h

namespace fic::identity::pam {

// Durable identity of ONE logind session inside ONE boot.
//
// A session id alone is never identity proof: the same id must not carry trust
// across a recreated session, so logind's authoritative session start
// timestamp (TimestampMonotonic, microseconds - the session "incarnation") is
// part of the identity. The boot id pins the identity to one boot, so runtime
// trust cannot be replayed after a reboot. Any of these fields changing makes
// a previously established identity unusable.
struct UnlockSessionIdentity {
    std::string bootId;
    uid_t uid = 0;
    std::string sessionId;
    std::uint64_t sessionIncarnation = 0;
};

// Bounds shared by every component that carries a session identity.
inline constexpr std::size_t unlockSessionIdMaxBytes = 64;
inline constexpr std::size_t unlockBootIdMaxBytes = 36;
// Upper bound for one enumeration of a user's sessions. A larger answer is an
// enumeration error (never a truncated, silently accepted list).
inline constexpr std::size_t unlockSessionEnumerationMax = 64;

bool validUnlockSessionId(const std::string& sessionId);
bool validUnlockBootId(const std::string& bootId);
bool validUnlockSessionIdentity(const UnlockSessionIdentity& identity,
                                std::string& error);

// Boot identity of the running kernel (/proc/sys/kernel/random/boot_id).
// Unreadable or unexpected content is an error: trust must never outlive a
// boot, so an unknown boot id fails closed.
bool readSystemBootId(std::string& bootId, std::string& error);

// Facts the binding predicate needs, exactly as logind reports them. Every
// field is optional: a property that cannot be read makes the session
// unsuitable instead of defaulting to a permissive value.
struct UnlockSessionFacts {
    std::optional<uid_t> uid;
    std::optional<std::string> type;       // "x11", "wayland", "tty", ...
    std::optional<std::string> className;  // "user", "greeter", ...
    std::optional<std::string> state;      // "online", "active", "closing"
    std::optional<bool> remote;
    std::optional<std::uint64_t> incarnation;  // TimestampMonotonic, usec
};

enum class UnlockSessionLookup {
    Found,
    Absent,  // proven absent (no session assigned / no such session)
    Error    // could not be determined; never treated as absence
};

// Reads logind's authoritative session incarnation: the Session object's
// TimestampMonotonic property, i.e. CLOCK_MONOTONIC microseconds.
//
// sd-login exposes no accessor for it on the supported libsystemd versions:
// sd_session_get_start_time() exists only since systemd 254 and reports
// CLOCK_REALTIME, so it must not be used as an incarnation. The value is read
// from logind over a bus connection instead (the same Manager.GetSession +
// Session property calls the daemon's logind client uses).
//
// `bus` must be connected to the system bus. A test fixture may pass a private
// bus that hosts a fake org.freedesktop.login1 service; that is how the
// property name/interface/signature and the error mapping are regression
// tested without a live logind.
//
//   Found  - TimestampMonotonic read (non-zero)
//   Absent - logind proved the session does not exist
//   Error  - anything else (bus failure, malformed reply, property failure);
//            the caller must not bind a session on this result.
UnlockSessionLookup readUnlockSessionIncarnation(sd_bus* bus,
                                                 const std::string& sessionId,
                                                 std::uint64_t& microseconds,
                                                 std::string& error);

// Minimal logind query surface used by the binding rules. Production uses
// sd-login; the interface exists so the rules can be proven against real
// logind contracts without a live logind on the test host.
class UnlockSessionSource {
public:
    virtual ~UnlockSessionSource() = default;
    // Direct kernel/logind binding of the calling process.
    virtual UnlockSessionLookup sessionForProcess(
        pid_t pid, std::string& sessionId, std::string& error) = 0;
    // Sessions of a UID (logind enumeration).
    virtual UnlockSessionLookup sessionsForUser(
        uid_t uid, std::vector<std::string>& sessionIds, std::string& error) = 0;
    // Facts of exactly one session, including its incarnation.
    virtual UnlockSessionLookup sessionFacts(
        const std::string& sessionId, UnlockSessionFacts& facts,
        std::string& error) = 0;
};

std::unique_ptr<UnlockSessionSource> makeSystemdUnlockSessionSource();

// Which binding rules apply to an operation. The UID-only fallback is limited
// to the privileged own-UID unlock path; initial login and root display
// manager reauthentication must always prove a direct kernel binding.
enum class UnlockSessionBindingScope {
    // Direct kernel/logind binding of the caller; no fallback of any kind.
    DirectOnly,
    // Direct binding preferred. The uniqueness fallback is allowed only when
    // logind proves the caller has no session at all (ENODATA).
    OwnUidUnlockFallback
};

enum class UnlockSessionBindingStatus {
    Bound,       // exactly one suitable session, identity proven
    Unbound,     // no direct binding and no fallback binding
    Unsuitable,  // a direct binding exists, but this session may not carry trust
    Error        // the binding could not be determined
};

struct UnlockSessionBinding {
    UnlockSessionBindingStatus status = UnlockSessionBindingStatus::Error;
    UnlockSessionIdentity identity;  // only meaningful for Bound
    std::string detail;
    // Provenance of this exact resolution, not a second sd_pid_get_session sample.
    bool usedOwnUidFallback = false;
};

// Resolves the session an unlock attempt belongs to.
//
// `sessionUid` is the OWNER of the session that will carry trust, not the UID
// of the calling process: a root display manager reauthentication worker
// resolves a user session and passes that user's UID. Root-owned sessions
// (sessionUid == 0) never carry grace.
//
// An unsuitable direct binding NEVER falls back to another session: a caller
// that is bound to a non-graphical, remote, closing or foreign session is
// rejected instead of being redirected to a session it does not own. Any
// enumeration/property error means "no binding", never "pick another".
UnlockSessionBinding resolveUnlockSessionBinding(UnlockSessionSource& source,
                                                 pid_t pid, uid_t sessionUid,
                                                 UnlockSessionBindingScope scope);

// Re-checks that a previously established session identity is still FRESH:
// same boot, the session still exists, same incarnation, same owning user and a
// still usable session. It never looks for a replacement session.
//
// It does NOT re-prove how the identity was originally established. Whether the
// caller was directly bound to this session, or (own-UID unlock only) it was
// derived from a unique live session after logind proved ENODATA, is the
// caller's obligation: a G2 caller must re-prove that original condition (for
// example that the same live caller process is still bound to it) before it
// finishes an authentication that relies on this identity.
UnlockSessionBinding recheckUnlockSessionIdentity(
    UnlockSessionSource& source, const UnlockSessionIdentity& expected);

} // namespace fic::identity::pam

#endif // FIC_PAM_UNLOCK_SESSION_BINDING_H
