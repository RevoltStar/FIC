// Session binding contract: which logind session may carry unlock trust, when
// the unique-session fallback is allowed, and how revalidation behaves.
//
// Logind facts are injected through UnlockSessionSource: the rules are proven
// against the documented logind property contracts (uid/type/class/state/
// remote/start timestamp) without a live logind on the test host.
#include "modules/identity_access/pam/PamUnlockSessionBinding.h"

#include <unistd.h>

#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

class FakeSource final : public UnlockSessionSource {
public:
    UnlockSessionLookup direct = UnlockSessionLookup::Absent;
    std::string directSession;
    std::string directError;
    UnlockSessionLookup listing = UnlockSessionLookup::Found;
    std::vector<std::string> sessions;
    std::string listingError;
    std::map<std::string, UnlockSessionFacts> facts;
    std::set<std::string> absent;
    std::set<std::string> failures;

    UnlockSessionLookup sessionForProcess(pid_t, std::string& sessionId,
                                          std::string& error) override {
        sessionId = directSession;
        error = directError;
        return direct;
    }

    UnlockSessionLookup sessionsForUser(uid_t, std::vector<std::string>& sessionIds,
                                        std::string& error) override {
        sessionIds = sessions;
        error = listingError;
        return listing;
    }

    UnlockSessionLookup sessionFacts(const std::string& sessionId,
                                     UnlockSessionFacts& output,
                                     std::string& error) override {
        if (failures.count(sessionId)) {
            error = "sd_session_get_state: Input/output error";
            return UnlockSessionLookup::Error;
        }
        if (absent.count(sessionId)) return UnlockSessionLookup::Absent;
        const auto found = facts.find(sessionId);
        if (found == facts.end()) return UnlockSessionLookup::Absent;
        output = found->second;
        return UnlockSessionLookup::Found;
    }
};

UnlockSessionFacts facts(uid_t uid, const std::string& type,
                         const std::string& className, const std::string& state,
                         bool remote, std::uint64_t incarnation) {
    UnlockSessionFacts value;
    value.uid = uid;
    value.type = type;
    value.className = className;
    value.state = state;
    value.remote = remote;
    value.incarnation = incarnation;
    return value;
}

// A plain graphical desktop session of `uid`.
UnlockSessionFacts graphical(uid_t uid, std::uint64_t incarnation) {
    return facts(uid, "x11", "user", "active", false, incarnation);
}

constexpr uid_t testUid = 1000;
constexpr pid_t testPid = 4242;

UnlockSessionBinding resolve(FakeSource& source,
                             UnlockSessionBindingScope scope =
                                 UnlockSessionBindingScope::DirectOnly) {
    return resolveUnlockSessionBinding(source, testPid, testUid, scope);
}

std::string bootId() {
    std::string value;
    std::string error;
    require(readSystemBootId(value, error), "boot id: " + error);
    return value;
}

} // namespace

namespace {

void testIdentityValidation() {
    require(validUnlockBootId(bootId()), "system boot id must be valid");
    require(!validUnlockBootId(""), "empty boot id must be invalid");
    require(!validUnlockBootId("00000000000000000000000000000000"),
            "boot id without separators must be invalid");
    require(!validUnlockBootId("zzzzzzzz-0000-0000-0000-000000000000"),
            "non-hex boot id must be invalid");
    require(validUnlockSessionId("3") && validUnlockSessionId("c1") &&
                validUnlockSessionId("seat0-12") && validUnlockSessionId("a_b"),
            "logind session ids must be accepted");
    require(!validUnlockSessionId("") && !validUnlockSessionId("a/b") &&
                !validUnlockSessionId("a b") && !validUnlockSessionId("../x") &&
                !validUnlockSessionId(std::string(65, '1')),
            "unsafe session ids must be rejected");

    UnlockSessionIdentity identity;
    identity.bootId = bootId();
    identity.uid = testUid;
    identity.sessionId = "3";
    identity.sessionIncarnation = 100;
    std::string error;
    require(validUnlockSessionIdentity(identity, error), error);
    identity.uid = 0;
    require(!validUnlockSessionIdentity(identity, error) && !error.empty(),
            "root identity must be invalid");
    identity.uid = testUid;
    identity.sessionIncarnation = 0;
    require(!validUnlockSessionIdentity(identity, error),
            "identity without incarnation must be invalid");
}

void testDirectBinding() {
    FakeSource source;
    source.direct = UnlockSessionLookup::Found;
    source.directSession = "3";
    source.facts["3"] = graphical(testUid, 555);
    auto binding = resolve(source);
    require(binding.status == UnlockSessionBindingStatus::Bound, binding.detail);
    require(binding.identity.sessionId == "3" &&
                binding.identity.sessionIncarnation == 555 &&
                binding.identity.uid == testUid &&
                binding.identity.bootId == bootId(),
            "direct binding did not produce the session identity");

    // Wayland is an equally supported native graphical session.
    source.facts["3"] = facts(testUid, "wayland", "user", "online", false, 556);
    binding = resolve(source);
    require(binding.status == UnlockSessionBindingStatus::Bound, binding.detail);
    require(binding.identity.sessionIncarnation == 556,
            "wayland binding did not use the current incarnation");
}

void testUnsuitableDirectBindingNeverFallsBack() {
    struct Case {
        const char* label;
        UnlockSessionFacts facts;
    };
    const std::vector<Case> cases = {
        {"uid mismatch", facts(1001, "x11", "user", "active", false, 1)},
        {"tty type", facts(testUid, "tty", "user", "active", false, 1)},
        {"unspecified type", facts(testUid, "unspecified", "user", "active", false, 1)},
        {"greeter class", facts(testUid, "x11", "greeter", "active", false, 1)},
        {"lock-screen class", facts(testUid, "x11", "lock-screen", "active", false, 1)},
        {"closing state", facts(testUid, "x11", "user", "closing", false, 1)},
        {"remote session", facts(testUid, "x11", "user", "active", true, 1)},
        {"missing incarnation", facts(testUid, "x11", "user", "active", false, 0)},
    };
    for (const auto& item : cases) {
        FakeSource source;
        source.direct = UnlockSessionLookup::Found;
        source.directSession = "3";
        source.facts["3"] = item.facts;
        // A perfectly suitable other session must NOT be claimed instead.
        source.sessions = {"7"};
        source.facts["7"] = graphical(testUid, 999);
        const auto binding =
            resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
        require(binding.status == UnlockSessionBindingStatus::Unsuitable,
                std::string(item.label) + ": unsuitable direct binding was not "
                "rejected: " + binding.detail);
        require(binding.identity.sessionId.empty(),
                std::string(item.label) + ": an unsuitable binding carried a "
                "session identity");
    }
}

void testUnknownPropertiesAreUnsuitable() {
    FakeSource source;
    source.direct = UnlockSessionLookup::Found;
    source.directSession = "3";
    UnlockSessionFacts partial = graphical(testUid, 5);
    partial.remote.reset();
    source.facts["3"] = partial;
    require(resolve(source).status == UnlockSessionBindingStatus::Unsuitable,
            "unknown session locality must be unsuitable");
    partial = graphical(testUid, 5);
    partial.state.reset();
    source.facts["3"] = partial;
    require(resolve(source).status == UnlockSessionBindingStatus::Unsuitable,
            "unknown session state must be unsuitable");
}

} // namespace


namespace {

void testNoDirectBindingWithoutFallback() {
    FakeSource source;
    source.direct = UnlockSessionLookup::Absent;
    // A suitable session exists, but a direct-only route must not use it.
    source.sessions = {"3"};
    source.facts["3"] = graphical(testUid, 5);
    auto binding = resolve(source);
    require(binding.status == UnlockSessionBindingStatus::Unbound,
            "a direct-only route fell back to an enumerated session");
    require(binding.identity.sessionId.empty(),
            "an unbound result carried an identity");
    // Root never uses the fallback either, even in the unlock scope.
    binding = resolveUnlockSessionBinding(
        source, testPid, 0, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Unsuitable,
            "a root caller was accepted");
}

void testUniqueFallback() {
    FakeSource source;
    source.direct = UnlockSessionLookup::Absent;
    source.sessions = {"1", "3"};
    source.facts["1"] = facts(1001, "x11", "user", "active", false, 9);
    source.facts["3"] = graphical(testUid, 11);
    const auto binding =
        resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Bound, binding.detail);
    require(binding.identity.sessionId == "3" &&
                binding.identity.sessionIncarnation == 11,
            "the unique fallback did not select the only suitable session");
}

void testFallbackRejectsAmbiguityAndAbsence() {
    FakeSource source;
    source.direct = UnlockSessionLookup::Absent;
    // Two suitable sessions: never choose one of them.
    source.sessions = {"3", "4"};
    source.facts["3"] = graphical(testUid, 11);
    source.facts["4"] = graphical(testUid, 12);
    auto binding =
        resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Unbound,
            "an ambiguous fallback produced a binding");
    // No suitable session at all.
    source.sessions = {"5"};
    source.facts["5"] = facts(testUid, "tty", "user", "active", false, 13);
    binding = resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Unbound,
            "a non-graphical session was accepted by the fallback");
    // Empty enumeration.
    source.sessions.clear();
    binding = resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Unbound,
            "an empty user session list produced a binding");
    // A session that disappears between enumeration and property read is
    // skipped, not turned into an error.
    source.sessions = {"6"};
    source.absent.insert("6");
    binding = resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Unbound,
            "a vanished session produced a binding");
}

void testLookupAndEnumerationErrors() {
    FakeSource source;
    source.direct = UnlockSessionLookup::Error;
    source.directError = "Failed to get session: Connection refused";
    auto binding =
        resolve(source, UnlockSessionBindingScope::OwnUidUnlockFallback);
    require(binding.status == UnlockSessionBindingStatus::Error,
            "a direct lookup error was treated as absence");

    // A direct session that disappears between lookup and property read is an
    // error, not an absence that could fall back.
    FakeSource vanished;
    vanished.direct = UnlockSessionLookup::Found;
    vanished.directSession = "3";
    vanished.sessions = {"7"};
    vanished.facts["7"] = graphical(testUid, 21);
    require(resolve(vanished, UnlockSessionBindingScope::OwnUidUnlockFallback)
                    .status == UnlockSessionBindingStatus::Error,
            "a vanished direct session fell back to another session");

    // Property errors of the direct session.
    FakeSource broken;
    broken.direct = UnlockSessionLookup::Found;
    broken.directSession = "3";
    broken.failures.insert("3");
    require(resolve(broken).status == UnlockSessionBindingStatus::Error,
            "a property error produced a binding");

    // Enumeration error.
    FakeSource unlisted;
    unlisted.direct = UnlockSessionLookup::Absent;
    unlisted.listing = UnlockSessionLookup::Error;
    unlisted.listingError = "Failed to list sessions: Input/output error";
    require(resolve(unlisted, UnlockSessionBindingScope::OwnUidUnlockFallback)
                    .status == UnlockSessionBindingStatus::Error,
            "an enumeration error produced a binding");

    // Property error of one enumerated candidate fails the whole binding.
    FakeSource partial;
    partial.direct = UnlockSessionLookup::Absent;
    partial.sessions = {"3", "4"};
    partial.facts["3"] = graphical(testUid, 31);
    partial.failures.insert("4");
    require(resolve(partial, UnlockSessionBindingScope::OwnUidUnlockFallback)
                    .status == UnlockSessionBindingStatus::Error,
            "a property error of a candidate was ignored");

    // Oversized enumeration is an error, not a truncated list.
    FakeSource oversized;
    oversized.direct = UnlockSessionLookup::Absent;
    for (std::size_t index = 0; index <= unlockSessionEnumerationMax; ++index)
        oversized.sessions.push_back("s" + std::to_string(index));
    require(resolve(oversized, UnlockSessionBindingScope::OwnUidUnlockFallback)
                    .status == UnlockSessionBindingStatus::Error,
            "an oversized enumeration was accepted");
}

} // namespace

namespace {

UnlockSessionIdentity establishedIdentity() {
    UnlockSessionIdentity identity;
    identity.bootId = bootId();
    identity.uid = testUid;
    identity.sessionId = "3";
    identity.sessionIncarnation = 555;
    return identity;
}

void testRevalidation() {
    const auto expected = establishedIdentity();

    FakeSource live;
    live.facts["3"] = graphical(testUid, 555);
    auto binding = revalidateUnlockSessionBinding(live, expected);
    require(binding.status == UnlockSessionBindingStatus::Bound, binding.detail);
    require(binding.identity.sessionId == "3" &&
                binding.identity.sessionIncarnation == 555,
            "revalidation changed the established identity");

    // Session ended.
    FakeSource ended;
    ended.absent.insert("3");
    require(revalidateUnlockSessionBinding(ended, expected).status ==
                UnlockSessionBindingStatus::Unbound,
            "a finished session revalidated as bound");

    // Session recreated with a new incarnation.
    FakeSource recreated;
    recreated.facts["3"] = graphical(testUid, 556);
    require(revalidateUnlockSessionBinding(recreated, expected).status ==
                UnlockSessionBindingStatus::Unbound,
            "a recreated session revalidated as bound");

    // Session's user changed.
    FakeSource foreign;
    foreign.facts["3"] = graphical(2000, 555);
    require(revalidateUnlockSessionBinding(foreign, expected).status ==
                UnlockSessionBindingStatus::Unbound,
            "a session of another user revalidated as bound");

    // Session is closing.
    FakeSource closing;
    closing.facts["3"] = facts(testUid, "x11", "user", "closing", false, 555);
    require(revalidateUnlockSessionBinding(closing, expected).status ==
                UnlockSessionBindingStatus::Unsuitable,
            "a closing session revalidated as bound");

    // Property read failure is an error, not an absence.
    FakeSource broken;
    broken.failures.insert("3");
    require(revalidateUnlockSessionBinding(broken, expected).status ==
                UnlockSessionBindingStatus::Error,
            "a property failure revalidated as bound");

    // Another boot: runtime trust never survives a reboot.
    auto otherBoot = expected;
    otherBoot.bootId = "00000000-0000-0000-0000-000000000000";
    require(revalidateUnlockSessionBinding(live, otherBoot).status ==
                UnlockSessionBindingStatus::Unbound,
            "a session identity of another boot revalidated");

    // Revalidation never searches for a replacement session.
    FakeSource replacement;
    replacement.sessions = {"9"};
    replacement.facts["9"] = graphical(testUid, 999);
    require(revalidateUnlockSessionBinding(replacement, expected).status ==
                UnlockSessionBindingStatus::Unbound,
            "revalidation found a replacement session");

    // Invalid stored identity cannot be revalidated at all.
    auto invalid = expected;
    invalid.sessionIncarnation = 0;
    require(revalidateUnlockSessionBinding(live, invalid).status ==
                UnlockSessionBindingStatus::Error,
            "an invalid identity revalidated");
}

} // namespace

int main() {
    try {
        testIdentityValidation();
        testDirectBinding();
        testUnsuitableDirectBindingNeverFallsBack();
        testUnknownPropertiesAreUnsuitable();
        testNoDirectBindingWithoutFallback();
        testUniqueFallback();
        testFallbackRejectsAmbiguityAndAbsence();
        testLookupAndEnumerationErrors();
        testRevalidation();
    } catch (const std::exception& failure) {
        std::cerr << "PamUnlockSessionBindingTests failed: " << failure.what()
                  << '\n';
        return 1;
    }
    std::cout << "PamUnlockSessionBindingTests passed\n";
    return 0;
}
