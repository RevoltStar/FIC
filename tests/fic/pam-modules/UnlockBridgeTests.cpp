#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
// Privileged unlock bridge: strict duplex framing, mode selection before any
// prompt, transaction context and trust completion.
//
// Everything here is exercised through the same production components the SUID
// helper uses. Logind facts are injected through UnlockSessionSource and the
// applied/trust stores are disposable fixtures, so the rules are proven without
// a live logind, root privileges or a real unlock.
#include "pam-modules/UnlockBridgeMode.h"
#include "pam-modules/UnlockBridgeProtocol.h"
#include "pam-modules/UnlockBridgeTransport.h"
#include "pam-modules/UnlockStageGuard.h"
#include <sys/socket.h>

#include <cstring>
#include <algorithm>
#include <utility>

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
    unsigned directCalls = 0;
    bool changeDirectAfterFirstCall = false;
    std::map<std::string, UnlockSessionFacts> facts;

    UnlockSessionLookup sessionForProcess(pid_t, std::string& sessionId,
                                          std::string& error) override {
        sessionId = directSession;
        error = directError;
        ++directCalls;
        return changeDirectAfterFirstCall && directCalls > 1 ? UnlockSessionLookup::Absent : direct;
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
        pam.otpEnvelopeDirectory = pam.unlockEnvelopes;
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
        write(pam.pamServices, "common-auth",
              "auth required pam_unix.so\nauth substack fic-empty-password\n");
        write(pam.pamServices, "fic-empty-password", "auth optional pam_deny.so\n");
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
    // Every control frame has one canonical text and round-trips exactly.
    const std::pair<BridgeControl, const char*> frames[] = {
        {BridgeControl::ModeQuery, "v2 mode"},
        {BridgeControl::ModePassword, "v2 mode password"},
        {BridgeControl::ModeFull, "v2 mode full"},
        {BridgeControl::StyleSingle, "v2 style single"},
        {BridgeControl::StyleInteractive, "v2 style interactive"},
        {BridgeControl::PromptPassword, "v2 prompt password"},
        {BridgeControl::PromptOtp, "v2 prompt otp"},
        {BridgeControl::ResultOk, "v2 result ok"},
        {BridgeControl::ResultFail, "v2 result fail"},
    };
    for (const auto& entry : frames) {
        require(formatBridgeControl(entry.first) == entry.second,
                std::string("non-canonical frame for ") + entry.second);
        BridgeControl parsed = BridgeControl::ModeQuery;
        require(parseBridgeControl(entry.second, parsed) && parsed == entry.first,
                std::string("frame does not parse: ") + entry.second);
        require(entry.second[std::strlen(entry.second) - 1] != '\n',
                "framing must not carry the terminator");
    }
    for (const char* rejected :
         {"", "v2", "v2 mode ", "v2 mode beta", "123456", "v2 otp 123456",
          "V2 mode", "v2 result maybe", "v2 prompt echo"}) {
        BridgeControl parsed = BridgeControl::ModeQuery;
        require(!parseBridgeControl(rejected, parsed),
                std::string("an unknown frame was accepted: ") + rejected);
    }
    require(formatBridgeControl(BridgeControl::ModeQuery).size() <= maxControlFrameBytes,
            "a control frame exceeds the bound");

    // A user answer is bounded and never carries a delimiter or NUL.
    require(validBridgeAnswer("x") && validBridgeAnswer(std::string(512, 'a')),
            "a bounded answer must be accepted");
    for (const std::string rejected :
         {std::string(), std::string(513, 'a'), std::string("a\nb"),
          std::string("a\rb"), std::string("a\0b", 3)}) {
        require(!validBridgeAnswer(rejected), "an invalid answer was accepted");
    }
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

void testOptionalRoutesAndBinding(const std::filesystem::path &base) {
    Fixture fixture(base, "optional-routes");
    const auto both = fixture.digest();
    std::filesystem::remove(fixture.pam.pamServices / "kde");
    const auto xfceOnly = fixture.digest();
    require(xfceOnly != both, "removing KDE did not invalidate digest");
    std::filesystem::remove(fixture.pam.pamServices / "xfce4-screensaver");
    const auto neither = fixture.digest();
    require(neither != xfceOnly, "removing XFCE did not invalidate digest");
    Fixture::write(fixture.pam.pamServices, "kde",
                   "auth required pam_fic_unlock_totp.so transaction forward_pass\n");
    require(fixture.digest() != neither, "KDE-only not reflected in digest");
    FakeSource source;
    source.direct = UnlockSessionLookup::Absent;
    fixture.apply(80, 0);
    auto mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation, fixture.grace,
                                        fixture.pam, fixture.graph);
    require(mode.transaction.authenticationGraphProven && !mode.transaction.sessionBound,
            "unbound full proof");
    auto trust = publishUnlockBridgeTrust(mode.transaction, source, fixture.activation,
                                          fixture.grace, fixture.pam, fixture.graph);
    require(trust.fatal, "missing receipt without binding accepted");
    mode.transaction.otpReceipt = true;
    trust = publishUnlockBridgeTrust(mode.transaction, source, fixture.activation, fixture.grace,
                                     fixture.pam, fixture.graph);
    require(!trust.fatal && !trust.written,
            "proven full without session must succeed without trust");
    source.facts["7"] = desktopFacts(testUid, 900);
    mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation, fixture.grace,
                                   fixture.pam, fixture.graph);
    require(mode.transaction.fallbackBinding && mode.transaction.sessionBound,
            "fallback not recorded");
    // Provenance must come from the SAME lookup as the resolved binding.
    FakeSource racing;
    racing.facts["7"] = desktopFacts(testUid, 900);
    racing.changeDirectAfterFirstCall = true;
    auto directMode = resolveUnlockBridgeMode(testUid, 1000, racing, fixture.activation,
                                              fixture.grace, fixture.pam, fixture.graph);
    require(racing.directCalls == 1 && directMode.transaction.sessionBound &&
                !directMode.transaction.fallbackBinding,
            "mode selection sampled direct binding twice");
    directMode.transaction.otpReceipt = true;
    const auto raced = publishUnlockBridgeTrust(directMode.transaction, racing, fixture.activation,
                                                fixture.grace, fixture.pam, fixture.graph);
    require(raced.fatal && !raced.written,
            "changed direct binding was silently replaced by uniqueness fallback");
    mode.transaction.otpReceipt = true;
    source.facts["8"] = desktopFacts(testUid, 901);
    trust = publishUnlockBridgeTrust(mode.transaction, source, fixture.activation, fixture.grace,
                                     fixture.pam, fixture.graph);
    require(trust.fatal && !trust.written, "new session during fallback full attempt accepted");
    source.facts.erase("8");
    // Losing optional storage must not turn proven credentials into bad auth.
    std::filesystem::remove_all(fixture.grace.directory);
    {
        std::ofstream blocked(fixture.grace.directory);
        blocked << "not a directory";
    }
    trust = publishUnlockBridgeTrust(mode.transaction, source, fixture.activation, fixture.grace,
                                     fixture.pam, fixture.graph);
    require(!trust.fatal && !trust.written, "optional store failure became authentication failure");
}

// Level B composition: production transport AND production trust completion.
// PAM credentials/receipt are dependency fixtures here, never a native-PAM claim.
void testCompletionLease(const std::filesystem::path& base) {
    Fixture fixture(base,"completion-lease");
    FakeSource source;source.facts["7"]=desktopFacts(testUid,900);
    fixture.apply(99,0);
    auto mode=resolveUnlockBridgeMode(testUid,1000,source,fixture.activation,fixture.grace,fixture.pam,fixture.graph);
    mode.transaction.otpReceipt=true;
    std::string error;
    {
        MfaActivationContextLease publisher(fixture.activation,true,error);require(publisher.held(),error);
        auto trust=publishUnlockBridgeTrust(mode.transaction,source,fixture.activation,fixture.grace,fixture.pam,fixture.graph);
        require(!trust.fatal&&!trust.written,"optional busy lease rejected correct FULL");
        mode.transaction.otpReceipt=false;
        trust=publishUnlockBridgeTrust(mode.transaction,source,fixture.activation,fixture.grace,fixture.pam,fixture.graph);
        require(trust.fatal&&!trust.written,"busy lease excused missing mandatory receipt");
        mode.transaction.otpReceipt=true;
        Fixture::write(fixture.pam.pamServices,"common-auth","auth required pam_deny.so\n");
        trust=publishUnlockBridgeTrust(mode.transaction,source,fixture.activation,fixture.grace,fixture.pam,fixture.graph);
        require(trust.fatal&&!trust.written,"busy lease excused mandatory graph drift");
    }
    fixture.apply(99,-1);
    auto password=resolveUnlockBridgeMode(testUid,1000,source,fixture.activation,fixture.grace,fixture.pam,fixture.graph);
    require(password.mode==UnlockAuthenticationMode::PasswordOnly,"lease PASSWORD fixture");
    MfaActivationContextLease publisher(fixture.activation,true,error);require(publisher.held(),error);
    require(!completePasswordOnlyAttempt(password.transaction,testUid,1000,source,fixture.activation,
        fixture.grace,fixture.pam,fixture.graph).consistent,"PASSWORD crossed busy publisher");
}

void testStandaloneEmptyPasswordGraphDigest(const std::filesystem::path& base) {
    Fixture fixture(base, "standalone-empty-slot");
    Fixture::write(fixture.pam.pamServices, "common-auth",
                   "auth required pam_unix.so nullok\nauth substack fic-empty-password\n");
    Fixture::write(fixture.pam.pamServices, "sddm", "@include common-auth\n");
    Fixture::write(fixture.pam.pamServices, emptyPasswordSlot, emptyPasswordNeutral);
    const auto neutral = fixture.digest();
    const auto active = std::string(emptyPasswordActivePrefix) + "42\n" + emptyPasswordGuardRules;
    Fixture::write(fixture.pam.pamServices, emptyPasswordSlot, active);
    require(fixture.digest() == neutral, "standalone guard changed the effective MFA digest");
    Fixture::write(fixture.pam.pamServices, emptyPasswordSlot, active + "# foreign\n");
    require(fixture.digest() != neutral, "changed standalone slot escaped the MFA digest");
}

void testRootSessionClosure(const std::filesystem::path &base) {
  Fixture fixture(base, "root-session-closure");
  const auto absent = fixture.digest();
  Fixture::write(fixture.pam.pamServices, "gdm-password",
                 "# FIC unlock system=101\nauth required "
                 "pam_fic_mfa_session.so role=begin\n"
                 "@include common-auth\nauth required pam_fic_mfa_session.so "
                 "role=auth-tail\n"
                 "@include common-session\nsession optional "
                 "pam_fic_mfa_session.so role=session\n");
  Fixture::write(fixture.pam.pamServices, "common-session",
                 "session optional pam_systemd.so\n");
  const auto installed = fixture.digest();
  require(installed != absent, "root service installation not fingerprinted");
  MfaAuthGraphSnapshot snapshot;
  std::string error;
  require(readMfaAuthGraphSnapshot(fixture.pam, snapshot, error, fixture.graph),
          "root closure read: " + error);
  require(std::find(snapshot.transactionServices.begin(),
                    snapshot.transactionServices.end(),
                    "gdm-password") != snapshot.transactionServices.end(),
          "root role not approved");
  Fixture::write(fixture.pam.pamServices, "common-session",
                 "session optional pam_systemd.so debug\n");
  require(fixture.digest() != installed,
          "session dependency drift not fingerprinted");
  std::filesystem::remove(fixture.pam.pamServices / "common-session");
  require(
      !readMfaAuthGraphSnapshot(fixture.pam, snapshot, error, fixture.graph),
      "missing root session dependency accepted");
}

void testDirectOnlyRootMode(const std::filesystem::path &base) {
    Fixture fixture(base, "direct-only-root");
    fixture.apply(105, -1);
    FakeSource source;
    source.direct = UnlockSessionLookup::Absent;
    source.facts["7"] = desktopFacts(testUid, 990);
    const auto initial = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
        fixture.grace, fixture.pam, fixture.graph, UnlockSessionBindingScope::DirectOnly);
    require(initial.mode == UnlockAuthenticationMode::FullMfa &&
                !initial.transaction.sessionBound &&
                initial.transaction.bindingStatus == UnlockSessionBindingStatus::Unbound,
            "root initial login used UID-only fallback");
    source.direct = UnlockSessionLookup::Found;
    const auto reauth = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
        fixture.grace, fixture.pam, fixture.graph, UnlockSessionBindingScope::DirectOnly);
    require(reauth.mode == UnlockAuthenticationMode::PasswordOnly &&
                reauth.transaction.bindingScope == UnlockSessionBindingScope::DirectOnly,
            "direct reauth did not preserve its binding scope");
    source.direct = UnlockSessionLookup::Absent;
    const auto completion = completePasswordOnlyAttempt(reauth.transaction, testUid, 1000,
        source, fixture.activation, fixture.grace, fixture.pam, fixture.graph);
    require(!completion.consistent, "root reauth completion accepted UID-only fallback");
}

void testProcessCompletion(const std::filesystem::path &base) {
    for (int scenario = 0; scenario < 4; ++scenario) {
        Fixture fixture(base, "process-completion-" + std::to_string(scenario));
        fixture.apply(90 + scenario, 0);
        FakeSource source;
        source.facts["7"] = desktopFacts(testUid, 900);
        auto mode = resolveUnlockBridgeMode(testUid, 1000, source, fixture.activation,
                                            fixture.grace, fixture.pam, fixture.graph);
        int pair[2];
        require(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "completion socketpair");
        const pid_t child = fork();
        require(child >= 0, "completion fork");
        if (child == 0) {
            close(pair[0]);
            UnlockBridgeChannel channel(pair[1], pair[1]);
            if (!channel.expect(BridgeControl::ModeQuery))
                _exit(1);
            const bool sent = runUnlockBridgeServer(channel, false, [&](bool single) {
                std::string answer;
                if (single || !channel.control(BridgeControl::PromptPassword) ||
                    !channel.read(answer, maxAnswerBytes) ||
                    !channel.control(BridgeControl::PromptOtp) ||
                    !channel.read(answer, maxAnswerBytes))
                    return BridgeControl::ResultFail;
                mode.transaction.otpReceipt = scenario != 1;
                if (scenario == 2)
                    source.facts.clear();
                if (scenario == 3) {
                    std::filesystem::remove_all(fixture.grace.directory);
                    std::ofstream blocked(fixture.grace.directory);
                    blocked << "unavailable";
                }
                const auto trust =
                    publishUnlockBridgeTrust(mode.transaction, source, fixture.activation,
                                             fixture.grace, fixture.pam, fixture.graph);
                return trust.fatal ? BridgeControl::ResultFail : BridgeControl::ResultOk;
            });
            close(pair[1]);
            _exit(sent ? 0 : 1);
        }
        close(pair[1]);
        UnlockBridgeChannel channel(pair[0], pair[0]);
        const bool protocol =
            runUnlockBridgeClient(channel, false, [](BridgeControl prompt, std::string &answer) {
                answer = prompt == BridgeControl::PromptOtp ? "654321" : "fixture-password";
                return true;
            });
        close(pair[0]);
        const bool success = finishUnlockBridgeChild(child, protocol);
        require(success == (scenario == 0 || scenario == 3),
                "production process completion result mismatch");
    }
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
        testCompletionLease(base);
        testRootSessionClosure(base);
        testStandaloneEmptyPasswordGraphDigest(base);
        testDirectOnlyRootMode(base);
        testContextRecheckAndTrust(base);
        testStageMarkerRequiresHelperProcess();
        testPasswordOnlyCompletion(base);
        testOptionalRoutesAndBinding(base);
        if (std::getenv("FIC_TEST_PROCESS_COMPLETION"))
            testProcessCompletion(base);
    } catch (const std::exception& failure) {
        std::cerr << "UnlockBridgeTests failed: " << failure.what() << '\n';
        std::filesystem::remove_all(base);
        return 1;
    }
    std::filesystem::remove_all(base);
    std::cout << "UnlockBridgeTests passed\n";
    return 0;
}
