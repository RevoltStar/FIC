#include "SystemLoginTopology.h"
#include "PreflightReason.h"
#include "modules/identity_access/pam/PamNopasswdloginPackageProof.h"
#include "modules/identity_access/pam/PamNopasswdloginTransaction.h"
#include "modules/identity_access/pam/PamNopasswdloginFragment.h"
#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "modules/identity_access/pam/PamManagedFaillockSlots.h"
#include "modules/identity_access/pam/PamManagedPasswordSlots.h"
#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamCapabilityVerifier.h"
#include "../../../platform/SddmTestProfiles.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>

#include <unistd.h>

namespace fs = std::filesystem;

using fic::identity::pam::PamConfiguration;
using fic::identity::pam::PamControlFlowAnalysis;
using fic::identity::pam::PamControlFlowAnalyzer;
using fic::identity::pam::PamEffectiveStack;
using fic::identity::pam::PamFlowViolation;
using fic::identity::pam::PamFlowViolationKind;

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void writeFile(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    require(output.is_open(), "could not write " + path.string());
    output << content;
}

fic::platform::PamPlatformConfig makePlatform(const fs::path& root) {
    fic::platform::PamPlatformConfig platform;
    platform.configDirectories = {root / "pam.d"};
    platform.moduleDirectories = {root / "security"};
    platform.scopes = {
        {fic::platform::PamScope::EffectiveAuthenticationStack, {"login"}},
        {fic::platform::PamScope::EffectivePasswordStack, {"passwd"}}};
    platform.capabilities = {
        {fic::platform::PamCapability::AuthenticationLockout,
         fic::platform::PamProviderKind::PamFaillock,
         fic::platform::PamScope::EffectiveAuthenticationStack,
         root / "security/faillock.conf",
         fic::platform::PamTopologyStrategyKind::StaticVerifyOnly}};
    return platform;
}

fic::platform::PamPlatformConfig makeSddmPlatform(const fs::path& root) {
    auto platform = makePlatform(root);
    platform.scopes.front().services = {"sddm"};
    platform.trustedAuthenticationExclusions = {
        {"sddm", "pam_succeed_if.so",
         fic::platform::PamTrustedAuthenticationExclusionReason::
             ExplicitSubjectExclusion,
         "root", "required", {"user", "!=", "root", "quiet_success"},
         root / "pam.d/sddm", "common-auth", "requisite"}};
    return platform;
}

PamControlFlowAnalysis analyzeService(
    const fic::platform::PamPlatformConfig& platform,
    const std::string& service) {
    PamConfiguration configuration(platform);
    PamControlFlowAnalysis analysis;
    std::string error;
    require(PamControlFlowAnalyzer::analyze(
                configuration, platform, service,
                fic::platform::PamCapability::AuthenticationLockout,
                fic::platform::PamProviderKind::PamFaillock, analysis, error),
            error);
    return analysis;
}

std::optional<fic::platform::PamFaillockStrategy> detectStrategy(
    const fic::platform::PamPlatformConfig& platform,
    const std::string& service,
    std::string& error) {
    PamConfiguration configuration(platform);
    PamEffectiveStack stack;
    if (!configuration.buildEffectiveStack(
            service, fic::identity::pam::PamManagementGroup::Auth, stack,
            error)) {
        return std::nullopt;
    }
    return fic::identity::pam::detectPamFaillockStrategy(stack, error);
}

bool hasViolation(const PamControlFlowAnalysis& analysis,
                  PamFlowViolationKind kind) {
    return std::any_of(analysis.violations.begin(), analysis.violations.end(),
                       [kind](const PamFlowViolation& violation) {
                           return violation.kind == kind;
                       });
}

const std::string kDebianRequisite =
    "#%PAM-1.0\n"
    "auth requisite pam_faillock.so preauth\n"
    "auth [success=2 default=ignore] pam_unix.so nullok\n"
    "auth [default=die] pam_faillock.so authfail\n"
    "auth requisite pam_deny.so\n"
    "auth required pam_permit.so\n"
    "auth optional pam_cap.so\n";

const std::string kDebianRequired =
    "#%PAM-1.0\n"
    "auth required pam_faillock.so preauth\n"
    "auth [success=2 default=ignore] pam_unix.so nullok\n"
    "auth [default=die] pam_faillock.so authfail\n"
    "auth requisite pam_deny.so\n"
    "auth required pam_permit.so\n"
    "auth optional pam_cap.so\n";

const std::string kDebianAuthsucc =
    "#%PAM-1.0\n"
    "auth [success=2 default=ignore] pam_unix.so nullok\n"
    "auth [default=die] pam_faillock.so authfail\n"
    "auth requisite pam_deny.so\n"
    "auth required pam_permit.so\n"
    "auth required pam_faillock.so authsucc\n"
    "auth optional pam_cap.so\n";

const std::string kDebianRequisiteAccount =
    "account required pam_faillock.so\n"
    "account required pam_unix.so\n";

// PAM services on Debian/Ubuntu include the generated common-* files; the
// analyzer proves both the auth and the account stacks of the service.
void writeLoginWrapper(const fs::path& root) {
    writeFile(root / "pam.d/login",
              "auth include common-auth\n"
              "account include common-account\n");
}

void writeDebianFixture(const fs::path& root,
                        const std::string& authContent,
                        bool withAccountEnforcement) {
    writeLoginWrapper(root);
    writeFile(root / "pam.d/common-auth", authContent);
    writeFile(root / "pam.d/common-account",
              withAccountEnforcement ? kDebianRequisiteAccount
                                     : "account required pam_unix.so\n");
}

void testDetectPamFaillockStrategy(const fs::path& root) {
    std::string error;

    writeDebianFixture(root, kDebianRequisite, true);
    auto platform = makePlatform(root);
    auto strategy = detectStrategy(platform, "common-auth", error);
    require(strategy ==
                fic::platform::PamFaillockStrategy::PreauthRequisite,
            error);

    writeDebianFixture(root, kDebianRequired, true);
    strategy = detectStrategy(platform, "common-auth", error);
    require(strategy ==
                fic::platform::PamFaillockStrategy::PreauthRequired,
            error);

    writeDebianFixture(root, kDebianAuthsucc, false);
    strategy = detectStrategy(platform, "common-auth", error);
    require(strategy == fic::platform::PamFaillockStrategy::Authsucc,
            error);

    // Ambiguous: preauth and authsucc combined must fail closed.
    writeDebianFixture(root,
                       "auth requisite pam_faillock.so preauth\n"
                       "auth [default=die] pam_faillock.so authfail\n"
                       "auth required pam_faillock.so authsucc\n",
                       true);
    strategy = detectStrategy(platform, "common-auth", error);
    require(!strategy.has_value() && !error.empty(),
            "combined preauth and authsucc topology was not rejected");

    // Duplicated preauth rules must fail closed.
    writeDebianFixture(root,
                       "auth requisite pam_faillock.so preauth\n"
                       "auth required pam_faillock.so preauth\n"
                       "auth [default=die] pam_faillock.so authfail\n",
                       true);
    strategy = detectStrategy(platform, "common-auth", error);
    require(!strategy.has_value(),
            "duplicated preauth rules were not rejected");

    // Unsupported preauth control must fail closed.
    writeDebianFixture(root,
                       "auth [default=1] pam_faillock.so preauth\n"
                       "auth [default=die] pam_faillock.so authfail\n",
                       true);
    strategy = detectStrategy(platform, "common-auth", error);
    require(!strategy.has_value(),
            "unsupported preauth control was not rejected");

    // A topology without authfail accounting must fail closed.
    writeDebianFixture(root,
                       "auth requisite pam_faillock.so preauth\n",
                       true);
    strategy = detectStrategy(platform, "common-auth", error);
    require(!strategy.has_value(),
            "topology without authfail was not rejected");

    // No faillock at all must fail closed.
    writeDebianFixture(root, "auth required pam_unix.so nullok\n", false);
    strategy = detectStrategy(platform, "common-auth", error);
    require(!strategy.has_value(),
            "topology without pam_faillock was not rejected");
}

// The stacks pam-auth-update actually generates on Debian/Ubuntu for each
// strategy must be proven effective, including locked-user paths:
// preauth_requisite denies before the credential backend, preauth_required
// defers the denial to the account phase, and authsucc denies a locked user
// after the credential provider succeeded.
void testDebianGeneratedTopologiesAreEffective(const fs::path& root) {
    writeDebianFixture(root, kDebianRequisite, true);
    auto platform = makePlatform(root);
    auto analysis = analyzeService(platform, "login");
    require(analysis.effective,
            "Debian preauth_requisite stack was not proven effective: " +
                (analysis.violations.empty()
                    ? std::string()
                    : analysis.violations.front().message));

    writeDebianFixture(root, kDebianRequired, true);
    analysis = analyzeService(platform, "login");
    require(analysis.effective,
            "Debian preauth_required stack was not proven effective: " +
                (analysis.violations.empty()
                    ? std::string()
                    : analysis.violations.front().message));

    writeDebianFixture(root, kDebianAuthsucc, false);
    analysis = analyzeService(platform, "login");
    require(analysis.effective,
            "Debian authsucc stack was not proven effective: " +
                (analysis.violations.empty()
                    ? std::string()
                    : analysis.violations.front().message));
}

void testRecoverableFailureAccounting(const fs::path& root) {
    // provider FAILURE -> authfail -> provider SUCCESS -> overall SUCCESS:
    // a recoverable failure was already accounted.
    writeLoginWrapper(root);
    writeDebianFixture(root,
                       "auth [success=3 default=ignore] pam_unix.so nullok\n"
                       "auth [success=ok default=ignore] pam_faillock.so authfail\n"
                       "auth sufficient pam_sss.so use_first_pass\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth required pam_faillock.so authsucc\n",
                       false);
    auto platform = makePlatform(root);
    auto analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::RecoverableFailureAccounting),
            "recoverable failure accounting through a numeric-jump provider "
            "was not detected");

    // The same recovery reached through an included file.
    writeLoginWrapper(root);
    writeFile(root / "pam.d/common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [success=ok default=ignore] pam_faillock.so authfail\n"
              "auth include common-auth-extras\n"
              "auth requisite pam_deny.so\n"
              "auth required pam_permit.so\n"
              "auth required pam_faillock.so authsucc\n");
    writeFile(root / "pam.d/common-auth-extras",
              "auth sufficient pam_sss.so use_first_pass\n");
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::RecoverableFailureAccounting),
            "recoverable failure accounting through an include was not "
            "detected");
}

void testPrematureSuccessAccounting(const fs::path& root) {
    // provider SUCCESS -> authsucc SUCCESS -> later gate FAILURE -> overall
    // FAILURE: success accounting (tally reset) happened prematurely.
    writeDebianFixture(root,
                       "auth [success=2 default=ignore] pam_unix.so nullok\n"
                       "auth [default=bad] pam_faillock.so authfail\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth required pam_faillock.so authsucc\n"
                       "auth required pam_access.so\n",
                       false);
    auto platform = makePlatform(root);
    auto analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::PrematureSuccessAccounting),
            "premature authsucc success accounting was not detected");

    // Same shape behind a substack boundary.
    writeFile(root / "pam.d/common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [default=bad] pam_faillock.so authfail\n"
              "auth requisite pam_deny.so\n"
              "auth required pam_permit.so\n"
              "auth required pam_faillock.so authsucc\n"
              "auth substack common-auth-gate\n");
    writeFile(root / "pam.d/common-auth-gate",
              "auth required pam_access.so\n");
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::PrematureSuccessAccounting),
            "premature authsucc accounting behind a substack was not "
            "detected");
}

void testAltSshAuthsuccBeforeOuterNologinIsPremature(const fs::path& root) {
    // ALT's sshd stack obtains the password before entering the native
    // use_first_pass substack. An authsucc call inside system-auth therefore
    // clears the tally before control returns to the outer pam_nologin gate.
    writeFile(root / "pam.d/sshd",
              "#%PAM-1.0\n"
              "auth required pam_userpass.so\n"
              "auth include common-login-use_first_pass\n");
    writeFile(root / "pam.d/common-login-use_first_pass",
              "#%PAM-1.0\n"
              "auth substack system-auth-use_first_pass\n"
              "auth required pam_nologin.so\n");
    writeFile(root / "pam.d/system-auth-use_first_pass",
              "#%PAM-1.0\n"
              "auth include system-auth-use_first_pass-local-only\n");
    writeFile(root / "pam.d/system-auth-use_first_pass-local-only",
              "#%PAM-1.0\n"
              "auth [success=1 default=bad] pam_tcb.so shadow fork nullok "
              "use_first_pass\n"
              "auth [default=die] pam_faillock.so authfail\n"
              "auth [success=ok default=bad] pam_faillock.so authsucc\n");

    auto platform = makePlatform(root);
    platform.scopes.front().services = {"sshd"};
    const auto analysis = analyzeService(platform, "sshd");
    require(hasViolation(analysis,
                         PamFlowViolationKind::PrematureSuccessAccounting),
            "ALT sshd authsucc topology was accepted even though outer "
            "pam_nologin can fail after the tally reset");
}

void writeAltSssRouter(const fs::path& root, bool withLocalFaillock,
                       const std::string& faillockArgs = {}) {
    writeFile(root / "pam.d/system-auth",
              "auth include system-check-localuser\n"
              "auth substack system-auth-local-only\n"
              "auth [default=1] pam_permit.so\n"
              "auth substack system-auth-sss-only\n"
              "auth substack system-auth-common\n"
              "account include system-check-localuser\n"
              "account substack system-auth-local-only\n"
              "account [default=1] pam_permit.so\n"
              "account substack system-auth-sss-only\n"
              "account substack system-auth-common\n");
    writeFile(root / "pam.d/system-check-localuser",
              "auth [success=1 perm_denied=ignore default=die] "
              "pam_localuser.so\n"
              "auth [success=2 auth_err=ignore default=bad] "
              "pam_succeed_if.so uid >= 65536 quiet\n"
              "account [success=1 perm_denied=ignore default=die] "
              "pam_localuser.so\n"
              "account [success=2 auth_err=ignore default=bad] "
              "pam_succeed_if.so uid >= 65536 quiet\n");
    writeFile(root / "pam.d/system-auth-local-only",
              withLocalFaillock
                  ? "auth required pam_faillock.so preauth" + faillockArgs + "\n"
                    "auth [success=1 default=bad] pam_tcb.so shadow fork "
                    "nullok\n"
                    "auth [default=die] pam_faillock.so authfail" + faillockArgs + "\n"
                    "account required pam_faillock.so" + faillockArgs + "\n"
                    "account required pam_tcb.so shadow fork\n"
                  : "auth required pam_tcb.so shadow fork nullok\n"
                    "account required pam_tcb.so shadow fork\n");
    writeFile(root / "pam.d/system-auth-sss-only",
              "auth required pam_sss.so forward_pass\n"
              "account required pam_sss.so\n");
    writeFile(root / "pam.d/system-auth-common", "# empty\n");
}

void testAltLocalOnlyFaillockAcrossSssRouter(const fs::path& root) {
    auto platform = makePlatform(root);
    platform.scopes.front().services = {"system-auth"};
    platform.capabilities.front().topology =
        fic::platform::PamTopologyStrategyKind::AltTcbManaged;
    platform.capabilities.front().subjectScope =
        fic::platform::PamIdentitySubjectScope::LocalUsersOnly;

    writeAltSssRouter(root, true);
    auto analysis = analyzeService(platform, "system-auth");
    require(analysis.effective,
            "ALT SSS router required local pam_faillock on the remote "
            "pam_sss branch");

    writeAltSssRouter(root, false);
    analysis = analyzeService(platform, "system-auth");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "ALT SSS router accepted a local branch without pam_faillock");
}

void testUntrustedLocalUserSource(const fs::path& root) {
    using namespace fic::identity::pam;
    using namespace fic::platform;
    auto platform = makePlatform(root);
    platform.scopes.front().services = {"system-auth"};
    platform.capabilities.front().topology = PamTopologyStrategyKind::AltTcbManaged;
    platform.capabilities.front().subjectScope = PamIdentitySubjectScope::LocalUsersOnly;
    const auto& capability = platform.capabilities.front();
    writeAltSssRouter(root, true, " conf=" + capability.configPath.string());
    writeFile(root / "security/pam_faillock.so", "fixture");
    fs::permissions(root / "security/pam_faillock.so",
                    fs::perms::owner_read | fs::perms::owner_exec);
    writeFile(capability.configPath, "deny=3\n");
    const auto verify = [&](bool expected) {
        PamConfiguration configuration(platform);
        PamCapabilityVerification proof;
        const bool ok = PamCapabilityVerifier::verify(
            configuration, platform, {"system-auth"}, capability.capability,
            capability.provider, proof);
        require(ok == expected, "full lockout verification unexpectedly returned " +
                std::to_string(ok) + ": " + proof.detail);
    };
    require(analyzeService(platform, "system-auth").effective,
            "canonical auth and account classifiers must prove local-only lockout");
    verify(true);

    const auto writeClassifier = [&](const std::string& auth,
                                     const std::string& account) {
        writeFile(root / "pam.d/system-check-localuser",
                  "auth [success=1 perm_denied=ignore default=die] pam_localuser.so" +
                  auth + "\n"
                  "auth [success=2 auth_err=ignore default=bad] "
                  "pam_succeed_if.so uid >= 65536 quiet\n"
                  "account [success=1 perm_denied=ignore default=die] pam_localuser.so" +
                  account + "\n"
                  "account [success=2 auth_err=ignore default=bad] "
                  "pam_succeed_if.so uid >= 65536 quiet\n");
    };
    for (const std::string arguments : {" file=/other/passwd", " unsupported"}) {
        writeClassifier(arguments, "");
        verify(false);
        require(hasViolation(analyzeService(platform, "system-auth"),
                             PamFlowViolationKind::AuthenticationBypass),
                "untrusted auth classifier incorrectly exempted a path from lockout proof");
        writeClassifier("", arguments);
        verify(false);
        require(!analyzeService(platform, "system-auth").effective,
                "untrusted account classifier incorrectly exempted a path from lockout proof");
    }

    writeClassifier("", "");
    writeFile(root / "pam.d/system-auth-common",
              "auth optional pam_localuser.so file=/other/passwd\n"
              "account optional pam_localuser.so file=/other/passwd\n");
    verify(true);

}

void testSddmRootExclusionWithAuthsucc(const fs::path& root) {
    fs::remove(root / "security/faillock.conf");
    writeFile(root / "pam.d/sddm",
              "#%PAM-1.0\n"
              "auth requisite pam_nologin.so\n"
              "auth required pam_succeed_if.so user != root quiet_success\n"
              "@include common-auth\n"
              "-auth optional pam_gnome_keyring.so\n"
              "-auth optional pam_kwallet5.so\n"
              "@include common-account\n");
    writeFile(root / "pam.d/common-auth", kDebianAuthsucc);
    writeFile(root / "pam.d/common-account",
              "account required pam_unix.so\n");

    auto platform = makeSddmPlatform(root);
    auto analysis = analyzeService(platform, "sddm");
    require(analysis.effective,
            "trusted SDDM root exclusion rejected authsucc with root "
            "lockout disabled: " +
                (analysis.violations.empty()
                     ? std::string()
                     : analysis.violations.front().message));
    require(!analysis.acceptedTrustedAuthenticationExclusions.empty() &&
                analysis.acceptedTrustedAuthenticationExclusions.front().
                    excludedUser == "root",
            "trusted SDDM root exclusion was not recorded in evidence");

    writeFile(root / "security/faillock.conf", "even_deny_root\n");
    analysis = analyzeService(platform, "sddm");
    require(hasViolation(analysis,
                         PamFlowViolationKind::PrematureSuccessAccounting),
            "authsucc reset of an excluded root tally was accepted while "
            "even_deny_root is enabled");

    // The hardening policy upgrades the narrowing gate to requisite. Root is
    // then rejected before common-auth, so authsucc cannot reset root's tally
    // even when even_deny_root is enabled.
    writeFile(root / "pam.d/sddm",
              "auth requisite pam_nologin.so\n"
              "auth requisite pam_succeed_if.so user != root quiet_success\n"
              "@include common-auth\n"
              "@include common-account\n");
    analysis = analyzeService(platform, "sddm");
    require(analysis.effective,
            "requisite SDDM root exclusion rejected safe authsucc topology");

    writeFile(root / "security/faillock.conf", "# even_deny_root\n");
    writeFile(root / "pam.d/sddm",
              "auth requisite pam_nologin.so\n"
              "auth required pam_succeed_if.so user != root quiet\n"
              "@include common-auth\n"
              "@include common-account\n");
    analysis = analyzeService(platform, "sddm");
    require(hasViolation(analysis,
                         PamFlowViolationKind::PrematureSuccessAccounting),
            "non-exact SDDM pam_succeed_if rule was trusted");
}

void testNativeSddmProfiles(const fs::path& root) {
    writeFile(root/"pam.d/common-session","session required pam_unix.so\n");
    writeFile(root/"pam.d/common-password","password required pam_unix.so\n");
    writeFile(root/"pam.d/common-auth",kDebianAuthsucc);
    writeFile(root/"pam.d/common-account","account required pam_unix.so\n");
    writeFile(root/"security/faillock.conf","even_deny_root\n");
    for(auto profile:sddmTestProfiles()) {
        auto platform=makeSddmPlatform(root);
        platform.trustedAuthenticationExclusions=profile.pam.trustedAuthenticationExclusions;
        require(platform.trustedAuthenticationExclusions.size()==1,profile.id+": missing exclusion");
        platform.trustedAuthenticationExclusions.front().source=root/"pam.d/sddm";
        auto content=nativeSddmFixture();writeFile(root/"pam.d/sddm",content);
        auto analysis=analyzeService(platform,"sddm");
        std::string detail;for(const auto& violation:analysis.violations)detail+=formatPamFlowViolation(violation)+"; ";
        require(!analysis.effective&&hasViolation(analysis,PamFlowViolationKind::PrematureSuccessAccounting),
            profile.id+": required gate hid premature success accounting: "+detail);
        const auto offset=content.find("required        pam_succeed_if.so");
        require(offset!=std::string::npos,"missing native gate");content.replace(offset,8,"requisite");
        writeFile(root/"pam.d/sddm",content);analysis=analyzeService(platform,"sddm");
        require(analysis.effective,profile.id+": requisite gate failed structural proof");
    }
    std::cout<<"Native Debian12/13 Ubuntu24.04/26.04 required/requisite CFG PASS\n";
}

void testAuthsuccDenialBypassDetected(const fs::path& root) {
    auto platform = makePlatform(root);

    // sufficient provider turns a denied authsucc into overall success. The
    // authsucc denial must be deliberately non-poisoning in this negative
    // fixture; with default=bad the required failure would correctly keep the
    // stack failed and there would be no bypass to detect.
    writeDebianFixture(root,
                       "auth [success=2 default=ignore] pam_unix.so nullok\n"
                       "auth [default=bad] pam_faillock.so authfail\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth [success=ok auth_err=ignore default=bad] pam_faillock.so "
                       "authsucc\n"
                       "auth sufficient pam_sss.so use_first_pass\n",
                       false);
    auto analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "sufficient bypass of the authsucc denial was not detected");

    // done extended control terminates a denied path with success.
    writeDebianFixture(root,
                       "auth [success=2 default=ignore] pam_unix.so nullok\n"
                       "auth [default=bad] pam_faillock.so authfail\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth [success=ok auth_err=ignore default=bad] pam_faillock.so "
                       "authsucc\n"
                       "auth [success=done default=bad] pam_sss.so "
                       "use_first_pass\n",
                       false);
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "done bypass of the authsucc denial was not detected");

    // reset extended control rolls the denial back.
    writeDebianFixture(root,
                       "auth [success=2 default=ignore] pam_unix.so nullok\n"
                       "auth [default=bad] pam_faillock.so authfail\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth [success=ok auth_err=reset] pam_faillock.so "
                       "authsucc\n"
                       "auth optional pam_cap.so\n",
                       false);
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "reset bypass of the authsucc denial was not detected");

    // numeric jump skips the modules that would enforce the denial.
    writeDebianFixture(root,
                       "auth [success=2 default=ignore] pam_unix.so nullok\n"
                       "auth [default=bad] pam_faillock.so authfail\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth [success=ok auth_err=2] pam_faillock.so "
                       "authsucc\n"
                       "auth required pam_access.so\n"
                       "auth optional pam_cap.so\n",
                       false);
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "numeric-jump bypass of the authsucc denial was not detected");

    // include pulling in a sufficient provider after the denial.
    writeFile(root / "pam.d/common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [default=bad] pam_faillock.so authfail\n"
              "auth requisite pam_deny.so\n"
              "auth required pam_permit.so\n"
              "auth [success=ok auth_err=ignore default=bad] pam_faillock.so authsucc\n"
              "auth include common-auth-extras\n");
    writeFile(root / "pam.d/common-auth-extras",
              "auth sufficient pam_sss.so use_first_pass\n");
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "include bypass of the authsucc denial was not detected");

    // substack with a sufficient provider after the denial.
    writeFile(root / "pam.d/common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [default=bad] pam_faillock.so authfail\n"
              "auth requisite pam_deny.so\n"
              "auth required pam_permit.so\n"
              "auth [success=ok auth_err=ignore default=bad] pam_faillock.so authsucc\n"
              "auth substack common-auth-extras\n");
    writeFile(root / "pam.d/common-auth-extras",
              "auth sufficient pam_sss.so use_first_pass\n");
    analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::AuthenticationBypass),
            "substack bypass of the authsucc denial was not detected");
}

void testProviderUnreachableAfterAuthfail(const fs::path& root) {
    // A credential provider after the authfail accounting rule can never be
    // reached: failure would be accounted even though it is recoverable by
    // that provider.
    writeDebianFixture(root,
                       "auth [success=2 default=ignore] pam_unix.so nullok\n"
                       "auth [default=die] pam_faillock.so authfail\n"
                       "auth sufficient pam_sss.so use_first_pass\n"
                       "auth requisite pam_deny.so\n"
                       "auth required pam_permit.so\n"
                       "auth required pam_faillock.so authsucc\n",
                       false);
    auto platform = makePlatform(root);
    auto analysis = analyzeService(platform, "login");
    require(hasViolation(analysis,
                         PamFlowViolationKind::ProviderUnreachable),
            "credential provider after authfail was not detected as "
            "unreachable");
}

// ---------------------------------------------------------------------------
// Rule G password-flow tests (P1-2 hardening): symbolic control-flow proofs
// for quality/history enforcement. Every fixture keeps quality textually
// BEFORE history where relevant — the tests prove that verdicts come from
// the control flow, not from textual index ordering.
// ---------------------------------------------------------------------------

void writePasswordFlowFixture(const fs::path& root,
                              const std::string& stackContent) {
    writeFile(root / "pam.d/passwd", stackContent);
    writeFile(root / "security/pam_unix.so", "fixture\n");
    writeFile(root / "security/pam_pwquality.so", "fixture\n");
    writeFile(root / "security/pam_pwhistory.so", "fixture\n");
}

fic::platform::PamPlatformConfig makePasswordFlowPlatform(
    const fs::path& root) {
    fic::platform::PamPlatformConfig platform;
    platform.configDirectories = {root / "pam.d"};
    platform.moduleDirectories = {root / "security"};
    platform.scopes = {
        {fic::platform::PamScope::EffectivePasswordStack, {"passwd"}}};
    return platform;
}

fic::identity::pam::PamPasswordFlowAnalysis analyzePasswordFlowFixture(
    const fs::path& root, const std::string& stackContent,
    fic::identity::pam::PamPasswordFlowRequirements requirements = {true, true}) {
    writePasswordFlowFixture(root, stackContent);
    auto platform = makePasswordFlowPlatform(root);
    fic::identity::pam::PamConfiguration configuration(platform);
    fic::identity::pam::PamEffectiveStack stack;
    std::string error;
    require(configuration.buildEffectiveStack(
                "passwd",
                fic::identity::pam::PamManagementGroup::Password,
                stack, error),
            error);
    fic::identity::pam::PamPasswordFlowAnalysis analysis;
    require(fic::identity::pam::analyzePasswordFlow(
                stack, platform, requirements, analysis, error),
            error);
    return analysis;
}

void testConditionalPasswordRequirements(const fs::path& root) {
    const std::string qualityOnly =
        "password requisite pam_pwquality.so retry=3\n"
        "password required pam_unix.so\n";
    auto analysis = analyzePasswordFlowFixture(root, qualityOnly, {true, false});
    require(analysis.qualityNonBypassable && !analysis.historyNonBypassable &&
                analysis.violations.empty(), "quality-only incorrectly requires history");
    analysis = analyzePasswordFlowFixture(root, qualityOnly, {true, true});
    require(!analysis.violations.empty(), "required history absence accepted");
    analysis = analyzePasswordFlowFixture(root,
        "password requisite pam_pwhistory.so use_authtok\n"
        "password required pam_unix.so\n", {false, true});
    require(!analysis.historyAlwaysHasTokenProducer && !analysis.violations.empty(),
            "history requires a prior producer even when quality is not required");
    analysis = analyzePasswordFlowFixture(root,
        "password requisite pam_pwquality.so\n"
        "password requisite pam_pwhistory.so\n"
        "password required pam_unix.so\n", {true, true});
    require(!analysis.historyNonBypassable && !analysis.violations.empty(),
            "history without use_authtok counted as enforcement");
    analysis = analyzePasswordFlowFixture(root,
        "password optional pam_pwquality.so\n"
        "password required pam_unix.so\n", {true, false});
    require(!analysis.qualityNonBypassable && !analysis.violations.empty(),
            "quality-only bypass accepted");
    analysis = analyzePasswordFlowFixture(root,
        "password required pam_unix.so\n", {false, false});
    require(analysis.violations.empty(), "unrequired properties created violations");
}

void testLocalHistoryPasswordFlow(const fs::path& root) {
    const std::string firstGate =
        "password [success=ignore perm_denied=1 default=die] pam_localuser.so\n";
    const std::string secondGate =
        "password [success=1 perm_denied=ignore default=die] pam_localuser.so\n";
    const std::string history = "password requisite pam_pwhistory.so\n";
    const std::string producer =
        "password requisite pam_pwquality.so retry=3 local_users_only\n";
    const std::string unixRule =
        "password [success=2 default=ignore] pam_unix.so use_authtok\n";
    const std::string sss = "password sufficient pam_sss.so use_authtok\n";
    const std::string tail = "password requisite pam_deny.so\n"
                             "password required pam_permit.so\n";
    const auto analyze = [&](const std::string& graph) {
        return analyzePasswordFlowFixture(root, graph, {false, true, true, true});
    };
    auto analysis = analyze(firstGate + history + secondGate + producer + unixRule + sss + tail);
    require(analysis.violations.empty() && analysis.historyNonBypassable &&
            analysis.historyAlwaysHasTokenProducer,
        "split HistoryInitial routes were not proven: " +
        (analysis.violations.empty() ? std::string{} : analysis.violations.front().message));

    require(!analyze(firstGate + history + secondGate +
                     "password requisite pam_permit.so\n" + unixRule + sss + tail).violations.empty(),
        "domain use_authtok without its producer was admitted");
    require(!analyze(history + firstGate + "password optional pam_permit.so\n" +
                     secondGate + producer + unixRule + sss + tail).violations.empty(),
        "domain execution of local History was admitted");
    require(!analyze(firstGate + history + producer + unixRule + sss + tail).violations.empty(),
        "local execution of auxiliary Quality was admitted");
    require(!analyze(firstGate + history + secondGate + producer +
                     "password sufficient pam_permit.so\n" + unixRule + sss + tail).violations.empty(),
        "auxiliary producer and permit cannot replace a stock provider");
    require(!analyze(firstGate + history + secondGate + producer +
                     "password optional pam_unix.so use_authtok\n" + sss + tail).violations.empty(),
        "a graph with no successful local path was admitted");

    require(!analyze(
        "password [success=ignore perm_denied=1 default=ignore] pam_localuser.so\n" +
        history + "password [success=1 perm_denied=ignore default=ignore] pam_localuser.so\n" +
        producer + unixRule + sss + tail).violations.empty(),
        "a successful path after an unresolved subject classification was admitted");

    analysis = analyzePasswordFlowFixture(root,
        producer + firstGate + "password requisite pam_pwhistory.so use_authtok\n" +
        unixRule + sss + tail, {true, true, true, false});
    require(analysis.violations.empty(), "local consumer with Quality producer was not proven");
    analysis = analyzePasswordFlowFixture(root,
        "password requisite pam_pwquality.so retry=3\n" + firstGate +
        "password requisite pam_pwhistory.so use_authtok\n" + unixRule + sss + tail,
        {true, true, true, false});
    require(analysis.violations.empty(), "external Quality with local History was not proven");

    // Both results of pam_sss leave the same status, impression and subject.
    // A successful permit cannot compensate for a failed password provider.
    analysis = analyze(firstGate + history + secondGate + producer +
        "password [success=2 default=ignore] pam_unix.so use_authtok\n"
        "password [success=ignore default=ignore] pam_sss.so use_authtok\n"
        "password required pam_permit.so\n"
        "password required pam_permit.so\n");
    require(!analysis.violations.empty(),
        "a successful terminal path without password-provider evidence was lost");
}

void testDomainAuthenticationDiscovery(const fs::path& root) {
    using fic::identity::pam::PamCapabilityVerifier;
    auto platform = makePlatform(root);
    auto check = [&](bool expectedSuccess, bool expectedPresent) {
        PamConfiguration configuration(platform);
        std::string error;
        bool present = false;
        const bool ok = PamCapabilityVerifier::inspectDomainAuthentication(
            configuration, platform, present, error);
        require(ok == expectedSuccess && (!ok || present == expectedPresent), error);
    };
    writeFile(root / "pam.d/login", "auth include shared-auth\n");
    writeFile(root / "pam.d/shared-auth", "auth substack leaf-auth\n");
    const auto leaf = root / "pam.d/leaf-auth";
    writeFile(leaf,
        "auth required pam_unix.so\nauth optional pam_tcb.so\n"
        "auth optional pam_pkcs11.so\nauth optional pam_ccreds.so\n");
    check(true, false);
    for (const std::string provider : {"sss", "winbind", "ldap", "krb5"}) {
        writeFile(leaf, "auth sufficient /usr/lib/security/pam_" + provider + ".so\n");
        check(true, true);
    }
    writeFile(leaf, "auth include missing-auth\n");
    check(false, false);
}

void testForeignPasswordScope(const fs::path& root) {
    using namespace fic::identity::pam;
    using namespace fic::platform;
    auto platform = makePlatform(root);
    const auto auth = root / "pam.d/login";
    const auto password = root / "pam.d/common-password";
    const auto config = root / "pwquality.conf";
    const PamCapabilityConfig quality{
        PamCapability::PasswordQuality, PamProviderKind::PamPwquality,
        PamScope::EffectivePasswordStack, config, PamTopologyStrategyKind::PamAuthUpdate,
        {}, PamProviderConfigTopology{.primaryPath = config}, PamIdentitySubjectScope::LocalUsersOnly};
    PamCapabilityConfig history{
        PamCapability::PasswordHistory, PamProviderKind::PamPwhistory,
        PamScope::EffectivePasswordStack, root / "pwhistory.conf",
        PamTopologyStrategyKind::PamAuthUpdate};
    history.configurationMode = PamCapabilityConfigurationMode::ModuleArguments;
    const std::string qualityRule = "password requisite pam_pwquality.so retry=3\n";
    const std::string historyRule = "password requisite pam_pwhistory.so use_authtok\n";
    const std::string gate =
        "password [success=ignore perm_denied=1 default=die] pam_localuser.so\n";
    const std::string local = "password required pam_unix.so use_authtok\n";
    const std::string mixed =
        "password [success=2 default=ignore] pam_unix.so use_authtok\n"
        "password sufficient pam_sss.so\n"
        "password requisite pam_deny.so\n"
        "password required pam_permit.so\n";
    const auto check = [&](const PamCapabilityConfig& capability, bool expected,
                           bool managedArguments = false) {
        PamConfiguration configuration(platform);
        PamProviderInspection inspection;
        std::string error;
        require(PamProviderInspector::inspect(configuration, {"common-password"},
            capability.capability, capability.provider, inspection, error), error);
        const bool ok = capability.capability == PamCapability::PasswordQuality
            ? PamCapabilityVerifier::verifyPasswordQualityScope(
                configuration, platform, capability, inspection, error)
            : PamCapabilityVerifier::verifyForeignHistoryScope(
                configuration, platform, capability, inspection, error, managedArguments);
        require(ok == expected, "foreign scope proof returned an unexpected result: " + error);
    };
    const auto checkHistoryControls = [&](const std::string& routing,
                                          const std::string& tail) {
        for (const std::string control : {"requisite", "required", "optional"}) {
            writeFile(password, qualityRule + routing + "password " + control +
                " pam_pwhistory.so use_authtok\n" + tail);
            check(history, control == "requisite");
        }
    };
    writeFile(auth, "auth required pam_unix.so\n");
    writeFile(config, "minlen = 12\n");
    writeFile(password, qualityRule + historyRule + local);
    check(quality, true);
    checkHistoryControls("", local);
    writeFile(auth, "auth sufficient pam_sss.so\n");
    writeFile(password, qualityRule + historyRule + mixed);
    check(quality, false);
    check(history, false);
    writeFile(config, "local_users_only\n");
    check(quality, true);
    writeFile(config, "local_users_only\nenforcing = 0\n");
    check(quality, false);
    writeFile(config, "minlen = 12\n");
    writeFile(password, "password requisite pam_pwquality.so retry=3 local_users_only\n" + mixed);
    check(quality, true);
    writeFile(password, gate + qualityRule + gate + mixed);
    check(quality, true);
    checkHistoryControls(gate, mixed);
    writeFile(password, qualityRule + gate + historyRule + mixed);
    check(history, false, true);
    writeFile(password, qualityRule + gate +
        "password requisite pam_pwhistory.so use_authtok remember=0\n" + mixed);
    check(history, false);
}

void testForeignFaillockScope(const fs::path& root) {
    using namespace fic::identity::pam;
    using namespace fic::platform;
    auto platform = makePlatform(root);
    auto& capability = platform.capabilities.front();
    capability.topology = PamTopologyStrategyKind::PamAuthUpdate;
    capability.subjectScope = PamIdentitySubjectScope::LocalUsersOnly;
    writeFile(root / "security/pam_faillock.so", "fixture");
    fs::permissions(root / "security/pam_faillock.so",
                    fs::perms::owner_read | fs::perms::owner_exec);
    writeFile(capability.configPath, "deny=3\n");
    const auto render = [&](bool domain, bool scoped, bool partial,
                            bool otherConfig = false) {
        const std::string conf = " conf=" + capability.configPath.string();
        const std::string flag = scoped ? " local_users_only" : "";
        const std::string accountConf = otherConfig
            ? " conf=" + (root / "other.conf").string() : conf;
        writeFile(root / "pam.d/login",
            "auth required pam_faillock.so preauth" + conf + flag + "\n" +
            (domain ? "auth [success=3 default=ignore] pam_unix.so\n"
                      "auth [success=2 default=ignore] pam_sss.so\n"
                    : "auth [success=2 default=ignore] pam_unix.so\n") +
            "auth [default=die] pam_faillock.so authfail" + conf + flag + "\n" +
            "auth requisite pam_deny.so\n"
            "auth required pam_permit.so\n"
            "account required pam_faillock.so" + accountConf + (partial ? "" : flag) + "\n"
            "account required pam_unix.so\n");
    };
    const auto check = [&](bool expected) {
        PamConfiguration configuration(platform);
        PamCapabilityVerification verification;
        const bool ok = PamCapabilityVerifier::verify(
            configuration, platform, {"login"}, capability.capability,
            capability.provider, verification);
        require(ok == expected, "unexpected Foreign faillock result: " + verification.detail);
    };
    render(false, false, false);
    check(true);
    render(true, false, false);
    check(false);
    writeFile(capability.configPath, "deny=3\nlocal_users_only\n");
    check(true);
    writeFile(capability.configPath, "deny=3\n");
    render(true, true, false);
    check(true);
    render(true, true, true);
    check(false);
    writeFile(root / "other.conf", "local_users_only\n");
    render(true, true, false, true);
    check(false);
}

// G1 positive: producer proven, history non-bypassable, token produced on
// every successful path before the history rule.
void testPasswordFlowPositive(const fs::path& root) {
    const std::string enforced =
        "password requisite pam_pwquality.so retry=3\n"
        "password requisite pam_pwhistory.so use_authtok\n"
        "password required pam_unix.so use_authtok\n";
    for (const auto* suffix : {"", "password optional pam_gnome_keyring.so\n"}) {
        const auto analysis = analyzePasswordFlowFixture(root, enforced + suffix);
        require(analysis.violations.empty(),
                "G1 positive flow reported violations");
        require(analysis.qualityNonBypassable,
                "G1: quality bypassability not disproven");
        require(analysis.historyNonBypassable,
                "G1: history bypassability not disproven");
        require(analysis.historyAlwaysHasTokenProducer,
                "G1: token producer invariant not proven");
    }
}

// G2 producer bypass: quality textually before history, but an earlier
// success jump skips the quality rule — a successful path exists without
// the quality/token producer. This proves the implementation is no longer
// index-based.
void testPasswordFlowProducerBypass(const fs::path& root) {
    const auto analysis = analyzePasswordFlowFixture(
        root,
        "password [success=1 default=ignore] pam_permit.so\n"
        "password requisite pam_pwquality.so retry=3\n"
        "password requisite pam_pwhistory.so use_authtok\n"
        "password required pam_unix.so use_authtok\n");
    require(!analysis.qualityNonBypassable,
            "G2: producer bypass not detected");
    require(!analysis.violations.empty(),
            "G2: bypass flow must report a violation");
}

// G2b history bypass: quality runs, but its success action jumps over the
// history rule — history enforcement is bypassed while textual order stays
// "correct" (quality before history).
void testPasswordFlowHistoryBypass(const fs::path& root) {
    const auto analysis = analyzePasswordFlowFixture(
        root,
        "password [success=1 default=ignore] pam_pwquality.so retry=3\n"
        "password requisite pam_pwhistory.so use_authtok\n"
        "password required pam_unix.so use_authtok\n");
    require(!analysis.historyNonBypassable,
            "G2b: history bypass (jump over pwhistory) not detected");
    require(!analysis.violations.empty(),
            "G2b: bypass flow must report a violation");
}

// G2c token-state: a successful path reaches the history rule while the
// quality producer did not succeed on that same path.
void testPasswordFlowTokenProducerBypass(const fs::path& root) {
    const auto analysis = analyzePasswordFlowFixture(
        root,
        "password [success=1 default=ignore] pam_permit.so\n"
        "password requisite pam_pwquality.so retry=3\n"
        "password requisite pam_pwhistory.so use_authtok\n"
        "password required pam_unix.so use_authtok\n");
    require(!analysis.historyAlwaysHasTokenProducer,
            "G2c: token producer bypass not detected");
}

// G4 normal ordering reversed: history before quality — the history rule
// runs (successfully: use_authtok only sets the new token) BEFORE any
// producer success exists, so the token invariant cannot hold; the flow is
// rejected.
void testPasswordFlowHistoryBeforeProducer(const fs::path& root) {
    const auto analysis = analyzePasswordFlowFixture(
        root,
        "password requisite pam_pwhistory.so use_authtok\n"
        "password requisite pam_pwquality.so retry=3\n"
        "password required pam_unix.so use_authtok\n");
    // The history rule succeeds on the happy path BEFORE the quality
    // producer runs; the token-state proof must reject this topology.
    require(!analysis.historyAlwaysHasTokenProducer,
            "G4: history-before-producer topology not rejected");
}

// G5 unknown/unrepresentable control syntax: fail closed. The analyzer's
// control parser rejects the unknown result token during the symbolic
// execution (after stack construction): analyzePasswordFlow reports the
// error and no security verdict is produced (never a safe one).
void testPasswordFlowUnknownControl(const fs::path& root) {
    writePasswordFlowFixture(
        root,
        "password requisite pam_pwquality.so retry=3\n"
        "password requisite pam_pwhistory.so use_authtok\n"
        "password [bogus=1] pam_unix.so use_authtok\n");
    auto platform = makePasswordFlowPlatform(root);
    fic::identity::pam::PamConfiguration configuration(platform);
    fic::identity::pam::PamEffectiveStack stack;
    std::string error;
    require(configuration.buildEffectiveStack(
                "passwd", fic::identity::pam::PamManagementGroup::Password,
                stack, error),
            error);
    fic::identity::pam::PamPasswordFlowAnalysis analysis;
    std::string flowError;
    require(!fic::identity::pam::analyzePasswordFlow(
                stack, platform, {true, true}, analysis, flowError),
            "unknown control syntax must not produce a verdict");
    require(!flowError.empty(),
            "unknown control syntax must report an error");
}

// G6 no successful path provable at all: fail closed.
void testPasswordFlowNoSuccessfulPath(const fs::path& root) {
    const auto analysis = analyzePasswordFlowFixture(
        root,
        "password requisite pam_deny.so\n"
        "password required pam_permit.so\n");
    require(!analysis.violations.empty(),
            "G6: flow without a provable successful path must fail closed");
}

// G7 substack boundaries: a history rule inside its own substack scope is
// still proven non-bypassable on the successful path.
void testPasswordFlowSubstackJump(const fs::path& root) {
    writePasswordFlowFixture(
        root,
        "password requisite pam_pwquality.so retry=3\n"
        "password substack secret-branch\n"
        "password required pam_unix.so use_authtok\n");
    writeFile(root / "pam.d/secret-branch",
              "password requisite pam_pwhistory.so use_authtok\n"
              "password required pam_permit.so\n");
    auto platform = makePasswordFlowPlatform(root);
    fic::identity::pam::PamConfiguration configuration(platform);
    fic::identity::pam::PamEffectiveStack stack;
    std::string error;
    require(configuration.buildEffectiveStack(
                "passwd", fic::identity::pam::PamManagementGroup::Password,
                stack, error),
            error);
    fic::identity::pam::PamPasswordFlowAnalysis analysis;
    require(fic::identity::pam::analyzePasswordFlow(
                stack, platform, {true, true}, analysis, error),
            error);
    require(analysis.violations.empty(),
            "G7: substack-scoped history rule was misjudged: " +
                (analysis.violations.empty()
                     ? std::string()
                     : analysis.violations.front().message));
    require(analysis.historyNonBypassable,
            "G7: history inside a substack must still be enforced");
    require(analysis.historyAlwaysHasTokenProducer,
            "G7: token producer invariant must hold across substacks");
}

void testEmptyUnixPasswordPaths() {
    using namespace fic::identity::pam;
    const auto check = [](const std::string& primary,
                          const std::vector<std::string>& tail, bool expected) {
        PamEffectiveStack stack;
        stack.service = "login";
        std::string error;
        const auto append = [&](const std::string& line) {
            std::vector<PamRule> parsed;
            require(PamConfiguration::parseRulesContent("login", line, parsed, error), error);
            stack.entries.push_back({parsed.front(), {}});
        };
        append(primary);
        for (const auto& rule : tail) append(rule);
        bool safe = false;
        require(proveNoEmptyUnixPasswordPath(stack, {}, safe, error), error);
        require(safe == expected, "unexpected blank-password verdict: " + primary);
    };
    check("auth required pam_unix.so\n", {}, true);
    for (const std::string option : {"nullok", "nullok_secure", "nullresetok"}) {
        const auto unixPrimary = "auth [success=1 default=ignore] pam_unix.so " + option + "\n";
        const std::string deny = "auth requisite pam_deny.so\n";
        const std::string permit = "auth required pam_permit.so\n";
        const std::string strict = "auth [success=ok default=die] pam_unix.so use_first_pass\n";
        check(unixPrimary, {deny, permit}, false);
        check(unixPrimary, {deny, permit, strict}, true);
        check("auth sufficient pam_unix.so " + option + "\n", {strict}, false);
        check("auth [success=2 default=ignore] pam_unix.so " + option + "\n",
              {deny, strict, permit}, false);
    }
}

void testMfaPreflightReasons() {
    using namespace fic::identity::pam::mfa_v2::admin;
    for (const auto& [detail, expected] : std::vector<std::pair<std::string, std::string>>{
             {"SSH MFA requires KillMode=process", "MfaSshUnit"},
             {"SSH sessions or authentication children are still present", "MfaSshSessions"},
             {"unsupported SSH directive or Match context", "MfaSshDirective"},
             {"conditional SSH MFA directive: usepam", "MfaSshDirective"},
             {"SSH listener identity unavailable", "MfaSshListener"},
             {"SSH v1 launch environment/drop-ins unsupported", "MfaSshUnit"},
             {"Include path outside literal absolute grammar", "MfaSshInclude"},
             {"unsupported NSS passwd route for MFA", "MfaPasswd"},
             {"unsupported NSS shadow route for MFA", "MfaShadow"},
             {"ambiguous NSS configuration for MFA", "MfaNss"},
             {"SSH MFA is incompatible with authsucc", "MfaAuthsucc"},
             {"unproven managed faillock slots", "MfaFaillock"},
             {"missing or untrusted PAM module: pam_fic_factor.so", "MfaComponent"},
             {"installed sshd PAM service untrusted", "MfaPam"},
             {"journal changed", "Journal"}, {"unproven owner", "Ownership"},
             {"SSH MFA journal ownership unproven", "Ownership"},
             {"SSH MFA faillock strategy unproven: unknown", "MfaFaillock"},
             {"unsupported NSS passwd route for MFA: systemd can overlap the SSSD namespace", "MfaPasswd"},
             {"unexpected MFA PAM include directive", "MfaPam"},
             {"SSH drop-in changed during classification", "SshPreflight"},
             {"cannot read /etc/ssh/sshd_config", "SshPreflight"},
             {"Include path changed while reading", "SshPreflight"},
             {"untrusted SSH reference source", "MfaSshResource"},
             {"experimental SSH MFA inputs or listener changed; verified reapply required", "SshProof"},
             {"module list changed", "SshPreflight"},
             {"SSH executable mappings are restricted to canonical PAM module directories", "SshPreflight"},
             {"PAM include cycle detected at service: module", "SshPreflight"},
             {"MFA plan requires an active SSH service", "MfaSshListener"},
             {"PAM module does not support authsucc", "SshPreflight"},
             {"RecoveryRequired: another SSH transaction is pending", "SshPreflight"},
             {"journal owner ExecStart pam_fic_example.so", "SshPreflight"},
             {"prefix: unsupported SSH directive or Match context", "SshPreflight"},
             {"conditional SSH MFA directive: usepam extra", "SshPreflight"},
             {"unrecognized private diagnostic", "SshPreflight"}})
        require(classifyPreflight(detail, "SshPreflight", "preview rejected").code == expected,
                "unexpected MFA failure code: " + detail);

    const auto pam = classifyPreflight("unsupported effective login account stack", "MfaPam", "unknown");
    require(preflightMessage("SystemLogin", "topology", "login", pam) ==
            "FIC MFA v2 preflight component=SystemLogin stage=topology service=login code=MfaPam "
            "cause=unsupported effective login account stack", "lost service-specific PAM failure");
    const auto ssh = classifyPreflight("SSH drop-in source differs", "SshPreflight", "unknown");
    require(ssh.cause == "SSH drop-in source differs" && std::string(ssh.code) == "SshPreflight",
            "generic client failure lost a safe SSH diagnostic");
    for (const auto& input : {"unknown exception: PRIVATE", "SSH MFA faillock strategy unproven: PRIVATE",
            "missing or untrusted PAM module: pam_fic_factor.so\nPRIVATE",
            "conditional SSH MFA directive: usepam\nPRIVATE", "unsupported MFA authentication rule: PRIVATE",
            "/etc/pam.d/PRIVATE:42: unsupported or malformed PAM rule"}) {
        const auto message = preflightMessage("SystemLogin", "topology", "sudo",
            classifyPreflight(input, "MfaPam", "graph unproven"));
        require(message.find("PRIVATE") == message.npos && message.find('\n') == message.npos,
                "untrusted diagnostic reached the journal");
    }
}

void testMfaAuthenticationPaths() {
    using namespace fic::identity::pam;
    const auto check = [](const std::string& before, const std::string& otp,
                          const std::string& after, bool expected) {
        const auto parse = [](const fs::path& file, const std::string& text,
                              std::vector<PamStackEntry>& entries) {
            std::vector<PamRule> rules;
            std::string error;
            require(PamConfiguration::parseRulesContent(file, text, rules, error), error);
            for (auto& rule : rules) entries.push_back({std::move(rule), {}});
        };
        PamEffectiveStack stack;
        stack.service = "login";
        parse("common-auth", before, stack.entries);
        parse("common-auth", "auth substack fic-mfa\n", stack.entries);
        parse("fic-mfa", otp, stack.entries.back().substack);
        parse("common-auth", after, stack.entries);
        std::string error;
        require(proveMfaAuthenticationPaths(stack, {}, "common-auth", "fic-mfa", false, error)
                    == expected,
                "unexpected MFA path verdict: " + error);
    };
    const std::string strict = "auth required pam_unix.so\n";
    const std::string mfa = "auth [success=ok default=die] pam_google_authenticator.so\n";
    check(strict, mfa, "", true);
    check("auth required pam_unix.so nullok\n", mfa, "", false);
    check("auth sufficient pam_unix.so\n", mfa, "", false);
    check("auth optional pam_unix.so\n", mfa, "", false);
    check(strict, "auth [success=ok ignore=ignore default=die] pam_google_authenticator.so\n", "", false);
    check(strict, mfa, "auth [success=reset default=ignore] pam_permit.so\n", false);
}

void testSystemMfaV2AuthenticationPaths() {
    using namespace fic::identity::pam;
    using Strategy = fic::platform::PamFaillockStrategy;
    const auto check = [](const std::string& rules, bool expected, bool sssd = false,
                          std::optional<Strategy> strategy = {}, bool combinedInput = false) {
        PamEffectiveStack stack;
        stack.service = combinedInput ? "sddm" : "login";
        std::vector<PamRule> parsed;
        std::string error;
        require(PamConfiguration::parseRulesContent("common-auth", rules, parsed, error), error);
        for (auto& rule : parsed) stack.entries.push_back({std::move(rule), {}});
        const bool proved = proveSystemMfaV2AuthenticationPaths(
            stack, {}, "common-auth", sssd, error, strategy, combinedInput);
        require(proved == expected, "unexpected System MFA v2 graph verdict: " + error + "\n" + rules);
    };

    const std::string local = "auth [success=ignore default=die] pam_localuser.so\n";
    const std::string unixPrimary = "auth [success=ok default=die] pam_unix.so\n";
    const std::string factor = "auth [success=ok default=die] pam_fic_factor.so\n";
    check(local + unixPrimary + factor, true);
    check(local + factor + unixPrimary, false);
    check(unixPrimary + factor, false);
    check(local + unixPrimary + factor + factor, false);
    check(local + unixPrimary + "auth sufficient pam_permit.so\n" + factor, false);
    check(local + "auth required pam_deny.so\n" + unixPrimary + factor, false);
    check(local + "auth required pam_unix.so\n" + factor, false);
    check(local + "auth [success=ok default=die] pam_unix.so nullok\n" + factor, false);
    check(local + unixPrimary + "auth optional pam_fic_factor.so\n", false);
    check(local + unixPrimary + "auth [success=ok default=die] pam_fic_factor.so forward_pass\n", false);
    check(local + unixPrimary + "auth requisite pam_google_authenticator.so\n" + factor, false);

    // The verified SSSD branch must leave before reaching the local factor.
    const std::string mixed =
        "auth [success=ignore perm_denied=3 default=die] pam_localuser.so\n" +
        unixPrimary + factor + "auth [success=done default=die] pam_permit.so\n" +
        "auth [user_unknown=ignore default=die] pam_unix.so try_first_pass\n" +
        "auth [success=ok default=die] pam_sss.so use_first_pass\n";
    check(mixed, true, true);
    check(mixed + factor, false, true);
    check(mixed, false);
    check(unixPrimary + local + factor, false);

    const std::string passwordRoutes =
        "auth [success=2 auth_err=ignore default=die] pam_unix.so\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth requisite pam_deny.so\n";
    const std::string preauth = "auth [success=ok default=die] pam_faillock.so preauth\n";
    const std::string authsucc = "auth required pam_faillock.so authsucc\n";
    check(local + preauth + passwordRoutes + factor, true, false, Strategy::PreauthRequisite);
    const std::string collect = "auth [success=ok default=die] pam_fic_factor.so collect-combined\n";
    const std::string combinedPasswordRoutes =
        "auth [success=2 auth_err=ignore default=die] pam_unix.so use_first_pass\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth requisite pam_deny.so\n";
    check(local + preauth + collect + combinedPasswordRoutes + factor,
          true, false, Strategy::PreauthRequisite, true);
    check(local + preauth + collect +
          "auth [success=1 auth_err=ignore default=die] pam_unix.so use_first_pass\n"
          "auth requisite pam_deny.so\n" + factor,
          false, false, Strategy::PreauthRequisite, true);
    check(local + passwordRoutes + factor + authsucc, true, false, Strategy::Authsucc);
    check(local + passwordRoutes + authsucc + factor, false, false, Strategy::Authsucc);
    check(local + "auth required pam_faillock.so preauth\n" + passwordRoutes + factor,
          false, false, Strategy::PreauthRequired);
}

void testRuleSuppressionProof(const fs::path& root) {
    using namespace fic::identity::pam;
    const auto platform = makePlatform(root / "suppression");
    const auto path = platform.configDirectories.front() / "login";
    const std::string prefix = "auth required pam_shells.so\n";
    const std::string bypass =
        "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n";
    const std::string suffix = "auth required pam_unix.so\n";
    auto stack = [&](const std::string& content) {
        PamConfiguration configuration(platform);
        std::string error;
        require(configuration.projectService("login", content, error), error);
        PamEffectiveStack result;
        require(configuration.buildEffectiveStack("login", PamManagementGroup::Auth,
                                                  result, error), error);
        return result;
    };
    auto original = stack(prefix + bypass + suffix);
    const auto target = original.entries.at(1).rule;
    auto suppressed = stack(prefix + "# owned suppression\n" + suffix);
    std::string error;
    require(provePamRuleSuppression(original, suppressed, target, error), error);
    auto changed = stack(prefix + "auth optional pam_unix.so\n");
    require(!provePamRuleSuppression(original, changed, target, error),
            "changing adjacent enforcement must fail");
    auto inserted = stack(prefix + "auth sufficient pam_permit.so\n" + suffix);
    require(!provePamRuleSuppression(original, inserted, target, error),
            "inserting another bypass must fail");
    require(!provePamRuleSuppression(original, original, target, error),
            "unchanged graph must not prove suppression");
    auto jumped = stack("auth [success=1 default=ignore] pam_permit.so\n" + bypass + suffix);
    auto jumpedSuppressed = stack("auth [success=1 default=ignore] pam_permit.so\n" + suffix);
    require(!provePamRuleSuppression(jumped, jumpedSuppressed,
                                     jumped.entries.at(1).rule, error),
            "numeric jump target changes must fail");
    auto laterJump = stack(prefix + bypass +
        "auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    auto laterJumpSuppressed = stack(prefix +
        "auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\n"
        "auth required pam_permit.so\n");
    require(provePamRuleSuppression(laterJump, laterJumpSuppressed,
                                    laterJump.entries.at(1).rule, error),
            "jumps after suppression preserve their targets: " + error);
    auto terminal = stack(prefix + bypass);
    require(!provePamRuleSuppression(terminal, stack(prefix),
                                     terminal.entries.back().rule, error),
            "terminal bypass without fallback must fail");
    writeFile(path.parent_path() / "nested",
              "auth [success=1 default=ignore] pam_unix.so\n"
              "auth requisite pam_deny.so\nauth required pam_permit.so\n");
    const std::string nested = "auth substack nested\n";
    original = stack(prefix + bypass + nested);
    suppressed = stack(prefix + nested);
    require(provePamRuleSuppression(original, suppressed,
                                    original.entries.at(1).rule, error),
            "jumps inside an unchanged substack must remain supported: " + error);
    const auto saved = original.entries.at(1);
    original.entries.push_back(saved);
    require(!provePamRuleSuppression(original, suppressed, saved.rule, error),
            "repeated included target must fail");
}

void testNopasswdloginFragment() {
    using namespace fic::identity::pam;
    const fs::path source = "/etc/pam.d/lightdm";
    const std::string prefix = "# administrator\nauth required pam_shells.so\n";
    const std::string raw =
        "auth\t sufficient\t pam_succeed_if.so user ingroup nopasswdlogin # kept\n";
    const std::string suffix = "# separator\nauth include common-auth\naccount required pam_permit.so\n";
    const auto original = prefix + raw + suffix;
    std::optional<fic::rollback::UndoRestorePamSuppression> proof;
    PamRule target;
    std::string error, suppressed, restored;
    require(planNopasswdloginSuppression(source, "lightdm", original, proof, target, error), error);
    require(proof && proof->original == raw, "original formatting must survive planning");
    const std::string continued =
        std::string("auth sufficient pam_succeed_if.so user ") + char(92) +
        "\n ingroup nopasswdlogin\n";
    std::optional<fic::rollback::UndoRestorePamSuppression> multiline;
    require(planNopasswdloginSuppression(source, "lightdm", prefix + continued + suffix,
                                        multiline, target, error), error);
    require(multiline && multiline->original == continued && target.endLine == target.line + 1,
            "parser must expose the whole logical rule");
    require(suppressNopasswdloginFragment(source, prefix + continued + suffix, 19,
                                          *multiline, suppressed, error), error);
    std::vector<PamRule> active;
    require(PamConfiguration::parseRulesContent(source, suppressed, active, error), error);
    require(std::none_of(active.begin(), active.end(), [](const PamRule& rule) {
        return std::find(rule.arguments.begin(), rule.arguments.end(), "nopasswdlogin") !=
            rule.arguments.end();
    }), "all continued physical lines must be suppressed");
    require(restoreNopasswdloginFragment(source, suppressed, 19, *multiline,
                                         restored, target, error), error);
    require(restored == prefix + continued + suffix, "continued rule must round trip exactly");
    const auto saved = *proof;
    require(suppressNopasswdloginFragment(source, original, 17, saved, suppressed, error), error);
    require(restoreNopasswdloginFragment(source, suppressed, 17, saved, restored, target, error), error);
    require(restored == original, "suppression round trip must preserve all bytes");
    auto adjacent = "# another administrator comment\n" + suppressed;
    require(restoreNopasswdloginFragment(source, adjacent, 17, saved, restored, target, error), error);
    require(restored == "# another administrator comment\n" + original, "release must retain adjacent changes");
    require(!restoreNopasswdloginFragment(source, suppressed, 18, saved, restored, target, error),
            "wrong mutation id must fail");
    require(!restoreNopasswdloginFragment(source, suppressed + nopasswdloginWrapper(17, saved),
                                         17, saved, restored, target, error), "duplicate marker must fail");
    auto damaged = suppressed;
    damaged.replace(damaged.find("# kept"), 6, "# changed");
    require(!restoreNopasswdloginFragment(source, damaged, 17, saved, restored, target, error),
            "modified suppressed bytes must fail");
    auto moved = prefix + suffix + nopasswdloginWrapper(17, saved);
    require(!restoreNopasswdloginFragment(source, moved, 17, saved, restored, target, error),
            "moved wrapper must fail");
    const auto duplicateAnchors = prefix + suffix;
    require(!planNopasswdloginSuppression(source, "lightdm", original + duplicateAnchors,
                                         proof, target, error),
            "ambiguous anchor pair must refuse initial ownership");
    require(!restoreNopasswdloginFragment(source, suppressed + duplicateAnchors,
                                         17, saved, restored, target, error),
            "new duplicate anchor pair must refuse ambiguous release");
    require(!restoreNopasswdloginFragment(source, prefix + suffix + prefix +
                                         nopasswdloginWrapper(17, saved) + suffix,
                                         17, saved, restored, target, error),
            "moving a wrapper to an identical anchor pair must fail");
    require(!suppressNopasswdloginFragment(source, original, 0, saved, suppressed, error),
            "zero mutation id must fail");
    require(planNopasswdloginSuppression(source, "lightdm", prefix + "# " + raw + suffix,
                                        proof, target, error) && !proof,
            "administrator-commented rule must be a no-op");
    require(!planNopasswdloginSuppression(source, "lightdm",
                                         prefix + raw + raw + suffix, proof, target, error),
            "duplicate active bypass must fail");
    require(!planNopasswdloginSuppression(source, "lightdm",
                                         prefix + "auth optional pam_succeed_if.so user ingroup nopasswdlogin\n" + suffix,
                                         proof, target, error),
            "unsupported control must fail");
    require(!planNopasswdloginSuppression(source, "lightdm", prefix +
                "auth sufficient pam_succeed_if.so user ingroup wheel:nopasswdlogin\n" + suffix,
                proof, target, error), "unsupported group list must fail");
    require(planNopasswdloginSuppression(source, "lightdm", prefix +
                "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin-other\n" + suffix,
                proof, target, error) && !proof, "different group name must remain outside the contract");
}

void testNopasswdloginTransaction(const fs::path& root) {
    using namespace fic::identity::pam;
    using namespace fic::rollback;
    const auto directory = root / "transaction";
    auto platform = makePlatform(directory);
    const auto service = platform.configDirectories.front() / "lightdm";
    const std::string bypass = "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n";
    const std::string original = "auth required pam_shells.so\n" + bypass +
        "auth required pam_unix.so\n";
    writeFile(service, original);
    MutationJournal journal(directory / "journal");
    std::string error;
    require(journal.load(error), error);
    PamNopasswdloginOptions options;
    options.platform = platform;
    options.services = {"lightdm", "sddm"};
    PamNopasswdloginTransaction transaction(options, journal);
    require(transaction.apply(error), error);
    const auto bytes = [&] {
        std::ifstream file(service);
        return std::string(std::istreambuf_iterator<char>(file), {});
    };
    auto suppressed = bytes();
    require(suppressed.find("# FIC_PAM_NOPASSWDLOGIN BEGIN") != std::string::npos, "wrapper missing");
    require(journal.records().size() == 1 && journal.records()[0].status == MutationStatus::Applied,
            "apply must commit one record");
    require(transaction.apply(error), error);
    require(bytes() == suppressed && journal.records().size() == 1, "reapply must be a no-op");
    auto differentDomain = options;
    differentDomain.services = {"sddm"};
    PamNopasswdloginTransaction wrongPlatform(differentDomain, journal);
    require(!wrongPlatform.apply(error), "an active resource outside the platform domain must fail");
    require(bytes() == suppressed, "wrong platform must retain physical ownership");

    writeFile(service, "# administrator\n" + suppressed);
    require(transaction.release(journal.records()[0], error), error);
    require(bytes() == "# administrator\n" + original, "release must preserve administrator bytes");
    require(transaction.apply(error), error);
    auto owned = journal.records().back();
    // Simulate restart between durable Prepared and physical publication.
    require(transaction.release(owned, error), error);
    require(transaction.apply(error), error);
    owned = journal.records().back();
    require(journal.setStatus(owned.id, MutationStatus::Prepared, error), error);
    require(transaction.apply(error), error);
    require(journal.records().back().status == MutationStatus::Applied, "published Prepared must recover");
    require(transaction.release(journal.records().back(), error), error);
    const auto beforeFailure = bytes();
    options.writer = [](const std::string& path, const std::string& content,
                        const AtomicWriteOptions& opts, std::string* message) {
        if (!AtomicFileWriter::write(path, content, opts, message)) return false;
        *message = "injected post-publication error";
        return false;
    };
    PamNopasswdloginTransaction failed(options, journal);
    require(!failed.apply(error), "post-publication failure must be reported");
    // Failed compensation also publishes its restored bytes. Recovery resolves
    // its durable releasing record on the next ordinary apply.
    options.writer = AtomicFileWriter::write;
    PamNopasswdloginTransaction recovered(options, journal);
    require(recovered.apply(error), error);
    require(recovered.release(journal.records().back(), error), error);
    require(bytes() == beforeFailure, "recovery must restore the original fragment");
    // Refuse external replacement without stock proof.
    require(recovered.apply(error), error);
    owned = journal.records().back();
    writeFile(service, original);
    require(!recovered.release(owned, error), "unknown replacement must retain conflict");
    options.proveStock = [&](const fs::path& path, const std::string& content, std::string&) {
        return path == service && content == original;
    };
    PamNopasswdloginTransaction stock(options, journal);
    require(stock.release(owned, error), error);
    require(bytes() == original, "stock release must not write historical data");
    // Unsupported included rule must be diagnosed without adopting the include.
    writeFile(service, "auth include nested\n");
    writeFile(service.parent_path() / "nested", bypass + "auth required pam_unix.so\n");
    require(!stock.apply(error), "included foreign bypass must fail");
    writeFile(service.parent_path() / "nested",
              "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin:wheel\n"
              "auth required pam_unix.so\n");
    require(!stock.apply(error), "included unsupported group list must fail");
    writeFile(service, original);
    writeFile(service.parent_path() / "sddm",
              "auth optional pam_succeed_if.so user ingroup nopasswdlogin\n"
              "auth required pam_unix.so\n");
    const auto initialRecords = journal.records().size();
    require(!stock.apply(error), "second service failure must be reported");
    require(bytes() == original, "second service failure must compensate new first-service effect");
    require(journal.records().size() == initialRecords + 1 &&
            journal.records().back().status == MutationStatus::RolledBack,
            "compensated effect must close its journal cycle");
    fs::remove(service.parent_path() / "sddm");
    // A third-party edit after publication prevents whole-call compensation.
    options.writer = [&](const std::string& path, const std::string& content,
                         const AtomicWriteOptions& opts, std::string* message) {
        if (!AtomicFileWriter::write(path, content, opts, message)) return false;
        writeFile(path, "# concurrent administrator\n" + content);
        *message = "injected concurrent writer";
        return false;
    };
    PamNopasswdloginTransaction concurrent(options, journal);
    require(!concurrent.apply(error), "concurrent publication must report failure");
    require(bytes().find("# concurrent administrator\n") == 0,
            "compensation must preserve third-party writes");
    require(journal.records().back().isActive(), "uncertain effect must retain provenance");
    options.writer = AtomicFileWriter::write;
    PamNopasswdloginTransaction retried(options, journal);
    require(retried.apply(error), error);
    require(retried.release(journal.records().back(), error), error);
    require(bytes() == "# concurrent administrator\n" + original,
            "scoped release must preserve concurrent administrator changes");
    require(retried.release(journal.records().back(), error), "release must be idempotent");
    // Recover a Prepared intent that never published its physical marker.
    std::optional<UndoRestorePamSuppression> planned;
    PamRule plannedTarget;
    require(planNopasswdloginSuppression(service, "lightdm", bytes(), planned, plannedTarget, error), error);
    MutationRecord intent;
    intent.policy = {"IDENTITY_ACCESS", "PAM", "disable_nopasswdlogin"};
    intent.resource = "lightdm";
    intent.undo.backend = MutationBackend::PamSuppression;
    intent.undo.payload = *planned;
    MutationId intentId = 0;
    require(journal.prepareMutation(intent, intentId, error), error);
    require(retried.apply(error), error);
    require(journal.records().back().id != intentId,
            "unpublished intent must close before a fresh ownership cycle");
    require(retried.release(journal.records().back(), error), error);

    fs::remove(service);
    const auto vendor = directory / "vendor";
    fs::create_directories(vendor);
    writeFile(directory / "foreign", original);
    fs::create_symlink(directory / "foreign", vendor / "lightdm");
    options.platform.configDirectories.push_back(vendor);
    PamNopasswdloginTransaction unsafeFallback(options, journal);
    require(!unsafeFallback.apply(error), "untrusted fallback must not be treated as a missing service");
    require(!fs::exists(service), "fallback refusal must not create a primary file");
    fs::remove(vendor / "lightdm");
    writeFile(vendor / "lightdm", "# FIC_PAM_NOPASSWDLOGIN orphan\nauth required pam_unix.so\n");
    require(!unsafeFallback.apply(error), "fallback suppression witness must not be silently ignored");
    fs::remove(vendor / "lightdm");

    const auto readFile = [](const fs::path& path) {
        std::ifstream input(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(input), {});
    };
    const auto other = service.parent_path() / "other";
    require(unsafeFallback.apply(error), "missing service without other must be allowed");
    writeFile(other, "auth required pam_deny.so\n");
    const auto safeOther = readFile(other);
    require(unsafeFallback.apply(error), error);
    require(readFile(other) == safeOther, "safe fallback changed");
    writeFile(other, original);
    require(!unsafeFallback.apply(error), "other bypass must refuse missing service");
    require(readFile(other) == original && !fs::exists(service),
            "other bypass refusal must not write either file");
    writeFile(other, "# FIC_PAM_NOPASSWDLOGIN orphan\nauth required pam_deny.so\n");
    const auto orphanOther = readFile(other);
    require(!unsafeFallback.apply(error), "other orphan witness must fail closed");
    require(readFile(other) == orphanOther, "other orphan changed");
    fs::remove(other);

    const auto stage = service.parent_path() / "stage";
    writeFile(service, bypass + "auth include stage\n");
    writeFile(stage, "auth required pam_unix.so\n");
    options.writer = [&](const std::string& path, const std::string& content,
                         const AtomicWriteOptions& settings, std::string* message) {
        if (!AtomicFileWriter::write(path, content, settings, message)) return false;
        writeFile(stage, bypass + "auth required pam_unix.so\n");
        return true;
    };
    PamNopasswdloginTransaction changedInclude(options, journal);
    require(!changedInclude.apply(error), "post-publication include drift must fail postcondition");
    require(journal.records().back().isActive(), "unresolved graph drift must retain ownership");
    require(bytes().find("FIC_PAM_NOPASSWDLOGIN") != std::string::npos,
            "failed graph compensation must leave its physical proof");
    writeFile(stage, "auth required pam_unix.so\n");
    options.writer = AtomicFileWriter::write;
    PamNopasswdloginTransaction repairedInclude(options, journal);
    require(repairedInclude.apply(error), error);
    require(repairedInclude.release(journal.records().back(), error), error);


}

void testPackagedPamProof() {
    using namespace fic::identity::pam;
    using fic::platform::PackageManagerKind;
    fic::platform::PamPlatformConfig::PasswordlessLoginTarget target{
        "lightdm", "/etc/pam.d/lightdm", {"lightdm"}};
    std::string error;
    std::string owner = "lightdm:amd64: /etc/pam.d/lightdm\n";
    std::string metadata = "installed\n /etc/pam.d/lightdm 900150983cd24fb0d6963f7d28e17f72\n";
    std::string rpm = "lightdm\n/etc/pam.d/lightdm\t900150983cd24fb0d6963f7d28e17f72\n";
    bool failed = false;
    const auto query = [&](const std::vector<std::string>& arguments) {
        ProcessResult result;
        result.started = true;
        result.exitCode = failed ? 1 : 0;
        if (arguments.front() == "-S") {
            require(arguments.back() == target.source, "owner query must use the exact managed source");
            result.standardOutput = owner;
        } else if (arguments.front() == "-W") {
            require(arguments.back() == "lightdm:amd64", "metadata must use the identified binary owner");
            result.standardOutput = metadata;
        } else {
            require(arguments.front() == "-qf" && arguments.back() == target.source,
                    "RPM must query exact file ownership");
            result.standardOutput = rpm;
        }
        return result;
    };
    require(provePackagedPamContent(target, PackageManagerKind::Dpkg, "abc", query, error), error);
    require(provePackagedPamContent(target, PackageManagerKind::Rpm, "abc", query, error), error);
    require(!provePackagedPamContent(target, PackageManagerKind::Dpkg, "changed", query, error),
            "DEB ownership alone must not prove package bytes");
    require(!provePackagedPamContent(target, PackageManagerKind::Rpm, "changed", query, error),
            "RPM ownership alone must not prove package bytes");
    owner += "other: /etc/pam.d/lightdm\n";
    require(!provePackagedPamContent(target, PackageManagerKind::Dpkg, "abc", query, error),
            "ambiguous DEB owner must fail");
    owner = "lightdm:amd64: /etc/pam.d/lightdm\n";
    metadata = "config-files\n /etc/pam.d/lightdm 900150983cd24fb0d6963f7d28e17f72\n";
    require(!provePackagedPamContent(target, PackageManagerKind::Dpkg, "abc", query, error),
            "removed DEB package metadata must fail");
    metadata = "installed\n /etc/pam.d/lightdm 900150983cd24fb0d6963f7d28e17f72 obsolete\n";
    require(!provePackagedPamContent(target, PackageManagerKind::Dpkg, "abc", query, error),
            "obsolete conffile metadata must fail");
    rpm += "/etc/pam.d/lightdm\t900150983cd24fb0d6963f7d28e17f72\n";
    require(!provePackagedPamContent(target, PackageManagerKind::Rpm, "abc", query, error),
            "duplicate RPM digest must fail");
    rpm = "other\n/etc/pam.d/lightdm\t900150983cd24fb0d6963f7d28e17f72\n";
    require(!provePackagedPamContent(target, PackageManagerKind::Rpm, "abc", query, error),
            "unexpected package must fail");
    failed = true;
    require(!provePackagedPamContent(target, PackageManagerKind::Rpm, "abc", query, error),
            "failed query must fail closed");
}

void testSystemLoginTopology(bool managedOnly = false) {
    using fic::identity::pam::mfa_v2::verifySystemLoginTopology;
    using fic::identity::pam::emptyPasswordActivePrefix;
    using fic::identity::pam::emptyPasswordGuardRules;
    char pattern[] = "/run/fic-system-login-topology.XXXXXX";
    const char* directory = mkdtemp(pattern);
    require(directory, "root-only fixture directory");
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code error;
            fs::remove_all(root, error);
        }
    } fixture{directory};
    fic::platform::PlatformProfile platform;
    platform.id = "debian-13";
    platform.pam = makePlatform(fixture.root);
    const auto pam = fixture.root / "pam.d";
    const auto modules = fixture.root / "security";
    const auto nss = fixture.root / "nsswitch.conf";
    const std::string login =
        "auth optional pam_faildelay.so delay=3000000\n"
        "auth requisite pam_nologin.so\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
        "session required pam_loginuid.so\n"
        "session optional pam_motd.so motd=/run/motd.dynamic\n"
        "session optional pam_motd.so noupdate\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
        "session required pam_env.so readenv=1\n"
        "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
        "@include common-auth\n"
        "auth optional pam_group.so\n"
        "session required pam_limits.so\n"
        "session optional pam_mail.so standard\n"
        "session optional pam_keyinit.so force revoke\n"
        "@include common-account\n"
        "@include common-session\n"
        "@include common-password\n";
    const std::string auth =
        "auth [success=ignore default=die] pam_localuser.so\n"
        "auth [success=ok default=die] pam_unix.so\n"
        "auth [success=ok default=die] pam_fic_factor.so\n";
    const std::string account =
        "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
        "account requisite pam_deny.so\n"
        "account required pam_permit.so\n";
    for (const auto* name : {"pam_faildelay.so", "pam_nologin.so", "pam_group.so",
                             "pam_localuser.so", "pam_unix.so", "pam_fic_factor.so",
                             "pam_deny.so", "pam_permit.so", "pam_selinux.so", "pam_loginuid.so",
                             "pam_motd.so", "pam_env.so", "pam_limits.so", "pam_mail.so",
                             "pam_keyinit.so", "pam_umask.so"})
        writeFile(modules / name, "isolated module-byte fixture");
    writeFile(nss, "passwd: files\nshadow: files\n");
    writeFile(pam / "login", login);
    writeFile(pam / "common-auth", auth);
    writeFile(pam / "common-account", account);
    const std::string session =
        "session [default=1] pam_permit.so\n"
        "session requisite pam_deny.so\n"
        "session required pam_permit.so\n"
        "session optional pam_umask.so\n"
        "session required pam_unix.so\n";
    writeFile(pam / "common-session", session);
    const std::string password =
        "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n"
        "password requisite pam_deny.so\n"
        "password required pam_permit.so\n";
    writeFile(pam / "common-password", password);

    std::string error;
    const auto proof = [&] { return verifySystemLoginTopology(platform, nss, error); };
    if (!managedOnly) {
        auto ubuntu = platform;
        ubuntu.id = "ubuntu-26.04";
        const std::string baseline =
            "auth [success=1 default=ignore] pam_unix.so nullok\n"
            "auth requisite pam_deny.so\nauth required pam_permit.so\n";
        const std::string cap = "auth optional pam_cap.so\n";
        const std::string include = "@include common-auth\n";
        const auto candidate = [&](const std::string& rules) {
            auto text = login;
            return text.replace(text.find(include),include.size(),rules);
        };
        const auto verifyUbuntu = [&](const std::string& text) {
            return verifySystemLoginTopology(ubuntu,nss,error,&text);
        };
        writeFile(pam/"common-auth",baseline);
        require(!verifyUbuntu(candidate(auth)), "Ubuntu login proof without experimental capability");
        ubuntu.pam.experimentalSystemMfaLocal = true;
        require(verifyUbuntu(candidate(auth)).has_value(),error);
        writeFile(nss,"passwd: files systemd\nshadow: files systemd\n");
        writeFile(modules/"pam_cap.so","isolated capability module-byte fixture");
        writeFile(pam/"common-auth",baseline + cap);
        const auto projected = fic::identity::pam::mfa_v2::projectSystemLoginAuth(ubuntu);
        require(projected && *projected == auth + cap, "Ubuntu did not preserve the exact capability tail after the factor");
        require(verifyUbuntu(candidate(*projected)).has_value(),error);
        writeFile(pam/"common-session-noninteractive", session);
        const std::string ubuntuSudo =
            "session required pam_limits.so\n"
            "session required pam_env.so readenv=1 user_readenv=0\n"
            "session required pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n" +
            *projected + "@include common-account\n@include common-session-noninteractive\n";
        const auto verifyUbuntuSudo = [&](const std::string& text) {
            return fic::identity::pam::mfa_v2::proveSystemPrivilegeAuth(ubuntu,"sudo",text,error);
        };
        require(!verifyUbuntuSudo(ubuntuSudo).empty(),error);
        auto wrongEnv = ubuntuSudo;
        wrongEnv.replace(wrongEnv.find("user_readenv=0"),sizeof("user_readenv=0")-1,"user_readenv=1");
        require(verifyUbuntuSudo(wrongEnv).empty(),"sudo accepted a user-controlled environment hook");
        require(!verifyUbuntu(candidate(auth)), "dropped capability tail admitted");
        require(!verifyUbuntu(candidate(auth.substr(0,auth.find("auth [success=ok default=die] pam_fic_factor.so")) + cap)),
                "capability cannot replace the factor");
        writeFile(pam/"common-auth",baseline + "auth optional pam_group.so\n");
        require(!fic::identity::pam::mfa_v2::projectSystemLoginAuth(ubuntu), "unqualified optional PAM module admitted");
        auto wrongJump = baseline;
        wrongJump.replace(wrongJump.find("success=1"),9,"success=2");
        writeFile(pam/"common-auth",wrongJump + cap);
        require(!verifyUbuntu(candidate(*projected)), "unqualified numeric PAM jump admitted");
        writeFile(pam/"common-auth",baseline + cap);
        writeFile(nss,"passwd: files sss\nshadow: files\n");
        require(!verifyUbuntu(candidate(*projected)), "local-only PAM graph admitted with mixed NSS");
        writeFile(pam/"common-auth",
            "auth [success=2 default=ignore] pam_unix.so nullok\n"
            "auth [success=1 default=ignore] pam_sss.so use_first_pass\n"
            "auth requisite pam_deny.so\nauth required pam_permit.so\n" + cap);
        const auto mixedUbuntu = fic::identity::pam::mfa_v2::projectSystemLoginAuth(ubuntu);
        require(mixedUbuntu && *mixedUbuntu ==
            "auth [success=ignore perm_denied=3 default=die] pam_localuser.so\n"
            "auth [success=ok default=die] pam_unix.so\n"
            "auth [success=ok default=die] pam_fic_factor.so\n"
            "auth [success=1 default=die] pam_permit.so\n"
            "auth [success=ok default=die] pam_sss.so forward_pass\n" + cap,
            "Ubuntu mixed auth projection must preserve pam_cap for both identity routes");
        writeFile(nss,"passwd: files\nshadow: files\n");
        writeFile(pam/"common-auth",auth);
    }
    if (managedOnly) {
        using namespace fic::identity::pam::faillock;
        const std::string managedAuth =
            "auth include fic-faillock-preauth\n"
            "auth [success=2 default=ignore] pam_unix.so nullok try_first_pass\n"
            "auth include fic-faillock-authfail\n"
            "auth requisite pam_deny.so\nauth required pam_permit.so\n"
            "auth include fic-faillock-authsucc\n";
        writeFile(pam/"common-auth",managedAuth);
        writeFile(pam/"common-account","account include fic-faillock-account\n" + account);
        for (const auto& slot : kManagedFaillockSlots)
            writeFile(pam/(std::string("fic-faillock-")+slot.name),neutralManagedSlot(slot));
        const auto rules = fic::identity::pam::mfa_v2::projectSystemLoginAuth(platform);
        require(rules && *rules == auth,"neutral managed faillock must project no lockout");
        auto candidate = login;
        const std::string include = "@include common-auth\n";
        candidate.replace(candidate.find(include),include.size(),*rules);
        require(verifySystemLoginTopology(platform,nss,error,&candidate).has_value(),error);
        const auto path = pam/"fic-faillock-preauth";
        writeFile(path,activeManagedSlot(kManagedFaillockSlots.front(),
                          fic::platform::PamFaillockStrategy::PreauthRequired,42));
        require(!fic::identity::pam::mfa_v2::projectSystemLoginAuth(platform),
                "partial managed lockout admitted");
        writeFile(path,neutralManagedSlot(kManagedFaillockSlots.front()));
        writeFile(pam/"common-account",account);
        require(!verifySystemLoginTopology(platform,nss,error,&candidate),
                "unattached managed account slot admitted");
        writeFile(pam/"common-account","account include fic-faillock-account\n" + account);
        std::string quality;
        require(fic::identity::pam::PamManagedPasswordSlots::renderActiveQuality(42,quality,error),error);
        writeFile(pam/"fic-password-quality",quality);
        require(!verifySystemLoginTopology(platform,nss,error,&candidate),
                "an active detached Password Quality slot was admitted");
        writeFile(pam/"common-password","password include fic-password-quality\n"
            "password [success=1 default=ignore] pam_unix.so obscure yescrypt\n"
            "password requisite pam_deny.so\npassword required pam_permit.so\n");
        require(!verifySystemLoginTopology(platform,nss,error,&candidate),
                "an unowned Password Quality include was admitted");
        return;
    }
    const auto original = proof();
    require(original.has_value(), error);

    const std::string keyring = "password optional pam_gnome_keyring.so\n";
    const auto keyringModule = modules / "pam_gnome_keyring.so";
    writeFile(pam / "common-password", password + keyring);
    require(!proof(), "missing GNOME Keyring module admitted");
    writeFile(keyringModule, "isolated GNOME Keyring module-byte fixture");
    const auto withPasswordKeyring = proof();
    require(withPasswordKeyring && withPasswordKeyring->digest != original->digest, error);
    writeFile(keyringModule, "updated GNOME Keyring module-byte fixture");
    const auto updatedKeyring = proof();
    require(updatedKeyring && updatedKeyring->digest != withPasswordKeyring->digest,
            "GNOME Keyring bytes missing from digest");
    for (const auto& invalid : {keyring + password, password + keyring + keyring,
             password + "password required pam_gnome_keyring.so\n",
             password + "password optional pam_gnome_keyring.so use_authtok\n"}) {
        writeFile(pam / "common-password", invalid);
        require(!proof(), "non-stock GNOME Keyring hook admitted");
    }
    writeFile(pam / "common-password", password + keyring);
    fs::remove(keyringModule);
    fs::create_symlink("pam_permit.so", keyringModule);
    require(!proof(), "symlink GNOME Keyring module admitted");
    fs::remove(keyringModule);
    writeFile(pam / "common-password", password);

    writeFile(pam / "common-session", session + "session optional pam_systemd.so\n");
    require(!proof(), "missing pam_systemd module admitted");
    writeFile(modules / "pam_systemd.so", "isolated systemd module-byte fixture");
    const auto withSystemd = proof();
    require(withSystemd && withSystemd->digest != original->digest, error);
    writeFile(modules / "pam_systemd.so", "updated systemd module-byte fixture");
    const auto updatedSystemd = proof();
    require(updatedSystemd && updatedSystemd->digest != withSystemd->digest,
            "pam_systemd module bytes missing from digest");
    writeFile(pam / "common-session", session + "session required pam_systemd.so\n");
    require(!proof(), "non-stock pam_systemd control admitted");
    writeFile(pam / "common-session", "session optional pam_systemd.so\n" + session);
    require(!proof(), "non-stock pam_systemd placement admitted");
    writeFile(pam / "common-session", session + "session optional pam_systemd.so class=greeter\n");
    require(!proof(), "non-stock pam_systemd arguments admitted");

    const std::string wtmpdb = "session optional pam_wtmpdb.so skip_if=sshd\n";
    const std::string systemd = "session optional pam_systemd.so\n";
    writeFile(pam / "common-session", session + wtmpdb);
    require(!proof(), "missing pam_wtmpdb module admitted");
    const auto wtmpdbModule = modules / "pam_wtmpdb.so";
    writeFile(wtmpdbModule, "isolated wtmpdb module-byte fixture");
    const auto withWtmpdb = proof();
    require(withWtmpdb && withWtmpdb->digest != original->digest, error);
    writeFile(wtmpdbModule, "updated wtmpdb module-byte fixture");
    const auto updatedWtmpdb = proof();
    require(updatedWtmpdb && updatedWtmpdb->digest != withWtmpdb->digest,
            "pam_wtmpdb module bytes missing from digest");
    writeFile(pam / "common-session", session + wtmpdb + systemd);
    const auto combinedSession = proof();
    require(combinedSession && combinedSession->digest != withSystemd->digest, error);
    for (const auto& unexpected : {
            wtmpdb + session, session + wtmpdb + wtmpdb, session + systemd + wtmpdb,
            session + "session required pam_wtmpdb.so skip_if=sshd\n",
            session + "session optional pam_wtmpdb.so\n",
            session + "session optional pam_wtmpdb.so skip_if=fic-sshd-mfa\n"}) {
        writeFile(pam / "common-session", unexpected);
        require(!proof(), "non-stock pam_wtmpdb rule admitted");
    }
    writeFile(pam / "common-session", session + wtmpdb);
    fs::remove(wtmpdbModule);
    fs::create_symlink("pam_permit.so", wtmpdbModule);
    require(!proof(), "symlink pam_wtmpdb module admitted");
    fs::remove(wtmpdbModule);
    writeFile(pam / "common-session", session);

    writeFile(modules / "pam_fic_factor.so", "modified module bytes");
    const auto modified = proof();
    require(modified && modified->digest != original->digest, "module bytes missing from digest");
    fs::remove(modules / "pam_fic_factor.so");
    fs::create_symlink("pam_permit.so", modules / "pam_fic_factor.so");
    require(!proof(), "symlink module admitted");
    fs::remove(modules / "pam_fic_factor.so");
    writeFile(modules / "pam_fic_factor.so", "isolated module-byte fixture");
    for (const auto& extra : {"passwd: files systemd\nshadow: files\n",
                              "passwd: files\nshadow: files systemd\n",
                              "passwd:\tfiles systemd # local\nshadow:  files systemd\nnetgroup: nis\n"
                              "hosts: files mdns4_minimal [NOTFOUND=return] dns\n"}) {
        writeFile(nss, extra);
        const auto changed = proof();
        require(changed && changed->digest != original->digest, "stock NSS rejected or not pinned: " + error);
    }
    fs::permissions(nss, fs::perms::others_write, fs::perm_options::add);
    require(!proof(), "writable NSS admitted");
    fs::permissions(nss, fs::perms::others_write, fs::perm_options::remove);
    for (const auto& bad : {"passwd: systemd files\nshadow: files\n",
                            "passwd: files [SUCCESS=continue] systemd\nshadow: files\n",
                            "passwd: files winbind\nshadow: files\n",
                            "passwd: files\nshadow: files nis\n",
                            "passwd: files\nshadow: files sss\n"}) {
        writeFile(nss, bad);
        require(!proof() && error.find("unsupported NSS") != error.npos, "unexpected NSS admission: " + error);
    }
    writeFile(nss, "passwd: files sss\nshadow: files\n");
    require(!proof(), "SSSD identity source admitted by files-only verifier");
    writeFile(nss, "passwd: files\nshadow: files\npasswd: files\n");
    require(!proof(), "duplicate NSS source admitted");
    writeFile(nss, "passwd: files\nshadow: files\n");
    writeFile(pam / "common-auth", "auth sufficient pam_permit.so\n" + auth);
    require(!proof(), "unproved early success admitted");
    writeFile(pam / "common-auth", auth);
    writeFile(pam / "login", "auth optional pam_nologin.so\n" + login);
    require(!proof(), "unapproved outer login rule admitted");
    writeFile(pam / "login", login);
    writeFile(pam / "common-account", "account required pam_permit.so\n");
    require(!proof(), "account topology drift admitted");
    writeFile(pam / "common-account", account);
    writeFile(pam / "common-session", "session required pam_permit.so\n");
    require(!proof(), "session topology drift admitted");
    writeFile(pam / "common-session", session);
    const auto restored = proof();
    require(restored && restored->digest == original->digest, "stable graph digest changed");

    writeFile(modules / "pam_faillock.so", "isolated module-byte fixture");
    writeFile(fixture.root / "security/faillock.conf", "deny = 3\n");
    const std::string preauth = " pam_faillock.so preauth local_users_only\n";
    const std::string failure = "auth [default=die] pam_faillock.so authfail local_users_only\n";
    const std::string success = "auth required pam_faillock.so authsucc local_users_only\n";
    const std::string reset = "account required pam_faillock.so local_users_only\n";
    const std::string suffix = "auth requisite pam_deny.so\nauth required pam_permit.so\n";
    for (const std::string control : {"required", "requisite", ""}) {
        const bool accountReset = !control.empty();
        writeFile(pam / "common-auth",
                  (accountReset ? "auth " + control + preauth : "") +
                  "auth [success=2 default=ignore] pam_unix.so nullok" +
                  (accountReset ? " try_first_pass\n" : "\n") + failure + suffix +
                  (accountReset ? "" : success));
        writeFile(pam / "common-account", (accountReset ? reset : "") + account);
        const auto rules = fic::identity::pam::mfa_v2::projectSystemLoginAuth(platform);
        require(rules.has_value(), "recognized Debian faillock baseline");
        const auto locker = fic::identity::pam::mfa_v2::projectLockerPrimary(platform);
        require(locker.has_value() == accountReset, "authsucc must stay out of auth-only locker");
        if (locker) {
            require(!locker->domain && locker->local ==
                    "auth [success=ignore default=die] pam_localuser.so\n"
                    "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n"
                    "auth [success=2 auth_err=ignore default=die] pam_unix.so\n" + failure + suffix,
                    "locker preauth must count only failed primary and omit tally reset");
        }
        auto candidate = login;
        const std::string include = "@include common-auth\n";
        candidate.replace(candidate.find(include), include.size(), *rules);
        const auto tested = verifySystemLoginTopology(platform, nss, error, &candidate);
        require(tested && tested->loginOnly, error);
        if (accountReset) {
            writeFile(pam / "common-account", account);
            require(!verifySystemLoginTopology(platform, nss, error, &candidate),
                    "missing account reset admitted");
        }
    }

    using fic::identity::pam::mfa_v2::projectSystemLoginAuth;
    using fic::identity::pam::mfa_v2::proveSystemPrivilegeAuth;
    writeFile(pam / "common-auth",
              "auth [success=1 default=ignore] pam_unix.so nullok\n" + suffix);
    writeFile(pam / "common-account", account);
    writeFile(pam / "common-session-noninteractive", session);
    const auto rules = projectSystemLoginAuth(platform);
    require(rules.has_value(), "privilege baseline");
    const std::string limits = "session required pam_limits.so\n";
    const std::string suffixAccount = "@include common-account\n";
    const auto sudo = limits + *rules + suffixAccount + "@include common-session-noninteractive\n";
    require(!proveSystemPrivilegeAuth(platform, "sudo", sudo, error).empty(), error);
    require(proveSystemPrivilegeAuth(platform, "sudo", "auth sufficient pam_permit.so\n" + sudo, error).empty(),
            "sudo admits added authentication bypass");
    const auto su = "auth sufficient pam_rootok.so\n"
                    "session required pam_env.so readenv=1\n"
                    "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
                    "session optional pam_mail.so nopen\n" +
                    limits + *rules + suffixAccount + "@include common-session\n";
    const auto alias = "auth include su\naccount include su\npassword include su\n"
                       "session optional pam_keyinit.so force revoke\nsession include su\n";
    writeFile(pam / "su-l", alias);
    writeFile(modules / "pam_rootok.so", "isolated module-byte fixture");
    for (const auto* name : {"su", "su-l"})
        platform.pam.trustedAuthenticationBypasses.push_back(
            {name, "pam_rootok.so", fic::platform::PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller});
    require(!proveSystemPrivilegeAuth(platform, "su", su, error).empty(), error);
    writeFile(pam / "su-l", "auth sufficient pam_permit.so\n" + std::string(alias));
    require(proveSystemPrivilegeAuth(platform, "su", su, error).empty(), "su-l bypass admitted");

    const auto lightdm =
        "auth requisite pam_nologin.so\n"
        "session required pam_env.so readenv=1\n"
        "session required pam_env.so readenv=1 envfile=/etc/default/locale\n" +
        *rules + "-auth optional pam_gnome_keyring.so\n" + suffixAccount +
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
        "session required pam_limits.so\n"
        "session required pam_loginuid.so\n"
        "@include common-session\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
        "-session optional pam_gnome_keyring.so auto_start\n"
        "@include common-password\n";
    const auto withoutKeyring = proveSystemPrivilegeAuth(platform, "lightdm", lightdm, error);
    require(!withoutKeyring.empty(), error);
    writeFile(modules / "pam_gnome_keyring.so", "isolated keyring module fixture");
    const auto withKeyring = proveSystemPrivilegeAuth(platform, "lightdm", lightdm, error);
    require(!withKeyring.empty() && withKeyring != withoutKeyring,
            "LightDM optional module missing from proof");
    require(proveSystemPrivilegeAuth(platform, "lightdm",
            "auth sufficient pam_permit.so\n" + lightdm, error).empty(),
            "LightDM admits added authentication bypass");

    const auto combined = projectSystemLoginAuth(platform,true);
    require(combined.has_value(), "SDDM combined baseline");
    writeFile(modules / "pam_succeed_if.so", "isolated conditional module fixture");
    const std::string sddm =
        "auth requisite pam_nologin.so\n"
        "auth requisite pam_succeed_if.so user != root quiet_success\n" + *combined +
        "-auth optional pam_gnome_keyring.so\n-auth optional pam_kwallet5.so\n" + suffixAccount +
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
        "session optional pam_keyinit.so force revoke\n"
        "session required pam_limits.so\n"
        "session required pam_loginuid.so\n"
        "@include common-session\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
        "-session optional pam_gnome_keyring.so auto_start\n"
        "-session optional pam_kwallet5.so auto_start\n"
        "@include common-password\n"
        "session required pam_env.so\n"
        "session required pam_env.so envfile=/etc/default/locale user_readenv=1\n";
    require(!proveSystemPrivilegeAuth(platform,"sddm",sddm,error).empty(), error);
    auto withoutCollection = sddm;
    withoutCollection.replace(withoutCollection.find(*combined),combined->size(),*rules);
    require(proveSystemPrivilegeAuth(platform,"sddm",withoutCollection,error).empty(),
            "SDDM accepts an unbound password and OTP");

    writeFile(nss, "passwd: files sss\nshadow: files sss\n");
    writeFile(pam / "common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [success=1 default=ignore] pam_sss.so use_first_pass\n" + suffix);
    writeFile(pam / "common-account", account + "account sufficient pam_localuser.so\n"
              "account [default=bad success=ok user_unknown=ignore] pam_sss.so\n");
    writeFile(pam / "common-session", session + "session optional pam_sss.so\n");
    writeFile(pam / "common-password",
              "password [success=2 default=ignore] pam_unix.so obscure yescrypt\n"
              "password sufficient pam_sss.so use_authtok\n"
              "password requisite pam_deny.so\npassword required pam_permit.so\n");
    writeFile(modules / "pam_sss.so", "isolated module-byte fixture");
    const auto mixed = projectSystemLoginAuth(platform);
    require(mixed.has_value(), "mixed Debian baseline");
    const auto locker = fic::identity::pam::mfa_v2::projectLockerPrimary(platform);
    require(locker && locker->local ==
            "auth [success=ignore default=die] pam_localuser.so\n"
            "auth [success=ok default=die] pam_unix.so\n" &&
            locker->domain ==
            "auth [perm_denied=ignore default=die] pam_localuser.so\n"
            "auth [success=ok default=die] pam_sss.so forward_pass\n",
            "mixed locker lanes require disjoint PAM identities and one primary");
    auto candidate = login;
    const std::string include = "@include common-auth\n";
    candidate.replace(candidate.find(include), include.size(), *mixed);
    const auto mixedProof = verifySystemLoginTopology(platform, nss, error, &candidate);
    require(mixedProof && mixedProof->loginOnly, error);
    writeFile(modules / "pam_wtmpdb.so", "isolated wtmpdb module-byte fixture");
    writeFile(modules / "pam_systemd.so", "isolated systemd module-byte fixture");
    writeFile(pam / "common-session", session + "session optional pam_sss.so\n"
            "session optional pam_wtmpdb.so skip_if=sshd\n"
            "session optional pam_systemd.so\n");
    require(verifySystemLoginTopology(platform, nss, error, &candidate).has_value(), error);
    for (const auto& order : {"files systemd sss", "files sss systemd", "files systemd"}) {
        writeFile(nss, std::string("passwd: ") + order + "\nshadow: files\n");
        require(!verifySystemLoginTopology(platform, nss, error, &candidate), "mixed UserDB admitted");
    }
    writeFile(nss, "passwd: files sss\nshadow: files systemd\n");
    require(!verifySystemLoginTopology(platform, nss, error, &candidate), "mixed shadow fallback admitted");
    writeFile(nss, "passwd: files sss\nshadow: files\n");
    require(verifySystemLoginTopology(platform, nss, error, &candidate).has_value(), error);
    writeFile(nss, "passwd: files sss\nshadow: files sss\n");

    writeFile(pam / "fic-empty-password", std::string(emptyPasswordActivePrefix) + "42\n" + emptyPasswordGuardRules);
    writeFile(pam / "common-auth",
              "auth [success=2 default=ignore] pam_unix.so nullok\n"
              "auth [success=1 default=ignore] pam_sss.so use_first_pass\n" + suffix +
              "auth substack fic-empty-password\n");
    const auto guarded = projectSystemLoginAuth(platform);
    require(guarded && guarded->find(emptyPasswordGuardRules) != std::string::npos,
            "independent empty-password guard was not preserved in the projection");
    candidate = login;
    candidate.replace(candidate.find(include), include.size(), *guarded);
    require(verifySystemLoginTopology(platform, nss, error, &candidate).has_value(), error);
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && (std::string_view(argv[1]) == "--system-login-topology" ||
                      std::string_view(argv[1]) == "--system-managed-topology")) {
        if (geteuid() != 0) return 77;
        try {
            testSystemLoginTopology(std::string_view(argv[1]) == "--system-managed-topology");
            return EXIT_SUCCESS;
        } catch (const std::exception& exception) {
            std::cerr << exception.what() << '\n';
            return EXIT_FAILURE;
        }
    }
    const fs::path root = fs::temp_directory_path() /
        ("fic-pam-analyzer-test-" + std::to_string(::getpid()));
    fs::remove_all(root);
    try {
        testPackagedPamProof();
        testNopasswdloginTransaction(root);
        testNopasswdloginFragment();
        testRuleSuppressionProof(root);
        testMfaPreflightReasons();
        testMfaAuthenticationPaths();
        testSystemMfaV2AuthenticationPaths();
        testEmptyUnixPasswordPaths();
        testDetectPamFaillockStrategy(root);
        testDebianGeneratedTopologiesAreEffective(root);
        testRecoverableFailureAccounting(root);
        testPrematureSuccessAccounting(root);
        testAltSshAuthsuccBeforeOuterNologinIsPremature(root);
        testAltLocalOnlyFaillockAcrossSssRouter(root);
        testSddmRootExclusionWithAuthsucc(root);
        testNativeSddmProfiles(root);
        testAuthsuccDenialBypassDetected(root);
        testProviderUnreachableAfterAuthfail(root);
        testConditionalPasswordRequirements(root);
        testLocalHistoryPasswordFlow(root);
        testDomainAuthenticationDiscovery(root / "domain-auth");
        testUntrustedLocalUserSource(root / "untrusted-localuser");
        testForeignPasswordScope(root / "foreign-scope");
        testForeignFaillockScope(root / "foreign-faillock-scope");
        testPasswordFlowPositive(root);
        testPasswordFlowProducerBypass(root);
        testPasswordFlowHistoryBypass(root);
        testPasswordFlowTokenProducerBypass(root);
        testPasswordFlowHistoryBeforeProducer(root);
        testPasswordFlowUnknownControl(root);
        testPasswordFlowNoSuccessfulPath(root);
        testPasswordFlowSubstackJump(root);
    } catch (const std::exception& exception) {
        std::cerr << "PamControlFlowAnalyzerTests failed: "
                  << exception.what() << '\n';
        fs::remove_all(root);
        return EXIT_FAILURE;
    }
    fs::remove_all(root);
    std::cout << "PamControlFlowAnalyzerTests passed\n";
    return EXIT_SUCCESS;
}
