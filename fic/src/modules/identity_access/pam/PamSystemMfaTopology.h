#ifndef FIC_PAM_SYSTEM_MFA_TOPOLOGY_H
#define FIC_PAM_SYSTEM_MFA_TOPOLOGY_H

#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/pam/PamSystemMfaProfileNames.h"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace fic::identity::pam {

// Debian 13 system-wide MFA is published as TWO immutable pam-auth-update
// profiles generated from one pam-auth-update invocation. The before profile
// is the single-input gate in the Primary block; the after profile is the
// interactive gate (and the empty-password guard) in the Additional block.
// Neither profile is a mutable FIC-owned include file: the bodies below are
// the package payload, so a mixed before/after generation cannot be produced
// by two independent file replacements.
inline constexpr char systemMfaPolicy[] = "mfa_required";
inline constexpr char systemMfaGoogleModule[] = "pam_google_authenticator.so";
inline constexpr char systemMfaSssdProfile[] = "fic-sss-failfast";
inline constexpr char systemMfaCredentialStore[] = "/etc/security/fic-mfa";
inline constexpr char systemMfaTotpSecret[] =
    "/etc/security/fic-mfa/totp-${USER}";

// One compiled-in, verified service catalog. There is deliberately no path
// for an unprivileged client to declare its own PAM service name or its own
// input mode: unknown services are interactive (fail closed for single-input
// clients, which cannot answer a second prompt).
enum class PamSystemMfaInput {
    // The client supplies one field: password concatenated with the TOTP code.
    SingleInput,
    // The client supports sequential PAM conversations: password, then TOTP.
    Interactive
};

struct PamSystemMfaRoute {
    std::string service;
    PamSystemMfaInput input = PamSystemMfaInput::Interactive;
    // True when the Debian 13 research proved this exact client contract.
    bool proven = true;
};

const std::vector<PamSystemMfaRoute>& systemMfaRoutes();
std::optional<PamSystemMfaRoute> systemMfaRoute(const std::string& service);
bool systemMfaSingleInputService(const std::string& service);

// Colon-separated selector shared by BOTH MFA branches. Derived only from the
// compiled-in catalog; never from policy values or runtime input.
const std::string& systemMfaServiceSelector();

struct PamSystemMfaProfileContent {
    // Full /usr/share/pam-configs/fic-mfa-before payload.
    std::string before;
    // Full /usr/share/pam-configs/fic-mfa-empty-password-guard payload.
    std::string guard;
    // Full /usr/share/pam-configs/fic-mfa-after payload.
    std::string after;
};

bool buildDebian13SystemMfaProfiles(PamSystemMfaProfileContent& profiles,
                                    std::string& error);

// The publication unit: both profiles are enabled by ONE pam-auth-update
// invocation and disabled by ONE invocation.
struct PamSystemMfaPublication {
    std::vector<std::string> profiles;
    std::vector<std::string> enableArguments() const;
    std::vector<std::string> disableArguments() const;
};

PamSystemMfaPublication systemMfaPublication();

// FIC-owned derivative of the Debian 13 SSSD auth profile. The stock
// /usr/share/pam-configs/sss file is never edited: this profile is selected
// instead of it, and only when the SSSD password route is active. Exact
// stock bytes are pinned so a changed package profile is never silently
// accepted by the old clone.
std::string systemMfaSssdProfileContent();
const std::string& systemMfaStockSssdProfileContent();

// Proves the derivative profile bytes and (when `derivativeActive`) that the
// stock `sss` profile is deselected. Read-only.
bool verifySystemMfaSssdProfile(const std::string& profileDirectory,
                                const std::string& stateDirectory,
                                bool derivativeActive, std::string& error);

// Structural proof of the effective auth graph of one service against the
// exact canonical bodies. `primarySource` is the common-auth path the Primary
// rules must come from. The proof is symbolic: every successful path must
// prove the primary password AND the TOTP factor, in the mode required by the
// catalog entry for `service`.
bool proveSystemMfaAuthGraph(
    const PamEffectiveStack &stack, const std::string &service,
    const fic::platform::PamPlatformConfig &platform, const std::filesystem::path &primarySource,
    bool hasSssdPasswordRoute, std::string &error,
    std::optional<fic::platform::PamFaillockStrategy> faillock = std::nullopt,
    bool unlockPasswordOnly = false);

// Read-only model for proving that the standalone blank-password policy
// remains sufficient after System MFA is released.
bool projectWithoutSystemMfa(PamEffectiveStack& stack,
                            const fic::platform::PamPlatformConfig& platform,
                            const std::filesystem::path& primarySource,
                            std::string& error);
bool projectVerifiedUnlockService(
    const fic::platform::PamPlatformConfig& platform, PamConfiguration& configuration,
    const std::string& service, std::string& error,
    std::optional<std::uint64_t> releasingUnlockOwner = std::nullopt);

// Read-only proof of the package payload only (no selection state).
bool verifySystemMfaPackageProfiles(const std::string& profileDirectory,
                                    std::string& error);
bool verifySystemMfaUnlockResources(const fic::platform::PlatformProfile&,
                                    std::string& error);

// Full installed-state verification (package profiles, selection, SSSD
// derivative, prerequisites, effective graph and joint faillock invariants).
// Used after publication, on repeated apply and when confirming a Prepared
// record. Read-only.
bool verifySystemMfaAccountLockout(
    const PamEffectiveStack& account, const fic::platform::PamPlatformConfig& platform,
    std::optional<fic::platform::PamFaillockStrategy> strategy, std::string& error);

bool verifyDebian13SystemMfa(const fic::platform::PlatformProfile& platform,
                             const std::string& profileDirectory,
                             std::string& error);

// Explicit selection-database directory (isolated transaction tests).
bool verifyDebian13SystemMfa(const fic::platform::PlatformProfile &platform,
                             const std::string &profileDirectory, const std::string &stateDirectory,
                             std::string &error,
                             std::optional<std::uint64_t> releasingUnlockOwner = std::nullopt);

// Capability proof for an existing lockout scope under active System MFA.
// This does not add client routes: it checks each requested PAM envelope with
// the existing canonical MFA/auth/account proofs, retaining the caller's scope.
bool verifySystemMfaLockoutScope(const fic::platform::PlatformProfile&,
                                 const std::vector<std::string>&, std::string&);

enum class PamSystemMfaState {
    // Proven absence of every MFA-core resource.
    Absent,
    // Proven complete active state (full active verifier passed).
    Present,
    // Some MFA-core resource exists but the state is incomplete/inconsistent.
    Partial,
    // State cannot be established from trusted reads.
    Unprovable
};

struct PamSystemMfaInspection {
    PamSystemMfaState state = PamSystemMfaState::Unprovable;
    // True when the observed domain carries the FIC SSSD derivative.
    bool sssdDerivative = false;
    // Number of selected MFA-core profiles (before, guard, after).
    unsigned mfaSelectionCount = 0;
    // Number of selected stock `sss` profiles.
    unsigned stockSss = 0;
    std::string detail;
};

PamSystemMfaInspection inspectSystemMfa(const fic::platform::PlatformProfile& platform,
                                        const std::string& profileDirectory,
                                        const std::string& stateDirectory);

// Read-only stock/derivative/effective-rule contract over already parsed
// common-auth entries. The production verifiers, inspection, release proof and
// the regression tests all use this single implementation.
enum class PamSystemMfaSssdRouteKind {
    None,
    Stock,
    Derivative,
    Conflict
};

struct PamSystemMfaSssdRouteInspection {
    PamSystemMfaSssdRouteKind route = PamSystemMfaSssdRouteKind::Conflict;
    std::string detail;
};

PamSystemMfaSssdRouteInspection inspectSssdRouteContract(
    const std::map<std::string, unsigned>& selection,
    const std::vector<PamStackEntry>& entries);

// Post-disable proof: no MFA profile is selected, common-auth has no MFA
// rules (including the inline guard), and no FIC SSSD derivative remains.
bool verifyDebian13SystemMfaAbsent(const fic::platform::PlatformProfile& platform,
                                   const std::string& profileDirectory,
                                   const std::string& stateDirectory,
                                   std::string& error);

// Full release proof for a journal activation domain. When the domain carries
// the FIC SSSD derivative, this additionally requires the stock `sss` profile
// to be selected exactly once and the effective pam_sss.so control to be the
// stock control. `Absent` alone is NOT a release proof for an SSSD domain.
bool verifySystemMfaReleased(const fic::platform::PlatformProfile& platform,
                             const std::string& profileDirectory,
                             const std::string& stateDirectory,
                             const std::vector<std::string>& journalDomain,
                             std::string& error);

// Prerequisite proof shared with the staged SSH backend: TOTP store,
// NSS identity sources and the supported LDAP/SSSD password contract.
bool proveDebian13MfaPrerequisites(const fic::platform::PlatformProfile& platform,
                                   bool hasSssdPasswordRoute, std::string& error);

} // namespace fic::identity::pam

#endif // FIC_PAM_SYSTEM_MFA_TOPOLOGY_H
