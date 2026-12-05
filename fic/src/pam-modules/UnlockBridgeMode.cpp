#include "pam-modules/UnlockBridgeMode.h"

namespace fic::identity::pam::unlock {
namespace {

UnlockBridgeModeResult fullMfa(UnlockAuthenticationReason reason,
                               std::string detail,
                               UnlockBridgeTransaction transaction = {}) {
    UnlockBridgeModeResult result;
    result.mode = UnlockAuthenticationMode::FullMfa;
    result.reason = reason;
    result.detail = std::move(detail);
    transaction.decision.mode = UnlockAuthenticationMode::FullMfa;
    transaction.decision.reason = reason;
    transaction.otpReceipt = false;
    result.transaction = std::move(transaction);
    return result;
}

} // namespace

UnlockBridgeModeResult resolveUnlockBridgeMode(
    uid_t callerUid, pid_t callerPid, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths,
    const std::filesystem::path& pamDirectory,
    const MfaAuthGraphOptions& graphOptions) {
    if (callerUid == 0) {
        // Root-owned sessions never carry grace.
        return fullMfa(UnlockAuthenticationReason::NotExistingSessionUnlock,
                       "root sessions never carry unlock grace");
    }
    MfaActivationStore activation(activationPaths);
    const auto applied = activation.read();
    if (applied.status == MfaActivationReadStatus::Valid && applied.state->applied) {
        // Proven applied MFA: continue below.
    } else if (applied.status == MfaActivationReadStatus::Valid) {
        return fullMfa(UnlockAuthenticationReason::MfaDisabled,
                       "MFA is not applied");
    } else {
        // Missing, corrupt or unprovable: the applied state never proves
        // "MFA off", so ordinary full MFA is required.
        return fullMfa(UnlockAuthenticationReason::AppliedStateUnproven,
                       "applied MFA state is unproven: " + applied.detail);
    }

    UnlockBridgeTransaction transaction;
    transaction.mfaApplied = true;
    transaction.activationGeneration = applied.state->generation;
    transaction.configurationRevision = applied.state->revision;
    transaction.approvedGraphDigest = applied.state->graphDigest;

    const auto binding = resolveUnlockSessionBinding(
        sessions, callerPid, callerUid,
        UnlockSessionBindingScope::OwnUidUnlockFallback);
    if (binding.status != UnlockSessionBindingStatus::Bound) {
        // No usable session: the unlock still works, but with full MFA.
        return fullMfa(UnlockAuthenticationReason::SessionUnbound,
                       "no usable session binding: " + binding.detail,
                       std::move(transaction));
    }
    // Approved graph proof: the fingerprint published after the daemon's
    // structural verification must still describe the resources this unlock
    // will actually run through. A changed or unreadable graph is "no proof",
    // never "MFA off".
    MfaAuthGraphSnapshot snapshot;
    std::string graphError;
    if (!readMfaAuthGraphSnapshot(pamDirectory, snapshot, graphError, graphOptions)) {
        return fullMfa(UnlockAuthenticationReason::AppliedStateUnproven,
                       "approved auth graph cannot be re-read: " + graphError,
                       std::move(transaction));
    }
    if (mfaAuthGraphDigest(snapshot) != applied.state->graphDigest) {
        return fullMfa(
            UnlockAuthenticationReason::AppliedStateUnproven,
            "the installed auth graph no longer matches the approved fingerprint",
            std::move(transaction));
    }
    transaction.sessionBound = true;
    transaction.identity = binding.identity;

    UnlockGraceStore store(gracePaths);
    const auto trust =
        store.read(binding.identity, applied.state->generation);

    UnlockGraceFacts facts;
    facts.mfaEnabled = true;
    // The APPLIED value from the authoritative record, never a desired
    // configuration value read here.
    facts.gracePeriodMinutes = applied.state->graceMinutes;
    facts.existingSessionUnlock = true;
    facts.sessionBound = true;
    facts.activationGeneration = applied.state->generation;
    facts.trustStatus = trust.status;
    if (trust.status == UnlockGraceReadStatus::Valid && trust.record.has_value()) {
        facts.trustGeneration = trust.record->activationGeneration;
        facts.lastFullMfaNanoseconds = trust.record->lastFullMfaNanoseconds;
    }
    std::string clockError;
    facts.nowNanoseconds = boottimeNanoseconds(clockError);

    const auto decision = decideUnlockAuthentication(facts);
    UnlockBridgeModeResult result;
    result.mode = decision.mode;
    result.reason = decision.reason;
    result.transaction = std::move(transaction);
    result.transaction.decision = decision;
    result.detail = decision.mode == UnlockAuthenticationMode::PasswordOnly
                        ? "grace applies to this session"
                        : "full MFA is required";
    return result;
}

UnlockBridgeRecheck recheckUnlockBridgeContext(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths) {
    UnlockBridgeRecheck result;
    if (!transaction.sessionBound) {
        result.detail = "the attempt has no proven session binding";
        return result;
    }
    std::string identityError;
    if (!validUnlockSessionIdentity(transaction.identity, identityError)) {
        result.detail = "the attempt carries an invalid session identity: " +
                        identityError;
        return result;
    }
    // Freshness of the ORIGINAL identity (same boot, same incarnation, same
    // owner, still usable). It does not re-prove how it was established, which
    // is why this helper only ever uses the own-UID scope.
    const auto binding =
        recheckUnlockSessionIdentity(sessions, transaction.identity);
    if (binding.status != UnlockSessionBindingStatus::Bound) {
        result.detail = "the session binding is no longer valid: " + binding.detail;
        return result;
    }
    MfaActivationStore activation(activationPaths);
    const auto applied = activation.read();
    if (applied.status != MfaActivationReadStatus::Valid || !applied.state->applied) {
        result.detail = "the applied MFA state is no longer proven";
        return result;
    }
    if (applied.state->generation != transaction.activationGeneration) {
        result.detail = "the MFA activation generation changed during the attempt";
        return result;
    }
    if (applied.state->revision != transaction.configurationRevision) {
        result.detail = "the applied configuration revision changed during the attempt";
        return result;
    }
    if (applied.state->graphDigest != transaction.approvedGraphDigest) {
        result.detail = "the approved auth graph changed during the attempt";
        return result;
    }
    result.consistent = true;
    return result;
}

UnlockBridgeTrustResult publishUnlockBridgeTrust(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths) {
    UnlockBridgeTrustResult result;
    if (!transaction.mfaApplied || !transaction.sessionBound) {
        result.detail = "the attempt is not a full MFA attempt of a bound session";
        return result;
    }
    if (transaction.decision.mode != UnlockAuthenticationMode::FullMfa) {
        // Password-only authentication never creates or extends trust.
        result.detail = "password-only attempts never publish unlock trust";
        return result;
    }
    if (!transaction.otpReceipt) {
        // No actual OTP receipt of THIS attempt: nothing proves full MFA.
        result.detail = "no actual OTP receipt for this attempt";
        result.fatal = true;
        return result;
    }
    const auto context =
        recheckUnlockBridgeContext(transaction, sessions, activationPaths);
    if (!context.consistent) {
        // The attempt ran under a context that is no longer current: it is not
        // a successful full MFA of the current state, so it must fail.
        result.detail = context.detail;
        result.fatal = true;
        return result;
    }
    std::string clockError;
    const auto now = boottimeNanoseconds(clockError);
    if (!now.has_value() || *now == 0) {
        result.detail = "the boot clock is unavailable";
        result.fatal = true;
        return result;
    }
    UnlockGraceRecord record;
    record.session = transaction.identity;
    record.activationGeneration = transaction.activationGeneration;
    record.lastFullMfaNanoseconds = *now;
    UnlockGraceStore store(gracePaths);
    const auto written = store.write(record);
    if (written.status != UnlockGraceWriteStatus::Written &&
        written.status != UnlockGraceWriteStatus::RefusedStale) {
        // Losing the optional trust record only costs the grace period: the
        // unlock itself already succeeded.
        result.detail = "unlock trust was not stored: " + written.detail;
        return result;
    }
    result.written = written.status == UnlockGraceWriteStatus::Written;
    result.detail = result.written ? "unlock trust stored"
                                   : "a newer trust record is already stored";
    return result;
}

} // namespace fic::identity::pam::unlock
