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
    const UnlockGraceStorePaths& gracePaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions, UnlockSessionBindingScope bindingScope) {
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

    // Approved graph proof: the fingerprint published after the daemon's
    // structural verification must still describe the resources this unlock
    // runs through. A changed or unreadable graph is "no proof".
    MfaAuthGraphSnapshot snapshot;
    std::string graphError;
    if (!readMfaAuthGraphSnapshot(graphPaths, snapshot, graphError, graphOptions))
        return fullMfa(UnlockAuthenticationReason::AppliedStateUnproven,
                       "approved auth graph cannot be re-read: " + graphError,
                       std::move(transaction));
    if (mfaAuthGraphDigest(snapshot) != applied.state->graphDigest)
        return fullMfa(
            UnlockAuthenticationReason::AppliedStateUnproven,
            "the installed auth graph no longer matches the approved fingerprint",
            std::move(transaction));

    transaction.authenticationGraphProven = true;
    transaction.transactionServices = snapshot.transactionServices;
    transaction.callerUid = callerUid;
    transaction.callerPid = callerPid;
    transaction.bindingScope = bindingScope;
    const auto binding = resolveUnlockSessionBinding(
        sessions, callerPid, callerUid, bindingScope);
    transaction.bindingStatus = binding.status;
    if (binding.status != UnlockSessionBindingStatus::Bound) {
        // No usable session: the unlock still works, but with full MFA.
        return fullMfa(UnlockAuthenticationReason::SessionUnbound,
                       "no usable session binding: " + binding.detail,
                       std::move(transaction));
    }
    transaction.sessionBound = true;
    transaction.fallbackBinding = binding.usedOwnUidFallback;
    transaction.identity = binding.identity;

    UnlockGraceStore store(gracePaths);
    const auto trust = store.read(binding.identity, applied.state->generation);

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
    result.transaction.facts = facts;
    result.detail = decision.mode == UnlockAuthenticationMode::PasswordOnly
                        ? "grace applies to this session"
                        : "full MFA is required";
    return result;
}

UnlockBridgeRecheck recheckUnlockBridgeContext(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions) {
    UnlockBridgeRecheck result;
    if (!transaction.authenticationGraphProven || !transaction.mfaApplied) {
        result.detail = "the authentication graph was not proven";
        return result;
    }
    if (transaction.sessionBound) {
        const auto binding =
            resolveUnlockSessionBinding(sessions, transaction.callerPid, transaction.callerUid,
                                        transaction.bindingScope);
        const auto &original = transaction.identity;
        const auto &current = binding.identity;
        if (binding.status != UnlockSessionBindingStatus::Bound ||
            binding.usedOwnUidFallback != transaction.fallbackBinding ||
            current.bootId != original.bootId || current.uid != original.uid ||
            current.sessionId != original.sessionId ||
            current.sessionIncarnation != original.sessionIncarnation ||
            recheckUnlockSessionIdentity(sessions, original).status !=
                UnlockSessionBindingStatus::Bound) {
            result.detail = "the original direct/unique session binding is no longer proven";
            return result;
        }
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
    // The resources themselves, not only the recorded string: a file that
    // changed after publication invalidates the proof even if the record still
    // holds the old digest.
    MfaAuthGraphSnapshot snapshot;
    std::string graphError;
    if (!readMfaAuthGraphSnapshot(graphPaths, snapshot, graphError, graphOptions)) {
        result.detail = "the auth graph cannot be re-read: " + graphError;
        return result;
    }
    const std::string digest = mfaAuthGraphDigest(snapshot);
    if (digest != applied.state->graphDigest ||
        digest != transaction.approvedGraphDigest) {
        result.detail = "the approved auth graph changed during the attempt";
        return result;
    }
    result.consistent = true;
    return result;
}

UnlockBridgeRecheck completePasswordOnlyAttempt(
    const UnlockBridgeTransaction& transaction, uid_t callerUid, pid_t callerPid,
    UnlockSessionSource& sessions, const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions) {
    UnlockBridgeRecheck result;
    std::string leaseError;
    MfaActivationContextLease lease(activationPaths,false,leaseError);
    if(!lease.held()) { result.detail="completion context lease unavailable: "+leaseError;return result; }

    if (transaction.decision.mode != UnlockAuthenticationMode::PasswordOnly) {
        result.detail = "the attempt was not a password-only attempt";
        return result;
    }
    if (!transaction.sessionBound) {
        result.detail = "the password-only attempt has no session binding";
        return result;
    }
    const auto context = recheckUnlockBridgeContext(transaction, sessions, activationPaths,
                                                    graphPaths, graphOptions);
    if (!context.consistent)
        return context;
    // Re-resolve from scratch: mode, identity, activation, revision and the
    // positive window are all re-evaluated with the CURRENT facts.
    const auto current = resolveUnlockBridgeMode(
        callerUid, callerPid, sessions, activationPaths, gracePaths, graphPaths,
        graphOptions, transaction.bindingScope);
    if (current.mode != UnlockAuthenticationMode::PasswordOnly) {
        result.detail = "grace is no longer applicable: " + current.detail;
        return result;
    }
    if (current.transaction.activationGeneration != transaction.activationGeneration ||
        current.transaction.configurationRevision != transaction.configurationRevision ||
        current.transaction.approvedGraphDigest != transaction.approvedGraphDigest) {
        result.detail = "the applied MFA context changed during the attempt";
        return result;
    }
    const auto& identity = current.transaction.identity;
    const auto& original = transaction.identity;
    if (identity.bootId != original.bootId || identity.uid != original.uid ||
        identity.sessionId != original.sessionId ||
        identity.sessionIncarnation != original.sessionIncarnation) {
        result.detail = "the session binding changed during the attempt";
        return result;
    }
    // G1's contract re-evaluation: it never weakens a FULL decision and never
    // rewrites the credentials; a no-longer-justified PASSWORD decision rejects
    // the attempt.
    const auto recheck =
        recheckUnlockGrace(transaction.decision, current.transaction.facts);
    if (!recheck.applicable) {
        result.detail = "the grace window expired before the attempt completed";
        return result;
    }
    result.consistent = true;
    return result;
}

UnlockBridgeTrustResult publishUnlockBridgeTrust(
    const UnlockBridgeTransaction& transaction, UnlockSessionSource& sessions,
    const MfaActivationPaths& activationPaths,
    const UnlockGraceStorePaths& gracePaths, const MfaAuthGraphPaths& graphPaths,
    const MfaAuthGraphOptions& graphOptions) {
    UnlockBridgeTrustResult result;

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
    std::string leaseError;
    MfaActivationContextLease lease(activationPaths,false,leaseError);
    if(!lease.held()) {
        const auto checked=recheckUnlockBridgeContext(transaction,sessions,activationPaths,graphPaths,graphOptions);
        result.fatal=!checked.consistent;
        result.detail=checked.consistent?"optional trust context lease unavailable: "+leaseError:checked.detail;
        return result;
    }
    const auto context = recheckUnlockBridgeContext(
        transaction, sessions, activationPaths, graphPaths, graphOptions);
    if (!context.consistent) {
        result.detail = context.detail;
        result.fatal = true;
        return result;
    }
    if (!transaction.sessionBound) {
        result.detail = "full MFA proven without a usable session; no trust stored";
        return result;
    }
    std::string clockError;
    const auto now = boottimeNanoseconds(clockError);
    if (!now.has_value() || *now == 0) {
        result.detail = "the boot clock is unavailable; optional trust not stored";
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
