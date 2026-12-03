# Debian 13 MFA — System-only partial DISABLE guard

### Current base

* branch main; task base 3c3b737754b961adacd179a88e56152ea9cb332b.
* One local commit requested; no push.

### Current task / accepted invariants

* Protect faillock presence/strategy while either private MFA owner remains.
  Saved DISABLE and terminal SSH owner do not release an active System owner.
* Preserve two backends/two owners, coordinator ordering, identity -> SSH -> PAM
  locks, uninstall graph, SSH/SSSD topology and supported MFA strategies.
* System reapply requires singleton Applied/error-free ownership, existing
  journal domain proof, full Present topology proof and actual current faillock
  strategy matching request. Pending/unproven state fails closed.
* Ordinary faillock parameters retain existing composite checks. No registration,
  migrations, authsucc support or universal recovery.

### Completed

* Baseline real DEB 0.1.5: release-pam fault leaves System Applied and DISABLE;
  authsucc apply rc1 nevertheless changes four PAM slots and journal.
* Expanded existing compatibility guard before prepare/mutation and rollback
  release. Existing System transaction proofs reused; no new transaction engine.
* New native real DEB 0.1.6 scenario PASS: all three refusals have byte-hash and
  metadata-identical PAM profiles/selection/generated files/SSH/journal;
  real password+OTP succeeds, wrong OTP denied after each refusal.
* Same-strategy reapply, deny=4, repeated DISABLE, subsequent public strategy
  change and real apt remove PASS. Stock profiles preserved.
* New registered journal unit covers System-only ownership phases, no/mismatched
  proof, absent faillock and terminal release.

### Changed areas

* PamMfaCompatibility, read-only PamSystemMfaTransaction compatibility proof;
  activation/rollback callers, focused CMake/test and unified_cases.py.
* MFA docs and docs/native-mfa-d13/system-only-faillock report/evidence.

### Validation

* Full `cmake --build build-mfa-check -j2` PASS.
* Related host CTest 20/20 PASS; journal test explicitly reports new case PASS.
* Baseline observational and fixed System-only native Debian 13 runs completed.
* Final artifact hashes and file manifests are saved with evidence.
* Six prior native guard regressions 6/6 PASS on final packages, including
  SSH-only partial ENABLE; both SSH chains/local PAM/reapply/disable/remove
  and post-disable strategy change/reenable retained.
* Python compilation and git diff --check PASS.

### Remaining / limits

* Changes packaged as one local commit; no push.
* Host PAM/SSH/security untouched; no other distro matrix, unrelated environment
  failures, fresh real domain SSSD gate or phase-by-phase native crash recovery.
