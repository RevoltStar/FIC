# Debian 13 unified MFA — faillock/SSSD compatibility follow-up

### Current base

* branch main; task base f5d8adfc2251f17d25a2ca386db0ae3bef5b5763;
* one local commit required; no push.

### Current task / accepted contract

* Keep two backends/two MFA journal owners, sole IDENTITY_ACCESS desired state,
  ENABLE SSH -> System -> fresh proof, durable DISABLE -> SSH release/ACK ->
  System release, and existing uninstall graph. No migrations/public registration.
* Unified MFA supports none/preauth_required/preauth_requisite. Authsucc now
  explicitly refuses before adapter admission/journal prepare, no conversion.
  A real post-OTP authsucc prototype worked, but joint production System proof
  with standalone late empty-password guard failed; broader composition not
  included. System PAM core's own accounting semantics are unchanged.
* Applied private SSH ownership pins faillock presence/strategy, including
  SSH-only partial enable. Change it only after MFA disable. Pending owner =>
  RecoveryRequired. Unchanged reapply and ordinary parameters remain allowed.
* Identity -> SSH -> existing PAM provider lock order for activation/release.
* Dedicated SSH pam_sss is fail-fast for provider errors; auth_err/user_unknown
  retain ordinary wrong-password handling. Stock sss and forward-pass unchanged.
* Recovery is phase-specific; no universal automatic recovery. See report table.

### Completed / findings

* All five original production transitions reproduced on baseline packages:
  disable returned success, other applies failed AFTER slot mutation; SSH and
  local PAM still worked, but MFA reapply/disable/uninstall failed. Owners retained.
* Private-owner guard added before activation/release mutation. Six native
  guard cases (five transitions plus SSH-only partial) passed, files/journal
  unchanged on refusal; login, MFA reapply/disable and uninstall passed.
* Final immutable DEB matrix none/preauth_required/preauth_requisite PASS;
  authsucc preflight refusal with unchanged files/journal + remove PASS.
  Real LDAP/SSSD full gate PASS: online, outage PAM9 tally unchanged, local Unix,
  offline cache experiment, cache=false restore/reapply and actual uninstall.
  Real unknown-user pam_sss use_first_pass returned PAM10 (separate probe).
* Parameter test exposed an existing generic-verifier incompatibility with
  MFA guard. Existing PamCapabilityVerifier now accepts an optional existing
  StructuralProof AFTER provider trust/config/semantic checks. Activation and
  option paths use full MFA + per-requested-service canonical auth/account
  proofs. No client route catalog expansion (legacy sshd envelope also checked).
* Typed journal test covers all supported strategy roundtrips, authsucc refusal,
  pending-owner guard, SshReleased/AwaitingDisable restart, actual failed ACK
  persistence and terminal retry. Provider-proof unit checks trust cannot bypass.

### Changed areas

* PamMfaCompatibility, PamCapabilityActivationPolicy, PamOptionPolicy,
  PamCapabilityVerifier, read-only PamSystemMfaTopology scope helper;
* SSH strategy/error-control and analyzer; rollback guard;
* focused tests/CMake, unified native fixture, existing LDAP fixture timeout;
* docs/native-mfa-d13/compatibility-followup report/evidence and MFA docs.

### Validation

* `cmake --build build-mfa-check -j2` full host build PASS.
* Final affected CTest 20/20 PASS; SSH runtime/verified activation outside
  sandbox 2/2 PASS. Commands and logs in compatibility-followup report.
* Final native gates use immutable DEB/ELF copies from
  /tmp/fic-mfa-compat-final; artifact hashes committed in report evidence.
* Five baseline transitions, six guarded cases, three supported complete
  joint MFA configurations, authsucc refusal and real SSSD gate passed.
* Python compilation, runner bash -n, git diff --check PASS.
* Baseline/prototype/guard/final acceptance results are separated under
  docs/native-mfa-d13/compatibility-followup; no secrets exported.

### Remaining / limits

* Admin sequence disable MFA -> public strategy apply required->requisite ->
  re-enable -> real password/key+OTP -> disable -> apt remove PASS.
* No host PAM/SSH/security mutations. Seven prior host environment failures
  and five-distribution matrix not rerun. No AD/IPA/all-domain proof.
* Authsucc unsupported for unified MFA; cache_credentials=true unsupported
  by verified contract; no universal automatic recovery. Recovery table
  distinguishes durable phases and pre-install ACK failure from uncertain
  post-rename persistence. No unlock/Grace B/new client routes/registration.
* Follow-up is packaged as one local logical commit; no push.
