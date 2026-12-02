# Debian 13 system-wide MFA — PAM core completion

### Current base

* branch `main`;
* previous commit `2bf03bf7` (`fix(pam): complete Debian 13 system MFA PAM core`);
* current follow-up is committed locally on top of it (not pushed).

### Current task

Follow-up hardening of the Debian 13 system MFA PAM core: SSSD release proof,
Authsucc/Preauth faillock proof, `--force`-free compensation, empty-password
native differential, unified SSSD route contract, deterministic journal fault
injection, dedicated SSSD native scenario.

`IDENTITY_ACCESS/PAM/mfa_required` is **intentionally NOT registered** in the
production policy registry until SSH integration, privileged unlock bridge,
grace window and alternative-route control are implemented.

### Accepted architecture / invariants

* Profiles: `fic-mfa-before` (Primary 50000), `fic-mfa-empty-password-guard`
  (Additional -99998), `fic-mfa-after` (Additional -99999), `fic-sss-failfast`
  (Primary 128, only with SSSD).
* The permanent package hook `fic-empty-password-hook`
  (`substack fic-empty-password`, Additional -100001) is admitted only in the
  neutral or the canonical active guard form; all other substacks are rejected.
* One `pam-auth-update` invocation publishes the topology. `pam-auth-update`
  runs with a cleared environment + explicit `DEBIAN_FRONTEND=noninteractive`
  and a minimal PATH.
* Compensation is **semantic**: `pam-auth-update --force` restores the proven
  original selection, only when the current selection equals the expected new
  one; then selection, effective absence and exact file content/metadata are
  re-proven. FIC never writes captured bytes over unknown state.
* Journal `Applied` write failure after a proven publication does NOT
  compensate: the Prepared record is retained for confirmation.
* `releaseSystemMfa` uses the journal activation domain, not a re-detected
  topology.
* Inspection states: Absent / Present / Partial / Unprovable.
* Guaranteed service catalog excludes `chfn/chsh/cups/ppp` (they inherit
  `common-auth` but their service-specific pre-gates are outside the proven
  guarantee, notably for `Authsucc`).
* Debian 13 trusted authentication bypasses now include `chfn`/`chsh`
  `pam_rootok` (setuid probe).

### Completed

* Audit follow-up defects confirmed by code and fixed:
  SSSD release proof (`Absent` alone is not a release; stock `sss` restoration,
  partial/repeat/mutation-then-error reconciliation), Authsucc/Preauth faillock
  proof (authsuccReached/authsuccDenied, authfail accounting control,
  duplicates, account lockout reachability), compensation without `--force`
  (third-party bytes preserved), empty-password native differential test,
  unified SSSD route contract (stock/derivative/effective graph), deterministic
  `Applied` journal fault seam.
* New transaction/native coverage: external-change conflict, mutation-then-error
  release, stock `sss` restore after a partial release, third-party profile
  preserved, SSSD topology scenario.
* Native Debian 13 (final-followup): 3 strategies × 57 PASS / 0 FAIL / 1 SKIP;
  SSSD scenario 24 PASS / 0 FAIL / 0 SKIP.
* Reproducible native image recipe: `tests/integration/pam-mfa-d13/Dockerfile.native`.

### Changed areas

* `fic/src/modules/identity_access/pam/{PamSystemMfaTopology,PamSystemMfaTransaction,PamControlFlowAnalyzer}.*`
* `fic/src/rollback/MutationJournal.{h,cpp}` (narrow `setStatus` test seam)
* `tests/fic/modules/identity_access/pam/PamSystemMfaTopologyTests.cpp`
* `tests/integration/pam-mfa-d13/{SystemMfaCoreMain.cpp,system_mfa_native.py,run-system-mfa-native.sh,Dockerfile.native}`
* `docs/{system-mfa-d13.md,HANDOFF.md}`; evidence in `docs/native-mfa-d13/final-followup/`

### Validation (actually executed)

* `cmake -S . -B build-mfa-check -DFIC_TARGET_PLATFORM=debian-13`; build `fic`,
  `fic_system_mfa_core_driver`, `fic_mfa_auth_probe`,
  `pam_system_mfa_topology_tests`, `pam_control_flow_analyzer_tests`,
  `rollback_executor_tests` — OK.
* `ctest -R '^(pam_system_mfa_topology_tests|pam_control_flow_analyzer_tests|rollback_executor_tests|pam_packaging_static_checks)$'`
  — 4/4 PASS.
* Native container (real `pam-auth-update`, libpam, `pam_faillock`,
  `pam_google_authenticator`, `libpam-sss`): 3 strategies × 57 PASS / 0 FAIL /
  1 SKIP; SSSD topology 24 PASS / 0 FAIL / 0 SKIP.
* Evidence: `docs/native-mfa-d13/final-followup/` (no credentials/TOTP secrets).
* `git diff --check` — clean.

### Remaining

* Re-register `mfa_required` only after SSH migration/adapter, privileged
  unlock bridge, Grace B and alternative-route control are implemented.
* Real LDAP authentication and GUI/RDP/VNC E2E are still not executed; the SSSD
  native scenario validates the PAM topology/selection, not an LDAP login.
* `PAM_IGNORE` for non-local (SSSD) users is a documented pam_faillock(8)
  behavior; the lockout guarantee is proven for local accounts only.
* Local native matrix SKIP: SSSD derivative is not applicable on the files-only
  route; it is covered by the dedicated SSSD scenario.
