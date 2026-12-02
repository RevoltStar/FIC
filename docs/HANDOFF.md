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

* Three audit findings fixed: unique effective `authfail` (recursive count incl.
  nested substacks + per-path `authfailExecutions`), strict whole-control stock
  `pam_sss.so` contract (`success=end`/numeric landing + `default=ignore` +
  `use_first_pass`, rejects `success=ignore`), native stock-profile bytes compare
  against the original captured state.
* Native Debian 13 (final-followup2): 3 strategies × 57 PASS / 0 FAIL / 1 SKIP;
  SSSD scenario 37 PASS / 0 FAIL / 0 SKIP (incl. stock-control negatives and
  stock bytes after ordinary/partial/error release).
* Host: build OK; `pam_system_mfa_topology_tests`,
  `pam_control_flow_analyzer_tests`, `rollback_executor_tests`,
  `pam_packaging_static_checks` — 4/4 PASS.

### Changed areas

* `fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.{h,cpp}`
  (duplicate authfail detection, per-path execution count)
* `fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp`
  (recursive faillock counts, whole-control stock SSSD check)
* `tests/fic/modules/identity_access/pam/PamSystemMfaTopologyTests.cpp`
  (duplicate/nested authfail, valid-jump regression)
* `tests/integration/pam-mfa-d13/system_mfa_native.py` (stock bytes, stock
  control negatives)
* `docs/system-mfa-d13.md`, `docs/HANDOFF.md`; evidence in
  `docs/native-mfa-d13/final-followup2/`

### Validation (actually executed)

* `cmake --build build-mfa-check -j2 --target fic fic_system_mfa_core_driver
  pam_system_mfa_topology_tests pam_control_flow_analyzer_tests
  rollback_executor_tests` — 0 errors.
* `ctest -R '^(pam_system_mfa_topology_tests|pam_control_flow_analyzer_tests|rollback_executor_tests|pam_packaging_static_checks)$'`
  — 4/4 PASS.
* Native container (real `pam-auth-update`, libpam, `pam_faillock`,
  `pam_google_authenticator`, `libpam-sss`): 3 strategies × 57 PASS / 0 FAIL /
  1 SKIP; SSSD 37 PASS / 0 FAIL / 0 SKIP.
* Evidence: `docs/native-mfa-d13/final-followup2/` (no credentials/TOTP secrets).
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
