# Debian 13 system-wide MFA — PAM core completion

### Current base

* branch `main`;
* previous commit `af9a8706` (`feat(pam): Debian 13 mandatory system MFA core topology`);
* current work is committed locally on top of it (not pushed).

### Current task

Production PAM core for Debian 13 system-wide MFA: audit fixes, real
`pam-auth-update` transaction with semantic compensation, full active verifier,
inspection states, rollback enrollment, joint faillock proof, native Debian 13
matrix.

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

* All P1/P2 audit defects confirmed by code and fixed:
  P1-1 substack compatibility, P1-2 rollback enrollment, P1-3 policy
  unregistered, P1-4 semantic compensation, P1-5 unified full verifier on
  repeated apply, P1-6 inspection states, P1-7 joint faillock proof, P2-8 SSSD
  numeric jump proven semantically (no literal pinning), P2-9 duplicate block
  counting.
* New transaction regression/native driver
  `tests/integration/pam-mfa-d13/SystemMfaCoreMain.cpp` and
  `fic_mfa_auth_probe` (`auth.c`).
* Native Debian 13 matrix: 3 faillock strategies × 44 PASS / 0 FAIL / 2 SKIP.
* Docs rewritten: `docs/system-mfa-d13.md`, pointer in
  `docs/pam-mfa-d13.md`.

### Changed areas

* `fic/src/modules/identity_access/pam/{PamSystemMfaTopology,PamSystemMfaTransaction,PamControlFlowAnalyzer}.*`
* `fic/src/rollback/{MutationJournal.cpp,RollbackExecutor.cpp,PamRollback.cpp,*.h}`
* `fic/src/daemon/main_function.cpp` (registration removed)
* `fic/src/platform/profiles/Debian13Profile.cpp` (chfn/chsh bypass)
* `fic/CMakeLists.txt`, `tests/CMakeLists.txt`, `tests/fic/...`,
  `tests/integration/pam-mfa-d13/`
* `docs/{HANDOFF.md,system-mfa-d13.md,pam-mfa-d13.md}`

### Validation (actually executed)

* `cmake -S . -B build-mfa-check -DFIC_TARGET_PLATFORM=debian-13`; build `fic`,
  `fic_system_mfa_core_driver`, `fic_mfa_auth_probe`,
  `pam_system_mfa_topology_tests`, `pam_control_flow_analyzer_tests`,
  `rollback_executor_tests` — OK.
* `ctest -R '^(pam_system_mfa_topology_tests|pam_control_flow_analyzer_tests|rollback_executor_tests|pam_packaging_static_checks)$'`
  — 4/4 PASS.
* Native container (`localhost/fic-d13-mfa-runtime:local`, real
  `pam-auth-update`, real libpam/pam_faillock/pam_google_authenticator):
  3 strategies × 44 PASS, 0 FAIL, 2 SKIP.
  Evidence: `docs/native-mfa-d13/final/`.
* `python3 tests/integration/packaging/PamPackagingChecks.py .` — PASS.
* `git diff --check` — clean.

### Remaining

* Re-register `mfa_required` only after SSH migration/adapter, privileged
  unlock bridge, Grace B and alternative-route control are implemented.
* Native SKIPs: SSSD derivative (no `sss` selected in the local files-only
  native route) and deterministic Applied-fsync fault injection; real
  LDAP/SSSD authentication and GUI/RDP/VNC E2E were not executed.
* `mfa_unlock_grace_period` is not implemented.
