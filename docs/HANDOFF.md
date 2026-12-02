# Debian 13 system MFA — SSSD failure-path P1

### Current base

* branch `main`;
* task base `a8c4e4d5`;
* this fix is one local commit on top of that base; no push.

### Current task

Close the SSSD failure-path allowlist bypass via direct
`sufficient pam_faillock.so authsucc`. Implementation and requested checks complete.

### Accepted architecture / invariants

* `IDENTITY_ACCESS/PAM/mfa_required` remains intentionally unregistered until
  SSH integration, privileged unlock bridge, Grace B and alternative-route
  control are implemented.
* Stock `/usr/share/pam-configs/sss`, stock/derivative selection mechanism,
  MutationJournal, transaction/compensation/recovery are unchanged.
* Shared raw common-auth SSSD route proof admits only a positive numeric jump
  landing exactly on `required pam_permit.so`, with exactly one `requisite
  pam_deny.so` and optionally `include fic-faillock-authfail` immediately before
  deny. Direct faillock calls, other hooks, substacks and unknown intermediates
  are rejected. Stock and active derivative use the same path proof, with
  separately checked exact control actions. Expanded hook behavior remains
  subject to the existing full MFA graph proof.

### Completed

* Removed module-name-only exceptions for pam_faillock/pam_sss and broad FIC
  hook allowlist; include kind/target and structural position are checked.
* Added inspectSssdRouteContract unit regressions for canonical routes with
  and without a hook, direct sufficient/required authsucc, direct authfail,
  unknown modules, other hooks/substack, missing/optional/required deny.
* Native negatives now run while MFA profiles are active and require SSSD
  topology conflict from active verification and absence verification.
* All temporary common-auth mutations restored in finally and checked for
  exact byte equality, then normal topology accepted again. Stock SSSD profile
  byte equality checked after ordinary/partial/mutation-then-error release.
* Native libpam probe reproduces sufficient/authsucc success after an ignored
  provider failure; both admitted failure paths reject it. Failed SSSD provider
  is modeled with pam_deny/default=ignore, without an LDAP login claim.

### Changed areas

* `fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp`
* `tests/fic/modules/identity_access/pam/PamSystemMfaTopologyTests.cpp`
* `tests/integration/pam-mfa-d13/system_mfa_native.py`
* `docs/system-mfa-d13.md`, this handoff;
  evidence/reproduction in `docs/native-mfa-d13/sssd-failure-p1/`.

### Validation (actually executed)

* `cmake --build build-mfa-check -j2 --target fic fic_system_mfa_core_driver
  pam_system_mfa_topology_tests pam_control_flow_analyzer_tests
  rollback_executor_tests` — PASS.
* `ctest --test-dir build-mfa-check -R '^(pam_system_mfa_topology_tests|pam_control_flow_analyzer_tests|rollback_executor_tests|pam_packaging_static_checks)$' --output-on-failure`
  — 4/4 PASS.
* Final disposable Debian 13 SSSD scenario, real pam-auth-update and
  libpam `1.7.0-5`: **56 PASS / 0 FAIL / 0 SKIP**. Native driver/probe rebuilt
  inside the container from final source.
* Source semantics inspected in Linux-PAM v1.7.0 pam_faillock, handlers and
  dispatcher; links and reproduction in evidence README.
* `git diff --check` — clean.

### Remaining

* No real LDAP authentication or SSH/GUI/RDP/VNC E2E was run in this task.
* No full distribution/strategy matrix was requested or run; previous local
  three-strategy results are retained in `final-followup3/`, not revalidated.
* Host PAM/security state was not modified; native changes stayed in disposable
  containers. No package install on the host. No push.
