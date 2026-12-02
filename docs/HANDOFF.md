# Debian 13 system-wide MFA — core implementation

### Current base

* branch `main`;
* HEAD `493bce4b227e8530ed5e1d2f7971e1ad0dfe8efe` (clean tree at start).

### Current task

Production `IDENTITY_ACCESS/PAM/mfa_required` for Debian 13: two immutable
`pam-auth-update` MFA bodies published in one `common-auth` generation, early
empty-password guard, FIC SSSD fail-fast derivative, journal-backed
apply/release. Broader research scope is only partially implemented; the exact
boundary is in `docs/system-mfa-d13.md`.

### Accepted architecture / invariants

* `mfa_required` is registered only for `platform.id == "debian-13"`; other
  platforms (including the existing `ssh_mfa_required`) are untouched.
* Profiles `fic-mfa-before` (Primary 50000), `fic-mfa-empty-password-guard`
  (Additional -99998), `fic-mfa-after` (Additional -99999) and
  `fic-sss-failfast` (Primary 128) are package payload, never selected by the
  package. Enable/disable is ONE `pam-auth-update` invocation.
* `pam-auth-update` sorts enabled profiles by descending Priority.
* Single-input selector is the compiled-in catalog
  `sddm:xrdp-sesman:tigervnc:vnc`; unknown services are interactive (fail
  closed for one-field clients).
* SSSD control is `auth_err=ignore user_unknown=ignore default=die`; the stock
  `/usr/share/pam-configs/sss` is never edited and its bytes are pinned.
* Ownership: journal `UndoDisablePamCapability` + exact profile identifiers;
  release through `PamRollback`, no separate ownership engine.

### Completed

* `PamSystemMfaTopology` (renderer, catalog, publication unit, structural +
  symbolic graph proof, installed-state verify/absent verify).
* `PamControlFlowAnalyzer`: `PamMfaForm::SystemTwoBranch`,
  `mfaFactorBeforePrimary` evidence, catalog-fixed selector outcome,
  `proveSystemMfaAuthenticationPaths`.
* `PamSystemMfaTransaction` (single-invocation apply/release, snapshot restore,
  idempotent re-apply).
* `PamMfaRequiredPolicy` + registration + `IDENTITY_ACCESS.conf` default
  (`DISABLE`) + ru/en strings.
* Rollback wiring (`PamRollback`, `RollbackExecutorDeps`, production hooks).
* Debian 13 packaging profiles and staging; packaging static checks.
* Unit test `pam_system_mfa_topology_tests`.

### Changed areas

* `fic/src/modules/identity_access/pam/` (new files + analyzer),
* `fic/src/rollback/`,
* `fic/src/daemon/main_function.cpp`,
* `fic/src/resources/{config,lang}/`,
* `packaging/deb/`,
* `tests/`,
* `docs/system-mfa-d13.md`, `docs/pam-mfa-d13.md`.

### Validation

* `cmake -S . -B build-mfa-check -DFIC_TARGET_PLATFORM=debian-13` — OK.
* `cmake --build build-mfa-check --target fic -j2` — OK.
* `pam_system_mfa_topology_tests` — PASS.
* `pam_control_flow_analyzer_tests` — PASS (no analyzer regression).
* `python3 tests/integration/packaging/PamPackagingChecks.py .` — PASS.
* Not run: native PAM provider matrix, Debian 13 VM E2E, package
  install/upgrade/purge, other-platform full builds.

### Remaining

* `mfa_unlock_grace_period` + grace B store, privileged unlock bridge
  (KDE/XFCE), GDM reauth integration.
* SSH migration `ssh_mfa_required` → `mfa_required` and the dedicated SSH
  renderer SSSD-control fix.
* Native Debian 13 gate and real E2E (needs a disposable VM/snapshot).
* GUI/CLI special editors (generic policy editor already works).
