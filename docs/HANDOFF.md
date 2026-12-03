# PAM activation policy — System MFA guard moved into platform composition

### Current base

* branch main; base commit `47e8287e4bc53aface39e9a26a9239b6bdcf9406`.
* One local commit for this task; no push.

### Current task

`platform_profile_static_checks` failed on all five platforms because the generic
`PamCapabilityActivationPolicy` branched on `makeBuildPlatformProfile().id ==
"debian-13"`.

### Accepted architecture / invariants

* The applicability of the MFA/faillock compatibility guard is a platform
  composition property: `PamPlatformConfig::systemMfaFaillockCompatibilityGuard`,
  set only by `Debian13Profile.cpp` (the composition that owns the System MFA
  backend).
* The guard proofs are supplied through
  `PamCapabilityActivationPolicyOptions::systemMfaProofs` by the registry
  (`initPolicyRegistry`) from the same `PlatformProfile` used for registration.
  The generic policy never reads the global build profile.
* Missing proofs on a composition that declares the guard fail closed with an
  explicit diagnostic; a composition without the guard performs no gating and
  keeps the previous behaviour.
* Lock order stays identity -> SSH -> PAM; the guard still runs before
  `prepareMutation`, and apply/rollback consistency is unchanged.

### Completed

* `PamCapabilityActivationPolicy` no longer contains any platform identifier or
  `makeBuildPlatformProfile` use; the SSH/PAM provider locks, journal ownership
  and `checkMfaFaillockCompatibility` are unchanged.
* Composite scope proof (`verifySystemMfaLockoutScope`) now comes from the
  composition proofs instead of the build profile and fails closed when absent.
* `PamCapabilityActivationPolicyTests` supplies the production-equivalent proofs
  and asserts the guard selection per profile; `PlatformProfileTests` asserts the
  flag for the built profile; `static_checks.py` forbids the build-profile
  dependency and enforces single ownership of the flag.

### Changed areas

* `fic/src/platform/PlatformProfile.h`, `fic/src/platform/profiles/Debian13Profile.cpp`
* `fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.{h,cpp}`
* `fic/src/daemon/main_function.cpp`
* `tests/fic/modules/identity_access/pam/PamCapabilityActivationPolicyTests.cpp`,
  `tests/fic/platform/PlatformProfileTests.cpp`, `tests/fic/platform/static_checks.py`

### Validation

* `platform_profile_static_checks`, `platform_profile_tests`,
  `pam_capability_activation_policy_tests`, `pam_dependency_contract_tests` PASS on
  debian-13 and on a second ubuntu-24.04 build.
* Journal/MFA coordinator/apply/rollback subset 14/14 PASS.
* Full local CTest 247/248; the single failure is
  `display_manager_transaction_tests`, which aborts on its own
  `geteuid()==0` disposable-root-container guard (environment, unrelated).

### Remaining / limits

* Debian 13 native DEB regressions (SSH-only and System-only partial ownership)
  were not re-run locally: they need real FIC DEBs plus a Debian 13 runtime
  container; CI covers them after push.
