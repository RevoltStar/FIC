# Debian 13 unified internal MFA

### Current base

* branch `main`; task base `0a7b4abc8e9911d7feb3db20b661ed63d0941107`;
* this task is one local implementation commit on the task base; no push.

### Current task

Unify internal SSH and System PAM MFA lifecycle under
`IDENTITY_ACCESS/PAM/mfa_required`, preserving both specialized backends.

### Accepted architecture / invariants

* Sole desired state: trusted `IDENTITY_ACCESS.conf` mfa_required.status.
  Ordinary SSH values stay in NET.conf. No migration or dual-read.
* Neither MFA policy is registered publicly. The old NET toggle/default and
  translations are removed. Historical SSH journal owner is internal only.
* Two existing journal owners, no coordinator journal record.
* ENABLE: SSH -> System PAM -> PAM proof -> freshly captured SSH closure and
  verified runtime. Partial failure retains established SSH ownership.
* DISABLE: read-only preflight -> atomic durable DISABLE -> SSH release and
  physical absence -> AwaitingDisable ACK -> RollbackExecutor System PAM
  release/absence proof. Failed save releases nothing; partial release returns
  saved=true/applied=false. Repeated DISABLE continues release/ACK.
* Lock order: identity configuration mutex -> sshResourceMutex -> existing PAM
  managed-provider domain. Local recursive exclusion complements its existing
  process lease; no new lock domain. Both config generations are pinned.
* Uninstall keeps ENABLE values, uses UNINSTALLING fence and fixed hidden
  owner nodes: SSH -> System MFA -> shared PAM/SSSD. System-only partial
  ownership also retains SSSD. Ordinary SSH/last-Port ordering is preserved.
* Existing PAM core, SSSD/authfail P1 proofs, SSH adapter/renderer and backend
  compensation semantics are retained.

### Completed

* Internal coordinator, ordinary SSH obligation, guarded disable dispatch,
  truthful saved-state reload, hidden-owner uninstall graph/preflight.
* Coordinator order/fault/retry/thread exclusion tests and graph regressions;
  obsolete public SSH lifecycle fixture replaced by unified native gate.
* Real joint PAM/OpenSSH gate passed, including one OTP, local PAM, tally,
  partial apply/disable/ACK retries and real apt remove with active hidden
  owners; final repeat also proved terminal journal states and REMOVED.
* Real SSSD PAM topology gate: 56 PASS / 0 FAIL / 0 SKIP.
* Native packaging exposed a pre-existing Debian 13 profile inconsistency:
  orphan chfn/chsh trusted-bypass declarations failed profile validation.
  Removed only those declarations; effective auth scope/routes unchanged.

### Changed areas

* identity_access/pam coordinator, policy wrapper, provider lock and narrow
  read-only System PAM release preflight;
* net/ssh backend, ordinary policies and rollback; daemon disable/uninstall;
* tests/CMake/native drivers, MFA/package docs and evidence.
* Detailed file responsibilities and reproduction:
  `docs/native-mfa-d13/unified/README.md`.

### Validation

* Production fic and real Debian 13 DEBs built in isolated container.
* Full Debian 13 profile host build (fic/CLI/GUI/tests) PASS. Focused CTest
  12/12 PASS; SSH runtime/verified adapter outside sandbox 2/2 PASS.
* Final host rollback test PASS; final Debian rollback/SSH runtime 2/2 PASS.
  An earlier host NSS lookup failure did not recur; no host identity changes.
* Full host CTest: 222 PASS / 9 FAIL / 17 SKIP; two SSH failures passed outside
  sandbox. Remaining socket/broker, udev trust and root-DM fixture limitations
  documented in unified report; not a fully green full suite.
* ssh_verified_activation_tests: 1/1 PASS in Debian build container.
* Python compilation, bash -n runner and git diff --check passed.

### Remaining

* SSH integration is implemented internally; mfa_required MUST remain
  unregistered until privileged unlock bridge, Grace B and remaining
  alternative-route gates close. These are outside this task.
* No real LDAP-backed combined SSH login, GUI/RDP/VNC or five-distro matrix
  claimed. Separate SSSD gate uses real PAM provider-failure modeling.
* No host PAM/SSH/security mutations or host package install. No push.
