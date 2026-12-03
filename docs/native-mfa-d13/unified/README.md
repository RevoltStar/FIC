# Unified Debian 13 MFA gate

Task base: `0a7b4abc8e9911d7feb3db20b661ed63d0941107`, branch `main`.

## Architecture

```text
IDENTITY_ACCESS.conf: mfa_required.status (single desired state)
  -> internal PamMfaRequiredPolicy / PamMfaCoordinator
     -> SSH MFA backend -> SshVerifiedActivationAdapter -> dedicated PAM
     -> System PAM backend -> PamSystemMfaTransaction -> common-auth
NET.conf: ordinary SSH values -> existing SSH policy and rollback paths
```

Neither MFA policy is registered publicly. There is no CLI/GUI activation,
new journal, migration, dual-read or adoption path. The historical SSH owner
`NET:SshEdit:ssh_mfa_required` remains a private journal identity, not a
configuration key. System MFA retains `IDENTITY_ACCESS:PAM:mfa_required`.

ENABLE holds the existing identity configuration mutex, SSH resource mutex,
then PAM managed-provider lock, in that order. The PAM lock now additionally
excludes other threads while retaining same-thread nesting over the existing
interprocess lease. Both configuration generations remain pinned.

ENABLE runs SSH, System PAM, full PAM verification, then a newly captured SSH
closure and verified runtime activation. System PAM publication invalidates
the earlier SSH snapshot. Reapply does not republish a correct backend;
fresh runtime verification may restart SSH through the existing adapter.
A failed later stage retains successfully established SSH ownership.

DISABLE is a dedicated path through PolicyDisableFlow: read-only ownership
and release preflight; atomic durable IDENTITY_ACCESS DISABLE; existing SSH
release and physical absence proof; AwaitingDisable ACK; existing generic
RollbackExecutor System PAM release and absence proof. Config-save failure
releases nothing. Later failures return saved=true/applied=false. Repeated
DISABLE continues unfinished release, including a failed ACK. An installed
but not durably confirmed config write is reported as saved, never used to
authorize release. Reload follows any saved persistent mutation.

Uninstall uses the existing durable UNINSTALLING fence, preserving ENABLE
values. Fixed internal release nodes participate without registry entries.
Order is SSH MFA -> System MFA -> shared PAM/SSSD providers. The complete
graph and joint MFA preflight run before physical policy release. Failure
blocks dependent providers. Ordinary SSH owners and last-Port ordering stay
intact. System-only partial ownership also blocks SSSD release after SSH ACK.

## Changed areas and responsibilities

| Files | Responsibility |
|---|---|
| `PamMfaCoordinator.{h,cpp}`, `PamMfaLifecycle.cpp` | Thin orchestration, locks, dual config authority, durable save, two backend callbacks |
| `PamMfaRequiredPolicy.{h,cpp}` | Internal unified policy entry point, still unregistered |
| `PamProviderManagedLock.{h,cpp}` | Same lock domain, recursive local thread exclusion plus existing process lease |
| `PamSystemMfaTransaction.{h,cpp}` | Narrow read-only release preflight reusing existing backend proofs |
| `SshMfaPolicy.{h,cpp}` | Extracted backend, unified authority, physical release proof and durable ACK; retained file name/internal owner |
| `Ssh.{h,cpp}`, `SshRollback.cpp` | Ordinary SSH obligation and both generation guards; no absent registry dependency |
| `PolicyDisableFlow.cpp`, `RollbackExecutor.{h,cpp}`, `main.cpp` | Special MFA disable dispatch and truthful partial-save/reload behavior |
| `UninstallRollback.cpp`, `UninstallReleaseOrder.h` | Hidden owners, joint preflight and dependency graph |
| `main_function.cpp`, `NET.conf`, `ru.lang`, `en.lang` | Remove standalone public SSH policy and old configuration key |
| `Debian13Profile.cpp` | Remove orphan chfn/chsh trusted-bypass declarations rejected by profile validation; no new PAM routes |
| `tests/CMakeLists.txt`, `SshApplyRollbackSources.cmake` | Link affected dispatcher consumers and add coordinator target |
| `PamMfaCoordinatorTests.cpp`, `SshMfaDependencyTests.cpp`, `UninstallReleaseOrderTests.cpp`, SSH `static_checks.py` | Order/fault/retry, lock, graph, no-public-policy regressions |
| Native `Driver.cpp`, `CMakeLists.txt`, `unified_cases.py`, `d13_mfa_native.py`, `run-deb.sh` | Guarded internal lifecycle driver plus real PAM/SSH/package tests |
| Native `mfa_cases.py` | Keep component adapter tests; remove obsolete public SSH lifecycle fixture |
| `system_mfa_native.py` | Retain SSSD gate, generate random password and redact credentials in evidence |
| MFA/package/adapter docs, fixture README, HANDOFF | Current contract, reproduction and readiness boundary |

## Native reproduction

Use rootful Docker, a disposable Debian 13 image with systemd, OpenSSH,
libpam, Google Authenticator, SSSD and build dependencies. The existing runner
creates isolated runtime mounts and a loopback-only network. No host PAM/SSH
configuration is mounted or modified. Source is read-only in the build
container; `/build` is a private temporary directory.

Inside the build container:

```sh
bash /src/tests/integration/package-lifecycle/build-deb.sh debian-13 0.1.4
cmake -S /src/tests/integration/verified_config_service/openssh_native \
  -B /build/openssh -DFIC_TARGET_PLATFORM=debian-13
cmake --build /build/openssh --target openssh_native_driver -j2
cmake --build /build --target d13_mfa_probe fic_system_mfa_core_driver fic_mfa_auth_probe -j2
```

On the runner host, with BUILDDIR pointing to that disposable build output:

```sh
FIC_D13_MFA_PACKAGE_LIFECYCLE=unified \
FIC_D13_MFA_PROBE="$BUILDDIR/tests/d13_mfa_probe" \
FIC_D13_MFA_SSH_MODULE="$BUILDDIR/fic/pam_fic_ssh_stage.so" \
FIC_D13_SSH_CUTOVER_DRIVER="$BUILDDIR/openssh/openssh_native_driver" \
FIC_D13_INCIDENT_PAM_MODULE="$BUILDDIR/fic/pam_fic_access.so" \
FIC_D13_SSH_CUTOVER_SCOPE=local \
  bash tests/integration/package-lifecycle/run-deb.sh \
  DEBIAN13_RUNTIME_IMAGE "$BUILDDIR/lifecycle-packages" d13_mfa_native.py
```

The native driver requires the private runner marker, initial user namespace,
private mounts/root, systemd runtime, loopback and daemon.lock. Only that test
binary has fault hooks/internal activation actions. They are absent from the
production API. Password/key/TOTP response files stay in the disposable
container, outside exported evidence. `unified-results.json` exports outcomes,
owner IDs, statuses and SSH phases only.

For the separate real SSSD PAM topology gate set FIC_MFA_DRIVER,
FIC_MFA_AUTH_PROBE, FIC_MFA_PACKAGING, FIC_MFA_EVIDENCE,
FIC_MFA_SCENARIO=sssd, FIC_MFA_STRATEGY=sssd and a random FIC_MFA_SECRET
inside a second disposable Debian 13 container, then execute
`tests/integration/pam-mfa-d13/system_mfa_native.py`.

## Results

* Полная сборка `cmake --build build-mfa-check -j2` — PASS, включая fic,
  CLI, GUI и затронутые test targets. Финальная incremental сборка также PASS.
* Focused host CTest — **12/12 PASS**: coordinator, system MFA topology,
  control-flow analyzer, rollback executor, SSH apply/rollback/dependency,
  uninstall graph, PAM/SSH static, platform profile, D13 topology/stage.
  Команда и результат: [focused-host.log](focused-host.log).
* Host SSH runtime/verified adapter — **2/2 PASS вне sandbox**, без изменения
  host sshd: [ssh-host-unrestricted.log](ssh-host-unrestricted.log).
  В sandbox эти тесты отказали; повтор подтверждает ограничение окружения.
* Debian container SSH runtime + финальный rollback — **2/2 PASS**:
  [ssh-rollback-debian13.log](ssh-rollback-debian13.log).
  Отдельный adapter contract CTest — **1/1 PASS**:
  [ssh-contract-tests.log](ssh-contract-tests.log).
* Полный host CTest: **222 PASS / 9 FAIL / 17 SKIP** из 248,
  [исходный полный лог](full-host.log). Это НЕ полностью зелёный suite.
  Два SSH отказа закрыты повтором выше. Остались отказы socket/broker fixtures
  (prelogin controller/frontend, session event server, incident access client,
  permanent device integration), udev executable trust и требование disposable
  root для display-manager filesystem tests. Они не исправлялись этой задачей;
  SKIP не засчитаны как PASS. Первоначальный NSS lookup failure rollback tests
  при финальном host повторе не воспроизвёлся; финальные host и Debian runs PASS.
* Совместный native gate на финальном source/DEB — **PASS**, без SKIP:
  [runner.log](joint/runner.log), [результаты](joint/unified-results.json),
  [реальные команды и версии](joint/commands.log),
  [изоляция](joint/isolation.json), [хеши DEB](packages.sha256).
  Использованы OpenSSH `10.0p1-7+deb13u4`, libpam `1.7.0-5`.
* Отдельный реальный SSSD PAM gate — **56 PASS / 0 FAIL / 0 SKIP**:
  [result.json](sssd/result.json), [native.log](sssd/native.log), сохранённые
  generated common-auth и selection до/после release.
* Python compilation, `bash -n` runner, `git diff --check` — PASS.

Совместный gate доказал пароль+OTP, ключ+OTP, отказы без второго фактора и с
неправильным OTP, ровно один OTP prompt, реальный локальный pam_authenticate,
faillock tally (ошибка пароля увеличивает, ошибка OTP не увеличивает), повторный
apply без новых owner/повторной PAM publication и fresh proof после изменения
common-auth. `sshd -t`, `sshd -T` и два `-C` контекста проверены реально.
Обычная `ssh_root_login=no` применена через daemon/CLI с активной MFA;
MFA сохранилась, её блок ordinary policy пережил MFA DISABLE.

### Состояния MutationJournal в совместном прогоне

| Сценарий | SSH owner | System PAM owner | Результат |
|---|---|---|---|
| Foreign slot / ошибка первого SSH шага | отсутствует | отсутствует | отказ, нет adoption |
| Ошибка PAM после SSH | id 4 Applied | отсутствует | partial; SSH сохранён |
| Ошибка final SSH proof | id 4 Applied | id 5 Applied | overall failure; оба сохранены |
| Повторный apply / изменение common-auth | те же id 4/5 | те же id 4/5 | PASS, без новой публикации |
| Drift / несовпадение редактора config / save fault | id 4 Applied | id 5 Applied | saved=false, оба сохранены |
| Ошибка SSH release после durable DISABLE | id 4 Applied | id 5 Applied | saved=true, applied=false |
| Ошибка ACK после физического detach | id 4 AwaitingDisable | id 5 Applied | provenance сохранён |
| Ошибка PAM release после ACK | id 4 RolledBack | id 5 Applied | saved=true, applied=false |
| Повторный DISABLE / ещё один DISABLE | id 4 RolledBack | id 5 RolledBack | saved=true, applied=true |
| Повторный ENABLE | новый id 7 Applied | новый id 8 Applied | PASS, история id 4/5 сохранена |
| Реальный apt remove | id 7 RolledBack | id 8 RolledBack | REMOVED, нет активных MFA owners |

После `apt-get -y remove fic` проверены физическое отсутствие dedicated PAM
files и MFA managed blocks, точное сохранение IDENTITY_ACCESS.conf, неизменные
stock sss bytes, terminal journal statuses и durable package state REMOVED.
Uninstall не использовал административный DISABLE и не менял ENABLE values.

При разработке native gates нашли два исправленных дефекта: неверное применение
snapshot-save API к ModuleConfigFileHandler и неисполняемый askpass под `/run`.
Более ранние failed attempts не выданы за PASS; опубликован успешный повтор
финального source, включая отказ до записи при inline-commented status.

## Remaining readiness boundary

The unified internal infrastructure does not enable public `mfa_required`.
Privileged unlock bridge, Grace B (`mfa_unlock_grace_period`) and remaining
alternative-route control are still required. No new RDP/VNC/PAM route,
five-distribution matrix or real LDAP-backed combined SSH login is claimed.
The SSSD gate proves real PAM topology/provider-failure handling, not LDAP
server availability. Host PAM, host SSH, package installation and policy apply
were never used for runtime validation. No push.
