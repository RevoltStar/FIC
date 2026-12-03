# System-only partial DISABLE: защита faillock

База: `3c3b737754b961adacd179a88e56152ea9cb332b`.
Scope — только Debian 13 unified MFA и compatibility admission обычной
политики `enable_authentication_lockout`. Архитектура координатора, два backend,
два owner, ENABLE/DISABLE ordering и uninstall graph сохранены. SSH/SSSD
topology, поддерживаемые стратегии, другие PAM capabilities, миграции и
публичная регистрация MFA не менялись.

## Причина и воспроизведение

После injected `release-pam` failure SSH owner уже terminal, а System owner
Applied и физическая System MFA остаются при сохранённом DISABLE. Прежний
guard проверял только активный SSH owner и разрешал переход. Composite proof
в `proveEnabled()` выполнялся после `enableStrategy()`, поэтому failed apply
не означал отсутствие физических изменений.

На исходных реальных DEB 0.1.5 воспроизведено:

* Оба owner Applied -> DISABLE с `release-pam` fault -> SSH released/ACK,
  System Applied, конфигурация DISABLE.
* Реальный local PAM: правильные password+OTP дают PAM0 с одним password и
  одним OTP prompt; неверный OTP даёт PAM7.
* Apply `authsucc` возвращает rc1 с `authsucc resets the tally on a path that
  finally fails authentication`, но меняет `fic-faillock-preauth`,
  `fic-faillock-authfail`, `fic-faillock-authsucc`, `fic-faillock-account` и
  journal. Это подтверждённый дефект, а не только предположение по исходникам.

[Baseline результаты](baseline/system-only-results.json),
[до](baseline/system-only-authsucc-before.json) /
[после](baseline/system-only-authsucc-after.json).
`baseline/result.json` означает успешное завершение наблюдательного harness,
а не корректность уязвимого поведения. После разрушившего topology перехода
baseline намеренно не продолжает lifecycle и не выдаётся за acceptance.

## Минимальное исправление

Расширен прежний `checkMfaFaillockCompatibility`, а не создан новый lifecycle:

1. Journal authority proof и прежний SSH guard сохранены.
2. При System owner требуется ровно одна Applied запись без error и без
   незавершённого strategy intent. Pending/неоднозначное состояние или
   отсутствующий/неуспешный read-only proof дают отказ.
3. Production proof использует существующий `preflightSystemMfaRelease`
   (точный journal activation domain), требует Present от полного
   `inspectSystemMfa` и определяет текущую presence/strategy из effective
   `common-auth` через прежний `detectPamFaillockStrategy`. Отсутствие faillock
   рассматривается отдельно, а не угадывается по configuration intent.
4. Запрошенная presence/strategy должна совпасть с доказанной текущей.
   Сохранённый DISABLE не является разрешением на изменение PAM.

Activation вызывает admission под прежними identity -> SSH -> PAM locks
до создания новой mutation и любых вызовов manager mutation/recovery paths.
Rollback lockout использует тот же proof до release. Сравнение стратегии
не перенесено в поздний postcondition. Последующие manager ownership и
composite verification остаются обязательными.

Guard получает read-only proof callback: unit tests проверяют state decisions
без host PAM; оба production callers передают существующий System backend
proof. При активном System owner отсутствие callback означает отказ.
Обычные параметры не проходят через запрет presence/strategy и сохраняют
существующий composite verifier.

| System-only состояние | Результат |
|---|---|
| Applied + фактически preauth_required -> authsucc | Отказ до prepare/мутации |
| Applied + фактически preauth_required -> preauth_requisite | Отказ до prepare/мутации |
| Applied + фактически preauth_required -> disable faillock | Отказ до release/status save |
| Applied + та же доказанная стратегия | Reapply разрешён |
| Applied + ordinary deny parameter | Разрешён при прежних composite checks |
| Prepared / failed release / недоказанная topology | Fail-closed |
| System MFA без faillock -> включить faillock | Отказ; unit проверяет presence contract |
| Оба owner освобождены | Прежний lockout lifecycle, без нового ограничения |

Отдельный `policy set` сохраняет желаемое значение. Отказ последующего apply
не отменяет этот set; гарантия относится к PAM/SSH и ownership journal.

## Native Debian 13 acceptance

Использованы реальные FIC DEB 0.1.6, OpenSSH/libpam и существующий guarded
package-lifecycle runner в disposable rootful systemd-контейнере, без host
mounts/binds и network=none. Не менялись host PAM/SSH/security files.
Идентификаторы артефактов: [artifacts.sha256](artifacts.sha256),
изоляция: [fixed/isolation.json](fixed/isolation.json).

| Проверка | Результат |
|---|---|
| Partial DISABLE через настоящий `release-pam` fault | SSH terminal, один System Applied, DISABLE сохранён; System selection присутствует |
| authsucc / preauth_requisite / disable faillock | Все rc1; before == after по bytes hash, mode, uid, gid |
| Реальная System PAM после каждого отказа | Правильный password+OTP PAM0, неверный OTP PAM7; по одному prompt |
| Неизменённый preauth_required reapply | PASS |
| Изменение deny на 4 | Реальный CLI apply + чтение faillock.conf + PAM: PASS |
| Повторный DISABLE без fault | Оба owner terminal, MFA selection и inline MFA отсутствуют |
| Смена на preauth_requisite после release | Публичный apply PASS |
| Настоящий apt remove | PASS |

[Полные результаты](fixed/system-only-results.json) и
[команды](fixed/commands.log) и [raw PAM/prompt output](fixed/console.log). Для каждого из трёх отказов сохранены
`fixed/system-only-<target>-before.json` / `-after.json`: весь каталог
`/usr/share/pam-configs` (включая stock profiles), `/var/lib/pam`, `/etc/pam.d`,
SSH config/drop-ins и journal files. Их идентичность доказывает неизменность
faillock slots, generated common-* и selection database, отсутствие новых
Prepared records и сохранение owner statuses. Корректность последующей MFA
подтверждается настоящей libpam, а не только равенством снимков.

Stock SSSD не изменяется; harness также сравнивает остальные stock PAM
profiles с исходными bytes. Новых mutation fault mechanisms не добавлялось.

## Host tests и прежние native regressions

* Полная сборка `cmake --build build-mfa-check -j2` — PASS:
  [host/build.log](host/build.log).
* Целевые CTest — 20/20 PASS: [host/ctest-20.log](host/ctest-20.log).
  Тот же набор из предыдущего compatibility report: journal/rollback,
  activation, provider parameter executors, topology/analyzer/coordinator,
  SSH apply/dependency, uninstall ordering и PAM/SSH static checks.
* Новый зарегистрированный journal test проверяет System-only Applied,
  Prepared/failed release, отсутствие proof, actual strategy match/mismatch,
  отсутствие faillock, неизменность journal и снятие ограничения после release:
  [host/journal.log](host/journal.log).
* Повтор прежних шести native guard cases на новых DEB — **6/6 PASS**:
  [regressions/](regressions/). none->required, required->none,
  required->requisite, requisite->required, required->authsucc и SSH-only
  partial required->requisite. В каждом случае отказ оставляет файлы/journal
  прежними, обе реальные SSH chains и local PAM проходят, MFA reapply,
  DISABLE и uninstall успешны. required->requisite также повторно доказывает
  смену после DISABLE, новый ENABLE и обе SSH chains.
* Python compilation и `git diff --check` — PASS перед commit.

Реальный доменный SSSD gate и полная матрица дистрибутивов здесь не повторялись:
renderer/SSSD semantics не менялись. Несвязанные прежние environment failures
не исправлялись. Universal recovery, authsucc support и native crash recovery
каждой journal phase не добавлялись и не заявляются.

## Изменённые файлы

* `PamMfaCompatibility.{h,cpp}` — учёт System owner и fail-closed admission.
* `PamSystemMfaTransaction.{h,cpp}` — read-only compatibility proof на прежнем
  domain/structural verifier и фактической стратегии.
* `PamCapabilityActivationPolicy.cpp`, `RollbackExecutor.cpp` — передача того
  же production proof в apply/release guard без смены lock ordering.
* `MutationJournalTests.cpp`, `tests/CMakeLists.txt` — regression cases и
  линковка существующего System backend в focused activation fixture.
* `unified_cases.py` — новый сценарий прежнего native harness, снимки и
  настоящая PAM/lifecycle проверка.
* MFA docs, fixture README, HANDOFF и этот evidence — только новый contract.

## Воспроизведение

К прежней команде unified gate из
[compatibility report](../compatibility-followup/README.md#validation-и-evidence)
добавить `FIC_MFA_FOLLOWUP_CASE=system-only`. Использовать текущие реальные DEB
и matching `openssh_native_driver`; обязательные `FIC_D13_MFA_*` module/probe
и `FIC_D13_SSH_CUTOVER_*` параметры остаются прежними.
Для наблюдательного воспроизведения дефекта на DEB 0.1.5 использовать
`FIC_MFA_FOLLOWUP_CASE=audit:system-only` со старым matching driver.
Stock и секреты не подменять; runner сам создаёт/удаляет disposable container.
