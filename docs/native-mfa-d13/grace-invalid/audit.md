# Invalid desired Grace: разделение apply, release и SSH operations

База: `fd0b497909713cef9b5c8d411620a947ed8ea34d`. G2-E.2 не меняется.
Точные изменённые production/test inputs — [source.json](source.json);
реальные семь Debian13 DEB — [packages.json](packages.json).

## Причина и исправление

Замечание подтверждено. `captureConfiguration()` безусловно требовал валидность
Grace, хотя тот же snapshot нужен release и независимым SSH operations.
Ранее сохранённое `61` поэтому блокировало операции до их собственных proofs.

В существующем `MfaConfiguration` используется `optional<int64_t>`: missing
setting остаётся `0`, configured invalid — `nullopt`. Capture по-прежнему один,
с прежним ModuleConfigFileHandler, parseUnlockGracePeriod, trusted root:fic
IDENTITY_ACCESS/NET snapshots и CAS. Invalid не превращается в `0` и release
не переписывает value. Authority/status/SSH values остаются обязательными.

Проверка наличия typed value перенесена к двум apply entrypoints немедленно после
capture и **до** формирования backend operations. До ensureSsh/ensurePam она уже
завершена. System publisher получает только dereferenced validated value.
Никакие authentication/helper, package inventory, journal или drain контракты
не изменены. Дополнительного reader, backend, owner и recovery engine нет.

| Актуальный call site | Нужен валидный Grace | Остальные proofs |
|---|---|---|
| `PamMfaCoordinator::applyMfa` | Да, до первого backend effect | ENABLE/authority/CAS/System/SSH ownership |
| `applyMfaUnlockGracePeriod` | Да, включая вызов при MFA off | Existing applied identity/graph, authority/CAS |
| `disableMfa` | Нет | Authority/CAS, journal, release preview, durable DISABLE, drain/ACK |
| `preflightMfaUninstall` | Нет; capture при активном SSH owner | PAM/SSH ownership и existing uninstall preview |
| `requiredMfaForOperation` | Нет | Valid NET generation, MFA desired/ownership agreement, Applied phase/managed blocks |
| `releaseSshMfa` | Нет | Fence, generation, durable DISABLE либо uninstall, snapshots/ownership/runtime proofs |
| `proveSshMfaUninstallReleased` | Нет | No active owner, authoritative config/generation |
| `acknowledgeSshMfaDisable` | Нет | Durable DISABLE, AwaitingDisable phase, journal authority/released image |

`proveSshMfaPrepareUninstall` само Grace не читало: его journal/phase checks
не изменены. Остальные перечисленные capture consumers действительно актуальны.
Invalid Grace не отменяет ни одно из независимых предусловий этих операций.

## Автоматизированные проверки

* Расширен существующий ssh_mfa_dependency_tests: missing0, valid -1/0/1/5/60,
  invalid tokens без fallback, production full/companion apply boundaries,
  unloaded-journal DISABLE refusal независимо от Grace, untrusted authority,
  invalid MFA status/SSH conflict, ordinary off-MFA SSH dependency, uninstall
  release proof, active desired без owner refusal, CAS drift.
* Root authority fixture выполнена в одноразовом D13 container с группой fic:
  оба test cases PASS, без внутреннего SKIP. Первоначальный общий запуск без
  группы пропускал root fixture; он не выдаётся за её выполнение.
* Relevant D13 regression CTest20:19PASS/1SKIP (package_pam_hooks_native без
  systemd). Coordinator, System topology/transaction-linked policy, activation,
  Grace decision, SSH apply/rollback, rollback executor и package lifecycle PASS.
  MutationJournal отдельным финальным binary под nobody PASS (DAC context).
* Actual D12/U24/U26/ALTp11: изменённый SSH dependency target собран; root fixture
  с контейнерной fic group PASS на каждой платформе. Полная cross-distro matrix
  не повторялась, реализация MFA других distros не добавлялась.
* Production Debian13 сборка всех семи DEB штатным builder PASS. Финальные inputs
  заморожены до сборки; native frontend также пересобран. Source drift `[]`.
* Python compilation и diffcheck PASS. Raw build/test logs с SHA256/byte counts:
  [evidence/build-logs.json](evidence/build-logs.json).

## Native методика

Dedicated VM `192.168.1.195`, hostname debian13m2, actual Debian13.8; host key
проверен прежним HostKeyAlias192.168.1.196/StrictHostKeyChecking=yes.
Новая baseline `/root/fic-grace-invalid-baseline`,86 files, отдельно от старых.
Тестовые accounts/seeds не создавались. KDE/XFCE/GDM матрицы не повторялись.
Используются реальные production packages, существующий guarded coordinator
frontend и настоящие daemon/CLI operations для `NET/ssh_max_auth_tries`.
Baseline/recovery/transition/cleanup scripts переиспользованы через
[prepare_tools.py](prepare_tools.py): меняется task prefix и явно утверждается
invalid61 перед операцией; drain не изменяется. [native_check.py](native_check.py)
содержит только ограниченные сценарии текущего дефекта.

## Вмешательства и исключённые попытки

* Setup поверх исходных manual FIC profiles встретил dpkg conffile prompt/EOF.
  Configure завершён выбором новой packaged версии (`--force-confnew`), исходная
  manual установка сохранена в private baseline. Это не fresh-install acceptance.
* Fixture сначала выбрала MaxAuthTries6 вне public range1..5. Public validator
  корректно отказал; fixture исправлена на4active/5off, production validation
  не менялась.
* Первая попытка DISABLE не дошла до coordinator: `SSH children did not drain`.
  Recovery timer восстановил PAM; доступ проверен и SSH перезапущен с baseline.
  Failed fixture очищена существующим emergency SKIP mode с writer/PAM proofs,
  private journal pair/config/marker сохранены. Guard потребовал также остановить
  active oneshot fic_get_device_info; после stop emergency purge PASS. Это **не**
  ordinary uninstall proof. Новый cycle явно admitted после REMOVED/dpkgclean,
  отсутствия override/ELF/journal; emergency marker перенесён в failed archive.
* После подтверждения пользователем закрытия SSH найдена старая серверная
  admsys session16:40 peer192.168.1.129:36522, локального клиента не видно.
  Завершена только эта session SIGTERM; listener/drain не изменялись.
* Следующий actual coordinator DISABLE при61 завершился ok/saved, но wrapper
  после успеха попытался снять guard с прежним именем и вернул FAIL. Ошибка моей
  обвязки исправлена, исходный FAIL сохранён отдельно; native проверка повторена.

Финальные результаты release/remove/purge и восстановления перечислены ниже;
аварийный cleanup и guard bookkeeping не подменяют штатную приёмку.

## Финальная native acceptance — PASS

* Valid5 ENABLE → applied5, затем saved invalid61. Grace apply и full MFA apply
  возвращают ошибку. Applied bytes/generation/revision не изменились; PAM files,
  profiles и SSH config сохраняют bytes/inodes, SSH PID неизменён. Runtime trust
  сравнивался по hashes; новая graphical session/FULL здесь не создавалась.
* При active MFA и invalid61 настоящие CLI set/enable/apply MaxAuthTries4 PASS,
  прежний applied context сохранён. Authority/ownership guards не подменялись.
* Повторный **active DISABLE с исправленной обвязкой PASS**: actual coordinator
  rc0, ssh_children_drained=true, invalid_desired_before_operation=61,
  emergency_used=false. Postconditions: desired61 сохранено, applied=0.
* Off-MFA настоящие CLI set/enable/apply MaxAuthTries5 PASS при сохранённом61.
  Valid5 save → ENABLE применяет5 с новой generation; затем desired61 снова
  сохраняется без изменения applied5. Непосредственных store setters нет.
* Финальный **ordinary package remove/purge при active MFA и invalid61 PASS**:
  actual daemon prepare-uninstall / rollback-all97/97, failed0 и
  final_physical_failed0. Remove rc0, REMOVED, exact configuration bytes (включая
  ENABLE и61) и journal/witness retained, main ELF отсутствует до purge.
  Purge rc0, configuration/journal/witness удалены. SSH drain выполнен;
  emergency/override/manual PAM normalization в этом acceptance не использовались.

См. [active-invalid](evidence/active-invalid.json),
[final-disable](evidence/final-disable.json),
[after-disable](evidence/after-disable.json),
[after-purge](evidence/after-purge.json),
[native raw logs](evidence/native-logs.json).
`desired` в generic native frontend output — snapshot **до** DISABLE, `applied`
в ответе — успешное завершение операции, не live activation flag. Live applied=0
и сохранение61 независимо проверены after-disable. В исходных JSON это не
переписывается; прежний контекст frontend output не следует путать с post-state.

Installed v10 daemon/helper/3 PAM modules SHA256 и UID/GID/mode совпали с real DEB,
frontend hash совпал с пересобранным бинарником. Наблюдение записано перед первым
циклом; clean cycle использовал те же frozen DEBs. [Artifact binding](evidence/artifact-binding-check.json).
Whitelist operational logs и public JSON сохранены вне /tmp; SHA/byte counts —
[evidence/manifest.json](evidence/manifest.json). Credentials, screenshots, baseline
и private journal pairs не экспортировались. Тестовые credentials не создавались.

## Итоговая VM и границы

После normal purge восстановлены86 baseline files: SHA256/UID/GID/mode mismatch[].
Исходные manual payload/config/TOTP сохранены и восстановлены; это не утверждение
об отсутствии любых FIC файлов на исходной VM. Package lifecycle REMOVED, dpkg
clean. Original GDM active/default; единственная task-added dependency libnotify-bin
удалена; новых accounts и task units нет. Source taskdir удалён, приватная baseline
и failed evidence сохранены. Independent fresh password TCP SSH +sudo PASS;
собственный multiplex transport после работы закрыт.
[Cleanup](evidence/final-cleanup.json), [postconditions](evidence/cleanup-postconditions.json).
Host PAM/SSH/DE не изменялись.

Реализация и целевая native acceptance завершены. Public MFA/Grace скрыты.
Полные DE/authentication/cross-distro matrices не повторялись: соответствующие
механизмы не менялись. systemd-native package hook SKIP в контейнере; фактический
package lifecycle проверен на VM. G3 не начинался. Известных blockers этого
исправления нет. Статистика diff и полный SHA локального commit — в финальном
сообщении; commit содержит этот audit, SHA не записывается рекурсивно.
