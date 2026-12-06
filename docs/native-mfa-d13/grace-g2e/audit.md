# G2-E: итог реализации и native-приёмки

Follow-up invalid desired Grace/release defect and its final acceptance:
[grace-invalid audit](../grace-invalid/audit.md). Historical G2-E results below
are bound to their stated snapshots and do not test release with invalid Grace.

G2-E.2 и G2-E.3 завершены. G2 готов к отдельной полной native-приёмке G3;
публичные MFA/Grace policies остаются скрытыми. Push не выполнялся.
База: `0a60bf52a97d119e7d9d05a934c62bbe68dafe67`.
Локальные E2 commits:
`20dc3a24fdc98f474b1a4043720b042ce94cfb00`,
`33bd98eb9c796b9f805c1a65e2933520d9fdabc1` (locale regression).
E3 — commit, содержащий этот отчёт; точные production inputs зафиксированы в
[source-e3.json](source-e3.json), test inputs — [tests-e3.json](tests-e3.json).
Оба snapshot проверены: drift `[]`. Embedded package commit — база сборки,
а не SHA последующего E3 commit; привязка учитывает snapshot незакоммиченных inputs.

| Дефект или требование | Причина | Выбранное решение | Production call site | Регрессионный тест | Результат |
|---|---|---|---|---|---|
| Неактивный `.pam-old` мешает detach | Все физические файлы считались roots | Пять штатных backups не roots при наличии base; include/substack/alias активирует их | `PamConfiguration::readReferenceInventory`, package hooks, incident verifier, SSH release | Старый/новый D13 reproducer; orphan/included/aliased/unsafe negatives | PASS |
| Stock absolute GDM alias | Не классифицирован штатный alternatives chain | Root-pinned read-only chain, фиксированные leaf names; private SSH snapshot flatten | `PamReferenceAlias`, canonical `ssh.service` snapshot | Dangling/unsafe/replaced target; flag restrictions; actual ENABLE/DISABLE | PASS |
| Active upgrade разрушает private graph | Package и policy одновременно владели четырьмя файлами | Compiled templates + exclusively System-owned DATA_DIR envelopes | System transaction/witness, CMake component install/DEB staging | Active v7→v8 с живой KDE session | PASS |
| Uninstall preflight зависит от locale | Daemon устанавливает ru_RU, stream группирует Priority50000 | `std::locale::classic()` на одном renderer stream | `PamSystemMfaTopology::profileText` | Custom numpunct FAIL до/PASS после; actual daemon remove | PASS |
| Обычный ownership release и remove/purge | Нужны отдельные proofs, не только dpkg success | Existing prepare-uninstall / rollback-all / journal CAS; без override | Daemon + existing package scriptlets | 97/97 release groups, physical failures0; отдельные remove/purge assertions | PASS |
| Внутренний Grace value | Publisher ранее сохранял старое/default значение | Trusted module config → canonical parser → typed desired → existing System publisher | `captureMfaConfiguration`, `applyMfa`, `publishApplied` | Root capture/default/invalid/hidden tests; real ENABLE60 | PASS |
| Duration-only apply | Полный SSH reconcile по контракту перезапускает listener | Scoped entrypoint в существующем coordinator, ownership/graph proof, existing EX lease/CAS | `applyMfaUnlockGracePeriod` → `reviseSystemMfaUnlockGrace` → `noteGracePeriod` | 3DE native, PAM bytes/inodes и SSH PID неизменны | PASS |
| Desired/applied failure | Save нельзя выдавать за publication | Старый applied сохранён при unchanged graph; error после save; retry/idempotency | Existing publication + authority CAS recheck | Busy SH lease, invalid61, retry; real production call sites | PASS |
| Generation/revision/T и in-flight | Изменение value не новая FULL | Та же generation/T; revision только при изменении value; completion recheck | Existing activation store / completion | 3DE окна; GDM revision-in-flight refusal | PASS |
| MFA off / ENABLE / scope | Grace не включает MFA и не возвращает старый trust | mfa_required sole gate; desired60 сохранён off, новая generation при ENABLE | Existing coordinator/System/SSH owners | Off companion no hooks; off GDM password; old trust требует OTP; SSH4 | PASS |

## Архитектурное решение и ownership

Варианты active upgrade и их сравнение: [design.md](design.md).
Выбраны immutable compiled templates и policy-owned active resources: это
устраняет двух writers без изменения принятого upgrade contract. Release/reapply
при upgrade отвергнут: нарушает контракт, завершает activation и меняет auth во
время maintenance. Conffiles/config(noreplace) сохраняют dual ownership и могут
оставить неподтверждённый graph. Post-unpack repair допускает разрушенный graph
до восстановления и требует нового recovery lifecycle.

Package устанавливает только trusted parent directories. System владеет четырьмя
FULL/PASSWORD KDE/XFCE envelopes в DATA_DIR, existing outer witness публикуется до
exclusive create. Release durably удаляет только admitted bodies до удаления
witness; missing under witness допустим для release retry, не для silent repair.
Legacy OTP-only conversation остаётся immutable SHARE_DIR payload. Vendor KDE не
меняется; отсутствующий local KDE override создаётся/удаляется с typed provenance.
Два прежних MutationJournal owners — System и SSH. Третий owner/backend не добавлен.
Shared inventory bounded/read-only; backup-файлы не удаляются, aliases не получают
write admission. Mutation resolver, ownership/CAS и fail-closed proofs сохранены.

## Production configuration/apply

`IDENTITY_ACCESS/PAM/mfa_unlock_grace_period.value`: missing/default `0`, canonical
`-1..60`; companion status игнорируется. Только `mfa_required.status` включает MFA.
Authority root:fic и pinned IDENTITY_ACCESS/NET CAS snapshots предшествуют чтению
через общий ModuleConfigFileHandler; его comment/duplicate semantics сохранены.
ENABLE/full apply передаёт typed desired через System transaction options в
`publishApplied(identity,digest,value)` после semantic/ownership proof.

Value-only entrypoint использует те же identity→SSH→PAM locks, existing read-only
SSH ownership/input proof, один Applied System owner и тот же approved graph.
Он не запускает activation adapter, updater или PAM writes и не заявляет новую
SSH runtime attestation. Graph drift требует полного reconcile. Полный reconcile
сохраняет прежний обязательный SSH restart contract. Runtime helpers/modules
читают только applied state; нового config file, public command или schema нет.
Native frontend вызывает production coordinator и обычный config handler,
не выставляет итоговое applied state вручную; в пакет не устанавливается.

Desired save и applied publication — разные результаты. Busy publisher сохраняет
старое applied и возвращает ошибку, новое desired остаётся сохранённым. При новом/
изменённом graph сохранена fail-closed invalidation. Authority drift после успешной
publication сообщает, что value могло уже примениться, а не обещает rollback.
InstalledNotDurable остаётся authoritative с существующим WARN. Value change
сохраняет generation и last FULL timestamp, меняет revision; idempotency не меняет
revision. DISABLE invalidates applied, ENABLE получает новую generation и последнее
валидное desired. Обязательный Primary не обходится, initial login всегда FULL.

## Реальные packages и native acceptance

Финальные семь production DEB v8/v9 собраны штатным Debian13 builder в actual D13
container. Манифесты [v8](e3-v8-packages.json), [v9](e3-v9-packages.json).
На VM установлены четыре runtime packages: fic, fic-cli, fic-dick, fic-session-agent.
Optional GUI/prelogin собраны, но их runtime acceptance здесь не заявляется.
Пять installed daemon/helper/module files совпали с real v9 DEB по SHA256 и
UID/GID/mode: [binding check](evidence/package-installed-binding-check.json).
`/lib` и `/usr/lib` проверены как один inode на usrmerged VM.

* Clean cycle2 plain apt fresh v6 PASS; final plain apt fresh v9 default0 PASS,
  off companion apply без hooks/applied state, ordinary off purge PASS.
* Active v7→v8 PASS: все четыре active bytes **и inodes** неизменны, module inode
  заменён, session/trust/activation сохранены; full reapply, PW/FULL/PW, logout PASS.
* Off v8→v9 PASS с живой GDM session и физическим старым trust: нет dedicated hooks/
  private envelopes, released state и stock alias неизменны, module заменён.
* SDDM/KDE, GDM/GNOME X11, LightDM/XFCE: initial FULL с positive Grace; 0 FULL,
  -1 PASSWORD; 5/10 от прежнего настоящего T; decrease1 после реальных62s требует
  FULL; busy publication сохраняет старое applied; retry/idempotent; invalid61
  сохранён, но не применён; recovery0 FULL; normal logout удаляет trust.
  Value-only операции сохраняют PAM bytes/inodes и SSH PID. GDM дополнительно:
  revision -1→5 во время authentication отклоняет правильный пароль, новая
  PASSWORD проходит без продления T.
* Epoch: old generation2009774038563; обычный DISABLE, off desired60 и stock
  password-only GDM unlock при старом физическом trust; off upgrade; ENABLE60,
  generation5247883780239. Старый trust требует OTP, FULL refresh/PW/logout PASS.
* Финальный v9 SSH: two-factor success, wrong OTP denied, Primary-only denied,
  repeated FULL success при positive60; graphical trust не создаётся.
* **Штатный active remove/purge v9 через actual locale-aware daemon PASS**:
  prepare-uninstall/rollback-all97/97, final physical failures0; remove rc0,
  REMOVED, configuration bytes и ENABLE сохранены, journal+witness сохранены,
  main ELF отсутствует **до** purge. Purge rc0, config/journal/witness удалены.
  Override/manual PAM normalization/emergency в этом accepted cycle не применялись.

## Вмешательства и неудачные попытки

Их нельзя смешивать с successful acceptance:

1. Исторический manual/nonpristine install потребовал conffile choice; он исключён
   из fresh acceptance. Последующие clean installs — без conffile flags.
2. Первый active v3 remove отказал на preflight из-за locale Priority mismatch,
   оставив INSTALLED. Recovery timer14:58:27 и boot recovery15:00:18–19 восстановили
   PAM; marker позже обновлён15:02, инициатор последнего вызова не установлен.
   Это оставило orphan private files без witness. Только failed fixture очищена
   существующим emergency SKIP override с writer/PAM proofs: первая попытка
   включала уже отсутствующий fic-cli, следующая требовала остановки известных
   auxiliary writers, затем emergency purge PASS. Это **не** normal rollback proof.
   Private failed journal/witness/config/markers сохранены на VM. Cycle2 явно
   допущен только после REMOVED, dpkg clean, отсутствия override/ELF/journal.
3. Native assertion поймал SSH PID change в первом prototype duration apply,
   использовавшем full reconcile. Исправлен scoped companion path; финальные
   3DE проверки неизменности PID PASS. Diagnostic FAIL сохранён.
4. После baseline recovery для XFCE отсутствовал stock lightdm-greeter service.
   Exact-version LightDM1.32.0-6+deb13u1 package reinstall с `--force-confmiss`
   восстановил штатные conffiles перед тестом; fake PAM service не создавался.
5. Epoch DISABLE сначала отказал `SSH children did not drain` до mutation.
   Пользователь остановил временный guard и закрыл все SSH/Remote-SSH; delayed
   coordinator успешно отработал при сохранённых drain guards. Это требовало
   ручного закрытия соединений, не ручного изменения PAM/ownership.

Таким образом, вмешательство **было** в failed cycle/setup и при закрытии SSH.
Успешные active upgrade и active release/remove/purge второго цикла прошли без
ручной нормализации PAM и без аварийного override.

## Автоматизированная validation

* Actual Debian13 full configure/build PASS. Full CTest260: root255PASS,
  4 systemd-native SKIP, 1 DAC-dependent MutationJournal FAIL под root. Тот же
  финальный journal binary PASS под nobody: итог256PASS в подходящих контекстах,
  4SKIP. Пропущены verified_config_service_native_tests,
  daemon_singleton_startup_native, maintenance_preflight_native,
  package_pam_hooks_native (контейнер без systemd). VM package E2E выполнены отдельно.
* Test build Release `-O1` без NDEBUG из-за существующих assert-based fixture
  initialization; production packages отдельно собраны обычным Release builder.
* Real-libpam74/74PASS:59 auth regressions +15 реальных System publisher checks
  по трём faillock strategies, включая no-owner/lease/graph-drift refusal и
  no-PAM-write. Не только unit testing `noteGracePeriod`.
* Actual Debian12, Ubuntu24.04, Ubuntu26.04, ALTp11: шесть затронутых тестов на
  каждой платформе PASS (SSH dependency, System topology, PAM configuration,
  package hooks, incident verifier, verified SSH activation). Это actual images,
  не переключение profile на D13; MFA для других платформ не реализована.
* Python compilation, source/test snapshot drift[], `git diff --check` PASS.
  Raw logs gzip + original byte counts/SHA: [E3 logs](evidence/e3-build-log-manifest.json),
  [E2 logs](evidence/e2-build-log-manifest.json).

## Evidence и восстановление VM

[final-native](evidence/final-native) содержит исходные structured JSON и сжатые
raw package logs, whitelist/byte-count/SHA manifests. VM-local scan проверил их
на fixture credentials до удаления fixture. Финальный transfer archive SHA256
`e7e693170bb07e81a97dd532f6ab5e70da123ccd146c39ba7dcd1977b9d782c2`;
архив повторно не дублируется в git, сохранены проверенные members.
Первый failed cycle: [original archive](evidence/e2-cycle1-public.tar.gz), SHA256
`4ee7a6bdba66f0140550da201fd96c17b0580b23326ee5e8a27c46bc83f4e7ac`.
Screenshots, seeds/passwords, baseline archive и private journals не экспортированы.
Supplemental cleanup имеет отдельный manifest и не выдаётся за исходный whitelist.

VM192.168.1.195: normal packages purged, REMOVED, dpkg audit empty. После этого
восстановлены86 исходных файлов (SHA256/UID/GID/mode mismatch[]), vendor KDE
неизменён, original GDM active/default. Удалены fixture account/TOTP/home/LightDM
fixture data, семь только task-added dependencies, recovery units и taskdir
`/home/admsys/fic-g2e`. Original manual payload/TOTP и старые private baselines,
включая failed-cycle evidence, сохранены. Независимые новое password SSH и sudo
PASS. [Cleanup](evidence/final-native/final-cleanup.json). Host PAM/SSH/DE не менялись.

## Границы и следующий G3

Blockers G2-E отсутствуют. Нет release-ready/public MFA claim. G3 должен отдельно
провести полную согласованную native matrix: live suspend/resume и boot/time
boundaries, прочие GNOME protocol/Wayland paths, расширенные crash/DM/session/
lifecycle/failure combinations и final distribution/package admission.
Enrollment, alternative auth routes, domain-side MFA, RDP/VNC/biometry/smartcard,
GUI/CLI public registration и другие distros не входят в этот scope.
Точечная native validation здесь не заменяет полной G3 acceptance.

Статистику полного diff от base и E3 SHA см. в финальном сообщении и `git show`:
отчёт входит в E3 commit, поэтому его собственный SHA не записывается рекурсивно.
