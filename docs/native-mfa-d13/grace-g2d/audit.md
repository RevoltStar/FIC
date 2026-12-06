# G2-D: результаты реализации и native acceptance

Дата: 2026-12-06. Code commit: `808d9fd998b2922a77e0dce54e7a7db11a11194c`. Base: `2d3703ab8129d5f3bb32ae47de255e5f3dfcf318`.
G2-D реализован; native acceptance подтверждён в указанных ниже границах.
Это не завершение всего G2/G3. Публичные MFA/Grace policies остаются скрытыми.
Точные исходники: [source-final.json](source-final.json); пакеты: [rc2-packages.json](rc2-packages.json);
связь сборки/installed module: [artifact-binding.json](artifact-binding.json).
Commit metadata DEB содержит development base; он не подменяет точный snapshot.

| Компонент | Реализация | Production call site | Тест | Результат |
|---|---|---|---|---|
| Initial lifecycle | RootDmHandleState, same-handle pam_set_data | pam_fic_mfa_session begin/tail/setcred/open_session | Lifecycle/module contracts; три настоящих DM | PASS |
| Actual OTP receipt | Existing common-auth gate marks admitted root context | pam_fic_unlock_totp → RootDmPamContext | Missing stage/receipt negatives; actual Google PAM | PASS |
| Initial trust seed | ESTABLISH eligibility, one-shot post-systemd DirectOnly binding | pam_fic_mfa_session::pam_sm_open_session | Native SDDM/KDE, LightDM/XFCE, GDM/GNOME X11 | PASS |
| GDM reauth | Direct binding; PW completion in auth-tail; FULL REINIT refresh | pam_sm_authenticate / pam_sm_setcred | Native 16-case reauth matrix | PASS |
| Cleanup | Exact owned boot/UID/SID/incarnation removal; unconditional pam_end cleanup | pam_sm_close_session + pam_set_data destructor | Logout, late failure, LightDM pam_end(0), later refresh cleanup | PASS |
| Renderer / verifier | Bounded three existing DM roots; FULL/PW symbolic proof; session closure | System topology / publication / auth graph | UNIX/SSSD × three faillock variants; drift/control rejection | PASS |
| Ownership | Existing System owner, projection witness, CAS, compensation/release | PamSystemMfaTransaction / PamUnlockEnvelopePublication | Native apply/reapply/release; production backend | PASS |
| Authority concurrency | Context SH/EX lease; DirectOnly retained through completion | Activation publishers / root and helper completion | Fork/lease tests; real initial FULL under held EX lease | PASS |
| Packaging | D13-only root module, existing install/staging path | fic/CMakeLists.txt + Debian component staging | Seven real DEBs; installed rc2 module hash | PASS |
| Existing KDE/XFCE | Existing helper mechanism retained | fic-unlock-totp / existing outer envelopes | rc2 six-case smoke each + first unlock from initial seed | PASS |
| Uninstall / upgrade | Existing lifecycle checks preserved | Real dpkg scriptlets | Final removal with documented interventions; active upgrade finding below | LIMITED |

## Lifecycle и границы доказательства

Проверены upstream/packaged SDDM 0.21.0+git20250502.4fe234b, LightDM
1.32.0-6+deb13u1 и GDM 48.0-2. LightDM security source delta и SHA проверены:
[lightdm-source.json](lightdm-source.json); принятый дизайн: [design.md](design.md).

Начальный вход всегда FULL. Begin сбрасывает attempt, receipt и candidate, сохраняя
владение уже созданной сессией. Existing common-auth stage отмечает настоящий OTP
путь; required auth-tail после строгого Google правила проверяет receipt и applied
context и сохраняет консервативный BOOTTIME stamp. Это ещё не aggregate success.
Из проверенного lifecycle DM известно, что ESTABLISH вызывается после успешных
обязательных auth/account стадий для initial login. Затем hook после common-session
с настоящим pam_systemd однократно потребляет candidate, связывает фактически созданную
локальную native user session по DirectOnly и только тогда пытается записать G1.
Нет UID fallback, caller-supplied SID, synthetic receipt или новой БД.

Root worker admission проверяет real/effective UID0, установленный executable inode,
root ownership/mode/link count, namespaces и root mount. GID может уже принадлежать
целевому пользователю. Это ограниченный root/package trust boundary, не attestation
бинарника. Неизвестный клиент сохраняет ordinary FULL без trust. Известный управляемый
nonroot subject без approved graph/context получает отказ. UID0 не расширялся до
новой модели G1 subjects.

GDM initial отличают proven unbound worker и отсутствие direct session; reauth требует
положительного DirectOnly binding. Неопределённость допускает только FULL без trust.
GDM игнорирует account и setcred ошибки при reauth. Поэтому обязательная PW completion
находится в auth-tail до возврата pam_authenticate. FULL REINITIALIZE используется
только как доказательство aggregate authentication и возможность optional refresh;
новая account authorization для GDM unlock не заявляется. PW не обновляет timestamp.
Проверки generation/revision/graph/identity/window повторяются при completion.

Candidate потребляется до внешних binding/cache checks. Нулевой stamp после optional
clock/lease failure запрещает запись, но сохраняет initial lifecycle ownership:
последующий настоящий reauth refresh удаляется logout исходного initial handle.
SH lease охватывает final checks/write; EX lease acquired до read/write activation
publishers. Никогда не удерживается во время пользовательского ввода. Existing G1
lock выставляет metadata только исключительно созданному inode, не исправляет чужой.

Close и pam_end удаляют только точную owned identity, независимо от exit status.
При failed close removal pam_end повторяет попытку. Reauth handle ничего не удаляет.
Late session failure может кратковременно создать запись для уже зарегистрированной
сессии; реальный pam_end удаляет её, в том числе LightDM status0.
SIGKILL без PAM callbacks не является normal-cleanup guarantee: один насильственный
LightDM fixture stop оставил физическую запись SID88, тогда как authoritative
GetSession88 уже отсутствовал. Dead identity не проходит G1. Запись сохранена приватно
и удалена только для сброса fixture; это не засчитано как normal logout acceptance.

Renderer сохраняет live common-auth, account/password/session и существующие gates/
wallet. Допускаются только bounded известные session modules/controls, stock priming
jump и SELinux control; arbitrary jumps/sufficient/unknown modules отвергаются.
Не создаются отсутствующие DM services, новые owners или private Primary clones.
Existing System provenance/CAS/witness/release охватывает все три root projections;
approved graph включает session dependencies и установленный worker/module.

## Реально выполненная validation

* Actual Debian13 full configure/build PASS; full CTest260: 255 PASS root, четыре
  systemd-native SKIP, один DAC-dependent MutationJournal fixture FAIL от root.
  Тот же Journal binary PASS от nobody: в подходящих контекстах 256 PASS / 4 SKIP.
  Flags Release `-O1` без NDEBUG: existing assert-based fixture initialization
  иначе отключается. Первый NDEBUG run не засчитан; unrelated tests не переписывались.
* Production Debian13 Release packages собраны отдельно стандартным packaging script:
  семь rc1 и семь финальных rc2 DEB. Runtime code rc2 совпадает с финальной сборкой.
* Actual Debian12/libsystemd252: семь связанных G1/binding/incarnation/decision/
  activation/bridge/root lifecycle тестов PASS, включая настоящий private D-Bus.
* Existing real-libpam Level C: 59/59 PASS, три faillock variants, actual Google,
  legacy/transaction, bad factors/retry/admission/scope/release. Это не native GUI proof.
* Host full D13-profile build PASS. Nonroot CTest259: 244 PASS /14 SKIP /один root-only
  DM fixture refuses nonroot; root fixture проверен в actual D13 full run.
* Новые root lifecycle/module, renderer/semantic matrix, closure drift, lease,
  effective-GID lock и DirectOnly completion tests вошли в финальные проверки.
* Exact raw build/CTest/real-PAM logs сохранены gzip без изменения whitespace,
  original byte counts/SHA в [build-log-manifest.json](evidence/build-log-manifest.json).
  Скрипты VM в vm/; никакой host policy apply не выполнялся.

## Native: отдельные DM и регрессии

Evidence whitelist и SHA: [export-manifest.json](evidence/export-manifest.json).
Все экспортируемые runtime JSON проверены против настоящих private password/seed
до переноса. Screenshots, private baseline и credentials не экспортировались.

* **SDDM/KDE X11**: initial -1/0/1, первый unlock и cleanup — девять наблюдений PASS;
  wrong Primary/OTP, expired-account, optional cache failure, late session failure
  — ещё пять PASS; cancellation — PASS до submit combined input (не доказательство
  отмены уже начавшегося PAM). Финальный rc2 initial seed и шесть helper smoke PASS.
* **LightDM/XFCE X11**: та же девятка и пять negatives PASS; настоящий OTP conversation
  cancel PASS. Late failure подтвердил pam_end0 cleanup. Финальный rc2 initial seed
  и шесть helper smoke PASS. Forced kill fixture caveat описан выше.
* **GDM/GNOME X11**: та же initial/negative матрица и actual OTP cancel PASS. Финальные
  16 reauth cases: wrong PW/OTP, PW retry without extension, cancel, FULL refresh,
  -1 without write, positive window expiry в открытой PW transaction, revision и
  disable/re-enable generation in-flight, recovery, storage failure, initial-owner
  logout после reauth — PASS. Actual gnome-shell проверен, cached XFCE попытка не
  засчитана как GNOME acceptance.
* Четыре rc2 authority cases PASS: EX lease при initial FULL → no trust; реальный
  later FULL reauth → trust; original initial logout удаляет later refresh;
  comment-only common-session graph drift отказывает known worker с верными factors.

Trace source — настоящие installed root workers (`_EXE`, UID/GID, boot, PID), не
подставленные native session данные: [root-worker-traces.json](evidence/root-worker-traces.json).
Harness использует VM-local OCR и kernel Xorg socket mapping лишь для UI transport.
Auto-review отклонил перенос screenshot; изображение не переносилось, работа продолжена
через VM-local OCR и PAM traces, отдельного разрешения не требуется.

## Cleanup и оставшиеся границы

Штатный backend release подтвердил отсутствие System MFA. Реальный package rollback
освободил 97/97 groups. Uninstall потребовал двух уже известных G2-E вмешательств:
stock gdm-smartcard absolute alias временно заменён relative alias с тем же target
inode; только доказанно unreferenced common-*.pam-old сохранены в private quarantine.
После отказа detached-hooks inventory daemon потребовалось снова запустить с
сохранённым UNINSTALLING fence для повторного prepare-uninstall. Затем обычный purge
успешен, без force/adoption/standalone rollback. Автоматический uninstall без ручных
вмешательств не заявляется.

Дополнительно **G2-E**: rc1→rc2 upgrade перезаписал активные private KDE/XFCE envelopes
package templates. Reapply отказал как partial/inconsistent graph; обычные backend
release/reapply восстановили publication. Automatic active-MFA upgrade acceptance
не пройден; общий packaging refactor не включён в G2-D.

Все семь добавленных dependencies удалены, 77 baseline files совпадают по bytes и
metadata, исходный GDM и stock alias восстановлены, recovery disarmed, fixture user/
credentials и новый root module отсутствуют, PAM refs отсутствуют, dpkg audit пуст.
Original manual payload и OLD TOTP baseline сохранены; private baseline не вывозился.
Независимый TCP SSH (без ControlPath) и sudo PASS. Evidence:
[cleanup-final.json](evidence/cleanup-final.json), [fresh-ssh-sudo.txt](evidence/fresh-ssh-sudo.txt),
[purge-final.log.gz](evidence/purge-final.log.gz). Host PAM/SSH/DE не менялись.

Не проверялись и не заявляются: full G3 acceptance, Wayland, suspend/resume, ALT,
enrollment, alternative login routes и общая release-readiness. G2-E package inventory,
active upgrade и оставшиеся G3 checks открыты; публичная регистрация остаётся скрытой.
Самостоятельно выбраны bounded catalog/session proof, auth-tail mandatory boundary
из-за реального GDM contract и narrow context lease; новые daemon/IPC/owner не добавлены.

Diff реализации и contract docs: 27 файлов, +1173/-32 строки; из них код/tests/build
25 файлов, +1084/-26. Evidence и HANDOFF вынесены в отдельный локальный commit. Push не выполнялся.
