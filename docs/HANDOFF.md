# HANDOFF

## Current base

* branch: `main`
* последний проверенный коммит-предок: `993a7389`
* текущая работа: локальный коммит «full privileged unlock transaction»
  (см. `git log -1`); push не выполнялся

## Current task

Grace B (MFA unlock grace) для Debian 13. Сделаны G2-A, G2-B, G2-C
(private envelopes + renderer/verifier + approved graph), G2-E.1.
Не сделаны: G2-D (initial login, GDM reauth), активация outer envelopes
(ждёт native), внутреннее значение политики.

## Accepted architecture / invariants

* Grace B = `IDENTITY_ACCESS/PAM/mfa_unlock_grace_period` (−1 / 0 / 1..60).
  Пароль проверяется всегда; password-only не создаёт и не продлевает доверие;
  доверие изолировано boot ID + UID + SID + incarnation + activation generation;
  `0` не использует доверие; `-1` требует доказанного unlock существующей сессии.
* Одна привилегированная транзакция на попытку: helper сам запускает
  фиксированный private envelope с **абсолютным** `@include
  /etc/pam.d/common-auth` и сам получает aggregate result. Private Primary clone
  отсутствует. Adapter только проксирует conversation (один fork/exec).
* Actual OTP receipt ставит root-only `pam_fic_unlock_stage.so role=receipt` в
  tail full-envelope; skip decision — `role=skip` в head password-envelope. Оба
  принимаются только от установленного SUID helper (`/proc/self/exe` inode).
* Доверие пишется только при aggregate success + receipt + совпадении
  generation/revision/identity/digest; ошибка записи — потеря окна, не отказ auth.
* Approved graph digest покрывает реальные каталоги: `/usr/share/pam-configs`
  (3 профиля), `/etc/pam.d` (common-auth, kde, xfce4-screensaver),
  `<share>/unlock-pam*` (4 envelope + OTP-only).
* Outer envelopes KDE/XFCE **не активированы**: renderer/verifier готовы, но
  публикация в `/etc/pam.d` не выполняется до native-проверки.
* Публичная регистрация `mfa_required`/`mfa_unlock_grace_period` остаётся скрытой.

## Completed

* G1 (`629d29c3`, `f209ca16`), G2-A (`2a740142`), G2-B/C.1 proto (`98a8bb82`,
  `bb3e021a`), packaging runtime dir (`993a7389`).
* Полная привилегированная транзакция (`UnlockTotpHelper`,
  `pam_fic_unlock_totp`, новый `pam_fic_unlock_stage`), private envelopes +
  install rules, `PamUnlockEnvelopeRenderer` (render+verify), approved graph по
  реальным путям, `completePasswordOnlyAttempt`, честная диагностика
  инвалидации applied state.
* Wire-контракт унифицирован: `UnlockBridgeProtocol` — единственное описание
  кадров (`formatBridgeControl`/`parseBridgeControl`/`validBridgeAnswer`),
  его используют и helper, и adapter; устаревший параллельный API удалён.
* Producer applied state доказывает утверждённые тела private envelopes
  (`approvedUnlockEnvelopes`) до публикации fingerprint'а.

## Validation (выполнено)

* `cmake -S . -B build-check -DFIC_TARGET_PLATFORM=debian-13` — PASS.
* `cmake --build build-check -j4` — PASS (0 ошибок).
* `ctest --test-dir build-check -j4` — 255/256; единственный fail — известный
  baseline `display_manager_transaction_tests` (нужен disposable root container).
* `unlock_bridge_tests` — PASS (framing, mode selection, graph proof, recheck,
  trust completion, password-only completion/expiry, helper-process guard).
* `unlock_bridge_tests` — повторно PASS после унификации протокола.
* `pam_unlock_envelope_renderer_tests` — PASS (render/verify, отказ при втором
  Primary, include общей цепи, не-fail-closed proxy, потере wallet, двух proxy,
  неутверждённых private envelopes).
* `pam_mfa_activation_state_tests`, `pam_unlock_*`, `mutation_journal_tests`,
  `rollback_executor_tests`, static/packaging suites — PASS.

## Not tested (native)

* Реальная разблокировка KDE/XFCE, GDM reauth, initial login: ВМ недоступна
  (SSH host key не подтверждён), GUI-автоматизации нет. Активация new topology
  на рабочей системе запрещена.
* Debian 12 / Ubuntu / ALT сборки в этой сессии не выполнялись.

## Remaining

* G2-D: initial login session hook (`pam_systemd` + setcred eligibility) и GDM
  reauthentication adapter (DirectOnly, receipt+aggregate gate).
* Активация outer envelopes: публикация через существующий System owner +
  native-приёмка.
* Внутреннее значение политики (сейчас публикуется 0/последнее применённое).
* Debian 12/libsystemd 252 совместимость общих компонентов, реальные DEB/RPM E2E.
