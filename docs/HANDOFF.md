# Grace B — внутренний фундамент G1 (`mfa_unlock_grace_period`)

### Current base

* branch `main`; базовый commit `eee6464e26a0460a26a2c7e180b29f8db0a11d1d`.
* Один локальный коммит; push не выполнялся.

### Current task

Реализован только внутренний фундамент Grace B (G1): runtime trust state,
session binding, чистое решение PASSWORD/FULL и повторная проверка. Политика
`IDENTITY_ACCESS/PAM/mfa_unlock_grace_period` **не зарегистрирована**,
`mfa_required` остаётся скрытой, PAM topology/helper/otp receipt/GDM adapter/
publication generation — G2.

### Accepted architecture / invariants

* Контракт для G2: [`docs/mfa-unlock-grace.md`](mfa-unlock-grace.md).
* Компоненты: `PamUnlockSessionBinding`, `PamUnlockGraceState`,
  `PamUnlockGraceDecision` в `fic/src/modules/identity_access/pam/`. Линкуют
  только `fic-core` + libsystemd (`sd-login`); без policy engine, journal,
  coordinator или daemon infrastructure.
* Валидная Grace-запись НЕ является доказательством MFA: `write()` разрешён
  только доверенному вызывающему после graph proof + OTP receipt + aggregate
  success.
* Хранилище: `<MFA_GRACE_RUNTIME_DIR>/<uid>-<sid>`, 0700 root:root каталог
  (создаёт вызывающий), 0600 single-link файл, точный `schema=1` body ≤512 B,
  `CLOCK_BOOTTIME` ns, строгий парс, atomic replace, flock-сериализация,
  монотонность timestamp внутри identity и запрет перезаписи более новой
  activation generation.
* Чтение различает `Valid`/`Absent`/`Corrupt`/`Mismatch`/`Unreadable`; только
  `Valid` даёт Grace. Ошибка state — не результат аутентификации.
* Session binding: uid + native graphical type + class=user + live state +
  Remote=false + incarnation (`sd_session_get_start_time`), без выбора по
  Active/LockedHint/display/tty/seat/окружению. UID-only fallback только при
  ENODATA и только в own-UID unlock scope (не для initial login/root GDM).
  Неподходящая прямая привязка никогда не уходит в fallback.
* Решение: MFA off → password; невалидное значение → FULL; не unlock/unbound →
  FULL; 0 → FULL; -1 → password; положительное → только `Valid` + совпадающая
  generation + открытое окно. Граница окна истекшая, timestamp из будущего и
  ошибка часов не дают Grace.

### Completed

* Три компонента + `MFA_GRACE_RUNTIME_DIR` в `cmake/FicInstallLayout.cmake` и
  `FicPathDefaults.h.in`.
* Три unit-теста: `pam_unlock_grace_state_tests`, `pam_unlock_session_binding_tests`,
  `pam_unlock_grace_decision_tests` (G1 matrix: формат/парс/коррупция/metadata/
  конкурентность/generation, direct+fallback+revalidation, mode+recheck+clock).
* Документация G2-контракта и ссылки из `docs/system-mfa-d13.md`.

### Changed areas

* `fic/src/modules/identity_access/pam/PamUnlock{SessionBinding,GraceState,GraceDecision}.{h,cpp}`
* `tests/fic/modules/identity_access/pam/PamUnlock*Tests.cpp`, `tests/CMakeLists.txt`
* `cmake/FicInstallLayout.cmake`, `fic-common/fic-core/include/fic/core/runtime/FicPathDefaults.h.in`
* `docs/mfa-unlock-grace.md`, `docs/system-mfa-d13.md`, `docs/HANDOFF.md`

### Validation

* Полная сборка `cmake --build build-check -j4` (debian-13) PASS.
* Полный CTest 251/252; единственный отказ — известный environment guard
  `display_manager_transaction_tests` (`require(geteuid()==0, "DM filesystem
  tests require disposable root container")`), baseline.
* Регрессионный набор 60/60 PASS (PAM MFA/unlock/session/logind/MutationJournal/
  rollback executor/atomic writer/platform+PAM packaging static checks).
* `git diff --check` PASS. Host PAM/SSH/DE не менялись, тестовая VM не
  использовалась.

### Remaining (G2)

* privileged unlock helper: mode до prompt, deadline/recheck, 3s admission;
* root PAM adapter с actual OTP receipt и approved graph snapshot → вызов
  `UnlockGraceStore::write()`;
* session hook initial login и GDM reauth adapter (только direct binding);
* публикация authoritative activation generation/configuration revision
  существующим coordinator + инвалидация при DISABLE→ENABLE;
* cleanup на `pam_end`, создание `/run/fic-mfa-grace` (tmpfiles/packaging);
* регистрация `mfa_unlock_grace_period` после остальных readiness gates.
