# Grace B G1 — follow-up по замечаниям аудита

### Current base

* branch `main`; базовый commit `629d29c31a5931fd04e8aa6a0c50ca2808984e59`
  (G1), предыдущий `eee6464e26a0460a26a2c7e180b29f8db0a11d1d`.
* Один локальный follow-up коммит; push не выполнялся.

### Current task

Устранены подтверждённые замечания аудита G1. Архитектура G1 не менялась:
`mfa_unlock_grace_period` не зарегистрирован, production call sites отсутствуют,
PAM topology/helper/receipt/coordinator/GUI не затронуты.

### Accepted architecture / invariants (обновлено в follow-up)

* Контракт для G2: [`docs/mfa-unlock-grace.md`](mfa-unlock-grace.md).
* **Incarnation = logind `TimestampMonotonic` (CLOCK_MONOTONIC, µs)** объекта
  `org.freedesktop.login1.Session`, читается по D-Bus (`Manager.GetSession` +
  `sd_bus_get_property_trivial 't'`). `sd_session_get_start_time()` не
  используется: systemd 254+ и CLOCK_REALTIME (wall clock).
* Каталог хранилища (0700 root:root + root-controlled путь) доказывается
  `proveStoreDirectory()` до создания lock-файла и до публикации: недоверенный
  каталог → `Unreadable` при чтении и `Failed` при записи. Lock-файл — 0600,
  single-link, owner/group каталога.
* Запись и удаление сериализованы exclusive lock; **чтение lock-free** (atomic
  rename + secure-read цепочка) — так и задокументировано.
* `recheckUnlockSessionIdentity()` проверяет только актуальность identity;
  повторное доказательство исходного binding — обязанность G2.
* `recheckUnlockGrace()` переоценивает только применимость Grace; неизменность
  generation/configuration revision/binding доказывает G2.
* `sessionUid` в `resolveUnlockSessionBinding()` — UID владельца сессии, не
  процесса; доказанная GDM reauth пользовательской сессии может давать Grace
  (DirectOnly), UID-only fallback для GDM запрещён.
* Канонические значения политики: `-1`, `0`, `1..60`; `-01`/`00`/`01` и прочие
  неканонические формы отвергаются.

### Completed

* Исправлен источник incarnation (P1) + тест против приватного D-Bus с
  фиктивным logind (`pam_unlock_session_incarnation_tests`).
* Тест ошибки записи больше не зависит от прав процесса: metadata каталога,
  lock-файла и реальный file-operation отказ (цель — каталог) проверяются
  детерминированно; добавлен metadata-контракт каталога.
* Парсер: канонические значения; `boottimeNanoseconds()` закрывает overflow
  сложения; комментарии/доки приведены к фактическим гарантиям.

### Changed areas

* `fic/src/modules/identity_access/pam/PamUnlock{SessionBinding,GraceState,GraceDecision}.{h,cpp}`
* `tests/fic/modules/identity_access/pam/PamUnlock*Tests.cpp` (+ новый
  `PamUnlockSessionIncarnationTests.cpp`), `tests/CMakeLists.txt`
* `docs/mfa-unlock-grace.md`, `docs/HANDOFF.md`

### Validation

* Полная сборка debian-13 (`build-check`) PASS; полный CTest 252/253
  (единственный отказ — baseline `display_manager_transaction_tests`,
  `require(geteuid()==0, "DM filesystem tests require disposable root container")`).
* Новые тесты 4/4 PASS на профилях debian-13, ubuntu-24.04, ubuntu-26.04,
  alt-p11 (host, glibc 2.43).
* **Debian 12** (container `debian:bookworm`, libsystemd **252.39-1~deb12u2**,
  glibc 2.36): полная сборка production target + 4/4 тестов PASS, включая D-Bus
  incarnation test.
* `pam_unlock_grace_state_tests` PASS от обычного пользователя и от root
  (root прогоняет дополнительный group-mismatch кейс).
* Регрессионный набор PAM/session/logind/filesystem/static checks PASS.
* `git diff --check` PASS. Host PAM/SSH/DE не менялись; тестовая VM не
  использовалась.

### Remaining (G2)

* privileged unlock helper (mode до prompt, deadline/recheck, 3s admission) и
  повторное доказательство исходного binding;
* root PAM adapter с actual OTP receipt и approved graph snapshot →
  `UnlockGraceStore::write()`;
* session hook initial login и GDM reauth adapter (DirectOnly);
* публикация authoritative generation/configuration revision существующим
  coordinator + инвалидация при DISABLE→ENABLE;
* cleanup на `pam_end`, каталог `/run/fic-mfa-grace` (tmpfiles/packaging);
* регистрация политики после остальных readiness gates.
