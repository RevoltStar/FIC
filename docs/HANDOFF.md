# HANDOFF

## Current base

* branch: `main`
* base commit: `8939c417c4cbeadc6d9747c868635909c744f69f` (не push)

## Current task

Grace B (MFA unlock grace) для Debian 13: завершение production-интеграции,
этап G2. Подэтапы: G2-A applied state/lifecycle, G2-B privileged helper,
G2-C renderer/verifier + approved graph, G2-D initial login + GDM reauth,
G2-E интеграция/packaging/native smoke.

## Accepted architecture / invariants

* Grace B = `IDENTITY_ACCESS/PAM/mfa_unlock_grace_period` (−1 / 0 / 1..60).
  Пароль проверяется всегда; доверие изолируется boot ID + UID + SID +
  incarnation + activation generation; `0` не использует доверие; `-1` требует
  доказанного unlock существующей сессии.
* Источники identity: D-Bus `Session.TimestampMonotonic` (boot-scoped),
  `GetSessionByPID`, store-каталог 0700 root:root, lock 0600; записи
  сериализуются lock, чтения lock-free.
* Applied MFA state (`FIC_DATA_DIR/mfa-activation.state`) — производная запись о
  доказанной публикации System MFA, не ticket и не authority для «MFA
  включена». Activation identity = journal mutation id существующей транзакции.
  Generation меняется только на новую активацию (или при недостоверной записи,
  seed из boot clock); revision — только на изменение applied grace value;
  digest графа не меняет ни того, ни другого.
* Неуспешная публикация state не отменяет apply, но инвалидирует предыдущую
  запись (иначе Grace для недоказанной активации).
* Runtime Grace state не входит в MutationJournal; отдельного owner нет.
* Публичная регистрация `mfa_required` и `mfa_unlock_grace_period` остаётся
  скрытой.

## Completed

* G1 (`629d29c3`, `f209ca16`) — foundation, принят.
* `8939c417` — applied state publication (первый подэтап G2).
* G2-A: исправлены все замечания аудита `8939c417` — activation identity в
  state вместо эвристики по `applied`; generation не переиспользуется после
  потери/повреждения записи (seed из boot clock); revision реально растёт при
  изменении applied grace value; reapply без значения не сбрасывает
  применённую настройку; публикация использует exclusive create при
  доказанном отсутствии и различает conflict / not installed /
  installed-not-durable; неуспех инвалидирует запись и логируется через
  `Logger` (не только возвращается в `error`); удалено нереализованное
  объявление `mfaAuthGraphDigest()`.

## Changed areas

* `fic/src/modules/identity_access/pam/PamMfaActivationState.{h,cpp}`
* `fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp`
* `tests/fic/modules/identity_access/pam/PamMfaActivationStateTests.cpp`
* `tests/CMakeLists.txt`, `docs/mfa-unlock-grace.md`

## Validation

* `cmake -S . -B build-check -DFIC_TARGET_PLATFORM=debian-13` — PASS.
* `cmake --build build-check -j4` — PASS (debian-13).
* `ctest --test-dir build-check -j4` — 253/254; единственный fail — известный
  baseline `display_manager_transaction_tests` (нужен disposable root
  container).
* `pam_mfa_activation_state_tests` — PASS (body contract, lifecycle,
  потеря/повреждение state, symlink, CAS conflict, fsync failure).
* `git diff --check` — PASS.

## Remaining

* G2-B: privileged helper (mode до prompt, strict duplex protocol, PASSWORD/FULL,
  transaction context, actual OTP receipt, owned authentication).
* G2-C: private PAM envelopes + renderer/verifier + approved graph proof.
* G2-D: initial login session hook, GDM reauthentication adapter.
* G2-E: внутреннее значение политики, packaging (`/run/fic-mfa-grace`,
  отдельный tmpfiles fragment — `tests/common/static_checks.py` фиксирует
  содержимое `fic.conf.in`), полная сборка/CTest, Debian 12 / Ubuntu / ALT.
* Native smoke: ВМ (последний адрес `192.168.1.195`) недоступна — SSH host key
  не совпадает с `~/.ssh/known_hosts`, идентичность не подтверждена
  out-of-band. Подключение не выполнялось. Статус: NOT_TESTED.
