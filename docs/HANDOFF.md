# HANDOFF

## Current base

* branch: `main`
* base commit: `8939c417c4cbeadc6d9747c868635909c744f69f`
* local commits (не push): `2a740142` G2-A, `98a8bb82` G2-B,
  `bb3e021a` G2-C.1, G2-E.1 — см. раздел Completed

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

* G2-B: privileged unlock bridge — `UnlockBridgeProtocol.{h,cpp}` (strict
  bounded framing, v1-контракт сохранён), `UnlockBridgeMode.{h,cpp}` (mode до
  prompt, transaction context, context recheck, trust completion),
  `UnlockTotpHelper.cpp` (сам линкует G1 и решает режим), `pam_fic_unlock_totp.cpp`
  (duplex-ветка, пока `duplexNegotiationEnabled=false`).

* G2-C.1: approved graph proof — `PamMfaAuthGraph.{h,cpp}` (snapshot +
  digest по фактическим ресурсам), `PamSystemMfaProfileNames.h` (имена
  профилей вынесены из тяжёлого topology-заголовка), публикация digest в
  applied state вместо fingerprint'а шаблона, проверка digest в helper до
  любого Grace-решения.

* G2-E.1: packaging runtime-каталога grace store — отдельный tmpfiles fragment
  `fic-mfa-grace.conf.in` (0700 root:root), install rule, `systemd-tmpfiles
  --create` в deb postinst и rpm post, static check на оба tmpfiles-контракта.

## Changed areas

* `fic/src/modules/identity_access/pam/PamMfaActivationState.{h,cpp}`
* `fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp`
* `fic/src/modules/identity_access/pam/PamUnlockGraceDecision.h` (+`AppliedStateUnproven`)
* `fic/src/pam-modules/UnlockBridgeProtocol.{h,cpp}`, `UnlockBridgeMode.{h,cpp}`,
  `UnlockTotp.h`, `UnlockTotpHelper.cpp`, `pam_fic_unlock_totp.cpp`
* `tests/fic/pam-modules/UnlockBridgeTests.cpp`,
  `tests/fic/modules/identity_access/pam/PamMfaActivationStateTests.cpp`
* `fic/src/modules/identity_access/pam/PamMfaAuthGraph.{h,cpp}`,
  `PamSystemMfaProfileNames.h`, `PamSystemMfaTransaction.cpp`, `PamSystemMfaTopology.h`
* `tests/CMakeLists.txt`, `fic/CMakeLists.txt`, `docs/mfa-unlock-grace.md`

## Validation

* `cmake -S . -B build-check -DFIC_TARGET_PLATFORM=debian-13` — PASS.
* `cmake --build build-check -j4` — PASS (debian-13).
* `ctest --test-dir build-check -j4` — 253/254; единственный fail — известный
  baseline `display_manager_transaction_tests` (нужен disposable root
  container).
* `pam_mfa_activation_state_tests` — PASS (body contract, lifecycle,
  потеря/повреждение state, symlink, CAS conflict, fsync failure).
* `unlock_bridge_tests` — PASS (framing/reply contract, mode selection для
  unproven state / grace 0 / -1 / окно / чужая generation / без binding,
  context recheck, trust completion, password-only без записи, closing
  session).
* `ctest --test-dir build-check -j4` после G2-B — 254/255, единственный fail —
  известный baseline `display_manager_transaction_tests`.
* `unlock_bridge_tests` (G2-C.1) — PASS, включая: изменённый `common-auth` и
  отсутствующий профиль переводят решение в FullMfa (`AppliedStateUnproven`).
* Полная сборка + CTest после G2-C.1 — 254/255 (тот же baseline).
* G2-E.1: `ctest -R 'static|packaging|lifecycle'` — PASS (22 static-теста,
  включая новый tmpfiles-контракт); generated fragment содержит
  `d /run/fic-mfa-grace 0700 root root -`.
* `git diff --check` — PASS.

## Remaining

* G2-C.2: private PAM envelopes (KDE/XFCE), outer proxy, absolute
  `/etc/pam.d/common-auth` include, renderer/verifier, включение
  `duplexNegotiationEnabled` и root adapter с `pam_set_data` receipt.
  **Блокер:** меняет действующую auth topology; без native-проверки KDE/XFCE
  публиковать нельзя (риск auth bypass), поэтому не реализовано в этой сессии.
  Без G2-C duplex-путь остаётся внутренним (production adapter работает как
  раньше), поэтому native-поведение KDE/XFCE не изменилось.
* G2-D: initial login session hook, GDM reauthentication adapter.
* G2-E: внутреннее значение политики (`grace` пока публикуется как 0/последнее
  применённое), cross-distro сборки (Debian 12 / Ubuntu 24.04+26.04 / ALT p11),
  реальные DEB/RPM E2E пакетов.
* G2-D: initial login session hook и GDM reauthentication adapter — не начаты;
  требуют private envelopes (G2-C.2) и root adapter с `pam_set_data` receipt.
* Native smoke: ВМ (последний адрес `192.168.1.195`) недоступна — SSH host key
  не совпадает с `~/.ssh/known_hosts`, идентичность не подтверждена
  out-of-band. Подключение не выполнялось. Статус: NOT_TESTED.
