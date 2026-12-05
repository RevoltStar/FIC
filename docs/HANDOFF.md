# Grace B G2 — applied MFA state (частичная реализация)

### Current base

* branch `main`; базовый commit `f209ca16fa68f6b4b1fdd26de87df85f081e2951`
  (G1 + audit follow-up), `629d29c3` (G1), `eee6464e` (research base).
* Один локальный коммит; push не выполнялся.

### Current task

G2 (production-интеграция Grace B). **Реализована часть G2**: authoritative
applied MFA state под существующим System owner + исправление аудита G1.
Полная unlock-аутентификация (helper/envelopes/receipt/initial login/GDM) и
native smoke **не реализованы** — см. `Remaining`.

### Accepted architecture / invariants

* Общий контракт: [`docs/mfa-unlock-grace.md`](mfa-unlock-grace.md) — разделы
  «Applied MFA state (G2)» и «Статус G2».
* `PamMfaActivationState`: `FIC_DATA_DIR/mfa-activation.state`, 0600 root,
  strict body (`applied/generation/revision/grace/graph`), atomic CAS-запись;
  `generation` сохраняется при идемпотентном reapply и +1 при DISABLE→ENABLE;
  `revision` +1 только при изменении applied grace value; `grace` пока 0.
* Публикация выполняется `PamSystemMfaTransaction` после
  `verifyDebian13SystemMfa`; ошибка публикации — non-fatal warning, никогда не
  ошибка apply и никогда не откат PAM-публикации.
* `PamSystemMfaTransactionOptions::activationStateFile`: пустой ⇒ публикация
  пропускается (fixture-тесты не трогают host state); production callers
  (`PamMfaCoordinator`, `RollbackExecutor`) передают production path.
* G1-контракты не менялись: incarnation = logind `TimestampMonotonic` (D-Bus);
  grace store 0700 root каталог + 0600 single-link файл, writes/removals под
  exclusive lock, reads lock-free; канонические значения `-1`, `0`, `1..60`.
* Сохранены: два backend, два journal owner, CAS/compensation/partial-failure
  semantics, lock order identity → SSH → PAM, скрытая регистрация MFA.

### Completed

* `fic/src/modules/identity_access/pam/PamMfaActivationState.{h,cpp}` +
  `tests/.../PamMfaActivationStateTests.cpp` (`pam_mfa_activation_state_tests`).
* Call sites: `PamSystemMfaTransaction.cpp` (apply/reapply/release),
  `PamMfaCoordinator.cpp`, `RollbackExecutor.cpp`; CMake auto-wiring для
  тестовых target'ов, компилирующих транзакцию/координатор.
* Исправление аудита §14: `BusFixture::~BusFixture` — stop → join worker →
  закрытие bus (гонка с worker thread устранена).

### Changed areas

* `fic/src/modules/identity_access/pam/PamMfaActivationState.{h,cpp}` (новые)
* `PamSystemMfaTransaction.{h,cpp}`, `PamMfaCoordinator.cpp`,
  `fic/src/rollback/RollbackExecutor.cpp`
* `tests/CMakeLists.txt`, `tests/.../PamMfaActivationStateTests.cpp` (новый),
  `PamUnlockSessionIncarnationTests.cpp` (§14)
* `docs/mfa-unlock-grace.md`, `docs/HANDOFF.md`

### Validation

* Полная сборка debian-13 + полный CTest: **253/254** PASS; единственный отказ —
  baseline `display_manager_transaction_tests` (`require(geteuid()==0, ...)`).
* Релевантные: `d13_mfa_*`, `pam_system_mfa_topology_tests`,
  `pam_mfa_coordinator_tests`, `pam_capability_activation_policy_tests`,
  `ssh_apply_rollback_tests`, `rollback_executor_tests`, `mutation_journal_tests`,
  `pam_mfa_activation_state_tests`, `pam_unlock_*` — PASS.
* D-Bus incarnation test: PASS (host, все 4 профиля) и на Debian 12
  (`debian:bookworm`, libsystemd 252.39) в предыдущем прогоне.
* `git diff --check` PASS.

### Remaining (G2 не завершён)

* **G2.1 privileged unlock bridge**: расширение `fic-unlock-totp` до полной
  unlock-аутентификации (mode до prompt, strict duplex protocol, private
  envelopes `kde`/`xfce4-screensaver`/`password`, aggregate result, re-checks,
  `UnlockGraceStore::write()` только после доказанной полной MFA).
* **G2.2 OTP receipt**: root PAM adapter в private envelope.
* **G2.3 renderer/verifier**: private envelopes с абсолютным
  `/etc/pam.d/common-auth`; approved-graph проверка в helper (digest уже
  публикуется в activation state).
* **G2.5 initial login** и **G2.6 GDM reauth**.
* **G2.8 packaging**: `/run/fic-mfa-grace` (0700 root:root), private service
  bodies (нужен отдельный tmpfiles-файл: `tests/common/static_checks.py` жёстко
  проверяет содержимое существующего `fic.conf.in`).
* **Native smoke (§16)**: не выполнялся. Блокеры: SSH host key ВМ
  (192.168.1.195) не совпадает с known_hosts — идентичность не подтверждена
  out-of-band; GUI-автоматизация (KDE/XFCE/GNOME) в этой среде недоступна.
  ВМ не изменялась, host не менялся.
* Регистрация политики, GUI/CLI редакторы, G3-матрица (Wayland, оба GNOME
  протокола, reboot, suspend, полный package lifecycle).
