# Контроль устройств: исправление остаточных дефектов статической инвентаризации

### Current base

Branch `main`; исходный commit задачи `76867e7260b1b454bae8dd9d685d4cf69083a7a3`.

### Current task

Три дефекта: устаревшие записи предыдущей статической инвентаризации сохраняли
текущий `boot_id` и ошибочно считались присутствующими; наблюдатель proof считал
успешную проверку без нарушений незавершённой; схема `device_events` не
позволяла записывать события `incident`.

### Accepted architecture / invariants

* Авторитетный контракт: `docs/device-control.md`.
* Присутствие статического оборудования выражается `boot_id == текущая загрузка`.
  Перед сбором подсистемы коллектор сбрасывает признак присутствия предыдущего
  запуска (`DB::clearSubsystemPresence`, только `boot_id`; записи, ID, атрибуты и
  административные правила сохраняются), затем `InfoCollector::process_device`
  выставляет `boot_id` реально обнаруженным устройствам. Порядок закреплён в
  production-функции `device/StaticInventoryRun.*`
  (`run_static_subsystem_inventory`: reset → collect → proven).
* Ошибка сброса присутствия оставляет подсистему недостоверной и не запускает
  сбор, поэтому достоверный proof для неё не публикуется.
* Результат статической проверки сообщается явно (`scan_completed` в ответах
  `check_permanent_devices` / `check_static_device_violations`); решение об
  обработке публикации принимает `device_static_check_pass_completed()`
  (`daemon/StaticProofWatch.h`). Наличие списка нарушений больше не используется
  как признак выполнения проверки.
* Журнал `device_events` допускает `event_type='incident'`. Событие пишется
  только при наличии записи устройства; для факта без записи в БД фиктивный ID не
  создаётся (факт передаётся по DEVPATH), а ошибка журналирования не подавляет
  доставку.
* Стабильность ID: устройство, найденное повторно, сохраняет `device_id`,
  атрибуты и правила (идентификация не менялась).

### Completed

Устранены три подтверждённых дефекта: сброс признака присутствия статического
оборудования перед повторной инвентаризацией (`DB::clearSubsystemPresence` +
`device/StaticInventoryRun.*`), явный результат статической проверки
(`scan_completed`) и решение наблюдателя через
`device_static_check_pass_completed()`, поддержка `event_type='incident'` в схеме
журнала и отказ от журналирования факта без записи устройства. Добавлены
регрессионные тесты, статические проверки и расширенный Docker-гейт.

### Changed areas

`fic-common/fic-device-db` (DB API/схема), `fic-dick/src/{main.cpp,daemon,device}`,
`tests/{fic-dick,integration}`, `docs/device-control.md`.

### Validation

Host (Ubuntu 26.04, g++ 15), `build-dc`:

* пересобраны все затронутые цели: `fic-dick` и 26 test-целей (все потребители
  `fic-device-db`) — EXIT=0;
* `ctest -R '(device_|static_|block_failure|permanent_|checked_device|reconciliation_|schema_contract|incident_event|incident_response|severity_config)'`
  → 42/42 PASS (1 skipped: `device_startup_readiness_tests` требует root/контейнер);
* новые наборы: `static_inventory_run_tests`, `device_event_schema_tests`,
  расширенный `static_proof_watch_tests` — PASS;
* `python3 tests/integration/device-control/static_checks.py .` — PASS;
* `git diff --check` — PASS;
* полная сборка всего проекта на хосте невозможна: отсутствуют PAM dev-файлы
  (`/tmp/pamdev` от предыдущей сессии очищен), поэтому цели
  `pam_native_consumer_probe`, `prelogin_pam_probe`, `package_pam_hooks_tests`
  и `fic` (зависит от `pam_fic_ssh_stage`) не собраны на хосте.

Docker (образ `fic-dc-gate:local` — `debian:12` + build deps, подготовлен в
предыдущей задаче):

* `cmake -S /src -B /build/dc -DFIC_TARGET_PLATFORM=debian-12` и сборка `fic-dick`
  — EXIT=0;
* `static_hardware_ipc_gate.py` — PASS
  («… explicit pass result, incident journal, presence reset on re-inventory»);
* линковка `fic` с изменённой `fic-device-db` в контейнере запускалась, но к
  моменту завершения сессии не дошла до конца (66% на последней проверке,
  медленная сборка под нагрузкой). Изменение DB API аддитивно, а `fic/src` в этой
  задаче не менялся.

### Remaining

* VM device-control suites (`tests/integration/device-control/suites/`) не
  выполнялись: нет хоста с USB-фикстурой. Матрица пяти дистрибутивов остаётся на
  GitHub Actions.
* Известное ограничение: после перезапуска демона до подтверждения доставки
  failed-block восстанавливается только следующим udev `add/change`.
* Конечный автомат наблюдателя proof проверяется unit-тестами
  (`device_static_check_pass_completed`) и явным полем `scan_completed` в
  Docker-гейте; проверка «нет повторных проходов по времени» в гейте не
  выполняется, потому что без основного демона любая доставка детектора
  завершается ошибкой и существующий incident retry повторяет проверку каждые
  5 с (это штатное поведение, а не повторная обработка публикации).
* Посторонние (не исправлялись) дефекты, обнаруженные ранее и остающиеся:
  * `tests/integration/device-control/category_ipc_gate.py` не создаёт фикстуру
    package-lifecycle и не доходит до проверок;
  * `docs/architecture-diagrams.md` всё ещё описывает категорийные политики как
    `true`-политики.
