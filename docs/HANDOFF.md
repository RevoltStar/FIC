# Предупреждения штатной пакетной сборки (Ubuntu 26.04)

### Current base

Ветка `main`; задача начата от `55892d2c2186bf75e7332120d554506afa2d6184`.
После завершения HEAD — коммит этой задачи.

### Current task

Устранить два предупреждения, которые появляются только в штатной пакетной сборке
(`-DCMAKE_BUILD_TYPE=Release`, GCC 15.2 / Qt 6.10.2 Ubuntu 26.04) и не были видны
в предыдущей проверке с зависимостями Debian 12: `-Wunused-result` на
`(void)::write(...)` и `-Wdeprecated-declarations` на
`QSortFilterProxyModel::invalidateFilter()`.

### Accepted architecture / invariants

* Функциональное поведение не изменилось: остаётся ровно один вызов `write()` с
  теми же аргументами, без повторов и без обработки ошибок; семантика фильтрации
  истории инцидентов та же.
* Минимальная версия Qt не менялась. `beginFilterChange()`/`endFilterChange()`
  используются только при `QT_VERSION >= 6.10` (в 6.9 нет `endFilterChange`), на
  более старом Qt остаётся `invalidateFilter()`; `Direction::Both` по умолчанию
  эквивалентен прежнему `invalidateFilter()`.
* `LogFilterProxyModel` уже использовал парный API и не менялся.
* Запрещённые приёмы (`-Wno-*`, диагностические pragma, правки сборочных скриптов,
  повышение Qt, `-Werror`) не применялись.

### Completed

* `ProcessExecutor::write_child_error()` и дополнительно найденный в пакетной
  сборке `fic-prelogin/src/main.cpp` (`ConsoleLifecycle::render`) — результат
  `write()` сохраняется в локальную переменную и явно отбрасывается.
* `IncidentAuditFilter::setFilters()` — версионно-зависимый вызов
  `beginFilterChange()/endFilterChange()` с сохранением `invalidateFilter()` для
  Qt < 6.10.

### Changed areas

`fic-common/fic-core/src/process/ProcessExecutor.cpp`,
`fic-prelogin/src/main.cpp`,
`fic-gui/src/features/incidents/models/IncidentAuditModel.cpp`.

### Validation

Целевые компиляции (Ubuntu 26.04, GCC 15.2, `~/fic-pkg-logs/fortify-checks.txt`):
`ProcessExecutor.cpp` — 0 предупреждений с `-Wall -Wextra -Wpedantic`, с
`-O2 -D_FORTIFY_SOURCE=2` и с `-O3 -DNDEBUG -D_FORTIFY_SOURCE=3`; сравнение форм
подтверждает, что предупреждение даёт именно `(void)::write(...)`.

Тесты: `incident_history_tests`, `incident_gui_tests`, `log_records_reader_tests`
— PASS на Qt 6.10.2 (хост) и `incident_history_tests` — PASS на Qt 6.4.2 / GCC
13.3 (образ `fic-warnings-gcc13:local`), то есть проверены обе ветви
условной компиляции.

Штатные пакетные сборки (`0.1.0-rc.1`) — все успешно, 0 предупреждений
компилятора:

| Дистрибутив | GCC | Qt | Итог |
|---|---|---|---|
| Ubuntu 26.04.1 | 15.2.0 | 6.10.2 | PKG_RC=0, 0 |
| Ubuntu 24.04.5 | 13.3.0 | 6.4.2 | PKG_RC=0, 0 |
| Debian 12 | 12.2.0 | 6.4.2 | PKG_RC=0, 0 |
| Debian 13 | 14.2.0 | 6.8.2 | PKG_RC=0, 0 |
| ALT p11 | 13.2.1 (ALT) | 6.11.2 | PKG_RC=0, 0 |

Полные логи: `~/fic-pkg-logs/{ubuntu2604,ubuntu2404,debian12,debian13,altp11}.log`.
Остаточные предупреждения инструментов (не компилятора, были и до задачи):
`dpkg-shlibdeps: warning: diversions involved` (Ubuntu/Debian) и
`warning: Macro %u not found` (ALT rpmbuild).

### Remaining

* Сборки Debian 12/13 выполнялись официальными wrapper-скриптами проекта, но с
  временным Dockerfile, где apt-зеркало `deb.debian.org` заменено на
  `mirror.yandex.ru` (в этой сети крупные индексы с `deb.debian.org` зависают).
  Дистрибутив, набор пакетов и `FIC_TARGET_PLATFORM` не менялись; в репозиторий
  это не внесено.
* Полная native-матрица функциональных тестов пяти дистрибутивов не запускалась
  (задача этого не требует).
* `/tmp` в этой среде очищается между сессиями, поэтому логи сборок хранятся в
  `~/fic-pkg-logs`.
