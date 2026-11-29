# fic-prelogin: инвалидация тени центральной панели

### Current base

Branch `main`; исходный commit задачи `e7eac3997823905826cb382601c79176330ab13a`.

### Current task

Перенести в FIC проверенное экспериментальное исправление обрыва тени при изменении геометрии `CardWidget` и закрепить dirty region регрессионным тестом.

### Accepted architecture / invariants

`QtPreLoginView` рисует фон и тень панели, `CardWidget` рисует саму панель. При `Move`/`Resize` панели её старая и новая внешние области тени должны попадать в repaint родителя. Постоянный полный repaint и изменения дизайна не нужны.

### Completed

`CardWidget` запрашивает `parent->update()` для объединения старой и новой областей тени с запасом под antialiasing. Параметры внешнего слоя общие для отрисовки и расчёта границ. `prelogin_qt_view_tests` проверяет dirty region после сужения и расширения панели без `QWidget::grab()`.

### Changed areas

`fic-prelogin/src/QtPreLoginView.cpp`, `tests/fic/incident/QtPreLoginViewTests.cpp`.

### Validation

На исходном коде новый тест упал с `old shadow margin omitted from parent repaint` (RED). После исправления собраны `fic-prelogin-frontend` и `prelogin_qt_view_tests` в `build-dc`; целевой CTest прошёл 4 раза (GREEN). В предшествующем эксперименте Ubuntu 26.04 / Qt 6.10.2 / xcb-Xvfb исходный экран отличался от полной отрисовки на 3740 и 38592 пикселях после изменения ширины панели; экспериментальный вариант дал 0 и 0, возврат к исходнику повторил дефект. Артефакты: `/tmp/fic-prelogin-shadow-research/`.

### Remaining

Точная последовательность, вызвавшая пользовательский скриншот в Proxmox/EGLFS-KMS, не воспроизведена; production-исправление опирается на доказанный аналогичный механизм в xcb и регрессионную проверку инвалидации. Настоящий EGLFS/KMS и полная матрица CTest не проверялись.
