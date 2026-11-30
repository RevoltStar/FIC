# GNOME screenlock_timeout — маркеры владения секциями

### Current base

Ветка `main`. Задача начата от `162e775145fa43fc4f4381054ecb5c084b542351`.
Первопричина появилась в `521599b07bd1cb924b345c474fee98a3cf7d37f6`.

### Completed

* `GnomeSystemBackend.cpp` сохраняет точку вставки перед маркером
  непосредственно следующей секции. Соседство проверяется прежними
  ownership-проверками. Preflight и публикация используют одну проекцию.
* `GnomeSystemBackendTests.cpp` проверяет повторный preflight и readback после
  apply, повторный apply, reload журнала, 600 → 300, mutation ID, rollback,
  повторное включение и смешанные секции со сторонним содержимым.
* `gnome-journal-native-driver.cpp` проверяет байтовое совпадение нативной
  компиляции с опубликованным dconf cache и все четыре значения и блокировки
  через GSettings от `nobody`.
* Восстановление повреждённого состояния описано в
  `docs/graphical-scope-transactions.md`. Штатное отключение снимает scalar
  projections и возвращает соседство маркеров перед освобождением секций.
  После отключения можно снова включить политику. Дополнительный путь
  автоматического изменения файлов backend не добавлялся.

### Validation

* RED на исходном backend — первое применение успешно, post-apply preflight
  завершился с `GNOME group creation marker disappeared: screensaver-group`.
  GREEN — целевая сборка `fic` и CTest для GNOME backend, глобального
  reconciler, screenlock timeout, архитектурного и package-release контрактов.
* Изолированный эксперимент с настоящим journal/witness от исходного
  backend и моделью команд dconf: 17 активных записей. После обновления
  повторный apply отказал до записи. И release владельца, и прямой rollback
  освободили все 17 записей и убрали созданное дерево dconf. Повторный apply,
  verification и rollback успешны. При отдельном подтверждении точечный
  CAS-перенос двух существующих комментариев вернул возможность apply с теми
  же ID и теми же байтами lockfile и cache.
* Нативный `gnome_journal_native_probe` в Docker ALT p11 и Debian 13 — PASS
  на обеих платформах. Четыре значения и все четыре `writable=false`
  подтверждены от `nobody` на таймаутах 600 и 300. Нативная компиляция
  совпала с cache, rollback убрал созданные артефакты.

### Remaining

Живой GNOME Shell и операция блокировки экрана не проверялись. Проверка
исходного повреждённого состояния проводилась через production backend,
без IPC и package upgrade.
