# G3 progress

G3-A/B/C завершены в согласованном объёме. Итог и ограничения в
[аудите](audit.md), статусы сценариев в [матрице](acceptance-matrix.md).
Снимок источников и семь production DEB привязаны к
[c8ba1972](source-final.json). Production-код не менялся.

- G3-A: три X11 regression smoke и обе Wayland native матрицы завершены.
  Отдельный штатный DISABLE вернул password-only вход и unlock.
- G3-B: native expiry во время попытки, wall-clock, reboot, два реальных
  suspend/resume, изоляция UID и сессий, recreation и activation regression.
- G3-C: реальный online LDAP/SSSD, отказ provider, неграфические PAM routes,
  штатный active remove/purge, сборка и Debian 13 regression tests.
- Финальный baseline ВМ восстановлен, независимые password SSH и sudo
  подтверждены. Временный каталог и units удалены, private baseline сохранён.
