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

## Дополнительная приёмка F1–F5

Follow-up проверяет GDM с LDAP/SSSD, outage внутри PASSWORD,
PASSWORD после reboot и SSH при существующем graphical trust.
Предыдущие G3 results сохраняют силу в пределах проверенных маршрутов.

- Допуск ВМ `192.168.1.195`: Debian 13.8, GDM active, парольный SSH и sudo,
  dpkg audit пуст. Создан отдельный baseline из 86 файлов.
- Семь архивов сверены с production snapshot. Установлены четыре runtime DEB.
- Первый reboot дошёл до нового initial FULL и PASSWORD с неизменным trust.
  F4 fixture приняла `lock` за record и завершила wrapper до logout.
  Recovery вернул SSH. Аварийный purge сначала упёрся в работающую
  `fic-notify.service`, затем прошёл после её штатной остановки. Эти операции
  не зачитываются как финальный package lifecycle.
- F5 уточнён по сохранённым измерениям. Повторный suspend не требуется.
- Повтор F3/F4 завершён штатно. Новый post-reboot trust пережил PASSWORD
  и обе успешные SSH-схемы и отказ с неверным OTP. Normal logout удалил
  запись, последующий DISABLE прошёл без recovery. Временные reboot units
  сняты. JSON сохранены в `evidence/follow-up/`.
- F1/F2 PASS на GDM X11 с online-only LDAP/SSSD. После ошибки сброса
  диалога проверена та же сессия. Истекшее окно потребовало FULL. Затем
  повторный outage и восстановление прошли в новом трёхминутном окне.
- Штатный active remove/purge PASS, 97 освобождённых групп, ноль ошибок.
  ВМ вернулась к baseline. Независимые парольный SSH и sudo PASS.
  [Итог восстановления](evidence/follow-up/final-cleanup.json).

Для повторов используется отдельный VM-local baseline. В передаваемых
fixture scripts путь `/root/fic-g3-baseline` заменён на
`/root/fic-g3-follow-up-baseline`. `prepare_domain_follow_up.sh`
сохраняет существующие SSSD DB перед вызовом прежнего installer.
`cleanup_vm.py apply --domain-follow-up` восстанавливает эти файлы
после штатного удаления FIC.
