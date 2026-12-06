# Итоговая приёмка Grace B G3 на Debian 13

G3-A, G3-B и G3-C завершены в согласованном объёме. Реализация на
`c8ba197274a0c3fe56abc0bae840f922d491fa9c` проверена на семи production
DEB `0.0.0~g3.1`. Подтверждённых production defects, требующих правок
для этой приёмки, не найдено. Production diff пуст. Изменения относятся
к test-only driver, fixtures, evidence и документации. Сборка и
регрессии завершены с указанными ниже ограничениями.
[Матрица](acceptance-matrix.md) · [Снимок источников и пакетов](source-final.json) · [Стенд](environment.md)

## G3-A. Графические маршруты

- KDE X11, GNOME X11 и XFCE X11 прошли regression smoke с реальными
  DM workers и протоколом из logind. Проверены initial FULL, PASSWORD
  без продления, отказ на неверный пароль, retry, FULL и logout cleanup.
- KDE Wayland подтвердил initial FULL, `0`, `−1`, положительное окно,
  реальное истечение, combined SingleInput FULL и PASSWORD с паролем,
  оканчивающимся цифрами. Неверные пароль и OTP сохраняют trust.
  Отдельный native run подтвердил correct FULL после неверного OTP и logout.
- GNOME Wayland подтвердил initial FULL и reauthentication с отдельными
  штатными root worker operations, FULL/PASSWORD, обычную отмену, неверные
  факторы, retry и отказ при смене revision во время попытки.
- При штатном DISABLE существующая KDE сессия разблокировалась одним
  паролем, GNOME подтвердил обычный initial login и password-only unlock.
  [G3-A evidence](evidence/g3-a/)

## G3-B. Время, binding и изоляция

- Grace-only revision меняет окно относительно исходного `T`. PASSWORD
  его сохраняет, успешный FULL обновляет. Idempotent reapply сохраняет
  applied bytes, generation и revision. Повторный ENABLE меняет generation.
- KDE и GDM отвергли правильный пароль, поданный после истечения уже
  начатой PASSWORD операции. FULL восстановил доступ.
- Сдвиги realtime на +600 и −600 с сохранили BOOTTIME окно и trust.
  Realtime восстановлен. Два реальных guest `s2idle` подтвердили
  PASSWORD до истечения и FULL после него. RTC сам не вернул сеть,
  использован QMP Shift. Kernel PM entry/exit, guest clocks и отдельный
  host observer подтверждают время сна. На этом гипервизоре guest
  BOOTTIME и MONOTONIC продвигались практически одинаково. Приращения
  составили 17,876 с и 72,920 с, разница BOOTTIME − MONOTONIC была
  −400 нс и 150 нс. Реальный guest s2idle и оба результата unlock
  (PASSWORD и FULL) подтверждены. Использование CLOCK_BOOTTIME
  подтверждает production-код `PamUnlockGraceDecision.cpp`. Native
  проверка при существенном расхождении двух часов остаётся открытой
  из-за поведения часов на этом стенде.
- После перезагрузки сменился boot ID, прежний runtime trust отсутствовал,
  новый initial FULL создал запись нового boot, обычный DISABLE вернул SSH.
- Две live сессии одного UID получили отдельные SID/incarnation и initial
  FULL. FULL/PASSWORD первой сохранили trust второй. Штатный XFCE logout
  сохранил запись GDM. В обратном порядке GDM завершал обе DE сессии,
  каждая удалила собственную запись. В сценарии двух UID refresh и logout
  сохраняли запись другого пользователя. После logout KDE повторный
  initial FULL на том же boot и generation получил новые SID/incarnation.
- GDM, KDE и XFCE проверены в штатных PAM contexts. Произвольные сочетания
  logind predicates проверены CTest №168, №169 и №171. Они подтверждают
  DirectOnly без UID fallback, приоритет direct binding, разрешённый
  уникальный fallback, отказ при неоднозначности или неподходящем direct
  и запрет PASSWORD без пригодной identity.
  [G3-B evidence](evidence/g3-b/)

## G3-C. Провайдер, обычные routes и lifecycle

- LightDM/XFCE с реальным LDAP через SSSD/StartTLS подтвердил initial FULL,
  PASSWORD в окне, отказ на неверный пароль, неверный OTP после истечения,
  новый FULL и logout. При остановке LDAP обязательный `pam_sss` вернул
  status 9 до OTP и сохранил trust. После восстановления provider прошли
  пароль и OTP. Проверенная конфигурация online-only с
  `cache_credentials=false`. Cached Primary за пределами поддерживаемого
  layout этого стенда. Native LDAP outage и отдельные libpam regression
  подтверждают failure control flow и faillock invariants соответственно.
  Совместное измерение tally на LDAP VM с отдельной стратегией не проводилось.
- SSH подтвердил password+OTP и publickey+OTP, отказ с единственным
  фактором или неверным OTP и отсутствие создания trust. Native SSH снимки
  сделаны при пустом trust. Sudo, su и polkit подтверждают сохранение
  существующего trust. Для polkit использовался штатный vendor PAM и
  ограниченное временное правило AUTH_SELF для тестового пользователя.
- В штатном цикле production пакеты прошли установку, ENABLE, reapply,
  DISABLE, повторный ENABLE и active remove/purge. SSH children drained.
  Daemon освободил 97 групп, физических ошибок 0. Remove сохранил
  config/ENABLE и journal/witness, удалив ELF. Purge удалил persistent
  пару. Активных ссылок на удалённые FIC PAM modules не осталось.
  Принятое G2-E upgrade evidence остаётся применимым для проверенного
  layout, так как G3 не менял production sources.
  [G3-C evidence](evidence/g3-c/)

## Сборка и регрессии

- Debian 13 build и семь production DEB PASS. Хеши daemon, helper и трёх
  установленных PAM modules совпадают с извлечёнными из DEB.
  [Build](evidence/g3-build.log) · [Production build](evidence/production-build.log) · [Installed artifact binding](evidence/g3-c/artifact-binding.json)
- CTest: 255 PASS под root, 4 SKIP без systemd, 1 DAC failure под root.
  Тот же MutationJournal PASS под nobody, итого 256 PASS в соответствующих
  контекстах. Native package lifecycle отдельно проверен на VM. Real
  PAM 74/74 проверил три faillock стратегии. Real libpam SSSD topology и
  failure-path regression 56/56 с управляемым отказом provider fixture.
  [CTest](evidence/g3-ctest.log) · [MutationJournal](evidence/g3-journal.log) · [Real PAM](evidence/real-pam/pam-results.json) · [SSSD](evidence/g3-c/sssd-topology/result.json)

## Среда, ошибки прогона и восстановление

- Первоначальные прогоны выявили гонки готовности ScreenSaver и seat,
  ограничения OCR и отсутствующие conffiles LightDM после baseline restore.
  Для LightDM восстановлены stock conffiles той же версии. Обвязка
  учитывает готовность native worker и compositor. Неуспешные попытки
  сохранены отдельно от принятых результатов.
- Первый DISABLE завершился rc1 до смены ENABLE. Обвязка потеряла JSON
  диагностики, точная причина не установлена. Guard вернул доступ,
  аварийная очистка исключена из зачёта. В новом чистом цикле JSON
  сохранялся и при отказе. Штатный DISABLE и финальные remove/purge
  прошли без emergency/override.
- ВМ Debian 13.8 восстановлена. 86 исходных файлов совпали по содержимому,
  владельцу, группе и режиму. GDM active/default, REMOVED, dpkg audit пуст.
  Fixture accounts, task units, зависимости и рабочий каталог удалены.
  Исходная ручная установка и private baseline сохранены. Независимые
  password SSH и `sudo -n true` подтвердили административный доступ.
  [Cleanup](evidence/g3-c/final-cleanup.json)
- За пределами G3 остаются enrollment, публичное открытие MFA и admission
  иных PAM/NSS layouts, DM/DE и платформ. Для определения готовности
  всей MFA требуется отдельная приёмка этих направлений.

## Дополнительная native-приёмка F1–F5

Использован прежний production snapshot `c8ba197274a0c3fe56abc0bae840f922d491fa9c`.
Все семь архивов и пять установленных production компонентов сверены по SHA-256.
Принятые G3-A, прежние тесты часов/изоляции и автоматизированные регрессии
переиспользованы. Дополнительный полномасштабный прогон не потребовался.
[Хеши DEB](evidence/follow-up/artifact-admission.json) · [Установленные компоненты](evidence/follow-up/installed-artifact-binding.json)

- **F1 PASS.** Native GDM/GNOME X11, loopback LDAP StartTLS через реальный
  `pam_sss`, UID 160001 без local shadow entry. Проверенные logind SID,
  incarnation и boot совпали с runtime record. Штатный root
  `gdm-session-worker` подтвердил initial FULL, PASSWORD auth-tail, два
  PASSWORD подряд с прежним timestamp и отказ на неверный пароль. После
  естественного истечения окна неверный OTP сохранил запись, успешный FULL
  выполнил REINITIALIZE и обновил timestamp для той же identity.
  Окончание reauth worker сохранило запись, штатный logout удалил её.
  Source и реальный PASSWORD reauth подтверждают DirectOnly.
  [Транзакции GDM](evidence/follow-up/gdm-domain.json) · [logind](evidence/follow-up/gdm-logind-identity.txt)
- **F2 PASS.** При остановке только loopback LDAP PID SSSD и NSS UID
  сохранились. При применимом трёхминутном Grace root GDM worker начал
  PASSWORD, обязательный `pam_sss` отказал со статусом 9. Сессия
  осталась заблокированной, запись совпала побайтно. После запуска
  LDAP повторный PASSWORD прошёл примерно через 26 с после FULL в том же
  окне. Первый offline отказ сохранён отдельно внутри JSON. Первый
  recovery unlock столкнулся с незавершённым GDM диалогом. Повтор
  выполнен на той же сессии после настоящего FULL с новым timestamp
  и явного сброса диалога. SSSD использовал `cache_credentials=false`.
  [Транзакции GDM](evidence/follow-up/gdm-domain.json) · [Первая попытка](evidence/follow-up/gdm-first-recovery-attempt.txt)
- **F3 PASS.** После reboot прежний runtime trust отсутствовал. Новый
  initial FULL создал запись с новым boot. PASSWORD примерно через 17 с
  сохранил запись, штатный logout удалил её. Обычный DISABLE вернул SSH.
  В первом прогоне F4 ошибочно включил служебный файл `lock` в набор
  записей и завершил wrapper до logout. Recovery вернул доступ. Первый
  аварийный purge остановился на проверке quiescence `fic-notify.service`,
  прошёл после штатной остановки этой службы и исключён из принятого
  lifecycle. Исправленная обвязка проверила F3 и F4 в обычном цикле.
  [Принятый reboot](evidence/follow-up/reboot-password.json) · [Первый прогон](evidence/follow-up/reboot-first-failure.txt) · [Отказ purge](evidence/follow-up/failed-recovery-notify.log.gz)
- **F4 PASS.** SSH password+OTP и publickey+OTP завершились успешно,
  неправильный OTP отвергнут. На каждой попытке набор записей, identity
  и timestamp сохранились побайтно. Снимки сделаны в положительном окне.
  [SSH before/after](evidence/follow-up/ssh-existing-trust.json)
- **F5 DONE.** Kernel entry/exit и результаты PASSWORD/FULL сохраняют силу
  для текущего guest s2idle. Текущие clock deltas не дают native
  различения BOOTTIME и MONOTONIC. Выбор CLOCK_BOOTTIME подтверждён
  production source. Повторный suspend не выполнялся.
  [Измерения и интерпретация](evidence/follow-up/suspend-interpretation.json)

Подтверждённых production defects по F1–F4 не обнаружено. Production diff
пуст. Изменены тестовая обвязка, документация и evidence. Публичная
регистрация остаётся закрытой.

Финальный active remove/purge прошёл через работающий production daemon
без emergency override. Освобождены 97 групп, физических ошибок 0.
Активных PAM references к удалённым MFA modules нет. Восстановлены
пакетные версии, 86 исходных файлов с метаданными, кеш SSSD и исходный GDM.
Тестовые accounts, LDAP/SSSD files, units и рабочий каталог удалены.
Предыдущие private baselines сохранены. Отдельный парольный SSH с
`sudo -n true` подтвердил административный доступ.
[Штатное удаление](evidence/follow-up/transition-purge.json) · [PAM после purge](evidence/follow-up/post-purge-pam.json) · [Восстановление](evidence/follow-up/final-cleanup.json)
