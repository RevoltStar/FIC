# MFA v2 на Debian 13. Этап 11

База этапа — `8a8f9ad274ddc0077233a098f4ac08e314e1cf0e`.
Пять платформенных jobs, sanitizers и compiler-warnings завершились
успешно на этой базе. [GitHub Actions CI #454](https://github.com/RevoltStar/FIC/actions/runs/50653378174).
Квалификация выполняется на одноразовых Debian 13 KVM с одним loopback.
Доказательства этапов 8–10 относятся к экспериментальной сборке.

## Комплексная квалификация

| Контроль | Наблюдение |
|---|---|
| TTY, SSH, LightDM/XFCE, Grace и XRDP в mixed LDAP/SSSD | Совместная активация открыла реальные локальные сеансы. Повтор SSH HOTP через XRDP отклонён. Доменные TTY, SSH password/Ed25519, LightDM и XRDP открыли сеансы без локального фактора. Доменный XFCE locker отказал при неверном пароле и недоступном LDAP. Доменный SSH password отклонён при неверном пароле и остановленном LDAP. |
| sudo, su и polkit в mixed LDAP/SSSD | Штатные операции подтвердили целевой UID с доменной primary и с локальной MFA. Перед последней локальной проверкой стенд дождался выхода ранних попыток из действующего окна HOTP rate limit. |
| Общая authority и release | Локальный SSH password прошёл при остановленном LDAP, Ed25519 — при остановленном SSSD. После перезапуска SSSD вернулся доменный SSH. Generation осталась прежней, доменные маршруты сохранили записи и receipts локального SubjectStore. PASSWORD не продлил Grace, DISABLE восстановил исходные PAM-файлы, удалил принадлежащий FIC polkit override и вернул парольный unlock. |
| Managed TigerVNC | Нативный probe подтвердил привязку к stock Xtigervnc и разрешённым owner и отдельной identity. Он отверг чужой UID, посторонний процесс и пользователя вне `PlainUsers`. Реальный TLSPlain-клиент отклонён при drift и для зарегистрированной identity вне `PlainUsers`. После восстановления файла с прежним generation прошёл тот же HOTP, повторный код отклонён. DISABLE вернул парольный вход. |
| SDDM cancellation | N/A для отмены уже отправленного запроса штатным greeter. [Обоснование](graphical-routes-stage10.md#завершение-запроса-sddm). |

TigerVNC остаётся files-only маршрутом.

### Grace двух графических сеансов одного UID

Доступ к прежнему гипервизору G3 по TCP при проверке не подтвердился.
Локальный KVM-сценарий `GDM_SAME_UID_HOTP` с `dbus-user-session`
создал сеанс GNOME/Wayland и его первоначальный trust. При запуске
LightDM на отдельном VT гостевой вывод остановился. Второй greeter
и второй сеанс не подтверждены, QEMU остановлен по таймауту 510 с.
Проверка изоляции MFA v2 имеет статус NOT TESTED.

Привязка по boot ID, UID, SID и incarnation и независимые обновление,
удаление и пересоздание записей подтверждены тестами Grace state и
session binding. Нативное доказательство G3-B MFA v1 сохранилось.
[Исходная матрица и ссылки на доказательства](graphical-routes-stage10.md#изоляция-grace-двух-сеансов-одного-uid).

## Требования к штатной публикации

Обычный daemon должен использовать тот же объект `DaemonMutationJournal`,
что и остальные policy writers. Запуск второго writable экземпляра
журнала поверх того же файла оставил бы штатному daemon устаревший снимок.
PAM worker использует проверку durable состояния для чтения. Его допуск
связан со штатным package state, глобальным профилем и System/SSH ownership.
Действующая v1 требует доказанного release перед переходом на v2.

До штатной публикации сборка по умолчанию использует MFA v1. Единый
список исходников ядра и Authority обслуживает стенд и backend 11.2.
Нативная матрица штатной публикации, lifecycle установленных пакетов
и физическая приёмка A6/A7 учитываются отдельно.

## Backend этапа 11.2

База подэтапа — `654b3104eca93618d466f4afd1afd7e970a577d1`.

| Компонент | Было | Стало | Сохранённая гарантия | Проверка |
|---|---|---|---|---|
| Authority | Журнал внутри стенда | Штатный daemon передаёт свою writable `DaemonMutationJournal` в операции System/SSH и managed PAM. Worker открывает durable снимок того же журнала для чтения. | Типизированные владельцы, generation и проверка witness | PASS, совместные записи MFA и `user_default_shell`, отказ записи и retry в Debian 13 VM |
| Lifecycle | Тестовые IPC-команды писали желаемое состояние | `mfa_required` и Grace проходят штатную мутацию и применение PolicyRegistry. Authority держит отдельный durable intent публикации, а IPC сообщает желаемый статус из конфигурации политики. | Раздельный отчёт о сохранении конфигурации и результате применения | PASS, System-only и совместный System/SSH, reapply, restart, reboot, DISABLE |
| Package state | Маркер `package` внутри стенда | Штатный проверяемый `INSTALLED` требуется для production authority и административных операций | Отказ при неподтверждённом состоянии установки | PASS, реальные postinst базовых DEB на госте и отсутствие маркера в каталоге V2 |
| Administration | Собственный сокет | Команда `mfa_v2` на штатном административном сокете. Lifecycle-команды используют тот же обработчик политик, включая incident admission. | Штатная авторизация сокета, прежние схемы и always-on AdminAudit без provisioning полей | PASS, OTP-регистрация, профиль, revoke, Grant и отказ непривилегированному клиенту |
| Ресурсы | Изолированная директория под `/var/lib` | Профиль, RP, intent и activation в `dataDir/mfa-v2`. Объекты и receipts в защищённых каталогах SubjectStore. Authority lease и StoreLock в `runtimeDir/mfa-v2`. | Сохранение профиля и регистраций при повторном запуске, прежние lock scopes и publication | PASS, два отдельных UID lock inode с точными метаданными, восстановление runtime после reboot |
| PAM topology | Экспериментальный account stack | Штатный Debian 13 account stack включает обязательный `pam_fic_access.so` перед остальными account rules. При приёмке используется существующий verifier incident gate. | Штатный доступ и отказ incident gate остаются частью полного PAM transaction | PASS, реальная публикация System PAM со штатным профилем Debian и восстановление предшественника |
| Сборка | Runtime собирался через тестовые targets | `FIC_MFA_V2_BACKEND=ON` собирает daemon с `BUILD_TESTING=OFF` только для Debian 13. Общие исходники определены в `FicMfaV2Sources.cmake`. | Обычные сборки используют прежний payload до завершения публикации | PASS, daemon и opt-in workers, штатный DESTDIR и ожидаемый отказ install при включённом gate |

Временный gate закрыт по умолчанию. При включённом gate установка компонента
`fic` отклоняется до публикации бинарника. На испытательном стенде в
одноразовом госте используется настоящий штатный daemon и отдельно
подготовленный PAM worker. Нативный runner в
[`tests/integration/mfa-v2/backend`](../../tests/integration/mfa-v2/backend/)
использует базовые DEB только для создания реального package state и
конфигурации установщика.

Пока пакетные hooks v2 отсутствуют, `prepare_uninstall` требует сначала
снять активного v2 owner через штатный DISABLE. Ранее активированные v1
ресурсы освобождаются прежним backend при отсутствии v2 owner. Для этапа
11.3 используется команда `mfa_v2` на обычном сокете с прежними
[операциями Administration](administrative-api.md). Публикация PAM
payload, снятие временного сборочного gate и active REMOVE/PURGE
относятся к следующим подэтапам.

В System-only и System/SSH VM проверены неизменность активной generation
после reboot и release с сохранением регистраций. В SSH-прогоне профиль
повреждён перед DISABLE, который восстановил исходный `login` PAM.
Логи находятся в `/tmp/fic-stage112/native-system-final.log` и
`/tmp/fic-stage112/native-ssh-current.log`.

Обычные SSH writers при действующем v2 owner сохраняют отказ при
неподтверждённой совместимости. Приёмка изменений SSH-политик во
время действующей v2, матрица mixed SSSD для штатных пакетов и
отдельные нативные FIDO/QR проверки имеют статус NOT TESTED в 11.2.

### Регрессии 11.2

* PASS. Сборка Debian 13 с `BUILD_TESTING=OFF` в обоих вариантах gate,
  сборка opt-in PAM и unlock targets, штатный DESTDIR и ожидаемый отказ
  gated install. `path_layout_static_checks` включён в целевую выборку.
* PASS. Штатный daemon собран для профилей Debian 12, Ubuntu 24.04,
  Ubuntu 26.04 и ALT p11 в Debian 13 builder. MFA v2 отсутствует
  в их compile manifests. Нативные запуски этих дистрибутивов имеют
  статус NOT TESTED.
* PASS. Целевые CTest backend 9/9, регрессии MFA v1 5/5, ASan/UBSan
  3/3 для Administration, SubjectStore и Enrollment Flow.
  Восемь затронутых единиц трансляции прошли `-Wall -Wextra -Wpedantic`.
* PASS. Ещё шесть CTest для ModuleRegistry, PolicyExecutionPlanner,
  PAM capability, activation state и SSH, плюс отдельный root-тест
  сохранённой System PAM topology. Логи в
  `/tmp/fic-stage112/backend-extra-final.log` и
  `/tmp/fic-stage112/system-topology-final.log`.
* CI #455 на принятом `654b3104` — PASS. Удалённый CI для diff 11.2
  имеет статус NOT TESTED.

## Регрессии 11.1

* Штатный Debian 13 daemon собран с `BUILD_TESTING=OFF`. В его
  `compile_commands.json` нет исходников v2 факторов, SubjectStore
  и Enrollment Flow.
* В целевой экспериментальной сборке Debian 13 прошли 13/13 CTest.
  В выборке `path_layout_static_checks`, PAM control-flow analyzer,
  Grace state, session binding, OTP, FIDO, Enrollment Flow, admin API,
  MutationJournal, PAM capability admission, MFA coordinator,
  SSH primary handoff и login eligibility.
* Команды воспроизведения и состав гостя описаны в
  [README стенда](../../tests/integration/mfa-v2/system/README.md#совместная-mixed-проверка-этапа-11).
  Локальные журналы лежат в `/tmp/fic-stage11/`.

## Внешняя физическая приёмка

В испытательных VM физическое оборудование не использовалось.
После установки штатных DEB эти проверки выполняются в отдельной VM
с доступной аварийной консолью и тестовой локальной учётной записью.

1. **A6.** Передать в гостя физический CTAP1/U2F, затем CTAP2/FIDO2.
   Выполнить регистрацию и отдельное подтверждение касанием через штатный
   клиент. Проверить вход TTY с каждым ключом отдельно и отказ после его
   отключения. При двух зарегистрированных ключах удалить один и проверить,
   что другой продолжает работать. Указать модели, транспорт и маршруты.
2. **A7.** Создать отдельные тестовые регистрации TOTP и HOTP. Камерой
   телефона импортировать QR из обычных GUI и CLI, а для поддерживаемого
   self-enrollment также из VT или OpenSSH. Зафиксировать ОС, версию
   приложения и фактически проверенные параметры. Подтвердить регистрацию
   кодом приложения и открыть новый сеанс со следующим допустимым кодом.
   Использовать [матрицу профилей](otp-provisioning.md#проверенная-матрица)
   для раздельного учёта сканирования, импорта и работоспособности кодов.

В журнал приёмки входят только параметры профиля и результаты. Закрывающие
проверки — DISABLE, доступ штатным паролем и отзыв тестовой регистрации.
