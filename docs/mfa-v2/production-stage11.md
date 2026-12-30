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

## Штатные клиенты этапа 11.3

База — `674848c3605c8c61b4df67dbb2f5bd3787682a9e`.

| Компонент | Было | Стало | Переиспользованная реализация | Проверки |
|---|---|---|---|---|
| CLI | Экспериментальный executable | `fic-cli mfa` в Debian 13 с gate | `MfaCommands`, приватный терминал и общий AdminClient | PASS, обычный CLI в Debian 13 VM подтвердил чтение статуса и профиля, TOTP/HOTP, QR, отзыв и отмену |
| GUI | Панель в отдельном тестовом приложении | Диалог MFA в редакторе Identity and access management | `MfaPanel`, QtConcurrent и QLocalizationManager | PASS, штатное окно на Debian 13, чтение Authority и профиля RU/EN, offscreen smoke и регрессии панели |
| Lifecycle и Grace | Команды экспериментальной authority | `mfa_v2` через штатный сокет и PolicyRegistry | Policy IPC этапа 11.2 и штатный редактор Grace | PASS, CLI включает и снимает политику в VM, отправляет параметр Grace и отличает сохранение от ошибки применения |
| Provisioning | QR в тестовых клиентах | Общий QR и приватный ввод в штатном CLI/GUI | `Provisioning` и существующий защищённый ticket flow | PASS, TOTP/HOTP терминальные QR из VM и 14 синтетических наборов, декодированных с терминала и панели |
| Платформы | MFA v1 в обеих штатных программах | Оба клиента переключаются одним CMake gate только на Debian 13 | Platform profiles | PASS, штатные клиенты всех пяти профилей и Debian 13 с gate собраны; установка gated бинарников отклонена |

Все клиентские команды перечислены в [CLI README](../../fic-cli/README.md#mfa-v2-на-debian-13).
[Контракт клиентов](administrative-clients.md#штатные-клиенты-этапа-113)
описывает подключение панели и выбор backend. Тестовые QR и снимки панели с
фиктивными секретами находятся в `/tmp/fic-stage113/screenshots/`.

Обычный CLI также подтвердил регистрацию и отзыв на виртуальных CTAP2 и
U2F. USB/IP работал внутри одноразовой VM с обычным ядром Debian 13.
Сборка гостя с cloud kernel не содержит `vhci_hcd`. Журнал успешного
прогона находится в `/tmp/fic-stage113/native-fido-kernel.log`.

Прогон `/tmp/fic-stage113/native-reviewed.log` проверил штатный CLI
при ошибке записи журнала, выпуск и отзыв Enrollment Grant, реальный
reboot, а также успешный DISABLE при недоступном чтении повреждённого
профиля. Выпуск токена показан только в приватном TTY.

Проверены клиентские контракты под ASan/UBSan, Bash completion,
`path_layout_static_checks`, `module_ui_static_checks`, Admin API и ModuleRegistry.
По CI #456 на исходном коммите sanitizer и compiler-warnings jobs прошли.
Четыре платформы упали из-за старой сигнатуры `write_audit_log` в статическом
тесте, который актуализирован. Ubuntu 24.04 остановилась на HTTP 403 при
скачивании зависимости. Результат удалённого CI для diff 11.3 имеет статус
NOT TESTED.

В изолированном стенде запускались обычные сборки с system Qt и bundled
Qt 6.8.2. Для проверки bundled взяты библиотеки и plugins из базового
пакета и `QtConcurrent` из того же Debian 13 builder. Полная приёмка
вариантов штатного DEB относится к 11.4. Перед снятием gate пакет должен
поставлять зависимости общего QR и QtConcurrent для выбранного варианта Qt.

### Нативная матрица клиентов 11.3

| Сценарий | Обычный CLI | Обычный GUI |
|---|---|---|
| Статус и просмотр профиля | PASS | PASS, RU/EN |
| Смена профиля | PASS | PASS, смена TOTP на HOTP видна через CLI |
| TOTP и HOTP | PASS | PASS, оба профиля подтверждены из обычного окна регистрации |
| Декодирование QR | PASS | PASS, оба QR декодированы непосредственно из окна обычного GUI |
| CTAP2 и U2F | PASS | PASS, оба виртуальных устройства и чтение созданных записей из CLI |
| Отзыв регистрации | PASS | PASS |
| Замена регистрации | PASS, HOTP | PASS, HOTP с повторным декодированием QR |
| Enrollment Grant | PASS, выдача в TTY, статус и отзыв | PASS, выдача, показ Active и отзыв |
| ENABLE/DISABLE | PASS | PASS |
| Grace | PASS, запись через штатный IPC | PASS, запись из штатного редактора и чтение сохранённого значения |
| Ошибка backend | PASS, недоступность сокета и отказ записи | PASS, остановка daemon при открытой панели |
| Отмена регистрации | PASS | PASS |

Физические ключи, сканирование телефоном и установленный DEB имеют статус
N/A для 11.3. Скриншоты запуска штатного GUI в X11 находятся в
`/tmp/fic-stage113/window-screens/`. На RU включён масштаб 1.25.

В `/tmp/fic-stage113/native-gui-otp-final.log` успешные TOTP/HOTP и
чтение обеих регистраций через CLI подтверждены до остановки общего
runner. Его следующая проверка ожидала две записи в хранилище, тогда как
GUI-матрица добавила ещё одну пустую запись после отзыва. Сквозной
прогон базового lifecycle завершился отдельно в `native-reviewed.log`.
Оба нативных FIDO-сценария GUI подтверждены в `native-fido-gui-retry.log`
до той же проверки количества записей.
Замена, отзыв, отмена и диагностика остановленного daemon из обычного GUI
подтверждены в `native-gui-admin.log`.
Смена глобального профиля и сохранение Grace из обычного GUI подтверждены
в `native-gui-grace-final.log`.
В `native-gui-lifecycle-proven.log` ENABLE достиг Applied за 22,8 с.
Прогон дошёл до отзыва Grant после показа Active. Автоматизация потеряла
выбор после обновления списка, которое следует за Token status.
Отзыв выбранного Grant и штатный DISABLE прошли в отдельном прогоне
`native-gui-release.log`. После DISABLE daemon подтвердил Released и
отсутствие этого Grant.

## Production payload Debian 13, этап 11.4

| Пакет | Артефакты MFA v2 | Установка | Режим и зависимости |
|---|---|---|---|
| `fic` | Daemon, `pam_fic_factor.so`, `pam_fic_ssh_stage_v2.so`, `pam_fic_unlock_v2.so` | `/opt/fic/bin/fic`, `/lib/x86_64-linux-gnu/security` на amd64 | Daemon root:root 0755, PAM root:root 0644. liboath, libfido2 (≥ 1.15.0), libqrencode, PAM и зависимости существующего runtime |
| `fic` | `fic-unlock-mfa-v2`, языковые ресурсы | `/usr/libexec/fic/fic-unlock-mfa-v2`, `/opt/fic/lang` | Helper root:root 4755 и прежняя проверка доверенного executable |
| `fic-cli` | Обычная команда `mfa` и Bash completion | `/opt/fic/bin/fic-cli`, `/usr/share/bash-completion/completions/fic-cli` | root:root 0755 для ELF и 0644 для completion. libqrencode и совпадающая версия `fic` |
| `fic-gui` | Обычная MFA-панель, QtConcurrent из того же qt6-base | `/opt/fic/bin/fic-gui.real`, `/opt/fic/qt/lib` | GUI root:root 0755. Bundled Qt, libqrencode, совпадающие версии FIC и Qt provenance manifest |
| `fic-gui-system-qt` | Та же панель | `/opt/fic/bin/fic-gui` | GUI root:root 0755. Системные Qt libraries, в том числе `libqt6concurrent6`, и libqrencode |

Debian 13 автоматически выбирает MFA v2 по platform profile. Прежний
`FIC_MFA_V2_BACKEND` остался внутренним признаком выбранной композиции.
Daemon, PAM workers и unlock helper используют общий production-код.
Привилегированный helper открывается по штатному пути, а workers
читают production authority и durable MutationJournal. В DESTDIR
Debian 13 присутствует production payload. Отдельные тестовые targets
остаются в build tree.

Чистая установка использует существующие package hooks. Запуск
`fic.service` после `INSTALLED` вызывает `Authority::provisionBackend()`.
Daemon создаёт постоянные ресурсы с проверенными правами и восстанавливает
runtime после reboot. Первичная установка сохраняет `mfa_required=DISABLE`.
Успешный production startup включает проверку `O_TMPFILE` и соответствия
анонимного inode через `/proc/self/fd` в контексте `fic.service`.
Регистрации и receipts появляются при enrollment. UID lock создаётся по
необходимости. Authority lease, enrollment attempt locks и Grace state
также создаются при использовании соответствующего маршрута.
Расширенное восстановление после прерванного provisioning отложено
до этапа 11.6.

На этой стадии пакет Debian 13 отклоняет in-place upgrade с v1.
Для перехода требуется штатное снятие политики и удаление прежнего
пакета через его lifecycle. Старые scriptlets могут сработать до отказа
нового preinst. Переход с активным v2 owner ограждён проверкой до замены
payload, а действующий запрет active REMOVE сохранён. Полное испытание upgrade/REMOVE/PURGE относится к 11.6. Автоматической
миграции регистраций v1 нет.
Отказ входящего `preinst` проверен на извлечённом scriptlet штатного DEB
с инвентарём v1 в fixture (`preinst-v1.log`).

Отдельный коммит исправляет обработку отсутствующей локализации CLI.
Тест запускает штатный обработчик команды с доступным языком и с
отсутствующим fixture-каталогом. При отказе подтверждены fallback
`Unavailable` и exit code 1 до административного запроса.

[Команды сборки и package smoke](../../tests/integration/mfa-v2/packages/README.md).

### Пакетная совместимость 11.4

| Профиль | Реализация | Сборка | Payload и подтверждение |
|---|---|---|---|
| Debian 13 | MFA v2 | PASS, штатный Release без тестовых targets | PASS, семь DEB, manifest, ELF ABI и DESTDIR |
| Debian 12 | Прежняя | PASS, build profile | PASS, DESTDIR без MFA v2. Штатные DEB diff 11.4 — NOT TESTED |
| Ubuntu 24.04 | Прежняя | PASS, build profile | PASS, DESTDIR без MFA v2. Штатные DEB diff 11.4 — NOT TESTED |
| Ubuntu 26.04 | Прежняя | PASS, build profile | PASS, DESTDIR без MFA v2. Штатные DEB diff 11.4 — NOT TESTED |
| ALT p11 | Прежняя | PASS, build profile | PASS, DESTDIR с `pam_fic_pwtxn.so` без MFA v2. Штатные RPM diff 11.4 — NOT TESTED |

Сборки четырёх остальных профилей выполнены в Debian 13 builder.
Проверки release contract и Qt runtime compliance прошли локально.
[CI #457](https://github.com/RevoltStar/FIC/actions/runs/50803508749)
прошёл на базовом `6f17914d5f2aca6096a51c275be979cbb63f78d0`: пять
профилей, sanitizers и compiler-warnings. Для локального diff 11.4
удалённый CI имеет статус NOT TESTED.
Архивы amd64 версии `0.0.0~alpha` находятся в `/tmp/fic-stage114/debs-final-review`.
Журналы находятся в `/tmp/fic-stage114`: `package-release-build.log`,
`manifest-release.log`, `abi.log`, `destdir.log`, `stock-*.log` и
`alt-and-journal.log`. Повторная сборка в `debs-final-review`
с проверенной формулой минимума libfido2 дала те же control и payload
во всех семи DEB (`rebuild-equivalence.log`). Bundled Qt использует
Debian 13 qt6-base 6.8.2, исходная версия `6.8.2+dfsg-9+deb13u2`.

### Нативная приёмка штатных DEB 11.4

| Сценарий | Фактический результат | Evidence | Статус |
|---|---|---|---|
| Чистая установка и запуск | Изолированная Debian 13 KVM, `apt` из локального репозитория, `fic.service` active, `INSTALLED`, `Released` | `native-final-review.log`, DEB pristine install | PASS |
| Штатные GUI и CLI | Bundled Qt запущен из DEB, открыта MFA-панель. HOTP зарегистрирован через обычный CLI, терминальный QR декодирован | `native-final-review.log`, GUI panel, CLI OTP registration | PASS |
| ENABLE | Штатный CLI достиг `Applied` совместно с System и OpenSSH, LightDM включён в область System | `native-final-review.log`, System/SSH/LightDM activation | PASS |
| TTY и неверный фактор | `/usr/bin/login` создал сеанс пользователя на ttyS1. Следующая попытка с неверным HOTP получила отказ | `native-final-review.log`, real MFA TTY session и wrong factor refused | PASS |
| SSH | Обычный OpenSSH password + HOTP, выполнена команда в сеансе локального пользователя | `native-final-review.log`, real MFA SSH session | PASS |
| Restart и reboot | Сохранились generation, регистрация и RP. После смены boot ID подготовлен runtime и создан новый MFA-сеанс TTY | `native-final-review.log`, daemon restart и reboot restored runtime | PASS |
| LightDM/XFCE и privileged unlock | LightDM открыл сеанс после HOTP. Установленный setuid helper подтвердил FULL, штатный locker снял блокировку, ID сеанса сохранился | `native-final-review.log`, LightDM opened an MFA XFCE session и installed privileged helper unlocked | PASS |
| DISABLE | Authority вернулась в `Released`, обычный пароль открыл реальный сеанс ttyS1 | `native-final-review.log`, DISABLE and restored password-only TTY | PASS |
| System Qt | `apt` заменил bundled GUI и установил системные зависимости. Обычный GUI загрузил Qt и JPEG plugin | `native-final-review.log`, system Qt GUI smoke | PASS |

Изменение shell испытательного пользователя после ENABLE в первом
прогоне меняло доказанный SSH input
`/etc/passwd`, поэтому LightDM корректно получил отказ authority. Для
повторной проверки регистрация пользователя полностью выполняется до
ENABLE. Маркеры пользовательских сеансов печатают обычная login shell и
команда SSH. Для locker используется штатное ядро `linux-image-amd64`
с `uinput`.

Целевые регрессии включают статическую проверку путей, Bash completion,
IPC, ModuleRegistry, PAM dependency и package lifecycle contracts,
MutationJournal от непривилегированного пользователя, OTP/FIDO,
Authority, SubjectStore, Enrollment Flow и GUI/QR. Журнал
`sanitizers-results.log` содержит результаты четырёх целевых тестов
ASan/UBSan. `compiler-warnings.log` содержит проверку затронутых PAM
workers, helper и package startup с `-Wall -Wextra -Wpedantic`.
В журнале гостя остались сообщения `systemd-ssh-generator` об отсутствии
AF_VSOCK CID и предупреждение cracklib об отсутствующем словаре.
Установка и открытие проверенных сеансов прошли.

Финальный guest завершился с `FIC_STAGE114_RC=0`. Полная приёмка
установленных маршрутов, физических факторов и Grace двух сеансов одного
UID относится к 11.5. Расширенная проверка upgrade/REMOVE/PURGE и
прерываний provisioning относится к 11.6. Эти сценарии — NOT TESTED в 11.4.

## Диагностика применения MFA v2 (11.5A)

`fic-cli mfa enable` сохраняет желаемое состояние через enable_policy,
затем вызывает apply_policy. Если второй шаг не удался, остаются
`saved=true`, `applied=false` и клиентский код `SavedNotApplied`.
Повторный `fic-cli policy apply IDENTITY_ACCESS mfa_required` сам ничего
не сохраняет. Результат применения и диагностические записи политики
остаются в прежней структуре IPC.

Authority различает SSH и System preflight. Проверки с текстовым
интерфейсом переводятся в ограниченный набор причин в PreflightReason.h.
Координатор передаёт код через detail. Политика пишет в штатный журнал
ключ вида `[mfa2:MfaSshDirective]` и текст на языке daemon. Планировщик
включает запись в results[].diagnostics. AdminClient принимает только
известный ключ этой политики и передаёт его в Error.cause. CLI и панель
MFA самостоятельно локализуют его. Произвольные хвосты сообщений,
исключения и вывод команд не служат текстом для клиента. Неизвестный
отказ сохраняет безопасную общую диагностику. Версия IPC не менялась.

Для расследования отказа в журнале daemon ищите `FIC MFA v2 preflight`.
Поля `component`, `stage`, `service`, `code` и `cause` связывают клиентскую
категорию с конкретной проверкой. Например, для `service=login` при
`stage=topology` причиной `MfaPam` может быть
`unsupported effective login account stack`. Категория определяется
по известным сообщениям проверок. Само упоминание файла sshd_config,
Include или module не определяет причину. Для неизвестных сообщений
остаётся контекст проверки без непроверенного текста и аргументов.

| Пример ключа | Что проверять |
| --- | --- |
| MfaPasswd, MfaShadow, MfaNss | Порядок источников конкретной базы, полноту и доверенность NSS |
| MfaPam, MfaComponent, MfaIncident | Поддерживаемый PAM-стек, обязательные компоненты и account gate |
| MfaAuthsucc, MfaFaillock | Совместимость стратегии с SSH и подтверждение правил faillock |
| MfaSshSessions | Снятие защиты при наличии сеансов или дочерних процессов SSH |
| MfaSshDirective, MfaSshInclude, MfaSshUnit, MfaSshListener, MfaSshPolicy | Директивы и Match, Include, параметры службы, готовность sshd, конфликт обычной политики |
| MfaSshResource | Владельца и права доступа входных файлов SSH, наличие ключей хоста |
| MfaDm, MfaAutologin, MfaNopasswd | Инвентаризацию DM, фактическое отсутствие autologin и входа без пароля |
| Journal, Ownership, SystemIntent, Partial, RecoveryRequired | Достоверность журнала, владельца, регистрацию намерения, незавершённую публикацию и необходимость восстановления |

При отказе до первой публикации возможны одновременно желаемый ENABLE,
Released, generation 0 и отсутствие обоих владельцев. Обычная SSH-операция
продолжает блокироваться, пока MFA не применена или не отключена.
При доказанном журнале и отсутствии владельцев SSH и System сообщение
описывает ожидающий ENABLE. Само отсутствие записей не доказывает
целостность activation. При наличии владельца, незавершённой фазе или
недостоверном журнале сохраняются проверки восстановления. Конфликт
`ssh_use_pam` или `ssh_pubkey_auth` с MFA проверяется при чтении
конфигурации до сверки владения. После ошибки публикации проверьте
`fic-cli mfa status` и журнал, поскольку сохранение настройки не
гарантирует завершения перехода или отката.

## NSS Debian 13 (11.5A)

В образе чистой установки 11.4 сборка с `--no-install-recommends`
ставила libpam-systemd без libnss-systemd. Поэтому положительная
приёмка проверяла `files`. На том же типе гостя с установленным
libnss-systemd прежний SSH verifier в verifyDedicatedMfa передавал
`requireFiles=true` именно для фактора v2. До подготовки System intent
он отклонял уже passwd. Независимые проверки в SystemLoginTopology
и SshIdentityScope также не понимали эти источники.

| passwd | shadow | Совместный System/SSH до | Теперь |
| --- | --- | --- | --- |
| files | files | да | да |
| files systemd | files | нет | да |
| files | files systemd | нет | да |
| files systemd | files systemd | нет | да |
| files sss | files | да | да, прежний ограниченный mixed |
| files sss | files sss | нет | только прежняя System-only форма |
| files sss | files systemd | нет | нет |
| files systemd sss или files sss systemd | любой | нет | нет |

Общий разбор в MfaIdentitySources.h относится только к passwd и shadow.
Нужны обе базы по одному разу, files первым, без изменения действий
NSS. У остальных баз могут быть свои источники и действия. Допускаются
горизонтальные пробелы, табуляция и комментарии. Каждый потребитель
сохраняет собственную проверку защищённого чтения. System proof
продолжает учитывать исходные байты файла целиком. Даже изменение
комментария может потребовать обновления доказательства. Разрешение
того же набора источников при новой активации не разрешает drift.

При штатном [порядке NSS](https://manpages.debian.org/trixie/manpages/nsswitch.conf.5.en.html)
успех files завершает поиск. [nss-systemd](https://manpages.debian.org/trixie/libnss-systemd/nss-systemd.8.en.html)
может возвращать записи UserDB при промахе. Наличие локального имени
само по себе не подтверждает парольный маршрут. В проекции System
[pam_localuser](https://manpages.debian.org/trixie/libpam-runtime/pam_localuser.8.en.html)
проверяет локальность, [pam_unix](https://manpages.debian.org/trixie/libpam-runtime/pam_unix.8.en.html)
проверяет пароль, FIC подтверждает дополнительный фактор. Параметр
local_users_only ограничивает учёт неудач и не доказывает личность.
Для локальной парольной ветви проверяются однозначная пара в файле
passwd, прямой и обратный NSS, маркер x и единственная запись в доверенном
shadow. Это исключает опору только на UserDB при отсутствии локального
shadow. Проверка срока действия до enrollment остаётся отдельной.
Административная регистрация сохраняет привязку SubjectStore к локальным
имени и UID. Данные и формат регистрации не меняются.

При [SSH](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html)
сохраняются свидетельство метода, UID, имени, актуальная joint authority
и дополнительная привязка для password. Ed25519 проверяется OpenSSH,
проверка пароля к нему не добавляется. Неизвестный subject остаётся
Unproven. Для Domain действуют [ограничения SSSD](ssh-mfa-stage9.md#минимальный-debian-13-sssd-профиль)
на квалифицированные имена, диапазон UID и прямой и обратный lookup.
Даже при systemd после sss два совпадающих ответа NSS не доказывают,
что их дал SSSD, а не UserDB после промаха. Перед sss возможен приоритет
UserDB. Для расширения потребуется привязка каждого Domain-ответа к
доверенному responder либо отдельное доказательство непересечения
пространств имён и UID. Добавление источника только в mixed shadow также
меняет доказательство происхождения Unix-учётных данных. Поддержка
самостоятельного входа через homed, winbind и NIS не добавлялась.

### Приёмка 11.5A

Исторические результаты до пересмотра границы ENABLE в [11.5B](#live-115b).
Журналы ниже находятся в `/tmp/a115/`. Сборка семи DEB и проверка
состава прошли (`b4.log`, `verified-manifest.log`, `verified.sha256`,
пакеты в `verified/`). Воспроизведение на старых пакетах — `before.log`,
уточнение причины с новой диагностикой до изменения NSS — `diag.log`.
После закрытия SSH отказ воспроизведён как MfaPasswd.

| Проверка | Результат |
| --- | --- |
| Debian 13 KVM, чистая установка, libnss-systemd 257.13-1~deb13u1, TOTP из CLI с QR | PASS, `accepted.log` |
| Неподдерживаемая директива SSH, CLI RU/EN и policy apply | PASS, ожидаемый отказ |
| ENABLE и reapply той же generation, TTY с верным и неверным OTP, SSH password и Ed25519 с TOTP | PASS |
| Restart, reboot, повторный TTY, LightDM/XFCE, FULL unlock исходного сеанса | PASS |
| DISABLE, TTY по паролю и SSH только по ключу, неизменность NSS | PASS |
| Контрольные DEB на прежнем образе files с HOTP, включая XFCE и DISABLE | PASS, `files-verified.log` |
| systemd в одной строке, неоднозначная identity, защита файлов и drift | Регрессии, отдельная VM для этих вариантов не запускалась |

Штатный Debian создал конфигурацию NSS при установке libnss-systemd.
SHA256 всего nsswitch.conf до установки FIC, после ENABLE, после reboot
и после DISABLE совпал во всех четырёх точках
(`b953df1d0016f515fc052ca6bb0ccd092b8d13c8789c51c4eaef2b0461574e57`).
Стенд дожидается удаления runtime-каталога greeter после остановки DM.
Иначе асинхронный unmount logind способен вызвать отказ проверки mount
namespace при публикации (`verified.log`). Проверка в FIC сохранена.

Отдельный стенд этапа 9 на Debian 13 KVM с LDAP/SSSD и тестовыми
сборками System/SSH прошёл ENABLE, reapply, локальные password и
publickey с TOTP, доменные входы без запроса FIC OTP, отказ неверного
доменного пароля, оба варианта enrollment и RELEASE (`mixed-kvm.log`).
Временная копия runner использовала KVM и проверяла тип гостя kvm
после таймаута TCG на завершении (`mixed3.log`). Совместный mixed
с установленными DEB и DM на этом стенде не проверялся.

<a id="live-115b"></a>
## Применение при работающих службах (11.5B)

### Граница гарантий

`Applied` подтверждает опубликованную и активированную конфигурацию MFA
для **новых аутентификаций** на поддерживаемых локальных маршрутах.
Ранее открытые пользовательские сеансы продолжают работать. Попытка
аутентификации, начатая до применения MFA, может завершиться по прежним
правилам. В частности, PAM-диалог может уже существовать на экране
приветствия до ввода имени. FIC не устанавливает момент начала каждой
сторонней транзакции и не прерывает её. Дополнительный канал ранее
аутентифицированного SSH-соединения относится к существующему соединению.

CLI и GUI после успешного ENABLE повторно читают статус. Уведомление с
рекомендацией перезагрузить компьютер требует доступной authority,
`desired=ENABLE`, `Applied`, владельца System и ненулевой generation.
При отказе, Partial или неподтверждённом статусе сообщение об успехе
не выводится. Перезагрузка завершает старые сеансы и попытки входа.
Для активации новых правил она не требуется.

### Что проверяется при применении

* В SSH сохраняются проверка `KillMode=process`, verified restart,
  проверка listener, фактической конфигурации и runtime receipt.
  Открытые соединения и ожидающие ввода клиенты не блокируют ENABLE.
  При RELEASE по-прежнему требуется отсутствие дочерних процессов SSH
  до удаления выделенных PAM-файлов. При `MfaSshSessions` намерение
  DISABLE сохранено. Завершите SSH-соединения и повторите снятие.
* Проверяются штатные PAM-топологии и NSS, конфигурация DM, запреты
  autologin и nopasswdlogin, Xorg и credential-based вход XRDP.
  Для управляемого TigerVNC сохраняются проверка файлов конфигурации
  и сверка запущенного сервера с дисплеем, владельцем, logind leader,
  TLSPlain, loopback, PlainUsers и PAMService. PID-файл без подтверждённого
  сервера по-прежнему блокирует публикацию. Проверка параметров сервера
  не определяет состояние аутентификации его клиентов.
* MutationJournal, ownership, CAS, durable publication, повторное применение
  и восстановление после Partial используют прежний порядок. Проверка
  mount namespace сохраняется. При независимом отказе verified activation
  может потребоваться восстановление. ENABLE не выдаёт доверие Grace
  ранее открытым сеансам. Для сеанса без trust требуется FULL.
* Ранние варианты 11.5B пытались распознавать незавершённые попытки
  по audit identity, потомкам, аргументам процессов, дескрипторам и
  загруженным модулям. Эти признаки зависят от реализации приложений
  (например, sudo с askpass может создать потомка до проверки пароля).
  После пересмотра контракта от таких проверок при ENABLE отказались.
  Результат старой попытки входа не входит в критерии приёмки.

### Нативная приёмка 11.5B после пересмотра контракта

Изолированные KVM-гости Debian 13, штатные DEB FIC и штатный
`libnss-systemd`. В основных прогонах TOTP и HOTP конфигурация NSS
оставалась без изменений.

| Сценарий | Подтверждённый результат |
|---|---|
| ENABLE из SSH при открытом запросе пароля su | Applied. Оба SSH-соединения, выполнявшиеся команды sudo и su и сеанс XFCE сохранились. Повторное применение сохранило generation. |
| ENABLE при отдельном незавершённом входе SSH | Applied после смены MainPID sshd. Исход ранее начатого входа не оценивался. |
| ENABLE из штатного GUI в XFCE | Сеанс сохранился. При неподдерживаемой директиве SSH показана ошибка, уведомление об успехе появилось только после подтверждения активации. Проверены CLI RU/EN и журнал отказа. |
| Новые аутентификации | С TOTP и HOTP открыты сеансы TTY, SSH с паролем и Ed25519, LightDM. Неверный OTP отклонён в TTY и SSH. Отдельно проверен отказ SSH с одним ключом. |
| Restart daemon и reboot | Регистрация сохранилась. После перезагрузки подтверждены входы TTY и LightDM с MFA и разблокировка XFCE. В сеансе XFCE, существовавшем до ENABLE, PASSWORD доступен только после FULL. |
| RELEASE | Действующее SSH-соединение препятствовало снятию, PAM-файлы сохранились. После закрытия соединения повторное снятие успешно. Восстановлены TTY с паролем и SSH по ключу. |
| Дополнительный стенд XRDP и управляемого TigerVNC | ENABLE при работающих серверах. Существующие сеансы сохранились. При повторном подключении одного пароля недостаточно, с HOTP вход успешен. |

Полная матрица провайдеров, дисплейных менеджеров и удалённых маршрутов
в эту проверку не входит.

<a id="related-115c"></a>
## Совместимость с другими политиками (11.5C)

`Applied` сохраняет границу 11.5B. Способ настройки ресурса сам по себе
не определяет его пригодность. В `policy_list` для `mfa_required` на Debian 13
объявлены рекомендации `DAC:mode_and_owner_profiles`, `OSS:disable_autologin`
и `IDENTITY_ACCESS:disable_nopasswdlogin`. Они не включаются автоматически.
В профиле без целей nopasswdlogin последняя рекомендация отсутствует.
Обязательная зависимость самой политики автологина от
`controlled_display_managers` остаётся у этой политики.

| Проверка | Где и зачем |
|---|---|
| DAC и внутренние файлы | DAC выбирает профиль метаданных системных объектов. Пакеты поставляют модули и privileged helper, daemon обслуживает приватные каталоги и хранилище. Проверки владельца, доверенных родителей, ссылок, доступа к секретам и идентичности при CAS сохраняются непосредственно перед использованием. Исправление прав ранее недоверенного файла не доказывает его происхождение. |
| DM | SystemLogin получает фактическое состояние из inventory, `provePasswordRoute` и `verifyDisabled`. Нет отдельной проверки включения политик. Существующий блок FIC требует согласованного владельца. Отсутствие блока допускается. |
| PAM | Верификатор и C2 контролируют провайдера и топологию. Уже удовлетворённая активация Quality допускает повторную проверку при применении параметра. Запись слотов History и смена топологии требуют сначала снять MFA. Сохраняются независимый guard пустого пароля, привязка стратегии faillock и проверка локальных и доменных путей. |
| SSH | Обычная политика использует тот же verified adapter, PAM reference и журнал. После подтверждения публикации обновляются доказательства основного файла и работающего listener. Проверяется общий граф при прежнем generation. Проверка повторяется при финализации DISABLE, которая также может перезапустить sshd. |

Смена конфигурации, её публикация и подтверждение работающего сервиса —
разные операции. При ошибке после записи проверьте состояние политики,
`fic-cli mfa status` и журнал службы. При неподтверждённом графе вход
по новой конфигурации не авторизуется прежним доказательством. Перед
восстановлением подавленного правила входа без пароля или автологина
сначала устраните конфликт либо штатно снимите MFA.

### Целевая пакетная приёмка 11.5C

Две изолированные Debian 13 KVM, семь штатных DEB, системный
`libnss-systemd` и `files systemd`. В обеих VM проверены рекомендации
через IPC, CLI и GUI. Фактический автологин LightDM и доступный на запись
посторонним `sshd_config` (0666) блокировали ENABLE. После исправления
конфигурации вручную допустимы режим 0600 и один неявный ключ Ed25519.

* HOTP — Applied при выключенных трёх рекомендациях и
  `controlled_display_managers`. Проверены применение и снятие MaxAuthTries
  и Port (2222), отказ в установке UsePAM=no, reapply с PermitRootLogin=no
  и прежним generation. Безопасное снятие политик автологина и
  nopasswdlogin разрешено. Попытка включить authsucc не изменила common-auth.
* TOTP — при подавленном автологине снятие защиты DM отклонено до записи.
  Сохранены содержимое файла, действующий владелец и generation.
  При уже активном Quality применён и снят `password_min_length=15`,
  исходное содержимое pwquality.conf восстановлено.
* В обеих VM созданы сеансы TTY, SSH с паролем и SSH с Ed25519.
  Неверный OTP отклонён в TTY и SSH. Регистрация сохранилась после
  перезапуска daemon.
  После reboot прошли TTY, LightDM и разблокировка исходного сеанса XFCE
  через privileged helper. На HOTP дополнительно проверен отказ RELEASE
  при живом SSH-сеансе. После штатного DISABLE обе VM подтвердили вход
  в TTY по паролю и в SSH по ключу без второго фактора.

### Grace при активации и повторном применении (11.5D.1)

На Debian 13 отсутствующий или некорректный `mfa_unlock_grace_period`
сопровождается предупреждением и применяется как FULL (0 минут).
Сохранённое значение остаётся прежним. Прямое изменение параметра
через CLI или GUI по-прежнему проверяет диапазон от −1 до 60.
Публикация Applied сразу содержит эффективное значение. В уже действующей
активации публикация FULL меняет revision при смене значения и тем самым
аннулирует прежнее окно Grace. Generation сохраняется.

Целевая пакетная приёмка на двух Debian 13 KVM со штатным libnss-systemd
прошла для отсутствующего параметра (HOTP) и некорректного (TOTP).
На обеих VM повторное применение заменило 60 минут на FULL без изменения
generation и исправления сохранённого параметра. Обе VM после reboot
подтвердили обязательный второй фактор при разблокировке исходного сеанса
XFCE и штатный DISABLE. Журналы в `/tmp/fic-115d/`.

### Подтверждение смены профиля (11.5D.2)

Daemon проверяет состояние Released и совместимость через действующую
модель профиля и SubjectStore. CLI и GUI получают число затронутых
регистраций и разрешений на регистрацию. Сохранение требует подтверждения
конкретного нового профиля и набора записей. Между просмотром и ответом
администратора блокировки не удерживаются.

При подтверждении daemon повторно строит план и проверяет ревизии,
incarnation и доказательства владения. Изменившийся план отклоняется.
Только несовместимые записи отзываются через существующий CAS.
Профиль публикуется после успешного отзыва. Если публикация не удалась,
результат сообщает число уже подтверждённых отзывов. Для повтора нужен
новый просмотр. Смена профиля при активной MFA запрещена.

В штатных DEB на Debian 13 KVM подтверждены отмена и отзыв через CLI
(HOTP → TOTP), повторная регистрация и отмена и отзыв через GUI
(TOTP → FIDO). Нативный журнал в `/tmp/fic-115d-profile/profile2.log`.

### Incident Response и self-enrollment (11.5D.3)

На production-маршрутах self-enrollment проверяется подтверждённый режим
Incident Response. OFF и PASSIVE допускают регистрацию при соблюдении
остальных условий. ACTIVE требует решения Pass от штатного Incident
Access Gate для пользователя и PAM-сервиса текущего входа.
Неподтверждённый режим и недоступное обязательное решение приводят
к отказу.

Проверка действует перед запросом токена и при повторной проверке
authority в Enrollment Flow. Регистрация через локальный вход также
проверяет доступ до публикации, поскольку штатный PAM account gate
вызывается после PAM auth. Account gate продолжает принимать собственное
решение. Изменение режима после завершения регистрации может повлиять
на account/session текущего входа.

Штатный положительный сценарий ACTIVE заблокирован на уровне
согласования SSH. В Debian 13 KVM воспроизведены оба порядка включения.
Переход в ACTIVE до ENABLE MFA и после ENABLE вернул
`ACTIVE mode or required ssh_use_pam apply failed`. Вариант ACTIVE до
MFA подтвердил, что `ssh.service` уже неактивна после отказа.
`recomputeAccessReadiness` останавливает SSH перед подтверждением
предпосылок, тогда как Debian verified apply `ssh_use_pam` требует
действующую службу. Кроме того, последующий штатный Incident SSH verifier
проверяет `PAMServiceName=sshd`, а MFA публикует отдельный PAM-сервис.
Это ограничение находится до Enrollment Flow. Исправление требует
согласования протокола остановки и публикации SSH и доказательства
доступности PAM account gate в обоих маршрутах. Эти механизмы в 11.5D.3
сохранены.

В нативных Debian 13 KVM с libnss-systemd обе SSH-цепочки прошли
self-enrollment в OFF и PASSIVE. В контролируемом окне до согласования
ACTIVE и при недоступном daemon отказ не изменил Grant и receipt.
Проход с неподтверждённым режимом дал отказ без изменения записей,
при этом существующее реагирование остановило SSH. Отдельный проход
с переводом часов гостя подтвердил отказ после истечения штатного
300-секундного Grant, обычный MFA-вход по ключу, DISABLE и итоговый
код 0. Журналы `incident3.log`, `incident-final2.log`, `expiry.log`,
`incident2.log` и `active-proof.log` в `/tmp/fic-115d-enrollment/`.
Четыре целевых регрессии enrollment и Incident Access Gate, ещё два
CTests режима и переходов Incident Response, проверки пути и упаковки
прошли.

#### Дополнительная диагностика 11.5D.3B

[Исследование совместимости Incident Response с verified SSH](incident-ssh-11-5d3b.md)
подтвердило, что конфликт остановки и повторного применения `ssh_use_pam`
возникает и без MFA. Штатное восстановление listener после отказа ACTIVE
сохраняет владельца MFA, но требует нового runtime receipt. Положительная
приёмка штатного ACTIVE пока открыта.

### Ограничение authsucc (11.5D.4)

Production MFA v2 по-прежнему поддерживает `preauth_required` и
`preauth_requisite`. Для `authsucc` сохраняется отказ. Смена стратегии
при действующем владельце MFA требует RELEASE.

В исходниках Debian PAM 1.7.0-5 `authsucc` сбрасывает tally сразу после
успешной собственной проверки. Он не получает итог незавершённой PAM auth
цепочки. Вариант с account entry point относится к действующей схеме
preauth. Он не реализует ту же auth-топологию во всех маршрутах, в том числе
в разблокировке. [Документация Debian trixie](https://manpages.debian.org/trixie/libpam-runtime/pam_faillock.8.en.html)

* Ранний сброс после пароля или в первой SSH PAM-транзакции происходит до
  обязательного OTP. Вариант не подходит для password + OTP и не покрывает
  Ed25519 + OTP.
* Отложенный сброс после OTP возможен в изолированном SSH-стеке.
  [Прежний прототип с OpenSSH](../native-mfa-d13/compatibility-followup/prototype/authsucc-post-otp.json)
  подтвердил сохранение tally при неверном OTP и сброс при успехе.
  Это свидетельство относится к прототипу, который предшествовал production
  MFA v2.
* В совместном System/SSH прототипе остаётся поздний
  `deny_empty_password_login`. После сброса он всё ещё может завершить PAM
  auth отказом. Потребовалось бы согласовать порядок и владение
  самостоятельным guard и слотом authsucc на всех локальных ветвях.
  [Совместный отказ](../native-mfa-d13/compatibility-followup/prototype/authsucc-joint-refusal.json)
* В текущем production коде `factorRules` умеет проецировать кандидат с
  `authsucc` после фактора. Этого недостаточно для совместной публикации.
  `projectLockerPrimary` отклоняет стратегию, SSH admission отказывает,
  а проверка SSH-владельца в MutationJournal принимает только две стратегии
  preauth. Замена условий допуска потребовала бы связать отдельные SSH
  стадии, графы входа и разблокировки и символьное доказательство с общим
  lifecycle, включая reapply и RELEASE. Сторонний или локальный guard
  нельзя молча переместить или снять ради этой композиции.

Этап завершён по варианту B. Production-политики PAM, tally и сериализация
владения для authsucc сохранены. Повторно проверены целевые регрессии
верификатора PAM, топологий System и зависимости SSH. Предыдущая нативная
приёмка отказа используется как историческое доказательство.
[Артефакты отказа](../native-mfa-d13/compatibility-followup/acceptance/authsucc-refusal/)
[System-only ownership](../native-mfa-d13/system-only-faillock/)

Шесть целевых CTest на Debian 13 прошли.
Журнал сохранён в `/tmp/fic-115d-authsucc-tests.log`.

### Согласование SSH и Incident Response (11.5D.3C)

На штатном backend Debian 13 сохранена зависимость ACTIVE от включённой
`ssh_use_pam`. Перед управляемой остановкой FIC проверяет действующее
`UsePAM=yes`. При фактическом несоответствии необходимая политика
применяется, пока listener доступен. Для уже корректной конфигурации
достаточно подтверждения без повторной записи. Снимок конфигурации
и окружения systemd сравнивается при восстановлении.

Маршрут `sshd` проверяется для штатного SSH. Маршрут `fic-sshd-mfa`
требует совпадающего владельца generation, сохранённой публикации SSH
и полной проверки PAM через verified adapter. Bridge проверяет
effective PAMServiceName для выбранного маршрута. Ограничения
Incident Access Gate, включая обязательный account gate, сохраняются.

Восстановление начинается только по записи Incident Response о
собственной остановке. Для проверки `sshd -T` при остановленной службе
используется существующий проверенный механизм подготовки штатного
RuntimeDirectory. Проверка не запускает службу. Пока выполняется
согласование, запись остановки сохраняется. После запуска MFA
переиспользует verified reapply и MutationJournal для подтверждения
нового listener при прежней generation. Только после проверки службы
снимается запись остановки. Если запуск, проверка или подтверждение
receipt не удались, guard останавливает восстановленные службы.
Перед следующей попыткой FIC сбрасывает состояние systemd `failed`
только у служб с доказанной записью остановки.
Состояние Ready публикуется после согласования.

Штатные DEB проверены в изолированной Debian 13 KVM. Обычный SSH-вход
и self-enrollment в ACTIVE подтвердили password и Ed25519 с HOTP
и созданием пользовательских сеансов. При Incident STANDARD обе
цепочки регистрации были отклонены с сохранением записи Grant.
Снятие блокировки вернуло доступ. При нарушении прав `sshd_config`
guard остановил SSH, а после возврата доверенных прав восстановил новый
listener и вход с MFA при прежней generation. Restart daemon, reboot
и DISABLE в ACTIVE также подтверждены.

При занятом порте запуск отказал, а при bind mount файла журнала
публикация receipt отказала с `EBUSY`. В обоих случаях допуск оставался
закрытым. После снятия отказа FIC восстановил listener и receipt,
а пользователь открыл новый SSH-сеанс с прежней generation без
ручного reapply. Отдельно зафиксирована компенсирующая остановка при
отказе verified activation из-за изменения mount namespace.
Журналы в `/tmp/fic-115d3c/`.

### Follow-up 11.5D.3C: ложные инциденты, выход из ACTIVE и долговечность witness

Ревью `4487e7d9` выявило три дефекта. Все три подтверждены на коде до
исправления и воспроизведены тестами.

**P1.1. Ложные инциденты при управляемой остановке SSH.** В ACTIVE preflight
Incident Response сам останавливает SSH, а зависимые политики применялись,
пока listener ещё не восстановлен. Отказ `ssh_use_pam` и зависящих политик
попадал в `PolicyIncidentReporter` до восстановления. Теперь при
`readiness != Ready` и режиме ACTIVE проход `run_daemon_apply_all_pass`
сначала выполняет `recomputeAccessReadiness()`, то есть штатную остановку и
восстановление SSH, и только затем применяет политики. Admission-колбэк
отмечает `NET/SshEdit/ssh_use_pam` как инфраструктурный отказ только если
SSH-предусловие действительно не подтвердилось после восстановления; итог
оценивается после завершения предусмотренного восстановления. Реальный отказ
применения или восстановления по-прежнему доходит до `PolicyIncidentReporter`
и настроенной реакции. Сам репортёр и механизм Dependency не менялись.

**P1.2. Избыточные требования при выходе из ACTIVE.** `restoreIncidentSsh()`
через `captureIncidentSshPlan()` требовал условия, относящиеся только к
ACTIVE: PAM Incident account gate для `sshd`/`fic-sshd-mfa`, будущее
подтверждение bridge и совпадение окружения systemd. Поэтому переход
Degraded ACTIVE → OFF/PASSIVE при нарушенной Incident PAM-топологии не
завершался. Теперь требования разделены по режиму: в ACTIVE они прежние;
в OFF/PASSIVE при generation = 0 (MFA выключена) достаточно записи владения
остановкой; при generation ≠ 0 сохраняются проверки MFA и обновление runtime
receipt (`mfaV2Authority().transition`), но не условия ACTIVE. Восстанавливаются
только службы с доказанной записью остановки.

**P2.1. Потеря владения при отказе fsync после удаления witness.** `save()`
считал отказ удаления и удаление без подтверждённой долговечности одним
результатом, а `restore()` при ошибке возвращал карты владения, из-за чего
последующий `block()` мог остановить SSH без долговечной записи владельца.
Теперь различаются `removed` и `durabilityConfirmed` существующего
`AtomicRemoveResult`: при удалённом, но не подтверждённом witness
выставляется `witnessRemovalPending_`, `confirmWitnessAbsence()` через
`AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState()` повторяет
проверку; `load()` подтверждает отсутствие до любых новых притязаний на
владение, `block()` в этом состоянии не делает компенсирующую остановку,
а успешно проверенный listener остаётся запущенным. Повтор после устранения
отказа не запускает и не останавливает SSH. Контракт `AtomicFileWriter` не
менялся.

Регрессии: `ssh_runtime_tests` (отказ удаления witness и отказ fsync после
удаления, повтор), `incident_apply_routing_static_checks`,
`firewall_static_checks` (форма admission-колбэка) и нативные сценарии
пакетного runner `followup-stock`/`followup-mfa`. Во время длинного прохода
с SSH-барьером admin socket может закрыть поставленные в очередь соединения
(`MAX_ADMIN_CONNECTIONS`, `FIRST_PACKET_TIMEOUT`), поэтому опрос в стенде
повторяет запрос при сбросе соединения. Журналы в
`/tmp/fic-115d3c-followup/`.

### Штатный libpam-wtmpdb в Debian 13 (11.5E.1)

System login допускает штатное интерактивное правило
`session optional pam_wtmpdb.so skip_if=sshd` в `common-session` после
первичных правил. Совместное присутствие с `pam_systemd.so` проверяется
в порядке `pam-auth-update`. Сохраняются варианты без обоих дополнений
и с каждым из них отдельно. Права и байты `pam_wtmpdb.so` входят в
существующее доказательство System PAM.

SSH verifier сравнивает эффективные правила session штатного
`sshd` и выделенного сервиса и закрепляет байты модулей. Для графических
маршрутов MFA v2 штатный `common-session` входит в снимок источников.
Пакетный образ устанавливает `libpam-wtmpdb` через apt и проверяет
неизменность сформированного `common-session`.

На Debian 13.8 VM с исходной регистрацией `admsys` ENABLE прошёл
проверку session stack и остановился на отдельном ограничении password
stack. В штатном для установленного GNOME Keyring `common-password`
присутствует `password optional pam_gnome_keyring.so` после
`pam_permit.so`. Это правило выходит за рамки принимаемого password
профиля. На ВМ сохранены оба пакетных правила, проверены состояние
`Released` и подтверждённая регистрация `admsys`.

Debian включил собственный учёт сеансов OpenSSH и добавил
`skip_if=sshd` в PAM-профиль, чтобы штатный SSH с PTY записывался
один раз. `skip_if` сопоставляет имя PAM-сервиса.
[Debian Bug #1102643](https://bugs.debian.org/1102643)

На чистой Debian 13 KVM с production DEB `1.0.2~alpha` штатный SSH
записал одну строку `pts/1`. При password + OTP и Ed25519 + OTP с
`PAMServiceName=fic-sshd-mfa` появились две завершённые записи на сеанс:
`pts/1` от OpenSSH и `ssh` с PAM service `fic-sshd-mfa`. В wtmpdb
также подтверждены записи `login` на `ttyS1` и `lightdm` на `tty7`.
Пакетные прогоны с HOTP и TOTP подтвердили TTY, оба SSH-маршрута,
LightDM, restart, reboot и DISABLE. Хеш `common-session` сохранился
на всём жизненном цикле.

Журналы сборки, CTest и нативных проверок в `/tmp/fic-115e1/`.

### GNOME Keyring и граница учёта SSH (follow-up 11.5E.1)

System Login принимает пакетный `Password-Final` GNOME Keyring в виде
`password optional pam_gnome_keyring.so` только после штатного
`pam_permit.so` в `common-password`. Дополнение проверяется тем же
сравнением эффективного стека. Правило и байты модуля входят в отпечаток
System PAM. Проверка успешных путей смены пароля сохраняет требования
к `pam_pwquality`, `pam_pwhistory` и передаче токена `pam_unix`.

В Debian 13 пакетный профиль `gnome-keyring` добавляет только password
hook. Графические auth/session-правила с `pam_gnome_keyring` живут
в сервисах DM и уже входят в штатные шаблоны MFA v2. Пакетный образ
устанавливает GNOME Keyring через apt. Стенд сверяет `common-password`
и меняет пароль через штатный `passwd` при действующей MFA.

OpenSSH открывает PAM-сеанс до обработки SSH-каналов и запроса PTY.
Параметр `skip_if` сопоставляет только имя PAM-сервиса. Поэтому
`skip_if=sshd,fic-sshd-mfa` применялся бы также к соединениям без
PTY. [OpenSSH Debian](https://sources.debian.org/src/openssh/1:10.0p1-7%2Bdeb13u4/sshd-session.c/#L2820)
[pam_wtmpdb(8)](https://manpages.debian.org/trixie/libpam-wtmpdb/pam_wtmpdb.8.en.html)

Нативный прогон на Debian 13 KVM подтвердил, что с MFA пароль и Ed25519
дают одинаковый результат. Соединение с PTY записывают OpenSSH (`pts/1`)
и PAM (`ssh`, сервис `fic-sshd-mfa`). Соединение без PTY записывает
только PAM. До ENABLE штатный SSH с ключом даёт одну запись для PTY
и ноль для сеанса без PTY. После DISABLE восстановились те же значения.
Записи TTY и LightDM сохранились.

Общее исключение `fic-sshd-mfa` потеряло бы единственную запись сеанса
без PTY. Поэтому FIC сохраняет PAM-проекцию и учёт в текущем виде.
Для устранения дубля потребуется учёт всех сеансов со стороны OpenSSH
или доверенный признак PTY к моменту записи. Существующий контракт
`MutationJournal` и системный `common-session` сохраняются.

Целевой пакетный прогон TOTP подтвердил отдельное сохранение и применение
ENABLE, смену пароля, TTY, SSH, вход LightDM/XFCE, сохранение регистрации
при restart, а также reboot и DISABLE с исходными `common-password` и
`common-session`. В полном прогоне отдельная проверка FULL unlock XFCE
получила `denied FULL`. На исходной `192.168.1.170` из-за аварии VirtualBox
удалось проверить исходную регистрацию `admsys` и SSH до ENABLE.
Журналы находятся в `/tmp/fic-115e1-keyring/` (`kvm-native.log`,
`kvm.log`, `virtualbox.log`).

### Штатный KDE Plasma с libpam-fprintd (11.5E.2)

В Debian 13 `libkscreenlocker6` поставляет отдельный PAM-сервис
`kde-fingerprint`. Наличие `pam_fprintd.so` само по себе совместимо
с MFA. FIC доказывает, что этот сервис не может разблокировать KDE,
независимо от наличия сканера или зарегистрированных отпечатков.
[Профили KDE в Debian](https://lists.debian.org/debian-release/2025/06/msg00773.html)

При новой System MFA activation FIC проверяет штатный predecessor
`/usr/lib/pam.d/kde-fingerprint` и публикует
`/etc/pam.d/kde-fingerprint` с единственным правилом
`auth requisite pam_deny.so` до публикации парольного locker `kde`.
System authority связывает override с inode и точными байтами из
существующего witness, а также проверяет доверенность и digest
`pam_deny.so`. Обе операции входят в существующий System owner
MutationJournal. При DISABLE обратный порядок снимает парольную
проекцию перед удалением принадлежащего FIC запрета. Восстановление
использует тот же CAS и подтверждение долговечности, что и другие
System PAM overrides.

Если точный deny-профиль уже установлен администратором, FIC
фиксирует его для runtime proof без перезаписи и сохраняет при
DISABLE. Другой локальный профиль вызывает отказ до публикации.
Пакетные профили, глобальный стек и административный контракт
`kde-smartcard` сохраняются. Для старой уже действующей активации
без fingerprint override остаётся прежнее доказательство отсутствия
альтернативы. При повторной активации после DISABLE применяется
новая схема. CLI и GUI показывают локализованное предупреждение
при действующей System MFA с ограничением fingerprint unlock.

Штатные DEB `1.0.2~alpha` проверены на исходной Debian 13.8 VM
после переноса диска из VirtualBox в QEMU/libvirt. До замены пакетов
журнал подтвердил исходный отказ `SystemLogin service=kde`. С новым
пакетом и установленным `libpam-fprintd 1.94.5-2` прошли ENABLE,
повторный apply и restart с generation 2. В Plasma Wayland и X11
SDDM создал активный пользовательский сеанс. Реальный locker отклонил
неверный пароль и неверный TOTP и вернул тот же сеанс после FULL.
Вызов PAM-сервиса `kde-fingerprint` вернул `PAM_AUTH_ERR` без
conversation. Физический сканер в VM не проверялся.

Проверены два административных предшественника. Пользовательский
PAM-профиль со своим комментарием вызвал отказ ENABLE и сохранил
байты и inode. Точный запрет прошёл ENABLE и DISABLE с сохранением
inode. В отдельной изолированной Debian 13 VM без `libpam-fprintd`
прошли ENABLE, deny отдельного сервиса, SDDM, FULL unlock Plasma
Wayland с HOTP, отрицательные попытки, Grace и DISABLE.

Первый reboot на исходной VM сохранил generation 2 и запрет
fingerprint. DISABLE вернул исходные контрольные суммы PAM.
При повторной проверке с generation 6 startup завершился
`RecoveryRequired`: финальная verified activation SSH получила
`CleanupFailed` при снятии временного mount каталога PAM-модулей
(`umount2 EBUSY` после пяти секунд). Это оставило System и SSH
owners действующими и вызвало отказ по authority на TTY.
Следующая штатная загрузка восстановила authority на том же
generation 6. Штатный `fic-cli mfa disable` вернул `Released`,
снял оба KDE override и сохранил контрольные суммы PAM и ранее
существовавшие регистрации. Повторный reboot с SSH остаётся
нестабильным. Механизм cleanup SSH не входит в изменение 11.5E.2.

Сборка, CTest, повторный запуск без пакета и диагностика SSH
находятся в `/tmp/fic-115e2/`. Нативные результаты с исходной VM
находятся в `/var/tmp/fic-115e2-live/`.

### Синхронизация пакетного теста XFCE (11.5E.3B)

Fixture ждёт готовое поле текущего диалога XFCE через AT-SPI.
`GtkPlug` диалога вложен в дерево screensaver, поэтому поле и метка
`Verification code:` связываются с PID диалога на уровне виджетов.
Проверяются показ, доступность и возможность редактирования
маскированного поля. Текст введённых данных не читается. После
пароля fixture ждёт метку OTP у того же PID. Результат проверки
отбирается от свежего journal cursor этого ввода. Попытки
пакетного сценария закрывают диалог после отказа и проверяют
идентификатор исходного сеанса.

TOTP вычисляется у готового prompt. Перед новой успешной попыткой
fixture резервирует более свежий шаг, а около границы ждёт
следующего шага в пределах доступного времени. Для replay
используется код непосредственно предшествующего входа через
LightDM с проверкой остатка допустимого окна. HOTP использует
последовательные счётчики для входа, unlock и проверки replay.
Ожидания ограничены, диагностика содержит стадию, состояние поля
и количество таймаутов probe.

Аналогичные паузы заменены в XFCE fixture этапа 10. Исторический
`denied FULL` по-прежнему не атрибутирован.
[Исследование 11.5E.3A](stability-stage11-5e3a.md#p1-full-unlock-xfce)
[Отображение prompt в Debian XFCE](https://sources.debian.org/src/xfce4-screensaver/4.20.2-1/src/gs-lock-plug.c)

#### Регрессия задержанного prompt

Для отдельного тестового helper применить
[`delay-xfce-otp.patch`](../../tests/integration/mfa-v2/packages/delay-xfce-otp.patch)
к временной копии исходников в сборочном окружении Debian 13.
Сконфигурировать каталог `fic` с `FIC_TARGET_PLATFORM=debian-13`
и собрать цель `fic-unlock-v2`. Указать бинарник
`fic-unlock-mfa-v2` в `FIC_MFA_PACKAGE_DELAYED_UNLOCK_HELPER`
при запуске `tests/integration/mfa-v2/packages/run.sh` со штатными
DEB. Runner устанавливает его только внутри одноразовой VM
до применения MFA. Шесть секунд добавляются перед OTP prompt.
Fixture ожидает готовое поле, проверяет наблюдаемую задержку и
требует фактическую разблокировку исходного сеанса. Для
контрольного прогона использовать тот же runner без переменной.

#### Нативная приёмка Debian 13

| Стенд | Подтверждённые сценарии | Журнал |
| --- | --- | --- |
| Штатные DEB, HOTP, без GNOME Keyring | FULL и Grace PASSWORD в сеансе до ENABLE. После reboot новый вход LightDM, отказы для replay, неверного пароля и неверного OTP, FULL в исходном сеансе. DISABLE восстановил штатный вход. | `/tmp/fic-115e3b/hotp-verified.log` |
| Штатные DEB, TOTP, GNOME Keyring | FULL и Grace PASSWORD в сеансе до ENABLE. После reboot новый вход LightDM, отказы для replay, неверного пароля и неверного OTP, FULL в исходном сеансе. DISABLE восстановил штатный вход. | `/tmp/fic-115e3b/totp-focused.log` |
| Штатные DEB с диагностическим helper, TOTP, GNOME Keyring | Задержка OTP наблюдалась до и после reboot. FULL и Grace PASSWORD разблокировали исходный сеанс. После reboot подтверждены отказы для replay, неверного пароля и неверного OTP. DISABLE восстановил штатный вход. | `/tmp/fic-115e3b/delayed-verified.log` |
| Fixture этапа 10 `LOCK_HOTP` | XFCE отклонил неверный первый фактор и OTP, выполнил FULL в исходном сеансе. Release прошёл. Тестовый образ использует `dbus-user-session` для доступа к AT-SPI. | `/tmp/fic-115e3b/stage10-session.log` |

Локально проверены запаздывающий ответ probe, отказ для другого поля
и отбрасывание ответа от заменённого диалога. Проверки статической
раскладки путей и PAM-контрактов пакетов прошли.

Контрольный прогон TOTP использовал временную копию пакетного fixture
с той же графической последовательностью. Из неё исключены смена
пароля и посторонние проверки TTY/SSH до reboot. Более широкий
прогон со штатным helper дошёл до FULL и Grace, затем `pam_pwquality`
отклонил сгенерированный пароль на отдельной проверке `passwd`
(`/tmp/fic-115e3b/totp-verified.log`). Полный диагностический прогон
TOTP прошёл, включая `passwd`.

### Диагностика EBUSY при verified activation SSH (11.5E.3C)

При первом `EBUSY` для каждой цели cleanup пытается прочитать метаданные
`/proc`. Если cleanup завершается ошибкой, её сообщение содержит mount ID,
идентичность mount namespace и доступные наблюдения о держателях.
`confirmed:fd` означает точное совпадение `mnt_id` открытого FD в момент
замера. `potential:mapping` означает совпадение backing device и, для
отдельного файла, inode. По `maps` нельзя установить, через какой bind
открыли файл. `holders=insufficient` означает, что подходящую ссылку
найти не удалось. В частности, очередь fanotify таким чтением не видна.
[proc_pid_fdinfo(5)](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html)
[proc_pid_maps(5)](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html)

На выборку выделяется до 40 мс на цель и 100 мс суммарно внутри
существующих 5 секунд. Время проверяется между чтениями procfs.
Для цели действует предел в 4096 просмотренных записей и 8 находок.
Читаются метаданные, ссылки `fd` и `map_files` не открываются.
Диагностика не участвует в проверке identity, выборе статуса или
сертификации нового runtime receipt. При успешной очистке после
временного `EBUSY` ошибка по-прежнему отсутствует.

Освобождение последней ссылки делает обычный unmount возможным, но
не удаляет уже оставленный mount. Следующая активация выполняет
`validatePublicationEnvironment` и возвращает `ResidualMounts`
для публикации `fic-vcsa.*` до захвата новой цели. Это защищает от
принятия остатка с недоказанным владением. Для восстановления без
reboot достаточно снять доказанный остаток обычным unmount в его
namespace, затем выполнить штатный reapply. По одному имени пути или
префиксу источника безопасно автоматизировать этот шаг нельзя.
Если понадобится автоматическое восстановление, минимальное
расширение должно сохранять доказательство владения конкретной
публикацией до mount и проверять её identity перед каждым unmount
в рамках существующей блокировки. Исторический спонтанный держатель
остаётся неизвестным.

#### Проверка восстановления на Debian 13

В одноразовую KVM без сети установлены штатные DEB. Для прогона
заменён только бинарник daemon на сборку с диагностикой. В контрольном
состоянии MFA была `Applied`, generation 4, остатков не было.
Fixture сверил mount ID с `fdinfo`, удерживал executable mapping
`pam_unix.so` восемь секунд и сразу закрыл исходный FD. Cleanup
закончился через 5000 мс после 52 попыток, с `primaryStatus=Success`,
`CleanupFailed` и `potential:mapping` для PID fixture. После
освобождения mapping остался mount 162 каталога PAM-модулей.

| Действие на той же загрузке | Остаток | MFA и SSH ownership |
| --- | --- | --- |
| Автоматический periodic apply | Тот же mount 162 | `RecoveryRequired`. Generation 4, регистрации и SSH owner сохранены. Runtime receipt остался прежним и не подтверждает новое состояние. |
| Ручной `fic-cli mfa enable` | Тот же mount 162 | Команда завершилась с кодом 1. Lifecycle, generation, регистрации, SSH owner и receipt совпали с periodic apply. |
| `systemctl restart fic.service` | Тот же mount 162 | Lifecycle, generation, регистрации, SSH owner и receipt совпали с periodic apply. |

Наличие SSH listener во всех трёх случаях не означало готовности MFA.
TTY отклонял корректный пароль ещё до запроса OTP. В повторном опыте
SSH-клиент с корректными данными также не получил пользовательский
сеанс ни после periodic apply, ни после reapply, ни после restart.

После сверки полного mountinfo испытательный стенд снял именно этот
остаток обычным unmount. Штатный reapply вернул `Applied` в той же
загрузке, обновил runtime receipt и сохранил SSH ownership, generation 4
и регистрацию. Подтверждены настоящий вход TTY и SSH по паролю и HOTP.
Варианты «снятие остатка + только periodic apply» и «снятие остатка +
только restart daemon» отдельно не испытаны.

Целевые CTest прошли 2/2. В отдельной Debian 13 KVM нативный набор
verified activation прошёл 223 проверки без пропусков. При коротком
удержании обычный cleanup завершался примерно за 0,4 с. Проверены
подмена mount, сохранение исходного результата, точный FD, mapping
и отсутствие сведений при инъекции EBUSY без реального держателя.
Журналы в `/tmp/fic-115e3c/`. Общий набор записан в
`native-private.log`, восстановление в `recovery-final.log`,
повторная проверка доступа в `recovery-auth.log`.

### Follow-up стабильности 11.5E.3D

**P2.1. XFCE TOTP.** После отказа или сброса faillock диалог мог уже
работать, пока fixture ждал следующего 60-секундного шага. Fixture
закрывает прежний диалог и подтверждает, что диалог отсутствует до
ожидания и после перехода шага. Затем открывает диалог и вычисляет код
у готового поля OTP. Регрессия встроена в нативный `LOCK_TOTP`.

**P2.2. Пароли пакетного fixture.** В журнале 11.5E.3B сохранилась
категория отказа dictionary/cracklib. Данных о самом кандидате
нет, поэтому точное словарное совпадение неизвестно. Прежняя схема с
фиксированным префиксом и случайным hex проверяла длину косвенно
и могла выдать неприемлемый кандидат. Новый генератор проверяет его
через `libpwquality` с конфигурацией гостя, именем пользователя
и, при смене, прежним паролем. Число попыток ограничено. Регрессия
сначала подаёт заведомо слабый кандидат и требует успешной смены
прошедшего проверку пароля обычным `passwd` с GNOME Keyring.
[API libpwquality в Debian 13](https://manpages.debian.org/trixie/libpwquality-dev/pwquality.3.en.html)

**P2.3. Дедлайн диагностики.** Проверки времени между чтениями
procfs не ограничивают ожидание внутри kernel read. Например,
чтение `maps` в Linux 6.12 ждёт `mmap_lock` целевого процесса.
Регрессия моделирует задержку операции. Её длительность в реальном
procfs не измерялась.
[Реализация proc maps в Linux 6.12](https://raw.githubusercontent.com/torvalds/linux/v6.12/fs/proc/task_mmu.c)

Cleanup ждёт один фоновый сбор метаданных только до прежнего
дедлайна выборки. Если чтение продолжит ждать, следующие выборки
пропускаются до выхода worker. FD и mappings анализируются как
прежде. На таймауте остаются ID mount, namespace и признак
неполной диагностики. Worker не владеет объектом cleanup и
не открывает публикацию. Напрямую переиспользовать
`ProcessExecutor` нельзя: он запускает внешний executable, а после
таймаута дожидается завершения процесса. Отдельный helper добавил бы
точку установки, запуск процесса и управление его завершением
ради необязательной диагностики.

На Debian 13 `LOCK_TOTP` подтвердил переход шага без открытого диалога,
отказ при неверных данных, TOTP unlock исходного сеанса и вход по
паролю после release. Существующие managed-faillock сценарии используют
HOTP. Сочетание managed-faillock и TOTP отдельно не запускалось.
Целевые CTest прошли 2/2. Отдельный нативный
прогон группы cleanup retry прошёл 14 проверок без пропусков,
включая восьмисекундную задержку диагностики при реальном
`EBUSY`. Cleanup вернул `CleanupFailed` в пределах своего бюджета
с `scan=timeout`. Штатный cleanup, FD, mapping и отказ при смене
identity также проверены. Журналы `lock-totp.log`,
`ctest.log` и `cleanup-native.log` в `/tmp/fic-115e3d/`.

Полный штатный пакетный сценарий TOTP с GNOME Keyring прошёл с
`FIC_STAGE114_RC=0`. Включены отрицательная проверка генератора,
смена пароля через `passwd`, TTY, SSH, LightDM, проверки после
reboot и DISABLE. Журнал `package-totp-final.log`.

### Итоговая приёмка 11.5E.4

Ревизия `b20fbc5c`, штатные DEB `1.0.2~alpha` собраны один раз из ревизии,
manifest PASS. [Матрица приёмки](acceptance-stage11-5e4.md): на пакетном
стенде B+C (Debian 13 с OpenSSH, LightDM/XFCE, nss files systemd,
`libpam-wtmpdb`, GNOME Keyring) подтверждены TOTP и HOTP — жизненный цикл,
TTY, SSH password и publickey, LightDM, XFCE unlock и Grace,
административные сценарии (CLI, GUI, административный IPC, self-enrollment,
Enrollment Grant, смена профиля), RELATED, PROFILE, ENROLLMENT и SSH_RACE.
Все прогоны завершились `FIC_STAGE114_RC=0`; production-дефектов не найдено.

Исправлен дефект тестового fixture FX-01: в reboot-фазе `unlock_xfce()` для
TOTP мог выбрать шаг, уже израсходованный `login_tty(... fresh(...))`, и
production корректно отклонял replay. Теперь `fresh()` запоминает шаг в
`TOTP_STEP`, а LightDM ждёт следующий шаг.

NOT TESTED (в этом сеансе не выполнялись): конфигурации A, D, E, F, G
(минимальная без SSH/DM, KDE/SDDM, GNOME/GDM, LDAP/SSSD, XRDP/TigerVNC),
новый вход `sudo`/`su` с MFA, polkit, faillock, FIDO (CTAP1/CTAP2), изоляция
Grace двух сеансов одного UID, отсутствие секретов в диагностике, физические
A6/A7.

### Продолжение приёмки 11.5E.4B

Ревизия production-кода `b20fbc5c`, DEB переиспользованы (SHA256 совпали).
Пакетный fixture расширен режимом `FIC_MFA_PACKAGE_EXTRA=1|priv` (HOTP)
([матрица](acceptance-stage11-5e4.md)): подтверждены rate limiting 3/60 с
отдельно от replay, отсутствие seed и пароля в `/opt/fic/log/**`, повторный
ENABLE после DISABLE с сохранённой регистрацией, новый `sudo`/`su` с HOTP
(верный код принимается, неверный отклоняется). Оба прогона
`FIC_STAGE114_RC=0`; регрессия режима `PROFILE` — `RC=0`. Журналы в
`/var/tmp/fic-115e4-logs/`.

Остаются NOT TESTED: A/D/E/F/G (минимальная без SSH/DM, KDE/SDDM, GNOME/GDM,
LDAP/SSSD, XRDP/TigerVNC), polkit (в образе нет `pkexec`/`polkitd`), FIDO,
faillock, DAC-сценарии, регистрация через GUI, Password History, изоляция
Grace двух сеансов одного UID (ACC-50), физические A6/A7. Маршруты D/E/F/G
покрываются только экспериментальными стендами, которые устанавливают
тестовый daemon/PAM из opt-in CMake-сборки; адаптация этих стендов на
штатные DEB не выполнена.

### Итог пакетного продолжения 11.5E.4

Штатные пакеты ревизии `b20fbc5c` сверены по SHA256. Пакетный
режим существующего графического runner устанавливает FIC через
гостевой APT и использует `fic.service` и production IPC. Подтверждены
минимальный System login, KDE/SDDM и GNOME/GDM на X11 и Wayland,
XRDP и TigerVNC, виртуальные CTAP1 и CTAP2, регистрация через GUI,
self-enrollment в ACTIVE, изоляция Grace двух сеансов одного UID и взаимодействие
с `polkit`, faillock, Password History и DAC.

Mixed LDAP/SSSD с совместной SSH authority требует документированное
`shadow: files`. На этом профиле подтверждены доменный сеанс FreeRDP
и локальный HOTP при отказах LDAP и SSSD.
Исходный профиль с `shadow: files sss` отклоняется на mixed identity
admission. Физические A6/A7 остаются NOT TESTED. Охват сценариев и
полные журналы указаны в [итоговой матрице](acceptance-stage11-5e4.md).

### Follow-up пакетной приёмки после 7734c40d

На штатных DEB проверен и mixed SSH. Доменный пароль и Ed25519
открывают сеансы без FIC OTP при работающих LDAP и SSSD. При отказе
LDAP ключ работает с прогретым кэшем идентичности, пароль
отклоняется. При остановке SSSD оба доменных входа отклоняются.
Локальные пароль и Ed25519 продолжают работать с HOTP. Сохранены
generation и регистрация, DISABLE восстановил предшественники PAM
и SSH.

При глобальном FIDO локальные SSH, XRDP и TigerVNC отклоняют вход.
После DISABLE проходят штатные входы. Регистрация виртуального
ключей CTAP1 и CTAP2 даёт действительный сеанс TTY. Отключение
каждого ключа приводит к отказу. Инструкции аппаратной приёмки и воспроизведение
гостевых образов приведены в [матрице](acceptance-stage11-5e4.md).

## 11.6 — жизненный цикл Debian-пакетов

[Контракт пакетного lifecycle](../package-lifecycle.md#debian-13-mfa-v2-payload)
ограничивает обновление и переустановку состоянием Released. Свежие гости
Debian 13 загружались в QEMU/KVM с отдельными временными дисками, без
сетевого адаптера. LDAP и другие части основной матрицы 11.5 здесь не
повторялись. Для нативных прогонов использовались штатные `apt-get`,
`dpkg`, `fic.service`, PAM, OpenSSH и LightDM.

| Версия DEB | Исходники | Назначение |
|---|---|---|
| `1.0.1~alpha` | `bdd85160876960a9ab923dc0d809cab35abeffd7` | Реальные пакеты MFA v1 для проверки отказа in-place upgrade |
| `1.0.2~alpha` | `b20fbc5c9e8f04cae843512b381e71d6eaa1dae4` | Исходный комплект v2 из 11.5E.4 |
| `1.0.3~alpha` | `e68dc7e69118579ada20e6eb0107291b68651d25` | Контрольный комплект v2 без исправлений 11.6 |
| `1.0.4~alpha` | Та же база и production diff SHA256 `fe50fd30bf19155640ea474df0cc8f0d97400cd505583eced2e417cd2912547b` | Повторная пакетная сборка с исправлениями 11.6 |
| `1.0.5~alpha` | Та же база и production diff SHA256 `5a6dc915ef9387382e5daeda9b4a4b8a384170e83986d9ca78fef96dd0f67a3b` | Итоговый комплект со сбросом systemd start-limit после INSTALLED |

Точные diff и серийные журналы гостя сохранены в `/var/tmp/fic-116-logs/`.
Поархивные SHA256 записаны в `debs.sha256`, `accepted-1.0.2.sha256` и
`recovery-debs.sha256`. Комплекты v2 прошли пакетный
manifest, включая зависимости, PAM и права привилегированного helper.

### Проверенные переходы

| Сценарий | Результат | Журнал |
|---|---|---|
| Первичная установка, переустановка и обновление без MFA | PASS. После reinstall и upgrade сохранены persistent state и штатные TTY/SSH | `repro-empty.log` |
| Подтверждённая регистрация HOTP при выключенной MFA | PASS. Reinstall и upgrade сохранили конфигурацию, профиль, регистрацию и журнал. После ENABLE исходный HOTP открыл TTY | `native-registered.log` |
| DISABLE → reinstall → upgrade | PASS для HOTP и TOTP. Persistent state и replay metadata сохранены. Штатные TTY, SSH и LightDM прошли. После нового ENABLE ранее использованный HOTP отклонён, свежий код принят | `disabled-hotp.log`, `native-disabled.log` |
| Активная MFA, запрещённые reinstall, upgrade и REMOVE | PASS. Основной пакет, его состояние Applied, generation и persistent state сохранены. Прежний TOTP отвергнут. Свежий TOTP открыл SSH. Прямой remove с установленными обратными зависимостями также отклонён | `native-active.log` |
| DISABLE → REMOVE → reinstall | PASS. Сохранены регистрация, конфигурация и journal/witness. После удаления проходят TTY, SSH и LightDM. Удалены FIC PAM-ссылки, штатные PAM service OpenSSH и административные файлы сохранены | `retry-purge.log` |
| DISABLE → PURGE → свежая установка | PASS. Доказанные объекты и receipts v2 удалены. Самостоятельный объект администратора сохранён. После очистки и установки нет прежних регистраций, штатные TTY/SSH проходят | `retry-purge.log` |
| In-place MFA v1 → v2 | PASS ожидаемого отказа на реальном dpkg. Допустимый путь после отказа — завершить retained fence штатной переустановкой v1, затем выполнить обычное снятие политики, REMOVE и отдельный INSTALL v2 | `verified-v1.log` |
| Подтверждённый виртуальный FIDO в Released | PASS. Upgrade, reinstall и REMOVE с новой установкой сохранили ключ, объект и receipt | `verified-fido.log` |
| Повтор после прерванного provisioning | PASS. После устранения препятствия и reboot демон завершил provisioning. Повтор configure и ещё один restart сохранили новый подтверждённый объект и Released | `retry-provision.log` |
| Прерванный INSTALL | PASS. После unpack и reboot сохранён INSTALLING, TTY/SSH работают. systemd отказал по start-limit. Повтор configure перешёл в INSTALLED и запустил FIC в Released | `verified-interrupted-install.log` |
| Прерванный UPGRADE | PASS. После unpack и reboot FIC остался закрыт до configure. Повтор завершил установку, регистрация сохранилась, TTY/SSH работают | `final-interrupted-upgrade-remove-purge.log` |
| Прерванный REMOVE | PASS. Препятствие в `pam-auth-update` оставило UNINSTALLING и payload. Restricted restart и reboot сохранили запрет применения, повтор REMOVE прошёл с сохранением регистрации и штатных входов | `final-interrupted-upgrade-remove-purge.log` |
| Прерванный PURGE | PASS. В позднем postrm lock вызвал ожидаемый отказ, данные сохранились. После reboot повторный PURGE удалил запись, receipt, конфигурацию и journal/witness. TTY и SSH прошли | `verified-interrupted-purge.log` |

В active REMOVE APT может сначала удалить `fic-cli` как обратную
зависимость. Основной пакет и `fic-dick` остаются установлены, а вход
с действующей MFA продолжает работать. Повторная установка клиента
того же выпуска не требует снимать MFA. Переход с v1 выполняется без
переноса v1-регистраций. Входящий preinst может сработать после prerm
предыдущего выпуска и его запрета запуска на время замены payload.

### Исправленные причины отказов

* Late PURGE версии v2 обрабатывал только receipt v1. Он удалял
  конфигурацию и БД, оставляя объекты v2, которые затем блокировали
  повторную чистую установку. В postrm Debian 13 добавлена проверка
  существующих FICR1 receipts под `daemon.lock` и после доказанного
  Removed. Доказанный объект удаляется до receipt. Не принадлежащие
  FIC объекты сохранены.
* Сбой между созданием каталога состояния и первым завершённым
  provisioning оставлял старую версию в `StateDirectory` после
  устранения препятствия и reboot. Теперь завершение первичной
  публикации возможно при отсутствии конечного desired-state,
  пустых или отсутствующих доверенных хранилищах и доказанном
  отсутствии MFA owner в MutationJournal. Файл `desired` остаётся
  последним. Повтор использует уже сохранённый допустимый RP.
  Неполное создание runtime lock продолжается только внутри
  проверенного каталога без иных runtime ресурсов.

* Reboot после незавершённого unpack может вызвать повторные ожидаемые
  отказы запуска под INSTALLING и исчерпать start-limit systemd.
  Postinst Debian 13 сбрасывает лимит служб FIC после доказанной
  публикации INSTALLED и перед штатным запуском. Закрытый fence в
  прерванной операции сохраняет прежнее поведение.

### Регрессии и повтор

Общая сборка Debian 13 прошла. В параллельном CTest пять тестов
пропущены по собственным условиям, а census-тест получил ошибку
при чтении меняющегося `/proc`. Этот тест прошёл отдельно
(`regression-writer-serial.log`). Итого 282 из 287 тестов прошли с
учётом отдельного повтора. Целевая серия lifecycle прошла 9 из 9
(`regression-lifecycle-targeted.log`). Синтаксис скриптов и
`git diff --check` прошли.

Гостевой runner находится в `tests/integration/mfa-v2/packages/run.sh`.
Пример повторной проверки прерванных операций с теми же DEB и
сохранённым офлайн-образом:

```bash
lab=/var/tmp/fic-116-logs
runner=tests/integration/mfa-v2/packages/run.sh
image=localhost/fic-stage115e1-keyring:ready-dictionary
export FIC_MFA_PACKAGE_OTP=HOTP
export FIC_MFA_PACKAGE_DEPENDENCY_DEBS="$lab/dependencies"
FIC_MFA_PACKAGE_LIFECYCLE=install-interrupt     bash "$runner" "$image" "$lab/recovery" "$lab/recheck-install.log"
FIC_MFA_PACKAGE_LIFECYCLE=interrupt     FIC_MFA_PACKAGE_PREVIOUS_DEBS=/var/tmp/fic-115e4-logs/debs     bash "$runner" "$image" "$lab/recovery" "$lab/recheck-lifecycle.log"
```

Первый сценарий прерывает установку между unpack и configure. Второй
использует эту границу для обновления, реальное препятствие для
`pam-auth-update` при REMOVE и занятый `daemon.lock` при late PURGE.
Гости выполняют reboot в каждом промежуточном состоянии и проверяют
соответствующий fence. UPGRADE и REMOVE имеют собственные маркеры PASS.
Первый объединённый прогон оборвался после успешного позднего PURGE:
fixture пытался перечислить уже удалённые каталоги. Исправленный
точечный прогон подтвердил отсутствие данных и успешный вход.

`FIC_MFA_PACKAGE_LIFECYCLE=purge-interrupt` повторяет только поздний
PURGE без подготовки UPGRADE. После удаления каталогов состояние
регистраций проверяется как пустое. Проверка systemd start-limit
сверяет отказ по журналу текущей загрузки, поскольку systemd также
может сохранить в свойстве Result значение последнего exit-code.

Нативная программная матрица 11.6 закрыта. Физические проверки
A6/A7 остаются NOT TESTED и относятся к приёмке способов регистрации.

### Заключительная проверка восстановления после `ba182740`

| Замечание | Проверка на Debian 13 | Результат |
| --- | --- | --- |
| P2.1 | `purge-partial`. Две настоящие регистрации HOTP. После REMOVE первый receipt временно защищён через `chattr +i`. Штатный `dpkg --purge fic` удаляет первый объект и получает отказ при удалении его receipt. После reboot и снятия защиты повторный PURGE очищает оставшиеся объекты FIC, конфигурацию и MutationJournal с witness. Сторонние данные и административные PAM/SSH/LightDM-файлы сохраняются. Проверены штатные входы TTY и SSH. | PASS |
| P2.2 | `provision-partial`. Настоящий `fic.service` продолжает provisioning после публикации RP, после публикации RP и профиля, а также после незавершённой инициализации runtime lock. Уже опубликованные RP и профиль сохраняют содержимое и inode. Повреждённый профиль и посторонний runtime-файл вызывают отказ. При существующей регистрации отсутствие `desired` не приводит к переинициализации хранилища. | PASS |
| P3.1 | Старый DEB `1.0.5~alpha` оставляет корректный 243-байтовый FICR1 после повторного PURGE. Исправленный `1.0.6~alpha` его удаляет. Receipt с NUL и корректной контрольной суммой сохраняется как неподтверждённый. | PASS |

Максимальная длина FICR1 — `65 + 6 + 2 × (20 + 1 + 64 + 1) = 243`
байта. Это строка SHA256, заголовок и две строки с десятичным
`uint64_t` inode и SHA256 объекта. `fic.postrm` читает до 320 байт,
как `MfaSubjectStore`, и сверяет длину файла с разобранным текстом,
поскольку shell может отбросить NUL при подстановке команды.
Для проверки предельного размера fixture создаёт отдельный receipt с
20-значными inode. Отказ после удаления объекта воспроизводится на
реальных регистрациях.

Сценарии запускаются через существующий `packages/run.sh` со значениями
`FIC_MFA_PACKAGE_LIFECYCLE=purge-partial` и `provision-partial`.
Для `purge-partial` гостевому образу нужен штатный пакет `e2fsprogs`.
Provisioning проходил на первой сборке `1.0.6~alpha`. Бинарник daemon
и `postinst` побайтно совпадают с окончательной сборкой.
Все семь окончательных DEB собраны и сверены по SHA256.
Целевые CTest прошли 8 из 8. Журналы, версии и SHA256 сохранены в
`/var/tmp/fic-116-followup/`.
