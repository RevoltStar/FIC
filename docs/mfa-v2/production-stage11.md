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
payload, а действующий запрет active REMOVE сохранён. Миграция регистраций
и полное испытание upgrade/REMOVE/PURGE относятся к 11.6.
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
ключ вида `[mfa2:MfaSshSessions]` и текст на языке daemon. Планировщик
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
| MfaSshPending | Незавершённую аутентификацию SSH или недоказуемое состояние worker при ENABLE |
| MfaSshSessions | Снятие защиты при наличии сеансов или дочерних процессов SSH |
| MfaGraphicalPending | Открытый графический PAM-диалог или неподтверждённое состояние worker |
| MfaSshDirective, MfaSshInclude, MfaSshUnit, MfaSshListener, MfaSshPolicy | Директивы и Match, Include, параметры службы, готовность sshd, конфликт обычной политики |
| MfaDm, MfaAutologin, MfaNopasswd | Инвентаризацию DM, disable_autologin и disable_nopasswdlogin |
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

Журналы ниже находятся в `/tmp/a115/`. Сборка семи DEB и проверка
состава прошли (`b4.log`, `verified-manifest.log`, `verified.sha256`,
пакеты в `verified/`). Воспроизведение на старых пакетах — `before.log`,
уточнение причины с новой диагностикой до изменения NSS — `diag.log`.
После закрытия SSH отказ воспроизведён как MfaPasswd.

| Проверка | Результат |
| --- | --- |
| Debian 13 KVM, чистая установка, libnss-systemd 257.13-1~deb13u1, TOTP из CLI с QR | PASS, `accepted.log` |
| Активное SSH-соединение в CLI RU/EN и policy apply, неподдерживаемая директива SSH, запущенный LightDM в GUI и журнале | PASS, ожидаемые отказы |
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

Контракт относится к штатным маршрутам Debian 13. Публикация защищает
новые входы. Уже аутентифицированные соединения и сеансы продолжают
работать. Рекомендация перезагрузить машину выводится в CLI и GUI после
успешного ENABLE и повторного чтения доступной System authority с
`desired=ENABLE`, `Applied`, владельцем System и ненулевой generation.
При отказе, Partial и неподтверждённом статусе такого сообщения нет.

### Граница публикации

* В OpenSSH 10.0p1-7+deb13u4 (`sshd.c`, `sshd-session.c`) дочерний
  процесс получает конфигурацию при передаче соединения. Штатный
  [KillMode=process](https://manpages.debian.org/trixie/systemd/systemd.kill.5.en.html)
  в ssh.service сохраняет и аутентифицированные соединения, и старые
  попытки входа. На стенде ожидавший пароль клиент смог завершить вход
  после обычного restart (`probe.log`). Одна смена MainPID недостаточна.
* При ENABLE адаптер проверяет KillMode и сохраняет verified restart,
  сверку launch contract, listener и runtime receipt. До и после замены
  проверяются procfs, точные пути и device/inode штатных программ.
  У PID 1 и MainPID обе audit-метки должны быть не назначены.
  `sshd-auth`, дополнительный listener или `sshd-session` без назначенных
  kernel loginuid и sessionid блокируют подтверждение. В штатном стеке
  `session required pam_loginuid.so` исполняется после аутентификации.
  PPID, PTY, comm и наличие записи logind не доказывают эту границу.
  Новый канал ControlMaster использует уже аутентифицированный транспорт.
* Проверенный новый listener записывается в MutationJournal даже при
  гонке с предыдущим worker. Это сохраняет владельца SSH для повтора.
  Барьер worker остаётся обязательным для успеха шага SSH. Публикация
  общей authority требует System CAS, доказательства графа и финального
  подтверждения SSH. При отказе между этапами возможен Partial. Повтор
  после завершения попытки использует ту же generation. Независимые
  ошибки CAS, namespace или durability по-прежнему могут потребовать
  отдельного восстановления. При RELEASE остаётся полный drain SSH
  до удаления выделенных PAM-файлов. Если DISABLE уже сохранён, следует
  закрыть SSH и повторить снятие. FIC не посылает сигналы пользователям.
* Linux-PAM 1.7.0-5 (`libpam/pam_start.c`, `pam_handlers.c`) разбирает
  конфигурацию и загружает модули до закрытия файла службы. Старый
  [PAM handle](https://manpages.debian.org/trixie/libpam-doc/pam_start.3.en.html)
  переживает замену файла. На входе и после публикации FIC проверяет
  дескрипторы исходного файла и затем отображения модулей в том же
  процессе через открытый каталог proc. Для проверенных шаблонов DM
  признаком входа служит pam_loginuid, для locker и удалённых маршрутов
  — pam_unix. Наличие модуля MFA в процессе само по себе не подтверждает
  конкретный handle. Неопределённость может отклонить и новую попытку,
  совпавшую с публикацией. Обычная проверка уже применённой authority
  не запускает постоянного наблюдения за процессами.
* LightDM 1.32 (`session-child.c`), SDDM 0.21 (`PamHandle.cpp`) и
  GDM 48 (`gdm-session-worker.c`) используют отдельные worker. После
  open_session штатный DM имеет назначенную audit-идентичность.
  Остановки DM нет. У LightDM GTK уже запрос имени бывает открытым
  PAM-диалогом. Нужно завершить попытку и повторить ENABLE. Автоматически
  завершать worker опасно из-за гонки с созданием сеанса. Для нового
  GDM reauthentication и KDE/XFCE locker действует актуальный PAM.
  Для XFCE/KDE проверяются процессы диалога, без исключения по UID.
  При ENABLE trust не создаётся. FULL на старом сеансе может открыть
  окно Grace для PASSWORD по обычным правилам.
* Локальные службы (`login`, `su`/`su-l`, `sudo`/`sudo-i`, `polkit-1`) держат
  один PAM handle от `pam_start` до `pam_end`, поэтому разговор, начатый до
  публикации, сохраняет прежний список модулей. Ядро не даёт для `su`, `sudo`
  и `polkit-1` признака завершённой аутентификации: `pam_loginuid.so` есть
  только в стеках `login`, `lightdm*` и `sshd`, а audit-идентичность
  наследуется через fork/exec от вызывающего процесса. Границей служит первый
  fork штатной программы после `pam_open_session`: util-linux 2.41.5 `login`
  форкается один раз в `loginpam_session()` после `pam_open_session()`,
  `su` — один раз в `create_watching_parent()` после `supam_open_session()`.
  `sudo` 1.9.16p2 форкает askpass-помощника ещё во время `pam_authenticate`,
  поэтому одного потомка недостаточно: после `pam_open_session` `exec_pty()`
  форкает копию самого `sudo` (монитор) с тем же исполняемым файлом и той же
  командной строкой, а askpass-потомок — это exec помощника с другой
  командной строкой. `/usr/lib/polkit-1/polkit-agent-helper-1` (polkit 126)
  существует только на время одного разговора. Незавершённой считается
  аутентификация без такого потомка. Уже открытые сеансы и выполняющиеся
  привилегированные команды не блокируют ENABLE и не завершаются. Проверка
  входит в общий preflight System и повторяется после публикации, закрывая
  гонку, как и для графических маршрутов. Отказ имеет код `MfaAuthPending`.
  Штатный agetty читает имя входа сам и запускает `login` только после его
  ввода; при `agetty -n` простаивающий `login` остаётся незавершённой
  аутентификацией и блокирует ENABLE до её завершения. С `Defaults !use_pty`,
  `sudoedit` и `Defaults askpass` в sudoers монитор-форка нет: такие процессы
  считаются незавершёнными и блокируют ENABLE (fail-closed).
* XRDP 0.10.1 (`verify_user_pam.c`, `sesexec/session.c`) создаёт PAM
  для credential-based входа и reconnect. Сокет sesman не означает
  незавершённый вход. Прямой дочерний Xorg штатного sesexec появляется
  после успешного входа. Новый клиент проходит отдельную проверку.
* В TigerVNC 1.15 (`common/rfb/pam.c`, `vncsession.c`) PID-файл описывает
  launcher. Для каждого TLSPlain клиента выполняются pam_start,
  authenticate, account и pam_end. Для управляемого дисплея повторно
  используется proveManagedVncPeer с проверкой бинарника, logind leader,
  владельца и параметров TLSPlain, loopback, PlainUsers и PAMService.
  PID-файл без подтверждённого сервера остаётся препятствием. Дисплеи
  вне управляемой конфигурации не получают гарантий FIC.

### Нативная приёмка 11.5B

Артефакты в `/tmp/a115b/`. Изолированные Debian 13 KVM, без внешнего
сетевого интерфейса. Штатные пакеты устанавливаются в гостях через apt.
libnss-systemd 257.13-1~deb13u1, passwd/shadow files systemd, SHA256
nsswitch.conf тот же, что в 11.5A. Штатный runner и флаги описаны в
[инструкции стенда](../../tests/integration/mfa-v2/packages/README.md).

| Проверка | Результат и журнал |
| --- | --- |
| ENABLE и reapply из SSH при наличии второго подключения | PASS, оба канала передают данные, дополнительный канал ControlMaster работает, generation сохраняется. Новый транспорт только с Ed25519 отклонён. `totp-final.log` |
| Старая попытка до начала и во время verified restart | PASS, отказ preflight RU/EN и policy apply. При гонке клиент пережил смену MainPID, получен Partial без уведомления, после завершения клиента повтор прошёл с той же generation. `totp-final.log`, `race-verified.log` |
| SSH password и Ed25519 с TOTP и HOTP, неверный OTP | PASS, независимые соединения с отключённым multiplexing. `totp-final.log`, `hotp-final.log` |
| LightDM GTK, старый PAM-диалог, открытый XFCE | PASS, отказ на старом запросе в CLI и GUI. После входа пользователя ENABLE из GUI и отдельно из SSH, рабочий X-сервер и locker на том же logind ID. FULL и затем Grace PASSWORD в исходном XFCE. `hotp-final.log`, `totp-final.log` |
| Restart daemon, reboot, вход LightDM, FULL, DISABLE | PASS, сохранены регистрация и generation. DISABLE при открытом SSH оставляет PAM, показывает причину, после выхода возвращаются парольный TTY и SSH по ключу. `hotp-final.log` |
| SDDM и GDM | PASS, ENABLE при greeter, вход с HOTP, DISABLE и новое включение в присутствии уже вошедшего пользователя, неизменный графический сеанс, reapply. SDDM отклонил пароль без OTP. `sddm2.log`, `gdm2.log` |
| XRDP и TigerVNC | PASS, запуск без клиентов, ENABLE/DISABLE, отказ с удерживаемым PAM, включение с существующим рабочим столом. FreeRDP оставался подключённым, reconnect с HOTP вернул прежний ID. TigerVNC viewer повторно открыл framebuffer с HOTP. Попытки только с паролем отклонены. `joint3.log` |
| Поздний клиент VNC после записи выделенного SSH-файла | PASS, повторный preflight перед записью System PAM вернул Partial. После завершения попытки повтор с той же generation, новый framebuffer и новый сеанс Xorg через FreeRDP. `joint5.log` |
| Незавершённые локальные аутентификации `login`, `su`, `sudo`, `sudo -A`, `polkit-1` | PASS. До исправления разговор, начатый до ENABLE, завершался без второго фактора на всех маршрутах, включая `sudo -A` с askpass (`/tmp/a115b-fix/before2.log`, `/tmp/a115c/askpass-before.log`). После follow-up ENABLE и policy apply отклоняются с `MfaAuthPending` в CLI RU/EN и журнале daemon (`service=login|su|sudo|polkit-1`), повтор после завершения попытки проходит; открытый TTY-сеанс и выполняющиеся `sudo`/`su` не блокируются и не завершаются; гонка между preflight и публикацией отклоняется. `/tmp/a115c/askpass-after2.log`, `pkg-totp.log` |

Финальный набор из семи DEB в `accepted/`, журналы `acceptedbuild.log`,
`manifest.log`, суммы в `accepted.sha256`. Дополнительные DM и удалённые
маршруты проверены на промежуточных штатных DEB `verified/` до уточнения
порядка записи SSH receipt при гонке и диагностики DISABLE. Использованы
временные адаптации пакетного runner с клиентами этапа 10
(`labgen.py`, `{gdm,sddm,joint}/`, включая `joint/tail3.py`).
Для воспроизводимого перекрытия тест приостанавливал гостевой процесс
sesexec или Xtigervnc с реальным PAM handle через pidfd и возобновлял его
после ответа. Продукт этого не делает.

### Признаки завершённой локальной аутентификации

Исследование Debian 13 (util-linux 2.41.5, sudo 1.9.16p2, Linux-PAM 1.7.0-5,
polkit 126) и измерения в KVM (`/tmp/a115c/markers.log`, `sudo.log`):

| Признак | login | su | sudo | polkit-1 |
| --- | --- | --- | --- | --- |
| `pam_loginuid` в стеке | да | нет | нет | нет |
| loginuid/sessionid до и после входа | 4294967295 → 1000/1 | 4294967295 | 4294967295 | 4294967295 |
| logind-сессия (`pam_systemd`) | greeter/DM | нет | нет | нет |
| `/dev/ptmx` у процесса | нет | нет | только после входа | нет |
| timestamp `/run/sudo/ts` | — | — | ключ (uid, sid сеанса, tty) | — |
| потомок во время ввода пароля | нет | нет | есть (askpass) | нет |

* audit loginuid не годится: он наследуется через fork/exec, поэтому у
  процесса из уже открытого сеанса задан ещё до аутентификации, а у `su`,
  `sudo` и `polkit-1` модуль вообще отсутствует в стеке.
* `/dev/ptmx` у `sudo` появляется только после `pam_open_session`
  (`exec_pty()`), но `sudo` не закрывает унаследованные дескрипторы в основном
  процессе, поэтому вызывающий может передать свой ptmx по наследству; при
  `Defaults !use_pty` признак пропадает у штатных команд.
* timestamp `sudo` привязан к (auth_uid, sid сеанса, tty), а не к процессу:
  параллельный `sudo -v` в том же терминале создаёт подходящую запись.
* `pam_systemd` не создаёт сессию для `su`/`sudo` вне session leader.
* имя процесса, аргументы, PTY и открытый PAM-файл не доказывают завершение
  `pam_authenticate`: handle живёт весь сеанс.

Достоверным остаётся признак, выводимый из исходников проверяемых штатных
бинарников: единственный fork после `pam_open_session` (`login`, `su`) и
монитор-форк `exec_pty()` с тем же exe и cmdline (`sudo`).

### Follow-up 11.5B: незавершённые локальные аутентификации

`4cd67ebc` добавляет локальные службы в барьер публикации: `login`, `su`/`su-l`,
`sudo`/`sudo-i`, `polkit-1`. Проверка выполняется в общем preflight System и
повторяется после публикации; отказ имеет код `MfaAuthPending`.

Нативные прогоны в `/tmp/a115b-fix/`. Штатные DEB собраны из `4cd67ebc`,
установлены через apt в Debian 13 KVM:

* `before2.log` — до исправления разговор, остановленный на запросе пароля,
  успешно завершался после подтверждённого ENABLE без второго фактора:
  `login` (TTY), `su`, `sudo` и `pkexec`/`polkit-agent-helper-1`. При этом
  открытый TTY-сеанс и выполняющиеся `sudo`/`su` уже не блокировали ENABLE.
* `after5.log` — после исправления ENABLE отклоняется для каждого из четырёх
  маршрутов с `service=login|su|sudo|polkit-1` и `code=MfaAuthPending`;
  повтор после завершения попытки даёт Applied и ту же generation; открытый
  TTY-сеанс и выполняющиеся `sudo`/`su` не блокируют ENABLE и остаются живы;
  разговор, начатый во время ENABLE (гонка preflight/публикация), даёт отказ и
  состояние Released.
* `pkg-totp6.log` — штатный пакетный runner с новыми DEB: проверки 11.5B
  (ENABLE/reapply из SSH, LightDM, TTY, SSH password/Ed25519, DISABLE, reboot),
  отказ ENABLE и policy apply для pending `login`, `su` и `sudo`, сохранение
  работающих `sudo`/`su` после ENABLE; `FIC_STAGE114_REBOOT_PASS`, `RC=0`.
  Шаг pending `polkit-1` в этом образе печатает пропуск: пакетный образ не
  устанавливает `pkexec`/`polkitd`, поэтому маршрут `polkit-1` подтверждён
  отдельным штатным прогоном в `after5.log`. Первый ENABLE сразу после снятия
  тестового SSH drop-in может вернуть `SshPreflight`, пока SSH-модуль
  пересобирает план; стенд повторяет ожидание отказа не дольше 60 с, затем
  требует `MfaAuthPending`.

Единичные тесты: `pam_control_flow_analyzer_tests`,
`mfa_system_login_topology_storage_tests`,
`mfa_system_managed_topology_storage_tests`, `mfa_client_tests` — 4/4 PASS в
Debian 13 builder. Сборка `fic` и `pam_control_flow_analyzer_tests` там же.

Ограничения: `agetty -n` оставляет простаивающий `login` без дочерних задач и
блокирует ENABLE до завершения попытки. С `Defaults !use_pty`, `sudoedit` и
`Defaults askpass` в sudoers у `sudo` нет монитор-форка, поэтому такие
процессы блокируют ENABLE (fail-closed). Расширенная пакетная матрица
остаётся за 11.5E.

### Follow-up 11.5B: критерий для `sudo` с askpass

`4cd67ebc` считал наличие дочернего процесса доказательством завершённой
аутентификации для `login`, `su` и `sudo`. Для `sudo` это неверно: askpass
форкается во время `pam_authenticate`. На старых DEB (`4cd67ebc`) это
воспроизведено в KVM: разговор `sudo -A`, остановленный на askpass-помощнике,
завершался после ENABLE без второго фактора
(`/tmp/a115c/askpass-before.log`, `SUDOASKPASS_COMPLETED_AFTER_ENABLE`).

Критерий заменён на выводимый из исходников штатных бинарников (см. раздел
«Признаки завершённой локальной аутентификации»): `login` и `su` — любой
потомок (единственный fork после `pam_open_session`), `sudo` — потомок с тем
же исполняемым файлом и той же командной строкой, что и сам процесс (монитор
`exec_pty()`), либо сам процесс, если он является таким монитором своего
родителя; `polkit-1` — всегда незавершённая аутентификация. Проверка
по-прежнему выполняется в preflight и повторяется после публикации.

Нативные прогоны follow-up в `/tmp/a115c/`, штатные DEB собраны из текущего
`main`, установлены через apt в Debian 13 KVM:

* `markers.log`, `sudo.log` — измерения признаков: audit-идентичность,
  `/dev/ptmx`, timestamp, logind, потомки; монитор `sudo` сохраняет exe и
  cmdline родителя, askpass-потомок — нет (в том числе при
  `SUDO_ASKPASS=/usr/bin/sudo`).
* `askpass-after2.log` — после исправления: ENABLE отклоняется с
  `code=MfaAuthPending` для pending `login`, `su`, `sudo` (пароль в
  терминале), `sudo -A` (askpass) и `polkit-1`; повтор после завершения
  попытки даёт Applied; открытый TTY-сеанс и выполняющиеся `sudo`/`su` не
  блокируют ENABLE и остаются живы; гонка preflight/публикация даёт отказ и
  состояние Released.
* `pkg-totp.log` — штатный пакетный runner: проверки 11.5B и новый шаг pending
  `sudo -A`; `FIC_STAGE114_REBOOT_PASS`, `RC=0`.

Единичные тесты: `pam_control_flow_analyzer_tests`,
`mfa_system_login_topology_storage_tests`,
`mfa_system_managed_topology_storage_tests`, `mfa_client_tests` — 4/4 PASS в
Debian 13 builder. Сборка `fic` и `pam_control_flow_analyzer_tests` там же.


нового входа LightDM дала PASSWORD вместо ожидаемого тестом FULL
(`grace.log`). Для независимой проверки FULL стенд возвращает период в 0.
В `race-check.log` проверка namespace прервала commit одновременно с
завершением TTY. В контрольном прогоне стенд дожидался исчезновения
runtime-каталога. Случай независимого отказа verified activation нельзя
считать автоматически восстанавливаемым Partial. В `release.log` журнал
содержал MfaSshSessions, но клиент потерял причину. Исправление проверено
на обычном ответе disable_policy и в установленном CLI.

Отдельный стенд этапа 9 с тестовыми бинарниками подтвердил mixed SSSD,
локальные и доменные password/publickey, оба варианта enrollment и
RELEASE (`mixed-kvm.log`). В `check.log` прошли 26 CTest, включая OTP,
FIDO, enrollment, SSH, PAM, Grace и faillock. Отдельно прошёл
MutationJournal под непривилегированным UID (`journal.log`). При запуске
от root проверка отказа записи через chmod неприменима (`ctest.log`).

Не повторялись нативные FIDO, mixed на штатных DEB, отдельные гонки в
каждом greeter и разблокировка старых KDE/GNOME. Для живого рабочего
стола с проверкой пользовательского ввода использован XFCE. В VNC проверен
существующий рабочий стол, непрерывность соединения viewer отдельно не
измерялась. Полная матрица провайдеров остаётся за пределами 11.5B.

Во время промежуточного прогона изменение run.sh при работающем QEMU
привело к ошибке чтения скрипта после выхода гостей. Оба цикла повторены
целиком с финальным скриптом. В `hotp-final.log` и `totp-final.log` есть
маркеры проверки диагностики daemon, REBOOT_PASS и RC=0. Оба внешних
runner также вернули 0. Сохранились предупреждения
dpkg-shlibdeps о diversions и QtConcurrent, гостевые предупреждения
AF_VSOCK, словаря cracklib и AT-SPI. Проверка manifest прошла.
