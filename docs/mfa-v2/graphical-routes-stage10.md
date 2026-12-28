# MFA v2, этап 10 — состояние работы

Исходная ревизия `b2691adc543f6df6c1dec5949df74ae4244bec3f`.
Все семь jobs исходной ревизии прошли. [CI #448](https://github.com/RevoltStar/FIC/actions/runs/50126717773)

## Подготовленный системный контракт

В Debian 13 установка `libpam-systemd` добавляет через `pam-auth-update`
штатный session hook для logind. На образе LightDM/XFCE он расположен в
конце `common-session`. System proof до этой правки допускал только
формы с окончанием на `pam_unix` или `pam_sss`, что мешало общей System
activation на штатном графическом образе. Теперь допускается точная строка
`session optional pam_systemd.so`. Digest охватывает конфигурацию и байты
модуля. Тест проверяет отсутствие модуля, изменение его байтов, а также
неподдерживаемые control flag, аргументы и позицию.
[Контракт System PAM](system-routes-stage83.md)

## Наблюдения по пакетам Debian 13

| Компонент | PAM route и наблюдения |
| --- | --- |
| GDM 48.0-2 | `gdm-password` использует штатный primary. Пакет содержит отдельные autologin, fingerprint, smartcard и greeter services. Их доступность нужно учитывать при доказательстве маршрута. |
| SDDM 0.21.0+git20250502.4fe234b-2 | Присутствуют `sddm` и отдельный `sddm-autologin`. |
| LightDM 1.32.0-6+deb13u1 | Пакет поставляет `lightdm`, `lightdm-autologin` и `lightdm-greeter`. Штатный password service включает `common-auth`, `common-account`, `common-session` и `common-password`. Наблюдаемая конфигурация greeter и доказанное отсутствие autologin нужны совместно с проверкой фактически выбранного PAM service. |
| XRDP 0.10.1-3.1+deb13u2 | Сервис `xrdp-sesman` включает штатные `common-*`. Сценарий переподключения требует отдельной проверки. |
| TigerVNC 1.15.0+dfsg-2.1~deb13u1 | `tigervnc-common` поставляет `/etc/pam.d/tigervnc`. Выбор PAM зависит от security type и эффективного server config. [Руководство Debian](https://manpages.debian.org/trixie/tigervnc-common/tigervnc.conf.5x.en.html) |

Тестовый RDP-клиент — FreeRDP `3.15.0+dfsg-2.1+deb13u3`, серверный
backend — xorgxrdp `1:0.10.2-1`. TigerVNC viewer использован в той же
версии, что и сервер. В совместном образе QEMU/KVM выделены 2 vCPU и
1536 MiB RAM. Гость использовал `libpam-systemd` `257.13-1~deb13u1`
и отдельные консоли для штатного `login` на TTY.

## Приёмка

В Debian 13 QEMU без сетевого адаптера прошёл штатный вход через
LightDM 1.32.0-6+deb13u1, lightdm-gtk-greeter 2.0.9-1 и XFCE
4.20.2-2. После ввода через greeter запущен `xfce4-session`, а logind
показал `Service=lightdm`, `Type=x11`, `Seat=seat0`, `Class=user`,
`Remote=no` и `Active=yes`. PAM worker LightDM в этом прогоне имел
реальный и эффективный UID 0. Для cloud-ядра без виртуального DRM
использовался Xorg dummy и настройка `logind-check-graphical=false`
в тестовом госте. Это исходный прогон с обычным паролем.

## Экспериментальный маршрут LightDM

Сборка с `FIC_MFA_SYSTEM_TESTS=ON` и `FIC_MFA_DM_TESTS=ON` включает
`lightdm` в существующий System scope. Публикация использует тот же
MutationId и фиксирует исходные байты и inode для CAS. Проверка допускает
штатный Debian 13 PAM-шаблон, защищённый worker `/usr/sbin/lightdm` с
UID 0 и локальный password route. Независимые PAM services и профили
пользователей не создаются.

По [контракту 11.5B](production-stage11.md#live-115b) работающий DM
и открытый PAM-диалог допускаются при ENABLE. Уже начатый вход может
использовать прежние правила. После Applied действуют новые правила для
новых аутентификаций. Существующие сеансы сохраняются без автоматической
выдачи доверия Grace. На старте и при
runtime proof проверяются инвентарь DM, отсутствие autologin и
`nopasswdlogin`, штатные service names и отсутствие гостевых, XDMCP
и VNC-входов LightDM. В конфигурации требуется явное `allow-guest=false`
в `[Seat:*]`. Доказательство привязано к полному набору входных файлов
и результату нативного `lightdm --show-config`.

На описанном LightDM/XFCE госте штатный greeter запросил HOTP и TOTP после
пароля. Неверные и повторные коды не открыли сеанс. С корректным кодом
стенд подтвердил логин через `loginctl` и процесс `xfce4-session`.
В сценарии TOTP изменение конфигурации DM после запроса фактора
перевело authority в RecoveryRequired и закрыло уже начатую попытку.
DISABLE вернул исходные байты `/etc/pam.d/lightdm`, состояние Released и
штатный парольный вход. Это проверка предварительно зарегистрированного
пользователя. На полном Debian 13 ядре тот же маршрут прошёл с
виртуальными CTAP2 и CTAP1/U2F, включая отказ после отключения устройства,
Release и штатный парольный вход.

Режим `HOTP_REBOOT` подтвердил ту же Applied authority после
перезапуска daemon и после настоящего reboot Debian 13. Повторный
ENABLE в пределах активации и reboot сохранили generation. Вход
после reboot использовал прежнюю регистрацию. После DISABLE прошёл
парольный вход. Следующий ENABLE выдал новую generation, и прежняя
регистрация открыла ещё один сеанс XFCE.

Для воспроизведения нужен образ Debian 13 со штатным LightDM/XFCE,
`xserver-xorg-video-dummy`, `xdotool`, `libpam-systemd`,
`libqt6core6t64` и зависимостями стенда System/SSH. Входной образ
должен содержать Debian kernel и initrd. В скрипте VM не имеет
сетевого адаптера.

```sh
podman build --target lightdm -t localhost/fic-stage10-lightdm:mfa \
    tests/integration/mfa-v2/system/lightdm
FIC_LIGHTDM_GUEST_IMAGE="$debian13_gui_guest" \
    bash tests/integration/mfa-v2/system/lightdm/run.sh \
    "$debian13_build" HOTP "$guest_log"
```

Режимы `FIDO` и `U2F` требуют полного Debian 13 ядра, USB/IP и
`FIC_LIGHTDM_VIRTUAL_FIDO` с путём к бинарнику `dual` или `legacy`.
[Воспроизведение виртуальных устройств](../../tests/integration/mfa-v2/fido/README.md)

`QR_PROBE` посылает несекретный образец через штатные сообщения PAM и
запускает ZBar над снимком окна гостя. В GTK greeter 2.0.9-1 образец не
декодирован. При OTP Grant worker предлагает текстовую консоль, и
графическая попытка не расходует Grant. В Debian 13 QEMU/KVM режим
`HOTP_ENROLL` подтвердил использование того же Grant в штатном
`login` на TTY, подтверждение HOTP, открытие консольного сеанса и
последующий вход этого пользователя через LightDM с тем же фактором.
Режим `FIDO_ENROLL` подтвердил регистрацию CTAP2 через штатный greeter:
после пароля и Enrollment Token виртуальный ключ завершил регистрацию
и подтверждение, после чего открылся пользовательский сеанс XFCE.
На хосте с доступным KVM можно указать `FIC_LIGHTDM_ACCEL=kvm`.

SDDM с темой Debian Maui проверяется с переменной
`FIC_GRAPHICAL_MANAGER=sddm` и целью `sddm` того же Containerfile.
Локальный пароль и OTP вводятся в одно поле, код дописывается в конец.
В доменной ветке используется обычный пароль. Разделение происходит
до `pam_unix`, подтверждение фактора следует за успешным primary.
Нативные HOTP и TOTP прогоны подтвердили отказ с неверным кодом,
открытие сеанса XFCE с правильным кодом и парольный вход после DISABLE.
Виртуальные CTAP2 и U2F также открыли сеанс. После отключения
ключа вход был отклонён. DISABLE восстановил парольный вход.
В Xorg dummy fixture SDDM открыл сеанс на неактивном VT. Тест
переключился на уже созданный сеанс через logind и проверил
`Active=yes` и пользовательский процесс `xfce4-session`.
В режиме `HOTP_ENROLL` SDDM отклонил правильный primary с цифровым
суффиксом для локального пользователя, у которого был Grant, и сохранил
его неиспользованным. Штатный `login` на TTY принял Enrollment Token,
подтвердил HOTP и открыл консольный сеанс. Следующий HOTP открыл
графический сеанс этого пользователя через SDDM. DISABLE вернул
исходный PAM-файл и штатный парольный вход. Стенд использует отдельную
bootstrap-регистрацию для ENABLE и сборку System/DM без opt-in SSH.

## Регрессии System/SSH и границы этапа

В GDM 48.0 системный `OpenSession` получает PID и UID от D-Bus,
связывает процесс с дисплеем GDM, требует ещё не запущенный
пользовательский сеанс и сверяет UID с разрешённым UID дисплея.
Пакетная политика `gdm.conf` разрешает обычным клиентам отправлять
вызовы интерфейсу Manager. Решение о допуске принимает сам Manager.
На приватном канале `UserVerifier` сервер повторно сравнивает
Unix UID peer, полученный через GDBus, с UID, назначенным при
создании канала. Поэтому отсутствие allowlist непосредственно в
`BeginVerificationForUser` само по себе не доказывает обход initial
login обычным пользователем.

Для reauthentication системный метод требует действительный сеанс
вызывающего процесса. Greeter может запросить совместимый запущенный
сеанс, а обычный клиент привязан к дисплею своего сеанса. Для
неуправляемого или замороженного сценария предусмотрен временный
канал. Канал reauthentication допускает UID вызывающей стороны.
Проверка Unix UID аутентифицирует peer, но не аттестует конкретный
исполняемый файл или выбранный им PAM service.

Штатный GNOME Shell выбирает password, fingerprint или smartcard
по настройкам и доступному оборудованию. Debian поставляет
`gdm-config` и его hook `gdm-auth-config-debian`. Они управляют
настройками клиента и PAM alternatives
для smartcard. Admission использует проверенные эффективные настройки
и доступные штатному клиенту маршруты.
[GDM session](https://raw.githubusercontent.com/GNOME/gdm/48.0/daemon/gdm-session.c)
[GDM manager](https://raw.githubusercontent.com/GNOME/gdm/48.0/daemon/gdm-manager.c)
[GDM worker](https://raw.githubusercontent.com/GNOME/gdm/48.0/daemon/gdm-session-worker.c)
[GNOME Shell verifier](https://raw.githubusercontent.com/GNOME/gnome-shell/48.0/js/gdm/util.js)
[Debian gdm-auth-config](https://sources.debian.org/src/gdm3/48.0-2/utils/gdm-auth-config-debian/)
[Файлы пакета Debian](https://packages.debian.org/trixie/amd64/gdm3/filelist)
[Патчи Debian](https://sources.debian.org/patches/gdm3/48.0-2/)

В режиме `GDM_BOUNDARY` Debian 13 QEMU/KVM подтвердил сеанс
штатного greeter с процессом GNOME Shell. `gdm-config show`
показал включённый пароль и выключенные fingerprint и smartcard.
Для пользователя без logind-сессии оба публичных вызова,
`OpenSession` и `OpenReauthenticationChannel`, вернули
`Access denied`. После штатного входа через `login` на TTY
тот же пользователь получил временный канал reauthentication,
а `OpenSession` по-прежнему вернул отказ. Это доказывает различие
допуска в Manager. Проверка не проходила через реальный GNOME locker
и не проверяла выбор альтернативного PAM service в приватном канале.

### Принятая граница и экспериментальный маршрут GDM

Модель угроз MFA v1 сохранена по результатам исследования от 19 декабря
2026 года. FIC контролирует штатный графический вход и разблокировку, включая
делегирование доменной аутентификации. Контракт GNOME, KDE и XFCE исключает
root, процессы с UID владельца собственного сеанса, компрометацию открытого
сеанса и замену административных механизмов DE/logind.
[Границы production MFA v1](../native-mfa-d13/privileged-unlock/README.md#границы-гарантии)

System owner публикует только `gdm-password`. Для Debian GDM 48.0
проверяются отсутствие autologin, timed login и XDMCP, совместимость с
`nopasswdlogin`, граф PAM и доверенный worker. Узкая конфигурация dconf
использует защищённые профили `user`, `gdm`, `Debian-gdm` с
`system-db:local`. Во всех профилях парольный маршрут включён и
заблокирован для изменений, fingerprint и smartcard выключены и
заблокированы. В authority входят профиль, собранная база dconf, схема
GSettings, пакетный systemd unit и бинарники. Переопределения unit и
переменные окружения greeter, отличные от локали, в `/etc/default/locale`
отклоняются. Альтернативные
PAM-файлы остаются у пакета.
Обязательный фактор проверяется внутри `auth`: GDM reauthentication
игнорирует отрицательные verdicts account и setcred.

Доказанная прямой привязкой reauthentication может использовать
существующий Grace B. FULL для нового сеанса получает trust после
`pam_open_session`, а FULL существующего сеанса обновляет trust при
`PAM_REINITIALIZE_CRED` с повторной проверкой его incarnation и authority.
PASSWORD сохраняет прежний timestamp. OTP Grant сохраняется для
регистрации через TTY. Нативный `GDM_HOTP_ENROLL` подтвердил отказ
greeter до подтверждения регистрации, сохранение Grant, реальный
сеанс штатного `login` на TTY и последующий вход в GDM с новой
регистрацией. Для FIDO штатный GDM использует тот же Enrollment Flow
при первичном входе. Admission требует отсутствия сеансов этого UID в
logind и повторяет проверку перед расходованием Grant и подтверждением
фактора. В нативном сценарии Escape оставил Grant неиспользованным.
Следующая попытка зарегистрировала виртуальный CTAP2 из greeter и
открыла графический сеанс. Повторный вход подтвердил сохранённую
регистрацию. OTP по-прежнему регистрируется через TTY.

Debian 13 QEMU/KVM с GDM 48.0-2 и GNOME Shell 48.7-0+deb13u2
подтвердила HOTP в GNOME Wayland. ENABLE и повторный ENABLE сохранили
generation. Нативный greeter открыл активный `gdm-password`-сеанс, FULL
разблокировал тот же сеанс и обновил trust, а PASSWORD сохранил timestamp.
DISABLE побайтно восстановил `gdm-password` и вернул разблокировку паролем.
Прогон `GDM_HOTP` завершился с кодом 0. Для проверки реального locker
гостевой образ требует `dbus-user-session`. После restart daemon и GDM
сохранился generation. Повтор использованного HOTP отклонён, свежий HOTP
открыл новый графический сеанс. DISABLE вернул штатный парольный unlock.
Сценарий `GDM_HOTP_REBOOT` подтвердил отсутствие старого Grace trust
после реального reboot, сохранение generation и вход с очередным HOTP.
DISABLE побайтно восстановил `gdm-password`, штатный greeter открыл
сеанс по паролю, а новый ENABLE выдал новый generation и принял
прежнюю регистрацию. Повторный DISABLE снова восстановил исходный PAM-файл.

Тот же сценарий прошёл для HOTP в GNOME Xorg и для TOTP и виртуального
CTAP2 в GNOME Wayland. На Xorg стенд инициировал блокировку через logind
и подтвердил состояние штатного ScreenSaver. Разблокировка во всех случаях
шла через штатный диалог GNOME. После DISABLE все три прогона восстановили
PAM-предшественник и разблокировку паролем.
Исходный виртуальный CTAP1 один раз открыл сеанс в штатном GDM,
а повторные прогоны дали `FidoReason::Transport`. В USB/IP эмуляторе
обнаружены одиночное чтение TCP payload без проверки полной длины и
продолжение цикла чтения после EOF. Короткое чтение могло сдвинуть
границу кадра. С исправленным эмулятором штатный
GDM прошёл CTAP1 login, unlock того же сеанса, отказ после отключения
ключа, Grace PASSWORD без продления и DISABLE. `libfido2` 1.15.0-1+b1
обнаруживал один hidraw-узел перед enrollment, первичным входом и
разблокировкой. Гостевой `usbip` имел версию 2.0+6.12.122-1.
Настройки FIC по PIN, протоколу проверки и таймаутам сохранены.
[Воспроизведение виртуального CTAP1](../../tests/integration/mfa-v2/fido/README.md)
В смешанном стенде с каноническим LDAP/SSSD-профилем доменный пароль
открыл GNOME Wayland и разблокировал тот же сеанс. Журнал подтвердил,
что доменная ветка не вызывала локальный factor worker. Неверный
доменный пароль и остановленный LDAP сохранили locker закрытым.
Стратегии проверялись в отдельном GDM-госте без XFCE locker. Для обеих managed faillock
strategies, `preauth_required` и `preauth_requisite`, подтверждены GDM
login/unlock, отказ неверного HOTP без инкремента primary tally,
рост tally после неверного пароля и его сброс после корректного MFA.
Для `preauth_required` также подтверждены отказ worker при достижении
порога, закрытый locker, административный `faillock --reset` и новый
HOTP unlock исходного сеанса.

Длительность гостевых сценариев от загрузки до итогового маркера
составила 90 с для HOTP Wayland, 105 с для HOTP Xorg, 136 с для TOTP
Wayland и 85 с для CTAP2 Wayland. Эти числа включают ожидание greeter,
переходы locker и задержку до нового TOTP шага. Отдельные времена PAM,
authority proof и StoreLock на GDM остаются открытыми.
Расширенный HOTP-прогон с restart daemon, GDM, отказом replay и новым
входом занял 183 с от загрузки ядра до итогового маркера.

GDM меняет группу worker перед `setcred` и `open_session`. Каталог
runtime trust при создании подтверждается как root:root 0700,
включая запуск из такого worker. В DM inventory порядок имён systemd
aliases не влияет на сравнение. Если состав имён меняется при живом
чтении, выполняется один повтор всей группы свойств. Несогласованный
повтор по-прежнему отклоняется.

В KDE/XFCE существующий привилегированный helper получает UID
из процесса, сам выбирает приватный PAM envelope и принимает
результат полного PAM transaction. Его протокольный запрос
`v2 mode` относится к версии протокола bridge. Выбор FULL/PASSWORD,
подтверждение trust и повторная проверка контекста всё ещё привязаны
к production authority и OTP receipt MFA v1. Для подключения MFA v2
нужны проверяемые receipt и generation внутри того же privileged
transaction. Успех отдельной проверки фактора не заменяет его.
В `UnlockPamTransaction` выделен общий вызов приватного envelope.
Он проверяет итог `pam_authenticate`, соответствие `PAM_USER`
исходному UID и вызывает completion на том же handle перед
`pam_end`. Этот вызов используется штатным и экспериментальным helper.
Сборка `fic-unlock-totp` и семь целевых CTest прошли в Debian 13
builder. Тест session incarnation пропущен там из-за отсутствия
`dbus-daemon` и отдельно прошёл в Debian 13 образе LightDM со
штатным `dbus-daemon` на частной шине.

`FIC_MFA_UNLOCK_TESTS=ON` добавляет экспериментальные маршруты KDE
и XFCE в тот же System owner. Штатный v1 helper и экспериментальный
helper собираются отдельно и используют один транспорт. Во время
разблокировки экспериментальный helper выводит identity из real UID и
logind и запускает один приватный PAM envelope по доказанной System
topology. Для локального UID helper проверяет фактор через действующую System
authority на том же PAM handle. Проверка повторно связывает сеанс,
generation, профиль и граф до завершения транзакции.

В mixed SSSD отдельная ветка private envelope требует нелокальную
identity через `pam_localuser` и передаёт один primary в `pam_sss`.
Она возвращает штатный результат domain и не читает локальную
регистрацию MFA. Локальная ветка поддерживает `preauth_required`
и `preauth_requisite`. Только `auth_err` от `pam_unix` передаётся
в `authfail`. Helper не вызывает account phase для locker и отклоняет
`authsucc`, который мог бы сбросить tally до обязательного фактора.
В штатном XFCE account phase сброс наблюдается после успешной MFA.
KDE override устанавливается поверх пакетного predecessor в
`/usr/lib/pam.d` и удаляется при DISABLE. Для KDE с установленным
`pam_sss` требуется административный `/etc/pam.d/kde-smartcard` с
точным правилом `auth requisite pam_deny.so`. Оно закрывает отдельный
штатный smartcard route. В Debian 13 пакет `libkscreenlocker6` 6.3.5-1
поставляет `/usr/lib/pam.d/kde-smartcard` с действующим
`pam_sss.so allow_missing_name try_cert_auth`. Установка `libpam-sss`
для доменного password unlock делает модуль этого альтернативного
маршрута доступным. Admission проверяет пакетный predecessor и точный
административный override до publication и при runtime proof. Файл
`kde-smartcard` принадлежит администратору. FIC сохраняет его и файлы
сторонних провайдеров при ENABLE, reapply и DISABLE.
Этап 11.5E.2 допускает установленный `libpam-fprintd` через управляемый
запрет только маршрута KDE fingerprint unlock.
[Контракт 11.5E.2](production-stage11.md#штатный-kde-plasma-с-libpam-fprintd-115e2)

Debian 13 QEMU с полным ядром подтвердил реальную блокировку XFCE
и разблокировку HOTP. Неверный пароль и неверный HOTP сохранили
активный locker, действительный HOTP вернул исходный сеанс XFCE.
DISABLE также вернул штатный парольный вход через LightDM.
Клавиатурный ввод locker использовал `/dev/uinput` из существующего
production fixture. Изменённый production helper собран, пять
регрессий bridge, приватного PAM envelope и PAM-анализатора прошли.
С виртуальным CTAP2 тот же locker разблокировал существующий сеанс.
Неверный пароль и физическое отключение виртуального устройства через
USB/IP оставили locker закрытым. DISABLE вернул парольный вход через
LightDM. Совместная экспериментальная сборка System/SSH/DM/unlock прошла.
В отдельном прогоне с виртуальным CTAP1 прошли вход через LightDM, FULL
исходного XFCE-сеанса, отказы при неверном пароле и отключении ключа,
штатный unlock и новый парольный вход после DISABLE.
С TOTP прошли отказ неверного пароля и кода, разблокирование исходного
сеанса XFCE и штатное разблокирование паролем после DISABLE.
Повторный HOTP прогон прошёл с одним приватным PAM envelope на UID и
сериализацией транзакций через `flock`. Прерванный процесс оставляет
файл, который следующая транзакция заменяет под тем же lock.
На Plasma X11 с пакетным KDE locker и LightDM/QEMU прошли отказ
неверного пароля и HOTP, FULL unlock исходного logind-сеанса,
удаление KDE override и штатное разблокирование паролем после DISABLE.
Locker проверялся по `org.freedesktop.ScreenSaver.GetActive` и процессу
`kscreenlocker_greet`. Для обращения к шине использовался её адрес из
реального сеанса Plasma.
С SDDM и Plasma Wayland в Debian 13 прошли неверный пароль, неверный
HOTP, FULL unlock исходного Wayland-сеанса и штатное разблокирование
после DISABLE. Стенд использовал `virtio-vga` и переключение на
пользовательский VT через logind.
KDE X11 с виртуальным CTAP2 подтвердил FULL, отказ при неверном пароле,
PASSWORD без обновления trust после отключения ключа и отказ FULL в
отсутствие ключа. После DISABLE свежая блокировка того же сеанса
снялась штатным паролем.
Отдельный прогон KDE X11 с TOTP подтвердил отказ неверного пароля,
отказ неверного кода, FULL в исходном сеансе и штатный unlock после DISABLE.

Нативные режимы locker в `tests/integration/mfa-v2/system/lightdm/run.sh`
используют сборку с `FIC_MFA_UNLOCK_TESTS=ON` и полное ядро с `uinput`.
`LOCK_HOTP`, `LOCK_TOTP`, `LOCK_FIDO`, `LOCK_GRACE`, `LOCK_TOTP_GRACE`
и `LOCK_FIDO_GRACE` запускают XFCE.
`LOCK_WITHDRAW` меняет конфигурацию LightDM после проверки пароля в
locker. В нативном прогоне authority перешла в RecoveryRequired,
правильный HOTP не открыл текущий сеанс, восстановление исходной
конфигурации вернуло Applied, а DISABLE восстановил обычный unlock.
`LOCK_KDE_HOTP` и `LOCK_KDE_GRACE` запускают Plasma X11 с LightDM.
`LOCK_KDE_WAYLAND_GRACE` запускает Plasma Wayland с
`FIC_GRAPHICAL_MANAGER=sddm`. `Containerfile` предоставляет цели
`kde-locker` и `kde-wayland`.

Действующий контракт Grace B сохраняет уже установленное окно при
замене TOTP. Нельзя привязать запись trust к счётчику HOTP,
anti-replay записи TOTP или общей ревизии SubjectStore. Такая
привязка меняла бы семантику при обычном использовании фактора.
[Действующий контракт замены](../mfa-administration.md#замена-отзыв-и-отключение)

Экспериментальный `unlock-grace-period` меняет применённое значение
через `MfaActivationStore` под эксклюзивной lease той же authority.
В рамках действующей активации изменение сохраняет generation и
меняет revision. Locker сверяет оба значения, граф и logind-сеанс
до завершения операции. `UnlockGraceStore` хранит момент FULL в
`CLOCK_BOOTTIME` под `/run/fic/mfa-v2-unlock-grace`. Helper публикует
FULL только после успешных `pam_authenticate`, проверки фактора на
том же handle и `pam_end`. PASSWORD повторно проверяет применимость
окна и не обновляет timestamp. Штатный DM worker переносит подтверждение
FULL из того же PAM handle в `open_session` и использует прямую
привязку logind. `close_session` и cleanup этого handle удаляют запись
только принадлежащего ему сеанса.

Нативный XFCE прогон подтвердил начальное доверие после входа LightDM,
парольный unlock без продления, отказ неправильного пароля в окне,
reapply с прежним generation, сохранение trust при смене длительности
и замене HOTP, истечение минуты по `CLOCK_BOOTTIME` и FULL refresh
с новым фактором. DISABLE вернул штатный парольный unlock. Остановка
LightDM завершила пользовательский сеанс и удалила его запись trust.
Plasma X11 и Plasma Wayland подтвердили доверие от первоначального
входа LightDM и SDDM соответственно, PASSWORD без продления, FULL refresh
и удаление trust при завершении сеанса.
XFCE с TOTP прошёл FULL, PASSWORD, истечение окна и FULL refresh.
С виртуальным CTAP2 PASSWORD сработал после отключения устройства.
При значении Grace `0` тот же locker отклонил FULL без ключа. После
DISABLE штатное разблокирование паролем и обычный выход XFCE прошли,
запись trust удалена на закрытии сеанса.
В прогоне с принудительной остановкой LightDM после FIDO logind-сеанс
завершился без отработавшего `pam_close_session`, и запись осталась в
`/run`. Её использование привязано к исходным boot, UID, SID и
incarnation. Повторный прогон со штатным выходом XFCE подтвердил
удаление записи в PAM cleanup.

В XRDP 0.10.1 PAM conversation для каждого `PAM_PROMPT_ECHO_OFF`
возвращает одно значение из поля пароля. Для OTP нужна проверяемая
форма единого ввода. Исходники также различают вход с паролем и
локальный SCP-сеанс по kernel peer credentials. Штатный сокет
имеет режим `0666`, а локальный UID определяется сервером.
Успешная собственная операция через SCP не равна RDP-аутентификации.
Сетевой клиент использует ветку username/password. Для её reconnect
нужно проверить повторную аутентификацию и повторное подключение
именно к исходному сеансу.
[XRDP PAM](https://raw.githubusercontent.com/neutrinolabs/xrdp/v0.10.1/sesman/libsesman/verify_user_pam.c)
[XRDP socket](https://raw.githubusercontent.com/neutrinolabs/xrdp/v0.10.1/sesman/sesman.c)
[XRDP SCP](https://github.com/neutrinolabs/xrdp/wiki/SCP-Sequence-Diagrams)

В режиме `XRDP_BOUNDARY` Debian 13 QEMU/KVM подтвердил штатный
`/run/xrdp/sockdir/sesman.socket` в режиме `0666`. Sesman
получил UID тестового процесса из Unix peer credentials, а
`xrdp-sesadmin -c=list` завершился для собственного UID. FreeRDP
открыл сеанс XFCE через Xorg, затем второй свежий экземпляр клиента
подключился к тому же logind session ID. Это проверка штатного
парольного входа и reconnect, без экспериментального PAM slot.

Экспериментальный `xrdp-sesman` входит в прежний System MutationId.
Текущий admission требует единственный внутренний backend Xorg с
`autorun=Xorg` и `require_credentials=true`. System graph связывает
`xrdp.ini`, `sesman.ini`, штатные параметры запуска и установленные
исполняемые файлы. Сбор объединённого пароля и OTP применяется в
локальной ветке root worker `xrdp-sesexec`. Оба штатных `pam_env`
останавливают неуспешную попытку до сбора credentials. Локальный
маршрут с глобальным FIDO закрыт даже для серверного устройства.
Доменные credentials остаются в штатной ветке `pam_sss`.

На реальном FreeRDP пройдены локальный HOTP login, отказы при неверном
пароле, коде и replay, а затем reconnect в прежний logind-сеанс с
новым HOTP. Локальный пользователь с верным паролем и без регистрации
был отклонён на этапе регистрации. Исходный PAM-файл восстановлен
при DISABLE. Первый прогон
проверки нового парольного сеанса остановился на условии исчезновения
старого logind-сеанса. Повторный прогон подтвердил штатный парольный
вход после DISABLE с новым logind ID. Режим `XRDP_FIDO` подтвердил
отказ для локального пользователя с действующей регистрацией и
подключённым виртуальным CTAP2. DISABLE на том же госте восстановил
штатный парольный вход.
`XRDP_MIXED` подтвердил вход с обычным паролем через реальный
LDAP StartTLS/SSSD и отказ с неверным паролем. Исходный нативный
прогон выполнялся без XFCE locker.
`XRDP_TOTP` подтвердил вход, отказ неправильного пароля и кода,
отказ replay, reconnect с кодом нового интервала и новый парольный
сеанс после DISABLE.
[XRDP username/password и UDS](https://raw.githubusercontent.com/neutrinolabs/xrdp/v0.10.1/sesman/libsesman/verify_user_pam.c)

Для TigerVNC можно рассматривать только управляемый сервер с
доказанным PAM security type и штатным `PAMService=tigervnc`.
`vncserver-config-mandatory` действует на wrapper и сам по себе
не ограничивает напрямую запущенные `Xtigervnc` и `X0tigervnc`.
Доказательство установленной конфигурации должно включать способ
запуска фактического сервера.
Штатный `tigervncsession` сбрасывает UID до запуска пользовательского
сервера. Для такой формы непривилегированный PAM caller не сможет
получить прямой доступ к SubjectStore. Нужна заранее доказанная
привилегированная граница только для управляемого маршрута.
Привилегированный launcher открывает PAM session для владельца рабочего
стола и передаёт запуск `Xtigervnc` этому UID. Отдельная сетевая проверка
использует имя, переданное через RFB, и вызывает `pam_authenticate` и
`pam_acct_mgmt` на handle `Xtigervnc`. PAM session, открытая launcher,
не является подтверждением primary для входящего клиента. Переход на
root для всего сетевого сервера увеличил бы привилегированную часть
маршрута. Повторное использование own-UID locker helper напрямую
связало бы сетевой primary с другой identity при несовпадении UID.
В `VNC_BOUNDARY` штатный systemd unit запустил `tigervncsession` как
leader logind и `Xtigervnc` с real/effective/saved/fs UID владельца.
Штатный TigerVNC viewer открыл framebuffer с паролем владельца.
Для другой локальной identity из того же `PlainUsers` сервер отклонил
действующий пароль в штатном PAM-маршруте. Установленный `unix_chkpwd` ограничен
правами вызывающего UID при проверке другой учётной записи.

При выключенном `FIC_MFA_VNC_TESTS` System admission отклоняет
конфигурацию с управляемым дисплеем из
`vncserver.users`, пока нет доказанной привилегированной транзакции
сетевого PAM. Тест подтвердил отказ перед публикацией и сохранение
исходного PAM-файла. Отсутствие управляемой записи оставляет System
MFA применимой. Произвольные пользовательские VNC процессы не входят
в этот инвентарь.

Экспериментальный `FIC_MFA_VNC_TESTS` добавляет один управляемый
loopback-дисплей `TLSPlain` с root-owned списком пользователей. Root
helper сверяет kernel peer PID/UID, исполняемый файл Xtigervnc,
logind leader `tigervncsession` и фактические параметры PAM. Имя
сетевой identity проверяется отдельно по root-owned `PlainUsers` и
SubjectStore. Привилегированная транзакция проверяет primary, account
и OTP на одном handle. Guard внешнего account phase потребляет
результат с того же VNC PAM handle. Helper повторяет проверку peer и
прикладной authority, включая generation и digest графа, перед принятием
результата. Grace и FIDO на этом маршруте
закрыты. Публикация устанавливает PAM-правила через прежний
System owner. Сервер по-прежнему работает с UID владельца рабочего
стола. Режимы `VNC_HOTP` и `VNC_TOTP` подтвердили настоящий framebuffer
для владельца и другой зарегистрированной identity, отказы неверного
пароля, неверного фактора и replay. DISABLE вернул исходные PAM-правила и
штатный парольный вход владельца. `VNC_FIDO` подтвердил отказ при
действующей регистрации и подключённом виртуальном CTAP2. Тесты
использовали штатный TigerVNC viewer в изолированных гостях через loopback.
[TigerVNC на Debian 13](https://manpages.debian.org/trixie/tigervnc-common/tigervnc.conf.5x.en.html)
[TigerVNC vncsession](https://raw.githubusercontent.com/TigerVNC/tigervnc/v1.15.0/unix/vncserver/vncsession.c)
[TigerVNC проверка PAM](https://raw.githubusercontent.com/TigerVNC/tigervnc/v1.15.0/common/rfb/pam.c)
[Linux-PAM unix_chkpwd](https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.0/modules/pam_unix/unix_chkpwd.c)

## Совместная нативная проверка

В `LOCK_JOINT` одна регистрация HOTP открыла LightDM, разблокировала
XFCE, открыла SSH, XRDP и штатную TTY с одним поколением authority.
Код, уже использованный в SSH, отклонён через XRDP, следующий код
открыл удалённый сеанс. SSH, XRDP и TTY сохранили побайтно существующий
графический trust. PASSWORD разблокировал первоначальный сеанс XFCE
и сохранил timestamp. DISABLE восстановил пять PAM-предшественников,
освободил SSH owner и вернул штатный парольный unlock.

`LOCK_JOINT_VNC` завершился с кодом 0. В рамках одной активации
подтверждены shell штатного `login` на TTY с `Service=login`, команда
через реальный SSH, Xorg-сеанс через FreeRDP и framebuffer управляемого
TigerVNC для аутентифицируемого UID, отличного от UID сервера.
Код из SSH отклонён через XRDP, код из XRDP отклонён через TigerVNC.
Свежие HOTP приняты. Общая authority осталась Applied с тем же
generation. Все четыре маршрута сохранили байты Grace trust
первоначального XFCE-сеанса. PASSWORD разблокировал этот сеанс без
продления окна. DISABLE вернул все шесть исходных PAM-файлов,
освободил SSH owner и восстановил парольное разблокирование.

`LOCK_JOINT_VNC_PARTIAL` использует immutable flag реального гостевого
ext4 для отказа записи TigerVNC PAM. Первый ENABLE сохранил состояние
Partial, подготовленный System intent и SSH owner. После снятия флага
ENABLE подтвердил то же поколение и настоящий SSH-сеанс. Отказ release
оставил Releasing, повторный DISABLE дал Released и `rolled_back` в
журнале, восстановил все исходные PAM-файлы и освободил SSH owner.
Следующий ENABLE получил новое поколение и принял прежнюю регистрацию
через SSH. Прогон завершился с кодом 0.

Совместный прогон занял 116 с от загрузки ядра до итогового маркера.
Между отказом XRDP на replay и созданием следующего RDP-сеанса
прошло 3,29 с. Между отказом TigerVNC на replay и открытием следующего
framebuffer прошло 5,53 с, включая запуск отдельного Xvfb для viewer.
Это интервалы стенда, включающие работу клиентов и ожидание logind или
GUI. Они измеряют пользовательские сценарии. Графический
вход, FULL unlock, XRDP и TigerVNC используют общие операции SubjectStore
и проверку authority на подтверждении фактора. PASSWORD использует
повторный proof authority и текущий trust без изменения replay state.

### Раздельные измерения

Debian 13, одноразовые QEMU/KVM гости, два vCPU, без внешнего сетевого
адаптера. Профилирование использует `bpftrace` и `auth-timing.bt`.
`pam_authenticate` измеряется вместе с ожиданием ответа GUI. В таблице
для locker и TigerVNC указано внешнее PAM-время, включающее работу
привилегированного helper. Authority измеряется по каждому вызову
`Authority::read`. Ожидание StoreLock начинается с первого `flock`,
удержание отсчитывается от успешного `flock` до закрытия того же fd.
В трассу попадают только имя процесса, PID, статус и времена.

| Сценарий | PAM, мс | Authority, мс | Ожидание StoreLock, мс | Удержание StoreLock, мс |
| --- | ---: | ---: | ---: | ---: |
| LightDM HOTP login, 1 вход | 4091,779 | 792,964–890,729 (5) | 0,004–0,010 (2) | 1,199–3,225 (2) |
| XFCE PASSWORD, 3 разблокировки | 6842,773–7614,948 | 843,221–1330,045 (12) | 0,005–0,008 (3) | 0,192–1,044 (3) |
| XFCE FULL после истечения Grace, 1 разблокировка | 11323,085 | 991,837–1292,939 (5) | 0,003–0,005 (2) | 0,157–3,575 (2) |
| XRDP HOTP, вход и reconnect | 2943,148–3316,735 | 918,443–1117,292 (6) | 0,003–0,004 (4) | 1,155–4,481 (4) |
| TigerVNC TLSPlain, 1 сеанс кросс-UID | 6815,072 | 1251,248–1381,489 (5) | 0,003–0,004 (2) | 0,880–4,221 (2) |
| LightDM CTAP2 Enrollment Flow, 1 регистрация | 19523,854 | 927,092–1407,600 (18) | 0,004–0,013 (4) | 0,159–4219,388 (4) |

Прогон LightDM/XFCE от загрузки до итогового маркера занял 147 с,
совместный System/SSH/DM/XRDP/VNC — 149 с. Время до итогового маркера
включает все отрицательные попытки и задержки стенда. Полный автономный
прогон XRDP занял 56 с. Для XRDP в таблице приведён автономный прогон:
в совместном стенде подготовка SSH заменяет гостевую копию
`pam_fic_factor.so` и ранее подключённый uprobe остаётся на прежнем inode.
В LightDM от выдачи Grant до открытия зарегистрированного сеанса
прошло 22,27 с. В той же трассе удержание StoreLock при изменениях
регистрации заняло 4,22 с и 2,84 с; ожидание получения lock оставалось
в микросекундах. Эти интервалы измерены без искусственной конкуренции.

Последующее исследование производительности должно измерить конкуренцию
с enrollment. Удержание 4,22 с и 2,84 с превышает двухсекундный бюджет
ожидания StoreLock другого вызова. В последовательной трассе этапа 10
фактическое ожидание при enrollment составило 0,004–0,013 мс. Время
ожидания конкурирующей операции и частота `Busy` остаются предметом
отдельного исследования. Исходные замеры этапа 9 описывают тот же риск
в [раздельных измерениях SSH](ssh-mfa-stage9.md).

Команды для одноразового Debian 13 builder и локальной QEMU VM при
наличии базовых гостевых образов этапа 9:

```sh
cmake -S . -B build-stage10 -DFIC_TARGET_PLATFORM=debian-13 \
    -DFIC_MFA_SYSTEM_TESTS=ON -DFIC_MFA_SSH_TESTS=ON -DFIC_MFA_DM_TESTS=ON \
    -DFIC_MFA_UNLOCK_TESTS=ON -DFIC_MFA_VNC_TESTS=ON
cmake --build build-stage10 -j4 --target mfa_system_daemon pam_fic_factor \
    pam_fic_ssh_stage_v2 pam_fic_ssh_stage pam_fic_access \
    mfa_ssh_mixed_fixture_trust fic-unlock-mfa-v2 pam_fic_unlock_v2
podman build --target joint-vnc -t localhost/fic-stage10-joint:vnc \
    tests/integration/mfa-v2/system/lightdm
FIC_LIGHTDM_ACCEL=kvm FIC_LIGHTDM_GUEST_IMAGE=localhost/fic-stage10-joint:vnc \
    bash tests/integration/mfa-v2/system/lightdm/run.sh \
    build-stage10 LOCK_JOINT_VNC /tmp/fic-stage10-joint-vnc.log
```

25 целевых тестов в Debian 13 прошли без FAIL и SKIP. Для
`mfa_admin_storage_tests` в контейнере создана группа `fic`.
У тестового процесса снят `DAC_OVERRIDE`, чтобы MutationJournal мог
воспроизвести отказ записи через права на каталог.

После добавления privileged unlock, Grace B, XRDP и TigerVNC прошли
11 целевых CTest по PAM-анализатору, production bridge, activation
state, Grace, eligibility и enrollment. Дополнительно прошли
координатор, SSH primary handoff, OTP, FIDO и графические транзакции.
Последний тест запускался от root в отдельном контейнере согласно его
DAC-предусловию. `cmake --install` в отдельный
DESTDIR при включённых экспериментальных целях подтвердил отсутствие
`pam_fic_factor.so`, `pam_fic_unlock_v2.so`, `fic-unlock-mfa-v2`,
`mfa_system_daemon` и `pam_fic_ssh_stage_v2.so` среди установленных файлов.

Локально в Debian 13 builder повторена opt-in выборка CI из семи
тестов для System/SSH и графической сборки. JUnit содержит ровно
ожидаемые тесты, все прошли без FAIL и SKIP.

Три теста control-flow analyzer и System topology прошли в отдельной
сборке с ASan/UBSan и `-Wall -Wextra -Wpedantic`. Предупреждения этой
сборки относятся к прежнему коду, включая `PamReferenceAlias.h` и
тест Foreign Password Scope.

Из экспериментальной сборки выполнен `cmake --install` в отдельный
DESTDIR. В 90 файлах сохранены штатные PAM-модули v1. Экспериментальные
`pam_fic_factor.so`, `pam_fic_ssh_stage_v2.so` и `mfa_system_daemon`
отсутствуют. Установленные ELF не зависят от `liboath` и `libfido2`.

Для нативного регрессионного сценария System/SSH с logind предусмотрен
режим `FIC_SSH_MIXED_PAM_SYSTEMD=1` у существующего
[`ssh-mixed/run.sh`](../../tests/integration/mfa-v2/system/ssh-mixed/run.sh).
В гостевом образе нужен `libpam-systemd`. Стенд включает его через
`pam-auth-update` и сверяет каноническую строку перед ENABLE.

```sh
FIC_SSH_MIXED_PAM_SYSTEMD=1 FIC_SSH_MIXED_GUEST_IMAGE="$debian13_guest" \
    bash tests/integration/mfa-v2/system/ssh-mixed/run.sh \
    "$debian13_build" HOTP "$guest_log"
```

Режим HOTP с `pam_systemd` прошёл в Debian 13 QEMU. SSH по паролю и
Ed25519 потребовал HOTP для локальной identity. Доменный SSH работал
без FIC prompt, включая изменение доменного UID. Подтверждены
self-enrollment SSH по обоим маршрутам, отказ от повтора HOTP,
сохранение authority при restart SSSD и тестового daemon, отказ
при дрейфе SSSD, reapply с тем же generation и DISABLE с переходом в
Released. Измерения относятся к прежним System/SSH маршрутам.
На этом стенде ENABLE занял 65,467 с, reapply 37,665 с и release 37,742 с.

| Направление | Статус |
| --- | --- |
| LightDM/XFCE | PASS для HOTP, TOTP, виртуальных CTAP2/U2F, отрицательных попыток, release, HOTP self-enrollment через TTY и CTAP2 self-enrollment через greeter. Mixed SSSD подтвердил доменный сеанс, отказ неверного пароля и отказ при недоступном LDAP. |
| GDM | HOTP в Wayland и Xorg, TOTP и виртуальные CTAP2/CTAP1 в Wayland прошли login, unlock, Grace B и DISABLE. CTAP2 self-enrollment и отмена до передачи токена прошли через штатный greeter. |
| SDDM | PASS для HOTP, TOTP, виртуальных CTAP2/U2F, отрицательных попыток, сеансов XFCE и release в штатном Debian Maui. Остановка службы при открытом PAM-запросе и свежий вход PASS. Пользовательская отмена после отправки запроса в Debian Maui и Breeze — N/A. HOTP self-enrollment прошёл через TTY. Штатный Breeze через Other… подтвердил доменный SSSD login, отказы неверного пароля и недоступного LDAP и release. |
| Privileged unlock | XFCE HOTP, TOTP, виртуальные CTAP2/CTAP1, KDE Plasma X11/Wayland HOTP, KDE X11 TOTP и CTAP2 прошли с отрицательными попытками. Оба locker подтвердили штатное разблокирование после DISABLE. |
| Grace B | XFCE прошёл FULL и PASSWORD с HOTP, TOTP и виртуальным CTAP2. Проверены истечение, FULL refresh, замена HOTP, logout, отмена, скачок wall clock и ACPI deep. KDE X11/Wayland прошёл начальное доверие, PASSWORD без продления, FULL refresh и logout. Изоляция двух сеансов одного UID прошла детерминированный тест, нативная проверка MFA v2 ограничена стендом. |
| XRDP | FreeRDP подтвердил HOTP/TOTP login, отказ без регистрации, неправильный primary и фактор, replay, reconnect и парольный сеанс после DISABLE. Глобальный FIDO закрыл локальный RDP с подключённым CTAP2. Mixed SSSD делегирует доменный вход и отклоняет неверный пароль. |
| TigerVNC | С `FIC_MFA_VNC_TESTS` нативно прошли HOTP/TOTP для владельца и отдельной identity, отказы, replay и DISABLE. При глобальном FIDO отказ подтверждён с подключённым CTAP2. Без опции FIC отклоняет управляемый маршрут. |
| Общий lifecycle этапа 10 | LightDM и GDM прошли ENABLE, повторный ENABLE, drift, restart daemon, reboot, DISABLE и новый ENABLE с сохранённой регистрацией. `LOCK_JOINT_VNC` подтвердил System/SSH/LightDM/XFCE/Grace/XRDP/TigerVNC с одной регистрацией, общим replay, неизменным generation и release всех шести PAM services. `LOCK_JOINT_VNC_PARTIAL` подтвердил отказ записи VNC PAM, retry, отказ release и повторный DISABLE. |

### Покрытие по маршрутам и факторам

PASS означает нативно подтверждённый результат. NOT TESTED означает,
что сценарий не проходил нативную приёмку. N/A означает, что сценарий
не входит в контракт маршрута.

| Маршрут | Primary и identity | TOTP | HOTP | FIDO | Self-enrollment | Grace B |
| --- | --- | --- | --- | --- | --- | --- |
| LightDM/XFCE | Локальный пароль. Доменный SSSD login PASS | PASS | PASS | CTAP2 и CTAP1 PASS | HOTP через TTY и CTAP2 в greeter PASS | Trust для XFCE PASS |
| SDDM | Локальный пароль и отдельный доменный SSSD login PASS | PASS | PASS | CTAP2 и CTAP1 PASS | HOTP через согласованный маршрут TTY PASS | Trust для KDE Wayland PASS |
| GDM/GNOME | `gdm-password`, штатный GDM worker. Доменный SSSD login/unlock PASS | Wayland login/unlock PASS | Wayland и Xorg login/unlock PASS | Wayland CTAP2 и CTAP1 login/unlock PASS | HOTP через TTY и прямой CTAP2 в GDM PASS | Wayland и Xorg FULL/PASSWORD PASS |
| XFCE locker | Локальный пароль и mixed SSSD, исходный сеанс PASS | PASS | PASS | CTAP2 и CTAP1 PASS | N/A | FULL и PASSWORD PASS |
| KDE locker, X11 и Wayland | Локальный пароль, mixed SSSD и исходный сеанс X11 PASS | X11 PASS | PASS | X11 CTAP2 PASS | N/A | FULL и PASSWORD PASS |
| XRDP Xorg | Локальный пароль, доменный пароль через SSSD PASS | PASS | PASS | Локальный отказ с CTAP2 PASS | N/A | N/A |
| Управляемый TigerVNC TLSPlain | Локальный пароль, владелец рабочего стола и отдельная identity из `PlainUsers` | PASS | PASS | Локальный отказ с CTAP2 PASS | N/A | N/A |

LightDM и SDDM с `preauth_requisite` подтвердили отсутствие инкремента primary tally
после неверного HOTP, однократное увеличение после неверного пароля и
сброс после корректной MFA. У SDDM отдельный шаг `collect-combined`
проверяет формат ввода и передаёт primary в `pam_unix`. Символьная модель
относит отказ сбора к вспомогательному шагу. Регрессия отклоняет PAM-граф,
в котором неверный пароль после успешного сбора не учитывается через
`pam_faillock authfail`.

XFCE с mixed SSSD и `preauth_requisite` подтвердил FULL, Grace PASSWORD,
отказ неверного пароля с одним инкрементом tally и отказ неверного HOTP
без его изменения. Проверены lockout, административный reset, новый FULL,
истечение Grace, доменный unlock исходного сеанса, отказ с выключенным
LDAP и DISABLE. Физические испытания FIDO и QR и полная многоплатформенная
CI-матрица остаются открытыми.
KDE X11 с административно закрытым smartcard route и
`preauth_required` подтвердил FULL, отсутствие сброса tally при неверном
HOTP и после успешного auth-only unlock, отказ свежей попытки на пороге,
административный reset и свежую успешную попытку. Нативно прошли доменный unlock, отказ при
недоступном LDAP и release. Доменная ветка оставила локальное хранилище
MFA неизменным.

LightDM GTK нативно подтвердил отмену действующего OTP prompt через
штатную кнопку Cancel и новый сеанс со свежей попыткой и прежним
неиспользованным HOTP.

### Завершение запроса SDDM

Проверены Debian SDDM `0.21.0+git20250502.4fe234b-2` и штатные темы
Debian Maui и Breeze `4:6.3.6-1`. До `sddm.login` ввод хранится в форме
greeter. В Breeze Escape возвращает фокус текущему элементу стека.
Редактирование и уход с формы до отправки не запускают PAM.

| Действие | Контракт и результат |
| --- | --- |
| Пользовательская отмена после `sddm.login` | **N/A**. Публичный `GreeterProxy` предоставляет `login` и действия питания. В проверенных QML-темах отсутствует вызов отмены PAM-запроса. |
| Завершение greeter или worker | PASS для штатной остановки службы с ожидающим FIDO PAM worker. После `systemctl stop` worker завершился, сеанс отсутствовал. Новый вход и DISABLE прошли. `Display::stop` останавливает greeter, auth worker и сервер. `Auth::stop` посылает SIGTERM и при необходимости завершает worker по таймауту. Отключение greeter socket и остановка worker относятся к разным путям lifecycle. |
| Отрицательный PAM verdict и повтор | PASS для Debian Maui в ранее принятых нативных HOTP/TOTP сценариях. `onLoginFailed` очищает пароль в Maui или возвращает форму в Breeze. Следующий `sddm.login` отправляет отдельный запрос. |

[Исходники Debian SDDM](https://packages.debian.org/source/trixie/sddm) ·
[`GreeterProxy`](https://github.com/sddm/sddm/blob/4fe234bd475ccb2a1e5aa194bec5c3aad08cebe6/src/greeter/GreeterProxy.h) ·
[`Display::stop`](https://github.com/sddm/sddm/blob/4fe234bd475ccb2a1e5aa194bec5c3aad08cebe6/src/daemon/Display.cpp) ·
[`Auth::stop`](https://github.com/sddm/sddm/blob/4fe234bd475ccb2a1e5aa194bec5c3aad08cebe6/src/auth/Auth.cpp)

Доменный сценарий SDDM использовал поставляемые Debian SDDM и Breeze,
виртуальную видеокарту и штатный экран Other…. Отрицательный verdict
проверялся по журналу `pam_sss(sddm:auth)` для переданного доменного
имени. Успех подтверждён активным Xorg-сеансом и процессом XFCE.
Для изоляции SDDM admission использован отдельный гость без XFCE locker.

В отдельном XFCE-прогоне Escape закрыл штатный парольный prompt с
сохранением блокировки и записи trust. Новая попытка после скачка
календарного времени гостя на час разблокировала тот же сеанс по
PASSWORD и сохранила исходный timestamp. Гостевое время восстановлено.
В следующем прогоне PASSWORD-запрос, открытый до истечения окна,
был отклонён после истечения и сохранил lock и Grace trust. В отдельном
QEMU/KVM-прогоне ядро подтвердило два цикла ACPI deep suspend/resume.
После первого PASSWORD вернул тот же XFCE-сеанс с прежним trust.
Во втором цикле CLOCK_BOOTTIME продвинулся на 9,025 с и пересёк
границу Grace, а CLOCK_MONOTONIC продвинулся на 0,062 с и остался
до границы. Свежий FULL после пробуждения восстановил доступ и обновил
trust. Первая попытка через s2idle на этом QEMU-стенде не
возобновилась по RTC или вводу через QMP.
### Изоляция Grace двух сеансов одного UID

Каждую транзакцию привязывают boot ID, UID, SID и incarnation,
полученная из logind. GDM требует прямую привязку. Для KDE/XFCE
допустим прежний поиск единственного пригодного сеанса своего UID,
который при неоднозначности не даёт binding. `UnlockGraceStore` выбирает
файл по UID и SID, сверяет identity и activation generation при чтении
и incarnation при удалении. FULL записывает trust конкретного сеанса.
PASSWORD повторяет проверку того же trust и времени перед ответом.

В детерминированном тесте один UID имеет два SID с независимыми окнами.
FULL одного сохраняет timestamp другого, а logout сохраняет действующий
trust оставшегося сеанса. Повторно использованный SID с новым incarnation
требует FULL. Запоздалое закрытие старого сеанса сохраняет запись нового.
Тест session binding отдельно отклоняет неоднозначный fallback.

Матрица [G3-B MFA v1](../native-mfa-d13/grace-g3/audit.md#g3-b-время-binding-и-изоляция)
содержит два одновременных сеанса GNOME/Wayland и XFCE/X11 одного UID.
Раздельные SID/incarnation, refresh, PASSWORD и cleanup подтверждены
в [нативном журнале изоляции MFA v1](../native-mfa-d13/grace-g3/evidence/g3-b/same-uid-reverse.json).

Нативная проверка двух параллельных сеансов MFA v2 остаётся открытой.
В диагностическом `GDM_SAME_UID` штатный GDM создал первый сеанс GNOME
с CTAP2. Контрольная точка запуска второго DM достигнута, но стенд
не подтвердил появление greeter LightDM и второго сеанса. QMP продолжал
показывать `running` при чёрном гостевом дисплее. Диагностический гость
завершён через QMP, поэтому изоляция trust двух графических сеансов
на этом стенде остаётся без нативного доказательства.

Проверена отдельная конфигурация SDDM с `ReuseSession=false`.
Первый XFCE/X11-сеанс создал trust, но в logind на том же tty2
остался сеанс `sddm-greeter` после завершения процесса greeter.
`SeatManager::switchToGreeter` сначала активирует найденный greeter
на этом seat и возвращается до создания нового дисплея. Поэтому
одного отключения `ReuseSession` на данном стенде недостаточно.
Адресный `loginctl terminate-session` для оставшегося сеанса класса
`greeter` вернулся, но запись сохранилась и повторное ожидание истекло.
Оба прогона подтвердили первый полноценный пользовательский сеанс.
Штатный LightDM отдельно переиспользует существующий сеанс того же
имени на одном seat через `find_user_session`.

[`SeatManager::switchToGreeter`](https://github.com/sddm/sddm/blob/4fe234bd475ccb2a1e5aa194bec5c3aad08cebe6/src/daemon/SeatManager.cpp) ·
[Исходники LightDM Debian 13](https://packages.debian.org/source/trixie/lightdm)

### Итоговое ревью

Ревью выполнялось относительно `b2691adc543f6df6c1dec5949df74ae4244bec3f`.
В общих production-компонентах проверены прежние entry points
DM transaction, обработка inventory и прежний набор bridge control
сообщений MFA v1. Расширенные сообщения разрешает экспериментальный
клиент. Нативные production bridge и PAM регрессии проверены отдельно.

Private PAM envelope KDE/XFCE выбирается по доказанной identity и
проверяется вместе с System graph. Результат фактора завершается под
lease действующей authority. Для managed VNC peer, unit и разрешённый
`PlainUsers` проверяются до использования отдельной локальной identity.
Для PASSWORD unlock повторно проверяются trust, revision и время.

Publication и CAS выполняются через существующего System owner.
Совместный lifecycle подтверждает один generation, replay между
маршрутами и побайтный release. Принятое evidence Partial/recovery
покрывает повторный ENABLE и DISABLE после ошибок записи. Экспериментальные
бинарники проверены отдельно от состава штатного DESTDIR.

Локальная Debian 13 проверка CI прошла opt-in выборку контрактов, факторов
и enrollment 16/16, root storage и QR 10/10. В JUnit проверены имена
тестов и отсутствие пропусков. `zbarimg` для
root storage добавлен в изолированный тестовый образ. Целевые ASan/UBSan
PAM-анализатора, DM transaction и Enrollment Flow прошли 3/3.
`cmake --install` подтвердил
отсутствие экспериментальных артефактов в штатном и opt-in DESTDIR.
Дополнительные целевые регрессии production MFA v1 прошли 5/5, включая
реальный PAM-модуль, transport/helper, Grace decision и root DM lifecycle.
На Ubuntu 26.04 три целевых бинарника собраны с `-Wall -Wextra -Wpedantic`.
В изолированном rootless-контейнере прошли PAM analyzer, DM transaction и
unlock bridge. В отчёте компилятора остаются предупреждения в ранее
существовавшем коде. Полная матрица GitHub Actions для этого дерева
ожидает публикации итогового коммита.
Финальная выборка Debian 13 прошла 6/6 с проверкой состава JUnit.
Она включает детерминированную изоляцию Grace trust, session binding,
Grace decision, production unlock bridge, PAM analyzer и DM transaction.

### Управление графическими маршрутами в production (11.5C)

[Контракт совместимости](production-stage11.md#related-115c) допускает
ручную настройку. Выбор DM для изменения средствами OSS не ограничивает
инвентаризацию MFA. Для выбранного, работающего или установленного DM
с доступным PAM-сервисом нужны доказательства защищённого маршрута.
Само отсутствие работающего процесса не исключает запуск менеджера
позднее. Неизвестный активный или выбранный DM не допускается.

При сокращении области OSS и при снятии подавления autologin существующий
планировщик DM проверяет проектируемое состояние до записи. Для LightDM
используется штатный `--show-config` с учётом drop-ins и настроек мест,
включая `autologin-user` и `autologin-guest` (Debian lightdm 1.32.0-6,
`src/seat.c`). При невозможности доказать безопасный вход блок и его
владелец сохраняются. Возвращать подавленное правило PAM nopasswdlogin
при действующей MFA нельзя.
