# Нативная приёмка штатных DEB MFA v2

Соберите набор обычным `packaging/deb/build-fic-debian13-deb.sh` внутри
Debian 13 builder. Укажите отдельный `DIST_DIR` и передайте product version
в формате SemVer, например `0.0.0-alpha`.

Из корня репозитория, с `DEB_DIR`, указывающим на абсолютный путь к готовым DEB:

```sh
test -d "$DEB_DIR"
p=tests/integration/mfa-v2/packages
python3 "$p/manifest.py" "$DEB_DIR"
podman build -t localhost/fic-stage114:clean -f "$p/Containerfile" "$p"
podman build --no-cache -v "$DEB_DIR:/packages:ro" \
  -t localhost/fic-stage114:ready -f "$p/Containerfile.dependencies" "$p"
mkdir -p /path/to/lab
FIC_MFA_PACKAGE_TMPDIR=/path/to/lab \
  bash "$p/run.sh" localhost/fic-stage114:ready "$DEB_DIR" /tmp/fic-package-smoke.log
```

Первый образ содержит только ОС и средства наблюдения за тестовым
сеансом. Второй скачивает зависимости через apt в cache без их установки.
Runner формирует локальный apt repository из этих архивов и штатных DEB,
создаёт временный ext4-диск и загружает Debian 13 KVM без сетевого
адаптера. На хосте нужны Podman, QEMU/KVM, mke2fs и dpkg-scanpackages.
В госте используются `apt-get update` и `apt-get install` с
локальным источником. Установленные файлы пакетов остаются исходными.

TTY использует две соединённые последовательные линии и штатный
`/usr/bin/login`. SSH проверяется через loopback гостя. GUI проверяется
с bundled и system Qt. Для XFCE создаётся дисплей Xorg dummy и выполняется
вход через штатный LightDM. Проверочный ввод в locker использует
`uinput` обычного Debian kernel. Гостевые коды, seed и пароль хранятся только в памяти и на
временном гостевом диске для контрольного reboot.

С 11.5A пересоберите оба образа. Пакет libnss-systemd устанавливается
через apt при сборке чистого образа. Проверка требует сформированные
Debian строки passwd и shadow с files systemd, сравнивает SHA256 NSS
до установки, после ENABLE, при reboot и после DISABLE. Скрипт не
переписывает nsswitch.conf. По умолчанию используется TOTP. Для прогона
с HOTP задайте FIC_MFA_PACKAGE_OTP=HOTP перед вызовом run.sh.

С 11.5E.1 чистый образ также устанавливает `libpam-wtmpdb` и `wtmpdb`.
Runner проверяет сформированные apt правила `pam_wtmpdb` и
`pam_systemd` в `common-session` и сравнивает SHA256 файла при ENABLE,
reboot и DISABLE. Проверяются записи реальных сессий TTY и LightDM,
а для SSH с PTY фиксируются отдельно нативная запись OpenSSH и
дополнительная запись PAM при действующей MFA. Для прогона нужен
пересобранный образ.

Follow-up добавляет пакетный профиль GNOME Keyring и словарь CrackLib
для проверки `passwd` обычным пользователем. Стенд сверяет
`common-password` и использует новый пароль в следующих сеансах.
Матрица TOTP проверяет также SSH без PTY до ENABLE, при активной MFA
и после DISABLE.

С `FIC_MFA_PACKAGE_KEYRING_CHECK=1` сценарий TOTP регистрирует фактор
через административный API и сохраняет ENABLE отдельным запросом.
Он проверяет смену пароля, входы, учёт wtmpdb, restart, reboot и DISABLE.
Обычный пакетный сценарий также проверяет terminal QR и разблокировку XFCE.

В обоих режимах проверяется отказ при неподдерживаемой директиве SSH
в тестовом drop-in, в том числе сообщения CLI RU/EN, policy apply и
диагностика daemon. Drop-in удаляется до публикации. Вход в XFCE
выполняется до применения MFA. Тестовый профиль задаёт лимит 10 для
серии положительных и отрицательных попыток. Значения по умолчанию в
продукте не меняются.

* Обычный сценарий TOTP проверяет ENABLE из SSH, второе соединение с ControlMaster, новый
  канал, открытый запрос пароля su, сохранение работающих sudo и su,
  reapply, отказ нового соединения только по ключу и первую пару
  FULL/PASSWORD в ранее открытом XFCE. Перед независимым тестом FULL после
  reboot период Grace возвращается в 0.
* HOTP проверяет диагностику отказа в GUI, сбрасывает ожидающее намерение
  через штатный DISABLE и нажимает Enable из уже открытого XFCE. После
  reboot проверяются отказ RELEASE с открытым SSH и повтор после выхода.

Во всех трёх сценариях новые проверочные SSH-клиенты используют `-S none`.
Проверяются пароль и Ed25519 с OTP, неверный OTP, TTY, restart, reboot,
новый вход LightDM, DISABLE и возврат исходных способов входа.

Отдельный прогон с `FIC_MFA_PACKAGE_SSH_RACE=1 FIC_MFA_PACKAGE_OTP=HOTP`
проверяет ENABLE с ожидающим пароль клиентом SSH. Запускайте его
дополнительно к обоим прогонам с reboot. Проверяются смена MainPID,
Applied, повтор с той же generation, новый вход с OTP, отказ DISABLE при
открытом соединении и успешное снятие после выхода. Исходная попытка
входа не доводится до результата. Она началась до активации и может
использовать прежние правила.

### Взаимодействие политик Debian 13

Для отдельных прогонов 11.5C используйте подготовленный выше образ.
Переменная `FIC_MFA_PACKAGE_RELATED=1` несовместима с режимом SSH race.

```sh
for otp in HOTP TOTP; do
  FIC_MFA_PACKAGE_RELATED=1 FIC_MFA_PACKAGE_OTP="$otp" \
    bash "$p/run.sh" localhost/fic-stage114:ready "$DEB_DIR" "/tmp/fic-related-$otp.log" || exit 1
done
```

Оба варианта проверяют рекомендации, отказ при autologin и недоверенном
sshd_config, используют только стандартный ключ хоста Ed25519. HOTP
проверяет ручную настройку, изменения SSH и безопасное снятие ограничений.
TOTP проверяет защищённый отказ снятия при скрытом autologin и изменение
параметра действующей Password Quality. После этого выполняются штатные
входы, проверка после reboot и снятие MFA.

`FIC_MFA_PACKAGE_PROFILE=1 FIC_MFA_PACKAGE_OTP=HOTP` запускает отдельную
приёмку смены профиля. CLI отменяет и подтверждает отзыв HOTP при
переходе на TOTP. После повторной регистрации GUI отменяет и подтверждает
отзыв TOTP при переходе на FIDO. Runner проверяет сохранённый профиль и
записи после операций.

`FIC_MFA_PACKAGE_ENROLLMENT=1 FIC_MFA_PACKAGE_OTP=HOTP` проверяет
SSH self-enrollment по паролю и Ed25519 в OFF и PASSIVE, отсутствие записи
при отказе Incident Access Gate или недоступном daemon, срок действия
Grant и последующий обычный MFA-вход. Проверка запрета в ACTIVE использует
контролируемое окно до согласования смены режима, без подмены решения
daemon.
Вариант `expiry` проверяет срок отдельно, с переводом только часов
изолированной VM за конец реального Grant и последующим восстановлением
часов. Производственный минимум срока остаётся 300 секунд.

Для диагностики 11.5D.3B в отдельной Debian 13 KVM примените
`ssh_use_pam=yes` штатной политикой и сохраните снимок MainPID,
InvocationID, Incident readiness и MFA status. Запросите ACTIVE через
административный API, затем вернитесь в PASSIVE и повторите снимок.
Выполните сценарий с Released и с Applied MFA. В исследованной версии
ожидался отказ ACTIVE и восстановление нового listener.
[Результаты и журналы](../../../../docs/mfa-v2/incident-ssh-11-5d3b.md)

Для 11.5D.3C используйте `FIC_MFA_PACKAGE_OTP=HOTP` с
`FIC_MFA_PACKAGE_ENROLLMENT=active-first` или `active-after`.
Оба варианта используют управляемый ACTIVE и проверяют реальную
регистрацию и SSH-сеанс для password и Ed25519. Второй дополнительно
проверяет запрет регистрации, перезапуск daemon и reboot.
Вариант `negative` проверяет потерю Incident PAM gate и отсутствие
самовольного запуска SSH, остановленного администратором.
Варианты `recovery` и `receipt-fault` проверяют остановку SSH при нарушении
доверенных прав `sshd_config`. После возврата прав первый создаёт конфликт
за порт SSH, второй временно bind-монтирует файл журнала внутри той же
mount namespace и проверяет отказ атомарной замены. После снятия отказа
оба проверяют автоматическое восстановление listener и receipt, реальный
вход с MFA и сохранение generation при переходе ACTIVE → OFF.
