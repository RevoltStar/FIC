# Нативный Debian 13 login для System MFA v2

Используйте одноразовый Debian 13 amd64 builder с cmake, зависимостями FIC,
liboath-dev, libfido2-dev, libqrencode-dev, busybox-static, linux-image-amd64,
usbip, cpio, kmod и Python 3. Для Linux VT нужны также kbd и
console-setup-linux в builder и zbarimg на машине запуска. Стенд использует реальное Debian-ядро, PAM-модули и
util-linux login. QEMU TCG не требует KVM. VM запускается без сетевого
адаптера, с отдельным диском ext4 и двумя приватными serial-каналами.
Пакеты FIC на хост не устанавливаются.

В Debian 13 builder из корня исходников выполните:

```sh
cmake -S . -B build-system -DFIC_TARGET_PLATFORM=debian-13 \
    -DFIC_MFA_SYSTEM_TESTS=ON -DFIC_MFA_SSH_TESTS=OFF
cmake --build build-system -j4 --target mfa_system_daemon pam_fic_factor
```

Соберите `dual` и `legacy` по инструкции из соседнего каталога fido.
Поместите их в один выходной каталог. Запустите упаковку в builder:

```sh
bash tests/integration/mfa-v2/system/pack.sh "$output" "$PWD/build-system" "$kernel_version"
```

Из выходного каталога на машине с QEMU, Python 3, e2fsprogs и openssl:

```sh
python3 /path/to/FIC/tests/integration/mfa-v2/system/vm.py
```

Можно выбрать сценарий позиционным аргументом `otp`, `dual`, `legacy`
или `retry`. Скрипт хранит секреты испытаний в памяти. На время каждого
сценария создаётся отдельный диск. Для TOTP он используется повторно
после штатной перезагрузки. Скрипт не меняет PAM на хосте и не включает
сетевой доступ. Root-управление остаётся доступным через отдельный
serial RPC, пока пользовательский login занимает ttyS1.

Гостевой скрипт устанавливает исходные Debian PAM-файлы и тестовые
учётные записи. ENABLE и DISABLE вызываются через административный IPC.
Изменение исходного login и возврат его байтов выполняются System daemon
под MutationJournal. Положительная проверка требует запуска
непривилегированного shell после успешного PAM session и сверяет UID и
loginuid. `retry` вызывает сбой rename после записи witness, а после
перезагрузки подаёт тот же диск как `vdb` и доказывает повтор публикации
с прежним поколением.

## Самостоятельная регистрация

Из того же выходного каталога запустите оба сценария.

```sh
python3 -B /path/to/FIC/tests/integration/mfa-v2/system/enrollment.py
python3 -B /path/to/FIC/tests/integration/mfa-v2/system/vt.py
```

`enrollment.py` покрывает TOTP, HOTP, CTAP2 и CTAP1 и отказы на настоящих
Linux serial tty. В госте один пользователь служит административной
bootstrap-регистрацией, второй предъявляет Grant, выданный настоящим
административным IPC. Оба пути проверяют реальный session shell. Поздний
отказ воспроизводит штатный `pam_limits` с `maxlogins 0` только для второго
пользователя. Стек PAM сохраняет поддерживаемую форму.

`vt.py` использует Linux `/dev/tty1` с framebuffer-консолью и
Unicode-шрифтом Debian. QMP передаёт скан-коды виртуальной клавиатуры.
ZBar независимо декодирует пиксели VGA для TOTP, HOTP и SHA512. Сценарии
недостаточной ширины и высоты уменьшают размеры, сообщаемые реальным
драйвером VT через TIOCGWINSZ, и проверяют ручную настройку, отсутствие
QR и действительный session shell. Снимок нужен только на время
декодирования и удаляется в том же вызове. Скрипты печатают результаты,
а не токены или коды. Образ и диск не входят в репозиторий.

Сценарии проверяют Audit, MutationJournal, boot/syslog-консоль и
argv/environment во время локального диалога. В стенде нет production
journald и debug logger. Отдельная физическая проверка мобильного
сканирования и аппаратного FIDO остаётся открытой.

## Faillock, privilege routes и LDAP/SSSD

Для privilege-прогона установите в Debian builder `sudo`, `polkitd`,
`pkexec` и `dbus`. При упаковке выставьте `FIC_PRIVILEGE_FIXTURE=1` и
`FIC_POLKIT_FIXTURE=1`. Скрипт использует штатный текстовый агент pkexec.

Для faillock задайте `FIC_FAILLOCK_FIXTURES` на корень исходных профилей
`none`, `guard`, `preauth-required`, `notify` и `authsucc`. Каждый
содержит штатные `common-*`; `none` содержит `etc/nsswitch.conf`.
Формы создаются в одноразовом Debian builder через `pam-auth-update`
с recipes из `packaging/deb/pam-configs`. Для SSSD добавьте в builder `sssd-ldap`,
`libpam-sss`, `libnss-sss` и `slapd`. `FIC_SSSD_FIXTURES` указывает
на каталог с профилями `mixed` и `mixed-lockout` со штатным
SSSD auth, account, session и password. LDAP использует общее описание из
`sssd-research/ldap_fixture.py` и поднимается в госте.

Из каталога результата упаковки выполните нужные проверки.

```sh
python3 /path/to/FIC/tests/integration/mfa-v2/system/faillock.py guard preauth-required notify authsucc
python3 /path/to/FIC/tests/integration/mfa-v2/system/faillock.py --fido
python3 /path/to/FIC/tests/integration/mfa-v2/system/privilege.py --polkit
python3 /path/to/FIC/tests/integration/mfa-v2/system/privilege.py dual --polkit
python3 /path/to/FIC/tests/integration/mfa-v2/system/privilege.py legacy --polkit
python3 /path/to/FIC/tests/integration/mfa-v2/system/sssd_login.py
```

## Штатные managed writers

В Debian 13 builder потребуются `perl`, `debconf`, `libpam-runtime`,
`libpam-pwquality` и словарь cracklib. Например, словарь можно собрать
из `cracklib-runtime` и `wamerican` командой
`create-cracklib-dict /usr/share/dict/words` в disposable builder.

```sh
cmake --build build-system --target mfa_system_daemon pam_fic_factor fic-pam-c2-wiring-driver
FIC_MANAGED_PAM_FIXTURE=1 FIC_FAILLOCK_FIXTURES="$stock" \
    bash tests/integration/mfa-v2/system/pack.sh "$output" "$PWD/build-system" "$kernel_version"
```

В госте устанавливаются штатные шаблоны `pam-auth-update` и профили FIC.
Исходные managed slots применяет существующий C2 wiring driver.
Журнал policy writers сохраняется на гостевом диске по штатному пути,
отдельно от журнала экспериментальной System MFA.

```sh
cd "$output"
python3 /path/to/FIC/tests/integration/mfa-v2/system/managed.py neutral required requisite authsucc history quality
python3 /path/to/FIC/tests/integration/mfa-v2/system/faillock.py --managed preauth-required notify authsucc
python3 /path/to/FIC/tests/integration/mfa-v2/system/faillock.py --managed --fido authsucc
```

## Экспериментальный SSH-маршрут

Изолированный initramfs-стенд выше использует System-only сборку.
Совместная сборка проверяет пакетный inventory SSH, поэтому для неё
используется полный Debian 13 systemd-гость. Для опциональной сборки и
реально проверенных сценариев см. [этап 9](../../../../docs/mfa-v2/ssh-mfa-stage9.md).
SSH-публикация и self-enrollment проверяются только в полной одноразовой
Debian 13 VM с отдельной консолью и без SSH/PAM-операций на хосте.

### Mixed SSH на Debian 13

`ssh-mixed/run.sh` выполняет оба primary через настоящий OpenSSH,
проверяет локальную MFA и доменное делегирование, декодирует QR в памяти
и проверяет совместное снятие политики. LDAP работает на loopback.
Диск одноразовый, QEMU запускается без сетевой карты и монтирований хоста.

```sh
podman build -t localhost/fic-stage9-guest:mixed-ldb -f ssh-mixed/Containerfile ssh-mixed
bash ssh-mixed/run.sh /abs/debian13-build HOTP /tmp/fic-ssh-hotp.log
bash ssh-mixed/run.sh /abs/debian13-build TOTP /tmp/fic-ssh-totp.log
bash ssh-mixed/run.sh /abs/debian13-build REBOOT /tmp/fic-ssh-reboot.log
bash ssh-mixed/run.sh /abs/debian13-build OPERATIONS /tmp/fic-ssh-operations.log
bash ssh-mixed/run.sh /abs/debian13-build RECOVERY /tmp/fic-ssh-recovery.log
FIC_SSH_MIXED_FAILLOCK=preauth_requisite \
    bash ssh-mixed/run.sh /abs/debian13-build OPERATIONS /tmp/fic-ssh-managed.log
```

Собираемые из CMake opt-in цели: `mfa_system_daemon`, `pam_fic_factor`,
`pam_fic_ssh_stage_v2`, `pam_fic_ssh_stage`, `pam_fic_access`,
`mfa_ssh_identity_probe`, `mfa_ssh_mixed_fixture_trust`. Для сборки нужны
`FIC_TARGET_PLATFORM=debian-13`, `FIC_MFA_SYSTEM_TESTS=ON` и
`FIC_MFA_SSH_TESTS=ON`. `FIC_SSH_MIXED_TMPDIR` задаёт файловую систему
для временного диска и гостевого дерева, по умолчанию `/dev/shm`.
Для managed-прогона дополнительно соберите `fic-pam-c2-wiring-driver`.
`FIC_SSH_MIXED_FAILLOCK` принимает также `preauth_required`. Для режима
`FIDO` укажите образ с ядром Debian, поддерживающим VHCI, через
`FIC_SSH_MIXED_GUEST_IMAGE` и бинарник виртуального CTAP2 из стенда
[`fido`](../fido/) через `FIC_SSH_MIXED_VIRTUAL_FIDO`. Укажите новый
обычный файл для гостевого лога. Секреты стенда создаются заново в госте.

Для SSSD writer-прогона используйте `fic-pam-c2-wiring-driver` и образ
с проверенной I3 ревизией `sssd-common` и `sssd-ldap` **2.10.1-2+b1**.
В испытании пакеты взяты из подписанного Debian snapshot от 2025-06-15.
Проверка I3 версии на `2.10.1-2+deb13u1` отказывает до Prepared.
Сценарий готовит private mounts в госте так же, как стенды I3–I5.

```sh
FIC_SSH_MIXED_GUEST_IMAGE=localhost/your-debian13-reviewed-sssd \
    bash ssh-mixed/run.sh /abs/debian13-build SSSD_POLICY /tmp/fic-ssh-sssd-policy.log
```
