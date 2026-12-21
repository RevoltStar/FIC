# Нативный Debian 13 login для System MFA v2

Используйте одноразовый Debian 13 amd64 builder с cmake, зависимостями FIC,
liboath-dev, libfido2-dev, libqrencode-dev, busybox-static, linux-image-amd64,
usbip, cpio, kmod и Python 3. Для Linux VT нужны также kbd и
console-setup-linux в builder и zbarimg на машине запуска. Стенд использует реальное Debian-ядро, PAM-модули и
util-linux login. QEMU TCG не требует KVM. VM запускается без сетевого
адаптера, с отдельным диском ext4 и двумя приватными serial-каналами.
Пакеты FIC на хост не устанавливаются.

Для регрессии с Debian 13 `pam_systemd` и совместной System/SSH authority
используйте режим `FIC_SSH_MIXED_PAM_SYSTEMD=1` у `ssh-mixed/run.sh`.
Требования к гостевому образу и команда приведены в
[отчёте этапа 10](../../../../docs/mfa-v2/graphical-routes-stage10.md).

Штатные greeter LightDM и SDDM проверяет `lightdm/run.sh` в QEMU.
Режимы обычного входа используют HOTP, TOTP, виртуальный CTAP2 или U2F.
Автономные графические сценарии используют сборку с
`FIC_MFA_SSH_TESTS=OFF`. Для совместных `LOCK_JOINT*` используйте
сборку с SSH и образ, указанные ниже.
Режим `HOTP_ENROLL` подтверждает регистрацию через TTY и последующий
вход через LightDM или SDDM. Для SDDM задайте
`FIC_GRAPHICAL_MANAGER=sddm` и используйте сборку System/DM без
opt-in SSH. Для LightDM есть отдельные режимы FIDO и reboot.
В `LIGHTDM_CANCEL` штатная кнопка Cancel прерывает открытый OTP prompt,
после чего свежая попытка с тем же ещё не использованным HOTP создаёт сеанс.
`SDDM_STOP` использует бинарник `dual` и образ цели `sddm`. Он проверяет
остановку службы с ожидающим FIDO worker и свежий вход. `SDDM_SAME_UID`
проверяет возможность создать второй сеанс через штатный greeter с
`ReuseSession=false`. Граница нативной проверки описана в отчёте этапа 10.
Режимы `LIGHTDM_FAILLOCK` и `SDDM_FAILLOCK` проверяют учёт неверного
пароля, отсутствие инкремента за неверный второй фактор и сброс tally
после успешной MFA с managed `preauth_requisite`.
Для `SDDM_MIXED` используйте цель `sddm-mixed` из Containerfile и
сборку с `FIC_MFA_DM_TESTS=ON`, `FIC_MFA_UNLOCK_TESTS=OFF` и
`FIC_MFA_SSH_TESTS=OFF`. Штатная тема Breeze открывает ввод доменного
имени кнопкой Other… на виртуальном дисплее 1280×800.
Команды и подтверждённая матрица приведены в том же отчёте.

Режимы `GDM_BOUNDARY` и `XRDP_BOUNDARY` используют цели `gdm` и
`xrdp` того же Containerfile. Это проверки штатных серверов и их
границ авторизации без публикации экспериментальной MFA на этих маршрутах.

Для штатного графического GDM login, unlock и Grace используйте
`FIC_GRAPHICAL_MANAGER=gdm` и сборку с `FIC_MFA_DM_TESTS=ON` и
`FIC_MFA_UNLOCK_TESTS=ON`. Образ цели `gdm` включает пользовательский
D-Bus и GNOME Xorg. Режимы `GDM_HOTP`, `GDM_XORG_HOTP`,
`GDM_TOTP`, `GDM_FIDO` и `GDM_U2F` используют штатный greeter.
`GDM_FIDO_ENROLL` проверяет отмену до передачи Enrollment Token, прямую
регистрацию виртуального CTAP2 и новый вход с тем же ключом.
`GDM_SAME_UID` диагностирует штатные сеансы GNOME и XFCE одного UID.
Используйте образ цели `gdm` с `dbus-user-session` и бинарник `dual`.
Сценарий оставляет первый сеанс GDM активным до запуска LightDM на
отдельном X display. Текущая граница приёмки описана в отчёте этапа 10.
`GDM_HOTP` дополнительно проверяет перезапуск daemon и greeter, запрет
replay и новый вход с тем же generation. `GDM_HOTP_REBOOT` проверяет
generation после reboot, DISABLE и повторный ENABLE с прежней регистрацией.
`GDM_HOTP_ENROLL` сначала проверяет отказ greeter и сохранение Grant,
затем завершает регистрацию в штатном `login` на TTY и проверяет
графический вход с новым HOTP.
Для виртуальных ключей задайте `FIC_LIGHTDM_VIRTUAL_FIDO` согласно
[инструкции FIDO](../fido/README.md).

Для privilege unlock и Grace B включите `FIC_MFA_UNLOCK_TESTS`.
Сценарии `LOCK_GRACE`, `LOCK_KDE_GRACE` и `LOCK_KDE_WAYLAND_GRACE`
используют реальные locker sessions XFCE и KDE. Режимы
`LOCK_XFCE_FAILLOCK_REQUISITE` и `LOCK_KDE_FAILLOCK_REQUIRED` проверяют
локальную MFA, доменный unlock и недоступность LDAP. Для mixed KDE
используйте образ цели `kde-mixed-locker`. `LOCK_KDE_FIDO` использует
виртуальный CTAP2 с целью `kde-locker`. На той же цели
`LOCK_KDE_TOTP` проверяет TOTP с отдельными интервалами для входа и unlock.
`LOCK_U2F` использует образ цели `fido` и бинарник `legacy` для XFCE.
`LOCK_GRACE_CLOCK` проверяет отмену штатного XFCE prompt и сдвиг часов
гостя вперёд на один час, а также отказ открытого PASSWORD-запроса при
истечении окна. `LOCK_GRACE_SUSPEND` использует штатный RTC и ACPI deep
одноразовой VM, раздельно измеряя CLOCK_BOOTTIME и CLOCK_MONOTONIC.
Сценарии `XRDP_HOTP`
и `VNC_HOTP` запускают штатные FreeRDP и TigerVNC viewer.
`LOCK_JOINT_VNC` проверяет TTY, SSH, LightDM, XFCE, XRDP и управляемый
TigerVNC с одной регистрацией HOTP. Используйте сборку с SSH, DM,
unlock и VNC, образ цели `joint-vnc` и
[команду совместного прогона](../../../../docs/mfa-v2/graphical-routes-stage10.md#совместная-нативная-проверка).

Для временных измерений задайте `FIC_LIGHTDM_METRICS=1`. Используйте
отдельный гостевой образ с полным Debian 13 ядром, `bpftrace` и сборку
с `FIC_MFA_UNLOCK_TESTS=ON`. `auth-timing.bt` записывает время
PAM, вызовов authority, ожидания и удержания StoreLock. Программа не
выводит содержимое PAM prompts, аргументы процесса и данные факторов.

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

## Совместная mixed-проверка этапа 11

Сценарий `LOCK_JOINT_MIXED` использует настоящий LDAP/SSSD и одну
активацию System/SSH/LightDM/XFCE/XRDP. Нужны цели из предыдущего
раздела, `fic-unlock-mfa-v2` и `pam_fic_unlock_v2` с
`FIC_MFA_DM_TESTS=ON` и `FIC_MFA_UNLOCK_TESTS=ON`. Образ
`joint-mixed` добавляет штатные sudo, pkexec и polkitd.

```sh
podman build --target joint-mixed -t localhost/fic-stage11-joint:privilege lightdm
FIC_LIGHTDM_ACCEL=kvm FIC_LIGHTDM_GUEST_IMAGE=localhost/fic-stage11-joint:privilege \
    bash lightdm/run.sh /abs/debian13-build LOCK_JOINT_MIXED /tmp/fic-stage11-mixed.log
```

Для `VNC_HOTP` соберите также `mfa_managed_vnc_peer_tests` с
`FIC_MFA_VNC_TESTS=ON`. Probe запускается только в одноразовом госте.
Он проверяет proof штатного процесса Xtigervnc для двух разрешённых
identity, отсутствие proof с чужим UID, для процесса probe и для
зарегистрированной identity вне `PlainUsers`. Реальный клиент
подтверждает отказ при drift и вход после восстановления authority.
Для отдельного прогона TigerVNC без SSH используйте сборку с
`FIC_MFA_SSH_TESTS=OFF`.
