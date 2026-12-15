# Нативный Debian 13 login для System MFA v2

Используйте одноразовый Debian 13 amd64 builder с cmake, зависимостями FIC,
liboath-dev, libfido2-dev, busybox-static, linux-image-amd64, usbip, cpio,
kmod и Python 3. Стенд использует реальное Debian-ядро, PAM-модули и
util-linux login. QEMU TCG не требует KVM. VM запускается без сетевого
адаптера, с отдельным диском ext4 и двумя приватными serial-каналами.
Пакеты FIC на хост не устанавливаются.

В Debian 13 builder из корня исходников выполните:

```sh
cmake -S . -B build-system -DFIC_TARGET_PLATFORM=debian-13 -DFIC_MFA_SYSTEM_TESTS=ON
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

Можно выбрать один сценарий позиционным аргументом `otp`, `dual` или
`legacy`. Скрипт хранит секреты испытаний в памяти. На время каждого
сценария создаётся отдельный диск. Для TOTP он используется повторно
после штатной перезагрузки. Скрипт не меняет PAM на хосте и не включает
сетевой доступ. Root-управление остаётся доступным через отдельный
serial RPC, пока пользовательский login занимает ttyS1.

Гостевой скрипт устанавливает исходные Debian PAM-файлы и тестовые
учётные записи. ENABLE и DISABLE вызываются через административный IPC.
Изменение исходного login и возврат его байтов выполняются System daemon
под MutationJournal. Положительная проверка требует запуска
непривилегированного shell после успешного PAM session и сверяет UID и
loginuid. Вывод pamtester в этом стенде не используется.
