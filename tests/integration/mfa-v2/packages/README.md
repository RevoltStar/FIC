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
