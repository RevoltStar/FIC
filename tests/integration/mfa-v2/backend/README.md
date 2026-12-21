# Нативная проверка backend MFA v2

Стенд запускает одноразовую Debian 13 KVM без сетевой карты. Штатные
базовые DEB `fic` и `fic-dick` создают настоящий package state,
PolicyRegistry и runtime. Только внутри гостя runner заменяет
`/opt/fic/bin/fic` собранным daemon и добавляет opt-in PAM worker.
Проверки идут через `/run/fic/fic.sock`. Это приёмка backend; состав
и жизненный цикл будущих DEB MFA v2 проверяются отдельно.

Для daemon используется `BUILD_TESTING=OFF`,
`FIC_TARGET_PLATFORM=debian-13` и `FIC_MFA_V2_BACKEND=ON`. Во второй
сборке с тестами нужны `FIC_MFA_V2_BACKEND=ON` и опции
`FIC_MFA_{SYSTEM,SSH,DM,UNLOCK,VNC}_TESTS=ON`. Соберите
`pam_fic_factor` и `pam_fic_ssh_stage_v2`.

Подготовьте образ на основе `localhost/fic-stage9-guest:mixed-complete`
с зависимостями базовых пакетов и дополнительными `liboath0t64` и
`libfido2-1`. По умолчанию runner ожидает образ
`localhost/fic-stage112-backend:debian13`.

```sh
FIC_MFA_BACKEND_TMPDIR=/path/to/lab \
    bash tests/integration/mfa-v2/backend/run.sh \
    build-stage112-backend build-stage112-runtime /path/to/baseline-debs /tmp/fic-system.log
FIC_MFA_BACKEND_TMPDIR=/path/to/lab FIC_MFA_BACKEND_SSH=1 \
    bash tests/integration/mfa-v2/backend/run.sh \
    build-stage112-backend build-stage112-runtime /path/to/baseline-debs /tmp/fic-ssh.log
```

Отказ записи проверяется read-only bind файла журнала в госте с
последующей повторной активацией. Две регистрации подтверждают создание
отдельных UID lock-файлов в штатном runtime. Скрипт проверяет сохранение
владельцев MFA и независимой политики в общем журнале, отказ непривилегированному
клиенту, Grant lifecycle, restart, reboot и DISABLE. Коды, seed и
Enrollment Grant token в гостевой лог не выводятся.

С `FIC_MFA_BACKEND_CLIENTS=1` runner также берёт обычные
`fic-cli` и `fic-gui` из backend build. В образе гостя дополнительно
нужны Qt 6 Widgets/Concurrent, offscreen plugin, libqrencode и zbar-tools.
Этот сценарий выполняет нативную OTP-регистрацию через приватный терминал
со штатным daemon, декодирует оба QR, проверяет отмену и запускает smoke
обычного GUI. Чтобы открыть панель штатного окна на X11 и сохранить
снимки RU/EN без активного provisioning, дополнительно задайте
`FIC_MFA_BACKEND_GUI_ARTIFACTS=/path/to/results`. Этот прогон требует
`xvfb-run`, `xdotool`, `xwd`, `dbus-run-session` и Python AT-SPI в госте,
а также `debugfs` на хосте для выгрузки файлов XWD после выключения VM.
