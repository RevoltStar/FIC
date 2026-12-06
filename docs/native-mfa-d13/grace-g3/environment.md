# Исходное состояние стенда G3

Проверено 6 декабря 2026 года. `debian13m2`, Debian 13.8, KVM,
`192.168.1.195`. SSH с существующим HostKeyAlias `192.168.1.196`
и StrictHostKeyChecking=yes, парольный вход и sudo прошли.
Lifecycle REMOVED, dpkg audit пустой, GDM активен, таймеров восстановления
FIC нет. Этот снимок снят до тестовых изменений. [Итог восстановления](evidence/g3-c/final-cleanup.json).

| Компонент | Наблюдение |
|---|---|
| GDM / GNOME | gdm3 48.0-2, gnome-shell 48.7-0+deb13u2. Greeter в logind Type=wayland, Service=gdm-launch-environment |
| SDDM / Plasma | sddm 0.21.0+git20250502.4fe234b-2, plasma-workspace 4:6.3.6-2. Записи Plasma X11 и Wayland присутствуют, пользовательские сессии ещё не запущены |
| LightDM / XFCE | xfce4-session 4.20.2-2 установлен, LightDM отсутствует |
| SSSD | Не установлен |
| GUI transport | /dev/dri/card0, /dev/uinput, ffmpeg, tesseract доступны. KMS сначала вернул No usable planes found, после Shift один кадр захвачен. Кадр не сохранялся |
| Сон | /sys/power/state сообщает freeze mem disk. Возврат из сна не проверялся |

SHA256 исследовательского архива совпадает с заданием
`2fb7a8d74409da7e74ea951f4c7444b47b1bbb0783a49669d8c397e074e03595`.
Для Wayland использована методика KMS-захвата из current_gui.py.

Доступ к Proxmox `192.168.1.200` подтверждён через SSH с уже известным
ключом. `qm` показывает VMID 101, `debian13m2`, running. MAC из
`qm config 101` совпал с MAC интерфейса ens18 в гостевой системе.
Гостевой `/sys/power/mem_sleep` показывает только `[s2idle]`. Фактические циклы сна и пробуждения подтверждены отдельно.
[Sleep evidence](evidence/g3-b/suspend-observed.json).

Исходно `CanNTP=no`, `NTP=no`, `NTPSynchronized=no`. RTC rtc0 и
`/usr/sbin/rtcwake` доступны. Стабильность окна при сдвигах календарного
времени и восстановление realtime подтверждены отдельно.
[Wall-clock evidence](evidence/g3-b/wall-clock.json).
