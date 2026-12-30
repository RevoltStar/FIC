# Приёмка MFA v2 на Debian 13 — этап 11.5E.4

Итоговая комплексная нативная приёмка на штатных DEB. Отчёт охватывает
первичные прогоны (`147728c6`, `d8056084`) и пакетное продолжение. Предыдущий принятый
этап — 11.5E.3D (`b20fbc5c`, база `24b8a4d5`). Проверяемая ревизия
production-кода — `b20fbc5c9e8f04cae843512b381e71d6eaa1dae4`
(`fix(mfa): address stage 11.5E stability follow-up`);
после неё production-код не изменялся.

## Артефакты проверяемой ревизии

* DEB собраны один раз для ревизии:
  `packaging/deb/build-fic-debian13-deb-docker.sh 1.0.2-alpha`
  (образ `fic-deb-builder:debian13`), версия пакетов `1.0.2~alpha`,
  `build_kind=development`. `build_commit=unknown`: скрипт вызван без
  `FIC_BUILD_COMMIT`, как и на предыдущих этапах; принадлежность ревизии
  подтверждается чистым деревом на `b20fbc5c` и повторной сборкой из него.
* `python3 tests/integration/mfa-v2/packages/manifest.py` — PASS: 7 пакетов,
  запрещённых артефактов нет, права `pam_fic_unlock_v2.so` 0644 и
  `fic-unlock-mfa-v2` 4755 подтверждены, provenance QtConcurrent и зависимости
  DEB проверены.
* `fic-cli --build-info`: `product_version=1.0.2-alpha`,
  `ipc_api_version=1`, `config_schema_version=1`, `device_db_schema_version=2`.

| Пакет | SHA256 |
|---|---|
| `fic_1.0.2~alpha_debian13_amd64.deb` | `d8b4dc240dcd1564494a94ed0b4a41c2e47d25e2b1590c0f388413591a2baaf8` |
| `fic-cli_1.0.2~alpha_debian13_amd64.deb` | `b2c8677bfb99e7c6962a11af505338aac29702208ab6a3beed758f4735cf62f7` |
| `fic-dick_1.0.2~alpha_debian13_amd64.deb` | `3083b5b2577daa91f11466cdd9610e1a23397f9306138c8ae988858f4e7e01e1` |
| `fic-gui_1.0.2~alpha_debian13_amd64.deb` | `4d1846b436f8d1936080add292615d9e1d9b570d6c276c5133ca06cba51ecb41` |
| `fic-gui-system-qt_1.0.2~alpha_debian13_amd64.deb` | `339ac8093e4216cb31935e41df38bfe143c468ae8ee69196f4c0a4043b0472ff` |
| `fic-prelogin_1.0.2~alpha_debian13_amd64.deb` | `048a611542a7b94c27dad41ed04f297cc6e068782e1ab52e501ff4d57e74d2f0` |
| `fic-session-agent_1.0.2~alpha_debian13_amd64.deb` | `3058eab406c67c14ddbd1483f50d97f65b8fb4d2d60c0f86baa0d59225322928` |

## Стенд и методика

* Нативная пакетная приёмка `tests/integration/mfa-v2/packages/run.sh`:
  одноразовая Debian 13 VM (KVM, `-smp 2 -m 1792`, без сети), образ
  `localhost/fic-stage115e1-keyring:ready-dictionary` (чистая Debian 13 с
  `libnss-systemd` (files systemd), `libpam-wtmpdb`, GNOME Keyring, словарём
  CrackLib, Xorg dummy + LightDM + XFCE, OpenSSH, bundled и system Qt).
  Штатные DEB ставятся `apt-get` из локального репозитория; исходные файлы
  пакетов не изменяются.
* Режимы runner: TOTP (по умолчанию), HOTP (`FIC_MFA_PACKAGE_OTP=HOTP`),
  `FIC_MFA_PACKAGE_KEYRING_CHECK=1`, `FIC_MFA_PACKAGE_RELATED=1`,
  `FIC_MFA_PACKAGE_PROFILE=1`, `FIC_MFA_PACKAGE_ENROLLMENT=1`,
  `FIC_MFA_PACKAGE_SSH_RACE=1`. Каждый прогон — отдельная VM и отдельный
  временный диск; reboot выполняется штатно внутри прогона.
* Полные журналы гостя сохранены в `/var/tmp/fic-115e4-logs/`.
  Успех требует итогового `FIC_STAGE114_RC=0` или `FIC_STAGE10_LIGHTDM_RC=0`
  и маркера конкретного сценария.

Обозначения конфигураций ОС: **A** — минимальная Debian 13 без SSH и DM;
**B** — Debian 13 Server с OpenSSH; **C** — Debian 13 XFCE + LightDM;
**D** — Debian 13 KDE Plasma + SDDM (X11/Wayland); **E** — Debian 13 GNOME +
GDM (Wayland/Xorg); **F** — Debian 13 с LDAP/SSSD; **G** — Debian 13 с XRDP
и управляемым TigerVNC. Пакетный стенд объединяет **B+C**.

## Матрица результатов

**PASS** — ожидаемый результат подтверждён нативно. **FAIL** — выполненная
проверка дала неожиданный результат. **NOT TESTED** — проверка не дошла
до целевого сценария. **N/A** — сценарий неприменим к выбранной
конфигурации. Ожидаемые отказы аутентификации входят в PASS.

### Жизненный цикл и провайдеры (штатные DEB, стенд B+C)

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-01 | B+C | HOTP | lifecycle | INSTALL→ENROLL→ENABLE→APPLY→RESTART→REBOOT→DISABLE: desired/lifecycle, System/SSH ownership, generation, регистрации, receipts, восстановление PAM/TTY/SSH | `FIC_STAGE114_RC=0`, 39 проверок PASS: reboot, restart daemon, DISABLE, возврат password-only TTY и key-only SSH | PASS | `pkg-hotp.log` |
| ACC-02 | B+C | TOTP | lifecycle | то же для TOTP | после исправления дефекта fixture FX-01: `FIC_STAGE114_RC=0`, 45 проверок PASS; до исправления два прогона FAIL на LightDM/XFCE после reboot | PASS | `pkg-totp-fix1.log`; FAIL до правки: `pkg-totp.log`, `pkg-totp-rerun.log` |
| ACC-03 | B+C | TOTP | администрирование + lifecycle | регистрация через административный API, раздельные `enable_policy`/`apply_policy`, GNOME Keyring, restart, reboot, DISABLE | `FIC_STAGE114_RC=0`, 34 проверки PASS | PASS | `pkg-totp-keyring.log` |
| ACC-04 | B+C | TOTP | совместимость политик | рекомендации, autologin, недоверенный `sshd_config`, DM/PAM release, Password Quality, повторный apply, reboot, DISABLE | `FIC_STAGE114_RC=0`, 37 проверок PASS | PASS | `pkg-related-totp-fix1.log` |
| ACC-05 | B+C | HOTP | совместимость политик | то же для HOTP + SSH Port/scalar apply и release, `ssh_use_pam`, MFA reapply с обычным SSH owner | `FIC_STAGE114_RC=0`, 42 проверки PASS | PASS | `pkg-related-hotp.log` |
| ACC-06 | B+C | HOTP | смена профиля | CLI и GUI отмена и подтверждение отзыва при смене профиля, повторная регистрация | `FIC_STAGE114_RC=0`, 6 проверок PASS | PASS | `pkg-profile.log` |
| ACC-07 | B+C | HOTP | self-enrollment / Incident | self-enrollment SSH password и Ed25519 в OFF и PASSIVE, истечение Enrollment Grant, Incident Access Gate (ACTIVE), обычный MFA-вход после регистрации | `FIC_STAGE114_RC=0`, 15 проверок PASS | PASS | `pkg-enrollment.log` |
| ACC-08 | B+C | HOTP | SSH race | ENABLE при открытой SSH-аутентификации, повтор с той же generation, RELEASE при открытом соединении | `FIC_STAGE114_RC=0`, 9 проверок PASS | PASS | `pkg-hotp-race.log` |

### Маршруты аутентификации

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-10 | B+C | HOTP | TTY (`/usr/bin/login`, serial tty) | вход с паролем и HOTP, отказ неверного фактора, wtmpdb-запись, DISABLE | `DEB real MFA TTY session PASS`, `DEB wrong factor refused by real TTY PASS`, `DEB wtmpdb login PASS ttyS1` | PASS | `pkg-hotp.log` |
| ACC-11 | B+C | TOTP | TTY | то же для TOTP | `DEB real MFA TTY session PASS`, `DEB wrong factor refused by real TTY PASS` | PASS | `pkg-totp-fix1.log` |
| ACC-12 | B | HOTP | SSH password | вход с паролем и HOTP, отказ неверного OTP, учёт wtmpdb (PTY) | `DEB SSH password + HOTP PASS`, `DEB SSH password with wrong OTP refused PASS` | PASS | `pkg-hotp.log` |
| ACC-13 | B | HOTP | SSH publickey (Ed25519) | вход с ключом и HOTP, учёт wtmpdb | `DEB SSH Ed25519 + HOTP PASS`, `DEB wtmpdb MFA Ed25519 PTY PASS` | PASS | `pkg-hotp.log` |
| ACC-14 | B | TOTP | SSH password | вход с паролем и TOTP (PTY и без PTY), отказ неверного OTP, отказ ключа без OTP | `DEB SSH password + TOTP PASS`, `DEB fresh key without OTP rejected PASS`, `DEB wtmpdb MFA password no PTY PASS` | PASS | `pkg-totp-fix1.log` |
| ACC-15 | B | TOTP | SSH publickey (Ed25519) | вход с ключом и TOTP (PTY и без PTY) | `DEB SSH Ed25519 + TOTP PASS`, `DEB wtmpdb MFA Ed25519 no PTY PASS` | PASS | `pkg-totp-fix1.log` |
| ACC-16 | C | HOTP | LightDM | вход через штатный LightDM с паролем и HOTP, в том числе после reboot | `DEB LightDM MFA session PASS`, `DEB wtmpdb lightdm PASS tty7` | PASS | `pkg-hotp.log` |
| ACC-17 | C | TOTP | LightDM | то же для TOTP (после исправления FX-01) | `DEB LightDM MFA session PASS` | PASS | `pkg-totp-fix1.log` |
| ACC-18 | C | HOTP | XFCE unlock | блокировка, FULL unlock исходного сеанса privileged helper, отказ replay/неверного пароля/неверного OTP, Grace PASSWORD только после FULL | `DEB installed privileged helper unlocked the original XFCE session PASS`, `DEB XFCE replay denied PASS`, `DEB XFCE wrong password denied PASS`, `DEB XFCE wrong OTP denied PASS`, `DEB Grace PASSWORD only after FULL on pre-existing XFCE session PASS` | PASS | `pkg-hotp.log` |
| ACC-19 | C | TOTP | XFCE unlock | то же для TOTP | те же проверки PASS | PASS | `pkg-totp-fix1.log` |
| ACC-20 | B+C | HOTP/TOTP | sudo / su (сохранение) | сохранение работающих `sudo`/`su` команд и начатой до ENABLE `su`-аутентификации | `DEB running sudo and su commands preserved after ENABLE PASS`, `DEB ENABLE with pre-existing su authentication PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-21 | B+C | HOTP | sudo / su | Новый вызов и переход между разными UID | Реальный sudo ушёл под UID 0, su под UID целевого пользователя. Неверный HOTP отклонён. DISABLE прошёл. | PASS | `retry-priv.log` |
| ACC-22 | B+C | HOTP | polkit | Штатный текстовый агент pkexec | Успешный запуск команды под UID 0 при действующей MFA | PASS | `native-polkit.log` |

### Администрирование MFA

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-23 | B+C | HOTP/TOTP | CLI | регистрация через `fic-cli`, terminal QR | `DEB installed CLI OTP registration and terminal QR decode PASS` (HOTP и TOTP) | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-24 | B+C | HOTP/TOTP | GUI (панель) | штатный `fic-gui` открывает панель MFA v2; bundled и system Qt | `DEB installed GUI opened the MFA v2 panel PASS`, `DEB bundled Qt GUI smoke PASS`, `DEB system Qt GUI smoke PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-24b | B+C | HOTP | GUI | Регистрация и подтверждение фактора | Штатный GUI создал подтверждённую запись. Следующий HOTP открыл реальный TTY. | PASS | `final-gui.log` |
| ACC-25 | B+C | TOTP | административный IPC | регистрация через административный API | `DEB administrative TOTP registration PASS` | PASS | `pkg-totp-keyring.log` |
| ACC-26 | B+C | HOTP | self-enrollment | Штатный вход SSH по паролю и Ed25519 в OFF, PASSIVE и ACTIVE. Отказы admission сохраняют Grant. | Подтверждены положительный ACTIVE, положительные OFF/PASSIVE, отказ до reconciliation в ACTIVE и отказ при недоступном решении Incident. | PASS | `pkg-enrollment.log`, `accepted-active-first.log` |
| ACC-27 | B+C | HOTP | Enrollment Grant | истечение срока Grant (300 с) сохраняет запись | `DEB expired enrollment grant preserved PASS` | PASS | `pkg-enrollment.log` |
| ACC-28 | B+C | HOTP | отзыв и профиль | отзыв регистрации и смена глобального профиля через CLI и GUI с повторной регистрацией | `DEB CLI and GUI profile retirement with re-enrollment PASS` | PASS | `pkg-profile.log` |
| ACC-29 | B+C | HOTP/TOTP | replay protection | отказ replay уже использованного кода и неверного фактора в XFCE, SSH и TTY | `DEB XFCE replay denied PASS`, `DEB SSH password with wrong OTP refused PASS`, `DEB wrong factor refused by real TTY PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-29b | B+C | HOTP | rate limiting | Три попытки за 60 с | Свежий HOTP отклонён внутри окна, затем принят после его окончания. | PASS | `accepted-1.log` |
| ACC-30 | B+C | HOTP/TOTP | RU/EN сообщения | отказ неподдерживаемой SSH-директивы с сообщениями CLI RU/EN и диагностикой journal | `DEB unsupported sshd directive refused with RU/EN and journal diagnostics PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-31 | B+C | HOTP | диагностика и аудит | Проверка семплов секрета в файлах и журнале fic.service | Пароль, hex-seed и Base32-seed отсутствуют. | PASS | `accepted-1.log` |

### Прочие конфигурации ОС, провайдеры и маршруты

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-40 | A | HOTP | TTY без SSH и DM | MFA на минимальной Debian 13 | Установка, ENABLE, настоящий TTY, restart с прежней generation, DISABLE и парольный TTY | PASS | `native-minimal.log` |
| ACC-41 | D | HOTP | SDDM, KDE unlock на X11 и Wayland | Вход, реальный unlock, штатный `libpam-fprintd`, восстановление PAM | Оба сеанса открыты через SDDM. Парольный unlock после DISABLE прошёл. В Wayland проверены неверный пароль и HOTP, FULL/PASSWORD и cleanup Grace. Fingerprint override блокировал маршрут при сохранении пакета. | PASS | `final-LOCK_KDE_HOTP.log`, `final-LOCK_KDE_WAYLAND_GRACE.log` |
| ACC-42 | E | HOTP | GDM, GNOME unlock (Wayland и Xorg) | Вход GDM, FULL и Grace, DISABLE | Реальные Wayland и X11 сеансы, разблокировка, Grace и освобождение PAM подтверждены. | PASS | `deb-GDM_HOTP.log`, `deb-GDM_XORG_HOTP.log` |
| ACC-43 | F | HOTP | Mixed LDAP/SSSD через XRDP | Доменный пароль и локальный HOTP, отдельные отказы LDAP и SSSD | На поддерживаемом NSS доменный сеанс открыт. При остановке LDAP и затем SSSD доменный вход отклонён, локальный HOTP прошёл. DISABLE восстановил PAM. | PASS | `verified-XRDP_MIXED_SSSD.log` |
| ACC-43a | F | HOTP | Mixed LDAP/SSSD через SSH | Пароль, Ed25519, недоступность LDAP и SSSD, generation и DISABLE | Локальные входы с HOTP прошли во всех состояниях. Доменный пароль работает при доступном LDAP, ключ также работает с прогретым кэшем при остановке LDAP. При остановке SSSD оба доменных маршрута отклонены. | PASS | `verified-mixed-ssh.log` |
| ACC-44 | G | HOTP | XRDP | Вход и reconnect с реальным FreeRDP | MFA-сеанс, reconnect, DISABLE и парольный вход | PASS | `deb-XRDP_HOTP.log` |
| ACC-45 | G | HOTP | Управляемый TigerVNC | Штатный TLSPlain-клиент | Отдельный и тот же UID, отказы при drift и replay, вход после DISABLE | PASS | `deb-VNC_HOTP.log` |
| ACC-46 | C | CTAP1/U2F и CTAP2/FIDO2 | Виртуальный ключ, XFCE unlock | Регистрация, FULL, отсутствие ключа и release | Оба эмулятора прошли регистрацию и реальный unlock. После отключения ключа вход отклонён, после DISABLE доступен парольный unlock. | PASS | `deb-LOCK_U2F.log`, `retry-LOCK_FIDO.log` |
| ACC-46a | B+C | CTAP1/U2F | TTY | Настоящий сеанс, отключение ключа и DISABLE | Сеанс с зарегистрированным эмулятором открыт. Вход без ключа отклонён. После DISABLE восстановлен парольный TTY. | PASS | `retry-TTY_U2F.log` |
| ACC-46b | B+C | CTAP2/FIDO2 | TTY | Настоящий сеанс, отключение ключа и DISABLE | Сеанс с зарегистрированным эмулятором открыт. Вход без ключа отклонён. После DISABLE восстановлен парольный TTY. | PASS | `retry-TTY_FIDO.log` |
| ACC-46c | B | CTAP2/FIDO2 | Локальный SSH | Отказ при глобальном FIDO и восстановление штатных входов | С подключённым зарегистрированным ключом локальные пароль и Ed25519 отклонены. После DISABLE оба входа прошли. | PASS | `retry-TTY_FIDO.log` |
| ACC-46d | G | CTAP2/FIDO2 | Локальный XRDP | Отказ при глобальном FIDO и DISABLE | Настоящий FreeRDP получил отказ, после DISABLE открыл парольный сеанс. | PASS | `verified-XRDP_FIDO.log` |
| ACC-46e | G | CTAP2/FIDO2 | Управляемый TigerVNC | Отказ локального входа при FIDO и DISABLE | TLSPlain отклонил зарегистрированного владельца. После DISABLE этот же пользователь прошёл парольную аутентификацию. | PASS | `verified-VNC_FIDO.log` |
| ACC-47 | B+C | HOTP | faillock | Managed `preauth_required` и `preauth_requisite` | В обеих стратегиях `pam_faillock` увеличил tally, достигло блокировки, после сброса допустило верный HOTP и очистило tally. | PASS | `retry-lockout-required.log`, `retry-lockout-requisite.log` |
| ACC-48 | B+C | HOTP/TOTP | Password Quality | отказ слабого пароля, смена пароля с GNOME Keyring при MFA, изменение числового параметра Password Quality и release | `DEB rejected weak generated password before passwd PASS`, `DEB passwd with GNOME Keyring and active MFA PASS`, `DEB quality option and release PASS` | PASS | `pkg-totp-fix1.log`, `pkg-related-totp-fix1.log` |
| ACC-48b | B+C | HOTP | Password History | История паролей вместе с MFA | Новый пароль принял `passwd`, возврат к предыдущему отклонён, реальный TTY с новым паролем и HOTP прошёл. | PASS | `retry-history.log` |
| ACC-49 | B+C | HOTP | DAC | Восстановление штатных метаданных и совместная работа | DAC восстановил режим `/etc/passwd` без изменения содержимого. При действующем DAC открыт TTY с HOTP. | PASS | `retry-dac.log` |
| ACC-50 | B+C | HOTP | Grace двух графических сеансов одного UID | Изоляция trust между GNOME и XFCE | FULL и PASSWORD в GNOME сохранили trust XFCE. Logout XFCE удалил только trust этого сеанса. | PASS | `deb-GDM_SAME_UID_HOTP.log` |
| ACC-51 | B+C | FIDO (физический) | аппаратный ключ | физическая приёмка A6 | физического оборудования нет; оставлены инструкции для ручной приёмки | NOT TESTED | — |
| ACC-52 | B+C | HOTP/TOTP | мобильное приложение | ручное сканирование QR (A7) | физического устройства нет; оставлены инструкции для ручной приёмки | NOT TESTED | — |

## Подтверждённые дефекты

### FX-01 — дефект тестового fixture (исправлен в этом этапе)

Проявление: `pkg-totp.log`, `pkg-totp-rerun.log`, `pkg-related-totp.log` — после
reboot `DEB XFCE unlock failed: LightDM did not create an XFCE user session`,
итог `FIC_STAGE114_RC=1` (в одном прогоне — 47.3 с ожидания при таймауте 45 с).

Причина: в reboot-фазе `login_tty(... fresh(seed, ...))` для TOTP занимает
ближайший временной шаг, а `unlock_xfce()` ожидал только
`time.time() % 30 < 3` и мог выбрать для LightDM тот же уже израсходованный шаг.
Production корректно отклоняет повтор кода (replay protection), поэтому сессия
не создавалась. Ровно та же логика выбора шага в locker уже учитывает
`last_step` и отказов не даёт.

Классификация: дефект тестового fixture, не production-код.

Исправление (минимальное, только тестовая инфраструктура):
`tests/integration/mfa-v2/packages/guest.py` — `fresh()` запоминает
израсходованный шаг в `TOTP_STEP`, `unlock_xfce()` ждёт
`int(time.time()) // 30 > TOTP_STEP` (таймаут 62 с).

Повтор после исправления: `pkg-totp-fix1.log`, `pkg-related-totp-fix1.log` —
`FIC_STAGE114_RC=0`; от TTY PASS до LightDM MFA session 32.4 с и 32.2 с
(в успешном прогоне 11.5E.3D — 34.4 с).

### Production-дефекты

В проверенных сценариях production-дефектов не подтверждено.

## Ограничения первичных прогонов

* `build_kind=development`, `build_commit=unknown` в build-info: скрипт сборки
  вызван без `FIC_BUILD_COMMIT`, как и на предыдущих этапах; ревизия
  подтверждается чистым деревом и повторной сборкой из `b20fbc5c`.
* Пакетный стенд использует Xorg dummy (1024×768) и штатные LightDM/XFCE;
  SDDM/KDE, GDM/GNOME, XRDP и TigerVNC он не покрывает.

## Физические проверки (ожидают администратора)

* **A6 — аппаратный FIDO2/U2F ключ.** На штатных DEB в изолированной
  VM выбрать профиль FIDO в состоянии Released и зарегистрировать ключ
  через `fic-cli mfa create <user>` с подтверждающим касанием. Включить
  MFA и открыть настоящий локальный сеанс TTY с ключом. Отключить
  устройство и подтвердить отказ TTY. При глобальном FIDO локальные
  SSH-входы по паролю и Ed25519 должны отклоняться даже при подключённом
  зарегистрированном ключе. Штатный DISABLE возвращает обычный вход
  через TTY и SSH. Повторить для аппаратных CTAP1/U2F и CTAP2/FIDO2
  при наличии устройств.
* **A7 — мобильные HOTP и TOTP.** Для каждого провайдера выбрать
  поддерживающее его мобильное приложение и соответствующий глобальный
  профиль в состоянии Released. Зарегистрировать пользователя через
  `fic-cli mfa create <user>`, отсканировать QR и подтвердить кодом
  приложения. Для TOTP использовать параметры профиля (например, SHA1,
  6 цифр, 30 с). Для HOTP использовать начальный счётчик из QR и
  увеличивать его один раз на каждую очередную транзакцию. Проверить
  вход на TTY и SSH с кодом мобильного клиента, отказ неверного кода и
  повторного использования принятого кода. Для проверки `replace`
  отсканировать новый QR, подтвердить регистрацию и войти с новым
  кодом. Для TOTP дождаться нового интервала перед повторным входом.
* Физические проверки не заменяются виртуальными устройствами; до их
  выполнения статус A6 и A7 остаётся NOT TESTED.

## Результаты сборки и регрессионных тестов

* Сборка DEB ревизии `b20fbc5c`: успешно, 7 пакетов; `manifest.py` — PASS.
* Целевые CTest и нативные проверки cleanup в этом сеансе не перезапускались:
  рабочий каталог `build-stage11-check` датирован 21.12 и не соответствует
  ревизии. На том же содержимом (этап 11.5E.3D) прошли
  `verified_config_service_tests` и `ssh_verified_activation_tests` (2/2,
  `/tmp/fic-115e3d/ctest.log`) и 14 нативных проверок cleanup
  (`/tmp/fic-115e3d/cleanup-native.log`).
* `git diff --check` — без замечаний.

## Повторное использование доказательств 11.5E.3D

Журналы `/tmp/fic-115e3d/` (`lock-totp.log`, `cleanup-native.log`, `ctest.log`,
`package-totp-final.log`) получены на рабочем дереве, зафиксированном затем
в коммите `b20fbc5c`. Они не заменяют приёмку текущих DEB, но согласуются с
ней: `LOCK_TOTP` (XFCE TOTP unlock, отказы, Grace, пароль после release) и
полный пакетный TOTP согласуются с `pkg-totp-fix1.log`.

## Журналы

Все журналы — в `/tmp/acc4/` на хосте (полные серийные журналы гостя):

| Файл | Результат |
|---|---|
| `deb-build.log` | сборка 7 DEB ревизии `b20fbc5c` |
| `debs.sha256` | контрольные суммы DEB |
| `pkg-hotp.log` | PASS (`FIC_STAGE114_RC=0`) |
| `pkg-totp-fix1.log` | PASS после FX-01 |
| `pkg-totp-keyring.log` | PASS |
| `pkg-related-totp-fix1.log` | PASS после FX-01 |
| `pkg-related-hotp.log` | PASS |
| `pkg-profile.log` | PASS |
| `pkg-enrollment.log` | PASS |
| `pkg-hotp-race.log` | PASS |
| `pkg-totp.log`, `pkg-totp-rerun.log`, `pkg-related-totp.log` | FAIL до FX-01 (сохранены как доказательство дефекта fixture) |

## Итог первичных прогонов 11.5E.4A

На штатных DEB ревизии `b20fbc5c` на стенде B+C (Debian 13 с OpenSSH,
LightDM/Xorg dummy/XFCE, TTY, `libnss-systemd` files systemd, `libpam-wtmpdb`,
GNOME Keyring) подтверждены: жизненный цикл MFA (INSTALL→ENROLL→ENABLE→APPLY→
RESTART→REBOOT→DISABLE и повторный вход после DISABLE), маршруты TTY, SSH
password, SSH publickey, LightDM и XFCE unlock для TOTP и HOTP, отказы при
неверных данных и replay, администрирование через CLI, GUI и административный
IPC, self-enrollment и Enrollment Grant, смена профиля, совместимость с
рекомендованными политиками, SSH-политиками, Password Quality и Incident
Response. Подтверждённых production-дефектов нет; исправлен один дефект
тестового fixture (FX-01).

Не покрыты текущей нативной приёмкой (NOT TESTED): конфигурации A, D, E, F, G
(минимальная без SSH/DM, KDE/SDDM, GNOME/GDM, LDAP/SSSD, XRDP/TigerVNC),
новый вход `sudo`/`su` с MFA, polkit, faillock, FIDO (CTAP1/CTAP2), изоляция
Grace двух сеансов одного UID, отсутствие секретов в диагностике, физические
A6/A7. По этим пунктам полная готовность к эксплуатации не подтверждена.

## Продолжение приёмки 11.5E.4B

Ревизия production-кода та же (`b20fbc5c`). DEB переиспользованы: проверка
`sha256sum -c` подтвердила совпадение всех семи пакетов, пересборка не
выполнялась. Полные журналы скопированы в постоянный каталог
`/var/tmp/fic-115e4-logs/` (включая пакеты и `debs.sha256`).

### Изменения тестового fixture (только тесты, production-код не менялся)

* `tests/integration/mfa-v2/packages/run.sh`: новый режим
  `FIC_MFA_PACKAGE_EXTRA=1|priv` (только HOTP, взаимоисключён с другими
  режимами); значение передаётся в гостя как asset `extra`.
* `tests/integration/mfa-v2/packages/guest.py`: при `EXTRA=1` профиль
  получает `--limit 3` и выполняется `check_extra()`; при `EXTRA=priv` —
  `check_privilege()`. Для остальных режимов поведение не изменено.
* Регрессия: `bash -n run.sh`, `python3 -m py_compile guest.py`, повторный
  прогон существующего режима `FIC_MFA_PACKAGE_PROFILE=1` на изменённом
  fixture — `FIC_STAGE114_RC=0` (`pkg-regress-profile.log`).

### Новые и уточнённые строки матрицы

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-21 | B+C | HOTP | sudo / su (новый вход) | `sudo -k id` и `su -c id` с HOTP: верный код принимается, неверный отклоняется | `DEB sudo accepted HOTP PASS`, `DEB sudo refused wrong HOTP PASS`, `DEB su accepted HOTP PASS`, `DEB su refused wrong HOTP PASS` | PASS | `pkg-extra-priv.log` |
| ACC-29b | B+C | HOTP | rate limiting | лимит 3 попытки за 60 с: три попытки исчерпывают окно, свежий верный код в окне отклоняется, после окна — принимается | `DEB rate limit accepted three charged HOTP attempts PASS`, `DEB rate limit refused fresh HOTP within interval PASS`, `DEB rate limit accepted fresh HOTP after interval PASS` | PASS | `pkg-extra-hotp.log` |
| ACC-31 | B+C | HOTP | секреты в диагностике | hex-seed и пароль отсутствуют в файлах `/opt/fic/log/**` (audit, daemon, lock log) | `DEB audit and daemon logs contain no seed or password PASS` | PASS | `pkg-extra-hotp.log` |
| ACC-53 | B+C | HOTP | повторный ENABLE после DISABLE | после DISABLE регистрация сохраняется, повторный ENABLE возвращает Applied и вход по HOTP | `DEB repeated ENABLE after DISABLE kept registration PASS` | PASS | `pkg-extra-hotp.log` |
| ACC-24b | B+C | — | GUI (регистрация) | фактическая регистрация фактора через GUI | `gui_probe.py` проверяет только открытие панели и смену профиля; регистрация через GUI не проверялась | NOT TESTED | — |
| ACC-48b | B+C | — | Password History | история паролей вместе с MFA | в пакетном fixture нет сценария Password History | NOT TESTED | — |

Строки ACC-20 и ACC-48 разделены: ACC-20 (сохранение работающих `sudo`/`su`
и начатой `su`-аутентификации) — PASS, новый вход ACC-21 — PASS;
ACC-48 (Password Quality) — PASS, история ACC-48b — NOT TESTED.

### Ограничения на момент завершения 11.5E.4B

* **ACC-40 (A, без SSH и DM).** Пакетный образ содержит OpenSSH и
  LightDM/XFCE; пакетный `guest.py` требует SSH и LightDM для остальных
  проверок. Отдельного DEB-сценария для минимальной конфигурации нет;
  experimental `system/vm.py`, `system/enrollment.py` устанавливают
  тестовый daemon/PAM из CMake-сборки.
* **ACC-41 (D, KDE/SDDM X11 и Wayland, `libpam-fprintd`), ACC-42
  (E, GNOME/GDM), ACC-43 (F, LDAP/SSSD), ACC-44 (G, XRDP), ACC-45
  (G, TigerVNC), ACC-46 (FIDO CTAP1/CTAP2), ACC-47 (faillock).**
  Эти маршруты покрываются только экспериментальными стендами
  `tests/integration/mfa-v2/system/*` и `system/lightdm/run.sh`. Они
  устанавливают в гостя тестовые двоичные файлы из opt-in CMake-сборки
  (`mfa_system_daemon`, `pam_fic_factor.so`, `fic-unlock-mfa-v2`,
  `pam_fic_ssh_stage_v2.so`) и работают через тестовый административный
  shim `/usr/local/sbin/fic-stage10-admin`. Штатный DEB-daemon имеет другой
  lifecycle/socket/config layout (`/run/fic/fic.sock`, `/opt/fic/...`,
  `fic.service`), поэтому для проверки штатных пакетов требуется переписать
  установочные шаги runner'а и административные вызовы guest-fixture на
  production `fic.service`/`fic-cli`. В 11.5E.4B выполнено только
  исследование такой адаптации (`system/lightdm/run.sh:40-44`,
  `system/README.md`); сама адаптация не реализована.
* **ACC-22 (polkit).** Образ `localhost/fic-stage115e1-keyring:ready-dictionary`
  не содержит `polkitd` и `pkexec` (проверено `which pkexec` и `dpkg -l`).
  Добавление пакетов требует пересборки образа с сетевым apt.
* **ACC-49 (DAC).** Пакетный fixture проверяет `DAC:mode_and_owner_profiles`
  только как рекомендованную зависимость (ACC-04/05); отдельного
  DAC-сценария нет.
* **ACC-46 (FIDO).** Виртуальные CTAP1/U2F и CTAP2 требуют сборки
  `virtual-fido` (Go) и стенда `tests/integration/mfa-v2/fido/`; в 11.5E.4B
  не запускались.
* **ACC-50 (Grace двух графических сеансов одного UID).** Ранее выполненная
  нативная попытка (`GDM_SAME_UID_HOTP`, этап 11) не создала второй greeter и
  остановлена по таймауту 510 с (см. `production-stage11.md`). Повтор в
  11.5E.4B не выполнялся: он требует той же экспериментальной сборки и
  стенда, ограничение сохраняется.
* **ACC-51/52.** Физические A6/A7 — NOT TESTED до предоставления
  оборудования; инструкции уточнены в разделе «Физические проверки».

### Итог 11.5E.4B

Дополнительно к 11.5E.4A подтверждены: новый `sudo`/`su` с HOTP (ACC-21),
rate limiting отдельно от replay (ACC-29b), отсутствие seed и пароля в
audit/daemon-журналах (ACC-31), повторный ENABLE после DISABLE с сохранённой
регистрацией (ACC-53). Подтверждённых production-дефектов по-прежнему нет.
Не покрыты нативной приёмкой на штатных DEB конфигурации A/D/E/F/G и
связанные маршруты (KDE/SDDM, GDM, SSSD, XRDP, TigerVNC), polkit, faillock,
FIDO, DAC-сценарии, регистрация через GUI, Password History, Grace двух
сеансов и физические A6/A7; полная готовность MFA по этим маршрутам не
подтверждена.

## Продолжение после d8056084

Контрольные суммы всех семи DEB сверены с
`/var/tmp/fic-115e4-logs/debs.sha256`. Журналы этой серии сохраняются
в `/var/tmp/fic-115e4-logs/`, включая неуспешные попытки.

Режим `FIC_STAGE10_DEBS` существующего графического runner устанавливает
пакеты из локального APT-репозитория и запускает нативные сценарии через
`fic.service` и production IPC. При пакетном прогоне тестовые daemon,
PAM workers и C2 writer отсутствуют. Исходные образы этапа 10 с
установленными, но не настроенными NSS-провайдерами SSSD оказались
непригодны для files-only сценариев. Для повторов состав гостевых
пакетов сформирован операциями APT. Для mixed сценария LDAP/SSSD
настраивается штатным тестовым провиженингом.

| Проверка | Статус | Фактический результат | Журнал |
|---|---|---|---|
| ACC-40 | PASS | Debian 13 без SSH и DM. Штатный install, регистрация, ENABLE, настоящий TTY, restart с сохранением generation, DISABLE и парольный TTY. | `native-minimal.log` |
| ACC-26, положительный ACTIVE | PASS | SSH self-enrollment по паролю и Ed25519 дал подтверждённые регистрации и реальные сеансы. После DISABLE Incident Access Gate сохранил ACTIVE. | `accepted-active-first.log` |
| ACC-29b и ACC-53 | PASS | Новый код отвергнут внутри окна и принят после окна. Повторный ENABLE сохранил регистрацию. Ветвь EXTRA вернула 0 без reboot-маркера. | `accepted-1.log` |
| ACC-31 | PASS | В файлах журналов FIC и journal unit `fic.service` отсутствуют проверенные пароль и seed в hex и Base32. | `accepted-1.log` |
| ACC-22 | PASS | Штатный текстовый агент `pkexec` принял HOTP и выполнил команду с UID 0. | `native-polkit.log` |
| ACC-21 | PASS | `sudo -k` и переход `su` между разными UID приняли верные HOTP и отвергли неверные. После очистки ресурсов сессий DISABLE завершился успешно. | `retry-priv.log` |
| ACC-42, Wayland | PASS | Реальный GDM вошёл в GNOME, locker проверил HOTP и Grace. После restart/replay создан новый сеанс. DISABLE восстановил предшественник. | `deb-GDM_HOTP.log` |
| ACC-44 | PASS | FreeRDP открыл пользовательский сеанс и повторно подключился с MFA. После DISABLE прошёл парольный вход. | `deb-XRDP_HOTP.log` |
| ACC-46, CTAP1/U2F | PASS | Виртуальный ключ зарегистрирован через production IPC. Подтверждены XFCE unlock, отказ при отключении устройства и парольная разблокировка после DISABLE. | `deb-LOCK_U2F.log` |
| ACC-46, CTAP2/FIDO2 | PASS | Отдельный виртуальный CTAP2 прошёл регистрацию, XFCE unlock, отказ после отключения и возврат парольной разблокировки после DISABLE. | `retry-LOCK_FIDO.log` |
| ACC-42, Xorg | PASS | `loginctl` подтвердил `Type=x11`. GDM HOTP, FULL unlock, Grace и DISABLE прошли. | `deb-GDM_XORG_HOTP.log` |
| ACC-45 | PASS | Нативный TLSPlain-клиент прошёл для своего и другого UID. Отклонены drift, повтор HOTP и зарегистрированная identity вне PlainUsers. После DISABLE прошёл парольный вход. | `deb-VNC_HOTP.log` |
| ACC-48b | PASS | Подтверждены смена пароля, отказ возврата к уже использованному паролю и настоящий TTY с новым паролем и HOTP. | `retry-history.log` |
| ACC-49 | PASS | Штатный DAC восстановил метаданные `/etc/passwd`. С действующим DAC прошли ENABLE, TTY с HOTP и освобождение обеих политик. | `retry-dac.log` |
| ACC-50 | PASS | GNOME/GDM и XFCE/LightDM создали два графических сеанса одного UID. FULL в одном обновил только его trust. После logout сохранились второй сеанс и его trust. | `deb-GDM_SAME_UID_HOTP.log` |
| ACC-24b | PASS | Реальные регистрация и подтверждение HOTP в штатном GUI, проверка durable записи и новый TTY с HOTP. | `final-gui.log` |
| ACC-47 | PASS | Настоящие TTY-транзакции с обеими managed-стратегиями, достижение порога, сброс и вход с HOTP. | `retry-lockout-required.log`, `retry-lockout-requisite.log` |
| ACC-41 | PASS | SDDM и Plasma X11/Wayland, реальный HOTP unlock, Wayland Grace, отказ альтернативного fingerprint при установленном пакете и восстановление PAM. | `final-LOCK_KDE_HOTP.log`, `final-LOCK_KDE_WAYLAND_GRACE.log` |

В ранних запусках `priv` отдельные ENABLE и DISABLE завершались
ошибкой. Fixture теперь перед переходом ждёт выхода SSH workers
и освобождения logind mount обоих тестовых пользователей.

Дополнительная попытка получить второй сеанс того же UID через SDDM
остановилась на завершении первого greeter-сеанса в logind
(`deb-SDDM_SAME_UID.log`). Для ACC-50 использован нативный результат
с GNOME/GDM и XFCE/LightDM.

Для воспроизведения укажите каталог проверенных пакетов через
`FIC_STAGE10_DEBS`, при необходимости каталог штатных зависимостей
через `FIC_MFA_PACKAGE_DEPENDENCY_DEBS`, образ через
`FIC_LIGHTDM_GUEST_IMAGE` и DM через `FIC_GRAPHICAL_MANAGER`.
Запускайте `system/lightdm/run.sh . СЦЕНАРИЙ ЖУРНАЛ`. Имя сценария,
выбранный образ и полные выводы гостя относятся к конкретному
пакетному запуску.

### Mixed LDAP/SSSD и граница поддерживаемого профиля

На исходном mixed-образе APT оставил `shadow: files sss`. LDAP с TLS
работал, SSSD разрешил квалифицированное имя в UID 160001. ENABLE
воспроизводимо завершался отказом `SshMfaPolicy stage=mixed-identity
code=MfaMixed` до публикации MFA. Проверка loaded ConfDB подтвердила
доступность responder и корректность проверенных настроек LDAP
(`mixed-confdb.log`). Причина отказа в этом варианте — наличие `sss`
в shadow, которую combined System/SSH отвергает согласно
[контракту mixed SSH](ssh-mfa-stage9.md#минимальный-debian-13-sssd-профиль).

Для поддерживаемого случая тестовый provisioning явно выбрал отдельный
профиль `passwd: files sss`, `shadow: files` в одноразовой VM. Парольный
PAM-маршрут по-прежнему использовал SSSD, а состояние штатного `pwquality` сохранялось.
Штатные пакеты применили MFA. FreeRDP отклонил неверный пароль доменного
пользователя и открыл настоящий сеанс с правильным паролем
(`final-XRDP_MIXED.log`). При остановленном LDAP доменный пароль
отклонён, а локальный HOTP открыл XFCE через XRDP
(`final-XRDP_MIXED_OUTAGE.log`). При остановке `sssd.service` и его
активных socket units тест подтвердил отказ подключения к PAM и NSS
responder. Доменный вход отклонён, локальный HOTP открыл новый сеанс.
После запуска SSSD DISABLE восстановил предшественник и прошёл
парольный вход (`verified-XRDP_MIXED_SSSD.log`).

В ранних прогонах этого сценария fixture прерывался при исчезновении
объекта logind между `list-sessions` и `show-session`, а затем принимал
сохранившийся файл сокета SSSD за работающий responder. Итоговый прогон
ждёт исчезновения точного ID сеанса и проверяет результат подключения.

Отрицательный профиль `shadow: files sss`
сохранён в результатах отдельно. Настройки пользовательской машины и
production-код не изменялись.

### Регрессии тестовой инфраструктуры

* `bash -n` для обоих изменённых runner и `python3 -m py_compile`
  для изменённых Python fixtures — PASS.
* Девять сочетаний EXTRA с диагностическим helper вернули код 2
  до запуска VM — PASS.
* `path_layout_static_checks` и `pam_packaging_static_checks` выполнены
  напрямую их Python entry points — PASS. Старое дерево
  `build-stage11-check` использует контейнерный путь `/src` и не смогло
  создать `LastTest.log` при вызове через CTest.
* Повторная сверка SHA256 семи DEB и `git diff --check` — PASS.

### Результат до follow-up 7734c40d

44 строки программной матрицы имеют статус PASS. Физические A6/A7
остаются NOT TESTED. Дополнительные неуспешные попытки и границы
поддерживаемых профилей указаны рядом с соответствующими сценариями.

## Воспроизведение подготовки гостевых образов

Из корня FIC сверить сохранённый комплект. Образы ниже содержат
зависимости Debian. Код FIC устанавливает гостевой runner из этого
комплекта.

```bash
lab=/var/tmp/fic-115e4-logs
(cd "$lab/debs" && sha256sum -c ../debs.sha256)

# Воспроизвести пакетный образ B+C и его офлайн-кэш из Containerfile.
p=tests/integration/mfa-v2/packages
podman build -t localhost/fic-stage114:clean -f "$p/Containerfile" .
podman build --build-arg CLEAN_IMAGE=localhost/fic-stage114:clean \
    -v "$lab/debs:/packages:ro" -t localhost/fic-115e4:package-ready \
    -f "$p/Containerfile.dependencies" .
container=$(podman create --pull=never --network=none localhost/fic-115e4:package-ready true)
deps=$(mktemp -d)
podman cp "$container:/var/cache/apt/archives/." "$deps"
podman rm "$container"
export FIC_MFA_PACKAGE_DEPENDENCY_DEBS="$deps"
```

Для исторических базовых образов таблица ниже воспроизводит именно
добавленные слои. Сохранённые базовые теги проверяются через `podman image
exists`. Стандартные цели `fido`, `gdm`, `xrdp`, `tigervnc`,
`kde-locker` и `kde-wayland` в
[Containerfile](../../tests/integration/mfa-v2/system/lightdm/Containerfile)
собирают соответствующие базовые окружения из `STAGE9_GUI_BASE` и
`STAGE9_FIDO_KERNEL`. Например, для `xrdp` и `tigervnc`:

```bash
cf=tests/integration/mfa-v2/system/lightdm/Containerfile
podman build --target xrdp -t localhost/fic-stage10-xrdp:debian13 -f "$cf" .
podman build --target tigervnc -t localhost/fic-stage10-tigervnc:debian13 -f "$cf" .
```

Команды для образов, на которых работали пакетные runners:

```bash
layer() {
    local tag=$1 base=$2 command=$3
    printf 'FROM %s\nRUN %s\n' "$base" "$command" |
        podman build --pull=never -f - -t "localhost/fic-115e4:$tag" /tmp
}
files='apt-get purge -y libnss-sss libpam-sss'
layer lightdm-files localhost/fic-115e3b:stage10-session "$files"
layer gdm-files localhost/fic-stage10-gdm:xorg-dbus "$files"
layer xrdp-files localhost/fic-stage10-xrdp:debian13 "$files"
layer vnc-files localhost/fic-stage10-tigervnc:debian13 "$files"
layer kde-x11 localhost/fic-stage10-kde:full-unlock \
    "$files lightdm lightdm-gtk-greeter && apt-get update -qq && apt-get install -y --no-install-recommends sddm sddm-theme-debian-maui libpam-fprintd"
layer kde-wayland localhost/fic-stage10-kde:wayland "$files && dpkg-query -W libpam-fprintd"
for session in x11 wayland; do
    layer "kde-$session-pamtester" "localhost/fic-115e4:kde-$session" \
        'apt-get update -qq && apt-get install -y --no-install-recommends pamtester libpam-fprintd && rm -rf /var/lib/apt/lists/*'
done
layer minimal docker.io/library/debian:13 \
    'apt-get update && apt-get install -y --no-install-recommends linux-image-amd64 initramfs-tools systemd-sysv udev libnss-systemd libpam-systemd libpam-wtmpdb wtmpdb python3-pexpect cracklib-runtime wamerican && rm -rf /var/lib/apt/lists/*'
layer minimal-deps localhost/fic-115e4:minimal \
    'apt-get update -qq && apt-get install -y --no-install-recommends libfido2-1 libglib2.0-0t64 liboath0t64 libqrencode4 libqt6core6t64 libnotify-bin nftables libpam-pwquality'
layer polkit localhost/fic-stage115e1-keyring:ready-dictionary \
    'apt-get update -qq && apt-get install -y --no-install-recommends pkexec polkitd'
for route in xrdp vnc; do
    layer "$route-fido" "localhost/fic-115e4:$route-files" \
        'apt-get update && apt-get install -y --no-install-recommends usbip'
    cat <<EOF | podman build --pull=never -f - -t "localhost/fic-115e4:$route-fido-kernel" /tmp
FROM localhost/fic-stage10-lightdm:fido AS kernel
FROM localhost/fic-115e4:$route-fido
COPY --from=kernel /boot/ /boot/
COPY --from=kernel /usr/lib/modules/ /usr/lib/modules/
RUN find /boot -maxdepth 1 -type f -name '*-cloud-amd64' -delete
EOF
done
```

Для FIDO требуется ядро с `vhci_hcd`, `hid_generic` и `usbhid`.
Для mixed профиля берётся исходный `localhost/fic-stage10-xrdp:debian13`
с SSSD и LDAP. Гостевой provisioning задаёт `passwd: files sss`,
`shadow: files` и TLS. Образы files-only используют пакетный состав
files-only. PAM-проекции публикует штатный FIC. Совпадение версий
зависимостей при новой сборке определяется содержимым Debian APT.
Команды подготовки эмуляторов `dual` и `legacy` приведены в
[инструкции виртуального FIDO](../../tests/integration/mfa-v2/fido/README.md).

Запуск недостающих сценариев с готовыми образами, APT-кэшем и
собранными эмуляторами. `emulators` указывает на каталог с `dual` и
`legacy`. Перед повторами использовать отдельный файл журнала.

```bash
export FIC_STAGE10_DEBS="$lab/debs"
export FIC_LIGHTDM_ACCEL=kvm
run_route() {
    local manager=$1 image=$2 scenario=$3 emulator=${4:-}
    FIC_GRAPHICAL_MANAGER="$manager" FIC_LIGHTDM_GUEST_IMAGE="$image" \
        FIC_LIGHTDM_VIRTUAL_FIDO="$emulator" \
        bash tests/integration/mfa-v2/system/lightdm/run.sh . \
        "$scenario" "$lab/$scenario.log"
}
run_route xrdp localhost/fic-stage10-xrdp:debian13 XRDP_MIXED_SSH
run_route lightdm localhost/fic-115e4:lightdm-files TTY_FIDO "$emulators/dual"
run_route lightdm localhost/fic-115e4:lightdm-files TTY_U2F "$emulators/legacy"
run_route xrdp localhost/fic-115e4:xrdp-fido-kernel XRDP_FIDO "$emulators/dual"
run_route tigervnc localhost/fic-115e4:vnc-fido-kernel VNC_FIDO "$emulators/dual"
```

Сценарий `XRDP_MIXED_SSH` переиспользует образ и настройку authority
mixed XRDP. Проверку выполняет OpenSSH, сеанс RDP в этом сценарии
не открывается.

## Follow-up после 7734c40d

### Mixed SSH на штатных DEB

Проверены реальный OpenSSH и поддерживаемый профиль LDAP/SSSD с
`shadow: files`. Завершённые SSH-транзакции подтверждали имя и UID
удалённой команды. После остановки SSSD проверена недоступность
PAM и NSS responder. Локальные учётные данные и их регистрация
оставались прежними.

| Условие | Локальный пароль и Ed25519 | Доменный пароль | Доменный Ed25519 |
|---|---|---|---|
| LDAP и SSSD работают | Входы с HOTP | Вход без FIC OTP | Вход без FIC OTP |
| LDAP остановлен, identity cache прогрет | Входы с HOTP | Отказ | Вход без FIC OTP |
| SSSD остановлен | Входы с HOTP | Отказ | Отказ |

Повторное применение, оба отказа зависимости и запуск SSSD сохранили
activation generation. DISABLE вернул файлы PAM и конфигурацию SSH,
сохранил запись и receipt регистрации. После DISABLE локальные пароль
и Ed25519 открыли сеансы без HOTP. Основной журнал
`verified-mixed-ssh.log`. В ранней попытке `retry-mixed-ssh.log`
проверка сравнивала байты receipt до и после принятого HOTP.
В итоговом прогоне идентичность регистрации проверяется через
production IPC, а байты записи и receipt сравниваются на границе
DISABLE.

### Виртуальный FIDO на штатных DEB

В исходных TTY-прогонах PAM подтверждал фактор, но связанная пара
QEMU UART не успевала передать полный маркер при немедленном выходе
shell. Fixture теперь получает полный маркер с `Service=login`,
подтверждает его через терминал и ждёт завершения shell. При отказе
после отключения устройства маркер появляться не должен.

Для XRDP и TigerVNC облачное ядро использованных files-only образов
не предоставило нужный драйвер виртуального USB-устройства. Гости
FIDO используют то же штатное Debian-ядро с USB/IP, что и проверенный
гость LightDM. Установка FIC, его PAM-конфигурация и штатные проверки
при этом выполняются тем же пакетным runner.

### Итог follow-up

Все пять целевых пакетных прогонов завершились с кодом 0.
Синтаксис Bash и Python, отклонение трёх новых режимов без DEB,
`path_layout_static_checks`, `pam_packaging_static_checks` и
`git diff --check` прошли. Подтверждённых production-дефектов
в этих прогонах нет. Физические A6/A7 остаются NOT TESTED.
