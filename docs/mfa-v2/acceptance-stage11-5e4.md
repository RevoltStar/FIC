# Приёмка MFA v2 на Debian 13 — этап 11.5E.4

Итоговая комплексная нативная приёмка на штатных DEB. Этап разделён на
11.5E.4A (коммит `147728c6`) и 11.5E.4B (продолжение). Предыдущий принятый
этап — 11.5E.3D (`b20fbc5c`, база `24b8a4d5`). Проверяемая ревизия
production-кода — `b20fbc5c9e8f04cae843512b381e71d6eaa1dae4`
(`fix(mfa): address stage 11.5E stability follow-up`), `main == origin/main`;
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
* Полные серийные журналы гостя сохранены на хосте в `/tmp/acc4/*.log`.
  Ниже указано только имя файла журнала; в каждом журнале есть строки
  `DEB ... PASS` и итоговый `FIC_STAGE114_RC=0`.

Обозначения конфигураций ОС: **A** — минимальная Debian 13 без SSH и DM;
**B** — Debian 13 Server с OpenSSH; **C** — Debian 13 XFCE + LightDM;
**D** — Debian 13 KDE Plasma + SDDM (X11/Wayland); **E** — Debian 13 GNOME +
GDM (Wayland/Xorg); **F** — Debian 13 с LDAP/SSSD; **G** — Debian 13 с XRDP
и управляемым TigerVNC. Пакетный стенд объединяет **B+C**.

## Матрица результатов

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
| ACC-21 | B+C | HOTP | sudo / su (новый вход) | MFA-аутентификация нового вызова `sudo -k id` и `su -c id`: верный и неверный HOTP | `DEB sudo accepted HOTP PASS`, `DEB sudo refused wrong HOTP PASS`, `DEB su accepted HOTP PASS`, `DEB su refused wrong HOTP PASS` | PASS | `pkg-extra-priv.log` |
| ACC-22 | B+C | — | polkit | MFA-аутентификация polkit (`pkexec`, штатный текстовый агент) | пакетный fixture polkit не проверяет; экспериментальный стенд `system/privilege.py --polkit` не запускался | NOT TESTED | — |

### Администрирование MFA

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-23 | B+C | HOTP/TOTP | CLI | регистрация через `fic-cli`, terminal QR | `DEB installed CLI OTP registration and terminal QR decode PASS` (HOTP и TOTP) | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-24 | B+C | HOTP/TOTP | GUI (панель) | штатный `fic-gui` открывает панель MFA v2; bundled и system Qt | `DEB installed GUI opened the MFA v2 panel PASS`, `DEB bundled Qt GUI smoke PASS`, `DEB system Qt GUI smoke PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-24b | B+C | — | GUI (регистрация) | фактическая регистрация фактора через GUI | `gui_probe.py` выполняет только открытие панели и смену профиля; регистрация GUI не проверялась | NOT TESTED | — |
| ACC-25 | B+C | TOTP | административный IPC | регистрация через административный API | `DEB administrative TOTP registration PASS` | PASS | `pkg-totp-keyring.log` |
| ACC-26 | B+C | HOTP | self-enrollment | SSH self-enrollment по паролю и Ed25519 в OFF и PASSIVE; отказ ACTIVE сохраняет Grant и receipt; недоступное решение Incident сохраняет Grant | `DEB self-enrollment OFF password and Ed25519 PASS`, `DEB self-enrollment PASSIVE password and Ed25519 PASS`, `DEB ACTIVE denial before reconciliation preserved enrollment grant PASS`, `DEB unavailable incident decision preserved enrollment grant PASS`, `DEB incident self-enrollment admission PASS` | PASS | `pkg-enrollment.log` |
| ACC-27 | B+C | HOTP | Enrollment Grant | истечение срока Grant (300 с) сохраняет запись | `DEB expired enrollment grant preserved PASS` | PASS | `pkg-enrollment.log` |
| ACC-28 | B+C | HOTP | отзыв и профиль | отзыв регистрации и смена глобального профиля через CLI и GUI с повторной регистрацией | `DEB CLI and GUI profile retirement with re-enrollment PASS` | PASS | `pkg-profile.log` |
| ACC-29 | B+C | HOTP/TOTP | replay protection | отказ replay уже использованного кода и неверного фактора в XFCE, SSH и TTY | `DEB XFCE replay denied PASS`, `DEB SSH password with wrong OTP refused PASS`, `DEB wrong factor refused by real TTY PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-29b | B+C | HOTP | rate limiting | лимит 3 попытки / 60 с: три попытки исчерпывают окно, свежий верный код в окне отклоняется, после окна — принимается | `DEB rate limit accepted three charged HOTP attempts PASS`, `DEB rate limit refused fresh HOTP within interval PASS`, `DEB rate limit accepted fresh HOTP after interval PASS` | PASS | `pkg-extra-hotp.log` |
| ACC-30 | B+C | HOTP/TOTP | RU/EN сообщения | отказ неподдерживаемой SSH-директивы с сообщениями CLI RU/EN и диагностикой journal | `DEB unsupported sshd directive refused with RU/EN and journal diagnostics PASS` | PASS | `pkg-hotp.log`, `pkg-totp-fix1.log` |
| ACC-31 | B+C | HOTP | секреты в диагностике и аудите | отсутствие seed и пароля в файлах `/opt/fic/log/**` (audit, daemon, lock log) | `DEB audit and daemon logs contain no seed or password PASS` (сканировались hex-seed и пароль; короткие OTP-коды не сканировались) | PASS | `pkg-extra-hotp.log` |

### Прочие конфигурации ОС, провайдеры и маршруты

| ID | Конфигурация ОС | Провайдер | Маршрут | Проверяемое поведение | Фактический результат | Статус | Журнал |
|---|---|---|---|---|---|---|---|
| ACC-40 | A | — | TTY без SSH и DM | MFA на минимальной Debian 13 | DEB-ориентированного fixture для конфигурации без SSH и DM нет; `system/*` использует экспериментальную сборку и в этом сеансе не запускался | NOT TESTED | — |
| ACC-41 | D | TOTP/HOTP/FIDO | SDDM, KDE unlock (X11 и Wayland) | вход SDDM и разблокировка KDE, включая `libpam-fprintd` | пакетный fixture покрывает только LightDM/XFCE; прежние нативные результаты 11.5E.2 относятся к ревизии `cfe80127` до изменения activator в `b20fbc5c` и не переиспользуются как приёмка текущих DEB | NOT TESTED | — |
| ACC-42 | E | TOTP/HOTP/FIDO | GDM, GNOME unlock (Wayland и Xorg) | вход GDM и разблокировка GNOME | только экспериментальный стенд `system/lightdm/run.sh` (`FIC_MFA_DM_TESTS`, `FIC_MFA_UNLOCK_TESTS`); в этом сеансе не запускался | NOT TESTED | — |
| ACC-43 | F | TOTP/HOTP | LDAP/SSSD (mixed) | локальные пользователи через FIC MFA, доменные через `pam_sss`, недоступность LDAP/SSSD | только экспериментальные стенды `system/sssd_login.py`, `system/ssh-mixed/run.sh`; в этом сеансе не запускались | NOT TESTED | — |
| ACC-44 | G | HOTP/TOTP | XRDP | вход через XRDP | только экспериментальный стенд (`XRDP_HOTP`, `system/lightdm/run.sh`); в этом сеансе не запускался | NOT TESTED | — |
| ACC-45 | G | HOTP/TOTP | управляемый TigerVNC | вход через TLSPlain TigerVNC | только экспериментальный стенд (`VNC_HOTP`, `LOCK_JOINT_VNC`); в этом сеансе не запускался | NOT TESTED | — |
| ACC-46 | B+C | FIDO (CTAP1/U2F, CTAP2) | все маршруты | вход виртуальными ключами и штатный отказ на неподдерживающих маршрутах | виртуальный эмулятор требует сборки `virtual-fido` и экспериментального стенда `fido/`; в этом сеансе не запускался | NOT TESTED | — |
| ACC-47 | B+C | — | faillock (managed стратегии) | взаимодействие MFA с `preauth_required`/`preauth_requisite` | только экспериментальные стенды `system/faillock.py` (HOTP); сочетание managed-faillock и TOTP не запускалось и ранее | NOT TESTED | — |
| ACC-48 | B+C | HOTP/TOTP | Password Quality | отказ слабого пароля, смена пароля с GNOME Keyring при MFA, изменение числового параметра Password Quality и release | `DEB rejected weak generated password before passwd PASS`, `DEB passwd with GNOME Keyring and active MFA PASS`, `DEB quality option and release PASS` | PASS | `pkg-totp-fix1.log`, `pkg-related-totp-fix1.log` |
| ACC-48b | B+C | — | Password History | история паролей вместе с MFA | пакетный fixture не содержит сценария Password History; отдельный стенд не запускался | NOT TESTED | — |
| ACC-49 | B+C | — | DAC | пересечение MFA с DAC-политиками | пакетный fixture проверяет только рекомендованные метаданные политик; отдельные DAC-сценарии не запускались | NOT TESTED | — |
| ACC-50 | B+C | — | Grace двух графических сеансов одного UID | изоляция Grace двух сеансов одного UID | тикет этапа 11: локальный сценарий `GDM_SAME_UID_HOTP` не создал второй greeter, QEMU остановлен по таймауту 510 с; в этом сеансе не повторялся | NOT TESTED | `docs/mfa-v2/production-stage11.md` |
| ACC-51 | B+C | FIDO (физический) | аппаратный ключ | физическая приёмка A6 | физического оборудования нет; оставлены инструкции для ручной приёмки | NOT TESTED | — |
| ACC-52 | B+C | TOTP | мобильное приложение | ручное сканирование QR (A7) | физического устройства нет; оставлены инструкции для ручной приёмки | NOT TESTED | — |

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

## Известные эксплуатационные ограничения

* `build_kind=development`, `build_commit=unknown` в build-info: скрипт сборки
  вызван без `FIC_BUILD_COMMIT`, как и на предыдущих этапах; ревизия
  подтверждается чистым деревом и повторной сборкой из `b20fbc5c`.
* Пакетный стенд использует Xorg dummy (1024×768) и штатные LightDM/XFCE;
  SDDM/KDE, GDM/GNOME, XRDP и TigerVNC он не покрывает.
* Полный серийный журнал гостя находится в `/tmp/acc4/*.log` (tmpfs хоста)
  и удаляется при перезагрузке хоста.

## Физические проверки (ожидают администратора)

* **A6 — аппаратный FIDO2/U2F ключ.** В изолированной VM на штатных DEB
  перевести профиль в `FIDO` (в состоянии Released), зарегистрировать ключ
  через `fic-cli mfa create <user>` (касание + подтверждающее касание) и
  проверить вход с ключом на поддерживаемых маршрутах (TTY, SSH), отказ без
  ключа и после отключения ключа, а также парольный вход после DISABLE.
  Виртуальный эмулятор из `tests/integration/mfa-v2/fido/` и эмуляция USB/IP
  не являются физической приёмкой и отмечаются отдельно как ACC-46.
* **A7 — мобильное TOTP-приложение (QR).** Зарегистрировать TOTP через
  `fic-cli mfa create <user>` (и отдельно `fic-cli mfa replace <user>`),
  отсканировать показанный QR штатным мобильным приложением (TOTP, SHA1,
  6 цифр, период 30 с), подтвердить текущим кодом и проверить вход с
  мобильным кодом на TTY и SSH, а также отказ неверного кода.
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

## Итог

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

### Оставшиеся NOT TESTED: блокеры и выполненные попытки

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
