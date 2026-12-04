# Debian 13: privileged unlock gate

**Readiness verdict: PASS** для исследованных штатных password routes Debian 13:
KDE Plasma X11/Wayland, XFCE X11, GNOME/GDM Wayland/Xorg. Реальные GUI,
helper security и System/SSH local/SSSD regressions завершены. Публичная
регистрация `IDENTITY_ACCESS/PAM/mfa_required` остаётся закрытой до Grace B
и остальных readiness gates. Ограничения гарантии приведены ниже.

## Исследованные пакеты

Стенд: выделенная пользователем disposable Debian 13.4 VM, systemd/logind,
2 GiB RAM. Рабочая ОС разработчика не используется для PAM apply.
Исходники получены через `apt-get source` из trixie/trixie-security, вместе
с Debian patches; исследование не опирается на upstream master.

| Source / binary | Исследованная версия |
| --- | --- |
| kscreenlocker / libkscreenlocker6 | 6.3.5-1 |
| plasma-workspace | 4:6.3.6-2 |
| plasma-desktop-data (stock lockscreen QML) | 4:6.3.6-1 |
| kwin-x11, kwin-wayland | 4:6.3.6-1+deb13u1 |
| xfce4-screensaver | 4.18.4-1 |
| gdm3 | 48.0-2 |
| gnome-shell | 48.7-0+deb13u2 |
| gnome-session-xsession | 48.0-1+deb13u1 |
| google-authenticator / libpam-google-authenticator | 20191231-2.1 |
| pam / libpam-modules | 1.7.0-5 |
| systemd | 257.13-1~deb13u1 |

Authoritative Debian sources:
[kscreenlocker](https://sources.debian.org/src/kscreenlocker/6.3.5-1/),
[XFCE](https://sources.debian.org/src/xfce4-screensaver/4.18.4-1/),
[GDM](https://sources.debian.org/src/gdm3/48.0-2/),
[Google Authenticator](https://sources.debian.org/src/google-authenticator/20191231-2.1/),
[Linux-PAM](https://sources.debian.org/src/pam/1.7.0-5/).
Проверены `greeter/pamauthenticator.cpp`, Debian `pam.d/kde` и patches;
XFCE `gs-auth-pam.c`, `setuid.c`, `configure.ac`, `data/*.common-auth`;
GDM `gdm-session-worker.c`, `gdm-session-worker-job.c`, Debian PAM files/patches;
GNOME Shell `js/gdm/util.js`, `js/ui/unlockDialog.js`; Linux-PAM
`pam_start.c`, `unix_chkpwd.c`, `pam_faillock.c` и публичный `pam_appl.h`.
В kscreenlocker Debian patches не добавляют privileged PAM worker; XFCE не
поставляет Debian patch, превращающий PAM dialog в root authentication worker.

Upstream README kscreenlocker подтверждает auth-only contract;
[README.pam](https://invent.kde.org/plasma/kscreenlocker/-/blob/Plasma/6.3/README.pam).
Debian [bug 1107481](https://bugs.debian.org/1107481) также показывает значение
пакетного `kde` service и запрета root; он не доказывает FIC MFA E2E.
Документация logind описывает `LockedHint` как hint и отдельные административные
Lock/Unlock requests: [Debian login1](https://manpages.debian.org/trixie/systemd/org.freedesktop.login1.5.en.html).
Поэтому GUI gate проверяет также состояние штатного locker и кадры экрана.

## Authentication paths

UID 1001 ниже — отдельная fixture account, не административная учётная запись.

| Окружение | PAM process | UID/EUID, GID | Service | Conversation / account | Исходная проблема | Решение |
| --- | --- | --- | --- | --- | --- | --- |
| Plasma | `kscreenlocker_greet`, PAM worker thread | 1001/1001, 1001 | `kde` | ECHO_OFF/ECHO_ON, info/error, последовательные prompts; `pam_acct_mgmt()` не вызывается | `user=root` в Google module не может повысить filesystem UID | общий TOTP helper |
| XFCE | `xfce4-screensaver-dialog` | 1001/1001, 1001 | `xfce4-screensaver` | последовательные PAM prompts; account вызывается, его отказ игнорируется | тот же переход к root-private store невозможен | тот же TOTP helper |
| GNOME/GDM | root `gdm-session-worker [pam/gdm-password]` | 0/0, 0 при reauth; worker открытого сеанса имеет GID пользователя | `gdm-password` | полный D-Bus/PAM conversation; account вызывается, reauth игнорирует его отказ | baseline несовместимость не обнаружена | существующий GDM worker и Google module |

Все три password services достигают `common-auth`. KDE package service находится
в `/usr/lib/pam.d/kde`; XFCE service содержит auth include без собственного account
stack. KDE использует штатный `unix_chkpwd` для Primary; он не является helper для
Google TOTP. GDM запускает отдельный root worker и при первоначальном входе, и при
reauthentication; FIC не добавляет ему второй privileged hop.

У KDE PAM backend поддерживает последовательные prompts, но stock QML из
`plasma-desktop-data` удерживает Primary text и не показывает второй secret
prompt надёжно. Проверка с ручной очисткой поля позволила ввести OTP, но это не
поддерживаемый UX. Поэтому `kde` добавлен в существующий SingleInput selector:
одно поле принимает пароль с шестизначным OTP в конце. Module отделяет суффикс,
проверяет OTP через helper и передаёт только пароль в исходный PAM_AUTHTOK.
Primary, включая SSSD, вызывается один раз. XFCE/GDM сохраняют два запроса:
пароль, затем `Verification code`. SSH stages и порядок факторов не меняются.

Faillock нельзя доказывать через одно наличие account rule: KDE её не вызывает,
XFCE/GDM reauth не используют account verdict как запрет. Для unlock поддержаны
только отсутствие faillock либо доказанный auth preauth путь. `authsucc` для этих
routes отклоняется. Наличие/сброс tally в account phase отдельно фиксируется
native-проверками; новый helper не вызывает Primary или account management.

## Baseline до production изменений

База — `ca096ef9` (platform guard поверх исходного `47e8287e`). Изучена история
System topology/transaction, coordinator, analyzer и обоих existing PAM modules.
Предыдущего отчёта с доказанным native GUI unlock в tracked docs/history не найдено.

* XFCE X11: штатный SDDM login и password-only unlock при выключенной MFA — успех.
  Existing internal System MFA включена production backend через native driver.
  После корректного Primary экран остаётся заблокирован; журнал:
  `xfce4-screensaver(pam_google_authenticator): Failed to change user id`.
* Plasma X11: штатный login и unlock без MFA — успех. С active existing MFA
  `kde(pam_google_authenticator): Failed to change user id`; `LockedHint=yes`,
  настоящий locker остаётся на экране. Отказ происходит до успешного OTP proof.
* GNOME Wayland: initial GDM login и реальный unlock уже проходят с двумя
  последовательными факторами без bridge. До OTP `GetActive=true` и
  `LockedHint=yes`; после корректного OTP — `GetActive=false`, `LockedHint=no`.
  Root reauth worker завершает transaction. Сохранён кадр второго prompt.

Это эксперименты настоящих DE/DM, а не root `pamtester`. Начальная files-only
fixture восстановлена после того, как установка SSSD prerequisite автоматически
добавила `sss` в NSS/PAM. Stock SSSD profile нужен existing release verifier даже
для files-only случая; недостающий prerequisite не засчитан как MFA regression.

## Выбор архитектуры

| Вариант | Оценка |
| --- | --- |
| Штатный privileged worker | Выбран для GDM. У KDE/XFCE исследованных версий эквивалента для root-private TOTP нет. |
| Узкий helper | Выбран для KDE/XFCE: привилегирована только проверка TOTP собственной UID identity. Primary и SSSD credentials остаются в исходном PAM transaction. |
| Root broker / FIC daemon | Не нужен постоянный процесс. Existing admin socket — root/fic 0660; расширять административный API для locker неправильно. Session event socket принимает untrusted hints, не authentication proofs. |
| Полный privileged PAM login helper | Не требуется; повторный Primary осложняет SSSD credentials и может повторно учитывать неверный пароль. |
| ACL/user copies/file capabilities/DE forks | ACL/copies ослабляют store. Google `user=root` требует также изменения UID/GID; набор capabilities не даёт более узкого контракта, чем фиксированная операция helper. Изменять штатные DE packages не требуется. |

`pam_fic_access` остаётся account-only incident gate; SSH selector остаётся
OpenSSH-specific. Их обязанности не смешиваются с новой TOTP operation.
Переиспользуются `ProcessExecutor`, root-controlled directory/file readers,
существующий Google provider, формат регистраций и System transaction owner.

## Модель доверия и wire contract

* Пакет `fic` владеет `/usr/libexec/fic/fic-unlock-totp` (root:root, 04755),
  `pam_fic_unlock_totp.so` и fixed service в `/opt/fic/share/unlock-pam/` (0644).
  Public helper directory проходим обычному пользователю; `/opt/fic` остаётся
  приватным согласно существующей упаковке. Новых пользовательских групп нет.
* Module принимает **ноль options** либо ровно `forward_pass`. Root и services вне `kde`/
  `xfce4-screensaver` возвращают `PAM_IGNORE`, сохраняя прежний Google path.
  Non-root unlock требует равенства real/effective UID и точного совпадения
  `PAM_USER` с NSS canonical name этого UID. После проверки helper metadata
  запрашивается OTP и запускается existing `ProcessExecutor` с пустым environment.
* Helper принимает **ноль arguments** и ровно `6 ASCII digits + newline` через
  pipe stdin, затем EOF. Ни username, ни service, PID, session, path или пароль
  не передаются. Выход — только silent exit 0/1; timeout/сигнал/любой вывод не
  доказывает фактор. У helper нет командного executor или административного IPC.
* Helper самостоятельно получает real UID и canonical NSS name, запрещает UID 0,
  закрывает inherited FDs >=3, очищает environment/groups, запрещает dumps,
  восстанавливает SIGALRM/mask и ограничивает transaction десятью секундами.
  Effective root нужен для existing root-private TOTP store; real UID сохраняется.
* `pam_start_confdir()` использует только fixed service и package directory;
  точные bytes/metadata service проверяются перед вызовом. Ни `/etc/pam.d/other`,
  ни клиентский PAM service не могут заменить этот transaction. Service содержит
  только существующий Google module с прежними `user=root`, secret и `noskewadj`.
  Успех требует ровно одного реального OTP prompt и успешного `pam_end()`.
* Store остаётся root-owned 0700, регистрация root-owned 0600, regular single-link.
  Group регистрации не усиливается сверх existing core contract: mode 0600
  исключает групповой доступ.
  Existing TOTP-only format проверяется общим validator и в admission, и helper:
  32 BASE32 characters и `TOTP_AUTH`; нет HOTP, scratch или grace directives.
* Любой локальный процесс может проверить **только собственный** OTP. Это не
  отдельный login API: правильный Primary всё равно обязателен во внешнем PAM
  graph. Поэтому process/session attestation и отдельная root-служба не нужны.
* Root-private `/run/fic-unlock-totp/<uid>` сериализует попытки и сохраняет
  monotonic admission deadline до вызова PAM: не более одной проверки за три
  секунды, включая parallel/kill-and-restart попытки. Это не success cache,
  lockout strategy или journal owner; файлы содержат только deadline, без secrets.

В обоих common-auth profiles добавлена gate rule:

```text
[success=1 ignore=ignore default=die] pam_fic_unlock_totp.so
```

В Primary profile она имеет option `forward_pass`, в Additional — без options.
Success пропускает ровно следующую Google rule; IGNORE достигает её; любой отказ
заканчивает auth. Selector SingleInput перескакивает весь interactive block.
Analyzer различает Primary и оба mutually-exclusive TOTP paths; точные bodies,
controls, положение и единственность bridge в каждой ветви проверяются structurally. Нет двойного
OTP и нет password-only fallback при проблеме helper.

Google module внутри GDM читает seed до запроса OTP. Удаление файла после
появления prompt не отзывает seed из уже начатой транзакции. Negative test
удаляет регистрацию до нового reauth, а fault worker проверяет отдельным
убийством mandatory reauth worker. Это не кеш успешной MFA между попытками.

### Faillock и границы PAM transaction

KDE вызывает только auth, поэтому успешная разблокировка не сбрасывает tally
через account phase. Это подтверждено реальным счётчиком после успеха.
Stock `LockScreenUi.qml` после отказа запускает `graceLockTimer` (3000 ms) и
заново вызывает `startAuthenticating()`. Здесь это штатный UI retry timer,
не FIC Grace B и не освобождение от OTP.

В `preauth_required` preauth выполняется до password/combined prompt. Если транзакция
началась при tally=deny и ждёт ввода, административный `faillock --reset` не
отменяет её уже полученный required failure. Она должна завершиться отказом;
свежая транзакция после reset проходит с обоими факторами. Native тест отдельно
проверяет этот отказ без нового tally и последующий успех. У GDM
`AuthPrompt.reset()` также может сразу запустить новый verifier; Escape в
progress не гарантирует отмену без повтора. Его retry ждёт pending messages асинхронно: первый корректный ввод после reset
может завершать старую транзакцию либо уже новую. Тест фиксирует этот исход,
проверяет tally=0 и обязательно требует успешной следующей свежей транзакции. Для
`preauth_requisite` заблокированная транзакция заканчивается до prompt.

GDM fixture будит curtain клавишей Up: `unlockDialog.js` игнорирует Shift,
а Enter при уже открытом prompt может отправить пустой пароль. Fixture также
не отменяет существующий Primary prompt перед вводом: его отмена является
отдельным PAM conversation failure и может увеличить tally. XFCE закрывает pending dialog перед административным reset; KDE/GDM явно
завершают старую required-транзакцию и проверяют следующую.

## ENABLE / REAPPLY / DISABLE / lifecycle

Read-only preflight до journal mutation проверяет module/provider metadata и,
когда установлены supported lockers, trusted helper/fixed service. Полный verifier
проверяет auth graphs установленных `kde` и `xfce4-screensaver`; GDM сохраняет
existing route. Отсутствующее окружение не является ошибкой.

Один existing `PamSystemMfaTransaction` публикует profiles; нет третьего owner,
дополнительного backend или переписывания service files DE. Reapply проверяет
bytes, topology и resources без изменения регистраций. DISABLE обычным
`pam-auth-update` снимает profile, возвращая штатный authentication path.

Helper/module/service — статический package payload и остаются при DISABLE.
Existing uninstall release снимает System profile до удаления ELF. Existing
package PAM scanner запрещает оставшиеся active `pam_fic_*` references, включая
новый module. Fixed private service не включает FIC modules и не создаёт ещё
одного активного PAM hook. Новых service units, runtime retention или ordering нет.
Numeric admission files ephemeral; они не содержат policy/credential data.

CMake install и Debian staging проверяются реальным DEB archive. Debian builder
фиксирует umask 022: inherited developer umask 002 не должен создавать writable
package directories. Dependency closure учитывает helper ELF и Google provider;
DE/DM packages в Depends не добавляются. RPM target helper не собирает.

## Native результаты

Итог проверок 3–4 декабря 2026 года; точные версии — в
[VM manifest](evidence/vm-versions.txt). SKIP и fixture failure не считаются PASS.

| Проверка | Подтверждённый результат |
| --- | --- |
| Baseline KDE/XFCE | исходный отказ перехода к root-private store |
| Baseline GDM Wayland | два фактора проходят штатным root worker |
| KDE X11 | полная SingleInput GUI матрица PASS |
| XFCE X11 | полная GUI матрица PASS |
| KDE Wayland | полная SingleInput GUI матрица PASS; DPMS capture fixture исправлен |
| GNOME Wayland | полная GUI матрица PASS; оба фактора, negatives/retries, worker fault, DISABLE |
| GNOME Xorg | полная GUI матрица PASS; Type=x11 подтверждён logind |
| Helper security | 21 PASS, включая TOTP-only format, group metadata, identity, rate limit и fixed service tamper |
| Реальные DEB, local/preauth_required | PASS, включая partial ENABLE/DISABLE, SSH password/key + OTP, reapply и uninstall |
| Non-root SingleInput, local Primary | PASS: good/retry, wrong Primary tally=1, wrong OTP tally=0, один prompt |
| KDE Wayland faillock | обе preauth стратегии PASS; 13/12 сценариев, включая local account lock и reset |
| KDE Wayland none | 6 GUI smoke outcomes PASS |
| GNOME Wayland preauth_required | 13 outcomes PASS, exact tally, locked account, fresh reset recovery |
| XFCE X11 preauth_requisite | 12 outcomes PASS, exact tally, lockout, shadow lock/unlock, reset recovery |
| Реальные DEB, SSSD/preauth_requisite | PASS: LDAP online/outage, cache guard, SSH password/key + OTP, partial failures и uninstall |
| Non-root SingleInput, SSSD Primary | 4 PASS, canonical UID 160001: good/retry, wrong Primary tally=1, wrong OTP tally=0 |
| Host full build | PASS (`cmake --build build-check -j2`) |
| Final targeted CTest | 12/12 PASS, 0 SKIP, с `umask 022`, включая SSH/rollback |
| Расширенная CTest группа | 38 PASS, 1 SKIP root package hook, 1 FAIL mutation journal |

Минимальная faillock матрица использует общий проверенный PAM backend:
KDE Wayland — обе preauth стратегии, XFCE X11 — requisite, GDM Wayland —
required; отсутствие faillock отдельно проверяется во всех трёх DE.
Полные GUI матрицы KDE/GNOME выполнены для X11 и Wayland, чтобы подтвердить
реальный UI/conversation и состояние locker при обоих display protocols.
SSSD проверяется реальными LDAP/SSH и non-root PAM SingleInput probe;
доменный GUI-сеанс этим не подменяется и отдельно не заявляется.

Обезличенные package outcomes: [local/required](evidence/local-required/),
[SSSD/requisite](evidence/sssd-requisite/). SSSD outage дал
`PAM_AUTHINFO_UNAVAIL` без нового tally; локальный UNIX вход сохранился.
Реальный uninstall завершился REMOVED с rolled_back owners и сохранением config.
Финальная [host CTest](evidence/host-targeted-ctest.txt): 12/12 PASS.
`mutation_journal_tests` воспроизводит отказ `SSH MFA release predecessor differs
from journal provenance`. В неизменённом `MutationJournal.cpp` begin-release
обновляет `updatedAtEpoch`, а abort сравнивает serialized predecessor целиком;
переход через границу секунды может менять сравнение. Это отдельный риск
существующего release contract, не исправляемый скрытно в unlock patch.
Полная sandbox CTest: 249 tests, 10 FAIL, 17 SKIP; среди причин AF_UNIX
EPERM/root-only ограничения и SSH runtime fixture. Path-layout failure после
обновления path contract исправлен и targeted rerun прошёл. SKIP/FAIL
не выданы за PASS. Повтор полной CTest вне sandbox был отклонён auto-review.

## Воспроизведение GUI

Только на явно выделенной disposable Debian 13 VM со stock systemd/logind и
реальным графическим seat. Не запускать на рабочей ОС. Нужны установленные
целевые DE/DM, `libpam-google-authenticator`, `libpam-sss` (stock profile для
existing release verifier), `python3-pil`, `tesseract-ocr`, `ffmpeg`, `xdotool`,
доступный `/dev/uinput` и выбранная US keyboard layout; source/build paths
должны принадлежать тестовому стенду.
X11 и Wayland испытываются только там, где их штатно поддерживает окружение;
experimental XFCE Wayland не объявляется поддерживаемым screensaver route.

Собрать Debian 13 targets `fic`, `fic_system_mfa_core_driver`, helper и modules.
Сохранить console/recovery доступ. Harness создаёт отдельную account `ficunlock`,
а credentials хранит только в root0600 `/root/fic-unlock-fixture.json`.
Он отказывается перезаписывать существующую account/fixture. Setup сохраняет исходный NSS root0600, устанавливает files-only passwd/shadow
и снимает автоматически выбранный stock SSSD PAM profile. Это local GUI fixture;
реальный LDAP/SSSD испытывается отдельно. Setup отказывается работать поверх
установленного FIC package. Не применять поверх действующей инфраструктуры.

```sh
export FIC_UNLOCK_DISPOSABLE_VM=1
export FIC_UNLOCK_BUILD=/path/to/build
export FIC_UNLOCK_EVIDENCE=/path/to/sanitized-evidence
# Все команды ниже root внутри disposable VM.
python3 tests/integration/pam-mfa-d13/unlock_gui_fixture.py setup
python3 tests/integration/pam-mfa-d13/run_unlock_gui_vm.py kde-x11
python3 tests/integration/pam-mfa-d13/unlock_faillock_vm.py kde-x11 preauth_required
python3 tests/integration/pam-mfa-d13/unlock_faillock_vm.py kde-x11 preauth_requisite
```

Допустимые имена окружений: `kde-x11`, `kde-wayland`, `xfce`, `gnome-wayland`,
`gnome-x11`. Orchestrator устанавливает static payload, запускает stock DM,
проверяет реальный active session type и включает existing production backend.
GUI runner проверяет locker D-Bus state, реальные кадры и prompts до ввода;
результаты сохраняет по каждому сценарию. DISABLE проверяется password-only
разблокировкой. Helper matrix запускается отдельной командой `helper-tests`.
Завершение VM fixture: `unlock_gui_fixture.py neutral` освобождает доказанный
System owner и нейтрализует тестовые faillock slots; статический payload и
root-private fixture credentials остаются для воспроизведения. Перед каждым
вводом GUI harness проверяет владельца активного seat, а не только снимок
фонового X11 locker.
Не запускать privileged systemd containers одновременно с GUI: они могут
вмешиваться в устройства того же VM seat.

Использованный joint runtime image воспроизводится так (это regression fixture
с provider/compiler prerequisites, а не минимальный dependency-closure тест):

```sh
docker build -t fic-unlock-runtime:local \
  -f tests/integration/pam-mfa-d13/Dockerfile.unified \
  tests/integration/package-lifecycle
```

LDAP fixture ограничивает только свой `slapd` до 1024 descriptors: inherited
Docker NOFILE=1073741816 на данном стенде вызывал попытку выделить около 60GB
под connection table и startup failure. FIC/SSSD/SSH process limits не меняются.

Для package/SSH/SSSD regression использовать existing
[run-deb.sh](../../../tests/integration/package-lifecycle/run-deb.sh) и
[native guide](../../../tests/integration/pam-mfa-d13/README.md), реальные DEB и
`FIC_D13_MFA_PACKAGE_LIFECYCLE=unified`, `FIC_D13_SSH_CUTOVER_SCOPE=local|sssd`,
`FIC_MFA_FAILLOCK_STRATEGY=none|preauth_required|preauth_requisite`.
`unlock-forwarding.json` доказывает non-root PAM forwarding, а не GUI сеанс.

Credentials не экспортируются. Evidence содержит только outcomes, metadata и
кадры пустых/маскированных prompts. Production helper не получает credentials
через argv/environment/files.

## Границы гарантии

Проверяется штатная PAM authentication при unlock. Это не защита от root,
контроля пользователем собственных уже работающих процессов или компрометации
открытого сеанса. Административные logind/DM unlock mechanisms не заменяются.
Отдельный probe `unlock_gui_native.py DESKTOP --owner-unlock-probe` проверяет
реальный `loginctl unlock-session` от UID владельца уже существующего сеанса.
На реальном KDE Wayland запрос завершился exit 0 и снял блокировку без PAM.
Это реально доступная операция процессу, который уже выполняется под UID
владельца открытого сеанса (например, его ранее аутентифицированный SSH).
Физический доступ к закрытому экрану сам по себе не даёт исполнение под этим UID.
Устранение такого контроля собственного сеанса требует отдельной модели DE/logind
и не относится к TOTP bridge. [Observed result](evidence/kde-wayland/owner-logind-unlock.json). Fingerprint/smartcard services
не входят в доказанный password contract; конфигурации с такими альтернативами
не объявляются защищёнными этим этапом. Общий аудит DE, новые RDP/VNC routes и
policy settings не добавляются.

Privileged unlock gate закрыт только в указанном password contract. Это не
завершение всей общесистемной MFA: Grace B и remaining alternative-route gates
не реализованы, `mfa_required` остаётся незарегистрированной. Domain GUI E2E,
biometric/smartcard, RDP/VNC GUI и другие дистрибутивы этим отчётом не доказаны.
