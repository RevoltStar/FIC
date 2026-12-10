# Debian 13 system-wide MFA — PAM core

> Статус: **внутренний PAM core завершён и проверен на native Debian 13**.
> Пользовательская политика `IDENTITY_ACCESS/PAM/mfa_required` **временно не
> зарегистрирована** в production registry: G2-E завершён, полная G3 native
> acceptance и контроль альтернативных маршрутов остаются отдельными этапами. Privileged unlock gate для
> штатных password routes Debian 13 проверен; см. отчёт ниже.
> Активировать незавершённую MFA через штатный пользовательский интерфейс
> нельзя.

## Пользовательские политики

`mfa_required` и `mfa_unlock_grace_period` в этом этапе **не являются
доступными пользовательскими политиками**:

* `mfa_required` не регистрируется в `PolicyRegistry` (см.
  `fic/src/daemon/main_function.cpp`);
* `mfa_unlock_grace_period` (Grace B) не зарегистрирован: G1 принят; privileged unlock
  G2-B/G2-C использует одну полную PAM transaction, G2-D — штатный root DM handle; текущие acceptance и
  ограничения см. [`mfa-unlock-grace.md`](mfa-unlock-grace.md);
* внутренние компоненты (`PamSystemMfaTopology`, `PamSystemMfaTransaction`,
  backend) компилируются; `PamMfaCoordinator` объединяет их с SSH backend для внутренних/native вызовов.

Внутренний PAM core и пакетные профили — готовы. Пользовательская
общесистемная MFA — нет.

## Единое внутреннее управление

Пользовательский owner — только `IDENTITY_ACCESS/PAM/mfa_required`, пока без
production регистрации. `PamMfaCoordinator` последовательно управляет двумя
существующими backend: SSH MFA и `PamSystemMfaTransaction`. SSH backend больше
не читает desired state из NET.conf; ordinary SSH values по-прежнему читаются
оттуда. Оба поколения конфигурации проверяются на границах операции.

ENABLE: SSH activation → System PAM publication → полный PAM proof → новая SSH
closure и повторный verified runtime proof. Успешная SSH защита не снимается при
ошибке PAM; итог — partial failure с сохранёнными owners. Повторный apply
проверяет активную часть без повторной публикации и включает отсутствующую.

DISABLE: read-only preflight обоих backend → atomic/durable DISABLE → SSH
release/absence/ACK → System PAM release и штатная journal finalization.
При failed save нет release; failed SSH release/ACK блокирует PAM release;
failed PAM release сохраняет PAM owner и не восстанавливает SSH. Повторный
DISABLE может завершить доказанные SshReleased/AwaitingDisable phases независимо
от уже сохранённого статуса. Для PreparingEnable/PreparingRelease, unknown
publication effects и недоказанного ownership автоматический recovery не
обещается: остаётся RecoveryRequired с сохранением provenance.
Неизвестный Prepared не считается Applied и не очищается по совпадению байтов.

Нет общей атомарной ОС-публикации и третьей MutationJournal-записи. Внутренние
owners остаются раздельными; техническое историческое имя SSH record не является
публичной политикой. Миграций и compatibility fallback нет.

Composite lock order: identity configuration mutex → SSH resource mutex → PAM
provider lock; nested backend calls сохраняют внешний lease. Uninstall использует
собственный UNINSTALLING fence и fixed backend nodes, а не сохранение DISABLE.
SSH → System MFA → shared PAM/SSSD providers; ordinary SSH Port ordering сохранён.
Подробный SSH lifecycle: [pam-mfa-d13.md](pam-mfa-d13.md#unified-internal-mfa-lifecycle).

## Совместимость с faillock после SSH integration

Объединённая MFA поддерживает отсутствие faillock, preauth_required и
preauth_requisite. Authsucc явно отклоняется до изменений PAM/SSH/journal;
пользовательское значение не преобразуется. Возможности самого System PAM
core не означают готовую совместимость authsucc со staged SSH и standalone
late guards. Причина ограничения, эксперимент и матрицы:
[compatibility follow-up](native-mfa-d13/compatibility-followup/README.md).

Private SSH Applied owner фиксирует presence/strategy faillock, включая
частичный ENABLE без System PAM. Штатные activation/release lockout paths
проверяют owner под identity -> SSH -> PAM locks до мутаций. Для смены
presence/strategy сначала требуется DISABLE MFA; неизменённый reapply и
обычные параметры не запрещаются. Полный System MFA verifier используется
для structural proof неизменённого lockout reapply при System PAM ownership.
Старый общий verifier lockout не применяется к изменённому MFA auth graph.

Это ограничение действует и после успешного SSH release/ACK, если release System
PAM ещё не завершён: DISABLE в конфигурации не отменяет private System owner.
Смена presence/strategy запрещена до prepareMutation и изменений PAM. Reapply
разрешается лишь при доказанном Applied ownership, полном structural proof и
совпадении запрошенной стратегии с фактической topology; обычные параметры
сохраняют composite verification. После полного release ограничение снимается.
[Native System-only partial DISABLE regression](native-mfa-d13/system-only-faillock/README.md).


SSSD provider errors в dedicated SSH password stage теперь завершаются
fail-fast без authfail/tally. Это не меняет success jumps, OTP stage или
stock sss profile. Проверены реальные online LDAP/SSSD и provider outage.
`cache_credentials=true` исследован отдельно как unsupported configuration:
существующий verified contract требует false; эта граница не ослаблялась.

## Допустимая PAM topology

Одна публикация `pam-auth-update` (сортировка по убыванию Priority):

| Профиль | Priority | Тип | Назначение |
|---|---|---|---|
| `fic-mfa-before` | 50000 | Primary | single-input: selector, local scope и early TOTP (`forward_pass`) |
| `fic-mfa-empty-password-guard` | -99998 | Additional | inline guard пустого primary token |
| `fic-mfa-after` | -99999 | Additional | interactive: local scope и TOTP после Primary |
| `fic-sss-failfast` | 128 | Primary | производный SSSD profile (только при SSSD route) |

Селектор single-input — компилируемый каталог
`kde:sddm:xrdp-sesman:tigervnc:vnc`; неизвестный сервис — interactive
(fail-closed для одно-полевых клиентов).

`systemMfaRoutes()` — **гарантируемый** каталог (`login`, `su`, `su-l`,
`sudo`, `polkit-1`, DM-сервисы и т.д.). `chfn`, `chsh`, `cups`, `ppp`
наследуют защищённый `common-auth`, но их service-specific pre-gates
(`pam_shells`, `pam_rootok`, локальный ACCOUNT stack) не входят в доказанную
гарантию и не проверяются verifier'ом.

## Совместимость со штатными FIC hooks

Verifier принимает постоянный пакетный hook `fic-empty-password-hook`
(Additional -100001, `substack fic-empty-password`) только в двух доказанных
формах:

1. нейтральная (`optional pam_deny.so`);
2. канонический active guard (`pam_localuser` + `pam_unix use_first_pass` +
   `optional pam_deny`).

Любой другой substack отвергается. Поздний самостоятельный guard не может
сбросить tally после `Authsucc`: inline guard выполняется раньше, а
`Authsucc` стратегия допускается только там, где proof не находит
обязательного позднего отказа. `deny_empty_password_login` сохраняет
независимый ownership и собственную семантику; effective policy остаётся
`deny_empty_password_login OR mfa_required`.

## Transaction domain

`pam-auth-update` изменяет:

* `/var/lib/pam/{auth,account,password,session,session-noninteractive,seen}`;
* `/etc/pam.d/common-{auth,account,password,session,session-noninteractive}`;
* debconf selection templates.

Transaction фиксирует точный pre-state (identity/metadata/content через
`AtomicFileWriter::captureTargetState`) и исходный profile selection.


## Ownership и compensation

* Ownership — journal `UndoDisablePamCapability` + точный activation domain
  (`fic-mfa-before`, `fic-mfa-empty-password-guard`, `fic-mfa-after`
  [, `fic-sss-failfast`]).
* Compensation **семантическая** и **без `--force`**: при доказанной неудаче
  публикации `pam-auth-update` возвращает исходный selection в обычном режиме.
  Если без принудительной перезаписи восстановить состояние нельзя, компенсация
  завершается Conflict, сторонние байты сохраняются, Prepared record остаётся.
  FIC никогда не перезаписывает captured bytes поверх неизвестного состояния.
* Компенсация выполняется только если текущий selection равен ожидаемому
  новому (иначе — conflict, запись сохраняется).
* После компенсации повторно доказывается: selection = исходный, effective
  MFA-отсутствие, и содержимое всех transaction-файлов совпадает с pre-state
  (content/mode/owner/group). Только тогда Prepared record удаляется.
* Стороннее изменение `common-*` в окне публикации распознаётся как Conflict:
  байты не перезаписываются, компенсация не объявляется успешной, запись
  сохраняется.
* Ошибка записи `Applied` после доказанной публикации **не** запускает
  компенсацию: Prepared сохраняется для подтверждения (recovery contract).

## Повторный apply

Идемпотентный apply использует единый полный read-only verifier:

* package profiles (exact bytes);
* selection (3/4 профиля ровно по одному разу, SSSD selection coherence);
* TOTP store (`/etc/security/fic-mfa`, root 0700, файлы 0600, формат base32);
* NSS/SSSD prerequisites;
* stock `sss` bytes + производный `fic-sss-failfast`;
* effective graph всех сервисов каталога + `Auth-Initial`;
* joint faillock invariants.

Drift (изменённый profile, SSSD derivative, selection, TOTP metadata) — явный
отказ без перезаписи сторонних ресурсов.

## Inspection

`inspectSystemMfa()` различает:

| Состояние | Значение |
|---|---|
| `Absent` | доказанное отсутствие всех MFA-ресурсов |
| `Present` | полный active verifier прошёл |
| `Partial` | неполная/противоречивая конфигурация |
| `Unprovable` | состояние нельзя достоверно определить |

Используются trusted bounded reads. Отсутствие journal provenance: `Absent` →
`AlreadyReleased`; `Present/Partial` → явный conflict; `Unprovable` → не
`AlreadyReleased`.

## Rollback

`mfa_required` входит в `isSupportedPamPolicy()` (rollback enrollment), но
политика не зарегистрирована в production registry. `releaseSystemMfa()`
использует **journal activation domain**, а не динамически найденную
конфигурацию.

Release домена с `fic-sss-failfast` доказывается `verifySystemMfaReleased()`:
MFA-профили отключены, derivative не выбран, stock `sss` выбран ровно один раз,
эффективный `pam_sss.so` использует штатный control (не fail-fast), остальные
профили сохранены. `Absent` сам по себе **не** является доказательством release
для SSSD-домена.

Повторный release после частичной мутации (MFA-профили удалены, stock `sss` не
восстановлен) выполняет `--enable sss` и заново доказывает состояние. Ошибка
`pam-auth-update` после фактической мутации не принимается на веру: состояние
перепроверяется с диска, и только доказанный release считается успешным. Если
безопасное восстановление невозможно — Conflict, provenance сохраняется.
Изменение сторонней части selection в окне release — Conflict.

## SSSD route coherence

Один контракт (`inspectSssdRoute()`) используется active verifier, inspection и
release:

| stock `sss` | derivative | effective `pam_sss.so` | Результат |
|---|---|---|---|
| нет | нет | нет | допустимо (route None) |
| нет | да | ровно один, fail-fast control | допустимо (route Derivative) |
| да | нет | ровно один, stock control | допустимо только вне MFA (route Stock) |
| да | да | любой | Conflict |
| да | нет | нет | Conflict |
| нет | да | нет | Conflict |
| дублирование выбора/правил | — | — | Conflict |

При активной MFA route Stock запрещён: SSSD обязан использовать derivative.
При release route Derivative запрещён; для derivative-домена требуется Stock.

Stock control проверяется по **всей семантике control**, а не по подстрокам:
эффективный `/etc/pam.d/common-auth` обязан нести положительный числовой jump
(форма `success=end` допустима только в profile-level
`/usr/share/pam-configs/sss`), jump должен попадать на priming
`required pam_permit.so`, а `success=0` отклоняется (Linux-PAM трактует его как
`ignore`). `default=ignore` обязан привести к реальному fail-closed барьеру до
permit: между sss и permit допускается только ровно один
`requisite pam_deny.so`, с необязательным `auth include fic-faillock-authfail`
непосредственно перед ним. Проверяются include kind и target; прямые вызовы
`pam_faillock.so` (включая `sufficient ... authsucc`), другие hooks, substacks
и неизвестные модули запрещены. Тот же landing/failure-path proof применяется
к активной derivative с её точным fail-fast control. `optional`/`required pam_deny.so`,
отсутствие `use_first_pass`, дублированный effective `pam_sss.so` и неизвестные
действия control дают Conflict; такая topology не классифицируется как Stock и
не признаётся release. Штатный профиль Debian 13 не изменяется.

## Faillock proof

Существующий symbolic analyzer расширен (без второго анализатора):

* TOTP failure и auxiliary guard failure **не** учитываются как неверный
  пароль и не должны достигать `authfail`;
* `authfail` после TOTP/guard failure — отказ proof;
* неверный Primary обязан достигнуть `authfail`, и control `authfail` должен
  терминировать неудачу (`required`/`requisite`/`default=die`); правило с
  `optional`/`ignore` не считается accounting barrier;
* для каждой стратегии требуется **ровно одна эффективная `authfail`-
  инструкция**, включая вложенные substacks; два исполняемых экземпляра
  (включая дубликат из одного include-файла) отклоняются. Дополнительно на
  каждом пути считается число фактических исполнений authfail
  (`authfailExecutions`) и должно быть ровно одно; булевого `authfailReached`
  недостаточно. Отдельный regression-тест доказывает, что control
  `[success=2 auth_err=1 default=ignore]` у Primary, перепрыгивающий единственный
  authfail на пути неверного пароля, отклоняется именно по
  `wrong primary password is not accounted exactly once by pam_faillock authfail`;
* недостижимый `authfail`, дублированные `authfail`/`authsucc`/`preauth` —
  отказ;
* `Authsucc`: каждый успешный путь обязан выполнить `authsucc`
  (`authsuccReached`); отказ `authsucc` не может быть проигнорирован
  (`authsuccDenied` на успешном пути — отказ); ранний `sufficient pam_permit`
  до `authsucc` — отказ;
* `Authsucc` reset на пути, который затем обязанно падает — отказ;
* для локального пользователя успешный путь обязан доказать успешный
  `authsucc`; `PAM_IGNORE` документирован pam_faillock(8) только для
  отсутствующих в passwd пользователей, поэтому для Local он исключён из
  модели;
* `PreauthRequired`/`PreauthRequisite`: каждая успешная auth-ветвь проходит
  preauth. В effective account stack, включая includes и substacks, ровно
  один вызов `pam_faillock`, с точным телом
  `account required pam_faillock.so local_users_only`. Вызов достижим на
  каждом успешном account-пути, его отказ обязателен
  (`proveAccountLockoutReachability`);
* `Authsucc` и neutral: effective account stack не содержит вызовов
  `pam_faillock`. Для `Authsucc` сброс допустим только без позднего
  обязательного отказа;
* `PAM_NEW_AUTHTOK_REQD` с positive impression — успешный исход;
* provider outage (`pam_sss` не-`auth_err`/`user_unknown` исходы) не требует
  `authfail` и не считается неверным паролем.

Ограничение: `PAM_IGNORE` для non-local (SSSD) пользователя — документированное
поведение pam_faillock(8) для отсутствующих в passwd accounts; гарантия lockout
доказана для локальных учётных записей.

## Native Debian 13

Доказательства: `docs/native-mfa-d13/final-followup3/` (без credentials/TOTP
secrets).

* реальный `pam-auth-update` (не ручной `common-auth`);
* реальные `pam_unix`, `pam_faillock`, `pam_google_authenticator`, libpam;
* production backend через `fic_system_mfa_core_driver`;
* 3 faillock стратегии × **57 PASS, 0 FAIL, 1 SKIP**;
* отдельный SSSD topology сценарий: **40 PASS, 0 FAIL, 0 SKIP** (stock `sss` →
  derivative → stock, partial release, mutation-then-error, сторонний profile,
  stock-control negatives включая `optional pam_deny.so`, stock profile bytes);
* подтверждены: apply/reapply/release/re-apply, tally (1 после неверного
  пароля; 0 после неверного OTP/отсутствия регистрации/provider error),
  lockout, empty-password guard (дифференциально), compensation, внешнее
  изменение `common-auth`, детерминированный сбой Applied-записи, SSSD release
  после частичной мутации, drift detection.

SSSD failure-path P1: отдельный повтор в `docs/native-mfa-d13/sssd-failure-p1/`
проверяет подмены `include fic-faillock-authfail` на
`sufficient pam_faillock.so authsucc` и `requisite pam_deny.so` на `optional`
**при активных MFA-профилях**. Production active verifier и `release-absent`
обязаны диагностировать `SSSD topology conflict`; отказ из-за отсутствующих
MFA-профилей не засчитывается. После `finally` проверяются точные исходные
байты `common-auth` и повторное принятие активной topology. Released stock
negatives также восстанавливаются в `finally` с побайтовой проверкой.
Native libpam probe отдельно воспроизводит успешный обход через sufficient
и отказ для обоих разрешённых failure paths (с authfail hook и без него),
моделируя SSSD failure через `pam_deny/default=ignore`, без LDAP.
Исходные байты stock profile сохраняются после обычного, partial и
mutation-then-error release.

Empty-password differential: пользователь сначала успешно входит с
password+OTP (доказывает валидную TOTP-регистрацию), затем пароль удаляется.
С активным inline guard вход с одним корректным OTP отклоняется; с отключённым
guard тот же вход успешен — это доказывает, что отказ вызван именно guard, а не
отсутствующим/сломанным вторым фактором; tally не увеличивается.

SKIP в локальной матрице: SSSD derivative не применим на files-only route; он
проверяется отдельным SSSD-сценарием. Реальный LDAP authentication и
GUI unlock проверяется отдельным
[privileged unlock gate](native-mfa-d13/privileged-unlock/README.md);
RDP/VNC GUI E2E не заявляется.

Воспроизведение (образ собирается из `Dockerfile.native`):

```bash
docker build -t localhost/fic-d13-mfa-runtime:local \
    -f tests/integration/pam-mfa-d13/Dockerfile.native \
    tests/integration/pam-mfa-d13
bash tests/integration/pam-mfa-d13/run-system-mfa-native.sh
```

## Границы гарантий

Не реализовано и не заявляется:

* Grace B как пользовательская функция: готов только внутренний фундамент G1
  ([`mfa-unlock-grace.md`](mfa-unlock-grace.md)), интеграция в PAM/helper и
  публикация generation — нет;
* произвольные unlock routes за пределами доказанного password contract;
* миграция старых установок (намеренно не поддерживается);
* новые адаптеры RDP/VNC/других DM и полный контроль альтернативных маршрутов;
* GUI/CLI editors и пользовательская активация политики;
* реальные RDP/VNC GUI сессии; LDAP/SSSD native evidence описан в
  [compatibility follow-up](native-mfa-d13/compatibility-followup/README.md);
* перенос на другие дистрибутивы.

`Authsucc` не объявляется универсально безопасным: он допускается только для
доказанных маршрутов без позднего обязательного отказа. `chfn/chsh`
исключены из гарантируемого каталога именно из-за такого service-specific
порядка.

## Privileged unlock Debian 13

KDE/XFCE используют `pam_fic_unlock_totp.so transaction [forward_pass]` и
SUID `/usr/libexec/fic/fic-unlock-totp`. Helper выполняет весь approved private
PAM graph: mandatory service gates, live common-auth и aggregate result.
Local FULL требует actual OTP receipt, Domain использует completion без записи trust.
Existing common-auth gate сохраняет отдельный OTP-only path;
новая transaction не запускается из него. GDM сохраняет root worker, его
reauthentication/initial-login integration не входит в G2-B/G2-C.

KDE FULL использует один combined prompt, PASSWORD — полный пароль без снятия
суффикса. XFCE FULL использует Primary → OTP. Grace относится только к доказанной
существующей сессии. Optional cache failure не отменяет корректную полную MFA;
mandatory proof failure всегда запрещает transaction.

Service-specific outer/private bodies публикует существующий System owner через
CAS. Активные FULL/PASSWORD envelopes находятся в `DATA_DIR/unlock-pam{,-password}`;
package payload их не содержит. Существующий System witness/CAS владеет их
созданием и durable removal. Stock vendor KDE service может иметь policy-owned `/etc/pam.d/kde` override;
release удаляет свой override и сохраняет vendor. Подробнее —
[`mfa-unlock-grace.md`](mfa-unlock-grace.md); текущие native evidence —
[stabilization audit](native-mfa-d13/grace-stabilization/audit.md).
Исторические OTP-only результаты сохраняются в
[privileged unlock gate](native-mfa-d13/privileged-unlock/README.md).

## Root display-manager resources (G2-D)

System owner также публикует bounded root projections существующих `sddm`,
`lightdm`, `gdm-password`: begin/auth-tail и post-common-session hook
`pam_fic_mfa_session.so`. Actual shared chain, обязательные service gates и
не-auth sections сохраняются. FULL и GDM PASSWORD доказываются symbolic verifier;
session control proof допускает stock priming/SELinux controls без произвольного
skip через pam_systemd. Runtime fingerprint включает необходимые session dependencies
и доверенные installed worker/module resources. Missing DM service остаётся missing.

Root projections не имеют private envelopes: existing witness/CAS, preflight всего
resource domain до writes, compensation и release принадлежат тому же System
transaction. KDE vendor override остаётся отдельным ранее принятым bounded case.
Нового journal owner, daemon, IPC или enrollment интерфейса нет. Applied-context
publication использует EX lease, final trusted writers — короткую SH lease; before-
mutation invalidation остаётся обязательной. Lifecycle и completion boundary GDM:
[`mfa-unlock-grace.md`](mfa-unlock-grace.md#root-dm-lifecycle-g2-d-debian-13).

Module устанавливается только Debian13 CMake target в стандартный PAM module dir;
DEB использует эти component install rules. ALT RPM не включает Debian13 module.
Native результаты и package lifecycle limitations G2-E:
[`grace-g2e/audit.md`](native-mfa-d13/grace-g2e/audit.md).

## Internal Grace configuration (G2-E.3)

Внутреннее `mfa_unlock_grace_period.value` в существующем IDENTITY_ACCESS.conf
валидируется существующим parser и захватывается с authority/CAS generation.
Unified coordinator передаёт typed value в System publisher; applied activation
связывает его с actual approved graph. Внутренний companion apply в том же coordinator проверяет существующее Applied
System ownership и неизменный approved graph, затем использует noteGracePeriod;
он сохраняет generation, PAM topology, SSH PID и last-full timestamp, меняя только
applied revision при новом value. Полный reconcile сохраняет свой SSH restart
contract; value-only apply не заявляет новый SSH runtime proof.
Выключенная MFA не включается companion value. Public discovery остаётся скрытым.
Authoritative контракт desired/applied и ошибок:
[mfa-unlock-grace.md](mfa-unlock-grace.md#внутренний-configurationapply-путь-g2-e3).

## Область действия MFA

Canonical `pam_localuser.so` без аргументов в before и after ограничивает
собственные факторы FIC локальными учётными записями. В смешанной
топологии SSSD сохраняет fail-fast и проверяет полный пароль, который
Unix primary получает через `try_first_pass`. Дополнительные NSS
источники в passwd/shadow System scope исключены. Обе до/после ветви,
empty-password guard и account proof сохраняют прежнее назначение.
[Local-only контракт и evidence](native-mfa-d13/local-only/README.md).

### NSS prerequisites для System MFA

| Effective NSS credential paths | System MFA |
|---|---|
| `passwd: files`, `shadow: files` | Поддерживаются без SSSD |
| `systemd` в любом из этих путей без SSSD | Отклоняется |
| `passwd: files sss`, `shadow: files` | Поддерживаются при выполнении остальных LDAP/SSSD prerequisites |
| `systemd` в `passwd` или `shadow` смешанной конфигурации | Отклоняется |

`pam_localuser.so` классифицирует субъект по локальному passwd. Если
`pam_unix` получит credentials из дополнительного NSS-источника, совпадение
источника с локальной классификацией перестаёт быть доказанным. Поэтому
System MFA проверяет оба пути. Путь `group` не входит в эту проверку.
Диагностика указывает отклонённую базу `passwd` или `shadow`.

Standalone staged SSH без SSSD сохраняет собственный допуск
`files systemd` для `passwd` или `shadow`. Для mixed standalone SSH
действует тот же строгий порядок `passwd: files sss`, `shadow: files`.
FIC читает `/etc/nsswitch.conf` для admission и сохраняет файл администратора.
При unified reconcile отказ System MFA из-за NSS обрабатывается существующим
partial failure contract.
