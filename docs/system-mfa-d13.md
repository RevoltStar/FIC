# Debian 13 system-wide MFA — PAM core

> Статус: **внутренний PAM core завершён и проверен на native Debian 13**.
> Пользовательская политика `IDENTITY_ACCESS/PAM/mfa_required` **временно не
> зарегистрирована** в production registry: SSH-интеграция, privileged unlock
> bridge, grace window и контроль альтернативных маршрутов ещё не реализованы.
> Активировать незавершённую MFA через штатный пользовательский интерфейс
> нельзя.

## Пользовательские политики

`mfa_required` и `mfa_unlock_grace_period` в этом этапе **не являются
доступными пользовательскими политиками**:

* `mfa_required` не регистрируется в `PolicyRegistry` (см.
  `fic/src/daemon/main_function.cpp`);
* `mfa_unlock_grace_period` (Grace B) не реализован;
* внутренние компоненты (`PamSystemMfaTopology`, `PamSystemMfaTransaction`,
  backend) компилируются и используются native/transaction тестами напрямую.

Внутренний PAM core и пакетные профили — готовы. Пользовательская
общесистемная MFA — нет.

## Допустимая PAM topology

Одна публикация `pam-auth-update` (сортировка по убыванию Priority):

| Профиль | Priority | Тип | Назначение |
|---|---|---|---|
| `fic-mfa-before` | 50000 | Primary | single-input: selector + early TOTP (`forward_pass`) |
| `fic-mfa-empty-password-guard` | -99998 | Additional | inline guard пустого primary token |
| `fic-mfa-after` | -99999 | Additional | interactive: TOTP после Primary |
| `fic-sss-failfast` | 128 | Primary | производный SSSD profile (только при SSSD route) |

Селектор single-input — компилируемый каталог
`sddm:xrdp-sesman:tigervnc:vnc`; неизвестный сервис — interactive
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
* Compensation **семантическая**: при доказанной неудаче публикации
  `pam-auth-update --force` возвращает исходный selection. FIC никогда не
  перезаписывает captured bytes поверх неизвестного состояния.
* Компенсация выполняется только если текущий selection равен ожидаемому
  новому (иначе — conflict, запись сохраняется).
* После компенсации повторно доказывается: selection = исходный, effective
  MFA-отсутствие, и содержимое всех transaction-файлов совпадает с pre-state
  (content/mode/owner/group). Только тогда Prepared record удаляется.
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
конфигурацию; stock `sss` восстанавливается только если derivative входил в
domain. Отсутствие записи при наличии ресурсов — conflict, а не release.


## Faillock proof

Существующий symbolic analyzer расширен (без второго анализатора):

* TOTP failure и auxiliary guard failure **не** учитываются как неверный
  пароль и не должны достигать `authfail`;
* `authfail` после TOTP/guard failure — отказ proof;
* `Authsucc` reset на пути, который затем обязанно падает — отказ;
* `PreauthRequired`/`PreauthRequisite`: каждая успешная ветвь проходит
  preauth; account lockout rule (`required pam_faillock.so`) обязателен для
  обеих preauth-стратегий и отдельно проверяется;
* `Authsucc`: account rule не требуется; сброс допустим только без позднего
  обязательного отказа;
* `PAM_NEW_AUTHTOK_REQD` с positive impression — успешный исход;
* provider outage (`authinfo_unavail` у `pam_sss`) не требует `authfail` и не
  считается неверным паролем.

## Native Debian 13

Доказательства: `docs/native-mfa-d13/final/` (без credentials/TOTP secrets).

* реальный `pam-auth-update` (не ручной `common-auth`);
* реальные `pam_unix`, `pam_faillock`, `pam_google_authenticator`, libpam;
* production backend через `fic_system_mfa_core_driver`;
* 3 faillock стратегии × 44 PASS, 0 FAIL, 2 SKIP;
* подтверждены: apply/reapply/release/re-apply, tally (1 после неверного
  пароля; 0 после неверного OTP/отсутствия регистрации/provider error),
  lockout, empty-password guard, compensation, journal Prepared retention,
  standalone empty-password substack, drift detection.

SKIP: (1) SSSD derivative — в образе не выбран `sss` (локальный files-only
route); (2) детерминированный сбой fsync Applied-записи журнала не всегда
попадает в нужную запись. Реальный LDAP/SSSD auth и GUI/RDP/VNC E2E в этом
этапе не выполнялись.

Воспроизведение:

```bash
bash tests/integration/pam-mfa-d13/run-system-mfa-native.sh
```

## Границы гарантий

Не реализовано и не заявляется:

* Grace B / `mfa_unlock_grace_period`;
* privileged unlock bridge KDE/XFCE и GDM reauth;
* миграция `ssh_mfa_required` → `mfa_required`, SSH adapter и dedicated SSH
  renderer fix;
* service-specific адаптеры RDP/VNC/DM и контроль альтернативных маршрутов;
* GUI/CLI editors и пользовательская активация политики;
* реальный LDAP/SSSD authentication E2E и GUI/RDP/VNC сессии;
* перенос на другие дистрибутивы.

`Authsucc` не объявляется универсально безопасным: он допускается только для
доказанных маршрутов без позднего обязательного отказа. `chfn/chsh`
исключены из гарантируемого каталога именно из-за такого service-specific
порядка.

