# Debian 13 — общесистемная MFA (`mfa_required`)

Документ описывает **реализованный** production-контракт FIC для Debian 13.
Источник архитектуры — завершённое исследование MFA (два immutable тела в одной
генерации `pam-auth-update`, ранний fail-fast empty-password guard, FIC derivative
SSSD, staged SSH backend, доверительное окно B). Часть исследованной архитектуры
в этом изменении **не реализована**; границы перечислены в конце.

## Пользовательские политики

| Политика | Значения | По умолчанию | Область |
|---|---|---|---|
| `IDENTITY_ACCESS/PAM/mfa_required` | `ENABLE` / `DISABLE` | `DISABLE` | только Debian 13 |
| `mfa_unlock_grace_period` | `-1..60` | `0` | **не реализована** в этом изменении |

`mfa_required` не регистрируется на Debian 12, Ubuntu 24.04/26.04 и ALT p11:
их текущее поведение (включая существующий `NET/SshEdit/ssh_mfa_required`)
не меняется.

## PAM topология

Три пакетных профиля `pam-auth-update` (`/usr/share/pam-configs/`), которые
пакет **не включает сам**:

| Профиль | Тип | Priority | Роль |
|---|---|---|---|
| `fic-mfa-before` | Primary | 50000 | single-input gate (пароль+OTP одним полем) |
| `fic-mfa-empty-password-guard` | Additional | -99998 | fail-fast запрет пустого первичного пароля |
| `fic-mfa-after` | Additional | -99999 | interactive gate (пароль, затем OTP) |

Обе MFA-ветви включаются и выключаются **одним** вызовом `pam-auth-update`
(`--enable fic-mfa-before fic-mfa-empty-password-guard fic-mfa-after`), поэтому
`common-auth` перегенерируется одной согласованной генерацией. Двух независимых
mutable include-файлов нет.

Тела (поле `Auth:` без префикса `auth`):

```pam
# fic-mfa-before (Primary 50000)
[success=ignore auth_err=2 default=die] pam_succeed_if.so service in sddm:xrdp-sesman:tigervnc:vnc quiet
[success=ignore default=die] pam_succeed_if.so user !~ */* quiet
[success=ignore default=die] pam_google_authenticator.so user=root secret=/etc/security/fic-mfa/totp-${USER} noskewadj forward_pass

# fic-mfa-empty-password-guard (Additional -99998), тот же body, что у deny_empty_password_login
[success=ignore perm_denied=1 default=die] pam_localuser.so
[success=ok default=die] pam_unix.so use_first_pass
optional pam_deny.so

# fic-mfa-after (Additional -99999)
[success=2 auth_err=ignore default=die] pam_succeed_if.so service in sddm:xrdp-sesman:tigervnc:vnc quiet
[success=ignore default=die] pam_succeed_if.so user !~ */* quiet
[success=ok default=die] pam_google_authenticator.so user=root secret=/etc/security/fic-mfa/totp-${USER} noskewadj
```

`pam-auth-update` сортирует выбранные профили по **убыванию** Priority, поэтому
фактический порядок в `common-auth`: `fic-faillock-preauth` (100000) →
`fic-mfa-before` (50000) → UNIX/SSSD Primary → `fic-faillock-authfail`
(-100000) → fallback `pam_deny`/`pam_permit` → `fic-mfa-empty-password-guard`
(-99998) → `fic-mfa-after` (-99999) → `fic-faillock-authsucc` (-100000).

### Single-input / interactive

Классификация — только по внутреннему каталогу `systemMfaRoutes()`:

* single-input: `sddm`, `xrdp-sesman`, `tigervnc`, `vnc`;
* interactive: `login`, `lightdm`, `gdm-password`, `sudo`, `su`, `su-l`,
  `polkit-1`, а также унаследованные `chfn`, `chsh`, `cups`, `ppp`.

Неизвестный service считается interactive: однопольный клиент получает отказ,
а не однофакторный вход. Селектор `sddm:xrdp-sesman:tigervnc:vnc` один и тот же
в обеих ветвях.

Single-input: OTP проверяется до Primary (`forward_pass`), Primary использует
`try_first_pass`/`use_first_pass`; успешная проверка OTP не считается успехом
пароля, неверный OTP не доходит до `authfail` и не увеличивает password tally.
Interactive: Primary проверяется первым, `fic-mfa-after` запрашивает OTP.

### Verifier

`verifyDebian13SystemMfa` (production) и `proveSystemMfaAuthGraph` (чистая
структурная/символьная проверка) требуют:

* точные байты трёх пакетных профилей и их однократный выбор в `/var/lib/pam/auth`;
* ровно один before-block, один guard-block и один after-block в effective
  `common-auth` и ровно два правила `pam_google_authenticator.so`;
* Primary (`pam_unix`) строго между before- и guard-блоками, с
  `try_first_pass`/`use_first_pass`;
* отсутствие `success=done`/`default=done`;
* для каждого существующего маршрута каталога — символическое доказательство:
  **каждый успешный путь** содержит успех Primary и успех TOTP в требуемом
  порядке, а пустой локальный пароль не даёт успешного пути.

Verifier не фиксирует числовые jumps как универсальные: `success=N` вычисляются
из фактического графа. `pam_rootok`-путь `su`/`su-l` признаётся штатным
privileged-caller exemption (`trustedAuthenticationBypass`), а не MFA-успехом.

## SSSD / LDAP

Для строгого счётного контракта используется FIC-owned derivative профиль
`fic-sss-failfast` (Priority 128) вместо stock `sss` в той же генерации:

```pam
Auth:         [success=end auth_err=ignore user_unknown=ignore default=die] pam_sss.so use_first_pass
Auth-Initial: [success=end auth_err=ignore user_unknown=ignore default=die] pam_sss.so forward_pass
```

`Account`, `Session`, `Password`, `Password-Initial` копируются из stock без
изменений; файл `/usr/share/pam-configs/sss` не редактируется. Stock-байты
запинены (`systemMfaStockSssdProfileContent`): изменившийся после обновления
пакета профиль не принимается молча — derivative не активируется, policy
завершается ошибкой с явной диагностикой. Verifier требует ровно один активный
SSSD provider и fail-fast control в `common-auth`.

Следствие: `auth_err` (реально неверный пароль) доходит до `authfail` и
учитывается; `default=die` (например `PAM_AUTHINFO_UNAVAIL`) завершает стек без
увеличения password tally. Недоступность SSSD не является ошибкой применения
MFA.

## Пустые пароли

`effective_deny_empty_password = deny_empty_password_login OR mfa_required`.
Guard включён в ту же генерацию, что и MFA, immutable inline, и расположен до
`fic-mfa-after` и `authsucc`. Пользовательское значение
`deny_empty_password_login` не меняется; самостоятельная политика продолжает
работать независимо. Ошибка «нет регистрации TOTP» и ошибка provider не
считаются неверным паролем.

## Faillock

Стратегии не меняются и не гибридизуются: `PreauthRequired` (default),
`PreauthRequisite`, `Authsucc` сохраняют свои слоты. Guard стоит перед
`authsucc`, поэтому пустой пароль не приводит к раннему сбросу tally.
`Authsucc` допустим только потому, что verifier доказывает полный граф и
отсутствие последующих обязательных проверок, способных превратить учтённый
успех в отказ; это не обещание reset-on-final-success для произвольного
позднего стека. Account-only `pam_acct_mgmt()` без `pam_authenticate()` не
является защитой от lockout — поддерживаемый контракт предполагает полный
маршрут `authenticate → account`. Faillock не ограничивает перебор OTP.

## TOTP storage

Переиспользуется существующее хранилище `/etc/security/fic-mfa` (root:root
0700, `totp-${USER}` root:root 0600, regular file, single link, проверяемый
формат). `RATE_LIMIT`/`DISALLOW_REUSE` не включаются: provider меняет
inode/mode служебных файлов, что требует отдельного storage contract.


## Ownership и lifecycle

* `applySystemMfa` — preflight (точные профили, stock SSSD, TOTP/NSS/SSSD
  prerequisites) → journal `Prepared` → **один** `pam-auth-update` →
  `verifyDebian13SystemMfa` (+ derivative) → `Applied`.
* Любая ошибка после публикации восстанавливает снимок `/var/lib/pam/*` и
  `common-*` и discard'ит prepared-запись. Ошибка записи журнала не выдаётся за
  успешное применение.
* Повторный apply идемпотентен и только подтверждает существующую запись.
* `DISABLE` идёт через `rollbackPolicyBeforeDisable` → `undoPamCapability`:
  один `pam-auth-update --disable ... [--enable sss]`, затем
  `verifyDebian13SystemMfaAbsent`. Без journal provenance активная топология —
  `Conflict`, а не «успешно освобождено».
* `inspectUnrecordedPamCapability` без записи журнала сообщает
  `AlreadyReleased` только при доказанном отсутствии профилей.

## Границы гарантий (важно)

* `mfa_required` **не является** универсальной защитой произвольных
  приложений. Оно защищает только маршруты, наследующие `common-auth`, плюс
  существующий staged SSH backend (если он включён отдельной политикой).
  Собственная аутентификация приложения (например `VncAuth` пользовательского
  VNC-сервера) не контролируется.
* Уже сформированный PAM handle продолжает ранее загруженную конфигурацию;
  генерация `common-auth` не отменяет начатые транзакции.
* `pam-auth-update` одной генерацией не делает атомарными все `common-*`,
  SSH и остальные ресурсы FIC.
* polkit authorization ≠ authentication: retained authorization, полученная до
  включения MFA, не переспрашивается.
* Действующий sudo timestamp освобождает от нового authentication challenge;
  timestamp, созданный до включения MFA, не доказывает второй фактор.
* Пакет не выбирает профили сам; maintainer-скрипты сторонних пакетов,
  вызывающие `pam-auth-update`, могут перегенерировать `common-auth` — после
  такого события нужен очередной apply FIC.
* Специализированные маршруты позднее установленных приложений требуют
  очередного apply; постоянного package monitor нет.

## Что в этом изменении НЕ реализовано

Явно, без маскировки:

1. `mfa_unlock_grace_period` и grace B (root-private cache
   `(boot_id, UID, session_id)`, `CLOCK_BOOTTIME`) — политика и хранилище не
   добавлены.
2. Привилегированный unlock bridge для KDE/XFCE и интеграция с GDM
   reauthentication — не реализованы.
3. Миграция `NET/SshEdit/ssh_mfa_required` → `mfa_required` и внутренний SSH
   адаптер в составе `mfa_required` — не реализованы; существующая политика
   SSH MFA сохранена без изменений. Обычный `sshd` при этом наследует
   `common-auth` и защищён interactive-ветвью.
4. Поправка SSSD control в dedicated SSH renderer
   (`[success=2 auth_err=ignore user_unknown=ignore default=die]`) — не внесена.
5. GUI/CLI: политика использует существующий generic editor через
   `PolicyEditorSpec`; специальных экранов нет.
6. E2E в Debian 13 VM (TTY, DM, RDP, VNC, sudo/su/polkit, package lifecycle)
   не выполнялся: в среде нет подготовленной disposable VM, а изменение PAM
   рабочего хоста запрещено. Выполнены unit-тесты, static packaging checks и
   сборка `fic` под `FIC_TARGET_PLATFORM=debian-13`.

