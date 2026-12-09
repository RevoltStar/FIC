# Приёмка Authentication Lockout local-only

## Debian 13 Podman, production policy и настоящий LDAP/SSSD

| Проверка | PreauthRequisite | PreauthRequired | Authsucc |
|---|---|---|---|
| Production enable, reapply, active roles | PASS | PASS | PASS |
| Local неверный пароль, один tally за попытку | PASS | PASS | PASS |
| Local блокировка правильного пароля на deny и reset | PASS | PASS | PASS |
| Local сброс tally при успешном входе | PASS, account | PASS, account | PASS, authsucc |
| Domain неверные пароли сверх deny, 0 valid tally records | PASS | PASS | PASS |
| Domain верный пароль после ошибок, полный PAM lifecycle | PASS | PASS | PASS |
| Старый Domain tally на пороге сохраняется побайтно | PASS | PASS | PASS |
| LDAP offline, отсутствие нового accounting | PASS | PASS | PASS |
| Root exception и even_deny_root | PASS | PASS | PASS |
| Независимость Local/Domain tally в обе стороны | PASS | PASS | PASS |

Драйвер использует `PamCapabilityActivationPolicy`,
`PamAuthUpdateTopologyManager`, реальный `pam-auth-update`,
`PamFailedAuthenticationAttemptsPolicy`, `MutationJournal` и
`undoPamCapability`. Проверены смена стратегии и release до
побайтно исходных нейтральных slots. Путь приложения вызывает
auth и account в одном PAM handle. Старый Domain tally создан
тестовой службой со штатным `pam_faillock authfail` до проверок
scoped path. [Debian 13 evidence](evidence/debian13/).

## Foreign faillock

| Условие | Результат production policy |
|---|---|
| Unscoped, нет доменного provider | Activation и parameter apply PASS |
| Тот же профиль после появления SSSD | Activation/reapply и изменение deny отказали до изменения PAM/config |
| Все роли ограничены через штатный конфигурационный файл | Activation и parameter apply PASS |
| Одна роль account остаётся без scope | Activation и parameter apply отказали |
| Все активные роли ограничены через argv | Activation и parameter apply PASS |
| Local под блокировкой и Domain после неверных паролей | Local отказ, Domain штатный успешный lifecycle |
| Release | Нет FIC ownership на чужой профиль, stack и параметры сохранены |

[Foreign evidence](evidence/foreign/).

## MFA

Реальный SSSD StartTLS и production system MFA derivative в Debian 13
прошли проверку правильного доменного пароля и OTP. Неверный primary
отклонён без OTP prompt и без роста tally. При остановке LDAP вход
отклонён, tally сохранился. Общий `faillock.conf` во время прогона не
имел флага scope. [MFA evidence](evidence/mfa/).

| Маршрут | Local accounting | Domain exclusion | OTP semantics | Evidence |
|---|---|---|---|---|
| System MFA interactive и single-input | PASS, ошибка primary учитывается, действующая блокировка сохраняется | PASS, отдельный SSSD StartTLS прогон | PASS, ошибка OTP не увеличивает tally | [Local](evidence/mfa/local.txt), [Domain](evidence/mfa/domain.txt) |
| Staged SSH | Native NOT_TESTED | Native NOT_TESTED | Native NOT_TESTED | PASS, `d13_mfa_ssh_stage_tests` и `d13_mfa_topology_tests` |
| Privileged unlock | Native NOT_TESTED | Native NOT_TESTED | Native NOT_TESTED | PASS, `pam_unlock_envelope_renderer_tests`, `d13_root_dm_module_tests` и `d13_unlock_totp_module_tests` |

Single-input проверен через native PAM consumer. Запуск опубликованного
привилегированного unlock wrapper и переключение действующего sshd в
staged SSH в этот прогон не входили. Local fixture пропустила проверку
SSSD derivative из-за отсутствия установленной топологии SSSD. Её
покрывает отдельный доменный прогон.

## Платформы

| Платформа | Сборка | Native Local | Native Domain | CTest | Ограничения |
|---|---|---|---|---|---|
| Debian 13 | PASS, полный профиль и семь native DEB | PASS, три стратегии | PASS, три стратегии и LDAP offline | 258 PASS, 1 FAIL вне scope, 1 SKIP с учётом повторов | Native staged SSH и privileged unlock NOT_TESTED |
| Debian 12 | PASS, native daemon и driver | PASS, три стратегии | PASS, три стратегии | 5 PASS | Без отдельного MFA или package lifecycle |
| Ubuntu 24.04 | PASS, native daemon и driver | PASS, три стратегии | PASS, три стратегии | 5 PASS | Без отдельного MFA или package lifecycle |
| Ubuntu 26.04 | PASS, native daemon и driver | PASS, три стратегии | PASS, три стратегии | 5 PASS | Без отдельного MFA или package lifecycle |
| ALT p11 | PASS, целевая профильная сборка | Stock native placement и `control system-auth local` PASS | NOT_TESTED | 3 PASS, обе стратегии в topology tests | Полный native authentication lifecycle NOT_TESTED |

Все четыре Debian/Ubuntu runtime прогона проверили exact argv, local
failure accounting, deny, успешный доменный вход после превышения
локального deny и release. Сохранены
[Debian 12](evidence/debian12/), [Ubuntu 24.04](evidence/ubuntu2404/),
[Ubuntu 26.04](evidence/ubuntu2604/) и [ALT p11](evidence/alt-p11/).

## Реальные пакеты Debian 13.8

В одноразовой systemd VM установлены собранные daemon/CLI, device и
session packages. Через установленный CLI проверены neutral, ENABLE,
идемпотентный reapply, переключения стратегий, DISABLE и повторный
ENABLE. При активном remove daemon отчитался о 97 освобождённых
группах и нуле блокировок или ошибок. Обе записи Lockout имеют
`rolled_back`, оставшиеся package-owned conffiles нейтральны, PAM
includes отсоединены. Purge удалил slots и пару journal/witness.
Повторный SSH, sudo и `dpkg --audit` прошли.
[VM lifecycle](evidence/debian13/package-lifecycle.txt).
[SHA-256 всех DEB](evidence/debian13/deb-sha256.txt).

## Полный CTest

Первый запуск полного Debian 13 profile CTest на Ubuntu 26.04
дал 243 PASS, 3 FAIL и 14 SKIP. `pam_slot_attach_validator_tests`
прошёл после синхронизации fixtures. `display_manager_transaction_tests`
и пропуски root-only повторены в совместимом disposable root-контексте.
Первые opt-in попытки `daemon_singleton_startup_native` и
`package_pam_hooks_native` отказали из-за несоответствия OS profile и
общего тестового состояния соответственно. Singleton прошёл с ELF
из DEB в настоящем Debian 13. Native PAM hooks прошёл в новом
изолированном контейнере. `maintenance_preflight_native` также прошёл.

Остались FAIL в `identity_policy_hierarchy_tests` и SKIP в
`verified_config_service_native_tests`. FAIL воспроизведён при
перелинковке того же теста с базовым `PamCapabilityVerifier.cpp`
из `30f2118e`. Fixture передаёт `required` для ForeignHistory и
нарушает существующий контракт `requisite`. Отклонение относится
к предыдущему изменению ForeignHistory. Второй тест требует
отдельного opt-in systemd-контейнера для VerifiedConfigService.
[Полный CTest](evidence/debian13/full-ctest-summary.txt),
[root CTest](evidence/debian13/root-ctest-retry.txt),
[native повторы](evidence/debian13/native-ctest-retries.txt).

## Follow-up F1–F3

Snapshot `f311e0aa75dac7573ae905295943ced3a876ba5c`.

| Профиль | Сборка | Регрессии |
|---|---|---|
| Debian 13 | Полная профильная сборка и native daemon в Debian 13 | 16/16 целевых. Полный CTest с повторами 259 PASS, 0 FAIL, 1 SKIP |
| Debian 12 | Целевые тестовые binaries | 2/2, analyzer и platform profile |
| Ubuntu 24.04 | Целевые тестовые binaries | 2/2, analyzer и platform profile |
| Ubuntu 26.04 | Целевые тестовые binaries | 2/2, analyzer и platform profile |
| ALT p11 | Целевые тестовые binaries | 3/3, включая ALT topology и scope |

Первый полный CTest Debian 13 profile дал 245 PASS, 1 FAIL и 14 SKIP.
`display_manager_transaction_tests` требовал disposable root и прошёл
при повторе. Ещё 13 тестов прошли в соответствующих root-контекстах,
включая singleton и maintenance preflight с текущим ELF в Debian 13 и
PAM hooks в отдельном opt-in контейнере.
`verified_config_service_native_tests` сохранил SKIP, поскольку
opt-in systemd-контекст для него не запускался.
[Полный результат с повторами](evidence/follow-up/debian13-full-ctest.txt).

`identity_policy_hierarchy_tests` PASS. Контрольные прогоны F1 и F2
падали при возврате исходной логики. Native staged SSH и privileged
unlock сохраняют статус NOT_TESTED. Полные LDAP/SSSD, GUI, native MFA и
package lifecycle не повторялись в рамках follow-up.
[Целевой набор](evidence/follow-up/debian13-targeted-ctest.txt),
[отрицательные контроли](evidence/follow-up/negative-controls.txt).
