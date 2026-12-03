# Совместимость unified MFA, faillock и SSSD — Debian 13

База: `f5d8adfc2251f17d25a2ca386db0ae3bef5b5763`. Production-контракт
координатора, порядок ENABLE/DISABLE, два backend и два MFA journal owner
сохранены. Новых миграций, публичной регистрации, команд или coordinator
journal records нет.

## Результат проверки первоначальных замечаний

| Замечание | Вывод |
|---|---|
| SSH не поддерживает authsucc | Подтверждено. Теперь явный preflight refusal до PAM/SSH/journal mutation; binary fallback сериализации удалён |
| Переключение faillock может оставить несовместимую MFA | Подтверждено всеми пятью production-переходами; не каждый переход возвращал success, но и failed apply мог уже изменить slots |
| После перехода обязательно перестают работать входы | Опровергнуто для пяти воспроизведённых случаев: SSH password/key + OTP и local PAM продолжали работать, но fresh proof, DISABLE и uninstall блокировались |
| SSSD default=ignore эквивалентен fail-fast | Опровергнуто для provider outage: ошибка провайдера может попасть в authfail как ошибка пароля |
| Обычные параметры точно работают при активной MFA | Обнаружена связанная проблема общего verifier; исправлен выбор composite flow proof, trust/semantic checks сохранены |
| Любой повторный apply/DISABLE автоматически завершит recovery | Неверно. Есть retryable phases и сохранённые RecoveryRequired states; таблица ниже |

## Baseline: реальные production policy paths

Использованы исходные DEB 0.1.4, реальные daemon/CLI, OpenSSH и libpam в
одноразовых контейнерах. Значение менялось через `policy set`, состояние —
через `enable/apply/disable`. Результат set не подменял результат apply.

| Переход при активной MFA | CLI apply/disable | Actual topology | password+OTP / key+OTP / local PAM | MFA reapply / DISABLE | apt remove |
|---|---|---|---|---|---|
| none -> preauth_required | failure (1) | slots изменены, common-auth/dedicated bytes прежние | PASS / PASS / PAM0 | failure / failure | failure (100) |
| preauth_required -> none | success (0) | faillock slots нейтрализованы, dedicated прежний | PASS / PASS / PAM0 | failure / failure | failure (100) |
| preauth_required -> preauth_requisite | failure (1) | strategy slots изменены до failed postcondition | PASS / PASS / PAM0 | failure / failure | failure (100) |
| preauth_requisite -> preauth_required | failure (1) | strategy slots изменены до failed postcondition | PASS / PASS / PAM0 | failure / failure | failure (100) |
| preauth_required -> authsucc | failure (1) | strategy slots изменены; полный PAM proof также не проходит | PASS / PASS / PAM0 | failure / failure | failure (100) |

Во всех пяти случаях MFA owners остались Applied/active, не были автоматически
удалены или приняты заново. Полные sanitized результаты, точные ошибки и
owner states: [baseline/](baseline/). Неизменные common-auth bytes не означают
неизменную effective topology: они включают изменяемые faillock slot files.

## Решение для authsucc

Выбрано явное ограничение совместимости. Совместная MFA поддерживает
`none`, `preauth_required`, `preauth_requisite`; `authsucc` отклоняется до
adapter admission и journal prepare. Пользовательская стратегия не меняется.
Journal validator по-прежнему не принимает authsucc в SSH owner. Для двух
поддерживаемых стратегий сериализация/разбор явные, без преобразования
неизвестного значения в preauth_requisite.

Причина не в невозможности вызвать authsucc. Узкий эксперимент поставил
строгий authsucc **после OTP**, сохранил preauth в обеих стадиях и исключил
reset из password stage. Настоящий OpenSSH подтвердил tally 0->1 для bad
password, 1->1 для bad OTP после правильного пароля и после ключа, 1->0
при полном успехе и отказ key+OTP заблокированной учётной записи.
[Результат эксперимента](prototype/authsucc-post-otp.json).

Но это не доказательство production-совместимости двух backend. Пробная
production-интеграция дошла до SSH Applied, затем существующий System PAM
verifier отказал: `pam_faillock authsucc resets the tally on a path that
finally fails authentication`. При активной standalone
`deny_empty_password_login` её поздний guard остаётся после authsucc, хотя
MFA имеет собственный более ранний guard. Корректная поддержка этой композиции
потребовала бы отдельного согласования порядка/владения standalone guard,
success accounting и composed proof, а также запрета обратного нарушения
этой композиции другой политикой. Простого изменения allowlist недостаточно.

Это не утверждение, что полная поддержка невозможна или обязательно требует
новой journal schema. В этом follow-up выбран разрешённый консервативный
контракт вместо расширения System PAM core и межполитической композиции.
Экспериментальная поддержка не включена в production и не выдана за PASS.
[Отказ совместного prototype](prototype/authsucc-joint-refusal.json).
System PAM core по-прежнему имеет собственную поддержку трёх стратегий в
доказанных им композициях; её семантика здесь не переписывалась.

## Матрица совместимости и изменений

| Исходная конфигурация | Unified MFA |
|---|---|
| Faillock отсутствует | Поддерживается, password tally не ведётся |
| preauth_required | Поддерживается |
| preauth_requisite | Поддерживается |
| authsucc | Явный отказ до PAM/SSH/journal mutation; стратегия сохранена |

| Операция при Applied SSH owner (включая SSH-only partial ENABLE) | Контракт |
|---|---|
| Reapply той же presence/strategy | Разрешён; manager ownership и structural proof обязательны |
| Включить отсутствовавший faillock | Отказ до journal prepare и физических изменений |
| Отключить имевшийся faillock | Отказ до release и status save |
| Сменить стратегию | Отказ до journal prepare и физических изменений |
| Менять обычные параметры, например failed_authentication_attempts | Не запрещается этим guard; действуют прежние parameter proofs |
| DISABLE MFA | Штатный двухфазный lifecycle сохранён |
| Изменить faillock после доказанного release/ACK MFA | Разрешён прежним backend |
| Незавершённый/неподтверждённый SSH owner | RecoveryRequired, мутация faillock запрещена |

`policy set` по-прежнему сохраняет запрошенное значение конфигурации;
отказ последующего apply не откатывает этот отдельный successful set.
Гарантия отсутствия мутации относится к PAM/SSH topology и ownership journal.

Ограничение опирается на private journal owner, а не PolicyRegistry.
`PamCapabilityActivationPolicy` держит уже взятый identity mutex, затем SSH
mutex и существующий PAM provider lease до конца операции. Production rollback
для lockout берёт тот же порядок. Нового lock domain нет. Uninstall после
SSH/System release проходит прежним графом; providers не снимаются раньше MFA.

При активном System PAM owner неизменённый faillock reapply использует
существующий **полный System MFA verifier**, после manager ownership/strategy
proof. Старый общий verifier lockout ошибочно классифицировал обязательный
MFA empty-token guard как ещё одного позднего primary provider. Проверка не
пропускается и не заменяется проверкой строк: применяется более полный
существующий proof. При SSH-only ownership без System PAM работает прежний
lockout verifier.

## SSSD semantics

В dedicated SSH renderer заменён только error control pam_sss:
`[success=N auth_err=ignore user_unknown=ignore default=die]`.
Numeric jump и password/key stage separation сохранены. Forward-pass form
не менялась. Stock `/usr/share/pam-configs/sss` не меняется.

* Неуспех обоих password providers с auth_err/user_unknown достигает ровно
  одного authfail. Для локального пользователя успех pam_unix обходит SSSD.
* PAM_AUTHINFO_UNAVAIL и другие provider errors немедленно завершают password
  stage и не становятся ошибкой пароля. Symbolic SSH proof теперь явно
  запрещает provider-unavailable paths, достигающие authfail.
* OTP stage не запускает pam_sss authentication и не делает password accounting.
  Унаследованные account/session правила остаются отдельным обязательством.
* Offline cached success от SSSD является успехом primary provider, а не
  provider outage. Это проверялось отдельно на настоящем LDAP/SSSD.
* Существующий verified MFA contract требует `cache_credentials=false`.
  Эксперимент с cache=true проверяет фактическую PAM/SSH semantics, но выходит
  за поддерживаемую конфигурацию: reapply обязан отказать. Затем исходный
  cache=false восстанавливается и повторно доказывается.

Использован существующий loopback TLS/LDAP fixture и настоящий pam_sss для
одного квалифицированного LDAP пользователя: online login, wrong password,
LDAP outage без cache, локальный Unix во время outage, восстановление и
пробный offline cache. Это не AD/FreeIPA и не утверждение обо всех доменных
сценариях. Дополнительный libpam dispatcher probe моделирует auth_err,
user_unknown, authinfo_unavail, system_err и cred_insufficient для точной
проверки control/tally; он не выдаётся за настоящий доменный вход или FIC
production topology proof.

## Recovery: что действительно поддерживается

| SSH phase | Apply MFA | DISABLE MFA | Ordinary SSH operation | Uninstall | После process restart |
|---|---|---|---|---|---|
| PreparingEnable | RecoveryRequired | Отказ preflight | Отказ | Отказ admission | Record/receipts сохраняются; blind adoption нет |
| Applied | Fresh SSH/PAM proofs; отсутствующий backend создаётся лишь при доказанном отсутствии ownership | Durable DISABLE, штатный release | Только при согласованных desired state/receipt/topology | Штатный graph/fence | Typed owner загружается и проверяется заново |
| PreparingRelease | RecoveryRequired | Отказ при недоказанном эффекте | Отказ | RecoveryRequired | Partial publication не объявляется no-effect |
| SshReleased | RecoveryRequired | Возможен resume при точных publication/remnant receipts и fresh runtime/drain proof | Блокируется до terminal ACK | В уже UNINSTALLING возможен proven resume; Installed prepare отказывает | Phase и receipts остаются теми же |
| AwaitingDisable | RecoveryRequired | Physical absence + durable DISABLE -> повторный ACK | Блокируется до ACK | Installed prepare отказывает; не обещается универсальный uninstall recovery | Не теряет active provenance при failed ACK |
| Released | Может начать новый ENABLE при валидном desired state и пустом backend | Проверяет отсутствие | Работает при согласованном desired state | Final no-owner absence proof | Terminal history сохранена |

Ошибку перед backend (`nativeStep`) нельзя отождествлять с ошибкой после начала
публикации. Existing SSH transaction tests проверяют no-effect abort,
Prepared отказ без слепого восстановления, runtime и journal failures.
Расширенный typed journal test проверяет сериализацию обеих допустимых стратегий,
отказ authsucc, partial-owner guard, restart в SshReleased/AwaitingDisable,
реальную pre-install ошибку persistence ACK (недоступный для записи каталог), сохранение active record и успешный terminal
ACK после восстановления записи. Универсального recovery engine не добавлено. Post-rename uncertainty не
приравнивается к этому pre-install failure: недоказанная journal/witness пара
по-прежнему блокирует операции, а не разрешает слепой ACK retry.

## Изменённые области

| Файлы | Зачем |
|---|---|
| PamMfaCompatibility.{h,cpp} | Один read-only private-owner guard presence/strategy |
| PamCapabilityActivationPolicy.{h,cpp}, PamOptionPolicy.{h,cpp} | Guard/locks до мутации; правильный composite proof неизменённого reapply и параметров |
| PamCapabilityVerifier.{h,cpp}, PamSystemMfaTopology.{h,cpp} | Optional existing StructuralProof после неизменённых provider checks; весь прежний scope проверяется canonical MFA auth/account proofs, включая legacy sshd envelope; каталог клиентских routes не расширен |
| RollbackExecutor.{h,cpp} | Такой же production guard перед lockout release |
| SshMfaPolicy.cpp | Явная сериализация/разбор и ранняя диагностика authsucc |
| PamMfaTopology.cpp | SSSD fail-fast только dedicated SSH form |
| PamControlFlowAnalyzer.cpp | Контракт provider error не достигает authfail в password stage |
| MutationJournalTests.cpp, Probe.cpp, policy fixture | Roundtrip/guard/recovery/SSSD regressions; fixture runtime lock directory |
| tests/CMakeLists.txt, native CMakeLists.txt | Нужные shared source dependencies без новых production framework |
| unified_cases.py, d13_mfa_native.py, run-deb.sh, outcome.c | Стратегии, переходы, raw counters, local/domain native cases и deterministic error probe |
| r2_auth.py | Только достаточный timeout для полного unified gate в прежнем LDAP fixture |
| HANDOFF и MFA docs | Точный compatibility/recovery contract и ссылки на evidence |

## Validation и evidence

Финальная полная сборка `cmake --build build-mfa-check -j2` — PASS.
Целевые CTest — **20/20 PASS**, отдельные SSH runtime/verified activation —
**2/2 PASS** вне sandbox (тестам нужен рабочий runtime socket). Логи:
[host/](host/). Полный CTest с семью прежними environment failures и матрица
пяти дистрибутивов не запускались.

| Native gate на финальных DEB | Результат / evidence |
|---|---|
| none | [PASS](acceptance/none/unified-results.json): обе SSH chains, негативные случаи, один OTP prompt, local PAM, reapply, DISABLE, apt remove |
| preauth_required | [PASS](acceptance/preauth_required/unified-results.json): то же + точный tally, lockout обеих chains, параметры deny 3->4->3 |
| preauth_requisite | [PASS](acceptance/preauth_requisite/unified-results.json): то же + точный tally и lockout |
| authsucc | [PASS отказа](acceptance/authsucc-refusal/unified-results.json): без PAM/SSH/journal мутаций, затем apt remove; вход с unified MFA этой стратегии не заявляется |
| LDAP/SSSD + preauth_required | [PASS](acceptance/sssd/unified-results.json): реальные domain password/key+OTP, online/outage/cache experiment, local Unix при outage, cache=false restore/reapply, DISABLE и apt remove |
| DISABLE -> смена required на requisite -> ENABLE | [PASS](acceptance/admin-sequence/followup-results.json): публичный strategy apply, обе SSH chains, повторный DISABLE, apt remove |
| Пять запрещённых переходов + SSH-only partial | [6/6 PASS](guard/): отказ до мутаций, точное равенство файлов/journal, обе SSH chains/local PAM, reapply/DISABLE/remove |

При выключенном faillock lockout не настроен: это N/A, а не SKIP/PASS
несуществующей блокировки. В поддерживаемых конфигурациях проверены неверный
пароль, неверный OTP после пароля/ключа, отсутствие OTP/registration, один OTP
prompt, полная успешная MFA и предусмотренный success reset. Native uninstall
подтверждает terminal состояния обоих owners и прежний release ordering.
`commands.log` в acceptance содержит реальные package manager результаты;
`isolation.json` — image ID, отсутствие host mounts/binds и network=none.
Immutable финальные DEB/ELF идентифицированы [artifacts.sha256](artifacts.sha256).
Базовые и guard runs до последнего исправления parameter verifier отделены от
финальной acceptance matrix: guard implementation после них не менялся.

SSSD control probe: legacy default=ignore для всех пяти ошибок дал PAM6 и
новый tally=1. Новый control оставляет auth_err/user_unknown с tally=1,
а authinfo_unavail/system_err/cred_insufficient дают соответственно PAM9/4/8,
tally=0. Настоящий LDAP outage дал PAM9, tally 1->1; восстановление и успешная
MFA — reset до 0. [Реальный unknown-user probe](acceptance/sssd/sssd-unknown.json)
дал PAM10 (PAM_USER_UNKNOWN): token задан test module, pam_sss использует
production `use_first_pass`. Он выполнен отдельно в том же финальном SSSD
контейнере, идентичный probe включён в fixture для следующих запусков. Naked
pam_sss без token/use_first_pass возвращал PAM28; это другой conversation
contract, он не подменяет production result.

Воспроизведение (использовать собранные реальные FIC DEB и guarded runtime
image из существующей инфраструктуры):

```sh
export FIC_D13_MFA_PACKAGE_LIFECYCLE=unified
export FIC_D13_MFA_PROBE=/path/to/d13_mfa_probe
export FIC_D13_MFA_SSH_MODULE=/path/to/pam_fic_ssh_stage.so
export FIC_D13_INCIDENT_PAM_MODULE=/path/to/pam_fic_access.so
export FIC_D13_SSH_CUTOVER_DRIVER=/path/to/openssh_native_driver
export FIC_D13_SSH_CUTOVER_SCOPE=local
export FIC_MFA_FAILLOCK_STRATEGY=preauth_required
bash tests/integration/package-lifecycle/run-deb.sh \
  localhost/fic-d13-mfa-nss-runtime:local /path/to/DEBS d13_mfa_native.py
```

Повторить с `none`, `preauth_requisite`, `authsucc`. Для переходов задать
`FIC_MFA_FOLLOWUP_CASE=none:preauth_required`, `preauth_required:none`,
`preauth_required:preauth_requisite`, `preauth_requisite:preauth_required`,
`preauth_required:authsucc`, `partial:preauth_required:preauth_requisite`.
Ветвь required->requisite дополнительно проверяет успешную смену **после**
DISABLE MFA и новый ENABLE с реальными входами. `audit:` prefix предназначен
только для воспроизведения baseline на старых пакетах, не является acceptance.
Для настоящего LDAP задать `FIC_D13_MFA_PACKAGE_LIFECYCLE=unified-sssd` и
`FIC_D13_SSH_CUTOVER_SCOPE=sssd`. `probe_unknown_sssd` требует этот fixture.

Целевая host команда (20 тестов):

```sh
ctest --test-dir build-mfa-check --output-on-failure -R '^(ssh_policy_static_checks|pam_packaging_static_checks|pam_provider_rollback_tests|pam_provider_managed_entry_executor_tests|pam_provider_managed_flag_executor_tests|mutation_journal_tests|rollback_executor_tests|pam_configuration_tests|pam_control_flow_analyzer_tests|pam_system_mfa_topology_tests|pam_auth_update_topology_tests|pam_password_wiring_tests|pam_capability_activation_policy_tests|identity_policy_hierarchy_tests|ssh_apply_rollback_tests|ssh_mfa_dependency_tests|uninstall_release_order_tests|d13_mfa_topology_tests|d13_mfa_ssh_stage_tests|pam_mfa_coordinator_tests)$'
ctest --test-dir build-mfa-check --output-on-failure -R '^(ssh_runtime_tests|ssh_verified_activation_tests)$'
```

Python compilation, `bash -n` изменённого runner и `git diff --check` выполнены.
Новые recovery проверки — unit/contract/fault injection, а не утверждение о
native process-kill recovery каждой фазы. Native gate сохраняет прежние
apply/release/ACK faults; расширенного универсального recovery нет.

## Источники и границы

Изучены Git history `f858cf84` (preauth обеих SSH stages), `0043d6e3`
(first publication proof), `af9a8706` (System MFA core) и текущие release/journal
implementation. Первоначальное ограничение authsucc было явным, а не обещанием
эквивалентности success accounting между отдельными PAM authentication calls.

Authoritative upstream:

* [Linux-PAM v1.7.0 pam_faillock.c](https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.0/modules/pam_faillock/pam_faillock.c): authsucc проверяет/сбрасывает tally; account entry point также сбрасывает tally.
* [Linux-PAM v1.7.0 pam_faillock(8)](https://raw.githubusercontent.com/linux-pam/linux-pam/v1.7.0/modules/pam_faillock/pam_faillock.8.xml): preauth/authfail/authsucc имеют разные позиции и обязанности.
* [Debian OpenSSH 10.0p1-7+deb13u4 auth-pam.c](https://sources.debian.org/src/openssh/1:10.0p1-7%2Bdeb13u4/auth-pam.c/): password и keyboard-interactive выполняют отдельные вызовы PAM authentication; нельзя считать успешный password stage полной MFA.
* [Debian sshd_config(5)](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html): AuthenticationMethods задаёт упорядоченные цепочки методов.
* [SSSD pam_sss(8) source](https://github.com/SSSD/sssd/blob/master/src/man/pam_sss.8.xml): use_first_pass и PAM return codes; значения проверены настоящим pam_sss.
* [SSSD cached authentication design](https://sssd.io/design-pages/cached_authentication.html): историческая design page, не текущая спецификация; выводы об окружении подтверждены native experiment, а не приняты из design page.

Host PAM/sshd/security state не менялись. Все реальные входы и установки/удаления
пакетов выполнялись только в disposable Debian 13. Публичная MFA остаётся
закрытой: unlock bridge, Grace B и remaining alternative-route gates вне scope.
Пять дистрибутивов и семь прежних host environment failures не пересматривались.
