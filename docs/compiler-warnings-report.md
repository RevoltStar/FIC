# GCC 13.3: устранение предупреждений

## Условия проверки

Исходная база: `27cf1c6a1ecf83067f3af03b69a999d5588c07b1`, чистое дерево. Сборка всего проекта и тестовых целей выполнена с `FIC_TARGET_PLATFORM=ubuntu-24.04`, GCC 13.3.0, `-Wall -Wextra -Wpedantic`. Контейнер `fic-warnings-gcc13:local` собран из официального GCC 13.3 и зависимостей Debian 12 по `/tmp/fic-warnings-gcc13.Dockerfile`: Ubuntu 24.04 apt-зеркала при подготовке образа оказались недоступны. Это точное совпадение версии компилятора и флагов, но не userspace CI Ubuntu 24.04. Исходный лог: `/tmp/fic-warnings-gcc13-before.log`; итоговый: `/tmp/fic-warnings-gcc13-after-final.log` (временные локальные артефакты, в Git не входят). «Предупреждений» означает все сообщения сборки, в том числе повторения при компиляции одного файла в разных целях. «Уникальных сообщений» означает разные сочетания файла, строки, столбца, категории и текста; «уникальных мест» — разные сочетания файла, строки, столбца и категории.

Исходная команда: `cmake -S /src -B /build -DFIC_TARGET_PLATFORM=ubuntu-24.04 -DCMAKE_CXX_FLAGS='-Wall -Wextra -Wpedantic' && cmake --build /build --parallel 10`. Итоговая: `cmake --build /build --clean-first --parallel 10` на той же конфигурации. Исходники монтировались в контейнер только для чтения; `/build` был отдельным каталогом сборки.

## Сравнение

Предыдущие 2757 предупреждений относились к старому коммиту; исходная база этой задачи дала 2761. Ниже сравниваются только сборки одного и того же исходного HEAD до и после правок.

| Категория | До | После | Устранено | Осталось | Причина оставшихся |
|---|---:|---:|---:|---:|---|
| `-Wmissing-field-initializers` | 1983 | 0 | 1983 | 0 | — |
| `-Wmisleading-indentation` | 403 | 0 | 403 | 0 | — |
| `-Wcomment` | 154 | 0 | 154 | 0 | — |
| `-Wrange-loop-construct` | 59 | 0 | 59 | 0 | — |
| `-Wunused-parameter` | 51 | 0 | 51 | 0 | — |
| `-Wunused-variable` | 29 | 0 | 29 | 0 | — |
| `-Wunused-function` | 27 | 0 | 27 | 0 | — |
| `-Wswitch` | 16 | 0 | 16 | 0 | — |
| `-Wc++20-compat` | 12 | 0 | 12 | 0 | — |
| `-Wdangling-reference` | 10 | 0 | 10 | 0 | — |
| `-Wc++20-extensions` | 7 | 0 | 7 | 0 | — |
| `-Wparentheses` | 5 | 0 | 5 | 0 | — |
| `-Wsign-compare` | 4 | 0 | 4 | 0 | — |
| `-Wunused-local-typedefs` | 1 | 0 | 1 | 0 | — |
| **Итого** | **2761** | **0** | **2761** | **0** | — |

Уникальных сообщений: **1069 → 0**. Уникальных мест: **447 → 0**. По этапам: 1 — 633 предупреждения / 75 мест, 2 — 2039 / 334, 3 — 89 / 38; после исправления в каждом этапе 0.

## Этапы и сохранение поведения

1. Механические правки: оформлены комментарий и управляющие конструкции, добавлены скобки без изменения приоритета, удалены имена реально неиспользуемых параметров и локальный typedef. Семь designated initializers C++20 заменены позиционной инициализацией одноэлементного агрегата; идентификатор `requires` переименован локально. Сигнатуры и значения не менялись.
2. После проверки эквивалентности: пустые значения агрегатных полей явно инициализированы `{}`; числовые и enum sentinels не тронуты. Удалены недостижимые функции/перегрузки, проверенные по всем ссылкам. Сохранены системные вызовы и побочные эффекты, у неиспользуемых результатов убраны только локальные переменные. Исходный неиспользуемый валидатор TCB выявил нарушение текущего контракта; подробности ниже.
3. Исследованы все 38 уникальных мест: 28 `range-loop-construct`, 8 `dangling-reference`, по одному `switch` и `sign-compare`. Удалены лишние копии, временные `std::string` не привязываются к ссылкам, false positives GCC устранены именованием итератора/объекта, намеренная ветвь `switch` выражена явно, индекс переведён в `std::size_t`. Все 38 мест перечислены далее.

`-Wmissing-field-initializers` устранён явными пустыми default member initializers у полей с пустым значением по существующему контракту; текущие профильные и агрегатные тесты прошли. Проверки не подавлены флагами и не ослаблены.

### Подтверждённый дефект TCB

При проверке `DacPlatformConfig` текущий `validateModeAndOwnerCatalog` принимал TCB-хранилище без файлов или без обязательного файла, хотя контракт TCB требует непустой список с хотя бы одним `required`. Система могла принять некорректный профиль платформы и обнаружить отсутствие обязательного credential-файла лишь позже. Неиспользуемый старый валидатор содержал эти ограничения, но не вызывался. Проверка перенесена в действующий валидатор вместе с ограничениями `systemPermissions`. Новый `platform_profile_tests` сначала упал на исходном production-коде (`TCB credential tree without files must be rejected`), затем после исправления проверил пустой список, отсутствие обязательного файла и недопустимые системные права. Это единственное намеренное изменение поведения.

### Проверки

- Полная исходная сборка: PASS, 2761 предупреждение; полная чистая итоговая сборка: PASS, 0 предупреждений. В обеих собраны production и тестовые цели.
- Новый `platform_profile_tests` на исходном production-коде: FAIL по добавленному assertion; после исправления: PASS.
- Выбранные 153 CTest в контейнере с UID 1000 без NSS-записи: 144 PASS, 4 FAIL, 5 SKIP. Отказы: `mode_and_owner_tests` (разыменование `getpwuid` без записи UID), `incident_recovery_group_tests` (NSS), `rollback_executor_tests` (`test identity lookup failed`), `display_manager_transaction_tests` (явно требует root). Все четыре прошли при повторе от root внутри одноразового контейнера. Первые три дополнительно прошли под непривилегированным UID 1000 с NSS-записью, созданной только в контейнере.
- `firewall_provenance_R1`–`R20`, `platform_profile_tests`, PAM, SSH, SSSD, prelogin, policy, incident, device и затронутые GUI tests входят в выборку; результат каждого указан в `/tmp/fic-warnings-targeted-tests.log`, `/tmp/fic-warnings-root-retry.log` и `/tmp/fic-warnings-nss-retry.log`. После добавления двух проверок системных прав `platform_profile_tests` повторно прошёл прямым запуском.
- `git diff --check`: PASS. Исторические SSSD evidence checks подтверждают сохранность исторического набора, но не являются native-проверкой текущего HEAD.

## Исследование мест этапа 3

| Файл и строка до правки | Предупреждение | Результат исследования | Исправление | Проверка |
|---|---|---|---|---|
| `fic-common/fic-policy/src/PolicyTypeValue.cpp:175` | `-Wsign-compare` | корректное поведение, безопасно переписанное | std::size_t для индекса | `полная сборка, policy tests` |
| `fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp:652` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `pam_auth_update_topology_tests` |
| `fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.h:15` | `-Wswitch` | намеренное поведение | явный case с прежним logic_error | `pam_capability_activation_policy_tests` |
| `fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp:1060` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `gnome_system_backend_tests` |
| `fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp:1357` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `gnome_system_backend_tests` |
| `fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp:1830` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `gnome_system_backend_tests` |
| `fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp:747` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `gnome_system_backend_tests` |
| `tests/fic-session-agent/SessionIdentityResolverTests.cpp:271` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `session_identity_resolver_tests` |
| `tests/fic/daemon/AdminAuditTests.cpp:107` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `admin_audit_tests` |
| `tests/fic/daemon/PolicyViolationSeverityTests.cpp:143` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `policy_violation_severity_tests` |
| `tests/fic/incident/IncidentModeTransitionTests.cpp:102` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `incident_mode_transition_tests` |
| `tests/fic/incident/IncidentStateStoreTests.cpp:135` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `incident_state_store_tests` |
| `tests/fic/incident/SessionReadyIncidentTests.cpp:219` | `-Wdangling-reference` | ложноположительная диагностика | строковый литерал через const char* без временного std::string | `session_ready_incident_tests` |
| `tests/fic/incident/SessionReadyIncidentTests.cpp:258` | `-Wdangling-reference` | ложноположительная диагностика | строковый литерал через const char* без временного std::string | `session_ready_incident_tests` |
| `tests/fic/incident/SessionReadyIncidentTests.cpp:269` | `-Wdangling-reference` | ложноположительная диагностика | строковый литерал через const char* без временного std::string | `session_ready_incident_tests` |
| `tests/fic/incident/SessionReadyIncidentTests.cpp:309` | `-Wdangling-reference` | ложноположительная диагностика | строковый литерал через const char* без временного std::string | `session_ready_incident_tests` |
| `tests/fic/modules/dac/ModeAndOwnerTests.cpp:62` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `mode_and_owner_tests` |
| `tests/fic/modules/firewall/FirewallProvenanceTests.cpp:224` | `-Wdangling-reference` | ложноположительная диагностика | именованный итератор | `firewall_provenance_R1–R20` |
| `tests/fic/modules/firewall/FirewallTestFixture.h:77` | `-Wdangling-reference` | ложноположительная диагностика | именованный итератор | `firewall_provenance_R1–R20` |
| `tests/fic/modules/firewall/FirewallTestFixture.h:85` | `-Wdangling-reference` | ложноположительная диагностика | именованный итератор | `firewall_provenance_R1–R20` |
| `tests/fic/modules/identity_access/pam/PamAuthUpdateTopologyManagerTests.cpp:229` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `pam_auth_update_topology_tests` |
| `tests/fic/modules/identity_access/pam/PamAuthUpdateTopologyManagerTests.cpp:850` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `pam_auth_update_topology_tests` |
| `tests/fic/modules/identity_access/pam/PamConfigurationTests.cpp:1777` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `pam_configuration_tests` |
| `tests/fic/modules/identity_access/pam/PamConfigurationTests.cpp:1793` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `pam_configuration_tests` |
| `tests/fic/modules/identity_access/user_creation/UserCreationTests.cpp:172` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `user_creation_tests` |
| `tests/fic/modules/identity_access/user_creation/UserCreationTests.cpp:269` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `user_creation_tests` |
| `tests/fic/modules/net/ssh/SshApplyRollbackTests.cpp:221` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `ssh_apply_rollback_tests` |
| `tests/fic/modules/net/ssh/SshMfaDependencyTests.cpp:253` | `-Wdangling-reference` | ложноположительная диагностика | именованный PolicyRef вместо временного объекта | `ssh_mfa_dependency_tests` |
| `tests/fic/platform/PlatformProfileTests.cpp:714` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `platform_profile_tests` |
| `tests/fic/platform/PlatformProfileTests.cpp:730` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `platform_profile_tests` |
| `tests/fic/platform/PlatformProfileTests.cpp:739` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `platform_profile_tests` |
| `tests/fic/policy/PolicyExecutionPlannerTests.cpp:851` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | ссылка на неизменяемый элемент | `policy_execution_planner_tests` |
| `tests/fic/rollback/RollbackExecutorTests.cpp:377` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `rollback_executor_tests` |
| `tests/fic/rollback/RollbackExecutorTests.cpp:399` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `rollback_executor_tests` |
| `tests/fic/rollback/RollbackExecutorTests.cpp:527` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `rollback_executor_tests` |
| `tests/fic/rollback/RollbackExecutorTests.cpp:537` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `rollback_executor_tests` |
| `tests/fic/rollback/RollbackExecutorTests.cpp:946` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `rollback_executor_tests` |
| `tests/fic/rollback/RollbackExecutorTests.cpp:961` | `-Wrange-loop-construct` | корректное поведение, безопасно переписанное | явная строка по значению | `rollback_executor_tests` |

## Изменённые файлы

- `docs/HANDOFF.md`
- `docs/compiler-warnings-report.md`
- `fic-common/fic-core/src/config/SingleLineFileHandler.cpp`
- `fic-common/fic-core/src/fs/FileHandler.cpp`
- `fic-common/fic-core/src/process/ProcessExecutor.cpp`
- `fic-common/fic-device-db/include/fic/device-db/DB.h`
- `fic-common/fic-policy/include/fic/policy/PolicyApplyResult.h`
- `fic-common/fic-policy/include/fic/policy/PolicyDependency.h`
- `fic-common/fic-policy/include/fic/policy/PolicyTypeValue.h`
- `fic-common/fic-policy/src/PolicyTypeValue.cpp`
- `fic-dick/src/collectors/InfoCollector.cpp`
- `fic-dick/src/daemon/DeviceControlDaemon.cpp`
- `fic-prelogin/src/FrontendProcess.cpp`
- `fic-prelogin/src/PreLoginController.h`
- `fic/src/daemon/PolicyMutationResult.h`
- `fic/src/incident/IncidentController.h`
- `fic/src/incident/IncidentResponseMode.h`
- `fic/src/main.cpp`
- `fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp`
- `fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp`
- `fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp`
- `fic/src/modules/identity_access/pam/PamProviderManagedBlock.h`
- `fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp`
- `fic/src/modules/identity_access/pam/PamTopologyManager.h`
- `fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.h`
- `fic/src/modules/identity_access/user_creation/UserCreationPolicies.cpp`
- `fic/src/modules/net/ssh/SshRuntime.h`
- `fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp`
- `fic/src/modules/oss/display_manager/DisplayManagerConfigTransaction.cpp`
- `fic/src/platform/PlatformCompatibility.cpp`
- `fic/src/platform/PlatformProfile.h`
- `fic/src/policy/execution/PolicyDependencyGraph.cpp`
- `fic/src/rollback/MutationJournal.cpp`
- `fic/src/rollback/MutationRecord.h`
- `fic/src/rollback/PamRollback.h`
- `fic/src/rollback/RollbackExecutor.cpp`
- `fic/src/rollback/SssdJournalPayload.h`
- `fic/src/service/VerifiedConfigServiceActivator.h`
- `fic/src/service/ssh/AltSshServiceFlow.cpp`
- `fic/src/service/ssh/SshListenerProof.cpp`
- `fic/src/service/ssh/SshVerifiedActivationAdapter.h`
- `fic/src/service/ssh/UbuntuSshSocketFlow.cpp`
- `fic/src/service/sssd/SssdDomainScope.cpp`
- `fic/src/service/sssd/SssdServiceAdmission.h`
- `fic/src/service/sssd/SssdTransactionCoordinator.cpp`
- `fic/src/service/sssd/SssdVerifiedInputClosure.cpp`
- `fic/src/session/SessionContainmentBackend.h`
- `tests/fic-session-agent/SessionIdentityResolverTests.cpp`
- `tests/fic/daemon/AdminAuditTests.cpp`
- `tests/fic/daemon/DeviceIncidentEventTests.cpp`
- `tests/fic/daemon/DeviceStartupReadinessTests.cpp`
- `tests/fic/daemon/PolicyViolationSeverityTests.cpp`
- `tests/fic/daemon/UninstallReleaseOrderTests.cpp`
- `tests/fic/incident/IncidentControllerTests.cpp`
- `tests/fic/incident/IncidentModeTransitionTests.cpp`
- `tests/fic/incident/IncidentStateStoreTests.cpp`
- `tests/fic/incident/SessionReadyIncidentTests.cpp`
- `tests/fic/incident/UdevAccessReadinessTests.cpp`
- `tests/fic/modules/dac/ModeAndOwnerTests.cpp`
- `tests/fic/modules/firewall/FirewallProvenanceTests.cpp`
- `tests/fic/modules/firewall/FirewallTestFixture.h`
- `tests/fic/modules/identity_access/pam/PamAuthUpdateTopologyManagerTests.cpp`
- `tests/fic/modules/identity_access/pam/PamCapabilityActivationPolicyTests.cpp`
- `tests/fic/modules/identity_access/pam/PamConfigurationTests.cpp`
- `tests/fic/modules/identity_access/pam/PamManagedPasswordSlotBootstrapTests.cpp`
- `tests/fic/modules/identity_access/pam/PamManagedPasswordSlotsTests.cpp`
- `tests/fic/modules/identity_access/pam/PamPasswordSlotAttachValidatorTests.cpp`
- `tests/fic/modules/identity_access/pam/PamProviderManagedFlagExecutorTests.cpp`
- `tests/fic/modules/identity_access/pam/PamProviderRollbackTests.cpp`
- `tests/fic/modules/identity_access/pam/PamSlotAttachValidatorTests.cpp`
- `tests/fic/modules/identity_access/user_creation/UserCreationTests.cpp`
- `tests/fic/modules/net/ssh/SshApplyRollbackTests.cpp`
- `tests/fic/modules/net/ssh/SshMfaDependencyTests.cpp`
- `tests/fic/modules/oss/desktop_environment/KdeMediaControlsReconcilerTests.cpp`
- `tests/fic/modules/oss/desktop_environment/SessionEventServerTests.cpp`
- `tests/fic/modules/oss/display_manager/DisplayManagerTransactionTests.cpp`
- `tests/fic/modules/oss/grub/GrubPolicyTests.cpp`
- `tests/fic/modules/oss/grub/GrubRollbackJournalTests.cpp`
- `tests/fic/platform/PlatformProfileTests.cpp`
- `tests/fic/policy/PolicyExecutionPlannerTests.cpp`
- `tests/fic/rollback/RollbackExecutorTests.cpp`
- `tests/fic/service/VerifiedConfigServiceNativeTests.cpp`
- `tests/integration/pam-dependencies/AltControlI5.h`

## Ограничения

Проверка в точном userspace Ubuntu 24.04, а также полная native-матрица Debian 12/13, Ubuntu 24.04/26.04 и ALT p11 не проводились. Два лога сборки сохранены локально в `/tmp`; они не являются долговечным артефактом репозитория. Целевой CTest пропустил `package_pam_hooks_tests`, `package_pam_hooks_native`, `sssd_uninstall_inspection_tests`, `sssd_proven_removal_tests` и `device_startup_readiness_tests`; они не объявляются прошедшими.
