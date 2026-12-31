find_package(Python3 COMPONENTS Interpreter)
find_package(Threads REQUIRED)
find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core)

add_executable(prelogin_controller_tests fic/incident/PreLoginControllerTests.cpp)
target_include_directories(prelogin_controller_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/src)
target_link_libraries(prelogin_controller_tests PRIVATE fic-prelogin-core Threads::Threads)
add_test(NAME prelogin_controller_tests COMMAND prelogin_controller_tests)
add_executable(prelogin_texts_tests fic/incident/PreLoginTextsTests.cpp)
target_link_libraries(prelogin_texts_tests PRIVATE fic-prelogin-core)
target_compile_definitions(prelogin_texts_tests PRIVATE FIC_LANG_DIR="${CMAKE_SOURCE_DIR}/fic/src/resources/lang")
add_test(NAME prelogin_texts_tests COMMAND prelogin_texts_tests)
add_executable(prelogin_daemon_fixture fic/incident/PreLoginDaemonFixture.cpp)
target_include_directories(prelogin_daemon_fixture PRIVATE ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/src)
target_link_libraries(prelogin_daemon_fixture PRIVATE fic-prelogin-core)
# Pure conversation contract test: no pam_start and no system mutation.
enable_language(C)
add_executable(pam_native_consumer_probe integration/pam-c2/fic_pam_probe.c)
target_include_directories(pam_native_consumer_probe PRIVATE ${FIC_ACCESS_PAM_INCLUDE_DIR})
target_link_libraries(pam_native_consumer_probe PRIVATE ${FIC_ACCESS_PAM_LIBRARY})
add_test(NAME pam_native_consumer_conversation_tests COMMAND pam_native_consumer_probe --conversation-test)
set_tests_properties(pam_native_consumer_conversation_tests PROPERTIES LABELS "unit")
add_executable(prelogin_pam_probe fic/incident/PreLoginPamProbe.cpp)
target_include_directories(prelogin_pam_probe PRIVATE ${FIC_ACCESS_PAM_INCLUDE_DIR})
target_link_libraries(prelogin_pam_probe PRIVATE ${FIC_ACCESS_PAM_LIBRARY})
if(FIC_PRELOGIN_GRAPHICS)
    find_package(Qt6 REQUIRED COMPONENTS Test)
    add_executable(prelogin_frontend_process_tests fic/incident/PreLoginFrontendProcessTests.cpp)
    target_link_libraries(prelogin_frontend_process_tests PRIVATE fic-prelogin-core)
    target_compile_definitions(prelogin_frontend_process_tests PRIVATE FIC_LANG_DIR="${CMAKE_SOURCE_DIR}/fic/src/resources/lang")
    add_test(NAME prelogin_frontend_process_tests COMMAND prelogin_frontend_process_tests)
    add_executable(prelogin_qt_view_tests fic/incident/QtPreLoginViewTests.cpp)
    target_link_libraries(prelogin_qt_view_tests PRIVATE fic-prelogin-view Qt6::Test fic-core)
    target_compile_definitions(prelogin_qt_view_tests PRIVATE FIC_LANG_DIR="${CMAKE_SOURCE_DIR}/fic/src/resources/lang")
    add_test(NAME prelogin_qt_view_tests COMMAND prelogin_qt_view_tests)
    set_tests_properties(prelogin_qt_view_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()

# Several tests compile daemon sources directly instead of consuming
# fic-platform, so they need the generated part of the public platform header.
include_directories(${CMAKE_BINARY_DIR}/fic/generated/include)

if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_research_evidence_checks
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/sssd-research/check-evidence.py)
    add_test(NAME prelogin_package_lifecycle_tests
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/prelogin/PackageLifecycleTests.py
            ${CMAKE_SOURCE_DIR})
    add_test(
        NAME device_control_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/device-control/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME path_layout_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/common/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME ssh_policy_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic/modules/net/ssh/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME platform_profile_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic/platform/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME pam_packaging_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/PamPackagingChecks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(NAME desktop_package_release_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/integration/desktop/DesktopPackageReleaseChecks.py ${CMAKE_SOURCE_DIR})
    add_test(
        NAME incident_state_lifecycle_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/IncidentStateLifecycleChecks.py
    )
    add_test(NAME hardware_inventory_packaging_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/integration/package-lifecycle/hardware_inventory_packaging.py)
    set_tests_properties(hardware_inventory_packaging_checks PROPERTIES SKIP_RETURN_CODE 77 LABELS packaging)
    add_test(
        NAME notification_packaging_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/notification-packaging-checks.py.in
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME gui_runtime_compliance_static_checks
        COMMAND bash
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/gui-runtime-compliance-test.sh
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME corresponding_source_contract_tests
        COMMAND bash
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/corresponding-source-test.sh
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME firewall_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic/modules/firewall/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME module_ui_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic-gui/policies/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME session_agent_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic-session-agent/static_checks.py
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME session_agent_install_layout_tests
        COMMAND bash
                ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/session-agent-layout-test.sh
                ${CMAKE_BINARY_DIR}
    )
    add_test(
        NAME desktop_environment_architecture_static_checks
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic/modules/oss/desktop_environment/static_checks.py.in
                ${CMAKE_SOURCE_DIR}
    )
    add_test(
        NAME cli_device_id_argument_tests
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/fic-cli/device_id_cli_tests.py.in
                $<TARGET_FILE:fic-cli>
    )
endif()

add_test(
    NAME cli_bash_completion_tests
    COMMAND bash
            ${CMAKE_CURRENT_SOURCE_DIR}/fic-cli/completion_tests.sh
            ${CMAKE_SOURCE_DIR}/fic/src/resources/completion/fic
            ${CMAKE_SOURCE_DIR}/fic-cli/src/main.cpp
)

add_test(
    NAME fic_gui_license_info
    COMMAND bash
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/fic-gui-license-info-test.sh
            $<TARGET_FILE:fic-gui>
)

add_executable(module_registry_tests
    fic-gui/policies/ModuleRegistryTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/audit/AUDIT.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/audit/logging/Logging.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/audit/logging/policies/AUDIT_log_level.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/GLOBAL.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/system_settings/SystemSettings.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/system_settings/policies/GLOBAL_lang.cpp
)
target_include_directories(module_registry_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(module_registry_tests PRIVATE fic-core fic-policy)
add_test(NAME module_registry_tests COMMAND module_registry_tests)

add_executable(policy_execution_planner_tests
    fic/policy/PolicyExecutionPlannerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyApplication.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyExecutionPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/GLOBAL.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/lock_settings/GLOBAL_incident_response_mode.cpp
)
target_include_directories(policy_execution_planner_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(policy_execution_planner_tests PRIVATE fic-core fic-policy)
add_test(NAME policy_execution_planner_tests COMMAND policy_execution_planner_tests)

add_executable(module_descriptor_tests
    fic-gui/policies/ModuleDescriptorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/ModuleDescriptor.cpp
)
target_include_directories(module_descriptor_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
add_test(NAME module_descriptor_tests COMMAND module_descriptor_tests)

add_executable(policy_descriptor_tests
    fic-gui/policies/PolicyDescriptorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/PolicyDescriptor.cpp
)
target_include_directories(policy_descriptor_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
add_test(NAME policy_descriptor_tests COMMAND policy_descriptor_tests)

add_executable(policy_service_tests
    fic-gui/policies/PolicyServiceTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/services/PolicyService.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/ModuleDescriptor.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/PolicyDescriptor.cpp
)
target_include_directories(policy_service_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(policy_service_tests PRIVATE Qt${QT_VERSION_MAJOR}::Core fic-ipc)
add_test(NAME policy_service_tests COMMAND policy_service_tests)

add_executable(policy_mutation_result_tests
    fic/daemon/PolicyMutationResultTests.cpp
)
target_include_directories(policy_mutation_result_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(policy_mutation_result_tests PRIVATE fic-ipc)
add_test(NAME policy_mutation_result_tests COMMAND policy_mutation_result_tests)

add_executable(policy_violation_severity_tests
    fic/daemon/PolicyViolationSeverityTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryMutation.cpp
)
target_include_directories(policy_violation_severity_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(policy_violation_severity_tests PRIVATE fic-core fic-policy)
add_test(NAME policy_violation_severity_tests COMMAND policy_violation_severity_tests)

add_executable(cli_policy_set_tests
    fic-cli/PolicySetCommandTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-cli/src/PolicySetCommand.cpp
)
target_include_directories(cli_policy_set_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-cli/src
)
add_test(NAME cli_policy_set_tests COMMAND cli_policy_set_tests)

add_executable(cli_policy_severity_tests
    fic-cli/PolicySeverityCommandTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-cli/src/PolicySetCommand.cpp
)
target_include_directories(cli_policy_severity_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-cli/src
)
add_test(NAME cli_policy_severity_tests COMMAND cli_policy_severity_tests)

add_executable(device_id_parser_tests
    fic-cli/DeviceIdParserTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-cli/src/DeviceIdParser.cpp
)
target_include_directories(device_id_parser_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-cli/src
)
add_test(NAME device_id_parser_tests COMMAND device_id_parser_tests)

add_executable(firewall_tests
    fic/modules/firewall/FirewallTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp

    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(firewall_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(firewall_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME firewall_tests COMMAND firewall_tests)

add_executable(firewall_incident_profile_tests
    fic/modules/firewall/FirewallIncidentProfileTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(firewall_incident_profile_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(firewall_incident_profile_tests PRIVATE fic-core fic-policy fic-platform Threads::Threads)
add_test(NAME firewall_incident_profile_tests COMMAND firewall_incident_profile_tests)

# Replay the same legacy API regressions against base and current backend.
add_executable(firewall_legacy_proof_tests
    fic/modules/firewall/FirewallLegacyProofTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(firewall_legacy_proof_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(firewall_legacy_proof_tests PRIVATE fic-core fic-policy fic-platform Threads::Threads)
foreach(scenario C14 C15 F13)
    add_test(NAME firewall_legacy_proof_${scenario} COMMAND firewall_legacy_proof_tests ${scenario})
endforeach()

add_executable(gsettings_value_parser_tests
    fic/modules/oss/desktop_environment/GSettingsValueParserTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/GSettingsValueParser.cpp
)
target_include_directories(gsettings_value_parser_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(NAME gsettings_value_parser_tests COMMAND gsettings_value_parser_tests)

add_executable(controlled_desktop_environments_tests
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopEnvironment.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/OSS_controlled_desktop_environments.cpp
    fic/modules/oss/desktop_environment/ControlledDesktopEnvironmentsTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/ControlledDesktopEnvironmentsPolicyTypeValue.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(controlled_desktop_environments_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(controlled_desktop_environments_tests PRIVATE fic-policy fic-core)
add_test(NAME controlled_desktop_environments_tests
         COMMAND controlled_desktop_environments_tests)

add_executable(session_event_server_tests
    fic/modules/oss/desktop_environment/SessionEventServerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionEventServer.cpp
)
target_include_directories(session_event_server_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(NAME session_event_server_tests COMMAND session_event_server_tests)

add_executable(session_aware_policy_tests
    fic/modules/oss/desktop_environment/SessionAwarePolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopEnvironment.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/SessionAwareDesktopEnvironmentPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/KdeSessionTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/OSS_absence_of_uncontrolled_desktop_environments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(session_aware_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(session_aware_policy_tests PRIVATE fic-policy fic-core)
add_test(NAME session_aware_policy_tests COMMAND session_aware_policy_tests)

add_executable(desktop_global_config_reconciler_tests
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    fic/modules/oss/desktop_environment/DesktopGlobalConfigReconcilerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/FlySystemBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopGlobalConfigReconciler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(desktop_global_config_reconciler_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(desktop_global_config_reconciler_tests PRIVATE
    fic-policy fic-core)
add_test(NAME desktop_global_config_reconciler_tests
         COMMAND desktop_global_config_reconciler_tests)

add_executable(gnome_system_backend_tests
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    fic/modules/oss/desktop_environment/GnomeSystemBackendTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(gnome_system_backend_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(gnome_system_backend_tests PRIVATE fic-core fic-policy fic-platform)
add_test(NAME gnome_system_backend_tests COMMAND gnome_system_backend_tests)

# Explicit disposable-container probe; never part of ordinary host CTest.
add_executable(gnome_journal_native_probe
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    integration/desktop/gnome-journal-native-driver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(gnome_journal_native_probe PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(gnome_journal_native_probe PRIVATE fic-core fic-policy fic-platform)

add_executable(fly_system_backend_tests
    fic/modules/oss/desktop_environment/FlySystemBackendTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/FlySystemBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(fly_system_backend_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(fly_system_backend_tests PRIVATE fic-policy fic-core)
add_test(NAME fly_system_backend_tests COMMAND fly_system_backend_tests)
add_executable(screenlock_timeout_global_tests
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    fic/modules/oss/desktop_environment/ScreenlockTimeoutGlobalTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopEnvironment.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopGlobalConfigReconciler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/SessionAwareDesktopEnvironmentPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/KdeSessionTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/OSS_screenlock_timeout.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/ScreenLockTimeoutHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/GnomeScreenLockTimeoutHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/KdeScreenLockTimeoutHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/XfceScreenLockTimeoutHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/FlyScreenLockTimeoutHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/GnomeBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/GSettingsValueParser.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/KdeBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/KdeScreenLockerRuntimeContextResolver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/XfceBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/FlyBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(screenlock_timeout_global_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(screenlock_timeout_global_tests PRIVATE
    FIC_XFCONF_INSPECT_PATH="${FIC_SESSION_AGENT_BINDIR}/fic-xfconf-inspect")
target_link_libraries(screenlock_timeout_global_tests PRIVATE fic-core fic-policy)
add_test(NAME screenlock_timeout_global_tests COMMAND screenlock_timeout_global_tests)

add_executable(kde_runtime_context_tests
    fic/modules/oss/desktop_environment/KdeRuntimeContextTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/KdeSessionTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/KdeBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/KdeScreenLockerRuntimeContextResolver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(kde_runtime_context_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(kde_runtime_context_tests PRIVATE fic-core)
add_test(NAME kde_runtime_context_tests COMMAND kde_runtime_context_tests)

add_executable(kde_media_controls_tests
    fic/modules/oss/desktop_environment/KdeMediaControlsReconcilerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(kde_media_controls_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(kde_media_controls_tests PRIVATE fic-policy fic-core)
add_test(NAME kde_media_controls_tests COMMAND kde_media_controls_tests)

add_executable(session_setting_reconciler_tests
    fic/modules/oss/desktop_environment/SessionSettingReconcilerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(session_setting_reconciler_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(session_setting_reconciler_tests PRIVATE fic-core)
add_test(NAME session_setting_reconciler_tests
         COMMAND session_setting_reconciler_tests)

add_executable(xfce_backend_tests
    fic/modules/oss/desktop_environment/XfceBackendTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/XfceBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
)
target_include_directories(xfce_backend_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(xfce_backend_tests PRIVATE
    FIC_XFCONF_INSPECT_PATH="${FIC_SESSION_AGENT_BINDIR}/fic-xfconf-inspect")
target_link_libraries(xfce_backend_tests PRIVATE fic-core)
add_test(NAME xfce_backend_tests COMMAND xfce_backend_tests)

add_executable(session_ready_retry_tests
    fic-session-agent/SessionReadyRetryTests.cpp
)
target_include_directories(session_ready_retry_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-session-agent/src
)
add_test(NAME session_ready_retry_tests COMMAND session_ready_retry_tests)

add_executable(session_ready_validation_tests
    fic/modules/oss/desktop_environment/SessionReadyValidationTests.cpp
)
target_include_directories(session_ready_validation_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(NAME session_ready_validation_tests COMMAND session_ready_validation_tests)

add_test(
    NAME packaging_build_resource_tests
    COMMAND bash
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/build-resources-test.sh
)

add_test(
    NAME private_client_permissions_tests
    COMMAND bash
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/private-client-permissions-test.sh
)
set_tests_properties(private_client_permissions_tests PROPERTIES LABELS "static")

add_test(
    NAME deb_binary_depends_tests
    COMMAND bash
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/packaging/deb-binary-depends-test.sh
)

add_test(
    NAME version_contract_tests
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/common/version/version-contract-test.sh
)
add_test(
    NAME release_contract_tests
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/common/version/release-contract-test.sh
)

add_executable(build_info_tests common/version/BuildInfoTests.cpp)
target_link_libraries(build_info_tests PRIVATE fic-version)
add_test(NAME build_info_tests COMMAND build_info_tests)

add_executable(runtime_paths_tests common/core/runtime/RuntimePathsTests.cpp)
target_link_libraries(runtime_paths_tests PRIVATE fic-core fic-device-db)
add_test(NAME runtime_paths_tests COMMAND runtime_paths_tests)

add_executable(exclusive_pid_lock_tests common/core/process/ExclusivePidLockTests.cpp)
target_link_libraries(exclusive_pid_lock_tests PRIVATE fic-core)
add_test(NAME exclusive_pid_lock_tests COMMAND exclusive_pid_lock_tests)

add_executable(session_agent_client_tests
    fic/session/SessionAgentClientTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionAgentClient.cpp
)
target_include_directories(session_agent_client_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(session_agent_client_tests PRIVATE
    fic-ipc
    Threads::Threads
)
add_test(NAME session_agent_client_tests COMMAND session_agent_client_tests)
set_tests_properties(session_agent_client_tests PROPERTIES SKIP_RETURN_CODE 77)

add_executable(session_identity_resolver_tests
    fic-session-agent/SessionIdentityResolverTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-session-agent/src/SessionIdentityResolver.cpp
)
target_include_directories(session_identity_resolver_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-session-agent/src
)
add_test(NAME session_identity_resolver_tests COMMAND session_identity_resolver_tests)

add_executable(session_selection_tests
    fic/session/SessionSelectionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionSelection.cpp
)
target_include_directories(session_selection_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(NAME session_selection_tests COMMAND session_selection_tests)

add_executable(device_tree_revision_tests
    fic-dick/device/DeviceTreeRevisionTests.cpp
)
target_link_libraries(device_tree_revision_tests PRIVATE fic-device-db)
add_test(NAME device_tree_revision_tests COMMAND device_tree_revision_tests)

add_executable(device_tree_snapshot_tests
    fic-dick/device/DeviceTreeSnapshotTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/DeviceTreeSnapshot.cpp
)
target_include_directories(device_tree_snapshot_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(device_tree_snapshot_tests PRIVATE
    fic-core
    fic-device-db
    fic-ipc
)
add_test(NAME device_tree_snapshot_tests COMMAND device_tree_snapshot_tests)

add_executable(device_category_policy_tests
    fic-dick/device/DeviceCategoryPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/DeviceTreeSnapshot.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/policy/DevicePolicyCompiler.cpp
)
target_include_directories(device_category_policy_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-dick/src)
target_link_libraries(device_category_policy_tests PRIVATE fic-device-db fic-core fic-ipc)
add_test(NAME device_category_policy_tests COMMAND device_category_policy_tests)

add_executable(device_policy_compiler_tests
    fic-dick/policy/DevicePolicyCompilerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/policy/DevicePolicyCompiler.cpp
)
target_include_directories(device_policy_compiler_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(device_policy_compiler_tests PRIVATE
    fic-core
    fic-device-db
)
add_test(NAME device_policy_compiler_tests COMMAND device_policy_compiler_tests)

add_executable(device_rule_change_tests
    fic-dick/daemon/DeviceRuleChangeTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/daemon/DeviceRuleChange.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/EffectiveDevicePolicy.cpp
)
target_include_directories(device_rule_change_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(device_rule_change_tests PRIVATE
    fic-core
    fic-device-db
)
add_test(NAME device_rule_change_tests COMMAND device_rule_change_tests)

add_executable(static_inventory_proof_tests
    fic-dick/device/StaticInventoryProofTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/StaticInventoryProof.cpp
)
target_include_directories(static_inventory_proof_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(static_inventory_proof_tests PRIVATE
    fic-core
)
add_test(NAME static_inventory_proof_tests COMMAND static_inventory_proof_tests)

add_executable(static_proof_watch_tests
    fic-dick/daemon/StaticProofWatchTests.cpp
)
target_include_directories(static_proof_watch_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
add_test(NAME static_proof_watch_tests COMMAND static_proof_watch_tests)

add_executable(block_failure_obligation_tests
    fic-dick/daemon/BlockFailureObligationTests.cpp
)
target_include_directories(block_failure_obligation_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/include
)
add_test(NAME block_failure_obligation_tests
         COMMAND block_failure_obligation_tests)

add_executable(static_inventory_parse_tests
    fic-dick/collectors/StaticInventoryParseTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/collectors/CPUInfoCollector.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/collectors/BoardInfoCollector.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/collectors/MemoryInfoCollector.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/collectors/InfoCollector.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/DevicePaths.cpp
)
target_include_directories(static_inventory_parse_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(static_inventory_parse_tests PRIVATE
    fic-core
    fic-device-db
    OpenSSL::Crypto
)
add_test(NAME static_inventory_parse_tests COMMAND static_inventory_parse_tests)

add_executable(static_inventory_run_tests
    fic-dick/device/StaticInventoryRunTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/StaticInventoryRun.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/StaticInventoryProof.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/DevicePaths.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/collectors/InfoCollector.cpp
)
target_include_directories(static_inventory_run_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(static_inventory_run_tests PRIVATE
    fic-core
    fic-device-db
    OpenSSL::Crypto
)
add_test(NAME static_inventory_run_tests COMMAND static_inventory_run_tests)

add_executable(device_event_schema_tests
    fic-dick/device/DeviceEventSchemaTests.cpp
)
target_include_directories(device_event_schema_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(device_event_schema_tests PRIVATE
    fic-core
    fic-device-db
)
add_test(NAME device_event_schema_tests COMMAND device_event_schema_tests)

add_executable(device_lifecycle_tests
    fic-dick/device/DeviceLifecycleTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/device/DeviceLifecycle.cpp
)
target_include_directories(device_lifecycle_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(device_lifecycle_tests PRIVATE
    fic-core
    fic-device-db
)
add_test(NAME device_lifecycle_tests COMMAND device_lifecycle_tests)

add_executable(device_enforcer_tests
    fic-dick/enforcement/DeviceEnforcerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/enforcement/DeviceEnforcerSysfs.cpp
)
target_include_directories(device_enforcer_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
add_test(NAME device_enforcer_tests COMMAND device_enforcer_tests)

add_executable(sudoers_managed_include_tests
    fic/modules/dac/SudoersManagedIncludeTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp)
target_include_directories(sudoers_managed_include_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src)
add_test(NAME sudoers_managed_include_tests COMMAND sudoers_managed_include_tests)

add_executable(sudoers_global_defaults_transaction_tests
    fic/modules/dac/SudoersGlobalDefaultsTransactionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp)
target_include_directories(sudoers_global_defaults_transaction_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sudoers_global_defaults_transaction_tests PRIVATE fic-core fic-policy Threads::Threads)
add_test(NAME sudoers_global_defaults_transaction_tests
    COMMAND sudoers_global_defaults_transaction_tests)

add_executable(sudo_provider_capabilities_tests
    fic/modules/dac/SudoProviderCapabilitiesTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoProviderCapabilities.cpp)
target_include_directories(sudo_provider_capabilities_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sudo_provider_capabilities_tests PRIVATE fic-core fic-platform)
add_test(NAME sudo_provider_capabilities_tests COMMAND sudo_provider_capabilities_tests)

# Explicit container-only driver; never registered as a host CTest.
set(FIC_SUDO_SOURCE_ROOT "${CMAKE_SOURCE_DIR}")
include(integration/sudo/DriverSources.cmake)
add_executable(sudo_native_driver integration/sudo/native-driver.cpp ${FIC_SUDO_DRIVER_SOURCES})
target_include_directories(sudo_native_driver PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sudo_native_driver PRIVATE fic-core fic-policy fic-platform Threads::Threads)

add_executable(ipc_paths_tests common/ipc/IpcPathsTests.cpp)
target_link_libraries(ipc_paths_tests PRIVATE fic-ipc)
add_test(NAME ipc_paths_tests COMMAND ipc_paths_tests)

add_executable(ipc_protocol_validation_tests common/ipc/IpcProtocolValidationTests.cpp)
target_link_libraries(ipc_protocol_validation_tests PRIVATE fic-ipc)
add_test(NAME ipc_protocol_validation_tests COMMAND ipc_protocol_validation_tests)

add_executable(ipc_transport_tests common/ipc/IpcTransportTests.cpp)
target_link_libraries(ipc_transport_tests PRIVATE fic-ipc Threads::Threads)
add_test(NAME ipc_transport_tests COMMAND ipc_transport_tests)
set_tests_properties(ipc_transport_tests PROPERTIES SKIP_RETURN_CODE 77)
add_test(NAME ipc_transport_packet_sender_tests COMMAND ipc_transport_tests --packet)
set_tests_properties(ipc_transport_packet_sender_tests PROPERTIES SKIP_RETURN_CODE 77)

add_executable(admin_socket_tests common/ipc/AdminSocketTests.cpp)
target_link_libraries(admin_socket_tests PRIVATE fic-ipc)
add_test(NAME admin_socket_tests COMMAND admin_socket_tests)
set_tests_properties(admin_socket_tests PROPERTIES SKIP_RETURN_CODE 77)

add_executable(sudoers_logical_entries_tests
    fic/modules/dac/SudoersLogicalEntriesTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(sudoers_logical_entries_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
)
target_link_libraries(sudoers_logical_entries_tests PRIVATE fic-core)
add_test(NAME sudoers_logical_entries_tests COMMAND sudoers_logical_entries_tests)

add_executable(sudoers_configuration_tests
    fic/modules/dac/SudoersConfigurationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
)
target_include_directories(sudoers_configuration_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
)
target_link_libraries(sudoers_configuration_tests PRIVATE fic-core fic-policy Threads::Threads)
add_test(NAME sudoers_configuration_tests COMMAND sudoers_configuration_tests)

add_executable(sudo_secure_path_policy_type_value_tests
    fic/modules/dac/SudoSecurePathPolicyTypeValueTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoSecurePathPolicyTypeValue.cpp
)
target_include_directories(sudo_secure_path_policy_type_value_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(sudo_secure_path_policy_type_value_tests PRIVATE fic-policy)
add_test(NAME sudo_secure_path_policy_type_value_tests
    COMMAND sudo_secure_path_policy_type_value_tests)

add_executable(file_handler_options_tests
    common/core/fs/FileHandlerOptionsTests.cpp
)
target_link_libraries(file_handler_options_tests PRIVATE fic-core)
add_test(NAME file_handler_options_tests COMMAND file_handler_options_tests)

add_executable(mode_and_owner_tests
    fic/modules/dac/ModeAndOwnerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/DAC.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwnerProfilesPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/TcbCredentialTreeHandler.cpp
)
target_include_directories(mode_and_owner_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(mode_and_owner_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads)
add_test(NAME mode_and_owner_tests COMMAND mode_and_owner_tests)

add_executable(trusted_file_reader_tests
    fic-common/fic-core/TrustedFileReaderTests.cpp
)
target_link_libraries(trusted_file_reader_tests PRIVATE fic-core)
add_test(NAME trusted_file_reader_tests COMMAND trusted_file_reader_tests)

add_executable(sysctl_configuration_tests
    fic/modules/sysctl/SysctlConfigurationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp)
target_include_directories(sysctl_configuration_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sysctl_configuration_tests PRIVATE fic-core)
add_test(NAME sysctl_configuration_tests COMMAND sysctl_configuration_tests)

add_executable(sysctl_ownership_tests
    fic/modules/sysctl/SysctlOwnershipTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlSystemd.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp)
target_include_directories(sysctl_ownership_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sysctl_ownership_tests PRIVATE fic-core fic-policy fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME sysctl_ownership_tests COMMAND sysctl_ownership_tests)
set_tests_properties(sysctl_ownership_tests PROPERTIES LABELS unit)
get_target_property(sysctl_native_sources sysctl_ownership_tests SOURCES)
list(REMOVE_ITEM sysctl_native_sources fic/modules/sysctl/SysctlOwnershipTests.cpp)
add_executable(sysctl_native_driver integration/sysctl-ownership/Driver.cpp ${sysctl_native_sources})
target_include_directories(sysctl_native_driver PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sysctl_native_driver PRIVATE fic-core fic-policy fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)


add_executable(pam_provider_managed_block_tests
    fic/modules/identity_access/pam/PamProviderManagedBlockTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
)
target_include_directories(pam_provider_managed_block_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(NAME pam_provider_managed_block_tests
         COMMAND pam_provider_managed_block_tests)

add_executable(pam_provider_managed_block_file_tests
    fic/modules/identity_access/pam/PamProviderManagedBlockFileTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
)
target_include_directories(pam_provider_managed_block_file_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_provider_managed_block_file_tests PRIVATE
    fic-core Threads::Threads
)
add_test(NAME pam_provider_managed_block_file_tests
         COMMAND pam_provider_managed_block_file_tests)

add_executable(pam_provider_managed_entry_journal_tests
    fic/rollback/PamProviderManagedEntryJournalTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_provider_managed_entry_journal_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_provider_managed_entry_journal_tests PRIVATE
    fic-core fic-policy Threads::Threads
)
add_test(NAME pam_provider_managed_entry_journal_tests
         COMMAND pam_provider_managed_entry_journal_tests)

add_executable(pam_provider_rollback_tests
    fic/modules/identity_access/pam/PamProviderRollbackTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamProviderMetadata.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamFaillockStrategy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PlatformExecutableResolver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_provider_rollback_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_provider_rollback_tests PRIVATE
    fic-core fic-policy Threads::Threads
)
add_test(NAME pam_provider_rollback_tests
         COMMAND pam_provider_rollback_tests)

# Extract the shared production source list of the rollback tests target.
add_executable(pam_provider_package_release_tests
    fic/modules/identity_access/pam/PamProviderPackageReleaseTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamProviderMetadata.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamFaillockStrategy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PlatformExecutableResolver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderPackageRelease.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_provider_package_release_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_provider_package_release_tests PRIVATE
    fic-core fic-policy Threads::Threads
)
add_test(NAME pam_provider_package_release_tests
         COMMAND pam_provider_package_release_tests)

add_executable(atomic_file_writer_remove_tests
    fic/rollback/AtomicFileWriterRemoveTests.cpp
)
target_link_libraries(atomic_file_writer_remove_tests PRIVATE fic-core)
add_test(NAME atomic_file_writer_remove_tests
         COMMAND atomic_file_writer_remove_tests)

add_executable(incident_state_store_tests
    fic/incident/IncidentStateStoreTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
)
target_include_directories(incident_state_store_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(incident_state_store_tests PRIVATE fic-core)
add_test(NAME incident_state_store_tests COMMAND incident_state_store_tests)

add_executable(incident_controller_tests
    fic/incident/IncidentControllerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(incident_controller_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(incident_controller_tests PRIVATE fic-core)
add_test(NAME incident_controller_tests COMMAND incident_controller_tests)

add_executable(logind_session_containment_backend_tests
    fic/incident/LogindSessionContainmentBackendTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/session/LogindSessionContainmentBackend.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/session/SystemLogindClient.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentRecoveryConfigReader.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp)
target_include_directories(logind_session_containment_backend_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
find_package(PkgConfig REQUIRED)
pkg_check_modules(FIC_TEST_LIBSYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
target_link_libraries(logind_session_containment_backend_tests PRIVATE
    fic-core fic-platform PkgConfig::FIC_TEST_LIBSYSTEMD)
add_test(NAME logind_session_containment_backend_tests
    COMMAND logind_session_containment_backend_tests)

add_executable(daemon_readiness_tests
    fic/incident/DaemonReadinessTests.cpp)
target_include_directories(daemon_readiness_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(daemon_readiness_tests PRIVATE fic-core)
add_test(NAME daemon_readiness_tests COMMAND daemon_readiness_tests)

add_executable(incident_access_gate_core_tests
    fic/incident/IncidentAccessGateCoreTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentAccessGateCore.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentAccessClient.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentRecoveryConfigReader.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp)
target_include_directories(incident_access_gate_core_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(incident_access_gate_core_tests PRIVATE
    fic-core fic-ipc fic-platform)
add_test(NAME incident_access_gate_core_tests COMMAND incident_access_gate_core_tests)

add_executable(udev_access_readiness_tests
    fic/incident/UdevAccessReadinessTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/UdevAccessReadiness.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentAccessGateCore.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentAccessClient.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentRecoveryConfigReader.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp)
target_include_directories(udev_access_readiness_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(udev_access_readiness_tests PRIVATE
    fic-core fic-ipc fic-platform)
add_test(NAME udev_access_readiness_tests COMMAND udev_access_readiness_tests)
set_tests_properties(udev_access_readiness_tests PROPERTIES LABELS "unit" TIMEOUT 15)

add_executable(incident_response_mode_tests
    fic/incident/IncidentResponseModeTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp)
target_include_directories(incident_response_mode_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(incident_response_mode_tests PRIVATE fic-core)
add_test(NAME incident_response_mode_tests COMMAND incident_response_mode_tests)

add_executable(incident_mode_transition_tests
    fic/incident/IncidentModeTransitionTests.cpp)
target_include_directories(incident_mode_transition_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
add_test(NAME incident_mode_transition_tests COMMAND incident_mode_transition_tests)

add_executable(incident_recovery_group_tests
    fic/incident/IncidentRecoveryGroupTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp)
target_include_directories(incident_recovery_group_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
add_test(NAME incident_recovery_group_tests COMMAND incident_recovery_group_tests)

add_executable(pam_incident_access_gate_verifier_tests
    fic/incident/PamIncidentAccessGateVerifierTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp)
target_include_directories(pam_incident_access_gate_verifier_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(pam_incident_access_gate_verifier_tests PRIVATE
    fic-core fic-platform ${CMAKE_DL_LIBS})
add_test(NAME pam_incident_access_gate_verifier_tests
    COMMAND pam_incident_access_gate_verifier_tests)

add_executable(incident_access_client_tests
    fic/incident/IncidentAccessClientTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentAccessClient.cpp)
target_include_directories(incident_access_client_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src
    ${PROJECT_SOURCE_DIR}/fic-common/fic-ipc/src)
target_link_libraries(incident_access_client_tests PRIVATE
    fic-core fic-ipc Threads::Threads)
add_test(NAME incident_access_client_tests COMMAND incident_access_client_tests)

add_executable(alt_incident_access_gate_topology_tests
    fic/incident/AltIncidentAccessGateTopologyTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/AltIncidentAccessGateTopology.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp)
target_include_directories(alt_incident_access_gate_topology_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(alt_incident_access_gate_topology_tests PRIVATE
    fic-core fic-platform)
add_test(NAME alt_incident_access_gate_topology_tests
    COMMAND alt_incident_access_gate_topology_tests)

add_executable(recovery_exemption_policy_tests
    fic/incident/RecoveryExemptionPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/GLOBAL.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/lock_settings/GLOBAL_lock_exempt_fic_members.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentRecoveryConfigReader.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp)
target_include_directories(recovery_exemption_policy_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(recovery_exemption_policy_tests PRIVATE fic-core fic-policy)
add_test(NAME recovery_exemption_policy_tests COMMAND recovery_exemption_policy_tests)
add_test(NAME recovery_exemption_routing_checks COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/fic/incident/RecoveryExemptionRoutingChecks.py.in)

add_executable(incident_recovery_config_reader_tests
    fic/incident/IncidentRecoveryConfigReaderTests.cpp
    ${PROJECT_SOURCE_DIR}/fic/src/incident/IncidentRecoveryConfigReader.cpp)
target_include_directories(incident_recovery_config_reader_tests PRIVATE
    ${PROJECT_SOURCE_DIR}/fic/src)
target_link_libraries(incident_recovery_config_reader_tests PRIVATE fic-core)
add_test(NAME incident_recovery_config_reader_tests
    COMMAND incident_recovery_config_reader_tests)

add_executable(policy_incident_reporter_tests
    fic/incident/PolicyIncidentReporterTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PolicyIncidentReporter.cpp
)
target_include_directories(policy_incident_reporter_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(policy_incident_reporter_tests PRIVATE fic-core fic-policy)
add_test(NAME policy_incident_reporter_tests COMMAND policy_incident_reporter_tests)
add_executable(session_ready_incident_tests
    fic/incident/SessionReadyIncidentTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionPolicyReconciler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyExecutionPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopEnvironment.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/SessionAwareDesktopEnvironmentPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/DesktopGlobalConfigReconciler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/OSS_absence_of_uncontrolled_desktop_environments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/BackendCommand.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SessionCommandExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PolicyIncidentReporter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/GnomeSystemBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/backends/FlySystemBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PlatformExecutableResolver.cpp
)
target_include_directories(session_ready_incident_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(session_ready_incident_tests PRIVATE fic-core fic-policy)
add_test(NAME session_ready_incident_tests COMMAND session_ready_incident_tests)
set_tests_properties(session_ready_incident_tests PROPERTIES LABELS unit)
add_test(NAME incident_apply_routing_static_checks
         COMMAND ${Python3_EXECUTABLE}
                 ${CMAKE_CURRENT_SOURCE_DIR}/fic/incident/IncidentApplyRoutingChecks.py)

add_executable(pam_provider_managed_entry_executor_tests
    fic/modules/identity_access/pam/PamProviderManagedEntryExecutorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    # Step 7C: the pwquality effective-topology ordering test evaluates the
    # managed block through the real PwqualityConfigEvaluator; the encoding
    # regression tests go through the production value codec
    # (encodePamNativeValue → PamOptionValueCodec).
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    # Step 7D: the pwhistory BOF effective-semantics tests evaluate the
    # managed block through the real PwhistoryConfigEvaluator.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamProviderMetadata.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_provider_managed_entry_executor_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_provider_managed_entry_executor_tests PRIVATE
    fic-core fic-policy Threads::Threads
)
add_test(NAME pam_provider_managed_entry_executor_tests
         COMMAND pam_provider_managed_entry_executor_tests)

# Step 7E: dedicated executor test binary for the journal-backed set-only
# flag lifecycle (suppression wrappers, same-id toggles, recovery matrix).
add_executable(pam_provider_managed_flag_executor_tests
    fic/modules/identity_access/pam/PamProviderManagedFlagExecutorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamProviderMetadata.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_provider_managed_flag_executor_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_provider_managed_flag_executor_tests PRIVATE
    fic-core fic-policy Threads::Threads
)
add_test(NAME pam_provider_managed_flag_executor_tests
         COMMAND pam_provider_managed_flag_executor_tests)

add_executable(mutation_journal_tests
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    fic/rollback/MutationJournalTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(mutation_journal_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(mutation_journal_tests PRIVATE fic-core fic-policy Threads::Threads)
add_test(NAME mutation_journal_tests COMMAND mutation_journal_tests)
add_executable(optional_owner_fixture
    integration/package-lifecycle/OptionalOwnerFixture.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp)
target_include_directories(optional_owner_fixture PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(optional_owner_fixture PRIVATE fic-core fic-policy Threads::Threads)

add_executable(rollback_executor_tests
    fic/rollback/RollbackExecutorTests.cpp
    fic/modules/firewall/FirewallProvenanceTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PolicyDisableFlow.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/DAC.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwnerProfilesPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/TcbCredentialTreeHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/UnrecordedResourceInspection.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoProviderCapabilities.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/PamRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    # Step 7F: managed provider rollback backend + its physical layer.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordPackageRelease.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlSystemd.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshPortTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosRollback.cpp

    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
)
target_include_directories(rollback_executor_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
)
target_link_libraries(rollback_executor_tests PRIVATE
    fic-core
    fic-ipc
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME rollback_executor_tests COMMAND rollback_executor_tests)
foreach(scenario RANGE 1 20)
    add_test(NAME firewall_provenance_R${scenario}
        COMMAND rollback_executor_tests --firewall-provenance R${scenario})
endforeach()

# End-to-end journal -> filesystem lifecycle for the SUDO scoped-defaults
# blocker: real backend, real MutationJournal, real RollbackExecutor over
# temporary sudoers trees.
add_executable(sudo_scoped_defaults_lifecycle_tests
    fic/rollback/SudoScopedDefaultsLifecycleTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsLifecycle.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PolicyDisableFlow.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/DAC.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwnerProfilesPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/TcbCredentialTreeHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/UnrecordedResourceInspection.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoProviderCapabilities.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/PamRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    # Step 7F: managed provider rollback backend + its physical layer.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordPackageRelease.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlSystemd.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshPortTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosRollback.cpp

    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(sudo_scoped_defaults_lifecycle_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-core/include
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
)
target_link_libraries(sudo_scoped_defaults_lifecycle_tests PRIVATE
    fic-core
    fic-ipc
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME sudo_scoped_defaults_lifecycle_tests
    COMMAND sudo_scoped_defaults_lifecycle_tests)

add_executable(grub_policy_tests
    fic/modules/oss/grub/GrubPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryMutation.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/Grub.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/policies/OSS_grub_timeout.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/policies/OSS_grub_cmdline_linux.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/policies/OSS_grub_disable_recovery.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(grub_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(grub_policy_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME grub_policy_tests COMMAND grub_policy_tests)

add_executable(grub_rollback_journal_tests
    fic/modules/oss/grub/GrubRollbackJournalTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/Grub.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/policies/OSS_grub_timeout.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/policies/OSS_grub_cmdline_linux.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/policies/OSS_grub_disable_recovery.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(grub_rollback_journal_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(grub_rollback_journal_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME grub_rollback_journal_tests COMMAND grub_rollback_journal_tests)

add_executable(pam_unlock_envelope_renderer_tests
    fic/modules/identity_access/pam/PamUnlockEnvelopeRendererTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockEnvelopeRenderer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
)
target_include_directories(pam_unlock_envelope_renderer_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_unlock_envelope_renderer_tests PRIVATE fic-core fic-platform)
add_test(NAME pam_unlock_envelope_renderer_tests
         COMMAND pam_unlock_envelope_renderer_tests)
set_tests_properties(pam_unlock_envelope_renderer_tests PROPERTIES LABELS unit)

add_executable(pam_configuration_tests
    fic/modules/identity_access/pam/PamConfigurationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
)
target_include_directories(pam_configuration_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_configuration_tests PRIVATE fic-core fic-platform)
add_test(NAME pam_configuration_tests COMMAND pam_configuration_tests)

set(fic_mfa_system_password_proof_sources
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
)
add_executable(pam_control_flow_analyzer_tests
    ${fic_mfa_system_password_proof_sources}
    ${CMAKE_SOURCE_DIR}/fic/experimental/mfa-v2/SystemLoginTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamNopasswdloginPackageProof.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamNopasswdloginTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamNopasswdloginFragment.cpp
    fic/modules/identity_access/pam/PamControlFlowAnalyzerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
)
target_include_directories(pam_control_flow_analyzer_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/experimental/mfa-v2
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_control_flow_analyzer_tests PRIVATE
    fic-core fic-policy fic-platform
)
add_test(NAME pam_control_flow_analyzer_tests
         COMMAND pam_control_flow_analyzer_tests)

add_test(NAME mfa_system_login_topology_storage_tests
         COMMAND pam_control_flow_analyzer_tests --system-login-topology)
set_tests_properties(mfa_system_login_topology_storage_tests PROPERTIES
    LABELS "unit;root" SKIP_RETURN_CODE 77)
add_test(NAME mfa_system_managed_topology_storage_tests
         COMMAND pam_control_flow_analyzer_tests --system-managed-topology)
set_tests_properties(mfa_system_managed_topology_storage_tests PROPERTIES
    LABELS "unit;root" SKIP_RETURN_CODE 77)

# Debian 13 mandatory system MFA: renderer, compiled-in catalog, single
# pam-auth-update publication unit and the symbolic two-branch proof.
add_executable(pam_system_mfa_topology_tests
    fic/modules/identity_access/pam/PamSystemMfaTopologyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
)
target_include_directories(pam_system_mfa_topology_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_system_mfa_topology_tests PRIVATE
    fic-core fic-policy fic-platform
)
add_test(NAME pam_system_mfa_topology_tests COMMAND pam_system_mfa_topology_tests)
set_tests_properties(pam_system_mfa_topology_tests PROPERTIES LABELS "unit")

# Native (Debian 13, root, disposable container) driver for the production
# system MFA PAM core. It is a test fixture, never part of the product CLI.
add_executable(fic_system_mfa_core_driver
    integration/pam-mfa-d13/SystemMfaCoreMain.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
)
target_include_directories(fic_system_mfa_core_driver PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_BINARY_DIR}/fic/generated/include
)
target_link_libraries(fic_system_mfa_core_driver PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_executable(fic_mfa_auth_probe integration/pam-mfa-d13/auth.c)
target_include_directories(fic_mfa_auth_probe PRIVATE ${FIC_ACCESS_PAM_INCLUDE_DIR})
target_link_libraries(fic_mfa_auth_probe PRIVATE ${FIC_ACCESS_PAM_LIBRARY})

add_executable(pam_auth_update_topology_tests
    fic/modules/identity_access/pam/PamAuthUpdateTopologyManagerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
)
target_include_directories(pam_auth_update_topology_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_auth_update_topology_tests PRIVATE
    fic-core fic-platform Threads::Threads
)
add_test(NAME pam_auth_update_topology_tests
         COMMAND pam_auth_update_topology_tests)

add_executable(pam_slot_attach_validator_tests
    fic/modules/identity_access/pam/PamSlotAttachValidatorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_slot_attach_validator_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_slot_attach_validator_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_slot_attach_validator_tests
         COMMAND pam_slot_attach_validator_tests)

add_executable(pam_managed_password_slots_tests
    fic/modules/identity_access/pam/PamManagedPasswordSlotsTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
)
target_include_directories(pam_managed_password_slots_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_managed_password_slots_tests PRIVATE
    fic-core fic-platform
)
add_test(NAME pam_managed_password_slots_tests
         COMMAND pam_managed_password_slots_tests)

add_executable(pam_managed_password_slot_writer_tests
    fic/modules/identity_access/pam/PamManagedPasswordSlotWriterTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_managed_password_slot_writer_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_managed_password_slot_writer_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_managed_password_slot_writer_tests
         COMMAND pam_managed_password_slot_writer_tests)

add_executable(pam_password_slot_attach_validator_tests
    fic/modules/identity_access/pam/PamPasswordSlotAttachValidatorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_password_slot_attach_validator_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_password_slot_attach_validator_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_password_slot_attach_validator_tests
         COMMAND pam_password_slot_attach_validator_tests)

add_executable(pam_managed_password_slot_bootstrap_tests
    fic/modules/identity_access/pam/PamManagedPasswordSlotBootstrapTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_managed_password_slot_bootstrap_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_managed_password_slot_bootstrap_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_managed_password_slot_bootstrap_tests
         COMMAND pam_managed_password_slot_bootstrap_tests)

# C2 password topology model + planner: pure components, no filesystem
# or pam-auth-update dependencies.
add_executable(pam_password_topology_model_tests
    fic/modules/identity_access/pam/PamPasswordTopologyModelTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
)
target_include_directories(pam_password_topology_model_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_password_topology_model_tests PRIVATE
    fic-core Threads::Threads
)
add_test(NAME pam_password_topology_model_tests
         COMMAND pam_password_topology_model_tests)

add_executable(pam_password_topology_planner_tests
    fic/modules/identity_access/pam/PamPasswordTopologyPlannerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
)
target_include_directories(pam_password_topology_planner_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_password_topology_planner_tests PRIVATE
    fic-core Threads::Threads
)
add_test(NAME pam_password_topology_planner_tests
         COMMAND pam_password_topology_planner_tests)

# C2 runtime transition executor: typed state inspection + proof +
# transition state machine over a fake native pam-auth-update mutator.
add_executable(pam_password_topology_executor_tests
    fic/modules/identity_access/pam/PamPasswordTopologyTransitionExecutorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_password_topology_executor_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_password_topology_executor_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_password_topology_executor_tests
         COMMAND pam_password_topology_executor_tests)

# Production wiring E2E: configuration intent -> coordinator -> C2
# executor -> journal -> RollbackExecutor dispatch (undoPamCapability ->
# joint C2 transition). Same fake native mutator model as the executor
# tests; the rollback path is the REAL rollbackPolicyBeforeDisable entry.
add_executable(pam_password_wiring_tests
    fic/modules/identity_access/pam/PamPasswordWiringTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryEnforceForRootPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryDepthPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryOptionPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/PamRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/UnrecordedResourceInspection.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoProviderCapabilities.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamProviderMetadata.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamFaillockStrategy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PlatformExecutableResolver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlSystemd.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshPortTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosRollback.cpp

    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(pam_password_wiring_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_password_wiring_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_password_wiring_tests
         COMMAND pam_password_wiring_tests)

# C2 package-release helper tests: fic --maintenance
# pam-password-prerm-prepare (preflight/release) over the REAL transition
# executor, planner, slot writers and mutation journal. Same fake native
# mutator model as the executor/wiring tests.
add_executable(pam_password_package_release_tests
    fic/modules/identity_access/pam/PamPasswordPackageReleaseTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordPackageRelease.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_password_package_release_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_password_package_release_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_password_package_release_tests
         COMMAND pam_password_package_release_tests)

# C2 functional gate driver (NOT a CTest): the production topology
# components against the REAL /etc/pam.d and /var/lib/pam with the real
# pam-auth-update. Built on demand INSIDE a disposable container by
# tests/integration/pam-c2/pam_c2_gate.sh (real-environment functional
# gates). Excluded from the default build and from CTest on purpose: it
# mutates real system PAM state and must only ever run in the disposable
# gate harness.
add_executable(fic-pam-c2-gate-driver EXCLUDE_FROM_ALL
    integration/pam-c2/pam_c2_gate_driver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(fic-pam-c2-gate-driver PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(fic-pam-c2-gate-driver PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)

# Step 7F managed provider ROLLBACK gate driver (NOT a CTest): the
# production managed-entry/flag executors, the PamProviderRollback backend
# and the PamProviderPackageRelease domain against the REAL
# /etc/security provider primaries with the compiled production platform
# profile. Built on demand INSIDE a disposable container by
# tests/integration/pam-c2/pam_provider_rollback_gate.sh. Excluded from the
# default build and CTest on purpose (mutates real system PAM state).
add_executable(fic-pam-provider-rollback-driver EXCLUDE_FROM_ALL
    integration/pam-c2/pam_provider_rollback_driver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderPackageRelease.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    # Native passwdqc gate also verifies production capability/semantic proof.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
)
target_include_directories(fic-pam-provider-rollback-driver PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(fic-pam-provider-rollback-driver PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)


# C2 production WIRING gate driver (NOT a CTest): the full production
# wiring path (IDENTITY_ACCESS configuration intent -> PamPasswordTopology
# Coordinator -> C2 transition executor -> daemon mutation journal) plus the
# production PAM rollback backend (undoPamCapability with the joint C2
# transition), against the REAL /etc/pam.d, /var/lib/pam and pam-auth-update.
# Built on demand INSIDE a disposable container by
# tests/integration/pam-c2/pam_c2_wiring_gate.sh. Excluded from the default
# build and CTest on purpose (mutates real system PAM state).
add_executable(fic-pam-c2-wiring-driver EXCLUDE_FROM_ALL
    integration/pam-c2/pam_c2_wiring_driver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryOptionPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/PamRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryDepthPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryEnforceForRootPolicy.cpp
)
target_sources(fic-pam-c2-wiring-driver PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationAttemptsPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationCountingPeriodPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationUnlockTimePolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordMinLengthPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.cpp
)
target_include_directories(fic-pam-c2-wiring-driver PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(fic-pam-c2-wiring-driver PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)


add_executable(pam_disable_nopasswdlogin_policy_tests
    fic/modules/identity_access/pam/PamDisableNopasswdloginPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamDisableNopasswdloginPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamNopasswdloginPackageProof.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamNopasswdloginTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamNopasswdloginFragment.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
)
target_include_directories(pam_disable_nopasswdlogin_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_disable_nopasswdlogin_policy_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(
    NAME pam_disable_nopasswdlogin_policy_tests
    COMMAND pam_disable_nopasswdlogin_policy_tests
)

add_executable(pam_disable_root_sddm_login_policy_tests
    fic/modules/identity_access/pam/PamDisableRootSddmLoginPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamDisableRootSddmLoginPolicy.cpp
)
target_include_directories(pam_disable_root_sddm_login_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_disable_root_sddm_login_policy_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(
    NAME pam_disable_root_sddm_login_policy_tests
    COMMAND pam_disable_root_sddm_login_policy_tests
)

add_executable(pam_capability_activation_policy_tests
    fic/modules/identity_access/pam/PamCapabilityActivationPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(pam_capability_activation_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_capability_activation_policy_tests PRIVATE
    fic-core fic-policy fic-platform Threads::Threads
)
add_test(NAME pam_capability_activation_policy_tests
         COMMAND pam_capability_activation_policy_tests)

# Grace B (G1) internal foundation: runtime trust store, session binding and
# the password/full decision. No PAM topology, no policy registration.
add_executable(pam_unlock_grace_state_tests
    fic/modules/identity_access/pam/PamUnlockGraceStateTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockSessionBinding.cpp
)
target_include_directories(pam_unlock_grace_state_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_unlock_grace_state_tests PRIVATE
    fic-core PkgConfig::FIC_TEST_LIBSYSTEMD Threads::Threads
)
add_test(NAME pam_unlock_grace_state_tests
         COMMAND pam_unlock_grace_state_tests)
set_tests_properties(pam_unlock_grace_state_tests PROPERTIES LABELS unit)

add_executable(unlock_bridge_process_tests
    fic/pam-modules/UnlockBridgeProcessTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/UnlockBridgeTransport.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/UnlockBridgeProtocol.cpp)
target_include_directories(unlock_bridge_process_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_options(unlock_bridge_process_tests PRIVATE "-Wl,--wrap=send")
add_test(NAME unlock_bridge_process_tests COMMAND unlock_bridge_process_tests)
set_tests_properties(unlock_bridge_process_tests PROPERTIES LABELS integration TIMEOUT 20)

add_executable(pam_root_dm_lifecycle_tests
    fic/modules/identity_access/pam/PamRootDmLifecycleTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamRootDmLifecycle.cpp)
target_include_directories(pam_root_dm_lifecycle_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(pam_root_dm_lifecycle_tests PRIVATE fic-core)
add_test(NAME pam_root_dm_lifecycle_tests COMMAND pam_root_dm_lifecycle_tests)

add_executable(unlock_bridge_tests
    fic/pam-modules/UnlockBridgeTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/UnlockBridgeMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/UnlockBridgeProtocol.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/UnlockBridgeTransport.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaActivationState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaAuthGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockSessionBinding.cpp
)
target_include_directories(unlock_bridge_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}
)
target_link_libraries(unlock_bridge_tests PRIVATE
    fic-core fic-platform PkgConfig::FIC_TEST_LIBSYSTEMD
)
add_test(NAME unlock_bridge_tests COMMAND unlock_bridge_tests)
set_tests_properties(unlock_bridge_tests PROPERTIES LABELS unit)
add_test(NAME unlock_bridge_completion_process_tests COMMAND unlock_bridge_tests)
set_tests_properties(unlock_bridge_completion_process_tests PROPERTIES
    LABELS integration ENVIRONMENT FIC_TEST_PROCESS_COMPLETION=1 TIMEOUT 20)


add_executable(pam_unlock_session_binding_tests
    fic/modules/identity_access/pam/PamUnlockSessionBindingTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockSessionBinding.cpp
)
target_include_directories(pam_unlock_session_binding_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_unlock_session_binding_tests PRIVATE
    fic-core PkgConfig::FIC_TEST_LIBSYSTEMD
)
add_test(NAME pam_unlock_session_binding_tests
         COMMAND pam_unlock_session_binding_tests)
set_tests_properties(pam_unlock_session_binding_tests PROPERTIES LABELS unit)

add_executable(pam_unlock_session_incarnation_tests
    fic/modules/identity_access/pam/PamUnlockSessionIncarnationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockSessionBinding.cpp
)
target_include_directories(pam_unlock_session_incarnation_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_unlock_session_incarnation_tests PRIVATE
    fic-core PkgConfig::FIC_TEST_LIBSYSTEMD Threads::Threads
)
add_test(NAME pam_unlock_session_incarnation_tests
         COMMAND pam_unlock_session_incarnation_tests)
set_tests_properties(pam_unlock_session_incarnation_tests PROPERTIES
    LABELS unit SKIP_RETURN_CODE 77)

add_executable(pam_mfa_activation_state_tests
    fic/modules/identity_access/pam/PamMfaActivationStateTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaActivationState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
)
target_include_directories(pam_mfa_activation_state_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_mfa_activation_state_tests PRIVATE fic-core)
add_test(NAME pam_mfa_activation_state_tests
         COMMAND pam_mfa_activation_state_tests)
set_tests_properties(pam_mfa_activation_state_tests PROPERTIES LABELS unit)

add_executable(pam_unlock_grace_decision_tests
    fic/modules/identity_access/pam/PamUnlockGraceDecisionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
)
target_include_directories(pam_unlock_grace_decision_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(pam_unlock_grace_decision_tests PRIVATE fic-core)
add_test(NAME pam_unlock_grace_decision_tests
         COMMAND pam_unlock_grace_decision_tests)
set_tests_properties(pam_unlock_grace_decision_tests PROPERTIES LABELS unit)


add_executable(passwdqc_config_file_tests
    fic/modules/identity_access/pam/PasswdqcConfigFileTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
)
target_include_directories(passwdqc_config_file_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(passwdqc_config_file_tests PRIVATE fic-core fic-platform)
add_test(NAME passwdqc_config_file_tests COMMAND passwdqc_config_file_tests)

add_executable(alt_pam_faillock_topology_tests
    fic/modules/identity_access/pam/AltPamFaillockTopologyManagerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
)
target_include_directories(alt_pam_faillock_topology_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(alt_pam_faillock_topology_tests PRIVATE
    fic-core
    fic-platform
    Threads::Threads
)
add_test(NAME alt_pam_faillock_topology_tests
         COMMAND alt_pam_faillock_topology_tests)

add_executable(alt_pam_password_history_topology_tests
    fic/modules/identity_access/pam/AltPamPasswordHistoryTopologyManagerTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
)
target_include_directories(alt_pam_password_history_topology_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(alt_pam_password_history_topology_tests PRIVATE
    fic-core
    fic-platform
    Threads::Threads
)
add_test(NAME alt_pam_password_history_topology_tests
         COMMAND alt_pam_password_history_topology_tests)

add_executable(identity_configuration_transaction_tests
    fic/modules/identity_access/composite/ConfigurationTransactionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
)
target_include_directories(identity_configuration_transaction_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(
    NAME identity_configuration_transaction_tests
    COMMAND identity_configuration_transaction_tests
)

add_executable(identity_policy_hierarchy_tests
    fic/modules/identity_access/IdentityPolicyHierarchyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    # Step 6: the history option policies route through the joint
    # coordinator on module-arguments platforms, so its closure is linked.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    # Step 7D: the managed pwhistory depth path evaluates the REAL
    # PwhistoryConfigEvaluator in the policy semantic postcondition.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationCountingPeriodPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationAttemptsPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationEnforceForRootPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamFailedAuthenticationUnlockTimePolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryEnforceForRootPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryDepthPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordHistoryOptionPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswdqcPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordMinLengthPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamPasswordQualityPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/policies/SssdCacheCredentialsPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/nss/NssPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/nss/NssConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/CompositePolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(identity_policy_hierarchy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(identity_policy_hierarchy_tests PRIVATE
    FIC_GENERATED_IDENTITY_CONFIG_PATH="${CMAKE_BINARY_DIR}/fic/generated/scripts/config/IDENTITY_ACCESS.conf"
    FIC_TARGET_PLATFORM_NAME="${FIC_TARGET_PLATFORM}"
)
target_link_libraries(identity_policy_hierarchy_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(
    NAME identity_policy_hierarchy_tests
    COMMAND identity_policy_hierarchy_tests
)

add_executable(identity_configuration_editors_tests
    fic/modules/identity_access/IdentityConfigurationEditorsTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/nss/NssConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
)
target_include_directories(identity_configuration_editors_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(identity_configuration_editors_tests PRIVATE fic-core)
add_test(
    NAME identity_configuration_editors_tests
    COMMAND identity_configuration_editors_tests
)

add_executable(password_aging_tests
    fic/modules/identity_access/password_aging/PasswordAgingTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyApplication.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyExecutionPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/LoginDefsFileHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/password_aging/PasswordAgingPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/password_aging/PasswordAgingRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(password_aging_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(password_aging_tests PRIVATE
    FIC_GENERATED_IDENTITY_CONFIG_PATH="${CMAKE_BINARY_DIR}/fic/generated/scripts/config/IDENTITY_ACCESS.conf"
)
target_link_libraries(password_aging_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME password_aging_tests COMMAND password_aging_tests)

add_executable(user_creation_tests
    fic/modules/identity_access/user_creation/UserCreationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/LoginDefsFileHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/LocalGroupDatabase.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/configuration/AdduserConfigFileHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/configuration/UseraddDefaultsFileHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryMutation.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
)
target_include_directories(user_creation_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(user_creation_tests PRIVATE
    FIC_GENERATED_IDENTITY_CONFIG_PATH="${CMAKE_BINARY_DIR}/fic/generated/scripts/config/IDENTITY_ACCESS.conf"
)
target_link_libraries(user_creation_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME user_creation_tests COMMAND user_creation_tests)

add_executable(identity_login_defs_tests
    fic/modules/identity_access/shared/IdentityLoginDefsTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PolicyDisableFlow.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/DAC.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/ModeAndOwnerProfilesPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/mode_and_owner/TcbCredentialTreeHandler.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/UnrecordedResourceInspection.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoProviderCapabilities.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/PamRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    # Step 7F: managed provider rollback backend + its physical layer.
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotBootstrap.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordPackageRelease.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManagerFactory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlSystemd.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshPortTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosRollback.cpp

    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(identity_login_defs_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(identity_login_defs_tests PRIVATE
    fic-core
    fic-ipc
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME identity_login_defs_tests COMMAND identity_login_defs_tests)

add_executable(identity_concrete_policies_tests
    fic/modules/identity_access/IdentityConcretePoliciesTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    fic/modules/identity_access/sssd/LegacySssdPolicyBase.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdRuntime.cpp
    fic/modules/identity_access/sssd/LegacySssdPolicyFixture.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/KerberosRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/kerberos/policies/KerberosTicketLifetimePolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/nss/NssConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/nss/NssPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/UnrecordedResourceInspection.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoProviderCapabilities.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersGlobalDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersManagedInclude.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/user_creation/UserCreationManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/login_defs/IdentityLoginDefsManagedTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamProviderMetadata.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PamFaillockStrategy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/platform/PlatformExecutableResolver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlockFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedEntryExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedFlagExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamCapabilityVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderModuleArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamAuthUpdateTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamFaillockTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSlotAttachValidator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/PamRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyProduction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyTransitionExecutor.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPasswordTopologyModel.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlotWriter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamManagedPasswordSlots.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamTopologyManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersIncludeDirective.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallRule.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallNft.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallPolicies.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshPortTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubManagedConfig.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/grub/GrubRollback.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/sysctl/SysctlSystemd.cpp

    ${CMAKE_SOURCE_DIR}/fic/src/modules/firewall/FirewallCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(identity_concrete_policies_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(identity_concrete_policies_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(
    NAME identity_concrete_policies_tests
    COMMAND identity_concrete_policies_tests
)

add_executable(ssh_runtime_tests
    fic/modules/net/ssh/SshRuntimeTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/SshIncidentPamBridgeVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/SshAccessContainmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
)
target_include_directories(ssh_runtime_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(ssh_runtime_tests PRIVATE fic-core fic-policy fic-platform)
add_test(NAME ssh_runtime_tests COMMAND ssh_runtime_tests)

include("${CMAKE_CURRENT_SOURCE_DIR}/fic/modules/net/ssh/SshApplyRollbackSources.cmake")
add_executable(ssh_apply_rollback_tests ${FIC_SSH_APPLY_ROLLBACK_SOURCES})
target_include_directories(ssh_apply_rollback_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(ssh_apply_rollback_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
target_compile_definitions(ssh_apply_rollback_tests PRIVATE FIC_SSH_TRANSACTION_TESTING=1)
add_test(NAME ssh_apply_rollback_tests COMMAND ssh_apply_rollback_tests)

# Production SSH MFA dependency-contract tests: the real ordinary Ssh policy
# classes and BOTH real Debian 12/13 profile sources against the production
# PolicyRegistry build/graph validation and PolicyExecutionPlanner.
set(FIC_SSH_MFA_DEP_SOURCES ${FIC_SSH_APPLY_ROLLBACK_SOURCES})
list(REMOVE_ITEM FIC_SSH_MFA_DEP_SOURCES
    "${FIC_SSH_TEST_ROOT}/tests/fic/modules/net/ssh/SshApplyRollbackTests.cpp")
list(APPEND FIC_SSH_MFA_DEP_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/fic/modules/net/ssh/SshMfaDependencyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyExecutionPlanner.cpp
)
add_executable(ssh_mfa_dependency_tests ${FIC_SSH_MFA_DEP_SOURCES})
target_include_directories(ssh_mfa_dependency_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(ssh_mfa_dependency_tests PRIVATE FIC_SSH_TRANSACTION_TESTING=1)
target_link_libraries(ssh_mfa_dependency_tests PRIVATE
    fic-core
    fic-policy
    fic-platform
    Threads::Threads
)
add_test(NAME ssh_mfa_dependency_tests COMMAND ssh_mfa_dependency_tests)

add_executable(platform_profile_tests
    fic/platform/PlatformProfileTests.cpp
)
target_include_directories(platform_profile_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_compile_definitions(platform_profile_tests PRIVATE
    FIC_CMAKE_PAM_PASSWORD_QUALITY_PROVIDER="${FIC_PAM_PASSWORD_QUALITY_PROVIDER}"
    FIC_CMAKE_PAM_PASSWORD_HISTORY_PROVIDER="${FIC_PAM_PASSWORD_HISTORY_PROVIDER}"
)
target_link_libraries(platform_profile_tests PRIVATE fic-platform)
add_test(NAME platform_profile_tests COMMAND platform_profile_tests)
add_test(
    NAME pam_policy_defaults_tests
    COMMAND ${CMAKE_COMMAND}
        -DFIC_SOURCE_DIR=${CMAKE_SOURCE_DIR}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/fic/platform/PamPolicyDefaultsTests.cmake
)

add_executable(command_hash_batch_tests
    common/core/integrity/CommandHashBatchTests.cpp
)
target_link_libraries(command_hash_batch_tests PRIVATE fic-core)
add_test(NAME command_hash_batch_tests COMMAND command_hash_batch_tests)
set_tests_properties(command_hash_batch_tests PROPERTIES SKIP_RETURN_CODE 77)

add_executable(content_digest_tests
    common/core/integrity/ContentDigestTests.cpp
)
target_link_libraries(content_digest_tests PRIVATE fic-core)
add_test(NAME content_digest_tests COMMAND content_digest_tests)

add_executable(command_hash_security_tests
    common/core/integrity/CommandHashSecurityTests.cpp
)
target_include_directories(command_hash_security_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-common/fic-core/src
)
target_link_libraries(command_hash_security_tests PRIVATE fic-core)
add_test(NAME command_hash_security_tests COMMAND command_hash_security_tests)
set_tests_properties(command_hash_security_tests PROPERTIES TIMEOUT 5)

add_executable(verified_process_executor_tests
    common/core/process/VerifiedProcessExecutorTests.cpp
)
target_include_directories(verified_process_executor_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-common/fic-core/src
)
target_link_libraries(verified_process_executor_tests PRIVATE fic-core)
target_link_options(verified_process_executor_tests PRIVATE
    "-Wl,--wrap=fork" "-Wl,--wrap=pipe"
)
add_test(NAME verified_process_executor_tests COMMAND verified_process_executor_tests)
set_tests_properties(verified_process_executor_tests PROPERTIES TIMEOUT 10)

add_executable(process_output_limit_tests
    common/core/process/ProcessOutputLimitTests.cpp
)
target_include_directories(process_output_limit_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-common/fic-core/src
)
target_link_libraries(process_output_limit_tests PRIVATE fic-core Threads::Threads)
add_test(NAME process_output_limit_tests COMMAND process_output_limit_tests)
set_tests_properties(process_output_limit_tests PROPERTIES TIMEOUT 20)

add_executable(process_cancellation_tests
    common/core/process/ProcessCancellationTests.cpp
)
target_include_directories(process_cancellation_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-common/fic-core/src
)
target_link_libraries(process_cancellation_tests PRIVATE fic-core)
add_test(NAME process_cancellation_tests COMMAND process_cancellation_tests)
set_tests_properties(process_cancellation_tests PROPERTIES TIMEOUT 65)

add_executable(security_audit_tests
    common/core/logging/SecurityAuditTests.cpp
)
target_link_libraries(security_audit_tests PRIVATE fic-core)
add_test(NAME security_audit_tests COMMAND security_audit_tests)

add_executable(admin_audit_tests
    fic/daemon/AdminAuditTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/AdminAudit.cpp
)
target_include_directories(admin_audit_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(admin_audit_tests PRIVATE fic-core)
add_test(NAME admin_audit_tests COMMAND admin_audit_tests)

add_executable(log_records_reader_tests
    fic/daemon/LogRecordsReaderTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/LogRecordsReader.cpp
)
target_include_directories(log_records_reader_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(log_records_reader_tests PRIVATE fic-ipc)
add_test(NAME log_records_reader_tests COMMAND log_records_reader_tests)

add_executable(device_audit_tests
    fic-dick/daemon/DeviceAuditTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/daemon/DeviceAudit.cpp
)
target_include_directories(device_audit_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
target_link_libraries(device_audit_tests PRIVATE fic-core)
add_test(NAME device_audit_tests COMMAND device_audit_tests)

add_executable(permanent_device_incident_tests
    fic-dick/daemon/PermanentDeviceIncidentTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/daemon/PermanentDeviceIncident.cpp
)
target_include_directories(permanent_device_incident_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/include
)
target_link_libraries(permanent_device_incident_tests PRIVATE fic-core)
add_test(NAME permanent_device_incident_tests COMMAND permanent_device_incident_tests)

add_executable(permanent_device_incident_integration_tests
    fic-dick/daemon/PermanentDeviceIncidentIntegrationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/daemon/PermanentDeviceIncident.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/daemon/DeviceIncidentSender.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/src/FicIpcClient.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
)
target_include_directories(permanent_device_incident_integration_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/include
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/src
    ${CMAKE_BINARY_DIR}/fic-common/fic-ipc/generated/include
)
target_link_libraries(permanent_device_incident_integration_tests PRIVATE
    fic-core Threads::Threads)
add_test(NAME permanent_device_incident_integration_tests
         COMMAND permanent_device_incident_integration_tests)

add_executable(device_incident_event_tests
    fic/daemon/DeviceIncidentEventTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DeviceIncidentEvent.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dc/DC.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/src/Policy.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/src/PolicyTypeValue.cpp
)
target_include_directories(device_incident_event_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
)
target_link_libraries(device_incident_event_tests PRIVATE
    fic-core fic-ipc Threads::Threads)
add_test(NAME device_incident_event_tests COMMAND device_incident_event_tests)

add_executable(device_severity_config_upgrade_tests
    fic/daemon/DeviceSeverityConfigUpgradeTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DeviceIncidentEvent.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dc/DC.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/src/Policy.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/src/PolicyTypeValue.cpp
)
target_include_directories(device_severity_config_upgrade_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
)
target_link_libraries(device_severity_config_upgrade_tests PRIVATE
    fic-core fic-ipc Threads::Threads)
add_test(NAME device_severity_config_upgrade_tests
         COMMAND device_severity_config_upgrade_tests)

add_executable(device_incident_response_compat_tests
    fic/daemon/DeviceIncidentResponseCompatTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DeviceIncidentEvent.cpp
    ${CMAKE_SOURCE_DIR}/fic-dick/src/daemon/PermanentDeviceIncident.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/src/Policy.cpp
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/src/PolicyTypeValue.cpp
)
target_include_directories(device_incident_response_compat_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
    ${CMAKE_SOURCE_DIR}/fic-dick/src
    ${CMAKE_SOURCE_DIR}/fic-common/fic-policy/include
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/include
    ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/src
    ${CMAKE_BINARY_DIR}/fic-common/fic-ipc/generated/include
)
target_link_libraries(device_incident_response_compat_tests PRIVATE
    fic-core Threads::Threads)
add_test(NAME device_incident_response_compat_tests
         COMMAND device_incident_response_compat_tests)

add_executable(checked_device_inventory_tests
    fic-dick/daemon/CheckedDeviceInventoryTests.cpp
)
target_include_directories(checked_device_inventory_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-common/fic-device-db/include
    ${CMAKE_SOURCE_DIR}/fic-common/fic-core/include
)
target_link_libraries(checked_device_inventory_tests PRIVATE
    fic-device-db fic-core)
add_test(NAME checked_device_inventory_tests
         COMMAND checked_device_inventory_tests)

add_executable(permanent_device_retry_tests
    fic-dick/daemon/PermanentDeviceRetryTests.cpp
)
target_include_directories(permanent_device_retry_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
add_test(NAME permanent_device_retry_tests
         COMMAND permanent_device_retry_tests)

add_executable(reconciliation_outcome_tests
    fic-dick/daemon/ReconciliationOutcomeTests.cpp
)
target_include_directories(reconciliation_outcome_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic-dick/src
)
add_test(NAME reconciliation_outcome_tests
         COMMAND reconciliation_outcome_tests)

add_executable(model_a_containment_tests
    fic/incident/ModelAContainmentTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/LogindSessionContainmentBackend.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/session/SystemLogindClient.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentController.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentSessionTargetStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentRecoveryConfigReader.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp
)
target_include_directories(model_a_containment_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src)
find_package(PkgConfig QUIET)
pkg_check_modules(FIC_MA_LIBSYSTEMD QUIET IMPORTED_TARGET libsystemd)
target_link_libraries(model_a_containment_tests PRIVATE
    fic-core fic-platform Threads::Threads
    ${FIC_MA_LIBSYSTEMD_LINK})
if(TARGET PkgConfig::FIC_MA_LIBSYSTEMD)
    target_link_libraries(model_a_containment_tests PRIVATE
        PkgConfig::FIC_MA_LIBSYSTEMD)
endif()
add_test(NAME model_a_containment_tests COMMAND model_a_containment_tests)

add_executable(calc_hash_command_tests
    fic/daemon/CalcHashCommandTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/CalcHashCommand.cpp
)
target_include_directories(calc_hash_command_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
target_link_libraries(calc_hash_command_tests PRIVATE fic-core fic-ipc)
add_test(NAME calc_hash_command_tests COMMAND calc_hash_command_tests)
set_tests_properties(calc_hash_command_tests PROPERTIES TIMEOUT 5)

add_executable(package_trust_selection_tests
    fic/trust/PackageTrustSelectionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/trust/PackageTrustSelection.cpp
)
target_include_directories(package_trust_selection_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src
)
add_test(NAME package_trust_selection_tests COMMAND package_trust_selection_tests)

add_executable(schema_contract_tests common/version/SchemaContractTests.cpp)
target_compile_definitions(schema_contract_tests PRIVATE
    FIC_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
target_link_libraries(schema_contract_tests PRIVATE
    fic-core
    fic-device-db
)
add_test(NAME schema_contract_tests COMMAND schema_contract_tests)

# These fixtures use assert for both initialization and verification. Keep
# those assertions active in test binaries built with MinSizeRel or Release.
foreach(assertion_test IN ITEMS device_tree_revision_tests device_tree_snapshot_tests
        device_category_policy_tests device_policy_compiler_tests device_lifecycle_tests
        calc_hash_command_tests schema_contract_tests)
    target_compile_options(${assertion_test} PRIVATE "$<$<COMPILE_LANG_AND_ID:CXX,GNU,Clang>:-UNDEBUG>")
endforeach()

# Test labels are the authoritative selection contract for local hooks and CI.
# Keep root-only and environment-facing tests out of the fast developer loop.
set(FIC_STATIC_TESTS
    device_control_static_checks
    path_layout_static_checks
    ssh_policy_static_checks
    platform_profile_static_checks
    pam_packaging_static_checks
    gui_runtime_compliance_static_checks
    corresponding_source_contract_tests
    firewall_static_checks
    module_ui_static_checks
    session_agent_static_checks
    desktop_environment_architecture_static_checks
    packaging_build_resource_tests
    deb_binary_depends_tests
    version_contract_tests
    release_contract_tests
    pam_policy_defaults_tests
)

set(FIC_INTEGRATION_TESTS
    cli_device_id_argument_tests
    fic_gui_license_info
    session_event_server_tests
    session_agent_client_tests
    ipc_transport_tests
    admin_socket_tests
    mode_and_owner_tests
    session_agent_install_layout_tests
)

set(FIC_ROOT_TESTS
    command_hash_batch_tests
)

set(FIC_UNIT_TESTS
    module_registry_tests
    policy_execution_planner_tests
    module_descriptor_tests
    policy_descriptor_tests
    policy_service_tests
    cli_policy_set_tests
    device_id_parser_tests
    firewall_tests
    gsettings_value_parser_tests
    controlled_desktop_environments_tests
    session_aware_policy_tests
    desktop_global_config_reconciler_tests
    gnome_system_backend_tests
    fly_system_backend_tests
    screenlock_timeout_global_tests
    session_setting_reconciler_tests
    xfce_backend_tests
    session_ready_retry_tests
    session_ready_validation_tests
    build_info_tests
    runtime_paths_tests
    exclusive_pid_lock_tests
    session_identity_resolver_tests
    session_selection_tests
    device_tree_revision_tests
    device_category_policy_tests
    device_tree_snapshot_tests
    device_policy_compiler_tests
    device_lifecycle_tests
    device_enforcer_tests
    ipc_paths_tests
    ipc_protocol_validation_tests
    sudoers_configuration_tests
    sudo_secure_path_policy_type_value_tests
    file_handler_options_tests
    trusted_file_reader_tests
    sysctl_configuration_tests
    mutation_journal_tests
    pam_provider_managed_block_tests
    pam_provider_managed_block_file_tests
    pam_provider_managed_entry_journal_tests
    rollback_executor_tests
    grub_policy_tests
    pam_configuration_tests
    pam_control_flow_analyzer_tests
    pam_auth_update_topology_tests
    pam_slot_attach_validator_tests
    pam_disable_nopasswdlogin_policy_tests
    pam_disable_root_sddm_login_policy_tests
    passwdqc_config_file_tests
    alt_pam_faillock_topology_tests
    alt_pam_password_history_topology_tests
    identity_configuration_transaction_tests
    identity_policy_hierarchy_tests
    identity_configuration_editors_tests
    password_aging_tests
    user_creation_tests
    identity_concrete_policies_tests
    ssh_runtime_tests
    ssh_apply_rollback_tests
    ssh_mfa_dependency_tests
    platform_profile_tests
    command_hash_security_tests
    verified_process_executor_tests
    process_output_limit_tests
    process_cancellation_tests
    security_audit_tests
    admin_audit_tests
    device_audit_tests
    calc_hash_command_tests
    package_trust_selection_tests
    schema_contract_tests
)

set_tests_properties(${FIC_STATIC_TESTS} PROPERTIES LABELS "static")
set_tests_properties(${FIC_INTEGRATION_TESTS} PROPERTIES LABELS "integration")
set_tests_properties(${FIC_ROOT_TESTS} PROPERTIES LABELS "root;integration")
set_tests_properties(${FIC_UNIT_TESTS} PROPERTIES LABELS "unit")

add_executable(display_manager_transaction_tests
    fic/modules/oss/display_manager/DisplayManagerTransactionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/OSS.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/DisplayManager.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/DisplayManagerInventory.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/DisplayManagerConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/ControlledDisplayManagersPolicyTypeValue.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/policies/OSS_controlled_display_managers.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/policies/OSS_disable_autologin.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/policies/OSS_absence_of_uncontrolled_display_managers.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryMutation.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyExecutionPlanner.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp
)
target_include_directories(display_manager_transaction_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(display_manager_transaction_tests PRIVATE fic-core fic-policy fic-platform PkgConfig::FIC_DM_GLIB Qt${QT_VERSION_MAJOR}::Core)
add_test(NAME display_manager_transaction_tests COMMAND display_manager_transaction_tests)
set_tests_properties(display_manager_transaction_tests PROPERTIES LABELS "unit;root")

# Real graphical policy declarations/JSON/planner with only own OS apply stubbed.
get_target_property(POLICY_SAVE_DM_SOURCES display_manager_transaction_tests SOURCES)
get_target_property(POLICY_SAVE_DE_SOURCES controlled_desktop_environments_tests SOURCES)
set(POLICY_SAVE_SOURCES ${POLICY_SAVE_DM_SOURCES} ${POLICY_SAVE_DE_SOURCES})
list(FILTER POLICY_SAVE_SOURCES EXCLUDE REGEX "Tests\\.cpp$")
list(REMOVE_DUPLICATES POLICY_SAVE_SOURCES)
add_executable(policy_save_dependency_tests
    fic-gui/policies/PolicySaveDependencyTests.cpp
    fic-gui/policies/PolicyScopeProductionTests.cpp
    fic-gui/policies/PolicySaveDaemonFixture.cpp
    ${POLICY_SAVE_SOURCES}
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/desktop_environment/policies/OSS_absence_of_uncontrolled_desktop_environments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/services/PolicyService.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/PolicyDescriptor.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/ModuleDescriptor.cpp
)
target_include_directories(policy_save_dependency_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(policy_save_dependency_tests PRIVATE
    fic-core fic-policy fic-platform fic-ipc PkgConfig::FIC_DM_GLIB Qt${QT_VERSION_MAJOR}::Core)
add_test(NAME policy_save_dependency_tests COMMAND policy_save_dependency_tests)
set_tests_properties(policy_save_dependency_tests PROPERTIES LABELS "unit")


# Explicit root disposable-container native probe; never ordinary host CTest.
add_executable(display_manager_native_probe
    integration/desktop/dm-journal-native-driver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/DisplayManagerConfigTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp)
target_include_directories(display_manager_native_probe PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(display_manager_native_probe PRIVATE fic-core fic-policy fic-platform PkgConfig::FIC_DM_GLIB Qt${QT_VERSION_MAJOR}::Core)

# Offscreen integration tests use only injected administrative transports.
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)
find_package(OpenSSL REQUIRED)
file(GLOB_RECURSE INCIDENT_GUI_TEST_SOURCES "${CMAKE_SOURCE_DIR}/fic-gui/src/*.cpp")
list(FILTER INCIDENT_GUI_TEST_SOURCES EXCLUDE REGEX "/app/main\\.cpp$")
add_executable(incident_gui_tests
    fic-gui/incidents/IncidentGuiTests.cpp
    ${INCIDENT_GUI_TEST_SOURCES}
    ${CMAKE_SOURCE_DIR}/fic-gui/src/app/resources.qrc)
set_target_properties(incident_gui_tests PROPERTIES AUTOMOC ON AUTOUIC ON AUTORCC ON)
target_include_directories(incident_gui_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(incident_gui_tests PRIVATE Qt${QT_VERSION_MAJOR}::Widgets fic-ipc OpenSSL::SSL OpenSSL::Crypto ${CMAKE_DL_LIBS})
add_test(NAME incident_gui_tests COMMAND incident_gui_tests)
set_tests_properties(incident_gui_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;FIC_SOCKET_PATH=/tmp/fic-incident-tests-no-daemon.sock" TIMEOUT 30)
if(Python3_Interpreter_FOUND)
    add_test(NAME incident_gui_static_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/fic-gui/incidents/static_checks.py ${CMAKE_SOURCE_DIR})
endif()
add_executable(incident_history_tests
    fic-gui/incidents/IncidentHistoryTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/incidents/models/IncidentStatus.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/incidents/models/IncidentAuditModel.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/incidents/services/IncidentService.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/incidents/services/IncidentHistoryService.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/incidents/pages/IncidentHistoryView.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/shared/i18n/QLocalizationManager.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/app/resources.qrc)
set_target_properties(incident_history_tests PROPERTIES AUTOMOC ON AUTORCC ON)
target_include_directories(incident_history_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(incident_history_tests PRIVATE Qt${QT_VERSION_MAJOR}::Widgets fic-ipc fic-core)
add_test(NAME incident_history_tests COMMAND incident_history_tests)
set_tests_properties(incident_history_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;FIC_SOCKET_PATH=/tmp/fic-incident-tests-no-daemon.sock" TIMEOUT 30)

add_executable(sudoers_authentication_tests
    fic/modules/dac/SudoersAuthenticationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationGrammar.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersLogicalEntries.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaults.cpp)
target_include_directories(sudoers_authentication_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sudoers_authentication_tests PRIVATE fic-core)
add_test(NAME sudoers_authentication_tests COMMAND sudoers_authentication_tests)

# Source editors and their rollback dispatcher share the same transaction.
get_property(fic_test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(fic_test_target IN LISTS fic_test_targets)
    get_target_property(fic_test_sources ${fic_test_target} SOURCES)
    foreach(fic_test_source IN LISTS fic_test_sources)
        if(fic_test_source MATCHES "(/Sudo.cpp|/RollbackExecutor.cpp)$")
            target_sources(${fic_test_target} PRIVATE
                ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationTransaction.cpp)
            break()
        endif()
    endforeach()
endforeach()
get_target_property(fic_auth_transaction_sources sudoers_global_defaults_transaction_tests SOURCES)
list(FILTER fic_auth_transaction_sources EXCLUDE REGEX "SudoersGlobalDefaultsTransactionTests.cpp$")
add_executable(sudoers_authentication_transaction_tests
    fic/modules/dac/SudoersAuthenticationTransactionTests.cpp
    ${fic_auth_transaction_sources}
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersAuthenticationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersScopedDefaultsTransaction.cpp)
target_include_directories(sudoers_authentication_transaction_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sudoers_authentication_transaction_tests PRIVATE fic-core fic-policy Threads::Threads)
add_test(NAME sudoers_authentication_transaction_tests COMMAND sudoers_authentication_transaction_tests)

# Standalone component: no production policy adapters or callers.
set(FIC_VERIFIED_CONFIG_SOURCES
    ${CMAKE_SOURCE_DIR}/fic/src/service/VerifiedConfigServiceActivator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/VerifiedConfigMountSupport.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/VerifiedConfigSystemd.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/VerifiedConfigLaunchContract.cpp)
add_executable(verified_config_service_tests
    fic/service/VerifiedConfigServiceTests.cpp ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(verified_config_service_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_compile_definitions(verified_config_service_tests PRIVATE FIC_ACTIVATOR_TESTING=1)
target_link_libraries(verified_config_service_tests PRIVATE fic-core fic-platform)
add_test(NAME verified_config_service_tests COMMAND verified_config_service_tests)
set_tests_properties(verified_config_service_tests PROPERTIES LABELS unit)
find_package(PkgConfig REQUIRED)
pkg_check_modules(FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
target_link_libraries(verified_config_service_tests PRIVATE PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_executable(verified_config_service_native_tests
    fic/service/VerifiedConfigServiceNativeTests.cpp ${FIC_VERIFIED_CONFIG_SOURCES})
target_compile_definitions(verified_config_service_native_tests PRIVATE FIC_ACTIVATOR_TESTING=1)
target_include_directories(verified_config_service_native_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(verified_config_service_native_tests PRIVATE fic-core fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME verified_config_service_native_tests COMMAND verified_config_service_native_tests)
set_tests_properties(verified_config_service_native_tests PROPERTIES SKIP_RETURN_CODE 77 LABELS "native;root")
if(Python3_Interpreter_FOUND)
    add_test(NAME openssh_native_harness_contract
        COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/integration/verified_config_service/openssh_native/harness.py --self-test)
    set_tests_properties(openssh_native_harness_contract PROPERTIES LABELS "unit;integration")
endif()

set(FIC_SSH_MFA_PROOF_SOURCES
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamControlFlowAnalyzer.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderCatalog.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderInspector.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderSemanticVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionValueCodec.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPwhistoryArguments.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PasswdqcConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwhistoryConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PwqualityConfigFile.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp)
set(FIC_SSH_VERIFIED_SOURCES ${FIC_SSH_MFA_PROOF_SOURCES}
    ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/SshVerifiedActivationAdapter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/SshVerifiedInputClosure.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/UbuntuSshSocketFlow.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/SshListenerProof.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/AltSshServiceFlow.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRuntime.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigAudit.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigSyntax.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshManagedBlock.cpp)
add_executable(ssh_verified_activation_tests fic/service/SshVerifiedActivationTests.cpp
    ${FIC_SSH_VERIFIED_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(ssh_verified_activation_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(ssh_verified_activation_tests PRIVATE fic-core fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME ssh_verified_activation_tests COMMAND ssh_verified_activation_tests)
set_tests_properties(ssh_verified_activation_tests PROPERTIES LABELS unit)
target_sources(verified_config_service_native_tests PRIVATE ${FIC_SSH_VERIFIED_SOURCES})

add_executable(daemon_instance_lock_tests
    fic/daemon/DaemonInstanceLockTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp)
target_include_directories(daemon_instance_lock_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
add_test(NAME daemon_instance_lock_tests COMMAND daemon_instance_lock_tests)
set_tests_properties(daemon_instance_lock_tests PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)

if(Python3_Interpreter_FOUND)
    add_test(NAME daemon_singleton_startup_static_checks
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/daemon-singleton/static_checks.py ${CMAKE_SOURCE_DIR})
endif()
if(Python3_Interpreter_FOUND)
    add_test(NAME daemon_singleton_startup_native
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/daemon-singleton/startup_native.py $<TARGET_FILE:fic> $<TARGET_FILE:daemon_instance_lock_tests>)
    set_tests_properties(daemon_singleton_startup_native PROPERTIES TIMEOUT 40 SKIP_RETURN_CODE 77)
endif()
if(Python3_Interpreter_FOUND)
    add_test(NAME maintenance_preflight_native
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/daemon-singleton/preflight_native.py $<TARGET_FILE:fic>)
    set_tests_properties(maintenance_preflight_native PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
endif()
add_executable(maintenance_admission_tests fic/daemon/MaintenanceAdmissionTests.cpp)
target_include_directories(maintenance_admission_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
add_test(NAME maintenance_admission_tests COMMAND maintenance_admission_tests)
add_executable(stopped_writers_proof_tests fic/daemon/StoppedWritersProofTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/StoppedWritersProof.cpp)
target_include_directories(stopped_writers_proof_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
add_test(NAME stopped_writers_proof_tests COMMAND stopped_writers_proof_tests)
add_executable(package_unknown_writer_fixture fic/daemon/PackageUnknownWriterFixture.cpp)
add_executable(package_writer_processes_tests fic/daemon/PackageWriterProcessesTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PackageWriterProcesses.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp)
target_include_directories(package_writer_processes_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(package_writer_processes_tests PRIVATE fic-core)
add_dependencies(package_writer_processes_tests package_unknown_writer_fixture)
add_test(NAME package_writer_processes_tests COMMAND package_writer_processes_tests $<TARGET_FILE:package_unknown_writer_fixture>)
set_tests_properties(package_writer_processes_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(package_pam_hooks_tests fic/daemon/PackagePamHooksTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PackagePamHooks.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/AltIncidentAccessGateTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp)
target_include_directories(package_pam_hooks_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(package_pam_hooks_tests PRIVATE fic-core fic-platform ${CMAKE_DL_LIBS})
add_dependencies(package_pam_hooks_tests pam_fic_access)
add_test(NAME package_pam_hooks_tests COMMAND package_pam_hooks_tests $<TARGET_FILE:pam_fic_access>)
set_tests_properties(package_pam_hooks_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(package_pam_hooks_native_driver
    integration/maintenance-lifecycle/PackagePamHooksDriver.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PackagePamHooks.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/incident/AltIncidentAccessGateTopology.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamConfigFileTransaction.cpp)
target_include_directories(package_pam_hooks_native_driver PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(package_pam_hooks_native_driver PRIVATE fic-core fic-platform ${CMAKE_DL_LIBS})

add_test(NAME package_pam_hooks_native
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/maintenance-lifecycle/native_pam_hooks.py
    ${CMAKE_SOURCE_DIR} $<TARGET_FILE:package_pam_hooks_native_driver> $<TARGET_FILE:pam_fic_access>
    $<$<STREQUAL:${FIC_TARGET_PLATFORM},alt-p11>:alt>)
set_tests_properties(package_pam_hooks_native PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "native;root")

# Ssh policy callers use the same verified engine as fic.
get_property(FIC_LOCAL_TEST_TARGETS DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(ssh_caller IN LISTS FIC_LOCAL_TEST_TARGETS)
    get_target_property(ssh_sources ${ssh_caller} SOURCES)
    if("${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/Ssh.cpp" IN_LIST ssh_sources OR
       "${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshRollback.cpp" IN_LIST ssh_sources)
        foreach(mfa_source IN ITEMS modules/net/NET.cpp modules/net/ssh/SshMfaPolicy.cpp)
            if(NOT "${CMAKE_SOURCE_DIR}/fic/src/${mfa_source}" IN_LIST ssh_sources)
                target_sources(${ssh_caller} PRIVATE "${CMAKE_SOURCE_DIR}/fic/src/${mfa_source}")
            endif()
        endforeach()
        target_sources(${ssh_caller} PRIVATE ${FIC_VERIFIED_CONFIG_SOURCES} ${FIC_SSH_MFA_PROOF_SOURCES}
            ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/SshVerifiedActivationAdapter.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/SshVerifiedInputClosure.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/UbuntuSshSocketFlow.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/SshListenerProof.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/service/ssh/AltSshServiceFlow.cpp)
        target_link_libraries(${ssh_caller} PRIVATE PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
    endif()
endforeach()

# Guard only; native audit requires an explicitly disposable systemd container.
if(Python3_Interpreter_FOUND)
    add_test(NAME ubuntu_ssh_socket_research_guard
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/ssh-ubuntu-socket-research/research.py --self-test)
endif()

# Read-only guard test; actual ALT audit runs only in an explicit disposable PID1 container.
if(Python3_Interpreter_FOUND)
    add_test(NAME alt_p11_ssh_research_guard
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/ssh-alt-p11-research/research.py --self-test)
endif()

add_executable(uninstall_lifecycle_tests fic/daemon/UninstallLifecycleTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/UninstallLifecycle.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PackageLifecycleAdmission.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp)
target_include_directories(uninstall_lifecycle_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(uninstall_lifecycle_tests PRIVATE fic-core)
add_test(NAME uninstall_lifecycle_tests COMMAND uninstall_lifecycle_tests)
set_tests_properties(uninstall_lifecycle_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(uninstall_override_tests fic/daemon/UninstallOverrideTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/UninstallOverride.cpp)
target_include_directories(uninstall_override_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(uninstall_override_tests PRIVATE fic-core)
add_test(NAME uninstall_override_tests COMMAND uninstall_override_tests)
set_tests_properties(uninstall_override_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(uninstall_release_order_tests fic/daemon/UninstallReleaseOrderTests.cpp)
target_include_directories(uninstall_release_order_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
add_test(NAME uninstall_release_order_tests COMMAND uninstall_release_order_tests)
add_executable(package_release_support_tests fic/daemon/PackageReleaseSupportTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PackageReleaseSupport.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamPlatformComposition.cpp)
target_link_libraries(package_release_support_tests PRIVATE fic-platform fic-core fic-policy)
add_test(NAME package_release_support_tests COMMAND package_release_support_tests)
set_tests_properties(package_release_support_tests PROPERTIES LABELS "unit")
add_executable(package_state_store_tests fic/daemon/PackageStateStoreTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/PackageStateStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DaemonInstanceLock.cpp)
target_include_directories(package_state_store_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(package_state_store_tests PRIVATE fic-core)
add_test(NAME package_state_store_tests COMMAND package_state_store_tests)
set_tests_properties(package_state_store_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
add_executable(sssd_uninstall_inspection_tests fic/daemon/SssdUninstallInspectionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp)
target_include_directories(sssd_uninstall_inspection_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_uninstall_inspection_tests PRIVATE fic-core fic-platform)
add_test(NAME sssd_uninstall_inspection_tests COMMAND sssd_uninstall_inspection_tests)
set_tests_properties(sssd_uninstall_inspection_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

set(FIC_SSSD_I1_SOURCES
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdServiceAdmission.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdVerifiedInputClosure.cpp)
add_executable(sssd_input_closure_tests fic/service/SssdInputClosureTests.cpp
    ${FIC_SSSD_I1_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(sssd_input_closure_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_input_closure_tests PRIVATE fic-core fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME sssd_input_closure_tests COMMAND sssd_input_closure_tests
    ${CMAKE_CURRENT_SOURCE_DIR}/integration/sssd-i1/launch-fixtures.json)
set_tests_properties(sssd_input_closure_tests PROPERTIES LABELS unit)

if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_i1_evidence_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/integration/sssd-i1/check-evidence.py)
    set_tests_properties(sssd_i1_evidence_checks PROPERTIES LABELS "unit;integration")
endif()

set(FIC_SSSD_I2_SOURCES
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdDomainScope.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdEffectiveConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdRelationValidator.cpp)
add_executable(sssd_domain_semantics_tests fic/service/SssdDomainSemanticsTests.cpp
    ${FIC_SSSD_I2_SOURCES} ${FIC_SSSD_I1_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(sssd_domain_semantics_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_domain_semantics_tests PRIVATE fic-core fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME sssd_domain_semantics_tests COMMAND sssd_domain_semantics_tests)
set_tests_properties(sssd_domain_semantics_tests PROPERTIES LABELS unit)
if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_i2_evidence_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/integration/sssd-i2/check-evidence.py)
    set_tests_properties(sssd_i2_evidence_checks PROPERTIES LABELS "unit;integration")
endif()

add_executable(sssd_verified_activation_tests fic/service/SssdVerifiedActivationTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdVerifiedActivationAdapter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdRuntimeProof.cpp
    ${FIC_SSSD_I2_SOURCES} ${FIC_SSSD_I1_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(sssd_verified_activation_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_verified_activation_tests PRIVATE fic-core fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME sssd_verified_activation_tests COMMAND sssd_verified_activation_tests
    ${CMAKE_SOURCE_DIR}/tests/integration/sssd-i1/launch-fixtures.json)
set_tests_properties(sssd_verified_activation_tests PROPERTIES LABELS unit)
if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_i3_evidence_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/integration/sssd-i3/check-evidence.py)
    set_tests_properties(sssd_i3_evidence_checks PROPERTIES LABELS "unit;integration")
endif()

add_executable(sssd_transaction_tests fic/service/SssdTransactionTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaActivationState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdTransactionCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdVerifiedActivationAdapter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdRuntimeProof.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
    ${FIC_SSSD_I2_SOURCES} ${FIC_SSSD_I1_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(sssd_transaction_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_transaction_tests PRIVATE fic-core fic-policy fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
add_test(NAME sssd_transaction_tests COMMAND sssd_transaction_tests)
set_tests_properties(sssd_transaction_tests PROPERTIES LABELS unit)

target_compile_definitions(sssd_transaction_tests PRIVATE FIC_ACTIVATOR_TESTING=1)
if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_i4_evidence_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/integration/sssd-i4/check-evidence.py)
    set_tests_properties(sssd_i4_evidence_checks PROPERTIES LABELS "unit;integration")
endif()

add_executable(sssd_proven_removal_tests fic/service/SssdProvenRemovalTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp)
target_include_directories(sssd_proven_removal_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_proven_removal_tests PRIVATE fic-core fic-platform)
add_test(NAME sssd_proven_removal_tests COMMAND sssd_proven_removal_tests)
set_tests_properties(sssd_proven_removal_tests PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30 LABELS unit)
if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_i5_evidence_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/integration/sssd-i5/check-evidence.py)
    set_tests_properties(sssd_i5_evidence_checks PROPERTIES LABELS "unit;integration")
endif()

# Reuse the PAM analyzer source set for the suppression rollback route.
get_target_property(fic_nopasswdlogin_sources pam_control_flow_analyzer_tests SOURCES)
list(FILTER fic_nopasswdlogin_sources INCLUDE REGEX "/fic/src/modules/identity_access/pam/.*[.]cpp$")
add_library(fic-pam-nopasswdlogin-test-support STATIC ${fic_nopasswdlogin_sources})
target_include_directories(fic-pam-nopasswdlogin-test-support PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(fic-pam-nopasswdlogin-test-support PUBLIC fic-core fic-policy fic-platform)

# RollbackDispatcher's production SSSD route uses the same coordinator as
# policies. Compile its test support once, without Docker/native side effects.
add_library(fic-sssd-integration-test-support STATIC
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaActivationState.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdTransactionCoordinator.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdVerifiedActivationAdapter.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/service/sssd/SssdRuntimeProof.cpp
    ${FIC_SSSD_I1_SOURCES} ${FIC_SSSD_I2_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES})
target_include_directories(fic-sssd-integration-test-support PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(fic-sssd-integration-test-support PUBLIC fic-core fic-policy fic-platform PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
get_property(fic_sssd_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(fic_sssd_target IN LISTS fic_sssd_targets)
    get_target_property(fic_sssd_sources ${fic_sssd_target} SOURCES)
    foreach(fic_sssd_source IN LISTS fic_sssd_sources)
        if(fic_sssd_source MATCHES "/RollbackExecutor.cpp$")
            target_link_libraries(${fic_sssd_target} PRIVATE fic-sssd-integration-test-support fic-pam-nopasswdlogin-test-support)
            target_sources(${fic_sssd_target} PRIVATE
                ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/alt_groups/AltGroupTransaction.cpp)
            break()
        endif()
    endforeach()
endforeach()

add_executable(sssd_production_policy_tests fic/service/SssdProductionPolicyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/IdentityAccessPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/policies/SssdOfflineCredentialsExpirationPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/policies/SssdCacheCredentialsPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/policies/SssdAccountCacheExpirationPolicy.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/sssd/SssdConfiguration.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/shared/configuration/PreparedFileChange.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/composite/ConfigurationTransaction.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/rollback/DaemonMutationJournal.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp)
target_include_directories(sssd_production_policy_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(sssd_production_policy_tests PRIVATE fic-sssd-integration-test-support)
add_test(NAME sssd_production_policy_tests COMMAND sssd_production_policy_tests)
set_tests_properties(sssd_production_policy_tests PROPERTIES LABELS unit)

add_executable(policy_no_default_editor_tests fic-gui/policies/PolicyNoDefaultEditorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/widgets/PolicyEditorWidget.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/PolicyDescriptor.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/ModuleDescriptor.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/services/PolicyService.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/shared/i18n/QLocalizationManager.cpp)
target_include_directories(policy_no_default_editor_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(policy_no_default_editor_tests PRIVATE Qt${QT_VERSION_MAJOR}::Widgets fic-ipc fic-core)
add_test(NAME policy_no_default_editor_tests COMMAND policy_no_default_editor_tests)
set_tests_properties(policy_no_default_editor_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;FIC_SOCKET_PATH=/tmp/fic-i6-no-daemon.sock" LABELS unit)

add_executable(policy_editor_severity_tests fic-gui/policies/PolicyEditorSeverityTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/widgets/PolicyEditorWidget.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/PolicyDescriptor.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/ModuleDescriptor.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/services/PolicyService.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/shared/i18n/QLocalizationManager.cpp)
target_include_directories(policy_editor_severity_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(policy_editor_severity_tests PRIVATE Qt${QT_VERSION_MAJOR}::Widgets fic-ipc fic-core)
add_test(NAME policy_editor_severity_tests COMMAND policy_editor_severity_tests)
set_tests_properties(policy_editor_severity_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;FIC_SOCKET_PATH=/tmp/fic-i6-no-daemon.sock" LABELS unit)

add_executable(device_tree_lazy_load_tests fic-gui/devices/DeviceTreeLazyLoadTests.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/devices/widgets/DeviceTree.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/shared/i18n/QLocalizationManager.cpp)
set_target_properties(device_tree_lazy_load_tests PROPERTIES AUTOMOC ON)
target_include_directories(device_tree_lazy_load_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_link_libraries(device_tree_lazy_load_tests PRIVATE Qt${QT_VERSION_MAJOR}::Widgets fic-ipc fic-core)
add_test(NAME device_tree_lazy_load_tests COMMAND device_tree_lazy_load_tests)
set_tests_properties(device_tree_lazy_load_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;FIC_SOCKET_PATH=/tmp/fic-device-tree-tests-no-daemon.sock;FIC_DEVICE_SOCKET_PATH=/tmp/fic-device-tree-tests-no-device-daemon.sock" TIMEOUT 30 LABELS unit)

add_executable(localization_multiline_tests fic-gui/i18n/LocalizationMultilineTests.cpp)
target_link_libraries(localization_multiline_tests PRIVATE fic-core)
target_compile_definitions(localization_multiline_tests PRIVATE FIC_LANG_DIR="${CMAKE_SOURCE_DIR}/fic/src/resources/lang")
add_test(NAME localization_multiline_tests COMMAND localization_multiline_tests)
set_tests_properties(localization_multiline_tests PROPERTIES LABELS unit)

if(Python3_Interpreter_FOUND)
    add_test(NAME sssd_i6_evidence_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/integration/sssd-i6/check-evidence.py)
    set_tests_properties(sssd_i6_evidence_checks PROPERTIES LABELS "historical-evidence;integration")
    add_test(NAME sssd_i6_historical_evidence_regression COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/integration/sssd-i6/test-historical-evidence.py)
    set_tests_properties(sssd_i6_historical_evidence_regression PROPERTIES LABELS "unit;integration")
endif()

target_link_libraries(identity_policy_hierarchy_tests PRIVATE fic-sssd-integration-test-support)

# PAM R1/I3: exercise the actual production registry factory. Reuse its
# existing source closure and link contract; do not copy registration logic.
add_executable(pam_dependency_contract_tests
    integration/pam-dependencies/Driver.cpp
    ${CMAKE_SOURCE_DIR}/fic-gui/src/features/policies/models/PolicyDescriptor.cpp)
target_include_directories(pam_dependency_contract_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic-gui/src)
target_compile_definitions(pam_dependency_contract_tests PRIVATE
    FIC_PAM_DEPENDENCIES_STATIC_CONFIG_DIR="${CMAKE_SOURCE_DIR}/fic/src/resources/config"
    FIC_PAM_DEPENDENCIES_CONFIG_DIR="${CMAKE_BINARY_DIR}/fic/generated/scripts/config")
if(TARGET fic-mfa-policy-runtime)
    target_link_libraries(pam_dependency_contract_tests PRIVATE fic-mfa-policy-runtime)
else()
    get_target_property(pam_dependency_sources fic SOURCES)
    list(FILTER pam_dependency_sources INCLUDE REGEX "\\.cpp$")
    list(FILTER pam_dependency_sources EXCLUDE REGEX "/src/main\\.cpp$")
    get_target_property(pam_dependency_includes fic INCLUDE_DIRECTORIES)
    get_target_property(pam_dependency_libraries fic LINK_LIBRARIES)
    get_target_property(pam_dependency_definitions fic COMPILE_DEFINITIONS)
    # The daemon-local libsystemd import is not visible in tests.
    list(REMOVE_ITEM pam_dependency_libraries PkgConfig::FIC_LIBSYSTEMD)
    list(APPEND pam_dependency_libraries PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD)
    target_sources(pam_dependency_contract_tests PRIVATE ${pam_dependency_sources})
    target_include_directories(pam_dependency_contract_tests PRIVATE ${pam_dependency_includes})
    target_compile_definitions(pam_dependency_contract_tests PRIVATE ${pam_dependency_definitions})
    target_link_libraries(pam_dependency_contract_tests PRIVATE ${pam_dependency_libraries})
endif()

add_test(NAME pam_dependency_contract_tests COMMAND pam_dependency_contract_tests --test ${CMAKE_BINARY_DIR}/pam-i3-contracts.json)
set_tests_properties(pam_dependency_contract_tests PROPERTIES LABELS "unit;integration")

add_executable(device_startup_readiness_tests
    fic/daemon/DeviceStartupReadinessTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/daemon/DeviceStartupReadiness.cpp)
target_include_directories(device_startup_readiness_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src ${CMAKE_SOURCE_DIR}/fic-common/fic-ipc/src)
target_link_libraries(device_startup_readiness_tests PRIVATE fic-ipc Threads::Threads)
add_test(NAME device_startup_readiness_tests COMMAND device_startup_readiness_tests)
set_tests_properties(device_startup_readiness_tests PROPERTIES LABELS "unit;root" SKIP_RETURN_CODE 77 TIMEOUT 20)

# Compile the actual distribution factories under test-only names. This keeps
# profile regressions independent of the host/selected build platform.
foreach(profile Debian12 Debian13 Ubuntu2404 Ubuntu2604 AltP11)
    add_library(sddm_test_profile_${profile} STATIC
        ${CMAKE_SOURCE_DIR}/fic/src/platform/profiles/${profile}Profile.cpp)
    target_include_directories(sddm_test_profile_${profile} PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_libraries(sddm_test_profile_${profile} PUBLIC fic-platform)
    target_compile_definitions(sddm_test_profile_${profile} PRIVATE
        makeBuildPlatformProfile=make${profile}SddmTestProfile)
    foreach(consumer platform_profile_tests pam_disable_root_sddm_login_policy_tests
                     pam_control_flow_analyzer_tests pam_capability_activation_policy_tests
                     pam_dependency_contract_tests)
        target_link_libraries(${consumer} PRIVATE sddm_test_profile_${profile})
    endforeach()
endforeach()
target_link_libraries(ssh_mfa_dependency_tests PRIVATE
    sddm_test_profile_Debian12 sddm_test_profile_Debian13)
target_sources(pam_capability_activation_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamDisableRootSddmLoginPolicy.cpp)

add_executable(periodic_apply_tests
    fic/daemon/PeriodicApplyTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/GLOBAL.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/system_settings/SystemSettings.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/system_settings/PeriodicApplySettings.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/global/system_settings/policies/GLOBAL_periodic_apply_settings.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryInitialization.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryJson.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/registry/PolicyRegistryMutation.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/policy/execution/PolicyDependencyGraph.cpp)
target_include_directories(periodic_apply_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(periodic_apply_tests PRIVATE fic-policy)
add_test(NAME periodic_apply_tests COMMAND periodic_apply_tests)
set_tests_properties(periodic_apply_tests PROPERTIES LABELS unit)
if(Python3_Interpreter_FOUND)
    add_test(NAME periodic_apply_contract_checks COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/fic/daemon/check-periodic-apply.py ${CMAKE_SOURCE_DIR})
    set_tests_properties(periodic_apply_contract_checks PROPERTIES LABELS static)
endif()

if(FIC_TARGET_PLATFORM STREQUAL "debian-13")
    get_target_property(empty_password_pam_sources pam_control_flow_analyzer_tests SOURCES)
    list(FILTER empty_password_pam_sources EXCLUDE REGEX "PamControlFlowAnalyzerTests\\.cpp$")
    add_executable(d13_empty_password_ownership_tests
        integration/pam-empty-password/OwnershipTests.cpp
        ${empty_password_pam_sources}
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
    )
    target_include_directories(d13_empty_password_ownership_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_libraries(d13_empty_password_ownership_tests PRIVATE fic-core fic-policy fic-platform Threads::Threads)
    get_target_property(mfa_sssd_sources sssd_uninstall_inspection_tests SOURCES)
    list(FILTER mfa_sssd_sources EXCLUDE REGEX "SssdUninstallInspectionTests\\.cpp$")
    add_executable(d13_mfa_probe
        integration/pam-mfa-d13/Probe.cpp
        ${empty_password_pam_sources}
        ${mfa_sssd_sources}
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaTopology.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/incident/PamIncidentAccessGateVerifier.cpp
    )
    target_include_directories(d13_mfa_probe PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_libraries(d13_mfa_probe PRIVATE fic-core fic-platform fic-policy)
    add_test(NAME d13_mfa_topology_tests COMMAND d13_mfa_probe self-test)
    add_executable(d13_mfa_ssh_stage_tests integration/pam-mfa-d13/SshStageTests.cpp)
    set_target_properties(d13_mfa_ssh_stage_tests PROPERTIES ENABLE_EXPORTS ON)
    target_include_directories(d13_mfa_ssh_stage_tests PRIVATE "${FIC_ACCESS_PAM_INCLUDE_DIR}")
    target_link_libraries(d13_mfa_ssh_stage_tests PRIVATE "${FIC_ACCESS_PAM_LIBRARY}" "${CMAKE_DL_LIBS}")
    add_dependencies(d13_mfa_ssh_stage_tests pam_fic_ssh_stage)
    add_test(NAME d13_mfa_ssh_stage_tests
             COMMAND d13_mfa_ssh_stage_tests $<TARGET_FILE:pam_fic_ssh_stage>)
    add_executable(d13_root_dm_module_tests integration/pam-mfa-d13/RootDmModuleTests.cpp)
    target_include_directories(d13_root_dm_module_tests PRIVATE "${FIC_ACCESS_PAM_INCLUDE_DIR}")
    target_link_libraries(d13_root_dm_module_tests PRIVATE "${FIC_ACCESS_PAM_LIBRARY}" "${CMAKE_DL_LIBS}")
    add_dependencies(d13_root_dm_module_tests pam_fic_mfa_session)
    add_test(NAME d13_root_dm_module_tests COMMAND d13_root_dm_module_tests
        $<TARGET_FILE:pam_fic_mfa_session>)
    set_tests_properties(d13_root_dm_module_tests PROPERTIES LABELS unit)
    add_executable(d13_unlock_totp_module_tests integration/pam-mfa-d13/UnlockTotpModuleTests.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/UnlockPamTransaction.cpp)
    target_include_directories(d13_unlock_totp_module_tests PRIVATE
        "${FIC_ACCESS_PAM_INCLUDE_DIR}" ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_libraries(d13_unlock_totp_module_tests PRIVATE "${FIC_ACCESS_PAM_LIBRARY}" "${CMAKE_DL_LIBS}")
    add_dependencies(d13_unlock_totp_module_tests pam_fic_unlock_totp)
    add_test(NAME d13_unlock_totp_module_tests COMMAND d13_unlock_totp_module_tests
        $<TARGET_FILE:pam_fic_unlock_totp>)
    set_tests_properties(d13_unlock_totp_module_tests PROPERTIES LABELS unit)
    set_tests_properties(d13_mfa_topology_tests d13_mfa_ssh_stage_tests PROPERTIES LABELS unit)

endif()

# Unified MFA dispatcher is shared with production, including native drivers.
get_property(mfa_consumers DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(consumer IN LISTS mfa_consumers)
    get_target_property(consumer_sources ${consumer} SOURCES)
    if("${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp" IN_LIST consumer_sources)
        foreach(source IN ITEMS PamMfaCoordinator.cpp PamMfaLifecycle.cpp PamSystemMfaTopology.cpp PamSystemMfaTransaction.cpp)
            if(NOT "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${source}" IN_LIST consumer_sources)
                target_sources(${consumer} PRIVATE "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${source}")
            endif()
        endforeach()
    endif()
endforeach()
add_executable(pam_mfa_coordinator_tests
    fic/modules/identity_access/pam/PamMfaCoordinatorTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaLifecycle.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedLock.cpp)
target_include_directories(pam_mfa_coordinator_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(pam_mfa_coordinator_tests PRIVATE fic-core fic-platform fic-policy Threads::Threads)
add_test(NAME pam_mfa_coordinator_tests COMMAND pam_mfa_coordinator_tests)

get_property(mfa_compatibility_consumers DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(consumer IN LISTS mfa_compatibility_consumers)
    get_target_property(compat_sources ${consumer} SOURCES)
    if("${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp" IN_LIST compat_sources OR
       "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/policies/PamCapabilityActivationPolicy.cpp" IN_LIST compat_sources OR
       consumer STREQUAL "mutation_journal_tests")
        target_sources(${consumer} PRIVATE ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaCompatibility.cpp)
    endif()
endforeach()

# The authoritative applied-MFA state is written by the System MFA transaction
# and resolved by the production coordinator/rollback wiring. Every test target
# that compiles one of them stays link-complete without duplicating the source.
get_property(mfa_state_consumers DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(consumer IN LISTS mfa_state_consumers)
    get_target_property(state_sources ${consumer} SOURCES)
    if(NOT state_sources)
        continue()
    endif()
    if("${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp" IN_LIST state_sources OR
       "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamMfaCoordinator.cpp" IN_LIST state_sources OR
       "${CMAKE_SOURCE_DIR}/fic/src/rollback/RollbackExecutor.cpp" IN_LIST state_sources)
        foreach(state_source IN ITEMS PamMfaActivationState.cpp PamMfaAuthGraph.cpp PamUnlockGraceDecision.cpp)
            if(NOT "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${state_source}" IN_LIST state_sources)
                target_sources(${consumer} PRIVATE
                    "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${state_source}")
            endif()
        endforeach()
    endif()
endforeach()

target_link_libraries(mutation_journal_tests PRIVATE fic-platform)

get_target_property(pam_activation_sources pam_capability_activation_policy_tests SOURCES)
foreach(source IN ITEMS PamProviderManagedLock.cpp PamSystemMfaTopology.cpp PamMfaActivationState.cpp PamMfaAuthGraph.cpp PamUnlockGraceDecision.cpp)
    if(NOT "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${source}" IN_LIST pam_activation_sources)
        target_sources(pam_capability_activation_policy_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${source})
    endif()
endforeach()
# The production lockout reapply verifies the existing complete MFA graph.
# Reuse that graph's exact dependency closure in the focused policy fixture.
get_target_property(system_mfa_test_sources pam_system_mfa_topology_tests SOURCES)
get_target_property(activation_test_sources pam_capability_activation_policy_tests SOURCES)
foreach(source IN LISTS system_mfa_test_sources)
    if(source MATCHES "/fic/src/" AND NOT source IN_LIST activation_test_sources)
        target_sources(pam_capability_activation_policy_tests PRIVATE ${source})
    endif()
endforeach()

get_property(mfa_option_consumers DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(consumer IN LISTS mfa_option_consumers)
    get_target_property(option_sources ${consumer} SOURCES)
    if("${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamOptionPolicy.cpp" IN_LIST option_sources OR
       "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamEmptyPasswordLogin.cpp" IN_LIST option_sources)
        foreach(source IN LISTS system_mfa_test_sources)
            if(source MATCHES "/fic/src/" AND NOT source IN_LIST option_sources)
                target_sources(${consumer} PRIVATE ${source})
            endif()
        endforeach()
    endif()
endforeach()

target_sources(pam_capability_activation_policy_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTransaction.cpp)

get_property(unlock_publication_consumers DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(consumer IN LISTS unlock_publication_consumers)
    get_target_property(unlock_sources ${consumer} SOURCES)
    if("${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamSystemMfaTopology.cpp" IN_LIST unlock_sources)
        foreach(source IN ITEMS PamUnlockEnvelopeRenderer.cpp PamUnlockEnvelopePublication.cpp PamConfigFileTransaction.cpp PamConfiguration.cpp PamMfaAuthGraph.cpp)
            if(NOT "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${source}" IN_LIST unlock_sources)
                target_sources(${consumer} PRIVATE "${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/${source}")
            endif()
        endforeach()
    endif()

endforeach()

add_executable(mfa_enrollment_tests fic/modules/identity_access/pam/MfaEnrollmentTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaEnrollment.cpp)
target_include_directories(mfa_enrollment_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(mfa_enrollment_tests PRIVATE fic-core OpenSSL::Crypto)
add_test(NAME mfa_enrollment_tests COMMAND mfa_enrollment_tests)
set_tests_properties(mfa_enrollment_tests PROPERTIES LABELS "unit")

add_executable(mfa_profile_tests fic/modules/identity_access/pam/MfaProfileTests.cpp)
target_compile_features(mfa_profile_tests PRIVATE cxx_std_17)
target_include_directories(mfa_profile_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
add_test(NAME mfa_profile_tests COMMAND mfa_profile_tests)
set_tests_properties(mfa_profile_tests PROPERTIES LABELS "unit")

add_executable(mfa_subject_store_tests fic/modules/identity_access/pam/MfaSubjectStoreTests.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaSubjectStore.cpp
    ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaSubjectCodec.cpp)
target_include_directories(mfa_subject_store_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
target_link_libraries(mfa_subject_store_tests PRIVATE fic-core OpenSSL::Crypto)
target_link_options(mfa_subject_store_tests PRIVATE -Wl,--wrap=mkstemp,--wrap=write,--wrap=fsync,--wrap=rename)
add_test(NAME mfa_subject_store_tests COMMAND mfa_subject_store_tests)
add_test(NAME mfa_subject_storage_tests COMMAND mfa_subject_store_tests --storage)
set_tests_properties(mfa_subject_store_tests mfa_subject_storage_tests PROPERTIES LABELS "unit")
set_tests_properties(mfa_subject_storage_tests PROPERTIES LABELS "unit;root" SKIP_RETURN_CODE 77 TIMEOUT 90)

# Experimental MFA v2. Only the dedicated tests may depend on liboath.
pkg_check_modules(FIC_TEST_OATH QUIET IMPORTED_TARGET liboath>=2.6.0)
if(FIC_TEST_OATH_FOUND)
    add_executable(mfa_otp_tests fic/modules/identity_access/pam/MfaOtpTests.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaOtp.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaSubjectStore.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaSubjectCodec.cpp)
    target_include_directories(mfa_otp_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_libraries(mfa_otp_tests PRIVATE fic-core OpenSSL::Crypto Threads::Threads PkgConfig::FIC_TEST_OATH)
    target_link_options(mfa_otp_tests PRIVATE -Wl,--wrap=mkstemp,--wrap=write,--wrap=fsync,--wrap=rename
        -Wl,--wrap=RAND_bytes,--wrap=oath_init,--wrap=oath_done,--wrap=oath_totp_generate2,--wrap=oath_hotp_generate)
    add_test(NAME mfa_otp_tests COMMAND mfa_otp_tests)
    add_test(NAME mfa_otp_storage_tests COMMAND mfa_otp_tests --storage)
    set_tests_properties(mfa_otp_tests mfa_otp_storage_tests PROPERTIES LABELS "unit" TIMEOUT 120)
    set_tests_properties(mfa_otp_storage_tests PROPERTIES LABELS "unit;root" SKIP_RETURN_CODE 77)
else()
    message(STATUS "MFA v2 OTP tests disabled (liboath >= 2.6.0 not found)")
endif()

# Experimental MFA v2. Keep the transport and libfido2 out of the daemon.
pkg_check_modules(FIC_TEST_FIDO QUIET IMPORTED_TARGET libfido2>=1.15.0)
if(FIC_TEST_FIDO_FOUND)
    add_executable(mfa_fido_tests fic/modules/identity_access/pam/MfaFidoTests.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaFido.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaSubjectStore.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/MfaSubjectCodec.cpp)
    target_include_directories(mfa_fido_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_libraries(mfa_fido_tests PRIVATE fic-core OpenSSL::Crypto Threads::Threads PkgConfig::FIC_TEST_FIDO)
    target_link_options(mfa_fido_tests PRIVATE -Wl,--wrap=mkstemp,--wrap=write,--wrap=fsync,--wrap=rename
        -Wl,--wrap=fido_dev_info_manifest,--wrap=RAND_bytes)
    add_test(NAME mfa_fido_tests COMMAND mfa_fido_tests)
    add_test(NAME mfa_fido_storage_tests COMMAND mfa_fido_tests --storage)
    set_tests_properties(mfa_fido_tests PROPERTIES LABELS "unit" TIMEOUT 30)
    set_tests_properties(mfa_fido_storage_tests PROPERTIES LABELS "unit;root" SKIP_RETURN_CODE 77 TIMEOUT 90)
else()
    message(STATUS "MFA v2 FIDO tests disabled (libfido2 >= 1.15.0 not found)")
endif()

if(FIC_TEST_OATH_FOUND AND FIC_TEST_FIDO_FOUND)
    include(${CMAKE_SOURCE_DIR}/cmake/FicMfaV2Sources.cmake)
    set(pam_v2 ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam)
    set(admin_v2 ${CMAKE_SOURCE_DIR}/fic/experimental/mfa-v2)
    set(mfa_authority_rollback
        ${CMAKE_SOURCE_DIR}/fic/src/rollback/MutationJournal.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/rollback/ScopeTransition.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/dac/sudo/SudoersDisabledWrapper.cpp)
    add_executable(mfa_admin_tests
        fic/modules/identity_access/pam/MfaAdminDaemon.cpp
        ${admin_v2}/Administration.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/daemon/AdminAudit.cpp
        ${FIC_MFA_V2_AUTHORITY_SOURCES} ${mfa_authority_rollback})
    target_include_directories(mfa_admin_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src ${admin_v2})
    target_link_options(mfa_admin_tests PRIVATE -Wl,--wrap=rename,--wrap=fsync)
    target_link_libraries(mfa_admin_tests PRIVATE fic-ipc fic-policy fic-platform)
    add_executable(mfa_flow_tests fic/modules/identity_access/pam/MfaEnrollmentFlowTests.cpp
        ${FIC_MFA_V2_FACTOR_SOURCES})
    target_include_directories(mfa_flow_tests PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
    target_link_options(mfa_flow_tests PRIVATE -Wl,--wrap=mkstemp,--wrap=write,--wrap=fsync,--wrap=rename
        -Wl,--wrap=RAND_bytes,--wrap=flock,--wrap=close)
    target_compile_definitions(mfa_fido_tests PRIVATE FIC_TEST_ENROLLMENT_FLOW)
    foreach(target IN ITEMS mfa_flow_tests mfa_fido_tests mfa_admin_tests)
        target_link_libraries(${target} PRIVATE fic-core OpenSSL::Crypto Threads::Threads
            PkgConfig::FIC_TEST_OATH PkgConfig::FIC_TEST_FIDO)
    endforeach()
    target_sources(mfa_fido_tests PRIVATE
        ${pam_v2}/MfaEnrollmentFlow.cpp ${pam_v2}/MfaEnrollmentGrant.cpp ${pam_v2}/MfaOtp.cpp)
    add_test(NAME mfa_admin_tests COMMAND mfa_admin_tests)
    add_test(NAME mfa_admin_storage_tests COMMAND python3
        ${CMAKE_CURRENT_SOURCE_DIR}/integration/mfa-v2/admin/ipc_test.py $<TARGET_FILE:mfa_admin_tests>)
    set_tests_properties(mfa_admin_tests PROPERTIES LABELS "unit" TIMEOUT 30)
    set_tests_properties(mfa_admin_storage_tests PROPERTIES LABELS "integration;root" SKIP_RETURN_CODE 77 TIMEOUT 120)
    add_test(NAME mfa_flow_tests COMMAND mfa_flow_tests)
    add_test(NAME mfa_flow_storage_tests COMMAND mfa_flow_tests --storage)
    set_tests_properties(mfa_flow_tests PROPERTIES LABELS "unit" TIMEOUT 30)
    set_tests_properties(mfa_flow_storage_tests PROPERTIES LABELS "unit;root" SKIP_RETURN_CODE 77 TIMEOUT 120)
endif()

option(FIC_MFA_CLIENT_TESTS "Build isolated MFA v2 administrative clients" OFF)
if(FIC_MFA_CLIENT_TESTS)
    if(NOT TARGET mfa_admin_tests)
        message(FATAL_ERROR "MFA clients require the experimental test daemon")
    endif()
    add_subdirectory(integration/mfa-v2/admin)
endif()

option(FIC_MFA_SYSTEM_TESTS "Build the unpublished Debian 13 System login MFA v2 experiment" OFF)
option(FIC_MFA_SSH_TESTS "Include the unpublished Debian 13 SSH MFA v2 experiment" OFF)
option(FIC_MFA_DM_TESTS "Include the unpublished Debian 13 graphical MFA v2 experiment" OFF)
option(FIC_MFA_UNLOCK_TESTS "Include the unpublished Debian 13 privileged MFA v2 unlock experiment" OFF)
option(FIC_MFA_VNC_TESTS "Include the unpublished Debian 13 managed TigerVNC MFA v2 experiment" OFF)
option(FIC_MFA_SYSTEM_TEST_PRODUCT_PATHS "Use product paths in the isolated backend fixture workers" OFF)
if(FIC_MFA_SSH_TESTS AND NOT FIC_MFA_SYSTEM_TESTS)
    message(FATAL_ERROR "Experimental SSH v2 requires FIC_MFA_SYSTEM_TESTS")
endif()
if(FIC_MFA_DM_TESTS AND NOT FIC_MFA_SYSTEM_TESTS)
    message(FATAL_ERROR "Experimental graphical MFA v2 requires FIC_MFA_SYSTEM_TESTS")
endif()
if(FIC_MFA_UNLOCK_TESTS AND NOT FIC_MFA_DM_TESTS)
    message(FATAL_ERROR "Experimental unlock v2 requires FIC_MFA_DM_TESTS")
endif()
if(FIC_MFA_VNC_TESTS AND NOT FIC_MFA_UNLOCK_TESTS)
    message(FATAL_ERROR "Experimental TigerVNC v2 requires FIC_MFA_UNLOCK_TESTS")
endif()
if(FIC_MFA_SYSTEM_TESTS)
    if(NOT FIC_TARGET_PLATFORM STREQUAL "debian-13" OR NOT FIC_TEST_OATH_FOUND OR NOT FIC_TEST_FIDO_FOUND
       OR NOT CMAKE_LIBRARY_ARCHITECTURE OR NOT FIC_ACCESS_PAM_LIBRARY)
        message(FATAL_ERROR "System login MFA v2 requires Debian 13, PAM, liboath and libfido2")
    endif()
    if(NOT TARGET mfa_provisioning)
        add_subdirectory(${CMAKE_SOURCE_DIR}/fic-common/mfa-v2 mfa-system-provisioning)
    endif()
    add_library(mfa_system_core STATIC
        ${FIC_MFA_V2_AUTHORITY_SOURCES} ${mfa_authority_rollback}
        ${admin_v2}/SystemLogin.cpp ${admin_v2}/SystemLoginTopology.cpp
        ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamProviderManagedBlock.cpp)
    set_target_properties(mfa_system_core fic-core fic-policy fic-platform fic-pam-nopasswdlogin-test-support
        PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(mfa_system_core PUBLIC ${CMAKE_SOURCE_DIR}/fic/src ${admin_v2})
    target_compile_definitions(mfa_system_core PUBLIC FIC_MFA_V2_SYSTEM
        PRIVATE FIC_SYSTEM_MULTIARCH="${CMAKE_LIBRARY_ARCHITECTURE}")
    if(FIC_MFA_SYSTEM_TEST_PRODUCT_PATHS)
        if(NOT (FIC_MFA_SSH_TESTS AND FIC_MFA_DM_TESTS AND FIC_MFA_UNLOCK_TESTS AND FIC_MFA_VNC_TESTS))
            message(FATAL_ERROR "Product-path fixture workers require all worker routes")
        endif()
        target_compile_definitions(mfa_system_core PUBLIC FIC_MFA_V2_BACKEND)
    endif()
    target_link_libraries(mfa_system_core PUBLIC fic-core fic-policy fic-platform
        fic-pam-nopasswdlogin-test-support OpenSSL::Crypto Threads::Threads
        PkgConfig::FIC_TEST_OATH PkgConfig::FIC_TEST_FIDO)
    if(FIC_MFA_DM_TESTS)
        target_compile_definitions(mfa_system_core PUBLIC FIC_MFA_V2_DM)
        target_sources(mfa_system_core PRIVATE
            ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamRootDmLifecycle.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/DisplayManagerConfigTransaction.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/modules/oss/display_manager/DisplayManagerInventory.cpp)
        target_link_libraries(mfa_system_core PUBLIC PkgConfig::FIC_DM_GLIB PkgConfig::FIC_TEST_LIBSYSTEMD Qt${QT_VERSION_MAJOR}::Core)
    endif()
    if(FIC_MFA_SSH_TESTS)
        target_compile_definitions(mfa_system_core PUBLIC FIC_MFA_V2_SSH)
        target_sources(mfa_system_core PRIVATE ${admin_v2}/SshIdentityScope.cpp
            ${FIC_SSH_VERIFIED_SOURCES} ${FIC_VERIFIED_CONFIG_SOURCES}
            ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshMfaPolicy.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigFile.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/modules/net/ssh/SshConfigTransaction.cpp)
        target_link_libraries(mfa_system_core PUBLIC PkgConfig::FIC_VERIFIED_CONFIG_NATIVE_SYSTEMD ${CMAKE_DL_LIBS})
        add_executable(mfa_ssh_identity_probe integration/pam-mfa-d13/SshIdentityProbe.cpp)
        target_link_libraries(mfa_ssh_identity_probe PRIVATE mfa_system_core)
        add_executable(mfa_ssh_mixed_fixture_trust integration/mfa-v2/system/ssh-mixed/Trust.cpp)
        target_link_libraries(mfa_ssh_mixed_fixture_trust PRIVATE fic-core)
        target_link_libraries(fic-pam-c2-wiring-driver PRIVATE fic-sssd-integration-test-support)
    endif()
    if(FIC_MFA_UNLOCK_TESTS)
        target_compile_definitions(mfa_system_core PUBLIC FIC_MFA_V2_UNLOCK)
        target_sources(mfa_system_core PRIVATE ${admin_v2}/UnlockGrace.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockGraceState.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/modules/identity_access/pam/PamUnlockSessionBinding.cpp)
        set(unlock_src ${CMAKE_SOURCE_DIR}/fic/src/pam-modules)
        set(unlock_transport ${unlock_src}/UnlockBridgeProtocol.cpp ${unlock_src}/UnlockBridgeTransport.cpp)
        add_executable(fic-unlock-mfa-v2 ${unlock_src}/UnlockTotpHelper.cpp
            ${unlock_src}/UnlockPamTransaction.cpp ${admin_v2}/UnlockTransaction.cpp
            ${admin_v2}/LoginEligibility.cpp ${unlock_transport})
        target_compile_definitions(fic-unlock-mfa-v2 PRIVATE FIC_UNLOCK_USES_MFA_V2)
        target_link_libraries(fic-unlock-mfa-v2 PRIVATE mfa_system_core ${FIC_ACCESS_PAM_LIBRARY})
        add_library(pam_fic_unlock_v2 MODULE ${unlock_src}/pam_fic_unlock_totp.cpp ${unlock_transport})
        set_target_properties(pam_fic_unlock_v2 PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET hidden)
        target_compile_definitions(pam_fic_unlock_v2 PRIVATE FIC_UNLOCK_USES_MFA_V2)
        if(FIC_MFA_SYSTEM_TEST_PRODUCT_PATHS)
            target_compile_definitions(pam_fic_unlock_v2 PRIVATE FIC_MFA_V2_BACKEND)
        endif()
        target_include_directories(pam_fic_unlock_v2 PRIVATE ${CMAKE_SOURCE_DIR}/fic/src)
        target_link_libraries(pam_fic_unlock_v2 PRIVATE fic-core ${FIC_ACCESS_PAM_LIBRARY})
        if(FIC_MFA_VNC_TESTS)
            target_compile_definitions(mfa_system_core PUBLIC FIC_MFA_V2_VNC)
            target_sources(mfa_system_core PRIVATE ${admin_v2}/ManagedVnc.cpp)
            target_compile_definitions(pam_fic_unlock_v2 PRIVATE FIC_MFA_V2_VNC)
            add_executable(mfa_managed_vnc_peer_tests integration/mfa-v2/system/lightdm/ManagedVncPeer.cpp)
            target_link_libraries(mfa_managed_vnc_peer_tests PRIVATE mfa_system_core)
        endif()
    endif()
    target_link_libraries(fic-pam-c2-wiring-driver PRIVATE mfa_system_core)
    add_library(pam_fic_ssh_stage_v2 MODULE ${CMAKE_SOURCE_DIR}/fic/src/pam-modules/pam_fic_ssh_stage.c)
    set_target_properties(pam_fic_ssh_stage_v2 PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
    target_compile_definitions(pam_fic_ssh_stage_v2 PRIVATE FIC_SSH_STAGE_USES_MFA_V2)
    target_include_directories(pam_fic_ssh_stage_v2 PRIVATE ${FIC_ACCESS_PAM_INCLUDE_DIR})
    target_link_libraries(pam_fic_ssh_stage_v2 PRIVATE ${FIC_ACCESS_PAM_LIBRARY})
    add_library(pam_fic_ssh_handoff_probe MODULE integration/pam-mfa-d13/SshPrimaryHandoffProbe.c)
    set_target_properties(pam_fic_ssh_handoff_probe PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
    target_include_directories(pam_fic_ssh_handoff_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/fic/src ${FIC_ACCESS_PAM_INCLUDE_DIR})
    target_link_libraries(pam_fic_ssh_handoff_probe PRIVATE ${FIC_ACCESS_PAM_LIBRARY})
    add_executable(d13_mfa_ssh_primary_handoff_tests integration/pam-mfa-d13/SshPrimaryHandoffTests.cpp)
    target_include_directories(d13_mfa_ssh_primary_handoff_tests PRIVATE ${FIC_ACCESS_PAM_INCLUDE_DIR})
    target_link_libraries(d13_mfa_ssh_primary_handoff_tests PRIVATE ${FIC_ACCESS_PAM_LIBRARY})
    add_dependencies(d13_mfa_ssh_primary_handoff_tests pam_fic_ssh_stage_v2 pam_fic_ssh_handoff_probe)
    add_test(NAME d13_mfa_ssh_primary_handoff_tests COMMAND d13_mfa_ssh_primary_handoff_tests
        $<TARGET_FILE:pam_fic_ssh_stage_v2> $<TARGET_FILE:pam_fic_ssh_handoff_probe>)
    set_tests_properties(d13_mfa_ssh_primary_handoff_tests PROPERTIES LABELS unit)
    add_library(pam_fic_factor MODULE ${admin_v2}/pam_fic_factor.cpp
        ${admin_v2}/LoginEnrollment.cpp ${admin_v2}/LoginEligibility.cpp)
    if(FIC_MFA_SSH_TESTS)
        target_sources(pam_fic_factor PRIVATE ${admin_v2}/SshEnrollmentEligibility.cpp
            ${CMAKE_SOURCE_DIR}/fic/src/incident/IncidentResponseMode.cpp)
    endif()
    set_target_properties(pam_fic_factor PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET hidden)
    target_include_directories(pam_fic_factor PRIVATE ${FIC_ACCESS_PAM_INCLUDE_DIR})
    target_compile_definitions(pam_fic_factor PRIVATE FIC_SYSTEM_MULTIARCH="${CMAKE_LIBRARY_ARCHITECTURE}")
    target_link_libraries(pam_fic_factor PRIVATE mfa_system_core mfa_provisioning ${FIC_ACCESS_PAM_LIBRARY})
    add_executable(mfa_login_eligibility_tests fic/modules/identity_access/pam/MfaPamEnrollmentTests.cpp
        ${admin_v2}/LoginEligibility.cpp)
    target_include_directories(mfa_login_eligibility_tests PRIVATE
        ${CMAKE_SOURCE_DIR}/fic/src ${admin_v2} ${FIC_ACCESS_PAM_INCLUDE_DIR})
    target_link_libraries(mfa_login_eligibility_tests PRIVATE fic-core OpenSSL::Crypto ${FIC_ACCESS_PAM_LIBRARY})
    add_dependencies(mfa_login_eligibility_tests pam_fic_factor)
    add_test(NAME mfa_local_account_tests COMMAND mfa_login_eligibility_tests --accounts)
    set_tests_properties(mfa_local_account_tests PROPERTIES LABELS "unit;root" SKIP_RETURN_CODE 77)
    add_test(NAME mfa_login_eligibility_tests COMMAND mfa_login_eligibility_tests)
    add_test(NAME mfa_pam_enrollment_tests COMMAND mfa_login_eligibility_tests $<TARGET_FILE:pam_fic_factor>)
    add_test(NAME mfa_pam_privilege_context_tests
        COMMAND mfa_login_eligibility_tests $<TARGET_FILE:pam_fic_factor> --privilege)
    # The stage 6 fault-injection fixture stays independent of real System PAM.
    add_executable(mfa_system_daemon fic/modules/identity_access/pam/MfaAdminDaemon.cpp
        ${admin_v2}/Administration.cpp ${CMAKE_SOURCE_DIR}/fic/src/daemon/AdminAudit.cpp)
    target_link_options(mfa_system_daemon PRIVATE -Wl,--wrap=rename,--wrap=fsync)
    target_link_libraries(mfa_system_daemon PRIVATE mfa_system_core fic-ipc)
endif()
