find_package(Qt6 REQUIRED COMPONENTS Widgets Concurrent Test)
set(common ${CMAKE_SOURCE_DIR}/fic-common/mfa-v2)
set(gui ${CMAKE_SOURCE_DIR}/fic-gui)
set(cli ${CMAKE_SOURCE_DIR}/fic-cli/src)
set(panel ${gui}/experimental/mfa-v2)
if(NOT TARGET mfa_provisioning)
    add_subdirectory(${common} provisioning)
endif()

add_library(mfa_client STATIC ${common}/AdminClient.cpp)
target_compile_definitions(mfa_client PRIVATE
    MFA_ADMIN_SOCKET="/run/fic-mfa-v2-test/ipc/admin.sock"
    MFA_LANG_DIR="${CMAKE_SOURCE_DIR}/fic/src/resources/lang")
target_compile_definitions(mfa_client PUBLIC FIC_MFA_EXPERIMENT)
target_link_libraries(mfa_client PUBLIC fic-ipc fic-core mfa_provisioning)

add_executable(fic-cli-v2 ${cli}/main.cpp ${cli}/MfaCommands.cpp)
target_link_libraries(fic-cli-v2 PRIVATE mfa_client)
add_executable(mfa_cli_test_missing_language ${cli}/main.cpp ${cli}/MfaCommands.cpp ${common}/AdminClient.cpp)
target_compile_definitions(mfa_cli_test_missing_language PRIVATE FIC_MFA_EXPERIMENT
    MFA_ADMIN_SOCKET="/run/fic-mfa-v2-test/ipc/admin.sock"
    MFA_LANG_DIR="${CMAKE_CURRENT_BINARY_DIR}/missing-language-fixture")
target_link_libraries(mfa_cli_test_missing_language PRIVATE fic-ipc fic-core mfa_provisioning)
add_test(NAME mfa_cli_language_tests COMMAND python3
    ${CMAKE_CURRENT_SOURCE_DIR}/cli_language.py
    $<TARGET_FILE:fic-cli-v2> $<TARGET_FILE:mfa_cli_test_missing_language>)
add_library(mfa_panel STATIC ${panel}/MfaPanel.cpp
    ${gui}/src/features/policies/widgets/PolicyEditorWidget.cpp
    ${gui}/src/shared/i18n/QLocalizationManager.cpp)
target_include_directories(mfa_panel PUBLIC ${gui}/src ${panel})
target_link_libraries(mfa_panel PUBLIC mfa_client Qt6::Widgets Qt6::Concurrent)
add_executable(fic-gui-v2 ${gui}/src/app/main.cpp)
target_link_libraries(fic-gui-v2 PRIVATE mfa_panel ${CMAKE_DL_LIBS})

add_executable(mfa_client_tests ClientTests.cpp)
target_link_libraries(mfa_client_tests PRIVATE mfa_panel Qt6::Test)
add_test(NAME mfa_client_tests COMMAND mfa_client_tests)
set_tests_properties(mfa_client_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
add_test(NAME mfa_client_storage_tests COMMAND python3
    ${CMAKE_CURRENT_SOURCE_DIR}/clients.py $<TARGET_FILE:mfa_admin_tests>
    $<TARGET_FILE:fic-cli-v2> $<TARGET_FILE:mfa_client_tests>)
set_tests_properties(mfa_client_storage_tests PROPERTIES LABELS "integration;root"
    SKIP_RETURN_CODE 77 TIMEOUT 180 RUN_SERIAL TRUE)
add_test(NAME mfa_qr_storage_tests COMMAND python3 -B
    ${CMAKE_CURRENT_SOURCE_DIR}/demo.py $<TARGET_FILE:mfa_admin_tests>
    $<TARGET_FILE:fic-cli-v2> $<TARGET_FILE:mfa_client_tests>)
set_tests_properties(mfa_qr_storage_tests PROPERTIES LABELS "integration;root"
    SKIP_RETURN_CODE 77 TIMEOUT 150 RUN_SERIAL TRUE)
