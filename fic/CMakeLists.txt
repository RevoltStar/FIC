cmake_minimum_required(VERSION 3.5)

project(fic LANGUAGES CXX)

include(GNUInstallDirs)
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicInstallLayout.cmake)
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicTargetPlatform.cmake)

if(NOT TARGET fic-ipc)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/fic-ipc ${CMAKE_CURRENT_BINARY_DIR}/fic-ipc)
endif()
if(NOT TARGET fic-core)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/fic-core ${CMAKE_CURRENT_BINARY_DIR}/fic-core)
endif()
if(NOT TARGET fic-policy)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/fic-policy ${CMAKE_CURRENT_BINARY_DIR}/fic-policy)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Автоматическое сканирование исходников
# GLOB_RECURSE already descends the whole tree; the explicit depth wildcards
# only exist to make the intended source roots obvious at a glance.
file(GLOB_RECURSE SRC_FILES
    "src/*.cpp"
    "src/*/*.cpp"
    "src/*/*/*.cpp"
    "src/*/*/*/*.cpp"
    "src/*/*/*/*/*.cpp"
)

# Factor sources are added only by the Debian 13 production profile.
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicMfaV2Sources.cmake)
list(REMOVE_ITEM SRC_FILES ${FIC_MFA_V2_FACTOR_SOURCES})

# Собираем заголовки для IDE и MOC
file(GLOB_RECURSE HDR_FILES
    "src/*.h"
    "src/*/*.h"
    "src/*/*/*.h"
    "src/*/*/*/*.h"
)

# Исключаем тесты
list(FILTER SRC_FILES EXCLUDE REGEX "[/\\\\][^/\\\\]*[Tt]est[^/\\\\]*\\.cpp$")
list(FILTER SRC_FILES EXCLUDE REGEX "[/\\\\]pam-modules[/\\\\].*\\.cpp$")
# Distribution profiles export the same factory symbol, so exactly one of them
# must be selected by FicTargetPlatform.cmake.
list(FILTER SRC_FILES EXCLUDE REGEX "[/\\\\]platform[/\\\\].*\\.cpp$")
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(FIC_LIBSYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
pkg_check_modules(FIC_DM_GLIB REQUIRED IMPORTED_TARGET GLOBAL glib-2.0)
find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core)

set(FIC_GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated/include")
file(MAKE_DIRECTORY "${FIC_GENERATED_INCLUDE_DIR}/platform")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/generated/PasswordAgingPolicyDefaultsGenerated.h.in"
    "${FIC_GENERATED_INCLUDE_DIR}/platform/PasswordAgingPolicyDefaultsGenerated.h"
    @ONLY)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/generated/UserCreationPolicyDefaultsGenerated.h.in"
    "${FIC_GENERATED_INCLUDE_DIR}/platform/UserCreationPolicyDefaultsGenerated.h"
    @ONLY)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/generated/SudoSecurePathDefaultGenerated.h.in"
    "${FIC_GENERATED_INCLUDE_DIR}/platform/SudoSecurePathDefaultGenerated.h"
    @ONLY)
add_library(fic-platform STATIC
    src/platform/ModeAndOwnerPlatform.cpp
    src/platform/PlatformCompatibility.cpp
    src/platform/PlatformExecutableResolver.cpp
    src/platform/PamFaillockStrategy.cpp
    src/platform/PamProviderMetadata.cpp
    ${FIC_TARGET_PLATFORM_PROFILE_SOURCE}
)
set_target_properties(fic-ipc fic-core fic-platform PROPERTIES
    POSITION_INDEPENDENT_CODE ON)
target_include_directories(fic-platform PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${FIC_GENERATED_INCLUDE_DIR}
)
if(CMAKE_LIBRARY_ARCHITECTURE)
    target_compile_definitions(fic-platform PRIVATE
        FIC_LIBRARY_ARCHITECTURE="${CMAKE_LIBRARY_ARCHITECTURE}")
endif()

# Keep the shared Debian 13 policy code available to both the daemon and
# the runtime readers. The executable entry point is exclusive to the daemon.
set(fic_code_target fic)
if(FIC_MFA_V2_BACKEND)
    if(NOT CMAKE_LIBRARY_ARCHITECTURE)
        message(FATAL_ERROR "Debian 13 MFA v2 requires a multiarch PAM path")
    endif()
    pkg_check_modules(FIC_MFA_OATH REQUIRED IMPORTED_TARGET GLOBAL liboath>=2.6.0)
    pkg_check_modules(FIC_MFA_FIDO REQUIRED IMPORTED_TARGET GLOBAL libfido2>=1.15.0)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/mfa-v2 ${CMAKE_CURRENT_BINARY_DIR}/mfa-v2)
    set(mfa_v2 "${CMAKE_CURRENT_SOURCE_DIR}/experimental/mfa-v2")
    set(mfa_v2_sources ${FIC_MFA_V2_AUTHORITY_SOURCES})
    list(REMOVE_ITEM mfa_v2_sources ${SRC_FILES})
    list(REMOVE_ITEM SRC_FILES "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")
    set(fic_code_target fic-mfa-policy-runtime)
    add_library(${fic_code_target} STATIC ${SRC_FILES} ${mfa_v2_sources}
        ${mfa_v2}/Administration.cpp ${mfa_v2}/SystemLogin.cpp ${mfa_v2}/SystemLoginTopology.cpp
        ${mfa_v2}/SshIdentityScope.cpp ${mfa_v2}/UnlockGrace.cpp ${mfa_v2}/ManagedVnc.cpp)
    set_target_properties(${fic_code_target} fic-policy PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(${fic_code_target} PUBLIC "${mfa_v2}")
    target_compile_definitions(${fic_code_target} PUBLIC FIC_MFA_V2_BACKEND FIC_MFA_V2_SYSTEM
        FIC_SYSTEM_MULTIARCH="${CMAKE_LIBRARY_ARCHITECTURE}")
    if(FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
        target_compile_definitions(fic-platform PRIVATE FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
        target_sources(${fic_code_target} PRIVATE ${mfa_v2}/PolkitRuntime.cpp)
        target_compile_definitions(${fic_code_target} PUBLIC FIC_MFA_V2_POLKIT_RUNTIME FIC_MFA_V2_SSH)
        target_link_libraries(${fic_code_target} PUBLIC pam)
    else()
        target_compile_definitions(${fic_code_target} PUBLIC
            FIC_MFA_V2_SSH FIC_MFA_V2_DM FIC_MFA_V2_UNLOCK FIC_MFA_V2_VNC)
    endif()
    target_link_libraries(${fic_code_target} PUBLIC PkgConfig::FIC_MFA_OATH PkgConfig::FIC_MFA_FIDO)
    target_compile_options(${fic_code_target} PRIVATE -ffunction-sections -fdata-sections)
    add_executable(fic src/main.cpp ${HDR_FILES})
    if(FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
        target_sources(fic PRIVATE ${mfa_v2}/LoginEligibility.cpp)
    endif()
    target_link_libraries(fic PRIVATE ${fic_code_target})
else()
    add_executable(fic ${SRC_FILES} ${HDR_FILES})
endif()

if(FIC_PAM_PASSWORD_TRANSACTION_MODULE)
    enable_language(C)
    find_path(FIC_PAM_INCLUDE_DIR security/pam_modules.h)
    find_library(FIC_PAM_LIBRARY pam)
    if(NOT FIC_PAM_INCLUDE_DIR OR NOT FIC_PAM_LIBRARY)
        message(FATAL_ERROR "ALT pam_fic_pwtxn requires PAM development files")
    endif()
    add_library(pam_fic_pwtxn MODULE src/pam-modules/pam_fic_pwtxn.c)
    set_target_properties(pam_fic_pwtxn PROPERTIES
        PREFIX ""
        OUTPUT_NAME "pam_fic_pwtxn")
    target_include_directories(pam_fic_pwtxn PRIVATE "${FIC_PAM_INCLUDE_DIR}")
    target_link_libraries(pam_fic_pwtxn PRIVATE "${FIC_PAM_LIBRARY}")
endif()

find_path(FIC_ACCESS_PAM_INCLUDE_DIR security/pam_modules.h)
find_library(FIC_ACCESS_PAM_LIBRARY pam)
if(NOT FIC_ACCESS_PAM_INCLUDE_DIR OR NOT FIC_ACCESS_PAM_LIBRARY)
    message(FATAL_ERROR "pam_fic_access requires PAM development files")
endif()
if(FIC_TARGET_PLATFORM STREQUAL "debian-13")
    enable_language(C)
    add_library(pam_fic_ssh_stage MODULE src/pam-modules/pam_fic_ssh_stage.c)
    set_target_properties(pam_fic_ssh_stage PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
    target_include_directories(pam_fic_ssh_stage PRIVATE "${FIC_ACCESS_PAM_INCLUDE_DIR}")
    target_link_libraries(pam_fic_ssh_stage PRIVATE "${FIC_ACCESS_PAM_LIBRARY}")
    add_library(pam_fic_unlock_totp MODULE src/pam-modules/pam_fic_unlock_totp.cpp)
    set_target_properties(pam_fic_unlock_totp PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET hidden)
    add_library(pam_fic_mfa_session MODULE src/pam-modules/pam_fic_mfa_session.cpp
        src/pam-modules/UnlockBridgeMode.cpp
        src/modules/identity_access/pam/PamRootDmLifecycle.cpp
        src/modules/identity_access/pam/PamMfaActivationState.cpp
        src/modules/identity_access/pam/PamMfaAuthGraph.cpp
        src/modules/identity_access/pam/PamConfiguration.cpp
        src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
        src/modules/identity_access/pam/PamUnlockGraceState.cpp
        src/modules/identity_access/pam/PamUnlockSessionBinding.cpp)
    target_include_directories(pam_fic_mfa_session PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${FIC_ACCESS_PAM_INCLUDE_DIR}" "${FIC_GENERATED_INCLUDE_DIR}")
    target_link_libraries(pam_fic_mfa_session PRIVATE fic-core fic-platform
        PkgConfig::FIC_LIBSYSTEMD "${FIC_ACCESS_PAM_LIBRARY}")
    set_target_properties(pam_fic_mfa_session PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET hidden)
    target_sources(pam_fic_unlock_totp PRIVATE src/modules/identity_access/pam/PamRootDmLifecycle.cpp)
    add_dependencies(fic pam_fic_mfa_session)
    add_executable(fic-unlock-totp
        src/pam-modules/UnlockTotpHelper.cpp
        src/pam-modules/UnlockPamTransaction.cpp
        src/pam-modules/UnlockBridgeMode.cpp
        src/pam-modules/UnlockBridgeProtocol.cpp
        src/pam-modules/UnlockBridgeTransport.cpp
        src/modules/identity_access/pam/PamMfaActivationState.cpp
        src/modules/identity_access/pam/PamMfaAuthGraph.cpp
        src/modules/identity_access/pam/PamConfiguration.cpp
        src/modules/identity_access/pam/PamUnlockGraceDecision.cpp
        src/modules/identity_access/pam/PamUnlockGraceState.cpp
        src/modules/identity_access/pam/PamUnlockSessionBinding.cpp
    )
    target_sources(pam_fic_unlock_totp PRIVATE src/pam-modules/UnlockBridgeProtocol.cpp
        src/pam-modules/UnlockBridgeTransport.cpp)
    # Root-only stage of the privileged transaction (skip decision / OTP receipt).
    add_library(pam_fic_unlock_stage MODULE src/pam-modules/pam_fic_unlock_stage.cpp)
    target_include_directories(pam_fic_unlock_stage PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${FIC_ACCESS_PAM_INCLUDE_DIR}")
    target_link_libraries(pam_fic_unlock_stage PRIVATE fic-core
        "${FIC_ACCESS_PAM_LIBRARY}")
    set_target_properties(pam_fic_unlock_stage PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET
        hidden)
    add_dependencies(fic pam_fic_unlock_stage)
    foreach(unlock_target pam_fic_unlock_totp fic-unlock-totp)
        target_include_directories(${unlock_target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
            "${FIC_ACCESS_PAM_INCLUDE_DIR}")
        target_link_libraries(${unlock_target} PRIVATE fic-core "${FIC_ACCESS_PAM_LIBRARY}")
    endforeach()
    # The trusted side resolves the logind session itself: it needs the system
    # bus (sd-bus/sd-login), exactly like the daemon's session components.
    target_link_libraries(fic-unlock-totp PRIVATE fic-platform PkgConfig::FIC_LIBSYSTEMD)
    target_include_directories(fic-unlock-totp PRIVATE "${FIC_GENERATED_INCLUDE_DIR}")
    add_dependencies(fic pam_fic_ssh_stage pam_fic_unlock_totp fic-unlock-totp)
endif()

add_library(pam_fic_access MODULE
    src/pam-modules/pam_fic_access.cpp
    src/incident/IncidentAccessGateCore.cpp
    src/incident/IncidentAccessClient.cpp
    src/incident/IncidentRecoveryConfigReader.cpp
    src/incident/IncidentResponseMode.cpp
    src/modules/identity_access/pam/PamEffectiveGroupMembership.cpp)
set_target_properties(pam_fic_access PROPERTIES PREFIX "" OUTPUT_NAME "pam_fic_access")
target_include_directories(pam_fic_access PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src" "${FIC_ACCESS_PAM_INCLUDE_DIR}"
    "${FIC_GENERATED_INCLUDE_DIR}")
target_link_libraries(pam_fic_access PRIVATE
    fic-platform fic-ipc fic-core "${FIC_ACCESS_PAM_LIBRARY}")

# Подключаем заголовки
target_include_directories(${fic_code_target} PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/modules
)

target_link_libraries(${fic_code_target} PUBLIC OpenSSL::Crypto)
target_link_libraries(${fic_code_target} PUBLIC Threads::Threads)
target_link_libraries(${fic_code_target} PUBLIC fic-ipc)
target_link_libraries(${fic_code_target} PUBLIC fic-core)
target_link_libraries(${fic_code_target} PUBLIC fic-policy)
target_link_libraries(${fic_code_target} PUBLIC fic-platform)
target_link_libraries(${fic_code_target} PUBLIC PkgConfig::FIC_LIBSYSTEMD PkgConfig::FIC_DM_GLIB Qt${QT_VERSION_MAJOR}::Core)
target_link_libraries(${fic_code_target} PUBLIC ${CMAKE_DL_LIBS})
# Canonical trusted location of the fic-xfconf-inspect session helper used by
# the XFCE typed property backend. Compiled in, never resolved from PATH.
target_compile_definitions(${fic_code_target} PUBLIC
    FIC_XFCONF_INSPECT_PATH="${FIC_SESSION_AGENT_BINDIR}/fic-xfconf-inspect")
set(FIC_GENERATED_SCRIPTS_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated/scripts")
file(MAKE_DIRECTORY "${FIC_GENERATED_SCRIPTS_DIR}")
file(MAKE_DIRECTORY "${FIC_GENERATED_SCRIPTS_DIR}/config")
include("${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicPamPolicyDefaults.cmake")
fic_resolve_pam_policy_defaults(
    "${FIC_PAM_PASSWORD_QUALITY_PROVIDER}"
    "${FIC_PAM_PASSWORD_HISTORY_PROVIDER}"
    FIC_PASSWORD_QUALITY_PROVIDER_POLICY_DEFAULTS
    FIC_PASSWORD_HISTORY_POLICY_DEFAULTS)
set(FIC_EMPTY_PASSWORD_LOGIN_POLICY_DEFAULTS "")
set(FIC_SYSTEM_MFA_POLICY_DEFAULTS "")
if(FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
    set(FIC_SYSTEM_MFA_POLICY_DEFAULTS "mfa_required.status=DISABLE\nmfa_required.value=ENABLE")
endif()
if(FIC_TARGET_PLATFORM STREQUAL "debian-13")
    set(FIC_EMPTY_PASSWORD_LOGIN_POLICY_DEFAULTS
        "deny_empty_password_login.status=DISABLE\ndeny_empty_password_login.value=ENABLE")
    set(FIC_SYSTEM_MFA_POLICY_DEFAULTS
        "mfa_required.status=DISABLE\nmfa_required.value=ENABLE\nmfa_unlock_grace_period.value=0")
endif()
set(FIC_ALT_GROUP_POLICY_DEFAULTS "")
if(FIC_TARGET_PLATFORM STREQUAL "alt-p11")
    set(FIC_ALT_GROUP_POLICY_DEFAULTS
        "alt_ldap_users_default_groups.status=DISABLE\nalt_ldap_users_default_groups.value=[]\nalt_role_groups.status=DISABLE\nalt_role_groups.value={}")
endif()
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/resources/config/IDENTITY_ACCESS.conf.in"
    "${FIC_GENERATED_SCRIPTS_DIR}/config/IDENTITY_ACCESS.conf"
    @ONLY)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/resources/config/DAC.conf.in"
    "${FIC_GENERATED_SCRIPTS_DIR}/config/DAC.conf"
    @ONLY)
foreach(template
        service/fic.service
        service/fic-notify.service
        service/fic_get_device_udev_info.service
        service/fic-udevadm-trigger
        tmpfiles/fic.conf
        tmpfiles/fic-mfa-grace.conf)
    get_filename_component(template_dir "${template}" DIRECTORY)
    file(MAKE_DIRECTORY "${FIC_GENERATED_SCRIPTS_DIR}/${template_dir}")
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/resources/${template}.in"
        "${FIC_GENERATED_SCRIPTS_DIR}/${template}"
        @ONLY)
endforeach()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/resources/notify/fic-notify-dispatcher"
    "${FIC_GENERATED_SCRIPTS_DIR}/notify/fic-notify-dispatcher"
    @ONLY)

install(TARGETS fic RUNTIME DESTINATION "${FIC_PRIVATE_BINDIR}" COMPONENT fic)
if(FIC_TARGET_PLATFORM STREQUAL "alt-p11")
    set(FIC_ACCESS_PAM_MODULE_DIR "/lib64/security")
else()
    set(FIC_ACCESS_PAM_MODULE_DIR "/lib/${CMAKE_LIBRARY_ARCHITECTURE}/security")
endif()
install(TARGETS pam_fic_access LIBRARY DESTINATION
    "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)
if(TARGET pam_fic_ssh_stage AND NOT FIC_MFA_V2_BACKEND)
    install(TARGETS pam_fic_ssh_stage LIBRARY DESTINATION
        "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)
    install(TARGETS pam_fic_unlock_totp LIBRARY DESTINATION
        "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)
    install(TARGETS pam_fic_mfa_session pam_fic_unlock_stage LIBRARY DESTINATION
        "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)
    install(TARGETS fic-unlock-totp RUNTIME DESTINATION "${FIC_UNLOCK_TOTP_BINDIR}"
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE
                    WORLD_READ WORLD_EXECUTE SETUID COMPONENT fic)
    install(FILES src/resources/pam/fic-unlock-totp DESTINATION
        "${FIC_SHARE_DIR}/unlock-pam" COMPONENT fic)
endif()
if(FIC_TARGET_PLATFORM STREQUAL "debian-13")
    # Active envelopes are created/deleted by the System MFA owner, never
    # delivered as package files. Only trusted empty parent directories ship.
    install(DIRECTORY DESTINATION "${FIC_DATA_DIR}/unlock-pam" COMPONENT fic)
    install(DIRECTORY DESTINATION "${FIC_DATA_DIR}/unlock-pam-password" COMPONENT fic)
elseif(FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
    # Make the data parent part of the staged payload, as on Debian.
    # The generic postinst fallback would create a setgid parent, so MFA
    # could not provision its root:root state under that directory.
    install(DIRECTORY DESTINATION "${FIC_DATA_DIR}" COMPONENT fic)
endif()
if(FIC_MFA_V2_BACKEND)
    include("${CMAKE_CURRENT_SOURCE_DIR}/MfaV2Payload.cmake")
endif()
if(FIC_PAM_PASSWORD_TRANSACTION_MODULE)
    install(TARGETS pam_fic_pwtxn LIBRARY DESTINATION "/lib64/security"
            COMPONENT fic)
    install(FILES src/resources/pam/fic-pwhistory.conf
            DESTINATION "/etc/security" COMPONENT fic)
endif()
install(PROGRAMS
        "${FIC_GENERATED_SCRIPTS_DIR}/notify/fic-notify-dispatcher"
        "${FIC_GENERATED_SCRIPTS_DIR}/service/fic-udevadm-trigger"
        DESTINATION "${FIC_PRIVATE_BINDIR}" COMPONENT fic)
install(DIRECTORY src/resources/config/ DESTINATION "${FIC_DEFAULT_CONFIG_DIR}"
        COMPONENT fic PATTERN "IDENTITY_ACCESS.conf.in" EXCLUDE
        PATTERN "DAC.conf.in" EXCLUDE)
install(FILES
        "${FIC_GENERATED_SCRIPTS_DIR}/config/IDENTITY_ACCESS.conf"
        "${FIC_GENERATED_SCRIPTS_DIR}/config/DAC.conf"
        DESTINATION "${FIC_DEFAULT_CONFIG_DIR}" COMPONENT fic)
install(DIRECTORY src/resources/lang/ DESTINATION "${FIC_LANGUAGE_DIR}" COMPONENT fic)
install(FILES
        "${FIC_GENERATED_SCRIPTS_DIR}/service/fic.service"
        "${FIC_GENERATED_SCRIPTS_DIR}/service/fic-notify.service"
        "${FIC_GENERATED_SCRIPTS_DIR}/service/fic_get_device_udev_info.service"
        DESTINATION "${FIC_SYSTEMD_UNIT_DIR}" COMPONENT fic)
install(FILES "${FIC_GENERATED_SCRIPTS_DIR}/tmpfiles/fic.conf"
        "${FIC_GENERATED_SCRIPTS_DIR}/tmpfiles/fic-mfa-grace.conf"
        DESTINATION "${FIC_TMPFILES_DIR}" COMPONENT fic)
install(DIRECTORY src/resources/image/ DESTINATION "${FIC_IMAGE_DIR}" COMPONENT fic)

# Infrastructure-only package helper. It deliberately has no policy/rollback
# engine or MutationJournal dependency and remains usable if fic is broken.
add_executable(fic-package-infrastructure package/PackageInfrastructureMain.cpp
    src/daemon/DaemonInstanceLock.cpp src/daemon/PackageStateStore.cpp
    src/daemon/UninstallLifecycle.cpp src/daemon/UninstallOverride.cpp
    src/daemon/PackageWritersQuiescence.cpp src/daemon/StoppedWritersProof.cpp
    src/daemon/PackageWriterProcesses.cpp
    src/daemon/PackagePamHooks.cpp src/incident/PamIncidentAccessGateVerifier.cpp
    src/incident/AltIncidentAccessGateTopology.cpp
    src/modules/identity_access/pam/PamConfiguration.cpp
    src/modules/identity_access/pam/PamConfigFileTransaction.cpp)
target_include_directories(fic-package-infrastructure PRIVATE src)
target_link_libraries(fic-package-infrastructure PRIVATE fic-core fic-ipc fic-platform ${CMAKE_DL_LIBS})
if(FIC_MFA_V2_BACKEND)
    target_compile_definitions(fic-package-infrastructure PRIVATE FIC_MFA_V2_BACKEND)
endif()
install(TARGETS fic-package-infrastructure RUNTIME DESTINATION "${FIC_PRIVATE_BINDIR}" COMPONENT fic)
