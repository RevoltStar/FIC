# Product targets have distinct CMake names so the opt-in fixture targets
# remain available without changing their paths or compile definitions.
set(unlock_src "${CMAKE_CURRENT_SOURCE_DIR}/src/pam-modules")
set(unlock_transport
    "${unlock_src}/UnlockBridgeProtocol.cpp" "${unlock_src}/UnlockBridgeTransport.cpp")

add_library(fic-pam-factor MODULE
    ${mfa_v2}/pam_fic_factor.cpp ${mfa_v2}/LoginEnrollment.cpp
    ${mfa_v2}/LoginEligibility.cpp ${mfa_v2}/SshEnrollmentEligibility.cpp)
target_link_libraries(fic-pam-factor PRIVATE fic-mfa-policy-runtime mfa_provisioning)
set_target_properties(fic-pam-factor PROPERTIES OUTPUT_NAME pam_fic_factor)

set(fic_mfa_pam_modules fic-pam-factor fic-pam-ssh-v2)
add_library(fic-pam-ssh-v2 MODULE "${unlock_src}/pam_fic_ssh_stage.c")
target_compile_definitions(fic-pam-ssh-v2 PRIVATE FIC_SSH_STAGE_USES_MFA_V2)
target_include_directories(fic-pam-ssh-v2 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
set_target_properties(fic-pam-ssh-v2 PROPERTIES OUTPUT_NAME pam_fic_ssh_stage_v2
    C_VISIBILITY_PRESET hidden)

if(NOT FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
add_library(fic-pam-unlock-v2 MODULE "${unlock_src}/pam_fic_unlock_totp.cpp" ${unlock_transport})
target_compile_definitions(fic-pam-unlock-v2 PRIVATE
    FIC_UNLOCK_USES_MFA_V2 FIC_MFA_V2_BACKEND FIC_MFA_V2_VNC)
target_include_directories(fic-pam-unlock-v2 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(fic-pam-unlock-v2 PRIVATE fic-core)
set_target_properties(fic-pam-unlock-v2 PROPERTIES OUTPUT_NAME pam_fic_unlock_v2)
list(APPEND fic_mfa_pam_modules fic-pam-unlock-v2)
endif()

foreach(module IN LISTS fic_mfa_pam_modules)
    set_target_properties(${module} PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET hidden)
    target_include_directories(${module} PRIVATE "${FIC_ACCESS_PAM_INCLUDE_DIR}")
    target_link_libraries(${module} PRIVATE "${FIC_ACCESS_PAM_LIBRARY}")
    target_link_options(${module} PRIVATE -Wl,-z,defs,--exclude-libs,ALL,--gc-sections)
endforeach()

if(FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
    target_compile_definitions(fic-pam-factor PRIVATE FIC_EXPERIMENTAL_UBUNTU_SYSTEM_MFA)
    install(TARGETS fic-pam-factor fic-pam-ssh-v2
        LIBRARY DESTINATION "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)
else()
install(TARGETS fic-pam-factor fic-pam-ssh-v2 fic-pam-unlock-v2
    LIBRARY DESTINATION "${FIC_ACCESS_PAM_MODULE_DIR}" COMPONENT fic)
add_executable(fic-unlock-v2
    "${unlock_src}/UnlockTotpHelper.cpp" "${unlock_src}/UnlockPamTransaction.cpp"
    "${mfa_v2}/UnlockTransaction.cpp" "${mfa_v2}/LoginEligibility.cpp" ${unlock_transport})
target_compile_definitions(fic-unlock-v2 PRIVATE FIC_UNLOCK_USES_MFA_V2)
target_include_directories(fic-unlock-v2 PRIVATE "${FIC_ACCESS_PAM_INCLUDE_DIR}")
target_link_libraries(fic-unlock-v2 PRIVATE fic-mfa-policy-runtime "${FIC_ACCESS_PAM_LIBRARY}")
target_link_options(fic-unlock-v2 PRIVATE -Wl,--gc-sections)
set_target_properties(fic-unlock-v2 PROPERTIES OUTPUT_NAME fic-unlock-mfa-v2)

install(TARGETS fic-unlock-v2 RUNTIME DESTINATION "${FIC_UNLOCK_TOTP_BINDIR}"
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE
                WORLD_READ WORLD_EXECUTE SETUID COMPONENT fic)
endif()
