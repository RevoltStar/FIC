find_package(PkgConfig REQUIRED)
pkg_check_modules(QR REQUIRED IMPORTED_TARGET libqrencode)

add_library(mfa_provisioning STATIC Provisioning.cpp)
target_compile_features(mfa_provisioning PUBLIC cxx_std_17)
set_target_properties(mfa_provisioning PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(mfa_provisioning PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(mfa_provisioning PRIVATE PkgConfig::QR)

if(FIC_MFA_V2_BACKEND)
    add_library(fic_mfa_admin_client STATIC AdminClient.cpp)
    target_link_libraries(fic_mfa_admin_client PUBLIC fic-ipc fic-core mfa_provisioning)
endif()
