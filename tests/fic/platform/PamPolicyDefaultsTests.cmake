include("${FIC_SOURCE_DIR}/cmake/FicPamPolicyDefaults.cmake")

fic_resolve_pam_policy_defaults(
    "passwdqc" "pwhistory" synthetic_quality synthetic_history)
if(NOT synthetic_quality MATCHES "passwdqc_strength_thresholds.value=")
    message(FATAL_ERROR
        "synthetic passwdqc profile did not receive passwdqc defaults")
endif()
if(synthetic_quality MATCHES "password_min_length.value=")
    message(FATAL_ERROR
        "synthetic passwdqc profile received pwquality defaults")
endif()
if(NOT synthetic_history MATCHES "password_history_depth.value=")
    message(FATAL_ERROR
        "synthetic pwhistory capability did not receive history defaults")
endif()

fic_resolve_pam_policy_defaults(
    "pwquality" "none" synthetic_quality synthetic_history)
if(NOT synthetic_quality MATCHES "password_min_length.value=")
    message(FATAL_ERROR
        "synthetic pwquality profile did not receive pwquality defaults")
endif()
if(NOT synthetic_history STREQUAL "")
    message(FATAL_ERROR
        "profile without history capability received history defaults")
endif()

# Internal D13 defaults remain separate from public registration.
file(READ "${FIC_SOURCE_DIR}/fic/CMakeLists.txt" fic_defaults_source)
if(NOT fic_defaults_source MATCHES "mfa_unlock_grace_period.value=0")
    message(FATAL_ERROR "missing conservative internal Grace default")
endif()
file(READ "${FIC_SOURCE_DIR}/fic/src/daemon/main_function.cpp" catalog_source)
if(catalog_source MATCHES "make_unique<[^>]*PamMfaRequiredPolicy" OR
   catalog_source MATCHES "cafArr.push_back[^\n]*mfa_unlock_grace_period")
    message(FATAL_ERROR "unfinished MFA unexpectedly registered in production catalog")
endif()
