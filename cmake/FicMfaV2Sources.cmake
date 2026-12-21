get_filename_component(fic_mfa_v2_daemon_dir "${CMAKE_CURRENT_LIST_DIR}/../fic" ABSOLUTE)
set(fic_mfa_v2_pam_dir "${fic_mfa_v2_daemon_dir}/src/modules/identity_access/pam")
set(FIC_MFA_V2_FACTOR_SOURCES
    ${fic_mfa_v2_pam_dir}/MfaOtp.cpp
    ${fic_mfa_v2_pam_dir}/MfaFido.cpp
    ${fic_mfa_v2_pam_dir}/MfaEnrollmentFlow.cpp
    ${fic_mfa_v2_pam_dir}/MfaEnrollmentGrant.cpp
    ${fic_mfa_v2_pam_dir}/MfaSubjectStore.cpp
    ${fic_mfa_v2_pam_dir}/MfaSubjectCodec.cpp)

set(FIC_MFA_V2_AUTHORITY_SOURCES
    ${FIC_MFA_V2_FACTOR_SOURCES}
    ${fic_mfa_v2_daemon_dir}/experimental/mfa-v2/Authority.cpp
    ${fic_mfa_v2_pam_dir}/PamMfaCompatibility.cpp
    ${fic_mfa_v2_pam_dir}/PamMfaLifecycle.cpp
    ${fic_mfa_v2_pam_dir}/PamMfaActivationState.cpp
    ${fic_mfa_v2_pam_dir}/PamUnlockGraceDecision.cpp)
unset(fic_mfa_v2_daemon_dir)
unset(fic_mfa_v2_pam_dir)
