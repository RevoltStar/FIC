#pragma once

#include <security/pam_appl.h>
#include <cstdint>

namespace fic::identity::pam::unlock {

// Private, same-process conversation state of the installed helper. Access is
// admitted by trustedHelperProcess(), never by an unprivileged PAM application.
// pam_get_data() is module-only in Linux-PAM: applications cannot read receipts
// with it after pam_authenticate(). The helper owns this object across pam_end.
struct UnlockPamContext {
    static constexpr std::uint64_t tag = 0x464943554e4c4f43ULL;
    std::uint64_t version = tag;
    bool passwordOnly = false;
    bool otpStage = false;
    bool otpReceipt = false;
    bool domainReceipt = false;
};

inline UnlockPamContext *unlockPamContext(pam_handle_t *pamh) {
    const void *item = nullptr;
    if (pam_get_item(pamh, PAM_CONV, &item) != PAM_SUCCESS || !item)
        return nullptr;
    const auto *conv = static_cast<const pam_conv *>(item);
    auto *context = static_cast<UnlockPamContext *>(conv->appdata_ptr);
    return context && context->version == UnlockPamContext::tag ? context : nullptr;
}
} // namespace fic::identity::pam::unlock
