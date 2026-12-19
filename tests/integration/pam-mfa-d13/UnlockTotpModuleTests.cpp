#include "pam-modules/UnlockPamTransaction.h"

#include <security/pam_appl.h>
#include <dlfcn.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <pwd.h>
#include <unistd.h>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
int prompts = 0;
int conversation(int, const pam_message**, pam_response**, void*) {
    ++prompts;
    return PAM_CONV_ERR;
}

void checkPrivateEnvelope(const pam_conv& conv) {
    char name[] = "/tmp/fic-unlock-test.XXXXXXXX";
    require(::mkdtemp(name) != nullptr, "private fixture directory");
    const std::filesystem::path directory(name);
    const auto cleanup = [&directory] {
        std::error_code error;
        std::filesystem::remove_all(directory, error);
    };
    try {
        for (const auto* module : {"permit", "deny"}) {
            std::ofstream file(directory / module);
            file << "auth required pam_" << module << ".so\n";
            file.close();
            require(bool(file), "write private PAM fixture");
        }
        const auto uid = ::getuid();
        const auto* account = ::getpwuid(uid);
        require(account, "fixture username");
        const std::string user(account->pw_name);
        unsigned completions = 0;
        const auto complete = [&](pam_handle_t* handle) {
            ++completions;
            const void* selected = nullptr;
            return pam_get_item(handle, PAM_USER, &selected) == PAM_SUCCESS && selected &&
                   user == static_cast<const char*>(selected);
        };
        using fic::identity::pam::unlock::authenticateUnlockEnvelope;
        require(authenticateUnlockEnvelope(name, "permit", user, uid, conv, complete) == PAM_SUCCESS,
                "completion did not receive the authenticated handle");
        require(authenticateUnlockEnvelope(name, "permit", user, uid + 1, conv, complete) == PAM_AUTH_ERR,
                "private transaction accepted a different UID");
        require(authenticateUnlockEnvelope(name, "deny", user, uid, conv, complete) == PAM_AUTH_ERR,
                "private transaction accepted failed primary");
        require(authenticateUnlockEnvelope(name, "permit", user, uid, conv,
                                           [](pam_handle_t*) { return false; }) == PAM_AUTH_ERR,
                "private transaction accepted declined completion");
        require(completions == 1, "failed transactions reached trusted completion");
    } catch (...) {
        cleanup();
        throw;
    }
    cleanup();
}
}
int main(int argc, char** argv) {
    try {
        require(argc == 2, "module pathname required");
        void* library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        require(library != nullptr, "module cannot load");
        using Entry = int (*)(pam_handle_t*, int, int, const char**);
        const auto authenticate = reinterpret_cast<Entry>(dlsym(library, "pam_sm_authenticate"));
        const auto setcred = reinterpret_cast<Entry>(dlsym(library, "pam_sm_setcred"));
        require(authenticate && setcred, "PAM exports missing");
        pam_conv conv{conversation, nullptr};
        checkPrivateEnvelope(conv);
        pam_handle_t* handle = nullptr;
        require(pam_start("gdm-password", "root", &conv, &handle) == PAM_SUCCESS, "pam_start");
        require(authenticate(nullptr, 0, 0, nullptr) == PAM_SERVICE_ERR, "null handle must fail");
        require(authenticate(handle, 0, 1, nullptr) == PAM_SERVICE_ERR, "options must fail");
        require(authenticate(handle, 0, 0, nullptr) == PAM_IGNORE, "GDM must retain its worker");
        require(prompts == 0, "GDM must not receive an extra OTP prompt");
        const char* forward[] = {"forward_pass"};
        for (const char* service : {"kde", "xfce4-screensaver"}) {
            require(pam_set_item(handle, PAM_SERVICE, service) == PAM_SUCCESS, "PAM service");
            const int expected = geteuid() == 0 ? PAM_IGNORE : PAM_AUTH_ERR;
            const bool singleInput = std::string(service) == "kde";
            require(authenticate(handle, 0, singleInput ? 1 : 0,
                                 singleInput ? forward : nullptr) == expected,
                    "a non-root caller cannot verify root's OTP");
            require(prompts == 0, "identity rejection must precede credential collection");
        }
        if (geteuid() != 0) {
            const auto* entry = getpwuid(getuid());
            require(entry && pam_set_item(handle, PAM_USER, entry->pw_name) == PAM_SUCCESS,
                    "caller identity");
            // Either resources are absent/untrusted, or the conversation is
            // cancelled. Neither case can produce factor evidence.
            require(authenticate(handle, 0, 0, nullptr) == PAM_AUTH_ERR,
                    "unavailable helper/cancelled conversation must fail closed");
            require(authenticate(handle, 0, 1, forward) == PAM_AUTH_ERR,
                    "XFCE cannot select the SingleInput branch");
            require(pam_set_item(handle, PAM_SERVICE, "kde") == PAM_SUCCESS, "KDE service");
            require(authenticate(handle, 0, 0, nullptr) == PAM_AUTH_ERR,
                    "KDE cannot select the interactive branch");
            require(authenticate(handle, 0, 1, forward) == PAM_AUTH_ERR,
                    "KDE helper failure or cancellation must fail closed");
        }
        require(setcred(handle, PAM_REFRESH_CRED, 0, nullptr) == PAM_IGNORE,
                "setcred must not authenticate or retain a previous factor");
        require(setcred(handle, PAM_REFRESH_CRED, 1, nullptr) == PAM_SERVICE_ERR,
                "setcred options must fail");
        require(pam_end(handle, PAM_SUCCESS) == PAM_SUCCESS, "pam_end");
        dlclose(library);
        std::cout << "UnlockTotpModuleTests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
