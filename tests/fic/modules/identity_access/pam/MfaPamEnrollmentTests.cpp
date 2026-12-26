#include "LoginEligibility.h"

#include <security/pam_appl.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>

namespace {

int eligibility() {
    using fic::identity::pam::mfa_v2::eligibleLoginShadow;
    constexpr std::time_t today = 100 * 86400;
    char active[] = "$y$fixture";
    char locked[] = "!$y$fixture";
    char disabled[] = "*";
    char empty[] = "";
    spwd entry{};
    entry.sp_pwdp = active;
    entry.sp_lstchg = 90;
    entry.sp_expire = -1;
    entry.sp_max = 11;
    entry.sp_inact = 0;
    if (!eligibleLoginShadow(entry, today)) return 1;
    entry.sp_max = 10;
    if (eligibleLoginShadow(entry, today)) return 2;
    entry.sp_max = -1;
    entry.sp_expire = 100;
    if (eligibleLoginShadow(entry, today)) return 3;
    entry.sp_expire = 101;
    entry.sp_lstchg = 0;
    if (eligibleLoginShadow(entry, today)) return 4;
    entry.sp_lstchg = 101;
    if (eligibleLoginShadow(entry, today)) return 5;
    entry.sp_lstchg = -1;
    if (!eligibleLoginShadow(entry, today) || eligibleLoginShadow(entry, -1)) return 6;
    for (char* denied : {locked, disabled, empty}) {
        entry.sp_pwdp = denied;
        if (eligibleLoginShadow(entry, today)) return 7;
    }
    return 0;
}

int localAccounts() {
    using namespace fic::identity::pam::mfa_v2;
    if (geteuid() != 0) return 77;
    char pattern[] = "/tmp/fic-mfa-account-XXXXXX";
    const auto root = mkdtemp(pattern);
    if (!root) return 1;
    const auto etc = std::filesystem::path(root) / "etc";
    std::filesystem::create_directory(etc);
    std::ofstream(etc / "passwd") << "alice:x:1001:1001::/:/bin/sh\nbob:x:1002:1002::/:/bin/sh\n";
    std::ofstream(etc / "shadow") << "alice:!:1:0:99999:7:::\n";
    const auto child = fork();
    if (child == 0) {
        if (chroot(root) || chdir("/")) _exit(2);
        // Password verification remains PAM's job. The scope proof only
        // checks provenance. Enrollment must additionally refuse a lock.
        if (!localPasswordAccount({1001,"alice"}) || eligibleLoginAccount({1001,"alice"}) ||
            localPasswordAccount({1002,"alice"}) || localPasswordAccount({1002,"bob"}) ||
            localPasswordAccount({1001,"unknown"})) _exit(3);
        std::ofstream("/etc/shadow", std::ios::app) << "alice:!:1:0:99999:7:::\n";
        _exit(localPasswordAccount({1001,"alice"}) ? 4 : 0);
    }
    int status = 0;
    const bool ok = child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status);
    std::filesystem::remove_all(root);
    return ok ? WEXITSTATUS(status) : 5;
}

int fakeClient(const char* module, const char* service) {
    char pattern[] = "/tmp/fic-mfa-pam-test-XXXXXX";
    const char* directory = mkdtemp(pattern);
    if (!directory) return 1;
    const auto path = std::filesystem::path(directory) / service;
    std::ofstream(path) << "auth requisite " << module << "\n";
    bool asked = false;
    const pam_conv conversation{
        [](int, const pam_message**, pam_response**, void* data) {
            *static_cast<bool*>(data) = true;
            return PAM_CONV_ERR;
        }, &asked};
    pam_handle_t* pam = nullptr;
    int result = pam_start_confdir(service, "bob", &conversation, directory, &pam);
    const bool started = result == PAM_SUCCESS;
    if (started) {
        result = pam_authenticate(pam, 0);
        pam_end(pam, result);
    }
    std::filesystem::remove_all(directory);
    return started && result == PAM_AUTH_ERR && !asked ? 0 : 2;
}

}

int main(int argc, const char** argv) {
    int result = 0;
    if (argc == 1) {
        result = eligibility();
    } else if (argc == 2 && std::string_view(argv[1]) == "--accounts") {
        result = localAccounts();
    } else if (argc == 2) {
        result = fakeClient(argv[1], "login");
    } else {
        for (const char* service : {"sudo", "sudo-i", "su", "su-l", "polkit-1"}) {
            result = fakeClient(argv[1], service);
            if (result != 0) break;
        }
    }
    if (result != 0) std::cerr << "System PAM enrollment assertion " << result << '\n';
    return result;
}
