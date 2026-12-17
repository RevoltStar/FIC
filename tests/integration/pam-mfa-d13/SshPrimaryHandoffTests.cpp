#include <security/pam_appl.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

struct Pam {
    pam_handle_t* handle{};
    ~Pam() { if (handle) pam_end(handle,PAM_SUCCESS); }
};
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    char directory[] = "/tmp/fic-ssh-handoff-test.XXXXXX";
    if (!mkdtemp(directory)) return 2;
    int status = 0;
    try {
        const auto test = [&](const char* method, const std::string& record, bool expected) {
            std::ofstream stack(std::filesystem::path(directory) / "fic-sshd-mfa");
            stack << "auth [success=die auth_err=ignore default=die] " << argv[1] << '\n'
                  << "auth required " << argv[2] << ' ' << method << '\n';
            stack.close();
            require(!stack.fail(),"could not write private PAM fixture");
            Pam pam;
            const pam_conv conversation{};
            require(pam_start_confdir("fic-sshd-mfa","root",&conversation,directory,&pam.handle) ==
                    PAM_SUCCESS,"could not start PAM transaction");
            require(pam_putenv(pam.handle,("SSH_AUTH_INFO_0=" + record).c_str()) ==
                    PAM_SUCCESS,"could not set fixture evidence");
            const auto outcome = pam_authenticate(pam.handle,0);
            require((outcome == PAM_SUCCESS) == expected,"unexpected typed handoff result");
            require(pam_authenticate(pam.handle,0) != PAM_SUCCESS,"stale handoff was accepted");
        };
        const auto key = std::string("publickey ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI") +
                         std::string(43,'A') + "\n";
        test("password","password\n",true);
        test("ed25519",key,true);
        test("password",key,false);
        test("ed25519","password\n",false);
        test("password","",false);
        test("password","password",false);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        status = 1;
    }
    std::filesystem::remove_all(directory);
    return status;
}
