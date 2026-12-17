#include <fic/core/integrity/CommandHashStore.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <unistd.h>

int main() {
    namespace fs = std::filesystem;
    const auto* token = std::getenv("FIC_LAB_TOKEN");
    std::ifstream marker("/run/fic-stage9-v2/runner-marker");
    std::string expected{std::istreambuf_iterator<char>(marker), {}};
    const auto* hostBoot = std::getenv("FIC_LAB_HOST_BOOT");
    std::ifstream boot("/proc/sys/kernel/random/boot_id");
    std::string currentBoot;
    boot >> currentBoot;
    std::ifstream board("/sys/class/dmi/id/sys_vendor");
    std::string vendor;
    std::getline(board,vendor);
    if (::geteuid() || !token || !*token || expected != token ||
        !hostBoot || currentBoot.empty() || currentBoot == hostBoot ||
        vendor != "QEMU" || !fs::exists("/dev/vda") ||
        !fs::is_regular_file("/etc/fic-stage9-guest-token")) return 2;
    std::string error;
    if (!fic::core::FicRuntimePaths::initializeProduction(error)) return 3;
    const auto& paths = fic::core::FicRuntimePaths::get();
    fs::create_directories(paths.commandHashFile.parent_path());
    fs::create_directories(paths.lockDebugLogFile.parent_path());
    std::vector<std::string> executables{"/usr/bin/systemctl","/usr/sbin/sshd","/usr/sbin/pam-auth-update", "/usr/bin/ldbsearch"};
    const auto* scenario = std::getenv("FIC_MIXED_FACTOR");
    if (scenario && std::string(scenario) == "SSSD_POLICY")
        for (const auto* path : {"/usr/bin/dpkg-query", "/usr/sbin/sssd", "/usr/bin/dbus-send"})
            executables.emplace_back(path);
    if (!CommandHashStore::saveHashes(executables,error)) {
        std::cerr << error << '\n';
        return 4;
    }
    for (const auto& executable : executables)
        if (!CommandHashStore::verifyHash(executable,error)) return 5;
    return 0;
}
