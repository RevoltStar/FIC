#pragma once

#include <filesystem>
#include <vector>
#include <cstdint>
#include <fstream>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace fic::identity::pam::admission {

// Debian 13 service workers inherit an unset audit identity from systemd.
// pam_loginuid runs in open_session, after authentication. Check both kernel
// fields: neither a terminal nor a session name proves that boundary.
inline bool auditSession(const std::filesystem::path& task, bool established) {
    for (const char* field : {"loginuid", "sessionid"}) {
        unsigned long value{};
        if (!(std::ifstream(task/field) >> value) || value > UINT32_MAX ||
            (value != UINT32_MAX) != established) return false;
    }
    return true;
}

// Stock local authentication owns its parsed PAM stack from pam_start until
// pam_end. The polkit helper exists only for one conversation and exits with
// its result. util-linux login, su and sudo keep the handle while the target
// session or command runs: they fork that child only after successful
// authentication and session setup. A process without a child is therefore
// still inside the conversation.
inline bool localAuthEstablished(const std::string& service, const std::filesystem::path& task,
                                 const std::string& pid) {
    if (service == "polkit-1") return false;
    std::ifstream children(task/"task"/pid/"children");
    std::string child;
    return bool(children >> child);
}

// Pin each proc directory across inspection (including PID reuse). Only
// inspect the named stock binaries. A disappearing task cannot finish PAM.
template<class Check>
bool inspectWorkers(const std::vector<std::string>& binaries, Check check) {
    namespace fs = std::filesystem;
    struct statfs proc{};
    if (::statfs("/proc", &proc) || proc.f_type != PROC_SUPER_MAGIC ||
        !auditSession("/proc/1", false)) return false;
    for (const auto& entry : fs::directory_iterator("/proc")) {
        const auto pid = entry.path().filename().string();
        if (pid.find_first_not_of("0123456789") != pid.npos) continue;
        const int fd = ::open(entry.path().c_str(), O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW|O_PATH);
        if (fd < 0) {
            if (errno == ENOENT) continue;
            return false;
        }
        struct Close { int fd; ~Close() { ::close(fd); } } closeTask{fd};
        const auto task = fs::path("/proc/self/fd") / std::to_string(fd);
        std::error_code ec;
        const auto exe = fs::read_symlink(task/"exe",ec);
        if (ec == std::errc::no_such_file_or_directory || ec == std::errc::no_such_process) continue;
        if (ec) return false;
        for (const auto& binary : binaries) {
            if (exe == binary + " (deleted)") return false;
            if (exe != binary) continue;
            struct stat running{}, installed{};
            if (::stat(binary.c_str(), &installed) || !S_ISREG(installed.st_mode) ||
                installed.st_uid || (installed.st_mode & 0022)) return false;
            if (::fstatat(fd, "exe", &running, 0)) {
                if (errno == ENOENT || errno == ESRCH) break;
                return false;
            }
            if (running.st_dev != installed.st_dev || running.st_ino != installed.st_ino ||
                !check(binary, pid, task)) return false;
            break;
        }
    }
    return true;
}
}
