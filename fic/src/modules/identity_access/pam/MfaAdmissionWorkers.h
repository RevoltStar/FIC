#pragma once

#include <filesystem>
#include <vector>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <sstream>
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
// pam_end, so only a conversation that already passed pam_authenticate and
// pam_open_session may be admitted. Debian 13 gives no kernel marker for su,
// sudo or the polkit helper: pam_loginuid is only in the login, lightdm and
// sshd stacks, and audit identity is inherited from the caller anyway. The
// observable boundary is therefore the first fork the stock binary performs
// after pam_open_session:
//   * util-linux 2.41.5 login forks once, in loginpam_session() after
//     pam_open_session();
//   * util-linux 2.41.5 su forks once, in create_watching_parent() after
//     supam_open_session();
//   * sudo 1.9.16p2 also forks its askpass helper while pam_authenticate is
//     still running, so a child alone proves nothing there. exec_pty() forks
//     the monitor copy of sudo itself after pam_open_session: a child with the
//     parent's executable and command line is that monitor. The askpass child
//     is an exec of a helper with a different command line;
//   * polkit-agent-helper-1 exists only for one conversation.
inline std::string readCommandLine(const std::filesystem::path& task) {
    std::ifstream file(task/"cmdline", std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

inline bool sameExecutableAndCommandLine(const std::filesystem::path& left,
                                         const std::filesystem::path& right) {
    namespace fs = std::filesystem;
    std::error_code error;
    const auto exe = fs::read_symlink(left/"exe", error);
    if (error) return false;
    const auto other = fs::read_symlink(right/"exe", error);
    if (error || other != exe) return false;
    const auto line = readCommandLine(left);
    return !line.empty() && line == readCommandLine(right);
}

// Pin another task directory from the same proc root across inspection.
struct PinnedTask {
    int fd = -1;
    std::filesystem::path path;

    PinnedTask(const std::filesystem::path& proc, const std::string& pid) {
        if (pid.empty()) return;
        fd = ::open((proc/pid).c_str(), O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW|O_PATH);
        if (fd >= 0) path = std::filesystem::path("/proc/self/fd") / std::to_string(fd);
    }
    ~PinnedTask() { if (fd >= 0) ::close(fd); }
    PinnedTask(const PinnedTask&) = delete;
    PinnedTask& operator=(const PinnedTask&) = delete;
    explicit operator bool() const { return fd >= 0; }
};

inline std::string parentPid(const std::filesystem::path& task) {
    std::ifstream file(task/"stat");
    std::string line;
    if (!std::getline(file, line)) return {};
    const auto close = line.rfind(')');
    if (close == std::string::npos) return {};
    std::istringstream fields(line.substr(close + 1));
    std::string state, parent;
    return (fields >> state >> parent) ? parent : std::string{};
}

inline bool localAuthEstablished(const std::string& service, const std::filesystem::path& task,
                                 const std::string& pid,
                                 const std::filesystem::path& proc = "/proc") {
    if (service == "polkit-1") return false;
    std::ifstream file(task/"task"/pid/"children");
    const std::vector<std::string> children{std::istream_iterator<std::string>(file),
                                            std::istream_iterator<std::string>()};
    if (service != "sudo") return !children.empty();
    // sudo forks its askpass helper while pam_authenticate is still running.
    // exec_pty() forks the monitor copy of sudo itself after pam_open_session:
    // the monitor keeps the parent's executable and command line and forks the
    // command, so both the sudo parent and the monitor are post-auth.
    for (const auto& child : children) {
        const PinnedTask pinned(proc, child);
        if (pinned && sameExecutableAndCommandLine(task, pinned.path)) return true;
    }
    const PinnedTask parent(proc, parentPid(task));
    return parent && sameExecutableAndCommandLine(task, parent.path);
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
