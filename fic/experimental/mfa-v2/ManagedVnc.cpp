#include "ManagedVnc.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <systemd/sd-login.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string_view>

namespace fic::identity::pam::mfa_v2 {
namespace {

using namespace fic::core;

std::optional<std::string> protectedResource(const std::filesystem::path& path,mode_t mode,std::size_t limit) {
    std::string error;
    const int parent = openRootControlledDirectory(path.parent_path(),error);
    if (parent < 0) return {};
    close(parent);
    SecureStateFileExpectation expectation;
    expectation.owner = expectation.group = 0;
    expectation.exactMode = mode;
    expectation.requireSingleLink = true;
    const auto input = readSecureFileBounded(path,expectation,limit);
    if (input.status != SecureStateReadStatus::Proven) return {};
    return input.content;
}

std::vector<std::string> activeLines(const std::string& body) {
    std::vector<std::string> lines;
    std::istringstream input(body);
    for (std::string line; std::getline(input,line);) {
        const auto first = line.find_first_not_of(" \t\r");
        if (first == line.npos || line[first] == '#') continue;
        lines.push_back(line.substr(first,line.find_last_not_of(" \t\r")-first+1));
    }
    return lines;
}

bool localName(std::string_view name) {
    return !name.empty() && name.size() <= 32 && name != "root" &&
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-") == name.npos;
}

bool trustedProcess(pid_t pid, const std::filesystem::path& path) {
    std::string error;
    const int parent = openRootControlledDirectory(path.parent_path(),error);
    if (parent < 0) return false;
    const auto link = "/proc/" + std::to_string(pid) + "/exe";
    struct stat expected{}, running{};
    const bool usable = fstatat(parent,path.filename().c_str(),&expected,AT_SYMLINK_NOFOLLOW) == 0 &&
        stat(link.c_str(),&running) == 0 && S_ISREG(expected.st_mode) && expected.st_uid == 0 &&
        expected.st_gid == 0 && (expected.st_mode & 07777) == 0755 &&
        expected.st_dev == running.st_dev && expected.st_ino == running.st_ino;
    close(parent);
    return usable;
}
}

std::optional<ManagedVncConfiguration> readManagedVncConfiguration() {
    const auto mapping = protectedResource("/etc/tigervnc/vncserver.users",0644,65536);
    const auto mandatory = protectedResource("/etc/tigervnc/vncserver-config-mandatory",0644,65536);
    if (!mapping || !mandatory) return {};
    const auto assignments = activeLines(*mapping);
    if (assignments.size() != 1) return {};
    const auto& line = assignments.front();
    const auto equal = line.find('=');
    if (equal < 2 || equal > 3 || line[0] != ':' || line[1] == '0') return {};
    const auto display = line.substr(0,equal);
    if (display.find_first_not_of("0123456789",1) != display.npos) return {};
    const auto owner = line.substr(equal+1);
    if (!localName(owner)) return {};

    std::map<std::string,std::string> settings;
    for (const auto& entry : activeLines(*mandatory)) {
        const auto separator = entry.find(" = \"");
        if (separator == entry.npos || entry.size() < separator + 6 ||
            entry.compare(entry.size()-2,2,"\";") != 0) return {};
        if (!settings.emplace(entry.substr(0,separator),entry.substr(separator+4,entry.size()-separator-6)).second)
            return {};
    }
    if (settings.size() != 5 || settings["$localhost"] != "yes" || settings["$SecurityTypes"] != "TLSPlain" ||
        settings["$PAMService"] != "tigervnc" || !localName(settings["$session"])) return {};
    const auto allowed = settings["$PlainUsers"];
    if (allowed.empty() || allowed.back() == ',') return {};
    std::vector<std::string> users;
    std::istringstream allowlist(allowed);
    for (std::string name; std::getline(allowlist,name,',');) {
        if (!localName(name) || users.size() >= 16 || std::count(users.begin(),users.end(),name)) return {};
        users.push_back(std::move(name));
    }
    if (!std::count(users.begin(),users.end(),owner)) return {};

    const auto unit = protectedResource("/usr/lib/systemd/system/tigervncserver@.service",0644,65536);
    const auto starter = protectedResource("/usr/libexec/tigervncsession-start",0755,65536);
    if (!unit || !starter || unit->find("\nExecStart=/usr/libexec/tigervncsession-start %i\n") == unit->npos)
        return {};
    for (const auto* directory : {"/etc/systemd/system/","/run/systemd/system/"}) {
        const auto base = std::string(directory) + "tigervncserver@";
        for (const auto& suffix : {std::string(".service"),std::string(".service.d"),
                                   display + ".service",display + ".service.d"}) {
            std::error_code error;
            if (std::filesystem::symlink_status(base+suffix,error).type() != std::filesystem::file_type::not_found)
                return {};
        }
    }
    const auto server = protectedResource("/usr/bin/Xtigervnc",0755,16*1024*1024);
    const auto launcher = protectedResource("/usr/sbin/tigervncsession",0755,4*1024*1024);
    if (!server || !launcher) return {};
    const auto digest = ContentDigest::sha256Hex(*mapping + '\0' + *mandatory + '\0' +
        ContentDigest::sha256Hex(*unit) + ContentDigest::sha256Hex(*starter) +
        ContentDigest::sha256Hex(*server) + ContentDigest::sha256Hex(*launcher));
    return ManagedVncConfiguration{display,owner,allowed,digest,std::move(users)};
}

// Only the managed display's launch configuration matters here. Existing
// client conversations do not participate in activation.
bool verifyManagedVncServer(const ManagedVncConfiguration& configuration) {
    namespace fs = std::filesystem;
    struct statfs proc{};
    if (::statfs("/proc", &proc) || proc.f_type != PROC_SUPER_MAGIC) return false;
    bool found = false;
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
        if (exe == "/usr/bin/Xtigervnc (deleted)") return false;
        if (exe != "/usr/bin/Xtigervnc") continue;
        struct stat running{}, installed{}, owner{};
        if (::stat("/usr/bin/Xtigervnc", &installed) || ::fstatat(fd, "exe", &running, 0) ||
            running.st_dev != installed.st_dev || running.st_ino != installed.st_ino) return false;
        std::ifstream args(task/"cmdline", std::ios::binary);
        std::string argument;
        if (!std::getline(args,argument,'\0') || !std::getline(args,argument,'\0')) return false;
        if (argument != configuration.display) continue;
        if (found || ::fstat(fd,&owner) ||
            !proveManagedVncPeer(std::stoi(pid),owner.st_uid,configuration.owner)) return false;
        found = true;
    }
    std::error_code ec;
    return found || fs::symlink_status("/run/tigervncsession-" + configuration.display + ".pid",ec)
                        .type() == fs::file_type::not_found;
}

std::optional<std::string> proveManagedVncPeer(pid_t peer, uid_t serverUid,const std::string& user) {
    if (peer <= 1 || serverUid == 0 || !trustedProcess(peer,"/usr/bin/Xtigervnc")) return {};
    const auto settings = readManagedVncConfiguration();
    if (!settings || !std::count(settings->users.begin(),settings->users.end(),user)) return {};
    char buffer[8192];
    passwd account{}, *found = nullptr;
    if (getpwnam_r(settings->owner.c_str(),&account,buffer,sizeof(buffer),&found) != 0 ||
        !found || found->pw_uid != serverUid) return {};
    char* rawSession = nullptr;
    if (sd_pid_get_session(peer,&rawSession) < 0) return {};
    const std::unique_ptr<char, decltype(&std::free)> session(rawSession,std::free);
    pid_t leader{};
    uid_t owner{};
    char* rawService = nullptr;
    if (sd_session_get_uid(session.get(),&owner) < 0 || owner != serverUid ||
        sd_session_get_leader(session.get(),&leader) < 0 ||
        !trustedProcess(leader,"/usr/sbin/tigervncsession") ||
        sd_session_get_service(session.get(),&rawService) < 0) return {};
    const std::unique_ptr<char, decltype(&std::free)> service(rawService,std::free);
    if (std::string_view(service.get()) != "tigervnc") return {};
    struct stat launcher{};
    if (stat(("/proc/" + std::to_string(leader)).c_str(),&launcher) != 0 || launcher.st_uid != 0) return {};

    std::ifstream input("/proc/" + std::to_string(peer) + "/cmdline",std::ios::binary);
    std::vector<std::string> arguments;
    for (std::string entry; std::getline(input,entry,'\0');) {
        if (entry.size() > 4096 || arguments.size() >= 128) return {};
        arguments.push_back(std::move(entry));
    }
    if (arguments.size() < 2 || arguments[1] != settings->display) return {};
    const auto uniqueOption = [&](std::string_view key, std::string_view value) {
        const auto found = std::find(arguments.begin()+2,arguments.end(),key);
        return found != arguments.end() && std::next(found) != arguments.end() && *std::next(found) == value &&
            std::find(std::next(found),arguments.end(),key) == arguments.end();
    };
    if (!uniqueOption("-SecurityTypes","TLSPlain") || !uniqueOption("-PAMService","tigervnc") ||
        !uniqueOption("-PlainUsers",settings->allowed) ||
        std::count(arguments.begin()+2,arguments.end(),"-localhost=1") != 1) return {};
    return std::string(session.get()) + ':' + std::to_string(leader) + ':' + settings->digest;
}
} // namespace fic::identity::pam::mfa_v2
