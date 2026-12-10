#include "service/ssh/SshVerifiedActivationAdapter.h"
#include "service/VerifiedConfigServiceActivator.h"
#include "service/VerifiedConfigMountSupport.h"
#include "service/VerifiedConfigServiceActivatorTestAccess.h"
#include "platform/PlatformExecutableResolver.h"
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/integrity/CommandHashStore.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/process/ProcessExecutor.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-bus.h>
#include <nlohmann/json.hpp>
#include <linux/stat.h>
#include <linux/capability.h>
#include <endian.h>
#include <sys/timerfd.h>
#include <fic/core/fs/AtomicFileWriter.h>
#include "service/VerifiedConfigLaunchContract.h"
#include <algorithm>
#include <cstdlib>
#include <dlfcn.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <functional>
#include <fcntl.h>
#include <linux/mount.h>
#include <poll.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sched.h>
#include <unistd.h>

using namespace fic::service;
namespace d = fic::service::detail;
namespace fs = std::filesystem;
const std::string root = "/etc/fic-vcsa-tests";
const std::string runRoot = "/run/fic-vcsa-tests";
const std::string unit = "fic-vcsa-test.service";
unsigned checks = 0, skips = 0;
std::vector<std::string> actualArgv;
using Json = nlohmann::json;
const std::vector<std::string> configNames{"one.conf", "dropins/a.conf", "dropins/sub/b.conf"};
void require(bool yes, const std::string& text) { if (!yes) throw std::runtime_error(text); }
void pass(const std::string& text) { ++checks; std::cout << "PASS " << text << std::endl; }
std::string read(const std::string& path) { std::ifstream f(path); require(bool(f), "read " + path); return {std::istreambuf_iterator<char>(f), {}}; }
void write(const std::string& path, const std::string& text) { std::ofstream f(path); require(bool(f), "write " + path); f << text; }
std::string digest(const std::string& text) { return fic::core::ContentDigest::sha256Hex(text); }
std::string configurationDigest() { return digest(read(root + "/one.conf") + "|" + read(root + "/dropins/a.conf") + "|" + read(root + "/dropins/sub/b.conf")); }
void waitFd(int fd, short events) { pollfd p{fd, events, 0}; require(::poll(&p, 1, 5000) > 0 && (p.revents & events), "native IPC barrier timeout"); }
void sendPacket(int fd, const std::string& text) { require(::send(fd, text.data(), text.size(), MSG_NOSIGNAL) == ssize_t(text.size()), "send barrier"); }
std::string receive(int fd) { waitFd(fd, POLLIN); char data[4096]; auto n = ::recv(fd, data, sizeof data, 0); require(n > 0, "receive barrier"); return {data, std::size_t(n)}; }
Json readConfiguration(const std::string& mode, bool alternate) {
    std::string base = alternate ? root + "/alternate-source" : root;
    if (!alternate && std::getenv("FIC_VCSA_CONFIG_ROOT")) base = std::getenv("FIC_VCSA_CONFIG_ROOT");
    std::vector<std::string> originals;
    if (mode.rfind("original:", 0) == 0) {
        std::istringstream values(mode.substr(9)); std::string path;
        while (std::getline(values, path, ',')) originals.push_back(path);
        require(originals.size() == 3, "original FD fixture request");
    }
    Json report; report["files"] = Json::object(); std::string combined;
    std::vector<d::Fd> held;
    for (std::size_t i = 0; i < configNames.size(); ++i) {
        const auto path = originals.empty() ? base + "/" + configNames[i] : originals[i];
        held.emplace_back(::open(path.c_str(), O_RDONLY|O_CLOEXEC)); require(bool(held.back()), "fixture open actual config");
        struct statx st{};
        require(::syscall(SYS_statx, held.back().get(), "", AT_EMPTY_PATH, STATX_MNT_ID|STATX_INO, &st) == 0 &&
                (st.stx_mask & STATX_MNT_ID), "fixture statx actual FD");
        std::string content; char buffer[4096];
        while (true) { const auto n = ::read(held.back().get(), buffer, sizeof buffer); if (n < 0 && errno == EINTR) continue; require(n >= 0, "fixture read FD"); if (!n) break; content.append(buffer, n); }
        if (i) combined += '|';
        combined += content;
        report["files"][configNames[i]] = {{"mount", st.stx_mnt_id}, {"inode", st.stx_ino}, {"sha256", digest(content)}};
    }
    report["digest"] = digest(combined);
    report["argv"] = actualArgv;
    report["pid"] = ::getpid();
    report["env"] = Json::object();
    for (const auto* key : {"FIC_VCSA_WORD", "FIC_VCSA_CONFIG_ROOT"})
        report["env"][key] = std::getenv(key) ? Json(std::getenv(key)) : Json();
    return report; // Close actual read descriptors BEFORE READY/ordinary cleanup.
}
using PublishedFiles = std::map<std::string, std::pair<std::uint64_t, std::string>>;
PublishedFiles publishedIds(const ActivationRequest& r, const std::string& base = root) {
    PublishedFiles expected;
    for (const auto& name : configNames) {
        const auto path = base + "/" + name;
        for (const auto& p : r.paths) if (p.path == path || (p.kind == ControlledPathKind::Directory && d::below(path, p.path.string()))) {
            d::Fd fd(::open(path.c_str(), O_RDONLY|O_CLOEXEC)); require(bool(fd), "capture published mount"); const auto sha = p.kind == ControlledPathKind::File ? p.sha256 : p.manifest.at(fs::path(path).lexically_relative(p.path).string());
            expected[name] = {d::identity(fd.get()).mount, sha};
        }
    }
    return expected;
}
bool matchesPublished(const Json& report, const PublishedFiles& expected) {
    if (expected.empty()) return false;
    for (const auto& [name, id] : expected) if (!report.at("files").contains(name) || report.at("files").at(name).at("mount") != id.first || report.at("files").at(name).at("sha256") != id.second) return false;
    return true;
}
int serviceMain(bool alternate = false) {
    const auto mode = read(runRoot + "/mode");
    if (mode == "exit") return 23;
    d::Fd connection(::socket(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0));
    sockaddr_un address{}; address.sun_family = AF_UNIX;
    const auto path = runRoot + "/control"; std::copy(path.begin(), path.end(), address.sun_path);
    const bool controlled = ::connect(connection.get(), reinterpret_cast<sockaddr*>(&address), sizeof address) == 0;
    if (controlled) { sendPacket(connection.get(), "BEFORE_READ"); require(receive(connection.get()) == "READ", "read barrier command"); }
    const auto report = readConfiguration(mode, alternate); const auto seen = report.at("digest").get<std::string>();
    write(runRoot + "/seen", seen); write(runRoot + "/report", report.dump());
    if (controlled) { sendPacket(connection.get(), "READ_DONE:" + report.dump()); require(receive(connection.get()) == "NOTIFY", "notify barrier command"); }
    if (mode != "silent") require(sd_notify(0, "READY=1") > 0, "sd_notify");
    while (true) ::pause();
}
struct Gate {
    d::Fd server, connection;
    std::string seen;
    Json report;
    Gate() : server(::socket(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0)) {
        sockaddr_un address{}; address.sun_family = AF_UNIX;
        const auto path = runRoot + "/control"; ::unlink(path.c_str()); std::copy(path.begin(), path.end(), address.sun_path);
        require(::bind(server.get(), reinterpret_cast<sockaddr*>(&address), sizeof address) == 0 && ::listen(server.get(), 1) == 0, "create control socket");
    }
    ~Gate() { ::unlink((runRoot + "/control").c_str()); }
    void beforeRead() {
        waitFd(server.get(), POLLIN); connection = d::Fd(::accept4(server.get(), nullptr, nullptr, SOCK_CLOEXEC));
        require(receive(connection.get()) == "BEFORE_READ", "service entered read barrier");
    }
    void readNow() { sendPacket(connection.get(), "READ"); auto message = receive(connection.get()); require(message.rfind("READ_DONE:", 0) == 0, "read completion"); report = Json::parse(message.substr(10)); seen = report.at("digest").get<std::string>(); }
    void notify() { sendPacket(connection.get(), "NOTIFY"); }
};
ProcessResult ctl(const std::vector<std::string>& args) {
    const auto profile = fic::platform::makeBuildPlatformProfile();
    fic::platform::PlatformExecutableResolver resolver(profile.executables); fs::path path; std::string error;
    require(resolver.resolve(fic::platform::ExecutableId::Systemctl, path, error), error);
    ProcessOptions options; options.timeout = std::chrono::seconds(15);
    return ProcessExecutor::execute(path, args, options); // test setup ONLY
}
void mustCtl(const std::vector<std::string>& args) { auto r = ctl(args); require(r.success(), "test systemctl: " + r.error + r.standardError); }
void active() {
    ::unlink((runRoot + "/control").c_str()); write(runRoot + "/mode", "normal");
    mustCtl({"stop", unit}); ctl({"reset-failed", unit}); mustCtl({"start", unit});
}
ControlledPath one() { return {root + "/one.conf", ControlledPathKind::File, digest("one\n"), {}}; }
ControlledPath directory() { return {root + "/dropins", ControlledPathKind::Directory, "", {{"a.conf", digest("alpha\n")}, {"sub/b.conf", digest("beta\n")}}}; }
ActivationRequest request(std::vector<ControlledPath> paths = {one()}) { ActivationRequest r; r.paths = std::move(paths); r.unit = unit; r.timeout = std::chrono::seconds(10); return r; }
std::vector<d::MountRecord> leftovers() { std::vector<d::MountRecord> out; for (const auto& r : d::readMountInfo()) if (r.source.rfind("fic-vcsa.", 0) == 0) out.push_back(r); return out; }
void manualCleanup() {
    for (unsigned round = 0; round < 10; ++round) {
        auto mounts = leftovers(); if (mounts.empty()) return;
        std::reverse(mounts.begin(), mounts.end());
        for (const auto& m : mounts) ::umount2(m.target.c_str(), 0);
    }
    require(leftovers().empty(), "test admin cleanup left mounts");
}
ActivationResult activate(const ActivationRequest& r, const d::TestHooks& hooks = {}) {
    auto result = d::activateForTests(r, hooks);
    std::cout << "RESULT " << activationStatusName(result.status) << ": " << result.diagnostic << std::endl;
    for (const auto& e : result.cleanupErrors) std::cout << "CLEANUP " << e << std::endl;
    return result;
}
void clean(const std::string& expected) { require(leftovers().empty() && configurationDigest() == expected, "mount leak or permanent configuration mutation"); }
// Xattr mutations are confined to this explicitly opted-in disposable container.
void xattrCases() {
    const auto original = configurationDigest();
    auto denied = [&](const ControlledPath& p, ActivationStatus expected) {
        unsigned mounts = 0; d::TestHooks hooks;
        hooks.fault = [&](const std::string& action, std::size_t) { if (action == "tmpfs" || action == "bind") ++mounts; return 0; };
        const auto result = activate(request({p}), hooks);
        require(result.status == expected && mounts == 0 && leftovers().empty(), "xattr preflight allowed mount or wrong status");
        clean(original);
    };
    auto verify = [](const ControlledPath& p) {
        auto fd = d::openAbsolute(p.path, O_RDONLY);
        d::verifyTree(fd.get(), p, 1024 * 1024);
    };
    auto refusal = [&](const ControlledPath& p, ActivationStatus expected) {
        bool refused = false;
        try { verify(p); } catch (const d::Failure& e) {
            refused = e.status == expected;
            if (!refused) std::cerr << "CAPTURE expected=" << activationStatusName(expected) << " actual=" << activationStatusName(e.status) << ": " << e.what() << std::endl;
        }
        require(refused, "xattr capture did not refuse with expected status");
    };
    auto skip = [](const std::string& text) { ++skips; std::cout << "SKIP " << text << std::endl; };
    auto nextCtimeSecond = [](int fd) {
        struct stat before{}; require(::fstat(fd, &before) == 0, "stat ctime barrier");
        d::Fd timer(::timerfd_create(CLOCK_REALTIME, TFD_CLOEXEC));
        // Filesystem ctime may use a coarse clock lagging realtime by a tick.
        itimerspec deadline{}; deadline.it_value.tv_sec = before.st_ctim.tv_sec + 2;
        require(timer && ::timerfd_settime(timer.get(), TFD_TIMER_ABSTIME, &deadline, nullptr) == 0, "ctime boundary timer");
        waitFd(timer.get(), POLLIN); std::uint64_t ticks;
        require(::read(timer.get(), &ticks, sizeof ticks) == sizeof ticks, "ctime boundary");
    };
    // Named-user ACL: not reducible to mode bits; no libacl or external utility.
    struct AclEntry { std::uint16_t tag, perm; std::uint32_t id; };
    struct Acl { std::uint32_t version; AclEntry entries[5]; };
    const Acl acl{htole32(2), {{htole16(1), htole16(6), htole32(0xffffffff)},
        {htole16(2), htole16(4), htole32(12345)}, {htole16(4), htole16(4), htole32(0xffffffff)},
        {htole16(16), htole16(4), htole32(0xffffffff)}, {htole16(32), htole16(0), htole32(0xffffffff)}}};
    for (const auto& base : {root + "/xattrs", runRoot + "/xattrs"}) {
        fs::create_directories(base + "/dir"); write(base + "/file", "xattr\n");
        for (bool dir : {false, true}) {
            const auto path = base + (dir ? "/dir" : "/file");
            ControlledPath p{path, dir ? ControlledPathKind::Directory : ControlledPathKind::File,
                             dir ? "" : digest("xattr\n"), {}};
            verify(p); require(activate(request({p})).success(), "empty xattr snapshot failed");
            pass(base + (dir ? " directory" : " file") + " empty list verifyTree/RO snapshot");
            for (const auto& value : {std::string(), std::string("value")}) {
                require(::setxattr(path.c_str(), "user.fic_test", value.data(), value.size(), 0) == 0, "set user xattr");
                denied(p, ActivationStatus::UnsupportedConfiguration);
                require(::removexattr(path.c_str(), "user.fic_test") == 0, "clear fixture user xattr");
                pass(base + (dir ? " dir" : " file") + (value.empty() ? " zero-value attribute rejected" : " real attribute rejected"));
            }
            unsigned made = 0;
            for (; made < 128; ++made) {
                auto name = "user.fic_test_" + std::to_string(made) + std::string(80, 'a');
                if (::setxattr(path.c_str(), name.c_str(), "", 0, 0)) { require(errno == ENOSPC || errno == E2BIG, "unexpected large-list setup error"); break; }
            }
            require(made > 1, "large list fixture has fewer than two names");
            denied(p, ActivationStatus::UnsupportedConfiguration);
            for (unsigned i = 0; i < made; ++i) {
                auto name = "user.fic_test_" + std::to_string(i) + std::string(80, 'a');
                require(::removexattr(path.c_str(), name.c_str()) == 0, "clear large list");
            }
            pass(base + (dir ? " dir" : " file") + " multiple/large actual name list rejected (" + std::to_string(made) + " names)");
            for (const char* name : {"trusted.fic_test", "system.posix_acl_access", "system.posix_acl_default", "security.capability"}) {
                if (!dir && std::string(name) == "system.posix_acl_default") continue;
                // v2 file capabilities: permitted CAP_NET_BIND_SERVICE, empty inheritable.
                const std::uint32_t capability[5] = {htole32(0x02000000), htole32(1U << 10), 0, 0, 0};
                bool isAcl = std::string(name).rfind("system.", 0) == 0;
                bool isCap = std::string(name) == "security.capability";
                const void* data = isAcl ? static_cast<const void*>(&acl) : isCap ? static_cast<const void*>(capability) : "";
                const auto size = isAcl ? sizeof acl : isCap ? sizeof capability : 0;
                if (::setxattr(path.c_str(), name, data, size, 0)) { skip(base + (dir ? " dir " : " file ") + name + " creation unavailable: " + std::strerror(errno)); continue; }
                denied(p, ActivationStatus::UnsupportedConfiguration);
                require(::removexattr(path.c_str(), name) == 0, "clear ACL/trusted/security fixture");
                pass(base + (dir ? " dir " : " file ") + name + " rejected");
            }
            // Deterministic capture checkpoints, no race-by-sleep assumptions.
            for (int phase : {0, 1, 2, 3, 4}) {
                d::XattrTestHooks hooks;
                auto put = [&](int fd) { require(::fsetxattr(fd, "user.fic_test", "", 0, 0) == 0, "race setxattr"); };
                hooks.list = [&](int fd, char* names, std::size_t size) -> ssize_t {
                    if (phase == 0) put(fd); // Appears immediately before actual list, no size-query gap.
                    return ::flistxattr(fd, names, size);
                };
                hooks.afterInitialList = [&](int fd, const std::string& relative) {
                    if (!relative.empty()) return;
                    if (phase == 1 || phase == 3) put(fd);
                    if (phase == 4) require(::fsetxattr(fd, "system.posix_acl_access", &acl, sizeof acl, 0) == 0, "race ACL setup");
                };
                hooks.afterRead = [&](int fd, const std::string& relative) {
                    if (!relative.empty()) return;
                    if (phase == 2) put(fd);
                    if (phase == 3) require(::fsetxattr(fd, "user.fic_test", "replacement", 11, 0) == 0, "replace xattr");
                };
                d::setXattrTestHooks(hooks);
                refusal(p, phase == 0 ? ActivationStatus::UnsupportedConfiguration : ActivationStatus::InterferenceDetected);
                d::setXattrTestHooks({});
                require(::removexattr(path.c_str(), phase == 4 ? "system.posix_acl_access" : "user.fic_test") == 0, "race clear attr");
                pass(base + (dir ? " dir" : " file") + " deterministic capture attr/ACL race " + std::to_string(phase));
            }
            // Deleted transient attr must still be caught by the original ctime check.
            for (const bool removeAcl : {false, true}) {
                d::XattrTestHooks transient;
                transient.afterRead = [&](int fd, const std::string& relative) {
                    if (!relative.empty()) return;
                    nextCtimeSecond(fd);
                    const char* name = removeAcl ? "system.posix_acl_access" : "user.fic_test";
                    require(::fsetxattr(fd, name, removeAcl ? static_cast<const void*>(&acl) : "", removeAcl ? sizeof acl : 0, 0) == 0 &&
                            ::fremovexattr(fd, name) == 0, "transient attr/ACL");
                };
                d::setXattrTestHooks(transient); refusal(p, ActivationStatus::ChecksumMismatch); d::setXattrTestHooks({});
                pass(base + (dir ? " dir" : " file") + (removeAcl ? " deleted transient ACL detected through ctime" : " deleted transient xattr detected through ctime"));
            }
            if (!dir) {
                d::XattrTestHooks content;
                content.afterRead = [&](int, const std::string&) { write(path, "changed-content\n"); };
                d::setXattrTestHooks(content); refusal(p, ActivationStatus::ChecksumMismatch); d::setXattrTestHooks({});
                write(path, "xattr\n");
                pass(base + " content changes independently of empty attribute list detected");
                d::XattrTestHooks replace;
                replace.afterRead = [&](int fd, const std::string&) { nextCtimeSecond(fd); fs::rename(path, path + ".held"); write(path, "replacement\n"); };
                d::setXattrTestHooks(replace); refusal(p, ActivationStatus::ChecksumMismatch); d::setXattrTestHooks({});
                fs::remove(path); fs::rename(path + ".held", path);
                pass(base + " descriptor remains pinned during pathname replacement; inode ctime mismatch refused");
            }
            d::XattrTestHooks error;
            error.list = [](int, char*, std::size_t) -> ssize_t { errno = ERANGE; return -1; };
            d::setXattrTestHooks(error); denied(p, ActivationStatus::UnsupportedConfiguration); d::setXattrTestHooks({});
            pass(base + (dir ? " dir" : " file") + " actual-list error refused before mounts");
        }
    }
    // Actual lower-layer stock SSH inputs (no unlink/recreate) where available.
    const fs::path main = "/etc/ssh/sshd_config", drop = "/etc/ssh/sshd_config.d";
    if (fs::is_regular_file(main) && fs::is_directory(drop) && fs::is_empty(drop)) {
        auto show = [&](const fs::path& path, const char* stage) {
            auto fd = d::openAbsolute(path, O_RDONLY); char names[65536];
            const auto estimate = ::flistxattr(fd.get(), nullptr, 0), actual = ::flistxattr(fd.get(), names, sizeof names);
            require(estimate >= 0 && actual == 0, "copyup fixture real attrs or list error");
            std::cout << "COPYUP " << stage << " " << path << " size_query=" << estimate << " actual=" << actual << std::endl;
            if (std::string(stage) == "after" && estimate == 0) std::cout << "NOT_REPRODUCED_ON_KERNEL size-query divergence " << path << std::endl;
        };
        show(main, "before"); show(drop, "before");
        auto saved = read(main); write(main, saved + "\n# disposable xattr copyup regression\n");
        write(drop / "10-fic-xattr-test.conf", "# disposable include\n");
        show(main, "after"); show(drop, "after");
        ControlledPath file{main, ControlledPathKind::File, digest(read(main)), {}};
        ControlledPath dir{drop, ControlledPathKind::Directory, "", {{"10-fic-xattr-test.conf", digest("# disposable include\n")}}};
        verify(file); verify(dir);
        require(activate(request({file, dir})).success(), "stock copied-up file/nonempty directory snapshot");
        pass("stock lower OverlayFS file/directory copy-up verifyTree and full RO snapshot exact manifest");
        write(main, saved); fs::remove(drop / "10-fic-xattr-test.conf");
    } else skip("stock lower-layer empty SSH Include copy-up fixture unavailable");
    const pid_t child = ::fork(); require(child >= 0, "fork capability visibility");
    if (!child) {
        __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0}; __user_cap_data_struct caps[2]{};
        if (::syscall(SYS_capget, &header, caps)) ::_exit(90);
        caps[CAP_SYS_ADMIN / 32].effective &= ~(1U << (CAP_SYS_ADMIN % 32));
        if (::syscall(SYS_capset, &header, caps)) ::_exit(91);
        try { verify(one()); } catch (const d::Failure& e) { ::_exit(e.status == ActivationStatus::UnsupportedConfiguration ? 0 : 92); }
        ::_exit(93);
    }
    int status; require(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "insufficient xattr visibility accepted");
    pass("root without effective CAP_SYS_ADMIN cannot claim an empty trusted namespace");
    const pid_t remapped = ::fork(); require(remapped >= 0, "fork user namespace visibility");
    if (!remapped) {
        if (::unshare(CLONE_NEWUSER)) ::_exit(77);
        try {
            write("/proc/self/uid_map", "0 0 1\n");
            write("/proc/self/setgroups", "deny\n"); write("/proc/self/gid_map", "0 0 1\n");
            if (::geteuid() != 0) ::_exit(94);
            verify(one());
        } catch (const d::Failure& e) { ::_exit(e.status == ActivationStatus::UnsupportedConfiguration ? 0 : 95); }
        catch (...) { ::_exit(96); }
        ::_exit(97);
    }
    require(::waitpid(remapped, &status, 0) == remapped && WIFEXITED(status), "wait user namespace visibility");
    if (WEXITSTATUS(status) == 77) skip("user namespace creation unavailable");
    else { require(WEXITSTATUS(status) == 0, "remapped root with namespace capabilities accepted"); pass("root with CAP_SYS_ADMIN only inside noninitial user namespace refused"); }
    clean(original);
}

void moduleMappingCases() {
    const auto before = configurationDigest();
    const auto platform = fic::platform::makeBuildPlatformProfile();
    fs::path pamUnix;
    for (const auto& directory : platform.pam.moduleDirectories) {
        const auto candidate = directory / "pam_unix.so";
        if (fs::exists(candidate)) {
            pamUnix = candidate;
            break;
        }
    }
    require(!pamUnix.empty(), "native fixture requires stock pam_unix.so");
    const auto moduleRoot = root + "/modules";
    const auto module = moduleRoot + "/pam_unix.so";
    fs::create_directory(moduleRoot);
    fs::copy_file(pamUnix, module);
    auto modules = ControlledPath{moduleRoot, ControlledPathKind::Directory, "",
                                  {{"pam_unix.so", digest(read(module))}}};
    const auto checkLibrary = [&](bool expected) {
        // A short-lived PAM consumer releases even partially mapped segments
        // before the activator attempts its ordinary umount.
        const auto child = ::fork();
        require(child >= 0, "fork PAM module consumer");
        if (child == 0) {
            void* library = ::dlopen(module.c_str(), RTLD_NOW | RTLD_LOCAL);
            const bool loaded = library != nullptr;
            if (loaded) ::dlclose(library);
            if (loaded != expected) {
                const char* error = loaded ? nullptr : ::dlerror();
                std::cerr << "unexpected PAM mapping: " << (error ? error : "loaded") << '\n';
            }
            ::_exit(loaded == expected ? 0 : 1);
        }
        int status = 0;
        require(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
                "published PAM module mapping did not match contract");
    };
    checkLibrary(true);
    d::TestHooks load;
    load.checkpoint = [&](d::TestPhase phase, const std::string&) {
        if (phase == d::TestPhase::Watching) checkLibrary(modules.pamModuleMappings);
    };
    require(activate(request({one(), modules}), load).success(), "ordinary noexec control");
    clean(before);
    modules.pamModuleMappings = true;
    const auto mixed = request({one(), modules});
    require(VerifiedConfigServiceActivator::activate(mixed).status == ActivationStatus::UnsupportedConfiguration,
            "generic activation accepted PAM module mappings");
    require(activate(mixed, load).success(), "PAM module mappings rejected");
    clean(before);
    pass("published stock PAM library loads with executable mapping while default noexec blocks it");

    bool attributeRejected = false;
    d::TestHooks wrongFlag;
    wrongFlag.checkpoint = [&](d::TestPhase phase, const std::string&) {
        if (phase != d::TestPhase::Watching) return;
        auto fd = d::openAbsolute(moduleRoot, O_RDONLY);
        const auto expected = d::identity(fd.get());
        const auto mounts = d::readMountInfo();
        const auto published = std::find_if(mounts.begin(), mounts.end(),
            [&](const auto& record) { return record.id == expected.mount; });
        require(published != mounts.end(), "find published PAM module mount");
        require(::mount(nullptr, moduleRoot.c_str(), nullptr,
                        MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC,
                        nullptr) == 0, "change published module flags for negative control");
        try {
            d::requireReadOnly(moduleRoot, expected, "tmpfs", published->source, false);
        } catch (const d::Failure& error) {
            attributeRejected = error.status == ActivationStatus::InterferenceDetected;
        }
    };
    const auto tampered = activate(mixed, wrongFlag);
    require(attributeRejected && tampered.status == ActivationStatus::InterferenceDetected,
            "executable mount attribute mismatch did not fail the verifier");
    clean(before);

    const auto restrictedRoot = root + "/restricted";
    fs::create_directory(restrictedRoot);
    require(::mount("probe", restrictedRoot.c_str(), "tmpfs", MS_NOEXEC | MS_NODEV | MS_NOSUID,
                    "size=4m,mode=0755") == 0, "mount admin noexec parent");
    auto restricted = modules;
    restricted.path = restrictedRoot + "/modules";
    fs::create_directory(restricted.path);
    fs::copy_file(pamUnix, restricted.path / "pam_unix.so");
    const auto denied = activate(request({one(), restricted}));
    require(::umount2(restrictedRoot.c_str(), 0) == 0, "clean admin noexec parent");
    require(denied.status == ActivationStatus::UnsupportedConfiguration &&
            denied.diagnostic.find("source mount must permit executable mappings") != std::string::npos,
            "administrative noexec did not block publication");
    clean(before);
    fs::remove_all(moduleRoot);
    fs::remove(restrictedRoot);
    pass("mount verifier rejects changed flags and preserves administrative noexec");
}

void basicCases() {
    const auto before = configurationDigest();
    for (const auto& paths : {std::vector<ControlledPath>{one()}, std::vector<ControlledPath>{directory()}, std::vector<ControlledPath>{one(), directory()}}) {
        const auto r = request(paths); Gate gate; PublishedFiles expected;
        d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase == d::TestPhase::Watching) expected = publishedIds(r);
            if (phase == d::TestPhase::RestartQueued) { gate.beforeRead(); gate.readNow(); require(matchesPublished(gate.report, expected), "fixture read original mount instead of published snapshot"); gate.notify(); }
        };
        const auto result = activate(r, hooks);
        require(result.success() && result.readinessConfirmed && gate.seen == before, "real notify activation/read failed");
        clean(before); pass("real notify file/directory activation and exact service read; ordinary cleanup");
    }
    require(activate(request()).success(), "repeat after cleanup"); clean(before); pass("repeat after successful cleanup");
    require(::chown((root + "/one.conf").c_str(), 12345, 23456) == 0 && ::chmod((root + "/one.conf").c_str(), 0640) == 0, "prepare source metadata");
    d::TestHooks metadata;
    metadata.checkpoint = [&](d::TestPhase phase, const std::string& path) {
        if (phase != d::TestPhase::SnapshotReadOnly) return;
        struct stat st{};
        require(::stat((path + "/0").c_str(), &st) == 0 && st.st_uid == 12345 && st.st_gid == 23456 && (st.st_mode & 07777) == 0640, "snapshot lost owner/group/mode");
    };
    require(activate(request(), metadata).success(), "metadata activation");
    require(::chown((root + "/one.conf").c_str(), 0, 0) == 0 && ::chmod((root + "/one.conf").c_str(), 0644) == 0, "restore fixture metadata");
    clean(before); pass("snapshot preserves owner/group/mode");
    require(::chmod((root + "/one.conf").c_str(), 04644) == 0, "prepare unsupported mode");
    require(activate(request()).status == ActivationStatus::UnsupportedConfiguration, "special mode silently stripped");
    require(::chmod((root + "/one.conf").c_str(), 0644) == 0, "restore special mode"); clean(before); pass("unsupported special permission bits refused before mount");
    auto r = request(); r.paths[0].sha256 = digest("wrong");
    require(activate(r).status == ActivationStatus::ChecksumMismatch, "wrong SHA accepted"); clean(before); pass("wrong checksum refused");
    r = request(); r.paths[0].path = root + "/absent";
    require(activate(r).status == ActivationStatus::ChecksumMismatch, "missing file accepted"); pass("missing file refused");
    write(root + "/dropins/extra", "extra");
    require(activate(request({directory()})).status == ActivationStatus::ChecksumMismatch, "extra file accepted"); fs::remove(root + "/dropins/extra"); pass("extra manifest file refused");
    fs::create_symlink(root + "/one.conf", root + "/link"); r = request(); r.paths[0].path = root + "/link";
    require(activate(r).status == ActivationStatus::UnsupportedConfiguration, "symlink accepted"); fs::remove(root + "/link"); pass("symlink refused");
    r = request({one(), directory()}); r.paths[1].path = root;
    require(activate(r).status == ActivationStatus::UnsupportedConfiguration, "overlap accepted"); pass("overlap refused");
    fs::create_directory(root + "/nested"); require(::mount("probe", (root + "/nested").c_str(), "tmpfs", 0, "size=65536") == 0, "native nested mount setup");
    r = request(); r.paths[0] = {root, ControlledPathKind::Directory, "", {}};
    require(activate(r).status == ActivationStatus::UnsupportedConfiguration, "nested mount accepted"); require(::umount2((root + "/nested").c_str(), 0) == 0, "remove nested probe"); fs::remove(root + "/nested"); pass("unexpected nested mount refused");
    for (const auto& operation : {std::string("tmpfs"), std::string("readonly"), std::string("bind")}) {
        d::TestHooks hooks; hooks.fault = [&](const std::string& action, std::size_t index) { return action == operation && (action != "bind" || index == 1) ? EIO : 0; };
        const auto result = activate(request({one(), directory()}), hooks);
        require(result.status == (operation == "bind" ? ActivationStatus::MountFailed : ActivationStatus::SnapshotFailed), "injected syscall failure reported success");
        clean(before); pass(operation + " failure and partial-mount cleanup");
    }
    d::TestHooks ro;
    ro.checkpoint = [&](d::TestPhase phase, const std::string& path) {
        if (phase == d::TestPhase::SnapshotReadOnly) {
            const int fd = ::open((path + "/0").c_str(), O_WRONLY); const int error = errno;
            if (fd >= 0) ::close(fd);
            require(fd < 0 && error == EROFS, "snapshot not superblock RO");
        }
    };
    require(activate(request(), ro).success(), "RO test activation"); clean(before); pass("actual write to snapshot fails EROFS");
    write(runRoot + "/mode", "exit");
    require(activate(request()).status == ActivationStatus::RestartFailed, "failed service restart accepted"); clean(before); pass("real restart failure"); active();
    write(runRoot + "/mode", "silent"); r = request(); r.timeout = std::chrono::milliseconds(1000);
    const auto timeout = activate(r); require(timeout.status == ActivationStatus::TimedOut && !timeout.readinessConfirmed, "silent notify service accepted"); clean(before); pass("readiness timeout is not success"); active();
    auto simple = read("/etc/systemd/system/" + unit); const auto at = simple.find("Type=notify"); simple.replace(at, 11, "Type=simple"); write("/etc/systemd/system/fic-vcsa-simple.service", simple);
    mustCtl({"daemon-reload"}); mustCtl({"start", "fic-vcsa-simple.service"});
    r = request(); r.unit = "fic-vcsa-simple.service";
    require(activate(r).status == ActivationStatus::UnsupportedConfiguration, "simple readiness falsely accepted"); mustCtl({"stop", "fic-vcsa-simple.service"}); pass("simple service rejected before mounting");
    mustCtl({"stop", unit}); require(activate(request()).status == ActivationStatus::UnsupportedConfiguration, "inactive service started"); pass("inactive service not started"); active(); clean(before);
}
void namespaceRaces() {
    const auto before = configurationDigest();
    for (const auto& action : {std::string("aba"), std::string("remount"), std::string("mount_setattr")}) {
        Gate gate; bool supported = true, observed = false;
        d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string& path) {
            if (phase != d::TestPhase::RestartQueued) return;
            gate.beforeRead(); d::MountObserver probe;
            if (action == "aba") {
                require(::mount((root + "/alternate").c_str(), (root + "/one.conf").c_str(), nullptr, MS_BIND, nullptr) == 0, "ABA bind");
                require(::umount2((root + "/one.conf").c_str(), 0) == 0, "ABA umount");
            } else if (action == "remount") {
                require(::mount(nullptr, path.c_str(), nullptr, MS_REMOUNT|MS_NOSUID|MS_NODEV|MS_NOEXEC, nullptr) == 0, "remount rw");
                require(::mount(nullptr, path.c_str(), nullptr, MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC, nullptr) == 0, "remount ro");
            } else {
#ifdef SYS_mount_setattr
                mount_attr attr{}; attr.attr_clr = MOUNT_ATTR_RDONLY;
                if (::syscall(SYS_mount_setattr, AT_FDCWD, (root + "/one.conf").c_str(), 0, &attr, sizeof attr) != 0) {
                    supported = false; std::cout << "SKIP mount_setattr: " << std::strerror(errno) << std::endl; ++skips;
                } else { attr = {}; attr.attr_set = MOUNT_ATTR_RDONLY; require(::syscall(SYS_mount_setattr, AT_FDCWD, (root + "/one.conf").c_str(), 0, &attr, sizeof attr) == 0, "restore mount attrs"); }
#else
                supported = false; ++skips; std::cout << "SKIP mount_setattr: headers unavailable" << std::endl;
#endif
            }
            observed = probe.changed(); if (observed) require(probe.changed(), "observer lost latched event after second poll");
            gate.readNow(); gate.notify();
        };
        const auto result = activate(request(), hooks);
        if (supported) {
            require(observed && result.primaryStatus == ActivationStatus::InterferenceDetected && !result.success(), "namespace race escaped observer");
            pass(action + " ABA detected; sticky poll survives intermediate polls");
        }
        clean(before); active();
    }
}
void crossNamespaceCases() {
    const auto before = configurationDigest();
    for (const auto& method : {std::string("other_namespace_remount"), std::string("fspick_fsconfig")})
    for (bool writeBytes : {false, true}) {
        Gate gate; bool supported = true, event = false;
        d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string& path) {
            if (phase != d::TestPhase::RestartQueued) return;
            gate.beforeRead(); d::MountObserver observer;
            int pair[2]; require(::socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, pair) == 0, "actor IPC");
            d::Fd parent(pair[0]), childEnd(pair[1]);
            const auto pid = ::fork(); require(pid >= 0, "namespace actor fork");
            if (pid == 0) {
                parent = d::Fd();
                bool writable = false;
                auto restoreRo = [&] { ::mount(nullptr, path.c_str(), nullptr, MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC, nullptr); };
                try {
                    auto unsupported = [&](const std::string& operation) {
                        const auto text = "SKIP " + operation + ": " + std::strerror(errno);
                        if (writable) restoreRo();
                        sendPacket(childEnd.get(), text); ::_exit(77);
                    };
                    if (::unshare(CLONE_NEWNS) || ::mount(nullptr, "/", nullptr, MS_REC|MS_PRIVATE, nullptr)) unsupported("alternate mount namespace");
                    if (method == "other_namespace_remount") {
                        if (::mount(nullptr, path.c_str(), nullptr, MS_REMOUNT|MS_NOSUID|MS_NODEV|MS_NOEXEC, nullptr)) unsupported(method);
                        writable = true;
                    } else {
#if defined(SYS_fspick) && defined(SYS_fsconfig) && defined(SYS_mount_setattr)
                        d::Fd context(::syscall(SYS_fspick, AT_FDCWD, path.c_str(), FSPICK_CLOEXEC));
                        if (!context || ::syscall(SYS_fsconfig, context.get(), FSCONFIG_SET_FLAG, "rw", nullptr, 0) ||
                            ::syscall(SYS_fsconfig, context.get(), FSCONFIG_CMD_RECONFIGURE, nullptr, nullptr, 0)) unsupported(method);
                        writable = true;
                        mount_attr attr{}; attr.attr_clr = MOUNT_ATTR_RDONLY;
                        if (::syscall(SYS_mount_setattr, AT_FDCWD, path.c_str(), 0, &attr, sizeof attr)) unsupported("alternate mount_setattr");
#else
                        errno = ENOSYS; unsupported("fspick/fsconfig headers");
#endif
                    }
                    const auto original = read(path + "/0");
                    if (writeBytes) write(path + "/0", "evil\n");
                    sendPacket(childEnd.get(), "PREPARED"); require(receive(childEnd.get()) == "RESTORE", "actor restore barrier");
                    if (writeBytes) write(path + "/0", original);
                    if (method == "fspick_fsconfig") {
#if defined(SYS_fspick) && defined(SYS_fsconfig)
                        d::Fd context(::syscall(SYS_fspick, AT_FDCWD, path.c_str(), FSPICK_CLOEXEC));
                        require(bool(context) && ::syscall(SYS_fsconfig, context.get(), FSCONFIG_SET_FLAG, "ro", nullptr, 0) == 0 &&
                            ::syscall(SYS_fsconfig, context.get(), FSCONFIG_CMD_RECONFIGURE, nullptr, nullptr, 0) == 0, "fsconfig restore RO");
#endif
                    }
                    restoreRo(); sendPacket(childEnd.get(), "RESTORED"); ::_exit(0);
                } catch (const std::exception& e) {
                    restoreRo(); sendPacket(childEnd.get(), std::string("ERROR ") + e.what()); ::_exit(1);
                }
            }
            childEnd = d::Fd();
            const auto message = receive(parent.get());
            if (message.rfind("SKIP ", 0) == 0) {
                supported = false; ++skips; std::cout << message << std::endl;
                gate.readNow(); gate.notify();
            } else {
                require(message == "PREPARED", message);
                gate.readNow();
                require((gate.seen != before) == writeBytes, "service did not actually consume actor's snapshot bytes");
                sendPacket(parent.get(), "RESTORE"); require(receive(parent.get()) == "RESTORED", "actor failed restore");
                event = observer.changed(); if (event) require(observer.changed(), "cross-namespace event latch lost");
                gate.notify();
            }
            int status = 0; require(::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == (supported ? 0 : 77), "namespace actor failed");
        };
        const auto result = activate(request(), hooks);
        if (supported) {
            std::cout << "OBSERVATION " << method << " writes=" << writeBytes << " poll=" << event << " result=" << activationStatusName(result.primaryStatus) << std::endl;
            if (writeBytes) require(!result.success() && result.primaryStatus == ActivationStatus::InterferenceDetected,
                                    "restored malicious snapshot bytes escaped identity/attribute proof");
            else if (event) require(!result.success(), "observed namespace intervention accepted");
            else require(result.success() || result.primaryStatus == ActivationStatus::InterferenceDetected, "unexpected cross-namespace outcome");
            pass(method + (writeBytes ? " transient writes rejected despite byte restoration" : " RO flip observation boundary measured (not claimed prevented)"));
        }
        clean(before); active();
    }
}

void originalReadNegativeCase() {
    const auto before = configurationDigest();
    std::vector<d::Fd> originals; std::string mode = "original:";
    for (const auto& name : configNames) {
        originals.emplace_back(::open((root + "/" + name).c_str(), O_RDONLY|O_CLOEXEC)); require(bool(originals.back()), "pin original fixture file");
        if (originals.size() > 1) mode += ',';
        mode += "/proc/" + std::to_string(::getpid()) + "/fd/" + std::to_string(originals.back().get());
    }
    write(runRoot + "/mode", mode);
    {
        Gate gate; PublishedFiles expected;
        d::TestHooks hooks; const auto r = request({one(), directory()});
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase == d::TestPhase::Watching) expected = publishedIds(r);
            if (phase == d::TestPhase::RestartQueued) { gate.beforeRead(); gate.readNow(); gate.notify(); }
        };
        const auto result = activate(r, hooks);
        require(result.success() && gate.seen == before && !matchesPublished(gate.report, expected),
                "negative attestation did not distinguish identical original bytes from snapshot mounts");
        for (const auto& [name, id] : expected) require(gate.report.at("files").at(name).at("mount") != id.first, "original fixture accidentally read published object");
    }
    write(runRoot + "/mode", "normal"); active(); clean(before);
    pass("negative FD attestation rejects original mounts despite identical SHA and READY");
}
// Descriptor-rooted fixture never changes /lib of PID1 or the host.
void unitSourceCases() {
    const auto base = root + "/unit-root";
    const std::string name = "/lib/systemd/system/test.service";
    const auto canonical = "/usr/lib/systemd/system/test.service";
    auto reset = [&] {
        fs::remove_all(base); fs::create_directories(base + "/usr/lib/systemd/system/test.service.d");
        fs::create_directories(base + "/etc/systemd/system");
        fs::create_symlink("usr/lib", base + "/lib");
        write(base + canonical, "unit bytes\n"); write(base + "/usr/lib/systemd/system/test.service.d/10-test.conf", "dropin\n");
        write(base + "/etc/systemd/system/test.service", "unit bytes\n");
    };
    reset();
    auto fingerprint = [&](const std::string& path, std::uint64_t limit = 1024*1024,
                           const std::function<void()>& hook = std::function<void()>{}) {
        auto fd = d::openAbsolute(base, O_PATH|O_DIRECTORY);
        return d::fingerprintUnitSource(fd.get(), path, limit, hook);
    };
    auto refuse = [&](const std::string& path, const std::string& label) {
        bool denied = false; try { fingerprint(path); } catch (const d::Failure& e) { denied = e.status == ActivationStatus::UnsupportedConfiguration; }
        require(denied, "unit source accepted " + label); pass("unit source refuses " + label); reset();
    };
    const auto first = fingerprint(name); const auto parsed = Json::parse(first);
    require(first == fingerprint(name) && parsed.at("original") == name && parsed.at("canonical") == canonical,
            "stable usr-merge fingerprint");
    require(parsed.at("file") == Json::parse(fingerprint(canonical)).at("file") &&
            parsed.at("file") != Json::parse(fingerprint("/etc/systemd/system/test.service")).at("file"),
            "canonical same object/ordinary separate inode");
    require(Json::parse(fingerprint("/etc/systemd/system/test.service")).at("file").back() == parsed.at("file").back(), "ordinary path SHA differs");
    pass("stable relative usr-merge and ordinary paths pin source/canonical/chain/SHA");
    bool genericStrict = false;
    try { d::openAbsolute(base + name, O_RDONLY); } catch (const d::Failure&) { genericStrict = true; }
    require(genericStrict, "generic controlled-path opener accepted usr-merge alias"); pass("generic openAbsolute retains no-symlink contract");
    fingerprint("/lib/systemd/system/test.service.d/10-test.conf"); pass("vendor usr-merge drop-in");
    fs::remove(base + "/lib"); fs::create_symlink("/usr/lib", base + "/lib"); fingerprint(name); pass("absolute usr-merge target"); reset();
    for (const auto& target : {"/tmp", "../usr/lib", "lib", "usr/../usr/lib", "usr/lib/", "/etc", "/run"}) {
        fs::remove(base + "/lib"); fs::create_symlink(target, base + "/lib"); refuse(name, std::string("alias target ") + target);
    }
    write(base + "/usr/lib/other", "bytes"); refuse("/lib/other", "alias outside vendor unit tree");
    fs::rename(base + canonical, base + canonical + ".real"); fs::create_symlink("test.service.real", base + canonical); refuse(name, "final unit symlink");
    fs::rename(base + "/usr/lib/systemd", base + "/usr/lib/real"); fs::create_symlink("real", base + "/usr/lib/systemd"); refuse(name, "intermediate symlink");
    fs::remove(base + "/usr/lib/systemd/system/test.service.d/10-test.conf"); fs::create_symlink("../test.service", base + "/usr/lib/systemd/system/test.service.d/10-test.conf");
    refuse("/lib/systemd/system/test.service.d/10-test.conf", "drop-in symlink");
    fs::rename(base + "/usr/lib/systemd/system/test.service.d", base + "/usr/lib/systemd/system/real.d");
    fs::create_symlink("real.d", base + "/usr/lib/systemd/system/test.service.d");
    refuse("/lib/systemd/system/test.service.d/10-test.conf", "drop-in directory symlink");
    fs::rename(base + "/usr", base + "/real-usr"); fs::create_symlink("real-usr", base + "/usr"); refuse(name, "additional usr symlink");
    fs::remove(base + canonical); fs::create_directory(base + canonical); refuse(name, "nonregular final unit");
    ::chmod((base + "/usr").c_str(), 0777); refuse(name, "writable parent");
    ::chown((base + "/usr").c_str(), 1234, 1234); refuse(name, "foreign parent owner");
    ::lchown((base + "/lib").c_str(), 1234, 1234); refuse(name, "foreign alias owner");
    ::chown((base + canonical).c_str(), 1234, 1234); refuse(name, "foreign file owner");
    for (const auto mode : {0664, 0666}) { ::chmod((base + canonical).c_str(), mode); refuse(name, "writable unit"); }
    refuse(std::string("/") + std::string(4097, 'a'), "path limit");
    std::string deep; for (int i = 0; i < 130; ++i) deep += "/x"; refuse(deep, "depth limit");
    for (const auto path : {"/lib//systemd/system/test.service", "/lib/../usr/lib/systemd/system/test.service"}) refuse(path, "non-normalized path");
    auto race = [&](const std::function<void()>& mutation, const char* label) {
        bool detected = false; try { fingerprint(name, 1024*1024, mutation); }
        catch (const d::Failure& e) { detected = e.status == ActivationStatus::InterferenceDetected; }
        require(detected, std::string("unit race missed: ") + label); pass(std::string("unit capture detects ") + label); reset();
    };
    race([&] { fs::rename(base + "/lib", base + "/old-lib"); fs::create_symlink("usr/lib", base + "/lib"); }, "same-target new symlink inode");
    race([&] { fs::remove(base + "/lib"); fs::create_symlink("/tmp", base + "/lib"); }, "alias target replacement");
    race([&] { fs::rename(base + canonical, base + canonical + ".old"); write(base + canonical, "unit bytes\n"); }, "same-SHA file replacement");
    race([&] { write(base + canonical, "modified\n"); }, "in-place unit write");
    race([&] { fs::rename(base + "/usr/lib/systemd/system", base + "/usr/lib/systemd/old-system");
        fs::create_directories(base + "/usr/lib/systemd/system"); write(base + canonical, "unit bytes\n"); }, "parent directory replacement");
    const auto pinned = fingerprint(name); fs::rename(base + "/lib", base + "/old-lib"); fs::create_symlink("usr/lib", base + "/lib");
    require(pinned != fingerprint(name), "same SHA new alias fingerprint unchanged"); pass("repeat fingerprint detects same-SHA chain change"); reset();
    const auto contentPinned = fingerprint(name); write(base + canonical, "different bytes\n");
    require(contentPinned != fingerprint(name), "same-path changed bytes not fingerprinted"); pass("repeat fingerprint detects content change"); reset();
    write(base + canonical, std::string(1024*1024 + 1, 'x'));
    bool oversized = false; try { fingerprint(name); } catch (const d::Failure& e) { oversized = e.status == ActivationStatus::UnsupportedConfiguration; }
    require(oversized, "one MiB source limit escaped"); pass("one MiB source limit"); reset();
    bool bounded = false; try { fingerprint(name, 2); } catch (const d::Failure& e) { bounded = e.status == ActivationStatus::UnsupportedConfiguration; }
    require(bounded, "unit read budget escaped");
    auto fd = d::openAbsolute(base, O_PATH|O_DIRECTORY); std::uint64_t budget = 11;
    d::fingerprintUnitSource(fd.get(), name, budget); require(budget == 0, "unit budget not consumed");
    bool accumulated = false; try { d::fingerprintUnitSource(fd.get(), name, budget); } catch (const d::Failure&) { accumulated = true; }
    require(accumulated, "aggregate unit budget reset"); pass("exact and cumulative unit read budget");
    bool identityRefused = false; try { d::fingerprintUnitSource(-1, name, budget); } catch (const d::Failure& e) { identityRefused = e.status == ActivationStatus::UnsupportedConfiguration; }
    require(identityRefused, "invalid root identity accepted"); pass("unavailable descriptor identity refused");
    fs::remove_all(base);
}
void vendorFixtureCase() {
    const auto local = "/etc/systemd/system/" + unit;
    const auto vendor = "/usr/lib/systemd/system/" + unit;
    const auto saved = read(local); fs::remove(local); write(vendor, saved);
    mustCtl({"daemon-reload"}); active();
    auto contract = d::readLaunchContract(unit, std::chrono::steady_clock::now() + std::chrono::seconds(10));
    const auto fragment = Json::parse(contract.at("launch.FragmentPath")).at("value").get<std::string>();
    require(fragment == "/lib/systemd/system/" + unit || fragment == vendor, "unexpected vendor fixture source");
    const auto before = configurationDigest();
    const auto invocation = ctl({"show", "--value", "--property=InvocationID", unit}).standardOutput;
    const auto result = VerifiedConfigServiceActivator::activate(request());
    require(result.success() && result.readinessConfirmed && result.cleanupErrors.empty() && result.residualPaths.empty() &&
            invocation != ctl({"show", "--value", "--property=InvocationID", unit}).standardOutput,
            "vendor fixture public activation/new invocation/READY/cleanup failed"); clean(before);
    pass("vendor notify full activation source=" + fragment + " new invocation/READY/cleanup");
    d::TestHooks hook; hook.checkpoint = [&](d::TestPhase phase, const std::string&) {
        if (phase == d::TestPhase::Watching) { fs::rename(vendor, vendor + ".old"); write(vendor, saved); }
    };
    require(activate(request(), hook).status == ActivationStatus::InterferenceDetected, "vendor same-SHA replacement accepted after preflight"); clean(before);
    pass("vendor same-SHA replacement after preflight is InterferenceDetected");
    fs::remove(vendor); fs::remove(vendor + ".old"); write(local, saved); mustCtl({"daemon-reload"}); active();
}
void stockUnitSourceCase() {
    // Read-only stock-unit probe. No stock SSH restart/configuration writes.
    const std::string candidate = fs::exists("/etc/altlinux-release") ? "sshd.service" : "ssh.service";
    // Keep an inactive stock unit loaded for GetUnit without starting it.
    sd_bus* raw = nullptr; require(sd_bus_open_system(&raw) >= 0, "stock probe connect system bus");
    std::unique_ptr<sd_bus, decltype(&sd_bus_unref)> bus(raw, sd_bus_unref);
    // RefUnit itself loads the named unit and ties its lifetime to this bus peer.
    require(sd_bus_call_method(bus.get(), "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager", "RefUnit", nullptr, nullptr, "s", candidate.c_str()) >= 0, "stock probe RefUnit");
    const auto deadline = [] { return std::chrono::steady_clock::now() + std::chrono::seconds(10); };
    const auto contract = d::readLaunchContract(candidate, deadline());
    const auto fragment = Json::parse(contract.at("launch.FragmentPath")).at("value").get<std::string>();
    const auto fp = Json::parse(contract.at("launch.file:" + fragment));
    require(fp.at("original") == fragment && fp.contains("chain") && fp.at("file").back().get<std::string>().size() == 64, "stock provenance incomplete");
    require(contract == d::readLaunchContract(candidate, deadline()), "stock launch reader unstable");
    if (read("/etc/os-release").find("VERSION_ID=\"12\"") != std::string::npos || read("/etc/os-release").find("VERSION_ID=12\n") != std::string::npos) {
        require(fragment == "/lib/systemd/system/ssh.service" && fs::is_symlink("/lib") && fp.at("canonical") == "/usr/lib/systemd/system/ssh.service", "Debian12 actual alias gate not exercised");
        require(std::any_of(fp.at("chain").begin(), fp.at("chain").end(), [](const Json& e) { return e.value("path", "") == "/lib" && e.contains("target"); }), "Debian12 missing alias pin");
    }
    std::string validation = "SUPPORTED";
    try { d::validateLaunchContract(contract); } catch (const d::Failure& e) { require(e.status == ActivationStatus::UnsupportedConfiguration, "stock validation unexpected status"); validation = e.what(); }
    pass("stock reader " + candidate + " FragmentPath=" + fragment + "; validate=" + validation);
}
void launchCases() {
    const auto before = configurationDigest(); const auto file = "/etc/systemd/system/" + unit;
    const auto saved = read(file); const auto alternate = root + "/alternate-source";
    fs::create_directories(alternate + "/dropins/sub");
    for (const auto& name : configNames) write(alternate + "/" + name, "alternate\n");
    auto restore = [&] {
        fs::remove_all(file + ".d"); write(file, saved); mustCtl({"daemon-reload"}); active(); clean(before);
    };
    const auto loaded = d::readLaunchContract(unit, std::chrono::steady_clock::now() + std::chrono::seconds(10));
    d::validateLaunchContract(loaded);
    for (const auto& key : {"ExecStartEx", "ExecStartPreEx", "ExecConditionEx", "ExecStartPostEx", "Environment",
                           "EnvironmentFiles", "PassEnvironment", "UnsetEnvironment", "FragmentPath", "DropInPaths", "NeedDaemonReload", "ManagerEnvironment"}) {
        auto missing = loaded; missing.erase("launch." + std::string(key)); bool rejected = false;
        try { d::validateLaunchContract(missing); } catch (const d::Failure& e) { rejected = e.status == ActivationStatus::UnsupportedConfiguration; }
        require(rejected, std::string("missing required property accepted: ") + key);
    }
    pass("required typed launch properties absent => fail closed");
    const auto touch = fs::canonical("/bin/touch").string();
    write(file, saved + "ExecCondition=/bin/true\nExecStartPre=" + touch + " " + runRoot + "/pre\nExecStartPost=" + touch + " " + runRoot + "/post\n");
    mustCtl({"daemon-reload"}); active();
    require(activate(request()).success() && fs::exists(runRoot + "/pre") && fs::exists(runRoot + "/post"), "unchanged command lists/runtime metadata caused false rejection");
    pass("unchanged real ExecCondition/Pre/Post supported; runtime command status excluded"); restore();
    auto changedExec = saved; changedExec.replace(changedExec.find(" --service\n"), 11, " --service-alternate\n");
    for (const auto& kind : {std::string("ExecStart"), std::string("Environment"), std::string("drop-in"), std::string("before-READY")}) {
        const auto mutation = [&] {
            if (kind == "Environment") write(file, saved + "Environment=FIC_VCSA_CONFIG_ROOT=" + alternate + "\n");
            else if (kind == "drop-in") {
                fs::create_directory(file + ".d");
                write(file + ".d/hardening.conf", "[Service]\nExecStart=\nExecStart=" + fs::canonical("/proc/self/exe").string() + " --service-alternate\n");
            } else write(file, changedExec);
            mustCtl({"daemon-reload"});
        };
        ActivationResult result;
        if (kind == "before-READY") {
            Gate gate; d::TestHooks hooks;
            hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
                if (phase != d::TestPhase::RestartQueued) return;
                gate.beforeRead(); mutation(); gate.readNow(); gate.notify();
            };
            result = activate(request(), hooks);
        } else {
            d::TestHooks hooks;
            hooks.checkpoint = [&](d::TestPhase phase, const std::string&) { if (phase == d::TestPhase::Watching) mutation(); };
            result = activate(request(), hooks);
        }
        require(result.primaryStatus == ActivationStatus::InterferenceDetected && !result.success() && result.cleanupErrors.empty(), "changed launch contract returned success or leaked mounts");
        require(result.diagnostic.find("launch.") != std::string::npos, "launch regression was masked by another failure");
        // Actually launch the modified unit outside activate(). This is an isolated
        // fixture, proving systemd loaded and can execute the changed contract.
        mustCtl({"restart", unit}); require(read(runRoot + "/seen") != before, "changed unit was never really executed");
        pass(kind + " mutation with daemon-reload rejected; changed unit actually executes alternate config"); restore();
    }
    // NeedDaemonReload is a live disk-vs-loaded check, not a contract generation.
    write(file, saved + "Environment=UNCHANGED_FOR_SERVICE=yes\n");
    struct stat st{}; require(::stat(file.c_str(), &st) == 0, "unit stat");
    timespec times[2] = {st.st_atim, st.st_mtim}; times[1].tv_sec += 2;
    require(::utimensat(AT_FDCWD, file.c_str(), times, 0) == 0, "force distinct unit timestamp without sleep");
    const auto pending = ctl({"show", "--value", "--property=NeedDaemonReload", unit});
    require(pending.success() && pending.standardOutput == "yes\n", "fixture did not establish NeedDaemonReload=yes");
    require(activate(request()).status == ActivationStatus::UnsupportedConfiguration, "pending daemon reload accepted");
    clean(before); pass("NeedDaemonReload=yes rejected before mount"); restore();
    write(runRoot + "/environment", "FIC_VCSA_CONFIG_ROOT=" + root + "\n");
    write(file, saved + "EnvironmentFile=" + runRoot + "/environment\n"); mustCtl({"daemon-reload"}); active();
    require(activate(request()).status == ActivationStatus::UnsupportedConfiguration, "EnvironmentFile claimed supported");
    write(runRoot + "/environment", "FIC_VCSA_CONFIG_ROOT=" + alternate + "\n");
    require(ctl({"show", "--value", "--property=NeedDaemonReload", unit}).standardOutput == "no\n", "environment contents unexpectedly changed reload state");
    require(activate(request()).status == ActivationStatus::UnsupportedConfiguration, "changed environment file accepted");
    mustCtl({"restart", unit}); require(read(runRoot + "/seen") != before, "systemd did not consume changed EnvironmentFile");
    pass("EnvironmentFile/content rejected; unchanged loaded path/reload flag does not pin bytes"); restore();
    // Manager-provided values are outside the unit's Environment property.
    write(file, saved + "PassEnvironment=FIC_VCSA_CONFIG_ROOT\n"); mustCtl({"set-environment", "FIC_VCSA_CONFIG_ROOT=" + root}); mustCtl({"daemon-reload"}); active();
    d::TestHooks manager;
    manager.checkpoint = [&](d::TestPhase phase, const std::string&) {
        if (phase == d::TestPhase::Watching) mustCtl({"set-environment", "FIC_VCSA_CONFIG_ROOT=" + alternate});
    };
    const auto result = activate(request(), manager);
    require(result.primaryStatus == ActivationStatus::InterferenceDetected, "manager environment change accepted");
    mustCtl({"restart", unit}); require(read(runRoot + "/seen") != before, "manager environment not actually consumed");
    mustCtl({"unset-environment", "FIC_VCSA_CONFIG_ROOT"}); pass("manager Environment change detected with stable PassEnvironment"); restore();
}

void environmentFileCases() {
    const auto before = configurationDigest();
    const auto unitFile = "/etc/systemd/system/" + unit;
    const auto saved = read(unitFile);
    const auto env = root + "/launch.env", second = root + "/second.env";
    const auto bytes = [&](const std::string& word) { return "FIC_VCSA_WORD=" + word + "\nFIC_VCSA_CONFIG_ROOT=" + root + "\n"; };
    const auto target = [&](const std::string& path) { return ControlledPath{path, ControlledPathKind::File, digest(read(path)), {}}; };
    const auto install = [&](const std::vector<std::string>& files, bool phases = false) {
        auto text = saved;
        const auto command = fs::canonical("/proc/self/exe").string();
        const auto at = text.find(" --service\n"); require(at != std::string::npos, "fixture ExecStart template");
        text.replace(at, 11, " --service ${FIC_VCSA_WORD}\n");
        for (const auto& file : files) text += "EnvironmentFile=" + file + "\n";
        if (phases) for (const auto& phase : {"condition", "pre", "post"})
            text += std::string(phase == std::string("condition") ? "ExecCondition=" : phase == std::string("pre") ? "ExecStartPre=" : "ExecStartPost=") + command + " --env-phase " + phase + "\n";
        write(unitFile, text); mustCtl({"daemon-reload"});
    };
    const auto restore = [&] {
        write(unitFile, saved); mustCtl({"daemon-reload"}); active();
        for (const auto& path : {env, second}) fs::remove(path);
        clean(before);
    };
    write(env, bytes("first")); write(second, bytes("second"));
    // Main IPC gate proves systemd provided the env and argv before config read;
    // every read FD is compared with the actual published mount, not just SHA.
    for (unsigned scenario = 0; scenario < 7; ++scenario) {
        std::vector<std::string> files{env};
        if (scenario == 1) files = {"-" + env};
        if (scenario == 2 || scenario == 3 || scenario == 6) files = {env, second};
        if (scenario == 4) files = {env, second, env};
        const bool phases = scenario == 6;
        install(files, phases); active();
        auto paths = std::vector<ControlledPath>{one(), target(env)};
        if (files.size() > 1) paths.push_back(target(second));
        if (scenario == 5 || phases) paths.push_back(directory());
        const auto r = request(paths); const auto old = ctl({"show", "--value", "--property=InvocationID", unit}).standardOutput;
        const auto word = files.back() == second ? "second" : "first";
        Gate gate; PublishedFiles expected;
        d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase == d::TestPhase::Watching) {
                expected = publishedIds(r);
                d::Fd denied(::open(env.c_str(), O_WRONLY|O_CLOEXEC)); require(!denied && errno == EROFS, "published env is not RO");
            }
            if (phase == d::TestPhase::RestartQueued) {
                gate.beforeRead(); gate.readNow();
                require(matchesPublished(gate.report, expected), "env-directed actual config did not use published mount");
                require(gate.report["env"]["FIC_VCSA_WORD"] == word && gate.report["argv"].back() == word, "systemd env/argv ordering wrong");
                gate.notify();
            }
        };
        const auto result = activate(r, hooks);
        require(result.success() && result.readinessConfirmed && result.cleanupErrors.empty(), "covered EnvironmentFile activation failed");
        require(old != ctl({"show", "--value", "--property=InvocationID", unit}).standardOutput, "InvocationID unchanged");
        require(std::to_string(gate.report["pid"].get<pid_t>()) + "\n" == ctl({"show", "--value", "--property=MainPID", unit}).standardOutput, "reported process not new MainPID");
        if (phases) for (const auto& phase : {"condition", "pre", "post"}) {
            const auto report = Json::parse(read(runRoot + "/phase-" + phase));
            require(report["env"]["FIC_VCSA_WORD"] == word && matchesPublished(report, expected), "condition/pre/post escaped protected inputs");
        }
        require(read(env) == bytes("first") && read(second) == bytes("second"), "persistent env changed during activation");
        clean(before); pass("EnvironmentFiles positive scenario " + std::to_string(scenario) + ": systemd env/argv/config mounts/new identity/READY/cleanup");
    }
    install({env}); active();
    auto r = request({one(), target(env)});
    require(activate(r).success(), "EnvironmentFile repeat failed"); clean(before); pass("EnvironmentFile repeat after cleanup");
    // Absence of coverage remains fail-closed even with otherwise trusted unit.
    auto loaded = d::readLaunchContract(unit, std::chrono::steady_clock::now() + std::chrono::seconds(10));
    bool strict = false; try { d::validateLaunchContract(loaded); } catch (const d::Failure& e) { strict = e.status == ActivationStatus::UnsupportedConfiguration; }
    require(strict, "legacy validator without coverage became permissive"); pass("nonempty EnvironmentFiles without trusted coverage remains rejected");
    const auto denied = [&](const ActivationRequest& req, const std::string& reason) {
        bool mounted = false; d::TestHooks hooks;
        hooks.fault = [&](const std::string& operation, std::size_t) { if (operation == "tmpfs" || operation == "bind") mounted = true; return 0; };
        const auto result = activate(req, hooks);
        require(result.status == ActivationStatus::UnsupportedConfiguration && !mounted && leftovers().empty(), "input accepted/mounted before refusal: " + reason);
        pass("EnvironmentFile pre-mount refusal: " + reason);
    };
    denied(request(), "uncovered file");
    auto parent = ControlledPath{root, ControlledPathKind::Directory, "", {}};
    denied(request({parent}), "directory-only implicit coverage");
    auto wrong = r; wrong.paths.back().sha256 = digest("wrong"); denied(wrong, "wrong reference SHA");
    fs::remove(env);
    for (bool optional : {false, true}) { install({(optional ? "-" : "") + env}); denied(r, optional ? "optional absent" : "mandatory absent"); }
    fs::create_symlink(second, env); install({env}); denied(r, "symlink"); fs::remove(env);
    fs::create_symlink(root + "/does-not-exist", env); denied(r, "dangling symlink"); fs::remove(env);
    fs::create_directory(env); denied(r, "directory object"); fs::remove(env);
    require(::mkfifo(env.c_str(), 0600) == 0, "make FIFO"); denied(r, "FIFO object (no blocking read)"); fs::remove(env);
    write(env, bytes("first"));
    const auto parentLink = root + "/env-parent-link"; fs::create_directory_symlink(root, parentLink);
    const auto linkedEnv = parentLink + "/launch.env"; install({linkedEnv});
    denied(request({one(), target(linkedEnv)}), "symlink in parent components"); fs::remove(parentLink);
    install({root + "/*.env"}); denied(r, "glob");
    install({env}); require(::chmod(env.c_str(), 04600) == 0, "set special mode"); denied(r, "special permission bits"); ::chmod(env.c_str(), 0644);
    require(::setxattr(env.c_str(), "user.fic_native", "x", 1, 0) == 0, "fixture xattr"); denied(r, "unsupported xattr"); require(::removexattr(env.c_str(), "user.fic_native") == 0, "remove fixture xattr");
    require(::mount(second.c_str(), env.c_str(), nullptr, MS_BIND, nullptr) == 0, "foreign env mount"); denied(r, "foreign existing mount"); require(::umount(env.c_str()) == 0, "remove foreign env mount");
    const auto launchDir = root + "/launch-parent"; fs::create_directory(launchDir);
    require(::mount(launchDir.c_str(), launchDir.c_str(), nullptr, MS_BIND, nullptr) == 0 && ::mount(nullptr, launchDir.c_str(), nullptr, MS_SHARED, nullptr) == 0, "shared env parent setup");
    write(launchDir + "/input", bytes("first")); install({launchDir + "/input"}); denied(request({one(), target(launchDir + "/input")}), "shared publication parent");
    require(::umount(launchDir.c_str()) == 0, "remove shared env parent"); fs::remove_all(launchDir);
    install({env}); active();
    for (const auto& action : {"write", "rename"}) {
        d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase != d::TestPhase::SnapshotReadOnly) return;
            if (std::string(action) == "write") write(env, bytes("foreign"));
            else { write(second, bytes("first")); require(::rename(second.c_str(), env.c_str()) == 0, "atomic same-bytes original rename"); }
        };
        const auto result = activate(r, hooks);
        require(!result.success() && result.primaryStatus == (std::string(action) == "write" ? ActivationStatus::ChecksumMismatch : ActivationStatus::InterferenceDetected), "changed original before publication accepted");
        require(leftovers().empty(), "CAS refusal leaked mounts"); write(env, bytes("first")); write(second, bytes("second"));
        pass(std::string("EnvironmentFile pre-bind ") + action + " rejected");
    }
    {
        d::Fd writer(::open(env.c_str(), O_WRONLY|O_CLOEXEC)); require(bool(writer), "pin original env writer");
        Gate gate; d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase == d::TestPhase::Watching) { const auto foreign = bytes("foreign"); require(::ftruncate(writer.get(), 0) == 0 && ::pwrite(writer.get(), foreign.data(), foreign.size(), 0) == ssize_t(foreign.size()), "original FD mutation"); }
            if (phase == d::TestPhase::RestartQueued) { gate.beforeRead(); gate.readNow(); require(gate.report["env"]["FIC_VCSA_WORD"] == "first", "original writer affected protected environment"); gate.notify(); }
        };
        require(activate(r, hooks).success(), "preopened original writer snapshot isolation failed");
        require(read(env) == bytes("foreign"), "foreign original bytes lost on cleanup"); write(env, bytes("first")); clean(before);
        pass("EnvironmentFile original FD write after publication cannot change systemd env; original survives cleanup");
    }
    {
        d::Fd writer(::open(env.c_str(), O_WRONLY|O_CLOEXEC)); require(bool(writer), "original writer before READY");
        Gate gate; d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase != d::TestPhase::RestartQueued) return;
            gate.beforeRead(); gate.readNow();
            const auto later = bytes("later");
            require(::ftruncate(writer.get(), 0) == 0 && ::pwrite(writer.get(), later.data(), later.size(), 0) == ssize_t(later.size()), "write original after manager read before READY");
            require(gate.report["env"]["FIC_VCSA_WORD"] == "first", "prepared environment changed"); gate.notify();
        };
        require(activate(r, hooks).success() && read(env) == bytes("later"), "before-READY original mutation broke verified snapshot");
        clean(before);
    }
    // The next unprotected fixture restart is intentionally outside activate().
    mustCtl({"restart", unit});
    require(Json::parse(read(runRoot + "/report"))["env"]["FIC_VCSA_WORD"] == "later", "post-cleanup restart unexpectedly retained protection");
    write(env, bytes("first")); active();
    pass("EnvironmentFile after manager read/before READY remains frozen; post-cleanup restart uses later original");
    for (const auto& mutation : {"path", "order", "optional", "duplicate", "uncovered", "before-READY"}) {
        install({env, second}); active(); auto both = request({one(), target(env), target(second)});
        Gate gate; d::TestHooks hooks;
        const auto change = [&] {
            if (std::string(mutation) == "order") install({second, env});
            else if (std::string(mutation) == "optional") install({"-" + env, second});
            else if (std::string(mutation) == "duplicate") install({env, second, env});
            else if (std::string(mutation) == "uncovered") { write(runRoot + "/uncovered.env", bytes("foreign")); install({env, runRoot + "/uncovered.env"}); }
            else install({second});
        };
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (std::string(mutation) == "before-READY") {
                if (phase == d::TestPhase::RestartQueued) { gate.beforeRead(); change(); gate.readNow(); gate.notify(); }
            } else if (phase == d::TestPhase::Watching) change();
        };
        const auto result = activate(both, hooks);
        require(result.primaryStatus == ActivationStatus::InterferenceDetected && !result.success() && leftovers().empty(), "changed env launch contract accepted");
        pass(std::string("EnvironmentFiles daemon-reload ") + mutation + " => InterferenceDetected");
    }
    install({env}); active(); r = request({one(), target(env)});
    {
        Gate gate; d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
            if (phase != d::TestPhase::RestartQueued) return;
            gate.beforeRead(); require(::mount(second.c_str(), env.c_str(), nullptr, MS_BIND, nullptr) == 0, "env ABA foreign bind");
            require(::umount(env.c_str()) == 0, "env ABA restore"); gate.readNow(); gate.notify();
        };
        require(activate(r, hooks).primaryStatus == ActivationStatus::InterferenceDetected && leftovers().empty(), "env ABA not detected"); pass("EnvironmentFile mount ABA rejected by sticky observer");
    }
    d::TestHooks partial; partial.fault = [](const std::string& action, std::size_t i) { return action == "bind" && i == 1 ? EIO : 0; };
    require(activate(r, partial).status == ActivationStatus::MountFailed && leftovers().empty(), "partial env publication falsely successful"); pass("EnvironmentFile partial bind failure reverse cleanup");
    write(runRoot + "/mode", "exit"); require(activate(r).status == ActivationStatus::RestartFailed && leftovers().empty(), "env startup failure accepted"); active(); pass("EnvironmentFile startup failure cleanup");
    write(runRoot + "/mode", "silent"); auto shortRequest = r; shortRequest.timeout = std::chrono::milliseconds(1000);
    require(activate(shortRequest).status == ActivationStatus::TimedOut && leftovers().empty(), "env READY timeout accepted"); active(); pass("EnvironmentFile READY timeout cleanup");
    {
        d::Fd busy; d::TestHooks hooks;
        hooks.checkpoint = [&](d::TestPhase phase, const std::string&) { if (phase == d::TestPhase::BeforeCleanup) busy = d::openAbsolute(env, O_RDONLY); };
        const auto result = activate(r, hooks);
        require(result.status == ActivationStatus::CleanupFailed && result.primaryStatus == ActivationStatus::Success && !result.residualPaths.empty(), "env EBUSY became Success");
        busy = d::Fd(); manualCleanup(); clean(before); pass("EnvironmentFile EBUSY preserves primary success and reports CleanupFailed");
    }
    {
        d::TestHooks hooks; hooks.checkpoint = [&](d::TestPhase phase, const std::string&) { if (phase == d::TestPhase::BeforeCleanup) require(::mount(second.c_str(), env.c_str(), nullptr, MS_BIND, nullptr) == 0, "foreign env cleanup mount"); };
        const auto result = activate(r, hooks);
        require(result.status == ActivationStatus::CleanupFailed && read(env) == bytes("second"), "foreign env mount removed by cleanup");
        require(::umount(env.c_str()) == 0, "remove foreign env overlay"); manualCleanup(); pass("EnvironmentFile cleanup never unmounts foreign replacement");
    }
    const pid_t child = ::fork(); require(child >= 0, "fork env crash actor");
    if (!child) { d::TestHooks hooks; hooks.checkpoint = [](d::TestPhase phase, const std::string&) { if (phase == d::TestPhase::Watching) ::kill(::getpid(), SIGKILL); }; d::activateForTests(r, hooks); ::_exit(92); }
    int status = 0; require(::waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "env crash actor survived");
    require(!leftovers().empty() && activate(r).status == ActivationStatus::ResidualMounts, "env SIGKILL residuals adopted"); manualCleanup(); pass("EnvironmentFile SIGKILL residuals detected, never adopted");
    restore();
}

struct PeerNamespace {
    d::Fd connection;
    pid_t pid = -1;
    PeerNamespace() {
        int pair[2]; require(::socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, pair) == 0, "peer socket");
        pid = ::fork(); require(pid >= 0, "peer fork");
        if (!pid) {
            ::close(pair[0]);
            try {
                require(::unshare(CLONE_NEWNS) == 0, "peer namespace clone"); sendPacket(pair[1], "READY");
                while (receive(pair[1]) == "INSPECT") {
                    Json state; state["table"] = digest(read("/proc/self/mountinfo")); state["fic_mounts"] = leftovers().size();
                    sendPacket(pair[1], state.dump());
                }
                ::close(pair[1]); ::_exit(0);
            } catch (const std::exception& e) { sendPacket(pair[1], std::string("ERROR ") + e.what()); ::_exit(1); }
        }
        ::close(pair[1]); connection = d::Fd(pair[0]); require(receive(connection.get()) == "READY", "peer ready barrier");
    }
    Json inspect() { sendPacket(connection.get(), "INSPECT"); return Json::parse(receive(connection.get())); }
    void stop() {
        if (pid < 0) return;
        sendPacket(connection.get(), "EXIT"); int status = 0;
        require(::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, "peer exit"); pid = -1;
    }
    ~PeerNamespace() { if (pid > 0) { ::kill(pid, SIGKILL); ::waitpid(pid, nullptr, 0); } }
};
void topologyCases() {
    const auto saved = read("/etc/systemd/system/" + unit); const auto before = configurationDigest();
    const auto privateBase = root + "/private-area", master = root + "/master-area", slave = root + "/slave-area", sharedSlave = root + "/shared-slave-area";
    fs::create_directory(privateBase); fs::create_directory(master); fs::create_directory(slave); fs::create_directory(sharedSlave);
    // Only new, test-owned mounts are configured. /, /etc and /run propagation
    // are never changed, even inside this container. Boundaries precede peers.
    require(::mount(root.c_str(), root.c_str(), nullptr, MS_BIND, nullptr) == 0, "test parent boundary");
    require(::mount(privateBase.c_str(), privateBase.c_str(), nullptr, MS_BIND, nullptr) == 0 &&
            ::mount(nullptr, privateBase.c_str(), nullptr, MS_PRIVATE, nullptr) == 0, "test private boundary");
    require(::mount("test-topology-master", master.c_str(), "tmpfs", 0, "size=1048576,mode=0755") == 0, "test master tmpfs");
    for (const auto& base : {privateBase, master}) {
        fs::create_directories(base + "/dropins/sub");
        for (const auto& name : configNames) write(base + "/" + name, read(root + "/" + name));
    }
    require(::mount(nullptr, master.c_str(), nullptr, MS_SHARED, nullptr) == 0, "test shared master");
    for (const auto& base : {slave, sharedSlave}) {
        require(::mount(master.c_str(), base.c_str(), nullptr, MS_BIND, nullptr) == 0 &&
                ::mount(nullptr, base.c_str(), nullptr, MS_SLAVE, nullptr) == 0, "test slave boundary");
    }
    require(::mount(nullptr, sharedSlave.c_str(), nullptr, MS_SHARED, nullptr) == 0, "test shared-slave boundary");
    require(::mount(nullptr, root.c_str(), nullptr, MS_SHARED, nullptr) == 0, "test shared ancestor");
    fs::create_directories("/run/fic");
    require(::mount("/run/fic", "/run/fic", nullptr, MS_BIND, nullptr) == 0 &&
            ::mount(nullptr, "/run/fic", nullptr, MS_SHARED, nullptr) == 0, "test shared workspace ancestor");
    PeerNamespace peer; const auto baseline = peer.inspect();
    auto unchangedPeer = [&] { const auto state = peer.inspect(); require(state == baseline && state.at("fic_mounts") == 0, "temporary mounts escaped into peer namespace"); };
    auto pathsAt = [&](const std::string& base) {
        auto a = one(); auto b = directory(); a.path = base + "/one.conf"; b.path = base + "/dropins";
        return std::vector<ControlledPath>{a, b};
    };
    auto deniedWithoutMount = [&](const ActivationRequest& r) {
        unsigned attempts = 0; d::TestHooks hooks;
        hooks.fault = [&](const std::string& action, std::size_t) { if (action == "tmpfs" || action == "bind") ++attempts; return 0; };
        const auto table = read("/proc/self/mountinfo"); const auto result = activate(r, hooks);
        require(result.status == ActivationStatus::UnsupportedConfiguration && attempts == 0 &&
                read("/proc/self/mountinfo") == table, "unsafe topology changed namespace before refusal"); unchangedPeer();
    };
    deniedWithoutMount(request(pathsAt(privateBase))); pass("shared workspace parent refused before first mount; peer unchanged");
    // Preparing the boundary is test administration, not activator behavior.
    require(::mount(nullptr, "/run/fic", nullptr, MS_PRIVATE, nullptr) == 0, "test prepare private workspace boundary");
    deniedWithoutMount(request()); pass("shared target parent refused before first mount; peer unchanged");
    deniedWithoutMount(request(pathsAt(sharedSlave))); pass("shared-slave target parent refused before first mount; peer unchanged");
    for (const auto& base : {privateBase, slave}) {
        const auto both = pathsAt(base);
        for (const auto& paths : {std::vector<ControlledPath>{both[0]}, std::vector<ControlledPath>{both[1]}, both}) {
            AtomicWriteOptions options; options.rejectSymlink = true; std::string error;
            require(AtomicFileWriter::write(base + "/one.conf", "one\n", options, &error), "AtomicFileWriter before activation: " + error);
            write("/etc/systemd/system/" + unit, saved + "Environment=FIC_VCSA_CONFIG_ROOT=" + base + "\n"); mustCtl({"daemon-reload"}); active();
            Gate gate; const auto r = request(paths); PublishedFiles expected;
            d::TestHooks hooks;
            hooks.checkpoint = [&](d::TestPhase phase, const std::string&) {
                if (phase == d::TestPhase::SnapshotReadOnly || phase == d::TestPhase::Watching) unchangedPeer();
                if (phase == d::TestPhase::Watching) {
                    expected = publishedIds(r, base);
                    auto sibling = options; sibling.createIfMissing = true;
                    require(AtomicFileWriter::write(base + "/admin.conf", "admin\n", sibling, &error), "uncontrolled sibling atomic rename blocked: " + error);
                }
                if (phase == d::TestPhase::RestartQueued) { gate.beforeRead(); gate.readNow(); require(matchesPublished(gate.report, expected), "topology fixture read wrong mount"); unchangedPeer(); gate.notify(); }
            };
            const auto result = activate(r, hooks);
            require(result.success() && gate.seen == before, "safe boundary activation failed"); unchangedPeer();
            require(AtomicFileWriter::write(base + "/one.conf", "one\n", options, &error), "AtomicFileWriter after cleanup: " + error);
            pass(std::string(base == privateBase ? "private" : "non-shared slave") + " boundary under shared ancestor: published FD IDs, no peer mounts, atomic rename works");
        }
    }
    write("/etc/systemd/system/" + unit, saved); mustCtl({"daemon-reload"}); active();
    unchangedPeer(); peer.stop();
    for (const auto& path : {sharedSlave, slave, master, privateBase, root, std::string("/run/fic")})
        require(::umount2(path.c_str(), 0) == 0, "test topology cleanup " + path);
    clean(before);
}

void cleanupCases() {
    const auto before = configurationDigest();
    d::Fd busy; d::TestHooks hook;
    hook.checkpoint = [&](d::TestPhase phase, const std::string&) {
        if (phase == d::TestPhase::BeforeCleanup) busy = d::openAbsolute(root + "/one.conf", O_RDONLY);
    };
    auto result = activate(request(), hook);
    require(result.status == ActivationStatus::CleanupFailed && result.primaryStatus == ActivationStatus::Success && !result.cleanupErrors.empty(), "busy cleanup converted to Success");
    const auto busyError = std::find_if(result.cleanupErrors.begin(), result.cleanupErrors.end(), [&](const auto& error) {
        return error.find("cleanup target=" + root + "/one.conf stage=umount2") != std::string::npos;
    });
    require(busyError != result.cleanupErrors.end() && busyError->find("errno=" + std::to_string(EBUSY)) != std::string::npos &&
            busyError->find(std::strerror(EBUSY)) != std::string::npos, "real EBUSY target/stage/errno missing");
    std::cout << activationDiagnostic(result) << std::endl;
    const auto count = leftovers().size(); require(count > 0, "busy mount did not remain");
    require(activate(request()).status == ActivationStatus::ResidualMounts && leftovers().size() == count, "residual mounts adopted or altered");
    pass("real EBUSY cleanup error visible; primary preserved; residual repeat refused"); busy = d::Fd(); manualCleanup(); clean(before);
    d::TestHooks multiple;
    std::chrono::steady_clock::time_point multiStart;
    multiple.checkpoint = [&](d::TestPhase phase,const std::string&) {if(phase==d::TestPhase::BeforeCleanup)multiStart=std::chrono::steady_clock::now();};
    multiple.fault = [](const std::string& action, std::size_t) { return action == "umount" ? EBUSY : 0; };
    result = activate(request({one(), directory()}), multiple);
    require(result.status == ActivationStatus::CleanupFailed && result.primaryStatus == ActivationStatus::Success &&
            result.cleanupErrors.size() >= 3, "multiple cleanup errors not preserved");
    require(std::chrono::steady_clock::now()-multiStart < std::chrono::seconds(7), "per-mount instead of aggregate cleanup budget");
    const auto details = activationDiagnostic(result);
    for (const auto& path : {root + "/one.conf", root + "/dropins"})
        require(details.find("cleanup target=" + path + " stage=umount2") != std::string::npos,
                "multiple-error diagnostic omitted a controlled target");
    for (const auto& error : result.cleanupErrors)
        require(details.find(error) != std::string::npos && error.find("stage=umount2") != std::string::npos &&
                error.find("errno=" + std::to_string(EBUSY)) != std::string::npos, "missing aggregate cleanup detail");
    manualCleanup(); clean(before); pass("all injected cleanup errors exposed with primary success");
    d::TestHooks both;
    both.fault = [](const std::string& action, std::size_t index) { return action == "bind" && index == 1 ? EIO : action == "umount" ? EBUSY : 0; };
    result = activate(request({one(), directory()}), both);
    require(result.status == ActivationStatus::CleanupFailed && result.primaryStatus == ActivationStatus::MountFailed && !result.cleanupErrors.empty(), "cleanup hid primary mount failure");
    require(activationDiagnostic(result).find("primaryStatus=MountFailed status=CleanupFailed") != std::string::npos &&
            activationDiagnostic(result).find(std::string("primaryDiagnostic=publish snapshot bind: ") + std::strerror(EIO)) != std::string::npos,
            "primary publication error lost behind cleanup failure");
    manualCleanup(); clean(before); pass("primary and cleanup failures both preserved");
    d::TestHooks foreign;
    foreign.checkpoint = [&](d::TestPhase phase, const std::string&) {
        if (phase == d::TestPhase::BeforeCleanup) require(::mount((root + "/alternate").c_str(), (root + "/one.conf").c_str(), nullptr, MS_BIND, nullptr) == 0, "foreign overmount");
    };
    result = activate(request(), foreign);
    require(result.status == ActivationStatus::CleanupFailed && read(root + "/one.conf") == "foreign\n", "component unmounted foreign overlay");
    const auto identityError = std::find_if(result.cleanupErrors.begin(), result.cleanupErrors.end(), [&](const auto& error) {
        return error.find("cleanup target=" + root + "/one.conf stage=verify_identity") != std::string::npos;
    });
    require(identityError != result.cleanupErrors.end() && identityError->find("foreign/replaced mount") != std::string::npos &&
            identityError->find("errno=") == std::string::npos, "identity mismatch missing or carries invented errno");
    require(::umount2((root + "/one.conf").c_str(), 0) == 0, "test admin remove foreign"); manualCleanup(); clean(before); pass("cleanup refuses foreign mount identity");
    const pid_t child = ::fork(); require(child >= 0, "fork crash actor");
    if (!child) {
        d::TestHooks kill;
        kill.checkpoint = [](d::TestPhase phase, const std::string&) { if (phase == d::TestPhase::Watching) ::kill(::getpid(), SIGKILL); };
        d::activateForTests(request(), kill); ::_exit(92);
    }
    int status = 0; require(::waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "crash actor was not killed");
    require(!leftovers().empty() && activate(request()).status == ActivationStatus::ResidualMounts, "SIGKILL mounts not detected");
    manualCleanup(); clean(before); pass("SIGKILL leaves detectable mounts; no automatic adoption/release");
}
#include "SharedPublicationCases.h"
#include "CleanupRetryCases.h"

int main(int argc, char** argv) {
    try {
        const bool container = fs::exists("/.dockerenv") || fs::exists("/run/.containerenv");
        actualArgv.assign(argv, argv + argc);
        if (argc == 3 && std::string(argv[1]) == "--env-phase") {
            require(container, "phase fixture only in disposable container");
            write(runRoot + "/phase-" + argv[2], readConfiguration("normal", false).dump());
            return 0;
        }
        if (argc >= 2 && (std::string(argv[1]) == "--service" || std::string(argv[1]) == "--service-alternate")) { require(container, "test service only in container"); return serviceMain(std::string(argv[1]) == "--service-alternate"); }
        if (!container || ::geteuid() != 0 || !std::getenv("FIC_ACTIVATOR_NATIVE")) { std::cout << "SKIP native: explicit disposable systemd container required\n"; return 77; }
        std::ifstream procStatus("/proc/self/status"); std::string statusLine; bool admin = false;
        while (std::getline(procStatus, statusLine)) if (statusLine.rfind("CapEff:\t", 0) == 0)
            admin = (std::stoull(statusLine.substr(8), nullptr, 16) & (1ULL << 21)) != 0;
        if (!admin || read("/proc/1/comm") != "systemd\n") { std::cout << "SKIP native: CAP_SYS_ADMIN and systemd PID 1 required\n"; return 77; }
        fs::create_directories(root + "/dropins/sub"); fs::create_directories(runRoot);
        write(root + "/one.conf", "one\n"); write(root + "/dropins/a.conf", "alpha\n"); write(root + "/dropins/sub/b.conf", "beta\n"); write(root + "/alternate", "foreign\n"); write(runRoot + "/mode", "normal");
        auto paths = fic::core::FicProductPaths::production();
        const fs::path state = "/var/lib/fic-vcsa-test";
        paths.configDir = state / "config"; paths.logDir = state / "logs"; paths.dataDir = state / "state"; paths.commandHashFile = state / "command-hashes"; paths.runtimeDir = "/run/fic"; paths.lockDebugLogFile = state / "logs/locks.txt";
        fs::create_directories(paths.configDir); fs::create_directories(paths.logDir); fs::create_directories(paths.dataDir);
        std::string error; require(fic::core::FicRuntimePaths::initialize(paths, error), error);
        const auto profile = fic::platform::makeBuildPlatformProfile(); fic::platform::PlatformExecutableResolver resolver(profile.executables); fs::path systemctl;
        require(resolver.resolve(fic::platform::ExecutableId::Systemctl, systemctl, error) && CommandHashStore::saveHash(systemctl, error), error);
        const auto binary = fs::canonical("/proc/self/exe").string();
        write("/etc/systemd/system/" + unit, "[Unit]\nDescription=Isolated verified-config fixture\nStartLimitIntervalSec=0\n[Service]\nType=notify\nNotifyAccess=main\nExecStart=" + binary + " --service\nTimeoutStartSec=10s\nTimeoutStopSec=2s\n");
        mustCtl({"daemon-reload"});
        if (profile.id != "debian-12" && profile.id != "debian-13") {
            const auto before = read("/proc/self/mountinfo");
            fic::service::ssh::SshVerifiedActivationRequest unsupported;
            unsupported.reference = request(); unsupported.reference.unit = "ssh.service"; unsupported.policies = {{"ssh_port", "2222"}};
            const auto denied = fic::service::ssh::SshVerifiedActivationAdapter::activate(unsupported);
            require(!denied.success() && !denied.activationAttempted &&
                    denied.semantics == fic::service::ssh::ProofState::Unsupported &&
                    !denied.diagnostic.empty() && before == read("/proc/self/mountinfo"),
                    "unsupported distro SSH adapter attempted activation");
            pass("SSH adapter unadmitted profile/fixture negative before capture/mount/restart");
        }
        unitSourceCases(); stockUnitSourceCase(); active(); vendorFixtureCase(); xattrCases(); basicCases(); moduleMappingCases(); originalReadNegativeCase(); launchCases(); environmentFileCases(); namespaceRaces(); crossNamespaceCases(); topologyCases(); cleanupCases(); cleanupRetryCases(); sharedPublicationCases();
        mustCtl({"stop", unit});
        std::cout << "NATIVE verified-config: " << checks << " PASS, " << skips << " SKIP\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL native: " << e.what() << std::endl;
        return 1;
    }
}
