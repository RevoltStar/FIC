#include "PolkitRuntime.h"

#include "Authority.h"
#include "LoginEligibility.h"
#include "SystemLogin.h"
#include "modules/identity_access/pam/MfaOtp.h"
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/ipc/FicAdminSocket.h>
#include <fic/ipc/FicIpcClient.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <openssl/crypto.h>
#include <poll.h>
#include <security/pam_ext.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <systemd/sd-bus.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2::admin {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr auto lifetime = 45s;
constexpr auto clientTimeout = 8s;
constexpr std::size_t maxPending = 16;
constexpr char service[] = "polkit-1";
constexpr char helper[] = "/usr/lib/polkit-1/polkit-agent-helper-1";
constexpr char helperUnit[] = "/usr/lib/systemd/system/polkit-agent-helper@.service";
constexpr char helperSocket[] = "/usr/lib/systemd/system/polkit-agent-helper.socket";
constexpr char worker[] = "/usr/lib/" FIC_SYSTEM_MULTIARCH "/security/pam_fic_factor.so";
constexpr auto manager = "org.freedesktop.systemd1";
constexpr auto managerPath = "/org/freedesktop/systemd1";
constexpr auto managerInterface = "org.freedesktop.systemd1.Manager";
constexpr auto unitInterface = "org.freedesktop.systemd1.Unit";
constexpr std::string_view cgroupPrefix =
    "0::/system.slice/system-polkit\\x2dagent\\x2dhelper.slice/polkit-agent-helper@";
constexpr std::string_view serviceSuffix = ".service";

struct Fd {
    int fd = -1;
    explicit Fd(int value = -1) : fd(value) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd(std::exchange(other.fd,-1)) {}
};

Path socketPath() {
    return fic::core::FicProductPaths::production().runtimeDir / "polkit-factor.sock";
}

bool matchesFile(const Path& path, mode_t mode, std::string_view digest) {
    fic::core::SecureStateFileExpectation expected;
    expected.owner = expected.group = 0;
    expected.exactMode = mode;
    expected.requireSingleLink = true;
    const auto actual = fic::core::readSecureFileBounded(path,expected,256 * 1024);
    return actual.status == fic::core::SecureStateReadStatus::Proven &&
        fic::core::ContentDigest::sha256Hex(actual.content) == digest;
}

void freeStrings(char** list) {
    if (!list) return;
    for (auto item = list; *item; ++item) std::free(*item);
    std::free(list);
}

bool stockUnitLookup(const Path& directory) {
    // systemd searches type-wide, dash-prefix and name-specific drop-ins.
    // The particular helper instance is additionally checked on each IPC request.
    constexpr std::array<std::string_view,8> dropIns{
        "service.d", "socket.d", "polkit-.service.d", "polkit-.socket.d",
        "polkit-agent-.service.d", "polkit-agent-.socket.d",
        "polkit-agent-helper@.service.d", "polkit-agent-helper.socket.d"
    };
    for (const Path fragment : {Path(helperUnit),Path(helperSocket)}) {
        const auto candidate = directory / fragment.filename();
        if (candidate == fragment) continue;
        std::error_code error;
        const auto state = std::filesystem::symlink_status(candidate,error);
        if (state.type() == std::filesystem::file_type::not_found &&
            (!error || error == std::errc::no_such_file_or_directory)) continue;
        if (error || directory != "/lib/systemd/system" ||
            !std::filesystem::equivalent(candidate,fragment,error) || error) return false;
    }
    for (const auto name : dropIns) {
        const auto path = directory / name;
        std::error_code error;
        const auto state = std::filesystem::symlink_status(path,error);
        if (state.type() == std::filesystem::file_type::not_found &&
            (!error || error == std::errc::no_such_file_or_directory)) continue;
        if (error || !std::filesystem::is_directory(state)) return false;
        std::filesystem::directory_iterator item(path,error), end;
        for (; !error && item != end; item.increment(error)) {
            if (item->path().extension() == ".conf") return false;
        }
        if (error) return false;
    }
    return true;
}

class SystemManager {
public:
    SystemManager() {
        // Direct PAM consumers cannot trust a bus address from the caller's environment.
        std::string error;
        const Fd parent(fic::core::openRootControlledDirectory("/run/dbus",error));
        struct stat endpoint{};
        if (parent.fd < 0 ||
            ::fstatat(parent.fd,"system_bus_socket",&endpoint,AT_SYMLINK_NOFOLLOW) ||
            !S_ISSOCK(endpoint.st_mode) || endpoint.st_uid != 0) return;
        if (sd_bus_new(&bus) < 0 ||
            sd_bus_set_address(bus,"unix:path=/run/dbus/system_bus_socket") < 0 ||
            sd_bus_set_bus_client(bus,1) < 0 ||
            sd_bus_set_method_call_timeout(bus,500000) < 0 ||
            sd_bus_start(bus) < 0) bus = sd_bus_unref(bus);
    }
    ~SystemManager() { sd_bus_unref(bus); }

    bool unit(const char* method, const char* signature, const char* fragment,
              const char* name, pid_t pid = 0, bool listening = false) const {
        if (!bus) return false;
        sd_bus_message* raw = nullptr;
        const int status = pid
            ? sd_bus_call_method(bus,manager,managerPath,managerInterface,method,nullptr,&raw,signature,
                static_cast<std::uint32_t>(pid))
            : sd_bus_call_method(bus,manager,managerPath,managerInterface,method,nullptr,&raw,signature,name);
        std::unique_ptr<sd_bus_message,decltype(&sd_bus_message_unref)> reply(raw,sd_bus_message_unref);
        const char* path = nullptr;
        if (status < 0 || sd_bus_message_read(reply.get(),"o",&path) <= 0) return false;
        char* loaded = nullptr;
        const auto loadedStatus = sd_bus_get_property_string(bus,manager,path,unitInterface,
            "FragmentPath",nullptr,&loaded);
        std::unique_ptr<char,decltype(&std::free)> loadedPath(loaded,std::free);
        if (loadedStatus < 0 || !loaded || std::string_view(loaded) != fragment) return false;
        char** dropIns = nullptr;
        const auto dropInStatus = sd_bus_get_property_strv(bus,manager,path,unitInterface,
            "DropInPaths",nullptr,&dropIns);
        std::unique_ptr<char*,decltype(&freeStrings)> dropInPaths(dropIns,freeStrings);
        int needsReload = 1;
        if (dropInStatus < 0 || (dropIns && *dropIns) ||
            sd_bus_get_property_trivial(bus,manager,path,unitInterface,
                "NeedDaemonReload",nullptr,'b',&needsReload) < 0 || needsReload) return false;
        if (!listening) return true;
        char* subState = nullptr;
        const int result = sd_bus_get_property_string(bus,manager,path,unitInterface,
            "SubState",nullptr,&subState);
        std::unique_ptr<char,decltype(&std::free)> state(subState,std::free);
        return result >= 0 && subState && std::string_view(subState) == "listening";
    }

    bool stockPolkitLookup() const {
        if (!bus) return false;
        char** list = nullptr;
        const int result = sd_bus_get_property_strv(bus,manager,managerPath,managerInterface,
            "UnitPath",nullptr,&list);
        std::unique_ptr<char*,decltype(&freeStrings)> paths(list,freeStrings);
        if (result < 0 || !list || !*list) return false;
        bool vendor = false;
        std::size_t count = 0;
        for (auto path = list; *path; ++path) {
            const Path directory(*path);
            if (++count > 32 || !directory.is_absolute() || directory.lexically_normal() != directory ||
                !stockUnitLookup(directory)) return false;
            vendor |= directory == "/usr/lib/systemd/system";
        }
        return vendor;
    }

private:
    sd_bus* bus = nullptr;
};

bool alive(int fd) {
    pollfd event{fd,POLLIN,0};
    return fd >= 0 && ::poll(&event,1,0) == 0;
}

bool daemonPeer(int socket, pid_t pid) {
    int handle = -1;
    socklen_t size = sizeof(handle);
    if (pid <= 1 || ::getsockopt(socket,SOL_SOCKET,SO_PEERPIDFD,&handle,&size)) return false;
    Fd pidfd(handle);
    if (size != sizeof(handle) || !alive(pidfd.fd)) return false;
    const auto path = fic::core::FicProductPaths::production().privateBinDir / "fic";
    const auto proc = Path("/proc") / std::to_string(pid);
    struct stat expected{}, running{};
    if (::lstat(path.c_str(),&expected) || !S_ISREG(expected.st_mode) || expected.st_uid ||
        expected.st_gid || (expected.st_mode & 03022) || ::stat((proc / "exe").c_str(),&running) ||
        expected.st_dev != running.st_dev || expected.st_ino != running.st_ino) return false;
    std::ifstream cgroup(proc / "cgroup");
    std::string group;
    return std::getline(cgroup,group) && group == "0::/system.slice/fic.service" && alive(pidfd.fd);
}

bool mappedWorker(const Path& proc) {
    struct stat expected{};
    if (::lstat(worker,&expected) || !S_ISREG(expected.st_mode) || expected.st_uid != 0 ||
        expected.st_gid != 0 || (expected.st_mode & 07777) != 0644) return false;
    std::ifstream maps(proc / "maps");
    for (std::string line; std::getline(maps,line);) {
        constexpr auto size = sizeof(worker)-1;
        if (line.size() <= size || line.compare(line.size()-size,size,worker) != 0 ||
            line[line.size()-size-1] != ' ') continue;
        unsigned majorDev{}, minorDev{};
        unsigned long long inode{};
        if (std::sscanf(line.c_str(),"%*s %*s %*s %x:%x %llu",&majorDev,&minorDev,&inode) == 3 &&
            majorDev == major(expected.st_dev) && minorDev == minor(expected.st_dev) &&
            inode == expected.st_ino) return true;
    }
    return false;
}

bool liveHelper(pid_t pid, int handle) {
    if (!alive(handle)) return false;
    const auto proc = Path("/proc") / std::to_string(pid);
    struct stat installed{}, running{};
    if (::lstat(helper,&installed) || ::stat((proc / "exe").c_str(),&running) ||
        running.st_dev != installed.st_dev || running.st_ino != installed.st_ino) return false;
    std::ifstream cgroup(proc / "cgroup");
    std::string group;
    if (!std::getline(cgroup,group) || group.size() <= cgroupPrefix.size()+serviceSuffix.size() ||
        group.compare(0,cgroupPrefix.size(),cgroupPrefix) != 0 ||
        group.compare(group.size()-serviceSuffix.size(),serviceSuffix.size(),serviceSuffix) != 0 ||
        group.find('/',cgroupPrefix.size()) != group.npos) return false;
    return mappedWorker(proc) && SystemManager().unit("GetUnitByPID","u",helperUnit,nullptr,pid) &&
        alive(handle);
}

bool boundState(const Authority& authority, const State& observed) {
    return observed.facts.lifecycle == Lifecycle::Applied && observed.generation &&
        !observed.appliedGraph.empty() && !capabilities(observed.profile).localDevice &&
        SystemLogin::covers(authority.root,observed.generation,service);
}

bool credentialText(std::string_view user) {
    return !user.empty() && user.size() <= 256 && user.find('\0') == user.npos;
}
}

static bool polkitStockDeployment() {
    // Ubuntu amd64 127-2ubuntu1.1. Qualify new releases explicitly.
    return matchesFile(helper,0755,"8864e9dfa2030b925c2c337760dd49b02a630666d9765c0a84b95c193fd9e7db") &&
        matchesFile(helperUnit,0644,"46200a267f7add7c8d4f399e7fb8a81602dc8ff16d77264c0e31ce0cfcb108f1") &&
        matchesFile(helperSocket,0644,"26bf0e77112dc5e890d3de0ad783a39e806d117c05eaecd40bbaf7cb062086a9") &&
        matchesFile("/usr/lib/pam.d/polkit-1",0644,"409006664a1f00e25988a4be9b9b4ffebe0d55b31c4028e07d284ef0382cb5cf");
}

static bool polkitRuntimeReady() {
    const auto path = socketPath();
    std::string error;
    Fd parent(fic::core::openRootControlledDirectory(path.parent_path(),error));
    struct stat state{};
    if (parent.fd < 0 || ::fstatat(parent.fd,path.filename().c_str(),&state,AT_SYMLINK_NOFOLLOW) ||
        !S_ISSOCK(state.st_mode) || (state.st_mode & 07777) != 0600 || state.st_uid || state.st_gid)
        return false;
    const auto name = path.string();
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (name.size() >= sizeof(address.sun_path)) return false;
    std::memcpy(address.sun_path,name.c_str(),name.size()+1);
    Fd client(::socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0));
    ucred peer{};
    socklen_t size = sizeof(peer);
    return client.fd >= 0 && !::connect(client.fd,reinterpret_cast<sockaddr*>(&address),sizeof(address)) &&
        !::getsockopt(client.fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) && size == sizeof(peer) &&
        peer.uid == 0 && peer.gid == 0 && daemonPeer(client.fd,peer.pid);
}

bool polkitDeploymentReady() {
    const SystemManager system;
    return polkitStockDeployment() && polkitRuntimeReady() &&
        system.unit("GetUnit","s",helperSocket,"polkit-agent-helper.socket",0,true) &&
        system.stockPolkitLookup();
}

bool polkitAdmission() {
    return polkitDeploymentReady() &&
        SystemManager().unit("LoadUnit","s",helperUnit,"polkit-agent-helper@fic-admission.service");
}

class PolkitRuntime::Impl {
    struct Pending {
        Fd helperHandle;
        State state;
        Snapshot snapshot;
        std::string ticket;
        Clock::time_point deadline;
    };

public:
    Impl(Authority& authority, int fd)
        : authority_(authority), listener_(fd),
          transport_(fd,fic::ipc::AdminSocketTransport::SenderProof::Packet) {}

    bool poll(std::string& error) {
        for (auto entry = pending_.begin(); entry != pending_.end();) {
            if (Clock::now() >= entry->second.deadline || !alive(entry->second.helperHandle.fd))
                entry = pending_.erase(entry);
            else
                ++entry;
        }
        return transport_.pollOnce(0,[&](int fd,const std::string& request) {
            try {
                return dispatch(fd,request).dump();
            } catch (...) {
                return fic::ipc::make_error_response("FactorRejected").dump();
            }
        },error);
    }

private:
    Json dispatch(int fd, const std::string& message) {
        const auto deny = [] { return fic::ipc::make_error_response("FactorRejected"); };
        ucred peer{};
        socklen_t size = sizeof(peer);
        if (message.size() > 1024 || ::getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) ||
            size != sizeof(peer) || peer.uid || peer.gid || peer.pid <= 1) return deny();
        int raw = -1;
        size = sizeof(raw);
        if (::getsockopt(fd,SOL_SOCKET,SO_PEERPIDFD,&raw,&size) != 0) return deny();
        Fd pidfd(raw);
        if (size != sizeof(raw) || !liveHelper(peer.pid,pidfd.fd)) return deny();
        Json request;
        std::string error;
        if (!fic::ipc::parse_request_json(message,request,error)) return deny();
        const auto command = request.at("command").get<std::string>();
        if (command == "polkit-begin" && request.size() == 3) {
            if (pending_.size() >= maxPending || pending_.count(peer.pid)) return deny();
            const auto user = request.at("user").get<std::string>();
            if (!credentialText(user)) return deny();
            auto lease = authority_.lease(false);
            if (!lease) return deny();
            auto authority = authority_.read();
            if (!boundState(authority_,authority)) return deny();
            MfaSubjectStore store(authority_.paths,authority.profile);
            const auto subject = store.resolve(user);
            if (!subject || !localPasswordAccount(*subject)) return deny();
            auto record = store.read(*subject);
            if (record.status != StoreStatus::Ready || !record.snapshot ||
                !std::holds_alternative<Confirmed>(record.snapshot->record.data.state)) return deny();
            auto ticket = randomId();
            pending_.emplace(peer.pid,Pending{std::move(pidfd),std::move(authority),
                std::move(*record.snapshot),ticket,Clock::now()+lifetime});
            auto response = fic::ipc::make_ok_response();
            response["ticket"] = ticket;
            return response;
        }
        if (command != "polkit-finish" || request.size() != 4) return deny();
        const auto item = pending_.find(peer.pid);
        if (item == pending_.end() || request.at("ticket") != item->second.ticket) return deny();
        auto pending = std::move(item->second);
        pending_.erase(item);
        const std::string_view answer = request.at("answer").get_ref<const std::string&>();
        if (answer.empty() || answer.size() > 64 || !alive(pending.helperHandle.fd)) return deny();
        const auto live = [&] {
            pollfd client{fd,0,0};
            return Clock::now() < pending.deadline && alive(pending.helperHandle.fd) &&
                alive(pidfd.fd) && ::poll(&client,1,0) == 0;
        };
        const PinVerification pin = [&]() -> std::shared_ptr<void> {
            auto lease = authority_.lease(false);
            if (!lease || !live()) return {};
            const auto state = authority_.read();
            if (!live() || !boundState(authority_,state) || state.generation != pending.state.generation ||
                state.fingerprint != pending.state.fingerprint ||
                state.appliedGraph != pending.state.appliedGraph ||
                !localPasswordAccount(pending.snapshot.record.subject)) return {};
            return lease;
        };
        MfaSubjectStore store(authority_.paths,pending.state.profile);
        const auto result = MfaOtp(store).verify(pending.snapshot,answer,pin);
        return live() && std::holds_alternative<Verified>(result.completion)
            ? fic::ipc::make_ok_response() : deny();
    }

    Authority& authority_;
    Fd listener_;
    fic::ipc::AdminSocketTransport transport_;
    std::map<pid_t,Pending> pending_;
};

PolkitRuntime::PolkitRuntime(Authority& authority, std::string& error) {
    const auto result = fic::ipc::create_admin_server_socket(
        {socketPath(),fic::ipc::AdminSocketSecurityProfile::ProductionRoot,32,"polkit MFA runtime"});
    if (result.fileDescriptor < 0) {
        error = result.error;
        return;
    }
    int enabled = 1;
    if (::setsockopt(result.fileDescriptor,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)) != 0) {
        ::close(result.fileDescriptor);
        ::unlink(socketPath().c_str());
        error = "cannot enable polkit runtime packet credentials";
        return;
    }
    impl_ = std::make_unique<Impl>(authority,result.fileDescriptor);
}

PolkitRuntime::~PolkitRuntime() {
    if (impl_) {
        impl_.reset();
        ::unlink(socketPath().c_str());
    }
}

bool PolkitRuntime::poll(std::string& error) {
    return !impl_ || impl_->poll(error);
}

int authenticatePolkit(pam_handle_t* handle, const std::string& user) {
    if (!credentialText(user)) return PAM_AUTH_ERR;
    const fic::ipc::Client client(socketPath().string(),clientTimeout,0,daemonPeer);
    const auto begin = client.request({{"command","polkit-begin"},{"user",user}});
    if (!begin.value("ok",false) || !begin.contains("ticket")) return PAM_AUTH_ERR;
    struct Answer {
        char* text = nullptr;
        ~Answer() { if (text) { OPENSSL_cleanse(text,std::strlen(text)); std::free(text); } }
    } answer;
    if (pam_prompt(handle,PAM_PROMPT_ECHO_OFF,&answer.text,"Verification code: ") != PAM_SUCCESS ||
        !answer.text) return PAM_CONV_ERR;
    const void* current = nullptr;
    if (pam_get_item(handle,PAM_USER,&current) != PAM_SUCCESS || !current ||
        user != static_cast<const char*>(current)) return PAM_AUTH_ERR;
    const auto accepted = client.request({{"command","polkit-finish"},
        {"ticket",begin.at("ticket")},{"answer",answer.text}});
    return accepted.value("ok",false) ? PAM_SUCCESS : PAM_AUTH_ERR;
}
}
