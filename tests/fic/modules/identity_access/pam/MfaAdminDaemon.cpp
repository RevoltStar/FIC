#include "Administration.h"
#ifdef FIC_MFA_SYSTEM_TESTS
#include "SystemLogin.h"
#endif
#include <fic/ipc/FicAdminSocket.h>
#include <fic/ipc/FicIpcClient.h>
#include <fic/core/fs/RootControlledDirectory.h>
#include <csignal>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>

using namespace fic::identity::pam::mfa_v2;
using namespace fic::identity::pam::mfa_v2::admin;
using namespace fic::rollback;
namespace {
volatile sig_atomic_t stopping = 0;
Path faultRoot;
thread_local bool failDirectory;
}

// Linker seams, armed only through files in the private root of a disposable test.
extern "C" int __real_rename(const char*, const char*);
extern "C" int __real_fsync(int);
extern "C" int __wrap_rename(const char* from, const char* to) {
    const auto at = [&](const char* flag) { return !access((faultRoot/flag).c_str(),F_OK); };
    const Path target(to);
#ifdef FIC_MFA_SYSTEM_TESTS
    if ((target == "/etc/pam.d/login" && at("fail-login-rename")) ||
        (target == "/etc/pam.d/sudo-i" && at("fail-privilege-rename"))) {
        errno = EIO;
        return -1;
    }
#endif
    if ((target == faultRoot/"profile" && at("fail-config")) ||
        (target == faultRoot/"journal" && at("fail-journal")) ||
        (target.parent_path() == faultRoot/"receipts" && at("fail-store"))) {
        errno = EIO;
        return -1;
    }
    if (target.parent_path() == faultRoot/"receipts" && at("hold")) {
        std::ofstream(faultRoot/"pinned") << "1";
        for (int i = 0; i < 500 && at("hold"); ++i) usleep(10000);
    }
    const int rc = __real_rename(from,to);
    if (!rc && target == faultRoot/"activation") {
        if (at("cut")) std::_Exit(42);
        failDirectory = at("fail-sync");
    }
    return rc;
}
extern "C" int __wrap_fsync(int fd) {
    struct stat s{};
    if (failDirectory && !fstat(fd,&s) && S_ISDIR(s.st_mode)) {
        failDirectory = false;
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

namespace {

// Same isolated resource projections as MutationJournalTests. No host paths,
// services or physical PAM publications are involved in this fixture.
struct Fixture : Routes {
    Path root;
    explicit Fixture(Path p) : root(std::move(p)) {}
    const PolicyRef ssh{"NET","SshEdit",sshMfaPolicy};
    const AtomicTargetState slot{{1,11},"slot",0644,0,0}, service{{1,12},"service",0644,0,0},
        attached{{1,13},"attached",0644,0,0}, detached{{1,14},"detached",0644,0,0};
    const std::map<std::string,std::string> facts{{"inputs","Proven"},{"semantics","Proven"},
        {"persistent","Proven"},{"readiness","true"},{"status","Success"},{"unit","ssh.service"},
        {"InvocationID",std::string(32,'a')},{"MainPID","42"}};

    bool applied(MutationJournal& j, const std::string& reference) override {
        auto owners = j.activeRecords(ssh);
        if (owners.size() != 1) return false;
        auto& payload = std::get<UndoReleaseSshMfa>(owners.front().undo.payload);
        return payload.phase == SshMfaPhase::Applied && payload.runtimeFacts.at("mfa_reference") == reference;
    }

    bool activate(MutationJournal& j, const std::string& reference) override {
        if (std::filesystem::exists(root/"pause-system")) return false;
        std::string error;
        MutationId id{};
        auto owners = j.activeRecords(ssh);
        if (owners.empty()) {
            UndoReleaseSshMfa intent;
            intent.service.targetSha256 = digest(service.content);
            intent.authSlot.targetSha256 = digest(slot.content);
            intent.beforeSshSha256 = digest(detached.content);
            intent.targetSshSha256 = digest(attached.content);
            if (!j.prepareSshMfa(intent,id,error)) return false;
        } else if (applied(j,reference)) return true;
        else id = owners.front().id;
        auto payload = std::get<UndoReleaseSshMfa>(j.activeRecords(ssh).front().undo.payload);
        if (payload.phase != SshMfaPhase::PreparingEnable) return false;
        for (bool second : {false,true}) {
            auto& proof = second ? payload.service.receipt : payload.authSlot.receipt;
            const auto& file = second ? service : slot;
            if (!proof && !j.noteSshMfaPamReceipt(id,second,file,false,error)) return false;
            if ((!proof || !proof->durable) && !j.noteSshMfaPamReceipt(id,second,file,true,error)) return false;
        }
        if (!payload.sshPublication && !j.noteSshMfaPublication(id,attached,true,error)) return false;
        auto runtime = facts;
        runtime["mfa_reference"] = reference;
        return j.commitSshMfaEnable(id,runtime,error);
    }

    bool release(MutationJournal& j) override {
        std::string error;
        auto owners = j.activeRecords(ssh);
        if (owners.empty()) return true;
        if (owners.size() != 1) return false;
        auto id = owners.front().id;
        auto payload = std::get<UndoReleaseSshMfa>(owners.front().undo.payload);
        if (payload.phase == SshMfaPhase::PreparingEnable)
            return j.abortSshMfaNoEffect(id,error);
        if (payload.phase == SshMfaPhase::Applied) {
            if (!j.beginSshMfaRelease(id,digest(attached.content),digest(detached.content),error)) return false;
            payload.phase = SshMfaPhase::PreparingRelease;
            payload.sshPublication.reset();
        }
        if (payload.phase == SshMfaPhase::PreparingRelease) {
            if (!payload.sshPublication && !j.noteSshMfaPublication(id,detached,true,error)) return false;
            if (!j.noteSshMfaRuntimeReleased(id,facts,error)) return false;
            payload.phase = SshMfaPhase::SshReleased;
        }
        if (payload.phase == SshMfaPhase::SshReleased && !j.finishSshMfaRelease(id,error)) return false;
        return true;
    }

    bool acknowledge(MutationJournal& j) override {
        auto owners = j.activeRecords(ssh);
        std::string error;
        return owners.empty() || j.acknowledgeSshMfaDisable(owners.front().id,error);
    }
};

void unit() {
    for (const auto* provider : {"TOTP","HOTP","FIDO"}) {
        Json j{{"provider",provider}};
        auto p = parseProfile(j);
        require(classifyChange(p,parseProfile(Json::parse(encode(p).dump()))) == ProfileChange::Unchanged);
        for (const auto* key : {"TYPE","path","activation"}) {
            auto bad = j;
            bad[key] = "invalid";
            try { parseProfile(bad); } catch (Failure) { continue; }
            throw Failure{"unexpected field accepted"};
        }
    }
    require(randomId() != randomId());
}

// Test-only trusted primary path, no administrative command or token in argv.
void consume(Authority& auth) {
    auto state = auth.read();
    auto source = auth.source(state,{1002,"bob"},[]{return true;});
    source.read = [read=source.read] {
        auto current = read();
        if (current.activation) current.evidence = Primary{Route::LoginPassword,true,true,true};
        return current;
    };
    MfaEnrollmentFlow flow({auth.paths,state.profile},source,state.rp);
    std::string token;
    std::getline(std::cin,token);
    auto result = flow.begin(token);
    if (result != EnrollmentResult::Started)
        std::cerr << "begin " << static_cast<int>(result) << " storage " << static_cast<int>(flow.storage())
                  << " fido " << static_cast<int>(flow.fidoReason()) << '\n';
    require(result == EnrollmentResult::Started,"Denied");
    flow.cancel();
}

void guest(const std::string& mode, const Path& socket) {
    fic::ipc::Client client(socket.string());
    auto call = [&](Json j) {
        j["command"] = "mfa_v2";
        j["api_version"] = 1;
        auto out = client.request(j);
        if (!out.at("ok").get<bool>()) std::cerr << out.at("message") << "\n";
        require(out.at("ok") == true,"GuestIPC");
        return out;
    };
    if (mode == "issue") {
        auto issued = call({{"operation","token-issue"},{"user","bob"},{"uid",1002}});
        std::ofstream channel("/dev/ttyS1");
        channel << issued.at("token").get<std::string>() << std::flush;
        require(channel.good(),"Channel");
        return;
    }
    if (mode == "touch") {
        auto grant = call({{"operation","token-status"},{"user","bob"},{"uid",1002}});
        require(grant.at("remaining") == 1 && grant.at("current") == true,"Remaining");
        auto pending = call({{"operation","create"},{"user","carol"},{"uid",1003}});
        usleep(500000);
        auto start = Administration::Clock::now();
        call({{"operation","token-revoke"},{"user","bob"},{"uid",1002},{"grant",grant.at("grant")}});
        call({{"operation","disable"}});
        require(Administration::Clock::now()-start < std::chrono::seconds(2),"Blocked");
        auto denied = client.request({{"api_version",1},{"command","mfa_v2"},{"operation","confirm"},
                                      {"ticket",pending.at("ticket")}});
        require(!denied.at("ok").get<bool>(),"Stale");
        return;
    }
    if (mode == "check") {
        auto status = call({{"operation","status"}});
        require(status.at("lifecycle") == "Applied" && status.at("generation") == 1);
        require(call({{"operation","list"}}).at("entries").at(0).at("keys").size() == 2);
        return;
    }
    call({{"operation","profile"},{"profile",{{"provider","FIDO"}}}});
    for (const std::string op : {"create","add-key","replace"}) {
        Json begin{{"operation",op},{"uid",1001},{"user","alice"}};
        if (op != "create") {
            const auto row = call({{"operation","list"}}).at("entries").at(0);
            begin.update({{"revision",row.at("revision")},{"instance",row.at("instance")}});
            if (op == "replace") begin["key"] = row.at("keys").at(0);
        }
        auto result = call(begin);
        Json poll{{"operation","poll"},{"ticket",result.at("ticket")}};
        for (auto phase : {"Pending","Confirmed"}) {
            if (std::string(phase) == "Confirmed")
                call({{"operation","confirm"},{"ticket",poll.at("ticket")}});
            do {
                usleep(100000);
                call({{"operation","status"}});
                result = call(poll);
            } while (result.at("state") == "Working");
            require(result.at("state") == phase,"GuestPhase");
        }
    }
    call({{"operation","enable"}});
}
}

int main(int argc, char** argv) try {
    if (argc == 1) { unit(); return 0; }
    require(geteuid() == 0 && argc == 3);
    umask(0077);
    const Path base = argv[2];
#ifdef FIC_MFA_SYSTEM_TESTS
    require(base == "/run/fic-mfa-v2-test", "SystemSocketRoot");
    const Path root = SystemLogin::stateDirectory;
#else
    const auto root = base/"state";
#endif
    const auto socket = base/"ipc"/"admin.sock";
    std::string error;
    int dir = fic::core::openRootControlledDirectory(base,error);
    require(dir >= 0,"Directory");
    close(dir);
    faultRoot = root;
#ifdef FIC_MFA_SYSTEM_TESTS
    Authority auth;
#else
    Fixture fixture(root);
    Authority auth(root,fixture);
#endif
    const std::string mode = argv[1];
    if (mode == "init") {
        require(std::filesystem::create_directory(root),"AlreadyInitialized");
        auth.provision();
#ifndef FIC_MFA_SYSTEM_TESTS
        std::ofstream(auth.paths.passwd) << "alice:x:1001:1001::/:/bin/sh\nbob:x:1002:1002::/:/bin/sh\n"
                                         "carol:x:1003:1003::/:/bin/sh\n";
#endif
        return 0;
    }
#ifdef FIC_MFA_SYSTEM_TESTS
    require(mode == "serve","SystemMode");
#endif
    if (mode == "verify-next") {
        std::string answer;
        std::getline(std::cin,answer);
        MfaOtp otp({auth.paths,auth.read().profile});
        require(std::holds_alternative<Verified>(otp.verify({1001,"alice"},answer).completion));
        return 0;
    }
    if (mode == "measure") {
        using Clock = Administration::Clock;
        auto start = Clock::now();
        auto writer = auth.lease(true);
        require(bool(writer));
        auto locked = Clock::now();
        auto state = auth.read();
        auto loaded = Clock::now();
        auto rows = MfaSubjectStore(auth.paths,state.profile).inventory();
        require(rows && std::any_of(rows->begin(),rows->end(),[&](const auto& r){ return state.confirmed(r); }));
        writer.reset();
        auto end = Clock::now();
        auto us = [](auto d){ return std::chrono::duration_cast<std::chrono::microseconds>(d).count(); };
        std::cout << "lease acquisition " << us(locked-start) << " authority " << us(loaded-locked)
                  << " bootstrap " << us(end-loaded) << " held " << us(end-locked) << " us\n";
        return 0;
    }
    if (mode == "consume") { consume(auth); return 0; }
    if (mode == "guest" || mode == "check" || mode == "touch" || mode == "issue") { guest(mode,socket); return 0; }
    require(mode == "serve" || mode == "short");
    dir = fic::core::openRootControlledDirectory(root,error);
    require(dir >= 0 && !flock(dir,LOCK_EX|LOCK_NB),"Instance");
    std::signal(SIGTERM,[](int){stopping = 1;});
    Administration admin(auth,Administration::Duration(mode == "short" ? 350 : 60000));
    try { (void)auth.read(); } catch (...) {} // recovery IPC must remain reachable
    fic::ipc::AdminSocketOptions options;
    options.socketPath = socket;
    const auto server = fic::ipc::create_admin_server_socket(options);
    if (server.fileDescriptor < 0) { std::cerr << server.error; return 2; }
    fic::ipc::AdminSocketTransport transport(server.fileDescriptor);
    while (!stopping) {
        admin.reap();
        require(transport.pollOnce(50,[&](int fd,const std::string& data){
            return admin.dispatch(fd,data);
        },error),"Transport");
    }
    admin.invalidate();
    unlink(socket.c_str());
    // A libfido2 worker can still be waiting for touch. No publication
    // remains in flight once invalidate has acquired the exclusive gate.
    admin.reap();
    if (!admin.idle()) std::_Exit(0);
    return 0;
} catch (Failure f) { std::cerr << f.reason << '\n'; return 1; }
  catch (...) { std::cerr << "Test daemon error\n"; return 2; }
