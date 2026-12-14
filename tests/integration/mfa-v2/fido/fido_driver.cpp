// Disposable Debian guest only. The caller mounts a private test filesystem.
#include "modules/identity_access/pam/MfaFido.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sys/stat.h>
#include <thread>

using namespace fic::identity::pam::mfa_v2;
namespace fs = std::filesystem;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "driver failure %d\n", __LINE__); std::exit(1); } } while (false)

int main(int argc, char** argv) {
    CHECK(argc == 3);
    const fs::path base = argv[1];
    const std::string action = argv[2];
    const Subject subject{1000, "alice"};
    StorePaths paths{base/"data", base/"proof", base/"lock", base/"passwd"};
    MfaSubjectStore store(paths, *MfaProfile::validate(Mechanism::Fido, FidoProfile{}));
    if (action == "init") {
        umask(0077);
        for (auto path : {paths.records, paths.receipts, paths.runtime})
            CHECK(!mkdir(path.c_str(), 0700));
        std::ofstream(paths.passwd) << "alice:x:1000:1000::/:/bin/sh\n";
        std::ofstream(paths.runtime/"store.lock").close();
        CHECK(store.create(subject, {}) == StoreStatus::Created);
        return 0;
    }
    std::atomic_uint64_t epoch{1};
    using namespace std::chrono_literals;
    const auto start = MfaFido::Clock::now();
    MfaFido provider(store, subject, "fic.test", epoch, action == "timeout" ? 1500ms : 30000ms);
    auto report = [](FidoResult result) {
        std::printf("reason=%d store=%d\n", int(result.reason), int(result.storage));
        return std::holds_alternative<Verified>(result.completion);
    };
    if (action == "modern" || action == "legacy") {
        auto result = provider.begin();
        std::printf("begin reason=%d\n", int(provider.reason()));
        CHECK(std::holds_alternative<Pending>(result));
        CHECK(report(provider.confirm()));
        auto read = store.read(subject);
        CHECK(read.status == StoreStatus::Ready);
        const auto& reg = std::get<FidoRegistration>(std::get<Confirmed>(read.snapshot->record.data.state).factor);
        CHECK(reg.keys.size() == (action == "modern" ? 1u : 2u));
        CHECK(reg.keys.back().protocol == (action == "modern" ? KeyProtocol::Fido2 : KeyProtocol::U2f));
    } else if (action == "replace" || action == "remove") {
        auto read = store.read(subject);
        CHECK(read.status == StoreStatus::Ready);
        const auto& reg = std::get<FidoRegistration>(std::get<Confirmed>(read.snapshot->record.data.state).factor);
        CHECK(reg.keys.size() == 2);
        if (action == "replace") {
            CHECK(std::holds_alternative<Pending>(provider.begin(0, reg.keys.front().id)));
            CHECK(store.read(subject).snapshot->objectWitness == read.snapshot->objectWitness);
            CHECK(report(provider.confirm()));
        } else {
            CHECK(provider.remove(*read.snapshot, reg.keys.back().id) == StoreStatus::Updated);
        }
    } else if (action == "cancel") {
        std::thread interrupt([&] {
            std::this_thread::sleep_for(900ms);
            CHECK(std::holds_alternative<Cancelled>(provider.cancel()));
        });
        auto result = provider.verify();
        interrupt.join();
        CHECK(!report(result) && result.reason == FidoReason::Cancelled);
    } else {
        auto result = provider.verify();
        CHECK(report(result) == (action == "verify"));
        if (action == "deny") CHECK(result.reason == FidoReason::UnknownKey);
        else if (action == "refuse") CHECK(result.reason == FidoReason::Refused);
        else if (action == "timeout") CHECK(result.reason == FidoReason::Timeout);
        else if (action == "unplug") CHECK(result.reason == FidoReason::Disconnected ||
                                            result.reason == FidoReason::Transport);
        else CHECK(action == "verify");
    }
    std::printf("PASS %s %ld ms\n", action.c_str(),
        std::chrono::duration_cast<std::chrono::milliseconds>(MfaFido::Clock::now() - start).count());
}
