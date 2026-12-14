#pragma once

#include "modules/identity_access/pam/MfaSubjectStore.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/ContentDigest.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace fic::identity::pam::mfa_v2;
namespace fs = std::filesystem;
using S = StoreStatus;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #expr); \
    std::exit(1); } } while (false)

// Only linked into isolated test executables. Count regular file syncs separately from
// revalidation of directory entries.
static int failPrepare, failWrite, failSync, failRename;
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" int __real_mkstemp(char*);
extern "C" int __real_fsync(int);
extern "C" int __real_rename(const char*, const char*);
extern "C" int __wrap_mkstemp(char* path) {
    if (failPrepare && !--failPrepare) { errno = ENOSPC; return -1; }
    return __real_mkstemp(path);
}
extern "C" ssize_t __wrap_write(int fd, const void* data, size_t size) {
    if (failWrite && !--failWrite) { errno = ENOSPC; return -1; }
    return __real_write(fd, data, size);
}
extern "C" int __wrap_fsync(int fd) {
    struct stat st{};
    if (failSync && !fstat(fd, &st) && S_ISREG(st.st_mode) && !--failSync) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
extern "C" int __wrap_rename(const char* from, const char* to) {
    if (failRename && !--failRename) { errno = EIO; return -1; }
    return __real_rename(from, to);
}

namespace {
const Subject alice{1000, "alice"}, bob{1001, "bob"};
const auto hotp = *MfaProfile::validate(Mechanism::Hotp, HotpProfile{});
const auto fido = *MfaProfile::validate(Mechanism::Fido, FidoProfile{});
constexpr ProfileChangeFacts released{Desired::Disable, Lifecycle::Released, Journal::Usable,
                                      Owner::Absent, Owner::Absent};
SubjectData grant(unsigned left = 3) {
    return {Grant{17, {}, 9, 1700000000, 1700000600, left, std::string(32, 'v'), {1}}, {1, 2}};
}

void put(const fs::path& path, const std::string& contents) {
    std::ofstream stream(path);
    stream << contents;
    stream.close();
    CHECK(stream && chmod(path.c_str(), 0600) == 0);
}
std::string get(const fs::path& path) {
    std::ifstream stream(path);
    CHECK(stream);
    return {std::istreambuf_iterator<char>(stream), {}};
}

struct Fixture {
    fs::path dir;
    StorePaths paths;
    MfaSubjectStore store;
    fs::path file, proof, lock;

    static fs::path directory() {
        char path[] = "/root/fic-store-XXXXXX";
        CHECK(mkdtemp(path));
        return path;
    }
    Fixture() : dir(directory()), paths{dir/"data", dir/"proof", dir/"run", dir/"passwd"},
                store(paths, {}), file(paths.records/"1000"), proof(paths.receipts/"1000"),
                lock(paths.runtime/"store.lock") {
        for (auto path : {paths.records, paths.receipts, paths.runtime}) CHECK(!mkdir(path.c_str(), 0700));
        put(lock, "");
        put(paths.passwd, "alice:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n");
    }
    ~Fixture() { fs::remove_all(dir); }
    void substitute(const fs::path& target) {
        put(dir/"new", "foreign");
        fs::rename(dir/"new", target);
    }
    Snapshot read(const Subject& subject = alice) {
        auto result = store.read(subject);
        CHECK(result.status == S::Ready && result.snapshot);
        return *result.snapshot;
    }
    void checkGrant(unsigned left) {
        auto snapshot = read();
        auto& g = std::get<Grant>(snapshot.record.data.state);
        CHECK(g.remaining == left && g.expires == 1700000600);
    }
};

} // namespace
