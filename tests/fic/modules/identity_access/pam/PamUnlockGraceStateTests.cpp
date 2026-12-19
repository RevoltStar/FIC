// Runtime Grace state: exact body format, secure store semantics and the
// timestamp/generation rules a trusted caller may rely on.
//
// These are unit/contract tests of an internal component. A stored record is
// NOT proof of MFA (see PamUnlockGraceState.h); nothing here authenticates.
#include "modules/identity_access/pam/PamUnlockGraceState.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"

#include <fic/core/runtime/FicPathDefaults.h>

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace fic::identity::pam;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::string systemBootId() {
    std::string bootId;
    std::string error;
    require(readSystemBootId(bootId, error), "system boot id: " + error);
    return bootId;
}

UnlockSessionIdentity identity(uid_t uid, const std::string& sessionId,
                               std::uint64_t incarnation) {
    UnlockSessionIdentity value;
    value.bootId = systemBootId();
    value.uid = uid;
    value.sessionId = sessionId;
    value.sessionIncarnation = incarnation;
    return value;
}

UnlockGraceRecord record(const UnlockSessionIdentity& session,
                         std::uint64_t generation, std::uint64_t timestamp) {
    UnlockGraceRecord value;
    value.session = session;
    value.activationGeneration = generation;
    value.lastFullMfaNanoseconds = timestamp;
    return value;
}

// Disposable /tmp fixture: same proof chain (parent metadata, single link,
// exact mode, bounded size) under this test user's ownership. The ancestor
// proof from / is deliberately disabled: only production paths use it.
UnlockGraceStorePaths fixturePaths(const std::filesystem::path& directory) {
    UnlockGraceStorePaths paths;
    paths.directory = directory;
    paths.expectation.owner = ::geteuid();
    paths.expectation.group = ::getegid();
    paths.expectation.exactMode = 0600;
    paths.expectation.forbiddenMode = 0022;
    paths.expectation.maxSize = unlockGraceStateMaxBytes;
    paths.expectation.requireSingleLink = true;
    paths.expectation.parentOwner = ::geteuid();
    paths.expectation.parentGroup = ::getegid();
    paths.expectation.exactParentMode = 0700;
    paths.enforceRootControlledPath = false;
    return paths;
}

void writeRaw(const std::filesystem::path& path, const std::string& body) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << body;
    stream.close();
    require(::chmod(path.c_str(), 0600) == 0, "fixture chmod failed");
}

std::string readRaw(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream),
                       std::istreambuf_iterator<char>());
}

void expectParseRejected(const std::string& body, const std::string& label) {
    UnlockGraceRecord parsed;
    std::string error;
    require(!parseUnlockGraceRecord(body, parsed, error),
            label + ": parser accepted an untrusted body");
    require(!error.empty(), label + ": parser reported no diagnostic");
}

} // namespace

namespace {

void testSerializationRoundTrip() {
    const auto session = identity(1000, "5", 123456789);
    const auto written = record(session, 42, 9876543210123ULL);
    const std::string body = serializeUnlockGraceRecord(written);
    UnlockGraceRecord parsed;
    std::string error;
    require(parseUnlockGraceRecord(body, parsed, error), error);
    require(parsed.session.bootId == written.session.bootId &&
                parsed.session.uid == written.session.uid &&
                parsed.session.sessionId == written.session.sessionId &&
                parsed.session.sessionIncarnation ==
                    written.session.sessionIncarnation &&
                parsed.activationGeneration == written.activationGeneration &&
                parsed.lastFullMfaNanoseconds ==
                    written.lastFullMfaNanoseconds,
            "serialization round trip changed the record");
    // A generation of 0 is a legal generation (initial activation), a
    // timestamp of 0 is not a timestamp.
    const auto initial = record(session, 0, 1);
    require(parseUnlockGraceRecord(serializeUnlockGraceRecord(initial), parsed,
                                   error),
            error);
    require(parsed.activationGeneration == 0,
            "initial activation generation was rejected");
}

void testParserRejectsUntrustedBodies() {
    const auto session = identity(1000, "5", 99);
    const std::string good =
        serializeUnlockGraceRecord(record(session, 1, 500));
    UnlockGraceRecord parsed;
    std::string error;
    require(parseUnlockGraceRecord(good, parsed, error), error);

    expectParseRejected("", "empty body");
    expectParseRejected("schema=1\n", "single field");
    expectParseRejected(good.substr(0, good.size() - 1), "no trailing newline");
    expectParseRejected("schema=2\n" + good.substr(good.find('\n') + 1),
                        "unsupported schema");
    expectParseRejected(good + "extra=1\n", "unknown field");
    expectParseRejected(good + "schema=1\n", "repeated field");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=1000\nsid=5\nincarnation=99\ngeneration=1\n",
                        "missing field");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=0\nsid=5\nincarnation=99\ngeneration=1\n"
                            "full=500\n",
                        "root uid");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=01000\nsid=5\nincarnation=99\ngeneration=1\n"
                            "full=500\n",
                        "padded uid");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=4294967296\nsid=5\nincarnation=99\n"
                            "generation=1\nfull=500\n",
                        "uid beyond the uid_t range");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=1000\nsid=5\nincarnation=0\ngeneration=1\n"
                            "full=500\n",
                        "zero incarnation");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=1000\nsid=5\nincarnation=99\ngeneration=1\n"
                            "full=0\n",
                        "zero full MFA timestamp");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=1000\nsid=bad/sid\nincarnation=99\n"
                            "generation=1\nfull=500\n",
                        "session id injection");
    expectParseRejected("schema=1\nboot=not-a-boot-id\nuid=1000\nsid=5\n"
                        "incarnation=99\ngeneration=1\nfull=500\n",
                        "malformed boot id");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=1000\nsid=5\nincarnation=99\ngeneration=1\n"
                            "full=99999999999999999999\n",
                        "timestamp overflow");
    expectParseRejected("schema=1\nboot=" + session.bootId +
                            "\nuid=1000\nsid=5\nincarnation=99\ngeneration=-1\n"
                            "full=500\n",
                        "negative generation");
    expectParseRejected("schema=1\r\nboot=" + session.bootId +
                            "\r\nuid=1000\r\nsid=5\r\nincarnation=99\r\n"
                            "generation=1\r\nfull=500\r\n",
                        "CRLF body");
    expectParseRejected("schema=1\n\nboot=" + session.bootId +
                            "\nuid=1000\nsid=5\nincarnation=99\ngeneration=1\n"
                            "full=500\n",
                        "empty line");
    std::string oversized = good;
    while (oversized.size() <= unlockGraceStateMaxBytes)
        oversized += "x";
    expectParseRejected(oversized, "oversized body");
    std::string tooManyFields = good;
    for (int index = 0; index < 4; ++index) tooManyFields += "schema=1\n";
    expectParseRejected(tooManyFields, "too many fields");
}

} // namespace


namespace {

void testStoreRoundTripAndMetadata(const std::filesystem::path& root) {
    const auto directory = root / "round-trip";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "3", 777);
    const auto written = record(session, 7, 111222333444ULL);
    const auto result = store.write(written);
    require(result.status == UnlockGraceWriteStatus::Written, result.detail);
    std::string pathError;
    const auto path = store.pathFor(session, pathError);
    require(!path.empty(), pathError);
    require(path.filename() == "1000-3", "store path layout changed");
    struct stat info {};
    require(::lstat(path.c_str(), &info) == 0, "state file is missing");
    require(S_ISREG(info.st_mode) && info.st_nlink == 1,
            "state file must be a single-link regular file");
    require((info.st_mode & 07777) == 0600, "state file mode must be 0600");
    require(info.st_uid == ::geteuid() && info.st_gid == ::getegid(),
            "state file ownership changed");
    require(readRaw(path) == serializeUnlockGraceRecord(written),
            "state body is not the exact serialization");

    const auto read = store.read(session, 7);
    require(read.status == UnlockGraceReadStatus::Valid, read.detail);
    require(read.record.has_value() &&
                read.record->lastFullMfaNanoseconds == 111222333444ULL,
            "read did not return the stored record");
}

void testReadClassifications(const std::filesystem::path& root) {
    const auto directory = root / "classify";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "4", 55);
    std::string error;
    const auto path = store.pathFor(session, error);
    require(!path.empty(), error);

    require(store.read(session, 1).status == UnlockGraceReadStatus::Absent,
            "missing state must be Absent");
    require(store.read(identity(1000, "4", 56), 1).status ==
                UnlockGraceReadStatus::Absent,
            "an absent state of another incarnation must still be Absent");

    writeRaw(path, "not a grace body\n");
    require(store.read(session, 1).status == UnlockGraceReadStatus::Corrupt,
            "garbage body must be Corrupt");

    writeRaw(path, serializeUnlockGraceRecord(record(session, 1, 10)));
    require(store.read(session, 1).status == UnlockGraceReadStatus::Valid,
            "valid body was not accepted");

    // Identity mismatches. The path is derived from (uid, session id), so a
    // foreign identity is proven through the BODY of a tampered/foreign object;
    // a foreign *expected* identity simply has no object (Absent).
    auto foreign = identity(1001, "4", 55);
    writeRaw(path, serializeUnlockGraceRecord(record(foreign, 1, 10)));
    require(store.read(session, 1).status == UnlockGraceReadStatus::Mismatch,
            "uid mismatch must be Mismatch");
    foreign = identity(1000, "3", 55);
    writeRaw(path, serializeUnlockGraceRecord(record(foreign, 1, 10)));
    require(store.read(session, 1).status == UnlockGraceReadStatus::Mismatch,
            "session mismatch must be Mismatch");
    foreign = identity(1000, "4", 56);
    writeRaw(path, serializeUnlockGraceRecord(record(foreign, 1, 10)));
    require(store.read(session, 1).status == UnlockGraceReadStatus::Mismatch,
            "incarnation mismatch must be Mismatch");
    foreign = session;
    foreign.bootId = "00000000-0000-0000-0000-000000000000";
    writeRaw(path, serializeUnlockGraceRecord(record(foreign, 1, 10)));
    require(store.read(session, 1).status == UnlockGraceReadStatus::Mismatch,
            "boot id mismatch must be Mismatch");
    // A foreign expected identity has no state of its own.
    writeRaw(path, serializeUnlockGraceRecord(record(session, 1, 10)));
    auto changed = session;
    changed.uid = 1001;
    require(store.read(changed, 1).status == UnlockGraceReadStatus::Absent,
            "another user must not inherit this state");
    require(store.read(session, 2).status == UnlockGraceReadStatus::Mismatch,
            "activation generation mismatch must be Mismatch");

    // An invalid expected identity can never read trust.
    auto invalid = session;
    invalid.sessionId = "bad/sid";
    require(store.read(invalid, 1).status == UnlockGraceReadStatus::Unreadable,
            "an invalid identity must not read trust");
    require(store.read(identity(0, "4", 55), 1).status ==
                UnlockGraceReadStatus::Unreadable,
            "a root identity must not read trust");

    // An untrusted object (a symlink) is Unreadable, never Absent.
    std::filesystem::remove(path);
    require(::symlink("/etc/hostname", path.c_str()) == 0, "symlink fixture");
    require(store.read(session, 1).status == UnlockGraceReadStatus::Unreadable,
            "a symlinked state must be Unreadable");
    std::filesystem::remove(path);

    // An oversized object is rejected by the bounded secure read.
    writeRaw(path, serializeUnlockGraceRecord(record(session, 1, 10)) +
                       std::string(unlockGraceStateMaxBytes, 'x'));
    {
        const auto oversized = store.read(session, 1);
        require(oversized.status != UnlockGraceReadStatus::Valid,
                "an oversized state must never be Valid");
        require(oversized.status == UnlockGraceReadStatus::Unreadable,
                "an oversized state must be Unreadable");
    }
    std::filesystem::remove(path);

    // Wrong metadata: readable body, widened mode.
    writeRaw(path, serializeUnlockGraceRecord(record(session, 1, 10)));
    ::chmod(path.c_str(), 0644);
    require(store.read(session, 1).status == UnlockGraceReadStatus::Unreadable,
            "a group/other readable state must be Unreadable");

    // A hard-linked state is not a private state (no aliasing).
    ::chmod(path.c_str(), 0600);
    const auto alias = directory / "alias";
    require(::link(path.c_str(), alias.c_str()) == 0, "hard link fixture");
    require(store.read(session, 1).status == UnlockGraceReadStatus::Unreadable,
            "a multi-link state must be Unreadable");
    std::filesystem::remove(alias);
}

void testMissingStoreDirectory(const std::filesystem::path& root) {
    // A store directory that never existed reports absence, not a failure, and
    // is never created implicitly by a read.
    const auto directory = root / "never-created";
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "5", 66);
    const auto read = store.read(session, 1);
    require(read.status == UnlockGraceReadStatus::Absent,
            "a missing store directory must read as Absent: " + read.detail);
    require(!std::filesystem::exists(directory),
            "a read created the store directory");
    const auto written = store.write(record(session, 1, 10));
    require(written.status == UnlockGraceWriteStatus::Failed,
            "a write into a missing store directory must fail");
    require(!std::filesystem::exists(directory),
            "a write created the store directory implicitly");
    std::string error;
    require(store.remove(session, error),
            "removing state in a missing store directory must succeed");
}

} // namespace


namespace {

void testWriteMonotonicity(const std::filesystem::path& root) {
    const auto directory = root / "monotonic";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "9", 4242);

    auto result = store.write(record(session, 3, 5000));
    require(result.status == UnlockGraceWriteStatus::Written, result.detail);
    // An older completion must never move the window backwards.
    result = store.write(record(session, 3, 4000));
    require(result.status == UnlockGraceWriteStatus::RefusedStale, result.detail);
    require(store.read(session, 3).record->lastFullMfaNanoseconds == 5000,
            "a stale completion rewrote the timestamp");
    // Equal timestamps do not extend trust either.
    result = store.write(record(session, 3, 5000));
    require(result.status == UnlockGraceWriteStatus::RefusedStale, result.detail);
    // A newer completion wins.
    result = store.write(record(session, 3, 6000));
    require(result.status == UnlockGraceWriteStatus::Written, result.detail);
    require(store.read(session, 3).record->lastFullMfaNanoseconds == 6000,
            "a newer completion was not stored");

    // A completion from an older activation generation must not overwrite a
    // newer generation, even with a later timestamp.
    result = store.write(record(session, 5, 9000));
    require(result.status == UnlockGraceWriteStatus::Written, result.detail);
    result = store.write(record(session, 4, 10000));
    require(result.status == UnlockGraceWriteStatus::RefusedStale, result.detail);
    require(store.read(session, 5).status == UnlockGraceReadStatus::Valid,
            "a stale generation overwrote the current generation");
    require(store.read(session, 4).status == UnlockGraceReadStatus::Mismatch,
            "the stale generation became readable");
    // A newer generation starts a fresh window even with an earlier timestamp.
    result = store.write(record(session, 6, 1000));
    require(result.status == UnlockGraceWriteStatus::Written, result.detail);
    require(store.read(session, 6).record->lastFullMfaNanoseconds == 1000,
            "a new activation generation did not start a fresh record");
    require(store.read(session, 5).status == UnlockGraceReadStatus::Mismatch,
            "the previous activation generation still reads trust");

    // A foreign body (tampered identity in this path) is replaced instead of
    // being compared: monotonicity is only defined inside one identity.
    std::string error;
    const auto path = store.pathFor(session, error);
    require(!path.empty(), error);
    writeRaw(path, serializeUnlockGraceRecord(
                       record(identity(1001, "9", 4242), 99, 999999)));
    result = store.write(record(session, 3, 1));
    require(result.status == UnlockGraceWriteStatus::Written, result.detail);
    require(store.read(session, 3).record->lastFullMfaNanoseconds == 1,
            "a foreign body blocked the rewrite of this session");
}


void testWriteRejectionsAndFailures(const std::filesystem::path& root) {
    const auto directory = root / "reject";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "11", 7);

    require(store.write(record(session, 1, 0)).status ==
                UnlockGraceWriteStatus::Rejected,
            "a zero full MFA timestamp was accepted");
    auto rootSession = session;
    rootSession.uid = 0;
    require(store.write(record(rootSession, 1, 10)).status ==
                UnlockGraceWriteStatus::Rejected,
            "a root identity was accepted");
    auto badSession = session;
    badSession.sessionId = "../escape";
    require(store.write(record(badSession, 1, 10)).status ==
                UnlockGraceWriteStatus::Rejected,
            "a path-like session id was accepted");
    std::string error;
    require(store.pathFor(badSession, error).empty() && !error.empty(),
            "an invalid identity produced a store path");
    require(store.read(session, 1).status == UnlockGraceReadStatus::Absent,
            "a rejected write created state");

    // A symlinked target is never replaced.
    const auto path = store.pathFor(session, error);
    require(::symlink("/etc/hostname", path.c_str()) == 0, "symlink fixture");
    require(store.write(record(session, 1, 10)).status ==
                UnlockGraceWriteStatus::Failed,
            "the store replaced a symlink");
    std::filesystem::remove(path);

    // A target that is a directory is a real file-operation failure: rename(2)
    // cannot replace a directory. This is independent of the privileges of the
    // test process (root cannot rename over a directory either).
    const auto pathAgain = store.pathFor(session, error);
    std::filesystem::create_directory(pathAgain);
    const auto blocked = store.write(record(session, 1, 10));
    require(blocked.status == UnlockGraceWriteStatus::Failed,
            "a write over a directory reported success");
    std::filesystem::remove(pathAgain);
    require(store.read(session, 1).status == UnlockGraceReadStatus::Absent,
            "a failed write created state");
}

// The store directory contract is proved before a lock file is created and
// before a record is published: metadata mismatches are refused for every
// process, including root (they are our own checks, not DAC).
void testRootWriterWithUserGroup(const std::filesystem::path& root) {
    if(::geteuid()!=0) { std::cout<<"SKIP root writer effective-group fixture\n";return; }
    const auto directory=root/"root-user-group";
    std::filesystem::create_directory(directory);::chmod(directory.c_str(),0700);
    const auto paths=fixturePaths(directory);
    const pid_t child=::fork();require(child>=0,"group fixture fork");
    if(child==0) {
        if(::setgid(12345)!=0)::_exit(2);
        UnlockGraceStore store(paths);
        const auto written=store.write(record(identity(1000,"gid-fixture",123),1,10));
        ::_exit(written.status==UnlockGraceWriteStatus::Written?0:3);
    }
    int status=0;require(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,
                         "root DM writer failed after changing effective group");
    struct stat info{};require(::stat((directory/"lock").c_str(),&info)==0&&info.st_uid==0&&
        info.st_gid==0&&(info.st_mode&07777)==0600,"new lock inherited root DM target group");
}

void testDirectoryMetadataContract(const std::filesystem::path& root) {
    const auto directory = root / "dir-metadata";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0755);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "21", 3);
    std::string error;
    const auto path = store.pathFor(session, error);
    require(!path.empty(), error);

    const auto written = store.write(record(session, 1, 10));
    require(written.status == UnlockGraceWriteStatus::Failed,
            "a write into a 0755 store reported success: " + written.detail);
    require(store.read(session, 1).status == UnlockGraceReadStatus::Unreadable,
            "a 0755 store did not read as Unreadable");
    require(!std::filesystem::exists(path),
            "an untrusted directory gained grace state");
    require(!std::filesystem::exists(directory / "lock"),
            "an untrusted directory gained a lock file");

    // A correct directory accepts the same write, and the record is readable
    // with the same expectations immediately afterwards.
    ::chmod(directory.c_str(), 0700);
    require(store.write(record(session, 1, 10)).status ==
                UnlockGraceWriteStatus::Written,
            "a correct directory rejected the write");
    const auto read = store.read(session, 1);
    require(read.status == UnlockGraceReadStatus::Valid, read.detail);

    // A lock file with untrusted metadata blocks mutations (the lock is part of
    // the store contract) but never the lock-free read path.
    const auto lockPath = directory / "lock";
    writeRaw(lockPath, "x");
    ::chmod(lockPath.c_str(), 0644);
    require(store.write(record(session, 1, 12)).status ==
                UnlockGraceWriteStatus::Failed,
            "a mutation accepted an untrusted lock file");
    require(store.read(session, 1).status == UnlockGraceReadStatus::Valid,
            "an untrusted lock file blocked the lock-free read");
    std::filesystem::remove(lockPath);

    // Foreign directory group: only reproducible with privileges that can change
    // a group. The check itself is unconditional in the store.
    if (::geteuid() == 0) {
        require(::chown(directory.c_str(), static_cast<uid_t>(-1), 12345) == 0,
                "chgrp fixture");
        const auto denied = store.write(record(session, 1, 11));
        const auto foreignRead = store.read(session, 1);
        require(::chown(directory.c_str(), static_cast<uid_t>(-1),
                        ::getegid()) == 0,
                "chgrp restore");
        require(denied.status == UnlockGraceWriteStatus::Failed,
                "a write into a foreign-group store reported success");
        require(foreignRead.status == UnlockGraceReadStatus::Unreadable,
                "a foreign-group store did not read as Unreadable");
    } else {
        std::cout << "SKIP directory group mismatch (needs chgrp privileges)\n";
    }
}

void testRemoveSemantics(const std::filesystem::path& root) {
    const auto directory = root / "remove";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "12", 8);
    std::string error;
    require(store.remove(session, error),
            "removing absent state failed: " + error);
    require(store.write(record(session, 1, 10)).status ==
                UnlockGraceWriteStatus::Written,
            "remove fixture write failed");
    require(store.remove(session, error), "remove failed: " + error);
    require(store.read(session, 1).status == UnlockGraceReadStatus::Absent,
            "remove left the state behind");
    // A foreign incarnation is not deleted by this session's cleanup.
    const auto path = store.pathFor(session, error);
    writeRaw(path,
             serializeUnlockGraceRecord(record(identity(1000, "12", 9), 1, 10)));
    require(!store.remove(session, error) && !error.empty(),
            "remove deleted a foreign incarnation");
    require(std::filesystem::exists(path), "a foreign state was deleted");
    // An unprovable body is not deleted either.
    writeRaw(path, "garbage\n");
    require(!store.remove(session, error),
            "remove deleted an unprovable body");
}

void testSameUidSessionIsolation(const std::filesystem::path& root) {
    const auto directory = root / "same-uid";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto first = identity(1000, "20", 50);
    const auto second = identity(1000, "21", 70);
    const auto reusedSid = identity(1000, "20", 90);
    constexpr std::uint64_t generation = 7;
    constexpr std::uint64_t secondNs = 1'000'000'000;
    auto decide = [&](const UnlockSessionIdentity& session, unsigned nowSeconds) {
        const auto trust = store.read(session, generation);
        UnlockGraceFacts facts;
        facts.mfaEnabled = facts.existingSessionUnlock = facts.sessionBound = true;
        facts.gracePeriodMinutes = 1;
        facts.activationGeneration = generation;
        facts.trustStatus = trust.status;
        facts.nowNanoseconds = nowSeconds * secondNs;
        if (trust.record) {
            facts.trustGeneration = trust.record->activationGeneration;
            facts.lastFullMfaNanoseconds = trust.record->lastFullMfaNanoseconds;
        }
        return decideUnlockAuthentication(facts).mode;
    };
    require(store.write(record(first, generation, 20 * secondNs)).status ==
                UnlockGraceWriteStatus::Written &&
            store.write(record(second, generation, 30 * secondNs)).status ==
                UnlockGraceWriteStatus::Written,
            "same-UID sessions could not establish independent trust");
    require(decide(first, 85) == UnlockAuthenticationMode::FullMfa &&
            decide(second, 85) == UnlockAuthenticationMode::PasswordOnly &&
            decide(reusedSid, 85) == UnlockAuthenticationMode::FullMfa,
            "PASSWORD did not use the exact session and incarnation");
    require(store.write(record(first, generation, 85 * secondNs)).status ==
                UnlockGraceWriteStatus::Written,
            "first session did not refresh its own trust");
    const auto secondTrust = store.read(second, generation);
    require(decide(first, 91) == UnlockAuthenticationMode::PasswordOnly &&
            decide(second, 91) == UnlockAuthenticationMode::FullMfa && secondTrust.record &&
            secondTrust.record->lastFullMfaNanoseconds == 30 * secondNs,
            "refreshing the first session extended the second session");

    std::string error;
    require(store.remove(second, error) &&
            decide(first, 92) == UnlockAuthenticationMode::PasswordOnly &&
            store.read(second, generation).status == UnlockGraceReadStatus::Absent,
            "logout removed the other session's live trust");
    require(store.remove(first, error) &&
            decide(reusedSid, 92) == UnlockAuthenticationMode::FullMfa,
            "a newly created incarnation inherited trust after logout");
    require(store.write(record(reusedSid, generation, 93 * secondNs)).status ==
                UnlockGraceWriteStatus::Written &&
            !store.remove(first, error) &&
            decide(reusedSid, 94) == UnlockAuthenticationMode::PasswordOnly,
            "late cleanup of the old incarnation removed the new session's trust");
}

void testConcurrentCompletionOrdering(const std::filesystem::path& root) {
    const auto directory = root / "concurrent";
    std::filesystem::create_directory(directory);
    ::chmod(directory.c_str(), 0700);
    UnlockGraceStore store(fixturePaths(directory));
    const auto session = identity(1000, "13", 9);
    require(store.write(record(session, 2, 100)).status ==
                UnlockGraceWriteStatus::Written,
            "concurrency fixture write failed");
    // Parallel completions publish older timestamps in a random order: the
    // stored timestamp must converge on the newest one and never move back.
    std::vector<std::thread> threads;
    std::atomic<int> written{0};
    for (int index = 0; index < 8; ++index) {
        threads.emplace_back([&store, session, index, &written]() {
            const auto result = store.write(record(
                session, 2, 200 + static_cast<std::uint64_t>(index)));
            if (result.status == UnlockGraceWriteStatus::Written) ++written;
        });
    }
    for (auto& thread : threads) thread.join();
    const auto read = store.read(session, 2);
    require(read.status == UnlockGraceReadStatus::Valid, read.detail);
    require(read.record->lastFullMfaNanoseconds == 207,
            "concurrent completions did not converge on the newest timestamp");
    require(written.load() >= 1, "no concurrent completion was stored");
}

} // namespace


namespace {

// The production store is a fixed root-private location; it is never created
// or probed by the library code and the metadata contract is explicit.
void testProductionPaths() {
    const auto paths = UnlockGraceStorePaths::production();
    require(paths.directory ==
                std::filesystem::path(fic::core::path_defaults::MFA_GRACE_RUNTIME_DIR),
            "production grace store path changed");
    require(paths.directory.filename() == "fic-mfa-grace" &&
                paths.directory.parent_path() == "/run",
            "production grace store must live directly under /run");
    require(paths.expectation.owner.value_or(1) == 0 &&
                paths.expectation.group.value_or(1) == 0,
            "production grace state must be root-owned");
    require(paths.expectation.exactMode == 0600 &&
                paths.expectation.forbiddenMode == 0022,
            "production grace state must be a private 0600 file");
    require(paths.expectation.requireSingleLink,
            "production grace state must be single-linked");
    require(paths.expectation.maxSize == unlockGraceStateMaxBytes,
            "production grace state bound changed");
    require(paths.expectation.parentOwner.value_or(1) == 0 &&
                paths.expectation.exactParentMode == 0700,
            "production grace state directory must be root-private 0700");
    require(paths.enforceRootControlledPath,
            "production grace store must prove its physical path");
}

} // namespace

int main() {
    char pattern[] = "/tmp/fic-unlock-grace-state-XXXXXX";
    const char* created = ::mkdtemp(pattern);
    require(created != nullptr, "mkdtemp failed");
    const std::filesystem::path root(created);
    try {
        testSerializationRoundTrip();
        testParserRejectsUntrustedBodies();
        testProductionPaths();
        testStoreRoundTripAndMetadata(root);
        testReadClassifications(root);
        testMissingStoreDirectory(root);
        testWriteMonotonicity(root);
        testWriteRejectionsAndFailures(root);
        testDirectoryMetadataContract(root);
        testRootWriterWithUserGroup(root);
        testRemoveSemantics(root);
        testSameUidSessionIsolation(root);
        testConcurrentCompletionOrdering(root);
    } catch (const std::exception& failure) {
        std::cerr << "PamUnlockGraceStateTests failed: " << failure.what()
                  << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
    std::filesystem::remove_all(root);
    std::cout << "PamUnlockGraceStateTests passed\n";
    return 0;
}
