#include "UnlockGrace.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {

UnlockGraceStore experimentalUnlockGraceStore() {
    auto paths = UnlockGraceStorePaths::production();
    paths.directory = fic::core::FicProductPaths::production().runtimeDir / "mfa-v2-unlock-grace";
    return UnlockGraceStore(std::move(paths));
}

UnlockGraceFacts unlockGraceFacts(const UnlockGraceStore& store,
                                  const UnlockSessionIdentity& identity,
                                  const MfaActivationState& applied) {
    UnlockGraceFacts facts;
    facts.mfaEnabled = facts.existingSessionUnlock = facts.sessionBound = true;
    facts.gracePeriodMinutes = applied.graceMinutes;
    facts.activationGeneration = applied.generation;
    const auto trust = store.read(identity,applied.generation);
    facts.trustStatus = trust.status;
    if (trust.record) {
        facts.trustGeneration = trust.record->activationGeneration;
        facts.lastFullMfaNanoseconds = trust.record->lastFullMfaNanoseconds;
    }
    std::string error;
    facts.nowNanoseconds = boottimeNanoseconds(error);
    return facts;
}

bool recordFullUnlock(const UnlockGraceRecord& record) {
    if (record.lastFullMfaNanoseconds == 0) return false;
    const auto store = experimentalUnlockGraceStore();
    const auto& directory = store.paths().directory;
    std::string error;
    const int parent = fic::core::openRootControlledDirectory(directory.parent_path(),error);
    if (parent < 0) return false;
    const auto name = directory.filename();
    const bool created = ::mkdirat(parent,name.c_str(),0700) == 0;
    const bool available = created || errno == EEXIST;
    const int fd = created ? ::openat(parent,name.c_str(),O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    ::close(parent);
    if (!available) return false;
    if (created) {
        if (fd < 0) return false;
        // GDM changes the worker group before setcred and open_session.
        // Set the metadata only on the directory created by this call.
        const bool secured = ::fchown(fd,0,0) == 0 && ::fchmod(fd,0700) == 0;
        ::close(fd);
        if (!secured) return false;
    }
    return store.write(record).status == UnlockGraceWriteStatus::Written;
}

} // namespace fic::identity::pam::mfa_v2
