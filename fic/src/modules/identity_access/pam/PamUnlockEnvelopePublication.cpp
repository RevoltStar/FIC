#include "modules/identity_access/pam/PamConfigFileTransaction.h"
#include "modules/identity_access/pam/PamTrustedFile.h"
#include "modules/identity_access/pam/PamUnlockEnvelopePublication.h"
#include "modules/identity_access/pam/PamUnlockEnvelopeRenderer.h"
#include "modules/identity_access/pam/PamUnlockEnvelopes.h"
#include <unistd.h>
#include <vector>

namespace fic::identity::pam {
namespace {
using Read = ::fic::core::SecureStateReadResult;
using Status = ::fic::core::SecureStateReadStatus;
Read read(const std::filesystem::path &path, const MfaAuthGraphOptions &options,
          std::string &error) {
    if (options.enforceRootOwnership)
        return readTrustedPamFile(path, 0644, mfaAuthGraphFileMaxBytes, error);
    ::fic::core::SecureStateFileExpectation expectation;
    expectation.owner = ::geteuid();
    expectation.group = ::getegid();
    expectation.parentOwner = ::geteuid();
    expectation.exactMode = 0644;
    expectation.forbiddenMode = 0022;
    expectation.requireSingleLink = true;
    return ::fic::core::readSecureFileBounded(path, expectation, mfaAuthGraphFileMaxBytes);
}
struct Change {
    std::filesystem::path path;
    std::string before, after;
    bool create = false, remove = false, absenceBarrier = false;
    bool durabilityBarrier = false;
};

bool proveReleasedPrivate(const UnlockEnvelopeRoute &route, const MfaAuthGraphPaths &paths,
                          const MfaAuthGraphOptions &options, std::vector<Change> &changes,
                          std::string &error) {
    if(route.rootDm)return true;
    for (const auto &entry : std::vector<std::pair<std::filesystem::path, std::string>>{
             {paths.unlockEnvelopes / route.service, unlockFullEnvelopeBody},
             {paths.unlockPasswordEnvelopes / route.service, unlockPasswordEnvelopeBody}}) {
        const auto body = read(entry.first, options, error);
        if (body.status != Status::Missing) {
            error = "private unlock state without recovery witness is unproven: " + entry.first.string();
            return false;
        }
        changes.push_back({entry.first, {}, {}, false, false, true});
    }
    return true;
}

// A plan admits the complete bounded domain before the first physical write.
// Release allows only own generated bodies or proven absence after a partial
// release. No package payload can overwrite these policy-owned files.
bool plan(std::uint64_t id, const MfaAuthGraphPaths &paths, bool releasing,
          const MfaAuthGraphOptions &options, std::vector<Change> &changes, std::string &error) {
    if (!id) {
        error = "missing System mutation owner";
        return false;
    }
    for (const auto &route : unlockEnvelopeRoutes()) {
        const auto outer = paths.pamServices / route.service;
        const auto local = read(outer, options, error);
        if (releasing && local.status == Status::Missing) {
            // Retry after unlink-but-no-fsync must prove durable absence before
            // the System owner can be resolved, even when no witness remains.
            if (!proveReleasedPrivate(route, paths, options, changes, error))
                return false;
            changes.push_back({outer, {}, {}, false, false, true});
            continue;
        }
        bool fromVendor = false;
        const auto current =
            local.status == Status::Missing
                ? readMfaUnlockService(paths, route.service, fromVendor, error, options)
                : local;
        if (current.status == Status::Missing) {
            if(!proveReleasedPrivate(route,paths,options,changes,error))return false;
            continue;
        }
        if (current.status != Status::Proven) {
            error = "untrusted unlock service: " + outer.string();
            return false;
        }
        std::uint64_t owner = 0;
        std::string original;
        bool created = false;
        if (!inspectOwnedUnlockOuterEnvelope(route, current.content, paths.pamServices, owner,
                                             original, error, &created))
            return false;
        if (owner && owner != id) {
            error = "unlock envelope belongs to another System mutation";
            return false;
        }
        if (releasing && !owner) {
            if (!proveReleasedPrivate(route, paths, options, changes, error))
                return false;
            continue;
        }
        if (!owner && fromVendor) {
            if (route.service != unlockEnvelopeKde) {
                error = "vendor override is only admitted for KDE";
                return false;
            }
            created = true;
        }
        bool releaseRoute = releasing;
        if (created && owner && !releasing) {
            const auto vendor = readMfaVendorUnlockService(paths, route.service, error, options);
            if (vendor.status == Status::Missing)
                releaseRoute = true; // DE removed: reconcile on reapply
            else if (vendor.status != Status::Proven || vendor.content != original) {
                error =
                    "KDE vendor source changed; release the existing override before re-enabling";
                return false;
            }
        }
        const auto rendered =
            renderOwnedUnlockOuterEnvelope(route, original, paths.pamServices, id, created);
        if (!rendered.ok || (!releaseRoute && !proveUnlockEnvelopeGraphs(
                                                  route, original, paths.pamServices, error))) {
            if (error.empty())
                error = rendered.detail;
            return false;
        }
        std::vector<Change> privateChanges;
        if(!route.rootDm)for (const auto &entry :
             std::vector<std::pair<std::filesystem::path, std::pair<std::string, std::string>>>{
                 {paths.unlockEnvelopes / route.service,
                  {unlockFullEnvelopeBody, rendered.fullBody}},
                 {paths.unlockPasswordEnvelopes / route.service,
                  {unlockPasswordEnvelopeBody, rendered.passwordBody}}}) {
            const auto body = read(entry.first, options, error);
            const bool missing=body.status==Status::Missing;
            if ((!missing && (body.status!=Status::Proven || !owner || body.content!=entry.second.second)) ||
                (missing && owner && !releaseRoute)) {
                error = "private unlock resource drift/conflict: " + entry.first.string();
                return false;
            }
            if(releaseRoute) {
                if(missing)privateChanges.push_back({entry.first, {}, {}, false, false, true});
                else privateChanges.push_back({entry.first, body.content, {}, false, true});
            } else privateChanges.push_back({entry.first, {}, entry.second.second, true});
            if(!missing&&!releaseRoute)privateChanges.back()={entry.first,body.content,entry.second.second};
        }
        // Publish the durable owner witness before private mutation. Until the
        // complete closure is verified and fingerprinted, the new helper denies
        // this transaction (there is no global multi-file atomicity promise).
        if (releaseRoute) {
            // Keep the durable witness until every generated private resource
            // is durably absent, including across restart/crash.
            changes.insert(changes.end(), privateChanges.begin(), privateChanges.end());
            changes.push_back(
                {outer, current.content, created ? std::string{} : original, false, created});
        } else {
            changes.push_back(
                {outer, fromVendor ? std::string{} : current.content, rendered.body, fromVendor});
            changes.insert(changes.end(), privateChanges.begin(), privateChanges.end());
        }
    }
    return true;
}

bool install(const std::vector<Change> &changes, std::string &error, bool &changed,
             bool releasing = false) {
    changed = false;
    struct Installed {
        PamConfigFileSnapshot snapshot;
        bool removed = false;
    };
    std::vector<Installed> installed;
    for (const auto &change : changes) {
        if (change.absenceBarrier) {
            if (!AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(change.path.string(),
                                                                           &error))
                break;
            continue;
        }
        if (!change.create && !change.remove && change.before == change.after &&
            !change.durabilityBarrier)
            continue;
        PamConfigFileSnapshot snapshot;
        if (!PamConfigFileTransaction::capture(change.path, snapshot, error) ||
            snapshot.existed == change.create || snapshot.content != change.before) {
            error = "unlock resource changed before publication: " + change.path.string();
            break;
        }
        if (change.durabilityBarrier && change.before == change.after) {
            const AtomicTargetState expected{{snapshot.device, snapshot.inode},
                                             snapshot.content,
                                             snapshot.mode,
                                             snapshot.owner,
                                             snapshot.group};
            if (!AtomicFileWriter::ensureTargetDurableIfCurrentState(change.path.string(), expected,
                                                                     &error))
                break;
            continue;
        }
        if (change.remove) {
            const AtomicTargetState expected{{snapshot.device, snapshot.inode},
                                             snapshot.content,
                                             snapshot.mode,
                                             snapshot.owner,
                                             snapshot.group};
            AtomicRemoveResult removed;
            const bool ok = AtomicFileWriter::removeIfCurrentState(change.path.string(), expected,
                                                                   &error, &removed);
            if (removed.removed) {
                installed.push_back({snapshot, true});
                changed = true;
            }
            if (!ok || !removed.removed || !removed.durabilityConfirmed) {
                if (error.empty())
                    error = "override deletion conflict or durability failure";
                break;
            }
            continue;
        }
        const bool ok = PamConfigFileTransaction::mutate(
            snapshot,
            [&](const auto &writer, std::string &reason) {
                AtomicWriteOptions options;
                options.rejectSymlink = true;
                options.fileMode = 0644;
                options.fileOwner = ::geteuid();
                options.fileGroup = ::getegid();
                return writer(change.path.string(), change.after, options, &reason);
            },
            error);
        if (snapshot.state == PamConfigFileTransactionState::MutationCommitted) {
            installed.push_back({snapshot, false});
            changed = true;
        }
        if (!ok)
            break;
    }
    if (error.empty())
        return true;
    // Release advances under the same retained owner; do not resurrect already
    // released routes when a later route conflicts. Retry can finish the rest.
    if (releasing)
        return false;
    for (auto at = installed.rbegin(); at != installed.rend(); ++at) {
        std::string rollback;
        bool ok;
        if (at->removed) {
            AtomicWriteOptions options;
            options.createIfMissing = true;
            options.exclusiveCreate = true;
            options.rejectSymlink = true;
            options.fileMode = at->snapshot.mode;
            options.fileOwner = at->snapshot.owner;
            options.fileGroup = at->snapshot.group;
            ok = AtomicFileWriter::write(at->snapshot.path.string(), at->snapshot.content, options,
                                         &rollback);
        } else if(!at->snapshot.existed) {
            // Newly created policy resource: use the same conditional durable
            // removal as release, keeping the outer witness on fsync failure.
            const auto& s=at->snapshot;
            const AtomicTargetState expected{{s.mutatedDevice,s.mutatedInode},s.mutatedContent,
                                               s.mutatedMode,s.mutatedOwner,s.mutatedGroup};
            AtomicRemoveResult removed;
            ok=AtomicFileWriter::removeIfCurrentState(s.path.string(),expected,&rollback,&removed)&&
                removed.removed&&removed.durabilityConfirmed;
        } else
            ok = PamConfigFileTransaction::rollback(at->snapshot, rollback);
        if (!ok) {
            error += "; compensation conflict/failure: " + rollback;
            // Earlier entries include the outer recovery witness. Keep it
            // whenever a later private resource could not be restored.
            break;
        }
    }
    return false;
}
} // namespace
bool preflightUnlockEnvelopePublication(std::uint64_t id, const MfaAuthGraphPaths &paths,
                                        bool &differs, std::string &error,
                                        const MfaAuthGraphOptions &options) {
    error.clear();
    differs = false;
    std::vector<Change> changes;
    if (!plan(id, paths, false, options, changes, error))
        return false;
    for (const auto &entry : changes)
        differs = differs || entry.create || entry.remove || entry.before != entry.after;
    return true;
}
bool preflightUnlockEnvelopeRelease(std::uint64_t id, const MfaAuthGraphPaths &paths,
                                    std::string &error, const MfaAuthGraphOptions &options) {
    error.clear();
    std::vector<Change> changes;
    return plan(id, paths, true, options, changes, error);
}
bool publishUnlockEnvelopes(std::uint64_t id, const MfaAuthGraphPaths &paths, std::string &error,
                            const MfaAuthGraphOptions &options) {
    error.clear();
    std::vector<Change> changes;
    bool changed = false;
    if (!plan(id, paths, false, options, changes, error) || !install(changes, error, changed))
        return false;
    return verifyPublishedUnlockEnvelopes(id, paths, error, options);
}
bool verifyPublishedUnlockEnvelopes(std::uint64_t id, const MfaAuthGraphPaths &paths,
                                    std::string &error, const MfaAuthGraphOptions &options) {
    error.clear();
    for (const auto &route : unlockEnvelopeRoutes()) {
        bool fromVendor = false;
        const auto outer = readMfaUnlockService(paths, route.service, fromVendor, error, options);
        if (outer.status == Status::Missing)
            continue;
        std::uint64_t owner = 0;
        std::string original;
        bool created = false;
        if (outer.status != Status::Proven ||
            !inspectOwnedUnlockOuterEnvelope(route, outer.content, paths.pamServices, owner,
                                             original, error, &created) ||
            owner != id || fromVendor) {
            error = "published unlock envelope ownership is unproven: " + route.service;
            return false;
        }
        if (created) {
            const auto vendor = readMfaVendorUnlockService(paths, route.service, error, options);
            if (vendor.status != Status::Proven || vendor.content != original) {
                error = "KDE vendor source changed during override publication";
                return false;
            }
        }
        const auto proof = verifyUnlockOuterEnvelope(route, original, outer.content, paths,
                                                     paths.pamServices, options);
        if (!proof.ok) {
            error = proof.detail;
            return false;
        }
    }
    return true;
}
bool releaseUnlockEnvelopes(std::uint64_t id, const MfaAuthGraphPaths &paths, bool &changed,
                            std::string &error, const MfaAuthGraphOptions &options) {
    error.clear();
    changed = false;
    std::vector<Change> changes;
    if (!plan(id, paths, true, options, changes, error))
        return false;
    if (!install(changes, error, changed, true))
        return false;
    return true;
}
} // namespace fic::identity::pam
