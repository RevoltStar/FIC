#include "service/VerifiedConfigActivationProof.h"
#include "service/VerifiedConfigServiceActivator.h"
#include "service/VerifiedConfigMountSupport.h"
#include "service/VerifiedConfigSystemd.h"
#include "service/VerifiedConfigLaunchContract.h"
#include "service/VerifiedConfigServiceActivatorTestAccess.h"
#include <fic/core/runtime/FicRuntimePaths.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <future>
#include <memory>
#include <thread>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <linux/mount.h>
#include <sys/random.h>
#include <unistd.h>

namespace fic::service {
namespace {
using namespace detail;
struct Hooks {
#ifdef FIC_ACTIVATOR_TESTING
    const TestHooks* tests = nullptr;
    int fault(const std::string& action, std::size_t index) const {
        return tests && tests->fault ? tests->fault(action, index) : 0;
    }
    void checkpoint(TestPhase phase, const std::string& path) const {
        if (tests && tests->checkpoint) tests->checkpoint(phase, path);
    }
#else
    int fault(const std::string&, std::size_t) const { return 0; }
#endif
};
[[noreturn]] void osFailure(ActivationStatus status, const std::string& message) {
    throw Failure(status, message + ": " + std::strerror(errno));
}
[[noreturn]] void cleanupOsFailure(const char* message) {
    const int error = errno;
    throw Failure(ActivationStatus::CleanupFailed,
        std::string(message) + " errno=" + std::to_string(error) + " (" + std::strerror(error) + ")");
}
Fd ensureDirectory(const std::filesystem::path& path, mode_t mode) {
    if (path == path.root_path()) return openAbsolute(path, O_RDONLY|O_DIRECTORY);
    auto parent = ensureDirectory(path.parent_path(), 0750);
    if (::mkdirat(parent.get(), path.filename().c_str(), mode) != 0 && errno != EEXIST)
        osFailure(ActivationStatus::SnapshotFailed, "create private runtime directory");
    Fd fd(::openat(parent.get(), path.filename().c_str(), O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    if (!fd) osFailure(ActivationStatus::UnsupportedConfiguration, "open runtime directory");
    const auto st = identity(fd.get());
    if (st.uid != 0 || (st.mode & 0022))
        throw Failure(ActivationStatus::UnsupportedConfiguration, "runtime directory is not root-controlled");
    return fd;
}
bool capable() {
    if (::geteuid() != 0) return false;
    std::ifstream input("/proc/self/status"); std::string line;
    while (std::getline(input, line)) if (line.rfind("CapEff:\t", 0) == 0) {
        try { return (std::stoull(line.substr(8), nullptr, 16) & (1ULL << 21)) != 0; } catch (...) { return false; }
    }
    return false;
}
void requireWritableDenied(const std::string& path, ControlledPathKind kind, const Identity& expected) {
    auto pinned = openAbsolute(path, kind == ControlledPathKind::Directory ? O_RDONLY|O_DIRECTORY : O_PATH);
    const auto observed = identity(pinned.get());
    if (observed.mount != expected.mount || !sameObject(observed, expected))
        throw Failure(ActivationStatus::InterferenceDetected, "write proof refuses replaced snapshot");
    if (kind == ControlledPathKind::File) {
        const int fd = ::open(fdPath(pinned.get()).c_str(), O_WRONLY|O_CLOEXEC|O_NONBLOCK);
        if (fd >= 0) { ::close(fd); throw Failure(ActivationStatus::InterferenceDetected, "snapshot allowed writable open"); }
        if (errno != EROFS) osFailure(ActivationStatus::InterferenceDetected, "read-only write-denial proof failed");
    } else {
        const int root = pinned.get();
        const auto prefix = ".fic-ro-proof-" + std::to_string(::getpid()) + "-";
        std::string name = prefix + "0";
        struct stat exists{};
        for (unsigned i = 0; ::fstatat(root, name.c_str(), &exists, AT_SYMLINK_NOFOLLOW) == 0; ++i) {
            if (i > 8192) throw Failure(ActivationStatus::InterferenceDetected, "write-proof name limit");
            name = prefix + std::to_string(i + 1);
        }
        if (errno != ENOENT) osFailure(ActivationStatus::InterferenceDetected, "write-proof lookup");
        const int fd = ::openat(root, name.c_str(), O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW, 0600);
        if (fd >= 0) { ::close(fd); ::unlinkat(root, name.c_str(), 0); throw Failure(ActivationStatus::InterferenceDetected, "snapshot allowed directory write"); }
        if (errno != EROFS) osFailure(ActivationStatus::InterferenceDetected, "read-only directory proof failed");
    }
}
void requireSameSnapshot(const std::map<std::string, struct stat>& expected,
                         const std::map<std::string, struct stat>& actual) {
    if (expected.size() != actual.size()) throw Failure(ActivationStatus::InterferenceDetected, "snapshot structure changed");
    for (const auto& [name, a] : expected) {
        const auto it = actual.find(name);
        if (it == actual.end()) throw Failure(ActivationStatus::InterferenceDetected, "snapshot entry disappeared");
        const auto& b = it->second;
        if (a.st_dev != b.st_dev || a.st_ino != b.st_ino || a.st_mode != b.st_mode || a.st_uid != b.st_uid ||
            a.st_gid != b.st_gid || a.st_nlink != b.st_nlink || a.st_size != b.st_size ||
            a.st_mtim.tv_sec != b.st_mtim.tv_sec || a.st_mtim.tv_nsec != b.st_mtim.tv_nsec ||
            a.st_ctim.tv_sec != b.st_ctim.tv_sec || a.st_ctim.tv_nsec != b.st_ctim.tv_nsec)
            throw Failure(ActivationStatus::InterferenceDetected, "snapshot identity/attributes changed: " + name);
    }
}
struct OwnedMount { std::string path; Identity expected; bool mounted = false; };

// Read proc metadata only. Following fd or map_files links could take extra
// references to the very mount being diagnosed. A maps match identifies
// snapshot bytes, but cannot distinguish bind mounts of the same inode.
std::string busyMountEvidence(const OwnedMount& mount, const std::string& ns,
                              std::chrono::steady_clock::time_point deadline) {
    namespace fs = std::filesystem;
    constexpr unsigned maxEntries = 4096, maxFindings = 8;
    unsigned entries = 0, findings = 0;
    bool confirmed = false;
    std::string evidence = " mount_id=" + std::to_string(mount.expected.mount) + " mount_ns=" + ns;
    const auto withinBudget = [&] {
        return entries < maxEntries && findings < maxFindings && std::chrono::steady_clock::now() < deadline;
    };
    const auto record = [&](const std::string& pid, const std::string& reference) {
        evidence += " [" + reference + " pid=" + pid + "]";
        ++findings;
    };
    std::error_code procError;
    for (fs::directory_iterator process("/proc", procError), end;
         process != end && !procError && withinBudget(); process.increment(procError)) {
        const auto pid = process->path().filename().string();
        if (pid.find_first_not_of("0123456789") != std::string::npos) continue;
        ++entries;
        std::error_code fdError;
        for (fs::directory_iterator fd(process->path() / "fdinfo", fdError);
             fd != end && !fdError && withinBudget(); fd.increment(fdError)) {
            ++entries;
            std::ifstream info(fd->path());
            std::string line;
            // The kernel provides mnt_id in the fixed fdinfo header.
            for (unsigned header = 0; header < 4 && std::getline(info, line); ++header) {
                if (line.compare(0, 8, "mnt_id:\t") != 0) continue;
                std::uint64_t id = 0;
                const auto* last = line.data() + line.size();
                const auto parsed = std::from_chars(line.data() + 8, last, id);
                if (parsed.ec == std::errc{} && parsed.ptr == last && id == mount.expected.mount) {
                    record(pid, "confirmed:fd=" + fd->path().filename().string());
                    confirmed = true;
                }
                break;
            }
        }
        if (!withinBudget()) break;
        std::ifstream maps(process->path() / "maps");
        std::string line;
        while (withinBudget() && std::getline(maps, line)) {
            ++entries;
            unsigned deviceMajor = 0, deviceMinor = 0;
            unsigned long long inode = 0;
            if (std::sscanf(line.c_str(), "%*s %*s %*s %x:%x %llu", &deviceMajor, &deviceMinor, &inode) != 3 ||
                !inode || deviceMajor != major(mount.expected.device) || deviceMinor != minor(mount.expected.device))
                continue;
            if (S_ISDIR(mount.expected.mode) || inode == mount.expected.inode) {
                record(pid, "potential:mapping");
                break;
            }
        }
    }
    evidence += confirmed ? " holders=confirmed" : findings ? " holders=potential" : " holders=insufficient";
    if (!withinBudget() || procError) evidence += " scan=limited";
    return evidence;
}

std::string sampleBusyMount(const OwnedMount& mount, const std::string& ns,
                            std::chrono::steady_clock::time_point deadline, int testDelayMs) {
    static std::atomic<bool> sampling{false};
    const auto fallback = [&](const char* reason) {
        return " mount_id=" + std::to_string(mount.expected.mount) + " mount_ns=" + ns +
               " holders=insufficient scan=" + reason;
    };
    if (std::chrono::steady_clock::now() >= deadline) return fallback("budget");
    if (sampling.exchange(true)) return fallback("busy");
    try {
        // procfs reads can sleep in the kernel. The worker owns only metadata
        // and may outlive this cleanup. There is at most one per process.
        std::packaged_task<std::string()> task([mount, ns, deadline, testDelayMs] {
            struct Reset {
                ~Reset() { sampling.store(false); }
            } reset;
            if (testDelayMs > 0) std::this_thread::sleep_for(std::chrono::milliseconds(testDelayMs));
            return busyMountEvidence(mount, ns, deadline);
        });
        auto result = task.get_future();
        std::thread(std::move(task)).detach();
        if (result.wait_until(deadline) != std::future_status::ready) return fallback("timeout");
        try { return result.get(); } catch (...) { return fallback("unavailable"); }
    } catch (...) {
        sampling.store(false);
        return fallback("unavailable");
    }
}

void requireExecutableSourceMount(std::uint64_t mountId, const std::vector<MountRecord>& records) {
    const auto source = std::find_if(records.begin(), records.end(),
        [mountId](const auto& record) { return record.id == mountId; });
    if (source == records.end() || mountOption(source->options, "noexec"))
        throw Failure(ActivationStatus::UnsupportedConfiguration,
                      "PAM module source mount must permit executable mappings");
}
struct Operation {
    const Hooks& hooks;
    const PublicationPropagationPolicy propagation;
    Fd base, lock;
    std::string name, directory, source, ns;
    std::vector<OwnedMount> mounts;
    bool cleaned = false;
    Operation(const Hooks& h, PublicationPropagationPolicy p) : hooks(h), propagation(p) {}
    ~Operation() {
        if (!cleaned) { ActivationResult ignored; try { cleanup(ignored); } catch (...) {} }
    }
    void cleanup(ActivationResult& result) {
        if (cleaned) return;
        cleaned = true;
        const auto start = std::chrono::steady_clock::now();
        const auto deadline = start + std::chrono::seconds(5); // One independent cleanup grace period.
        std::vector<bool> busy(mounts.size(), false);
        std::vector<unsigned> attempts(mounts.size(), 0);
        std::vector<std::string> errors(mounts.size());
        std::vector<std::string> evidence(mounts.size());
        auto evidenceRemaining = std::chrono::steady_clock::duration(std::chrono::milliseconds(100));
        auto pause = std::chrono::milliseconds(20);
        bool first = true;
        do {
            // Always give every mounted target its first attempt, even if another
            // target is busy. Subsequent rounds include only syscall EBUSY.
            for (auto it = mounts.rbegin(); it != mounts.rend(); ++it) {
                const auto index = static_cast<std::size_t>(std::distance(mounts.rbegin(), it));
                if (!it->mounted || (!first && !busy[index])) continue;
                if (!first && std::chrono::steady_clock::now() >= deadline) break;
                const char* stage = "verify_identity";
                try {
                    if (namespaceIdentity(::getpid()) != ns) throw std::runtime_error("cleanup namespace changed");
                    stage = "open_parent";
                    auto parent = openAbsolute(std::filesystem::path(it->path).parent_path(), O_PATH|O_DIRECTORY);
                    const auto leaf = std::filesystem::path(it->path).filename().string();
                    const auto pinned = fdPath(parent.get()) + "/" + leaf;
                    {
                        stage = "open_target";
                        Fd target(::openat(parent.get(), leaf.c_str(), O_PATH|O_NOFOLLOW|O_CLOEXEC));
                        if (!target) cleanupOsFailure("open cleanup target");
                        stage = "verify_identity";
                        const auto now = identity(target.get());
                        bool listed = false;
                        for (const auto& m : readMountInfo()) if (m.id == now.mount && m.target == it->path && m.source == source && m.type == "tmpfs") listed = true;
                        if (!it->expected.mount || now.mount != it->expected.mount || !sameObject(now, it->expected) || !listed)
                            throw std::runtime_error("cleanup refuses foreign/replaced mount");
                    } // Close mount reference BEFORE ordinary umount; no lazy detach.
                    stage = "umount2";
                    const int injected = hooks.fault("umount", std::distance(mounts.rbegin(), it));
                    // A slow identity check must not authorize a retry after the budget.
                    if (attempts[index] && std::chrono::steady_clock::now() >= deadline) continue;
                    ++attempts[index];
                    const int rc = injected ? -1 : ::umount2(pinned.c_str(), 0);
                    const int error = rc ? (injected ? injected : errno) : 0; // Save immediately.
                    if (rc && error == EBUSY) {
                        if (!busy[index]) {
                            const auto sampleStart = std::chrono::steady_clock::now();
                            try {
                                evidence[index] = sampleBusyMount(*it, ns, std::min(
                                    deadline, sampleStart + std::min(evidenceRemaining,
                                        std::chrono::steady_clock::duration(std::chrono::milliseconds(40)))),
                                    hooks.fault("busy-evidence-delay-ms", index));
                            } catch (...) {} // Evidence cannot change cleanup handling.
                            evidenceRemaining = std::max(std::chrono::steady_clock::duration::zero(),
                                evidenceRemaining - (std::chrono::steady_clock::now() - sampleStart));
                        }
                        busy[index] = true;
                        continue;
                    }
                    busy[index] = false;
                    if (rc) { errno = error; cleanupOsFailure("ordinary umount"); }
                    it->mounted = false;
                    stage = "verify_unmounted";
                    for (const auto& m : readMountInfo()) if (m.id == it->expected.mount)
                        throw std::runtime_error("owned mount still listed after umount");
                } catch (const std::exception& e) {
                    busy[index] = false;
                    errors[index] = "cleanup target=" + it->path + " stage=" + stage + " reason=" + e.what();
                }
            }
            first = false;
            if (std::none_of(busy.begin(), busy.end(), [](bool b) { return b; })) break;
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            std::this_thread::sleep_until(std::min(deadline, now + pause));
            pause = std::min(std::chrono::milliseconds(100), pause + std::chrono::milliseconds(20));
        } while (std::chrono::steady_clock::now() < deadline);
        for (std::size_t index = 0; index < busy.size(); ++index) if (busy[index]) {
            const auto& mount = mounts[mounts.size() - 1 - index];
            errors[index] = "cleanup target=" + mount.path +
                " stage=umount2 reason=ordinary umount errno=" + std::to_string(EBUSY) +
                " (" + std::strerror(EBUSY) + "); retry deadline exhausted; attempts=" +
                std::to_string(attempts[index]) + " elapsed_ms=" + std::to_string(
                    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
        }
        // Preserve reverse cleanup diagnostic order, independently of the round
        // in which a target failed. Transient EBUSY never becomes a final error.
        for (std::size_t index = 0; index < errors.size(); ++index) if (!errors[index].empty()) {
            result.cleanupErrors.push_back(errors[index] + evidence[index]);
            result.residualPaths.push_back(mounts[mounts.size() - 1 - index].path);
        }
        if (!name.empty() && result.cleanupErrors.empty() && ::unlinkat(base.get(), name.c_str(), AT_REMOVEDIR)) {
            const int error = errno;
            result.cleanupErrors.push_back("cleanup target=" + directory + " stage=remove_workspace reason=cannot remove operation directory errno=" + std::to_string(error) + " (" + std::strerror(error) + ")");
            result.residualPaths.push_back(directory);
        }
        if (!result.cleanupErrors.empty()) result.status = ActivationStatus::CleanupFailed;
    }
    void create(const std::filesystem::path& workspace) {
        base = ensureDirectory(workspace, 0700);
        const auto st = identity(base.get());
        if ((st.mode & 0777) != 0700) throw Failure(ActivationStatus::UnsupportedConfiguration, "activator workspace must have mode 0700");
        lock = Fd(::openat(base.get(), "lock", O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600));
        if (!lock) osFailure(ActivationStatus::SnapshotFailed, "open activation lock");
        const auto ls = identity(lock.get());
        if (!S_ISREG(ls.mode) || ls.uid != 0 || (ls.mode & 0077) || ::flock(lock.get(), LOCK_EX|LOCK_NB))
            throw Failure(ActivationStatus::UnsupportedConfiguration, "activation lock is unsafe or busy");
        for (unsigned attempt = 0; attempt < 16; ++attempt) {
            unsigned char random[8];
            if (::getrandom(random, sizeof random, 0) != sizeof random) osFailure(ActivationStatus::SnapshotFailed, "operation entropy");
            std::string candidate = "vcsa.";
            const char* hex = "0123456789abcdef";
            for (auto byte : random) { candidate += hex[byte >> 4]; candidate += hex[byte & 15]; }
            if (::mkdirat(base.get(), candidate.c_str(), 0700) == 0) {
                name = candidate;
                directory = (workspace / name).string(); source = "fic-" + name; return;
            }
            if (errno != EEXIST) osFailure(ActivationStatus::SnapshotFailed, "create private operation directory");
        }
        name.clear(); throw Failure(ActivationStatus::SnapshotFailed, "operation name collisions");
    }
    void mountTmpfs(std::uint64_t size) {
        requireSafePublicationParent(directory, false, ActivationStatus::InterferenceDetected, propagation);
        auto target = openAbsolute(directory, O_RDONLY|O_DIRECTORY);
        const std::string options = "mode=0700,size=" + std::to_string(size) + ",nr_inodes=8192";
        const int injected = hooks.fault("tmpfs", 0); if (injected) errno = injected;
        if (injected || ::mount(source.c_str(), fdPath(target.get()).c_str(), "tmpfs", MS_NOSUID|MS_NODEV|MS_NOEXEC, options.c_str()))
            osFailure(ActivationStatus::SnapshotFailed, "mount bounded tmpfs");
        mounts.push_back({directory, {}, true});
        auto root = openAbsolute(directory, O_RDONLY|O_DIRECTORY); mounts.back().expected = identity(root.get());
        bool own = false;
        for (const auto& m : readMountInfo()) if (m.id == mounts.back().expected.mount && m.source == source && m.type == "tmpfs" && m.target == directory) own = true;
        if (!own) throw Failure(ActivationStatus::InterferenceDetected, "new tmpfs identity unproven");
    }
    void publish(const ControlledPath& path, const std::string& snapshot, const Identity& original, std::size_t i) {
        requireSafePublicationParent(path.path, false, ActivationStatus::InterferenceDetected, propagation);
        auto target = openAbsolute(path.path, O_RDONLY);
        if (!sameObject(identity(target.get()), original) || identity(target.get()).mount != original.mount)
            throw Failure(ActivationStatus::InterferenceDetected, "controlled target changed before bind");
        auto sourceFd = openAbsolute(snapshot, O_RDONLY);
        const auto sourceIdentity = identity(sourceFd.get());
        const int injected = hooks.fault("bind", i);
        if (injected) {
            errno = injected;
            osFailure(ActivationStatus::MountFailed, "publish snapshot bind");
        }
        if (path.pamModuleMappings) {
            requireExecutableSourceMount(original.mount, readMountInfo());
            Fd detached(::syscall(SYS_open_tree, sourceFd.get(), "",
                                  AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC));
            if (!detached) osFailure(ActivationStatus::MountFailed, "clone PAM module snapshot bind");
            struct mount_attr attributes{};
            attributes.attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
            attributes.attr_clr = MOUNT_ATTR_NOEXEC;
            if (::syscall(SYS_mount_setattr, detached.get(), "", AT_EMPTY_PATH, &attributes, sizeof(attributes)))
                osFailure(ActivationStatus::MountFailed, "set detached PAM module mount attributes");
            if (::syscall(SYS_move_mount, detached.get(), "", target.get(), "",
                          MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH))
                osFailure(ActivationStatus::MountFailed, "publish PAM module snapshot bind");
        } else if (::mount(fdPath(sourceFd.get()).c_str(), fdPath(target.get()).c_str(), nullptr, MS_BIND, nullptr)) {
            osFailure(ActivationStatus::MountFailed, "publish snapshot bind");
        }
        mounts.push_back({path.path.string(), {}, true});
        auto installed = openAbsolute(path.path, O_RDONLY);
        const auto now = identity(installed.get());
        if (!sameObject(now, sourceIdentity)) throw Failure(ActivationStatus::InterferenceDetected, "bind source identity changed");
        mounts.back().expected = now;
    }
};
ActivationResult perform(const ActivationRequest& request, const Hooks& hooks, const detail::ActivationProof* proof = nullptr, bool validationOnly = false) {
    ActivationResult result;
    const auto profile=proof?proof->profile:ActivationProfile::ActiveNotifyService;
    try { validateRequest(request);
        const bool specialized = proof
#ifdef FIC_ACTIVATOR_TESTING
            || hooks.tests
#endif
            ;
        if (!specialized && std::any_of(request.paths.begin(), request.paths.end(),
                                 [](const auto& path) { return path.pamModuleMappings; }))
            throw Failure(ActivationStatus::UnsupportedConfiguration,
                          "PAM module mappings require a specialized activation proof");
        if(profile!=ActivationProfile::SssdNotify)for(const auto& path:request.paths)
            if(!path.directories.empty())throw Failure(ActivationStatus::UnsupportedConfiguration,"exact directories require closed SSSD profile");
    } catch (const Failure& e) {
        result.status = result.primaryStatus = e.status; result.diagnostic = e.what(); return result;
    }
    const auto propagation = proof ? proof->propagation : PublicationPropagationPolicy::RequireNonShared;
    Operation operation(hooks, propagation);
    std::unique_ptr<SystemdActivation> service;
    try {
        operation.ns = namespaceIdentity(::getpid());
        detail::validatePublicationEnvironment(request, &result.residualPaths, propagation);
        const auto deadline = std::chrono::steady_clock::now() + request.timeout;
        const auto workspace = fic::core::FicRuntimePaths::get().runtimeDir / "verified-config-activator";

        if(!validationOnly && proof && ((profile==ActivationProfile::UbuntuSshSocket)!=bool(proof->sshSocketActivation)))
            throw Failure(ActivationStatus::UnsupportedConfiguration,"incomplete closed SSH socket proof");
        if(!validationOnly && proof && ((profile==ActivationProfile::AltSshSimple)!=bool(proof->altSshReadiness)))
            throw Failure(ActivationStatus::UnsupportedConfiguration,"incomplete closed ALT SSH readiness proof");
        service = std::make_unique<SystemdActivation>(request.unit, deadline, request.paths, profile,proof?proof->sssdLaunchValidation:std::function<void(const LaunchContract&)>{});
        const auto launch = validationOnly ? service->preflightSnapshotValidation() : service->preflight();
        const auto validationBaseline=launch.properties;
        if (proof) {
            if (proof->expectedConfiguration.empty() || !proof->published || (!validationOnly && !proof->ready) ||
                proof->sourceRoots.size() != request.paths.size() || proof->sourceAttributes.size() != request.paths.size())
                throw Failure(ActivationStatus::UnsupportedConfiguration, "incomplete activation proof");
            for (const auto& [key, expected] : proof->expectedConfiguration)
                if (launch.at(key) != expected) throw Failure(ActivationStatus::InterferenceDetected, "preflight proof launch contract changed");
        }
        const auto environmentFiles = validateEnvironmentFiles(launch.properties, &request.paths);
        std::vector<Fd> sources; std::vector<Identity> original; std::vector<Tree> trees;
        auto budget = request.maxSnapshotBytes;
        for (const auto& p : request.paths) {
            requireSafePublicationParent(p.path, false, ActivationStatus::UnsupportedConfiguration, propagation);
            try {
                auto source = openAbsolute(p.path, O_RDONLY);
                verifyTree(source.get(), p, request.maxSnapshotBytes);
                trees.push_back(readTree(source.get(), p.kind, budget,p.debianPamAliases)); original.push_back(identity(source.get()));
                if (proof) {
                    const auto root = proof->sourceRoots.find(p.path.string());
                    const auto attrs = proof->sourceAttributes.find(p.path.string());
                    if (root == proof->sourceRoots.end() || attrs == proof->sourceAttributes.end() ||
                        !sameObject(root->second, original.back()) || root->second.mount != original.back().mount)
                        throw Failure(ActivationStatus::InterferenceDetected, "proof source identity changed");
                    requireSameSnapshot(attrs->second, trees.back().attributes);
                }
                sources.push_back(std::move(source));
            } catch (const Failure&) {
                // Initial unsupported launch inputs must fail before any mount.
                // Do not expose their bytes or digest in diagnostics.
                if (environmentFiles.count(p.path.string()))
                    throw Failure(ActivationStatus::UnsupportedConfiguration, "EnvironmentFile source verification failed");
                throw;
            }
        }
        operation.create(workspace); operation.mountTmpfs(request.maxSnapshotBytes);
        {
            auto root = openAbsolute(operation.directory, O_RDONLY|O_DIRECTORY);
            const auto opened = identity(root.get());
            if (opened.mount != operation.mounts.front().expected.mount || !sameObject(opened, operation.mounts.front().expected))
                throw Failure(ActivationStatus::InterferenceDetected, "snapshot root replaced before copy");
            for (std::size_t i = 0; i < request.paths.size(); ++i) {
                service->remaining();
                const auto name = std::to_string(i);
                const bool directory = request.paths[i].kind == ControlledPathKind::Directory;
                if (directory && ::mkdirat(root.get(), name.c_str(), 0700)) osFailure(ActivationStatus::SnapshotFailed, "create snapshot directory");
                Fd dest(::openat(root.get(), name.c_str(), (directory ? O_RDONLY|O_DIRECTORY : O_RDWR|O_CREAT|O_EXCL)|O_NOFOLLOW|O_CLOEXEC, 0600));
                if (!dest) osFailure(ActivationStatus::SnapshotFailed, "create snapshot object");
                copyTree(sources[i].get(), dest.get(), trees[i], request.paths[i].kind);
                verifyTree(dest.get(), request.paths[i], request.maxSnapshotBytes);
            }
            const int injected = hooks.fault("readonly", 0); if (injected) errno = injected;
            if (injected || ::mount(nullptr, fdPath(root.get()).c_str(), nullptr, MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC, nullptr))
                osFailure(ActivationStatus::SnapshotFailed, "remount tmpfs superblock read-only");
        }
        requireReadOnly(operation.directory, operation.mounts.front().expected, "tmpfs", operation.source, true, propagation);
        auto snapshotFd = openAbsolute(operation.directory, O_RDONLY|O_DIRECTORY);
        // Whole snapshot also includes empty controlled roots (not inferable
        // from an empty file manifest), so pin its exact attributes directly.
        auto snapshotBudget = request.maxSnapshotBytes;
        const auto pinnedAttributes = readTree(snapshotFd.get(), ControlledPathKind::Directory, snapshotBudget).attributes;
        snapshotFd = Fd();
        for (std::size_t i = 0; i < request.paths.size(); ++i) {
            const auto snapshot = operation.directory + "/" + std::to_string(i);
            auto fd = openAbsolute(snapshot, O_RDONLY);
            verifyTree(fd.get(), request.paths[i], request.maxSnapshotBytes);
            requireWritableDenied(snapshot, request.paths[i].kind, identity(fd.get()));
        }
#ifdef FIC_ACTIVATOR_TESTING
        hooks.checkpoint(detail::TestPhase::SnapshotReadOnly, operation.directory);
#endif
        for (std::size_t i = 0; i < request.paths.size(); ++i) {
            if (environmentFiles.count(request.paths[i].path.string())) {
                auto current = openAbsolute(request.paths[i].path, O_RDONLY);
                verifyTree(current.get(), request.paths[i], request.maxSnapshotBytes);
            }
            operation.publish(request.paths[i], operation.directory + "/" + std::to_string(i), original[i], i);
        }
        // Observer opens AFTER our mounts; no baseline-acknowledging poll.
        MountObserver observer;
        const auto verifyPublished = [&] {
            service->remaining();
            if (namespaceIdentity(::getpid()) != operation.ns) throw Failure(ActivationStatus::InterferenceDetected, "activator namespace changed");
            requireReadOnly(operation.directory, operation.mounts.front().expected, "tmpfs", operation.source, true, propagation);
            auto root = openAbsolute(operation.directory, O_RDONLY|O_DIRECTORY);
            auto remainingBytes = request.maxSnapshotBytes;
            requireSameSnapshot(pinnedAttributes, readTree(root.get(), ControlledPathKind::Directory, remainingBytes).attributes);
            for (std::size_t i = 0; i < request.paths.size(); ++i) {
                const auto& p = request.paths[i];
                requireReadOnly(p.path, operation.mounts[i+1].expected, "tmpfs", operation.source,
                                !p.pamModuleMappings, propagation);
                auto fd = openAbsolute(p.path, O_RDONLY); verifyTree(fd.get(), p, request.maxSnapshotBytes);
                requireWritableDenied(p.path, p.kind, operation.mounts[i+1].expected);
            }
        };
        verifyPublished();
#ifdef FIC_ACTIVATOR_TESTING
        hooks.checkpoint(detail::TestPhase::Watching, operation.directory);
#endif
        if (proof) { proof->published(deadline); verifyPublished(); }
        if (observer.changed()) throw Failure(ActivationStatus::InterferenceDetected, "mount namespace changed after publication");
        if(validationOnly) {
            if(service->current().properties!=validationBaseline)
                throw Failure(ActivationStatus::InterferenceDetected,"service changed during configuration validation");
            verifyPublished();
            if(observer.changed())throw Failure(ActivationStatus::InterferenceDetected,"mount event during configuration validation");
            result.status=result.primaryStatus=ActivationStatus::Success;
            result.diagnostic="configuration validated under current pinned inputs; no activation/readiness";
        } else {
            if(proof && proof->profile==ActivationProfile::UbuntuSshSocket){result.activationAttempted=true;proof->sshSocketActivation(deadline);}
            else {try{service->restart();}catch(...){result.activationAttempted=service->restartAttempted();throw;}result.activationAttempted=service->restartAttempted();}
    #ifdef FIC_ACTIVATOR_TESTING
            hooks.checkpoint(detail::TestPhase::RestartQueued, operation.directory);
    #endif
            ServiceState ready;
            while (true) {
                if (observer.changed()) throw Failure(ActivationStatus::InterferenceDetected, "mount namespace event during activation");
                auto state = service->current();
                if (service->ready(state) && (!proof || !proof->altSshReadiness || proof->altSshReadiness(state,deadline))) { service->confirm(state); ready = std::move(state); break; }
                observer.changed(std::min<std::int64_t>(20, service->remaining().count()));
            }
            verifyPublished(); service->confirm(ready);
            if (proof) { proof->ready(ready, deadline); verifyPublished(); service->confirm(ready); }
            if (observer.changed()) throw Failure(ActivationStatus::InterferenceDetected, "mount namespace event before commit");
            result.readinessConfirmed = true;
            result.status = result.primaryStatus = ActivationStatus::Success;
            result.diagnostic = profile==ActivationProfile::AltSshSimple ? "ALT SSH runtime/listener readiness and pinned inputs confirmed" : "notify readiness and pinned configuration confirmed within documented observation model";
        }
    } catch (const Failure& e) {
        result.status = result.primaryStatus = e.status; result.diagnostic = e.what();
    } catch (const std::exception& e) {
        result.status = result.primaryStatus = ActivationStatus::UnsupportedConfiguration; result.diagnostic = e.what();
    }
    // Primary outcome is fixed BEFORE our own namespace changes.
    if (!validationOnly && !result.success() && service) {
        const auto canceled = service->cancelPendingJob(); if (!canceled.empty()) result.diagnostic += "; " + canceled;
    }
#ifdef FIC_ACTIVATOR_TESTING
    try { hooks.checkpoint(detail::TestPhase::BeforeCleanup, operation.directory); }
    catch (const std::exception& e) { result.cleanupErrors.push_back(std::string("cleanup checkpoint: ") + e.what()); }
#endif
    operation.cleanup(result);
    return result;
}
}
void detail::validatePublicationEnvironment(const ActivationRequest& request, std::vector<std::string>* residualPaths, PublicationPropagationPolicy propagation) {
    validateRequest(request);
    if (!capable()) throw Failure(ActivationStatus::UnsupportedConfiguration, "root and effective CAP_SYS_ADMIN required");
    std::ifstream selinux("/sys/fs/selinux/enforce"); char enforcing = '0'; selinux >> enforcing;
    if (enforcing == '1') throw Failure(ActivationStatus::UnsupportedConfiguration, "SELinux enforcing snapshot labels unsupported");
    const auto workspace = fic::core::FicRuntimePaths::get().runtimeDir / "verified-config-activator";
    if (!workspace.is_absolute() || workspace != workspace.lexically_normal()) throw Failure(ActivationStatus::UnsupportedConfiguration, "invalid workspace");
    const auto mounts = readMountInfo();
    std::vector<std::string> residual;
    for (const auto& m : mounts) if (m.source.rfind("fic-vcsa.", 0) == 0) residual.push_back(m.target);
    if (residualPaths) *residualPaths = residual;
    if (!residual.empty()) throw Failure(ActivationStatus::ResidualMounts, "previous activation mounts require manual inspection; not adopted or unmounted");
    requireSafePublicationParent(workspace / "prospective-operation", true, ActivationStatus::UnsupportedConfiguration, propagation);
    for (const auto& p : request.paths) {
        requireSafePublicationParent(p.path, false, ActivationStatus::UnsupportedConfiguration, propagation);
        if (p.path == workspace || below(p.path, workspace) || below(workspace, p.path))
            throw Failure(ActivationStatus::UnsupportedConfiguration, "controlled path overlaps workspace");
        if (p.pamModuleMappings) {
            auto source = openAbsolute(p.path, O_RDONLY | O_DIRECTORY);
            requireExecutableSourceMount(identity(source.get()).mount, mounts);
        }
        for (const auto& m : mounts) if (m.target == p.path || (p.kind == ControlledPathKind::Directory && below(m.target, p.path)))
            throw Failure(ActivationStatus::UnsupportedConfiguration, "controlled target has an existing/nested mount");
    }
}
ActivationResult VerifiedConfigServiceActivator::activate(const ActivationRequest& request) { return perform(request, {}); }
ActivationResult detail::activateWithProof(const ActivationRequest& request, const detail::ActivationProof& proof) {
    return perform(request, {}, &proof);
}
namespace {
ActivationProof validationProof(const SnapshotValidationProof& input) {
    ActivationProof proof;proof.propagation=input.propagation;proof.profile=input.profile;proof.expectedConfiguration=input.expectedConfiguration;
    proof.sourceRoots=input.sourceRoots;proof.sourceAttributes=input.sourceAttributes;proof.published=input.validate;
    return proof;
}
}
SnapshotValidationResult detail::validateSnapshotWithProof(const ActivationRequest& request,const SnapshotValidationProof& input) {
    const auto proof=validationProof(input);return {perform(request,{},&proof,true)};
}
#ifdef FIC_ACTIVATOR_TESTING
namespace detail {
SnapshotValidationResult validateSnapshotWithProofForTests(const ActivationRequest& request,const SnapshotValidationProof& input,const TestHooks& hooks) {
    const auto proof=validationProof(input);return {perform(request,Hooks{&hooks},&proof,true)};
}
ActivationResult activateForTests(const ActivationRequest& r, const TestHooks& hooks) { return perform(r, Hooks{&hooks}); }
ActivationResult activateWithProofForTests(const ActivationRequest& r, const ActivationProof& proof, const TestHooks& hooks) {
    return perform(r, Hooks{&hooks}, &proof);
}
}
#endif
const char* activationStatusName(ActivationStatus s) {
    switch (s) {
#define FIC_STATUS(x) case ActivationStatus::x: return #x
    FIC_STATUS(Success); FIC_STATUS(ChecksumMismatch); FIC_STATUS(UnsupportedConfiguration);
    FIC_STATUS(SnapshotFailed); FIC_STATUS(MountFailed); FIC_STATUS(InterferenceDetected);
    FIC_STATUS(RestartFailed); FIC_STATUS(ReadinessUnconfirmed); FIC_STATUS(TimedOut);
    FIC_STATUS(CleanupFailed); FIC_STATUS(ResidualMounts);
#undef FIC_STATUS
    }
    return "Unknown";
}
std::string activationDiagnostic(const ActivationResult& result) {
    if (result.status != ActivationStatus::CleanupFailed) return result.diagnostic;
    std::string text = std::string("Verified activation failed: primaryStatus=") +
        activationStatusName(result.primaryStatus) + " status=" + activationStatusName(result.status);
    if (!result.diagnostic.empty()) text += "; primaryDiagnostic=" + result.diagnostic;
    for (const auto& error : result.cleanupErrors) text += "; " + error;
    return text;
}
} // namespace fic::service
