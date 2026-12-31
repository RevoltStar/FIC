#include "Authority.h"
#include "PreflightReason.h"
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
#include "PolkitRuntime.h"
#endif
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include "modules/identity_access/pam/PamPasswordMfaWriteScope.h"
#if defined(FIC_MFA_V2_SSH) || defined(FIC_MFA_V2_BACKEND)
#include "modules/net/ssh/SshMfaPolicy.h"
#endif
#ifdef FIC_MFA_V2_SSH
#include "SshIdentityScope.h"
#include "modules/identity_access/pam/PamMfaSshDiscovery.h"
#include "modules/net/ssh/SshResourceLock.h"
#include <syslog.h>
#endif
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/PackageState.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <openssl/rand.h>
#include <mutex>
#ifdef FIC_MFA_V2_SYSTEM
#include "SystemLogin.h"
#include "modules/identity_access/pam/PamMfaCompatibility.h"
#include "modules/identity_access/pam/PamProviderManagedBlock.h"
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

namespace fic::identity::pam::mfa_v2::admin {
using namespace rollback;
using namespace fic::core;
namespace {
const PolicyRef systemPolicy{"IDENTITY_ACCESS", "PAM", "mfa_required"};
const PolicyRef sshPolicy{"NET", "SshEdit", sshMfaPolicy};

SecureStateReadResult file(const Path& path) {
    SecureStateFileExpectation e;
    e.owner = e.group = e.parentOwner = e.parentGroup = 0;
    e.exactMode = 0600;
    e.exactParentMode = 0700;
    e.requireSingleLink = true;
    return readSecureStateFile(path, e);
}

std::string readValue(const Path& path) {
    auto value = file(path);
    require(value.status == SecureStateReadStatus::Proven, "ConfigRead");
    require(AtomicFileWriter::ensureTargetDurableIfCurrentState(path, value.targetState),
            "DurabilityUnknown");
    return value.content;
}

void save(const Path& path, const std::string& value, bool fresh = false,
          const AtomicTargetState* expected = nullptr) {
    AtomicWriteOptions options;
    options.fileOwner = options.fileGroup = 0;
    options.fileMode = 0600;
    options.metadataPolicy = FileMetadataPolicy::EnforceProvided;
    options.rejectSymlink = true;
    if (fresh) options.createIfMissing = options.exclusiveCreate = true;
    else if (expected) options.expectedTargetState = *expected;
    else {
        const auto old = file(path);
        require(old.status == SecureStateReadStatus::Proven, "ConfigRead");
        options.expectedTargetState = old.targetState;
    }
    AtomicWriteResult result;
    std::string error;
    const bool ok = AtomicFileWriter::writeWithResult(path, value, options, &error, &result);
    require(ok && result.durabilityConfirmed, result.installed ? "DurabilityUnknown" : "ConfigSave");
}

std::string canonical(const MfaProfile& p, const std::string& rp) {
    auto data = encode(p).dump();
    return digest(rp + data) + "\n" + data;
}

void published(MfaActivationPublishResult r) {
    require(r.outcome == MfaActivationWriteOutcome::Published && r.authoritative,
            r.outcome == MfaActivationWriteOutcome::InstalledNotDurable ? "DurabilityUnknown" : "Publication");
}
#ifdef FIC_MFA_V2_SSH
using SshAdapter = fic::service::ssh::SshVerifiedActivationAdapter;
std::string liveSshProof(MutationJournal& journal, Id generation, std::string& error) {
    const auto proof = fic::ssh::experimentalSshMfaReference(journal,generation,error);
    if (!proof) return {};
    try {
        if (proof->owner.sssd) {
            const auto profile = sshMixedIdentityProfile();
            if (profile.empty() || profile != proof->owner.runtimeFacts.at("mixed_identity_profile")) {
                error = "mixed NSS identity profile is unproven";
                return {};
            }
        }
        const auto request = SshAdapter::captureReference({},proof->owner.targetSshSha256,
            fic::service::ssh::SshActivationIntent::ConfigurationRelease,&proof->reference);
        return SshAdapter::recheckExperimentalMfaReceipt(request,proof->owner.runtimeFacts,error);
    } catch (const std::exception& failure) {
        error = failure.what();
        return {};
    }
}
fic::ssh::ExperimentalSshMfaIntent sshIntent(const Path& root, Id generation,
        std::string expected, bool preview = false) {
#ifdef FIC_MFA_V2_BACKEND
    const auto configuration = fic::ssh::captureMfaConfiguration();
#endif
    return {generation,[root,expected=std::move(expected)
#ifdef FIC_MFA_V2_BACKEND
        ,configuration
#endif
        ](std::string& error) {
        try {
#ifdef FIC_MFA_V2_BACKEND
            if (!requireInstalledPackage(error) ||
                !fic::ssh::mfaConfigurationMatches(configuration,error)) return false;
#endif
            if (readValue(root/"desired") == expected) return true;
            error = "experimental System/SSH desired intent changed";
        } catch (...) {
            error = "experimental System/SSH desired intent unavailable";
        }
        return false;
    }, preview, proveSshMixedIdentityConfiguration};
}
#endif
} // namespace

std::string digest(const std::string& data) {
    auto result = ContentDigest::sha256Hex(data);
    require(result.size() == 64, "Digest");
    return result;
}

std::string randomId() {
    std::string bytes(32, 0);
    require(RAND_bytes(reinterpret_cast<unsigned char*>(bytes.data()), bytes.size()) == 1, "Random");
    return digest(bytes);
}

Id number(const Json& j, const char* key, Id maximum) {
    require(j.contains(key) && j.at(key).is_number_unsigned());
    auto n = j.at(key).get<Id>();
    require(n <= maximum);
    return n;
}

MfaProfile parseProfile(const Json& j) {
    require(j.is_object() && j.contains("provider"));
    if (j.at("provider") == "FIDO") {
        require(j.size() == 1);
        return *MfaProfile::validate(Mechanism::Fido, FidoProfile{});
    }
    const bool totp = j.at("provider") == "TOTP";
    require(totp || j.at("provider") == "HOTP");
    for (const auto& item : j.items()) {
        const auto& k = item.key();
        require(k == "provider" || k == "algorithm" || k == "limit" || k == "interval" ||
                k == "digits" || k == "disallow_reuse" ||
                (totp ? k == "window" || k == "period" : k == "lookahead"));
    }
    require(!j.contains("disallow_reuse") || j.at("disallow_reuse") == true);
    auto field = [&](const char* key, int fallback) {
        return j.contains(key) ? static_cast<int>(number(j, key, 300)) : fallback;
    };
    const auto algorithm = j.value("algorithm", "SHA1");
    require(algorithm == "SHA1" || (totp && (algorithm == "SHA256" || algorithm == "SHA512")));
    const auto hash = algorithm == "SHA1" ? Digest::Sha1 :
                      algorithm == "SHA256" ? Digest::Sha256 : Digest::Sha512;
    const int digits = field("digits", 6);
    OtpRate rate{field("limit", 3), field("interval", 60)};
    auto valid = totp ? MfaProfile::validate(Mechanism::Totp, TotpProfile{
        {digits, hash, field("period", 30)}, field("window", 1), rate}) :
        MfaProfile::validate(Mechanism::Hotp, HotpProfile{{digits}, field("lookahead", 3), rate});
    require(valid.has_value(), "InvalidProfile");
    return *valid;
}

Json encode(const MfaProfile& p) {
    Json j;
    OtpRate rate;
    if (auto t = std::get_if<TotpProfile>(&p.parameters())) {
        const auto& s = t->provisioning;
        j = {{"provider","TOTP"}, {"digits",s.digits}, {"window",t->window}, {"period",s.periodSeconds},
             {"algorithm",s.algorithm == Digest::Sha1 ? "SHA1" :
                          s.algorithm == Digest::Sha256 ? "SHA256" : "SHA512"}};
        rate = t->rate;
    } else if (auto h = std::get_if<HotpProfile>(&p.parameters())) {
        j = {{"provider","HOTP"}, {"digits",h->provisioning.digits},
             {"lookahead",h->lookahead}, {"algorithm","SHA1"}};
        rate = h->rate;
    } else return {{"provider","FIDO"}};
    j.update({{"limit", rate.limit}, {"interval", rate.intervalSeconds}, {"disallow_reuse",true}});
    return j;
}

bool State::available() const {
    return mayChangeProfile(facts) || facts.lifecycle == Lifecycle::Applied;
}

bool State::confirmed(const InventoryEntry& row) const {
    if (row.status != StoreStatus::Ready || !row.proven) return false;
    auto c = std::get_if<Confirmed>(&row.proven->record.data.state);
    if (!c) return false;
    auto f = std::get_if<FidoRegistration>(&c->factor);
    return !f || f->relyingParty == rp;
}

Json State::describe() const {
    const auto l = facts.lifecycle;
    return {{"desired",configuredDesired.value_or(facts.desired) == Desired::Enable ? "ENABLE" : "DISABLE"},
            {"lifecycle", l == Lifecycle::Applied ? "Applied" : l == Lifecycle::Released ? "Released" :
                l == Lifecycle::Partial ? "Partial" : l == Lifecycle::Releasing ? "Releasing" : "RecoveryRequired"},
            {"generation", generation}, {"profile", encode(profile)}, {"available", available()},
            {"editable", configuredDesired != Desired::Enable && mayChangeProfile(facts)},
            {"system", facts.system == Owner::Present}, {"ssh", facts.ssh == Owner::Present}};
}

Authority::Authority(Path dir, Routes& adapter) : root(std::move(dir)),
    paths{root/"records",root/"receipts",root/"run",root/"passwd"}, routes(&adapter),
    activation(MfaActivationPaths::production()) {
    activation.file = root/"activation";
    activation.expectation.exactParentMode = 0700;
}

#ifdef FIC_MFA_V2_SYSTEM
namespace {
const Path faillockConfig = "/etc/security/faillock.conf";

std::string readFaillockConfig() {
    std::string detail;
    const auto directory = openRootControlledDirectory(faillockConfig.parent_path(),detail);
    require(directory >= 0,"FaillockConfiguration");
    close(directory);
    SecureStateFileExpectation expectation;
    expectation.owner = expectation.group = 0;
    expectation.forbiddenMode = 07022;
    expectation.requireSingleLink = true;
    const auto contents = readSecureFileBounded(faillockConfig,expectation,65536);
    require(contents.status == SecureStateReadStatus::Proven,"FaillockConfiguration");
    return contents.content;
}

bool provesFaillockOptionWrite(SystemPamPolicyChange change,
                               const std::string& before, const std::string& after) {
    const auto [policy, key] = change == SystemPamPolicyChange::Deny
        ? std::pair{"failed_authentication_attempts","deny"}
        : change == SystemPamPolicyChange::FailInterval
        ? std::pair{"failed_authentication_counting_period","fail_interval"}
        : std::pair{"failed_authentication_unlock_time","unlock_time"};
    MutationJournal journal(FicProductPaths::production().mutationJournalFile);
    std::string detail;
    if (!journal.validatePersistentStateReadOnly(detail)) return false;
    const auto owners = journal.activeRecords({"IDENTITY_ACCESS","PAM",policy});
    if (owners.size() != 1) return false;
    const auto& owner = owners.front();
    const auto* undo = std::get_if<UndoRemovePamProviderManagedEntry>(&owner.undo.payload);
    if (owner.status != MutationStatus::Applied || !owner.error.empty() ||
        owner.resource != faillockConfig || owner.undo.backend != MutationBackend::Pam || !undo ||
        undo->policyName != policy ||
        undo->providerName != "pam_faillock" || undo->configPath != faillockConfig ||
        undo->managedKey != key) return false;
    std::string actualKey, value;
    if (!parseCanonicalPamProviderEntryBody(undo->appliedBody,actualKey,value) || actualKey != key ||
        value.empty() || value.find_first_not_of("0123456789") != value.npos) return false;
    const auto placement = undo->placement == PamProviderBlockPlacementContract::End
        ? PamProviderBlockPlacementRequest::End : PamProviderBlockPlacementRequest::Beginning;
    const auto expected = setPamProviderManagedEntry(before,{"pam_faillock",policy,key,value,owner.id},placement);
    return expected.ok && expected.content == after;
}
} // namespace

Authority::Authority() :
#ifdef FIC_MFA_V2_BACKEND
    root(SystemLogin::backendStateDirectory()),
    paths{"/etc/security/fic-mfa-v2","/etc/security/fic-mfa-v2-confirmed",
          FicProductPaths::production().runtimeDir/"mfa-v2","/etc/passwd"},
#else
    root(SystemLogin::stateDirectory),
    paths{root/"records",root/"receipts",root/"run","/etc/passwd"},
#endif
    routes(nullptr),
    activation(MfaActivationPaths::production()) {
    activation.file = root/"activation";
#if defined(FIC_MFA_V2_SSH) || defined(FIC_MFA_V2_BACKEND)
    // Both the daemon and workers read the installed policy configuration.
    // SSH additionally uses the same paths for command and executable proofs.
    static std::once_flag runtimePathsOnce;
    std::call_once(runtimePathsOnce, [] {
        std::string error;
        if (!FicRuntimePaths::isInitialized())
            require(FicRuntimePaths::initializeProduction(error),"SshRuntimePaths");
        const auto expected = FicProductPaths::production();
        const auto& actual = FicRuntimePaths::get();
        require(actual.commandHashFile == expected.commandHashFile &&
                actual.privateBinDir == expected.privateBinDir &&
                actual.configDir == expected.configDir &&
                actual.runtimeDir == expected.runtimeDir,"SshRuntimePaths");
    });
#endif
    activation.expectation.exactParentMode = 0700;
}

#ifdef FIC_MFA_V2_BACKEND
bool Authority::applyRelatedPolicy(RelatedPolicy operation, MutationJournal& journal,
                                   const std::function<bool()>& writer) {
    require(journal.usable(), "Journal");
    if (journal.activeRecords(SystemLogin::policy).empty()) {
        require(journal.activeRecords(sshPolicy).empty(), "SshOwner");
        return writer();
    }
    std::unique_lock guard(barrier);
    auto exclusive = lease(true);
    require(bool(exclusive), "Busy");
    const auto before = inspect(journal);
    require(before.facts.lifecycle == Lifecycle::Applied, "SystemPolicyChangeNeedsRelease");
    {
        const auto platform = fic::platform::makeBuildPlatformProfile();
        const PamPasswordMfaWriteScope passwordWriter(
            operation == RelatedPolicy::PasswordOption && platform.pam.experimentalSystemMfaLocal
                ? &journal : nullptr);
        if (!writer()) return false;
    }
    const auto graph = SystemLogin::graph(root,before.generation);
    require(!graph.empty(), "RecoveryRequired");
    std::string sshGraph;
#ifdef FIC_MFA_V2_SSH
    if (!before.appliedSshGraph.empty()) {
        std::lock_guard sshLock(::sshResourceMutex());
        std::string error;
        sshGraph = liveSshProof(journal,before.generation,error);
        if (sshGraph.empty()) {
            const auto failure = classifyPreflight(error,"SshProof","updated SSH activation proof unavailable");
            throw Failure{logPreflight("Authority","related-policy","sshd",failure)};
        }
    }
#endif
    // Only the owner of the changing route may replace its verified proof.
    require(operation == RelatedPolicy::Ssh ? graph == before.appliedGraph :
            sshGraph == before.appliedSshGraph, "RecoveryRequired");
    if (graph != before.appliedGraph || sshGraph != before.appliedSshGraph)
        published(MfaActivationStore(activation).publishApplied(before.generation,
            digest(before.fingerprint + graph + sshGraph),std::nullopt));
    const auto after = inspect(journal);
    require(after.facts.lifecycle == Lifecycle::Applied &&
            after.generation == before.generation, "RecoveryRequired");
    return true;
}
#endif

bool Authority::applyPamPolicyChange(SystemPamPolicyChange operation,
    std::optional<fic::platform::PamFaillockStrategy> strategy, const std::function<bool()>& writer,
    MutationJournal* journalWriter) {
    std::unique_lock guard(barrier);
    auto exclusive = lease(true);
    require(bool(exclusive),"Busy");
#ifdef FIC_MFA_V2_BACKEND
    require(journalWriter && journalWriter->usable() && journalWriter->lifecycleInitialized(),"JournalWriter");
#endif
    std::optional<MutationJournal> isolated;
    if (!journalWriter) isolated.emplace(journalPath());
    auto& journal = journalWriter ? *journalWriter : *isolated;
    const auto before = inspect(journal);
    if (before.facts.lifecycle == Lifecycle::Released) return writer();
    require(before.facts.lifecycle == Lifecycle::Applied,"SystemPolicyChangeNeedsRelease");
    require(operation != SystemPamPolicyChange::Password,"SystemPolicyChangeNeedsRelease");
    const auto topology = SystemLogin::currentLogin();
    require(bool(topology),"SystemTopology");
    const bool lockout = operation == SystemPamPolicyChange::Lockout;
    std::string detail;
    require(checkMfaFaillockCompatibility(journal,lockout ? strategy : topology->faillock,detail,
        [&](const auto&,auto requested,auto&) { return requested == topology->faillock; },&SystemLogin::policy),
        "SystemPolicyChangeNeedsRelease");
    if (lockout) {
        if (!writer()) return false;
        require(read().appliedGraph == before.appliedGraph,"RecoveryRequired");
        return true;
    }
    require(topology->faillock.has_value(),"SystemPolicyChangeNeedsRelease");
    const auto oldConfig = readFaillockConfig();
    require(SystemLogin::graph(root,before.generation,&oldConfig) == before.appliedGraph,"RecoveryRequired");
#ifdef FIC_MFA_V2_SSH
    if (!before.appliedSshGraph.empty()) {
        const auto proof = fic::ssh::experimentalSshMfaReference(journal,before.generation,detail);
        require(bool(proof),"SshProof");
        if (proof->owner.sssd)
            require(proveSshMixedIdentityConfiguration() == proof->owner.runtimeFacts.at("mixed_identity_profile"),
                    "SshPreflight");
    }
#endif
    if (!writer()) return false;
    const auto currentConfig = readFaillockConfig();
    if (currentConfig == oldConfig) {
        require(read().appliedGraph == before.appliedGraph,"RecoveryRequired");
        return true;
    }
    require(provesFaillockOptionWrite(operation,oldConfig,currentConfig) &&
            SystemLogin::graph(root,before.generation,&oldConfig) == before.appliedGraph,
            "RecoveryRequired");
    const auto graph = SystemLogin::graph(root,before.generation);
    require(!graph.empty(),"RecoveryRequired");
    if (graph != before.appliedGraph) {
        std::string sshGraph;
#ifdef FIC_MFA_V2_SSH
        if (!before.appliedSshGraph.empty()) {
            std::lock_guard sshLock(::sshResourceMutex());
            std::string error;
            require(fic::ssh::applyExperimentalSshMfa(journal,
                sshIntent(root,before.generation,before.fingerprint),error),"SshRefresh");
            sshGraph = liveSshProof(journal,before.generation,error);
            require(!sshGraph.empty(),"SshProof");
        }
#endif
        published(MfaActivationStore(activation).publishApplied(before.generation,
            digest(before.fingerprint + graph + sshGraph),std::nullopt));
    }
    const auto current = read();
    require(current.facts.lifecycle == Lifecycle::Applied &&
            current.generation == before.generation,"RecoveryRequired");
    return true;
}
#endif

std::shared_ptr<void> Authority::lease(bool exclusive) const {
    auto lock = activation;
    lock.file = paths.runtime/"authority";
#ifndef FIC_MFA_V2_BACKEND
    lock.file = root/"authority";
#endif
    std::string error;
    auto result = std::make_shared<MfaActivationContextLease>(lock, exclusive, error);
    return result->held() ? result : nullptr;
}

void Authority::provision() {
#ifdef FIC_MFA_V2_BACKEND
    require(routes != nullptr,"FixtureOnly");
#endif
    require(std::filesystem::is_empty(root), "ExistingInstallation");
    const auto rp = randomId().substr(0, 40) + ".fic.invalid";
    save(root/"rp", rp, true);
    save(root/"profile", canonical({},rp), true);
    save(root/"desired", "DISABLE", true);
    save(root/"package", "INSTALLED\n", true);
    for (const auto& dir : {paths.records, paths.receipts, paths.runtime})
        require(std::filesystem::create_directory(dir), "Store");
    save(paths.runtime/"store.lock", "", true);
    std::string error;
    require(MutationJournal(root/"journal").initializeOrLoad(error), "Journal");
}

Path Authority::journalPath() const {
#ifdef FIC_MFA_V2_BACKEND
    if (!routes) return FicProductPaths::production().mutationJournalFile;
#endif
    return root/"journal";
}

Path Authority::packagePath() const {
#ifdef FIC_MFA_V2_BACKEND
    if (!routes) return PACKAGE_STATE_FILE;
#endif
    return root/"package";
}

#ifdef FIC_MFA_V2_BACKEND
void Authority::provisionBackend() {
    std::string error;
    require(!routes && requireInstalledPackage(error,packagePath()),"Package");
    const auto directory = [&](const Path& path,bool mayCreate = true) {
        const int parent = openRootControlledDirectory(path.parent_path(),error);
        require(parent >= 0,"StateDirectory");
        const bool created = mayCreate && mkdirat(parent,path.filename().c_str(),0700) == 0;
        const int fd = openat(parent,path.filename().c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        struct stat info{};
        const bool valid = fd >= 0 && fstat(fd,&info) == 0 &&
            info.st_uid == 0 && info.st_gid == 0 && (info.st_mode & 07777) == 0700 &&
            fsync(fd) == 0 && fsync(parent) == 0;
        if (fd >= 0) close(fd);
        close(parent);
        require(valid,"StateDirectory");
        return created;
    };
    const bool fresh = directory(root);
    using Read = SecureStateReadStatus;
    const auto absentOrEmptyStore = [&](const Path& path) {
        if (std::filesystem::symlink_status(path).type() == std::filesystem::file_type::not_found)
            return true;
        directory(path,false);
        return std::filesystem::is_empty(path);
    };
    bool initialize = false;
    if (fresh || file(root/"desired").status == Read::Missing) {
        // Desired is written last. A restart may finish that initial sequence
        // only when no registration or journal owner could refer to it.
        initialize = absentOrEmptyStore(paths.records) && absentOrEmptyStore(paths.receipts);
        if (initialize) {
            MutationJournal journal(journalPath());
            load(journal);
            initialize = journal.activeRecords(systemPolicy).empty() &&
                         journal.activeRecords(SystemLogin::policy).empty() &&
                         journal.activeRecords(sshPolicy).empty();
        }
        require(!fresh || initialize, "ExistingRegistrationStore");
    }
    if (initialize) {
        directory(paths.records);
        directory(paths.receipts);
        const auto existingRp = file(root/"rp");
        const auto existingProfile = file(root/"profile");
        require(existingRp.status == Read::Proven ||
                (existingRp.status == Read::Missing && existingProfile.status == Read::Missing),
                "ProvisioningRelyingParty");
        const auto rp = existingRp.status == Read::Proven ? readValue(root/"rp") :
            randomId().substr(0,40) + ".fic.invalid";
        require(rp.size() == 52 && rp.compare(40,12,".fic.invalid") == 0 &&
                rp.substr(0,40).find_first_not_of("0123456789abcdef") == std::string::npos,
                "ProvisioningRelyingParty");
        if (existingRp.status == Read::Missing) save(root/"rp",rp,true);
        const auto initialProfile = canonical({},rp);
        if (existingProfile.status == Read::Missing) save(root/"profile",initialProfile,true);
        else require(readValue(root/"profile") == initialProfile,"ProvisioningProfile");
        save(root/"desired","DISABLE",true);
    } else {
        directory(paths.records,false);
        directory(paths.receipts,false);
        // Runtime recovery leaves persistent files alone. In particular, a
        // missing profile must not stop the daemon that owns PAM release.
    }
    const bool freshRuntime = directory(paths.runtime);
    const auto global = paths.runtime/"store.lock";
    if (freshRuntime || (file(global).status == Read::Missing &&
        std::all_of(std::filesystem::directory_iterator(paths.runtime), std::filesystem::directory_iterator{},
                    [](const auto& entry) { return entry.path().filename().string().rfind(".store.lock.tmp.",0) == 0; })))
        save(global,"",true);
    require(file(global).status == Read::Proven,"StoreLock");
    const int runtime = openRootControlledDirectory(paths.runtime,error);
    require(runtime >= 0,"StoreLock");
    const int inode = openat(runtime,".",O_TMPFILE|O_RDWR|O_CLOEXEC,0600);
    struct stat anonymous{}, proc{};
    const auto fdPath = "/proc/self/fd/" + std::to_string(inode);
    const bool supported = inode >= 0 && fstat(inode,&anonymous) == 0 &&
        stat(fdPath.c_str(),&proc) == 0 && proc.st_ino == anonymous.st_ino && proc.st_dev == anonymous.st_dev;
    if (inode >= 0) close(inode);
    close(runtime);
    require(supported,"StoreLockRuntimeUnsupported");
}
#endif

void Authority::load(MutationJournal& journal) const {
    std::string error;
    require(requireInstalledPackage(error, packagePath()), "Package");
    if (journal.usable() && journal.lifecycleInitialized()) {
        require(journal.proveCurrentSshMfaAuthority(error),"Journal");
    } else {
        require(journal.validatePersistentStateReadOnly(error) &&
                journal.usable() && journal.lifecycleInitialized(), "Journal");
    }
}

State Authority::inspect(MutationJournal& journal) const {
    load(journal);
    State state;
    auto& facts = state.facts;
    facts.journal = Journal::Usable;
    state.rp = readValue(root/"rp");
    const auto data = readValue(root/"profile");
    try {
        state.profile = parseProfile(Json::parse(data.substr(65)));
        require(canonical(state.profile, state.rp) == data);
    } catch (...) { throw Failure{"ConfigInvalid"}; }
    state.fingerprint = digest(data);
    const auto desired = readValue(root/"desired");
    require(desired == "DISABLE" || ContentDigest::isCanonicalSha256Hex(desired), "ConfigInvalid");
    facts.desired = desired == "DISABLE" ? Desired::Disable : Desired::Enable;
    auto system = journal.activeRecords(systemPolicy);
#ifdef FIC_MFA_V2_SYSTEM
    if (!routes) {
        require(system.empty(), "LegacySystemOwner");
        system = journal.activeRecords(SystemLogin::policy);
        require(system.empty() || (system.size() == 1 && SystemLogin::owns(system.front())), "SystemOwner");
    }
#endif
    const auto ssh = journal.activeRecords(sshPolicy);
    facts.system = system.empty() ? Owner::Absent : Owner::Present;
    facts.ssh = ssh.empty() ? Owner::Absent : Owner::Present;
    facts.lifecycle = Lifecycle::RecoveryRequired;
    const auto current = MfaActivationStore(activation).read();
    if (!current.state && current.status != MfaActivationReadStatus::Missing) return state;
    if (system.size() > 1 || ssh.size() > 1) return state;
    if (!system.empty()) state.generation = system.front().id;
    const bool active = current.state && current.state->applied;
#ifdef FIC_MFA_V2_BACKEND
    const bool configuredEnable = fic::ssh::captureMfaConfiguration().enabled;
    state.configuredDesired = configuredEnable ? Desired::Enable : Desired::Disable;
    if (facts.desired == Desired::Enable && !configuredEnable) return state;
#endif
    if (facts.desired == Desired::Disable) {
        if (!system.empty() || !ssh.empty()) facts.lifecycle = Lifecycle::Releasing;
        else if (!active) facts.lifecycle = Lifecycle::Released;
        return state;
    }
#ifdef FIC_MFA_V2_SYSTEM
    if (!routes) {
        if (desired != state.fingerprint || system.empty()
#ifndef FIC_MFA_V2_SSH
            || !ssh.empty()
#endif
        ) {
            facts.lifecycle = system.empty() && ssh.empty() && !active
                ? Lifecycle::Partial : Lifecycle::RecoveryRequired;
            return state;
        }
        facts.lifecycle = Lifecycle::Partial;
        if (system.front().status == MutationStatus::RollbackFailed) {
            facts.lifecycle = Lifecycle::RecoveryRequired;
            return state;
        }
        if (active && system.front().status == MutationStatus::Applied &&
            current.state->activationIdentity == state.generation) {
            const auto graph = SystemLogin::graph(root,state.generation);
            std::string sshGraph;
#ifdef FIC_MFA_V2_SSH
            std::string error;
            bool sshExpected = !ssh.empty();
            try {
                if (!sshExpected)
                    sshExpected = proveSshPresence(fic::platform::makeBuildPlatformProfile(),journal);
            } catch (...) {
                facts.lifecycle = Lifecycle::RecoveryRequired;
                return state;
            }
            if (sshExpected) {
                sshGraph = liveSshProof(journal,state.generation,error);
                if (sshGraph.empty()) {
                    facts.lifecycle = Lifecycle::RecoveryRequired;
                    return state;
                }
            }
#endif
            if (!graph.empty() && current.state->graphDigest == digest(state.fingerprint + graph + sshGraph)) {
                state.appliedGraph = graph;
                state.appliedSshGraph = sshGraph;
                facts.lifecycle = Lifecycle::Applied;
#ifdef FIC_MFA_V2_UNLOCK
                state.appliedUnlock = current.state;
#endif
            } else facts.lifecycle = Lifecycle::RecoveryRequired;
        }
        return state;
    }
#endif
    if (desired != state.fingerprint || (active &&
        (current.state->activationIdentity != state.generation ||
         current.state->graphDigest != state.fingerprint))) return state;
    if (system.empty() && !ssh.empty()) return state;
    if (!system.empty() && system.front().status == MutationStatus::RollbackFailed) return state;
    if (!ssh.empty()) {
        auto route = std::get_if<UndoReleaseSshMfa>(&ssh.front().undo.payload);
        if (!route || (route->phase != SshMfaPhase::PreparingEnable && route->phase != SshMfaPhase::Applied))
            return state;
    }
    facts.lifecycle = Lifecycle::Partial;
    if (active && !system.empty() && system.front().status == MutationStatus::Applied &&
        routes->applied(journal, digest(desired + std::to_string(state.generation))))
        facts.lifecycle = Lifecycle::Applied;
    return state;
}

State Authority::read() const {
    MutationJournal journal(journalPath());
    return inspect(journal);
}

#ifdef FIC_MFA_V2_UNLOCK
void Authority::setUnlockGrace(std::int64_t minutes) {
    std::unique_lock guard(barrier);
    auto writer = lease(true);
    require(bool(writer),"Busy");
    const auto state = read();
    require(state.appliedUnlock.has_value(),"UnlockGraceRequiresAppliedAuthority");
    published(MfaActivationStore(activation).noteGracePeriod(minutes));
}
#endif

Json Authority::change(const MfaProfile& next, bool preview, const std::string& confirmation) {
    std::unique_lock guard(barrier);
    auto writer = lease(true);
    require(bool(writer), "Busy");
    const auto state = read();
#ifdef FIC_MFA_V2_BACKEND
    require(!fic::ssh::captureMfaConfiguration().enabled,"NotReleased");
#endif
    require(mayChangeProfile(state.facts), "NotReleased");
    const bool changed = classifyChange(state.profile,next) != ProfileChange::Unchanged;
    MfaSubjectStore store(paths,state.profile);
    std::vector<Snapshot> incompatible;
    const auto target = canonical(next,state.rp);
    const auto prior = file(root/"profile");
    require(prior.status == SecureStateReadStatus::Proven &&
            prior.content == canonical(state.profile,state.rp),"Stale");
    Json revision = {{"source",state.fingerprint},{"target",target},
                     {"generation",state.generation},{"rows",Json::array()}};
    if (changed) {
        const auto rows = store.inventory();
        require(bool(rows), "Store");
        for (const auto& entry : *rows) {
            require(bool(entry.proven), "Ownership");
            const auto& snapshot = *entry.proven;
            if (compatible(next,snapshot.record.data)) continue;
            require(entry.status == StoreStatus::Ready || entry.status == StoreStatus::Incompatible,
                    "Ownership");
            revision["rows"].push_back({entry.uid,snapshot.record.subject.name,
                snapshot.record.revision,digest(snapshot.record.incarnation),
                digest(snapshot.objectWitness),digest(snapshot.receiptWitness)});
            incompatible.push_back(snapshot);
        }
    }
    const auto proof = digest(revision.dump());
    if (preview) {
        const auto grants = std::count_if(incompatible.begin(),incompatible.end(),[](const auto& snapshot) {
            return std::holds_alternative<Grant>(snapshot.record.data.state);
        });
        return {{"affected",incompatible.size() - static_cast<std::size_t>(grants)},
                {"grants",grants},{"confirmation",proof}};
    }
    if (!confirmation.empty()) require(confirmation == proof,"Stale");
    if (!changed) return {{"changed",false},{"retired",0}};
    if (!incompatible.empty() && confirmation.empty())
        throw Failure{"RetirementRequired",incompatible.front().record.subject.uid};
    std::size_t retired = 0;
    try {
        for (const auto& snapshot : incompatible) {
            const auto result = store.revokeReleased(snapshot,state.facts);
            if (result != StoreStatus::Updated)
                throw Failure{result == StoreStatus::DurabilityUnknown ? "DurabilityUnknown" :
                              result == StoreStatus::Conflict ? "Stale" : "RetirementFailed",
                              snapshot.record.subject.uid};
            ++retired;
        }
        if (retired) {
            const auto rows = store.inventory();
            require(bool(rows),"Store");
            for (const auto& row : *rows)
                if (!row.proven || !compatible(next,row.proven->record.data))
                    throw Failure{"Stale",row.uid};
        }
        save(root/"profile", target, false, &prior.targetState);
    } catch (Failure& failure) {
        failure.retired = retired;
        throw;
    } catch (...) {
        throw Failure{"Storage",{},retired};
    }
    return {{"changed",true},{"retired",retired}};
}

void Authority::transition(bool enable, MutationJournal* writer, const std::function<bool()>& saveDisable) {
    std::unique_lock guard(barrier);
    auto exclusive = lease(true);
    require(bool(exclusive), "Busy");
#ifdef FIC_MFA_V2_BACKEND
    require(routes || (writer && writer->usable() && writer->lifecycleInitialized()),"JournalWriter");
#endif
    std::optional<MutationJournal> isolated;
    if (!writer) isolated.emplace(journalPath());
    auto& journal = writer ? *writer : *isolated;
#ifdef FIC_MFA_V2_SYSTEM
    if (!routes) return transitionSystem(enable,journal,saveDisable);
#else
    (void)saveDisable;
#endif
    std::string error;
    MfaActivationStore publication(activation);
    MfaLifecycleOperations operations;
    operations.checkAuthority = [&](std::string& detail) {
        return requireInstalledPackage(detail,root/"package") && journal.proveCurrentSshMfaAuthority(detail);
    };
    if (!enable) {
        // Release depends only on the durable owners, never on a provider or profile.
        load(journal);
        auto system = journal.activeRecords(systemPolicy);
        operations.prepareRelease = [&](std::string&) { return system.size() <= 1; };
        operations.saveDisable = [&](std::string&) {
            if (readValue(root/"desired") != "DISABLE") save(root/"desired","DISABLE");
            return true;
        };
        operations.releaseSsh = [&](std::string&) { return routes->release(journal); };
        operations.acknowledgeSsh = [&](std::string&) { return routes->acknowledge(journal); };
        operations.releasePam = [&](std::string& detail) {
            if (system.empty()) {
                const auto prior = publication.read();
                return prior.status == MfaActivationReadStatus::Missing ||
                       (prior.state && !prior.state->applied);
            }
            const auto id = system.front().id;
            published(publication.publishReleased(id));
            return journal.setStatus(id,MutationStatus::RolledBack,detail);
        };
        auto result = runMfaDisable(operations);
        require(result.ok, result.saved ? "RecoveryRequired" : "ReleasePreflight");
        return;
    }
    auto state = inspect(journal);
    if (state.facts.lifecycle == Lifecycle::Applied) return;
    require(mayChangeProfile(state.facts) || state.facts.lifecycle == Lifecycle::Partial, "RecoveryRequired");
    const auto rows = MfaSubjectStore(paths,state.profile).inventory();
    require(bool(rows), "Store");
    require(std::any_of(rows->begin(),rows->end(),[&](const auto& r){ return state.confirmed(r); }),
            "BootstrapRequired");
    if (state.facts.desired == Desired::Disable) save(root/"desired",state.fingerprint);
    if (!state.generation) {
        MutationRecord record;
        record.policy = systemPolicy;
        record.resource = "capability/mfa_required";
        UndoDisablePamCapability undo;
        undo.capability = "mfa_required";
        undo.activationIdentifiers = {"fic-mfa-before","fic-mfa-empty-password-guard","fic-mfa-after"};
        record.undo.backend = MutationBackend::Pam;
        record.undo.payload = undo;
        require(journal.prepareMutation(record,state.generation,error), "SystemIntent");
    }
    const auto id = state.generation;
    const auto reference = digest(state.fingerprint + std::to_string(id));
    operations.existingSystemOwner = state.facts.system == Owner::Present;
    operations.ensureSsh = [&](std::string&) { return routes->activate(journal,reference); };
    operations.ensurePam = [&](std::string& detail) {
        published(publication.publishApplied(id,state.fingerprint,0));
        return journal.setStatus(id,MutationStatus::Applied,detail);
    };
    operations.verifyPam = [&](std::string&) {
        auto snapshot = publication.read().state;
        return snapshot && snapshot->applied && snapshot->activationIdentity == id &&
               snapshot->graphDigest == state.fingerprint;
    };
    operations.verifySsh = [&](std::string&) { return routes->applied(journal,reference); };
    require(runMfaEnable(operations).ok, "Partial");
    require(read().facts.lifecycle == Lifecycle::Applied, "RecoveryRequired");
}

#ifdef FIC_MFA_V2_SYSTEM
void Authority::transitionSystem(bool enable, MutationJournal& journal,
                                 const std::function<bool()>& saveDisable) {
    load(journal);
#ifdef FIC_MFA_V2_BACKEND
    std::optional<fic::ssh::MfaConfiguration> configuration;
    if (enable) {
        configuration = fic::ssh::captureMfaConfiguration();
        require(configuration->enabled,"PolicyDisabled");
    }
#endif
    require(journal.activeRecords(systemPolicy).empty(), "UnexpectedOwner");
#ifdef FIC_MFA_V2_SSH
    std::lock_guard sshLock(::sshResourceMutex());
    const auto sshOwners = journal.activeRecords(sshPolicy);
    require(sshOwners.size() <= 1,"SshOwner");
#else
    require(journal.activeRecords(sshPolicy).empty(),"UnexpectedOwner");
#endif
    const auto owners = journal.activeRecords(SystemLogin::policy);
    require(owners.empty() || (owners.size() == 1 && SystemLogin::owns(owners.front())), "SystemOwner");
    MfaActivationStore publication(activation);
    std::string error;
    if (!enable) {
#ifdef FIC_MFA_V2_SSH
        if (!sshOwners.empty()) {
            require(owners.size() == 1,"SystemOwner");
            const auto id = owners.front().id;
            MfaLifecycleOperations operations;
            operations.checkAuthority = [&](std::string& detail) {
                return journal.proveCurrentSshMfaAuthority(detail);
            };
            operations.prepareRelease = [&](std::string& detail) {
                const auto check = fic::ssh::releaseExperimentalSshMfa(journal,
                    sshIntent(root,id,readValue(root/"desired"),true));
                detail = check.message;
                return check.ok || check.nothingToDo;
            };
            std::optional<fic::ssh::ExperimentalSshMfaIntent> intent;
            operations.saveDisable = [&](std::string&) {
                if (saveDisable && !saveDisable()) return false;
                save(root/"desired","DISABLE");
                intent = sshIntent(root,id,"DISABLE");
                return true;
            };
            bool sshBusy = false;
            operations.releaseSsh = [&](std::string& detail) {
                const auto result = fic::ssh::releaseExperimentalSshMfa(journal,intent.value());
                detail = result.message;
                sshBusy = detail == "SSH sessions or authentication children are still present";
                return result.ok || result.nothingToDo;
            };
            operations.acknowledgeSsh = [&](std::string& detail) {
                return fic::ssh::acknowledgeExperimentalSshMfaDisable(journal,intent.value(),detail);
            };
            operations.releasePam = [&](std::string& detail) {
                published(publication.publishReleased(id));
                return SystemLogin::deactivate(root,id) &&
                    journal.setStatus(id,MutationStatus::RolledBack,detail);
            };
            const auto result = runMfaDisable(operations);
            if (!result.ok && result.saved && sshBusy)
                throw Failure{logPreflight("SshMfaPolicy","release-drain","sshd",
                    {"MfaSshSessions","SSH sessions or authentication children are still present"})};
            require(result.ok,result.saved ? "RecoveryRequired" : "ReleasePreflight");
            return;
        }
#endif
        require(!saveDisable || saveDisable(),"SaveDisable");
        save(root/"desired", "DISABLE");
        if (owners.empty()) {
            const auto prior = publication.read();
            require(prior.status == MfaActivationReadStatus::Missing ||
                    (prior.state && !prior.state->applied), "SystemOwner");
            return;
        }
        const auto id = owners.front().id;
        published(publication.publishReleased(id));
        require(SystemLogin::deactivate(root,id), "RecoveryRequired");
        require(journal.setStatus(id,MutationStatus::RolledBack,error), "Journal");
        return;
    }
    const auto state = inspect(journal);
    std::optional<std::int64_t> grace;
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
    if (SystemLogin::polkitInstalled()) {
        if (capabilities(state.profile).localDevice)
            throw Failure{logPreflight("SystemLogin","profile","polkit-1",
                {"MfaPam","the qualified polkit helper supports only OTP MFA profiles"})};
        if (!polkitAdmission())
            throw Failure{logPreflight("SystemLogin","inventory","polkit-1",
                {"MfaComponent","unproven polkit deployment or MFA runtime endpoint"})};
    }
#endif
#ifdef FIC_MFA_V2_BACKEND
    grace = configuration->unlockGraceMinutes.value_or(0);
    const auto verifyConfiguration = [&] {
        require(fic::ssh::mfaConfigurationMatches(*configuration,error),"RecoveryRequired");
    };
#endif
    if (state.facts.lifecycle == Lifecycle::Applied) {
#ifdef FIC_MFA_V2_BACKEND
        verifyConfiguration();
#ifdef FIC_MFA_V2_UNLOCK
        require(state.appliedUnlock.has_value(),"UnlockGraceRequiresAppliedAuthority");
        published(publication.noteGracePeriod(*grace));
#endif
#endif
        return;
    }
    bool canApply = mayChangeProfile(state.facts) || state.facts.lifecycle == Lifecycle::Partial;
#ifdef FIC_MFA_V2_SSH
    const auto beforeDesired = readValue(root/"desired");
    const bool sshPresent = proveSshPresence(fic::platform::makeBuildPlatformProfile(),journal);
    if (!canApply && sshPresent && sshOwners.size() == 1 && owners.size() == 1 &&
        beforeDesired == state.fingerprint && !SystemLogin::graph(root,state.generation).empty())
        canApply = bool(fic::ssh::experimentalSshMfaReference(journal,state.generation,error));
#endif
    require(canApply,"RecoveryRequired");
    const auto rows = MfaSubjectStore(paths,state.profile).inventory();
    require(bool(rows),"Store");
    require(std::any_of(rows->begin(),rows->end(),[&](const auto& row){ return state.confirmed(row); }),
            "BootstrapRequired");
    auto id = state.generation;
#ifdef FIC_MFA_V2_SSH
    const char* stage = "preview";
    if (sshPresent && !fic::ssh::applyExperimentalSshMfa(journal,sshIntent(root,id,beforeDesired,true),error,&stage)) {
        const auto failure = classifyPreflight(error, "SshPreflight", "SSH preview rejected at indicated stage");
        throw Failure{logPreflight("SshMfaPolicy", stage, "sshd", failure)};
    }
#endif
    if (!id) {
        const char* reason = nullptr;
        if (!SystemLogin::preflight(reason)) throw Failure{reason};
        MutationRecord record;
        record.policy = SystemLogin::policy;
        record.resource = "capability/mfa_v2_system_login";
        record.undo.backend = MutationBackend::Pam;
        UndoDisablePamCapability undo;
        undo.capability = "mfa_v2_system_login";
        undo.topology = PamTopologyKind::ExperimentalSystemLogin;
        undo.activationIdentifiers = {"fic-mfa-v2-login"};
        record.undo.payload = std::move(undo);
        require(journal.prepareMutation(record,id,error),"SystemIntent");
    }
    save(root/"desired",state.fingerprint);
    std::string graph, sshGraph;
#ifdef FIC_MFA_V2_SSH
    if (sshPresent) {
        MfaLifecycleOperations operations;
        operations.existingSystemOwner = !owners.empty();
        operations.checkAuthority = [&](std::string& detail) {
            return journal.proveCurrentSshMfaAuthority(detail);
        };
        const auto intent = sshIntent(root,id,state.fingerprint);
        operations.ensureSsh = [&](std::string& detail) {
            return fic::ssh::applyExperimentalSshMfa(journal,intent,detail);
        };
        operations.ensurePam = [&](std::string&) { return SystemLogin::activate(root,id); };
        operations.verifyPam = [&](std::string&) {
            graph = SystemLogin::graph(root,id);
            return !graph.empty();
        };
        operations.verifySsh = [&](std::string& detail) {
            // PAM publication changes the closed SSH snapshot. Re-activate
            // against fresh inputs; never publish the first SSH receipt.
            if (!fic::ssh::applyExperimentalSshMfa(journal,intent,detail)) return false;
            sshGraph = liveSshProof(journal,id,detail);
            return !sshGraph.empty();
        };
        const auto enabled = runMfaEnable(operations);
        if (!enabled.ok) {
            // Lifecycle diagnostics contain proof/activation errors only,
            // not PAM conversations or enrollment material.
            auto detail = enabled.detail.substr(0,512);
            for (auto& ch : detail)
                if (static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f) ch = ' ';
            syslog(LOG_NOTICE,"FIC experimental System/SSH MFA enable: %s",detail.c_str());
        }
        require(enabled.ok,"Partial");
    } else
#endif
    {
        require(SystemLogin::activate(root,id),"Partial");
        graph = SystemLogin::graph(root,id);
        require(!graph.empty(),"SystemTopology");
    }
#ifdef FIC_MFA_V2_BACKEND
    verifyConfiguration();
#endif
    published(publication.publishApplied(id,digest(state.fingerprint + graph + sshGraph),grace));
    require(journal.setStatus(id,MutationStatus::Applied,error),"Journal");
    require(inspect(journal).facts.lifecycle == Lifecycle::Applied,"RecoveryRequired");
}
#endif

MfaEnrollmentFlow::Source Authority::source(const State& initial, Subject subject,
                                            std::function<bool()> live) {
    return {barrier, [this,initial,subject,live] {
        try {
            auto now = read();
            if (live() && now.available() && now.generation == initial.generation &&
                now.fingerprint == initial.fingerprint && now.appliedGraph == initial.appliedGraph &&
                now.appliedSshGraph == initial.appliedSshGraph && now.facts.lifecycle == initial.facts.lifecycle)
                return EnrollmentAuthority{subject,now.profile,now.facts.lifecycle,now.generation,Administrator{true}};
        } catch (...) {}
        return EnrollmentAuthority{};
    }, [this] { return lease(false); }};
}
}
