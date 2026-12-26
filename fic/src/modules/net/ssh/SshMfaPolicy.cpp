#include "modules/net/ssh/SshMfaPolicy.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"

#include "modules/identity_access/pam/PamMfaTopology.h"
#include "modules/identity_access/pam/MfaAdmissionWorkers.h"
#include "modules/net/ssh/SshConfigTransaction.h"
#include "modules/net/ssh/SshConfigSyntax.h"
#include "modules/net/ssh/SshManagedBlock.h"
#include "modules/net/ssh/SshResourceLock.h"
#include "rollback/DaemonMutationJournal.h"
#include "service/ssh/SshVerifiedInputClosure.h"

#include <fic/core/config/ConfigAuthority.h>
#include <fic/core/config/ConfigFileHandler.h>
#include <fic/core/config/ModuleConfigFileHandler.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <linux/magic.h>
#include <sys/vfs.h>

namespace fic::ssh {
namespace {

using namespace fic::service::ssh;
using namespace fic::identity::pam;
using namespace fic::rollback;
using Adapter = SshVerifiedActivationAdapter;
using Requirement = SshVerifiedActivationRequest::MfaRequirement;
constexpr char servicePath[] = "/etc/pam.d/fic-sshd-mfa";
constexpr char slotPath[] = "/etc/pam.d/fic-mfa-ssh-auth";
const PolicyRef policy{"NET", "SshEdit", sshMfaPolicy};
// The stock listener exits on verified restart. A pre-auth session can
// survive as an orphan, so inspect it again after listener replacement.
// RELEASE retains the stricter check before it detaches dedicated files.
void proveSshEnableBoundary(const std::map<std::string, std::string>& service) {
    const auto& main = service.at("MainPID");
    bool seen = false;
    const bool clear = admission::inspectWorkers(
        {"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"},
        [&](const std::string& binary, const auto& pid, const auto& task) {
            if (binary == "/usr/sbin/sshd") {
                if (pid != main || !admission::auditSession(task,false)) return false;
                seen = true;
                return true;
            }
            return binary == "/usr/lib/openssh/sshd-session" && admission::auditSession(task,true);
        });
    if (!clear || !seen) throw std::runtime_error("SSH authentication in progress or worker identity unproven");
}

void proveSshChildrenDrained(const std::map<std::string, std::string>&);

void require(bool condition, const std::string& error) {
    if (!condition) throw std::runtime_error(error);
}

std::string digest(const std::string& bytes) {
    return fic::core::ContentDigest::sha256Hex(bytes);
}

MfaConfiguration captureConfiguration() {
    MfaConfiguration result;
    const auto directory = fic::core::FicRuntimePaths::get().configDir;
    fic::core::ConfigAuthorityIdentity authority;
    std::string error;
    require(fic::core::productionConfigAuthority(authority, error) &&
            fic::core::proveConfigDirectory(directory, authority, error), error);
    const auto read = [&](const char* name, std::string& path, AtomicTargetState& state) {
        path = (directory / name).string();
        const auto trusted = fic::core::readSecureFileBounded(path,
            fic::core::configAuthorityExpectation(authority), fic::core::MAX_WORKING_CONFIG_BYTES);
        require(trusted.status == fic::core::SecureStateReadStatus::Proven,
                "MFA authoritative configuration is absent or untrusted: " + path);
        state = trusted.targetState;
    };
    read("IDENTITY_ACCESS.conf", result.identityPath, result.identity);
    read("NET.conf", result.netPath, result.net);
    // Parse the sole desired-state declaration without normalizing missing/unknown
    // values to DISABLE. No legacy NET key or migration/adoption path.
    unsigned statuses = 0;
    std::istringstream lines(result.identity.content);
    for (std::string line; std::getline(lines, line);) {
        line.resize(std::min(line.size(), line.find('#')));
        const auto equals = line.find('=');
        if (equals == std::string::npos) continue;
        auto key = line.substr(0, equals);
        auto value = line.substr(equals + 1);
        const auto trim = [](std::string& text) {
            const auto first = text.find_first_not_of(" \t\r");
            text = first == std::string::npos ? "" : text.substr(first, text.find_last_not_of(" \t\r") - first + 1);
        };
        trim(key); trim(value);
        if (key != "mfa_required.status") continue;
        require(++statuses == 1 && (value == "ENABLE" || value == "DISABLE"),
                "MFA status declaration is ambiguous or invalid");
        result.enabled = value == "ENABLE";
    }
    require(statuses == 1, "MFA status declaration is missing");
    ModuleConfigFileHandler identity("IDENTITY_ACCESS");
    require(identity.loadConfig(), "MFA authoritative IDENTITY_ACCESS configuration load failed");
    require(AtomicFileWriter::targetStateMatches(result.identityPath, result.identity, &error), error);
    if (identity.hasConfiguredValue("mfa_unlock_grace_period")) {
        result.unlockGraceMinutes = parseUnlockGracePeriod(
            identity.getPolicyValue("mfa_unlock_grace_period"));
    }
    ConfigFileHandler net(result.netPath, "=");
    require(net.loadConfig() && AtomicFileWriter::targetStateMatches(result.netPath, result.net, &error), error);
    for (const auto* id : {"ssh_root_login", "ssh_pubkey_auth", "ssh_use_pam", "ssh_max_auth_tries", "ssh_port"}) {
        const auto status = net.getValue(std::string(id) + ".status");
        require(status.empty() || status == "DISABLE" || status == "ENABLE",
                std::string("invalid SSH policy status: ") + id);
        if (status == "ENABLE") result.ordinary.emplace(id, net.getValue(std::string(id) + ".value"));
    }
    service::ssh::detail::validatePolicies(result.ordinary, SshActivationIntent::ConfigurationRelease);
    if (result.enabled) for (const auto* id : {"ssh_pubkey_auth", "ssh_use_pam"}) {
        const auto selected = result.ordinary.find(id);
        require(selected == result.ordinary.end() || selected->second == "yes",
                std::string("enabled SSH policy conflicts with required MFA: ") + id);
    }
    require(mfaConfigurationMatches(result, error), error);
    return result;
}

Requirement discoverRequirement(const fic::platform::PlatformProfile& platform) {
    PamConfiguration config(platform.pam);
    PamEffectiveStack stack;
    std::string error;
    require(config.buildEffectiveStack("sshd", PamManagementGroup::Auth, stack, error), error);
    const auto has = [](const auto& self, const auto& entries, const std::string& module) -> bool {
        return std::any_of(entries.begin(), entries.end(), [&](const auto& entry) {
            return entry.rule.module == module || self(self, entry.substack, module);
        });
    };
    Requirement requirement;
    requirement.sssd = has(has, stack.entries, "pam_sss.so");
    if (has(has, stack.entries, "pam_faillock.so")) {
        requirement.faillock = detectPamFaillockStrategy(stack, error);
        require(requirement.faillock.has_value(), "SSH MFA faillock strategy unproven: " + error);
    }
    return requirement;
}

std::string strategy(const Requirement& requirement) {
    if (!requirement.faillock) return {};
    switch (*requirement.faillock) {
    case fic::platform::PamFaillockStrategy::PreauthRequired: return "preauth_required";
    case fic::platform::PamFaillockStrategy::PreauthRequisite: return "preauth_requisite";
    case fic::platform::PamFaillockStrategy::Authsucc:
        throw std::runtime_error("SSH MFA is incompatible with authsucc; select preauth_required or preauth_requisite before enabling MFA; strategy was not changed");
    }
    throw std::runtime_error("unsupported SSH MFA faillock strategy");
}

AtomicTargetState proveOwnedPam(const char* path, const SshMfaPamFile& file) {
    std::string error;
    fic::core::SecureStateFileExpectation expected;
    expected.owner = 0;
    expected.group = 0;
    expected.exactMode = 0644;
    expected.parentOwner = 0;
    expected.requireSingleLink = true;
    const auto current = fic::core::readSecureFileBounded(path, expected, 1024 * 1024);
    require(file.receipt && file.receipt->durable && current.status == fic::core::SecureStateReadStatus::Proven &&
            static_cast<std::uint64_t>(current.targetState.identity.device) == file.receipt->device &&
            static_cast<std::uint64_t>(current.targetState.identity.inode) == file.receipt->inode &&
            digest(current.content) == file.targetSha256,
            std::string("RecoveryRequired: SSH MFA ownership or content changed at ") + path);
    return current.targetState;
}

SshMfaReference ownedMfaReference(const UndoReleaseSshMfa& owned) {
    const auto service = proveOwnedPam(servicePath, owned.service);
    const auto slot = proveOwnedPam(slotPath, owned.authSlot);
    Requirement requirement{owned.sssd, std::nullopt};
    if (owned.experimentalGeneration) requirement.factor = SshPamFactor::ExperimentalV2;
    if (!owned.faillock.empty()) {
        requirement.faillock = fic::platform::parsePamFaillockStrategy(owned.faillock);
        require(requirement.faillock.has_value() &&
                *requirement.faillock != fic::platform::PamFaillockStrategy::Authsucc,
                "RecoveryRequired: invalid SSH MFA faillock strategy");
    }
    auto sources = Adapter::captureMfaPamSources(requirement);
    std::string error;
    require(AtomicFileWriter::targetStateMatches(servicePath, service, &error) &&
            AtomicFileWriter::targetStateMatches(slotPath, slot, &error), error);
    return sources;
}

}

MfaConfiguration captureMfaConfiguration() { return captureConfiguration(); }
bool mfaConfigurationMatches(const MfaConfiguration& configuration, std::string& error) {
    return AtomicFileWriter::targetStateMatches(configuration.identityPath, configuration.identity, &error) &&
           AtomicFileWriter::targetStateMatches(configuration.netPath, configuration.net, &error);
}

std::optional<fic::service::ssh::SshMfaReference> requiredMfaForOperation(
    const fic::rollback::MutationJournal& journal, const std::string& path,
    const AtomicTargetState& generation,
    std::optional<AtomicTargetState>* identityGeneration) {
    const auto platform = fic::platform::makeBuildPlatformProfile();
    if (platform.id != "debian-13") return {};
    require(journal.usable(), "SSH MFA policy requires healthy journal");
    const auto active = journal.activeRecords(policy);
    std::string error;
    const auto desired = captureMfaConfiguration();
    require(path == desired.netPath && AtomicFileWriter::targetStateMatches(path, generation, &error),
            "ordinary SSH configuration generation changed: " + error);
    if (identityGeneration) {
        if (*identityGeneration)
            require(AtomicFileWriter::targetStateMatches(desired.identityPath, **identityGeneration, &error),
                    "MFA desired generation changed: " + error);
        else *identityGeneration = desired.identity;
    }
    if (active.empty() && !desired.enabled) return {};
    require(journal.proveCurrentSshMfaAuthority(error), "RecoveryRequired: SSH MFA journal is unproven: " + error);
    if (active.empty() && desired.enabled &&
        journal.activeRecords({"IDENTITY_ACCESS","PAM","mfa_v2_system_login"}).empty() &&
        journal.activeRecords({"IDENTITY_ACCESS","PAM","mfa_required"}).empty())
        throw std::runtime_error("SSH operation blocked: MFA ENABLE requested but no MFA ownership recorded; apply MFA first");
    require(active.size() == 1 && desired.enabled,
            "RecoveryRequired: SSH MFA desired state and journal ownership disagree");
    const auto* owned = std::get_if<UndoReleaseSshMfa>(&active.front().undo.payload);
    require(owned && !owned->experimentalGeneration && owned->phase == SshMfaPhase::Applied,
            "RecoveryRequired: SSH MFA has an unfinished operation");
    SshConfigFileHandler config(platform.ssh.configPath.string());
    require(config.loadConfig() && planSshMfaManagedBlock(config.lines(), true, true, error),
            "RecoveryRequired: SSH MFA managed blocks are unproven: " + error);
    return ownedMfaReference(*owned);
}

bool proveSshMfaPrepareUninstall(const MutationJournal& journal, std::string& error) {
    if (!journal.proveCurrentSshMfaAuthority(error)) return false;
    const auto active = journal.activeRecords(policy);
    if (active.empty()) return true;
    const auto* owned = std::get_if<UndoReleaseSshMfa>(&active.front().undo.payload);
    if (active.size() != 1 || !owned || owned->phase != SshMfaPhase::Applied ||
        !active.front().error.empty()) {
        error = "RecoveryRequired: unfinished or ambiguous SSH MFA ownership";
        return false;
    }
    return true;
}

void proveSshMfaUninstallReleased(const MutationJournal& journal,
                                 std::optional<AtomicTargetState>& generation) {
    require(journal.activeRecords(policy).empty(), "RecoveryRequired: SSH MFA ownership is still active");
    const auto path = (fic::core::FicRuntimePaths::get().configDir / "NET.conf").string();
    std::string error;
    if (!generation) {
        AtomicTargetState first;
        require(AtomicFileWriter::captureTargetState(path, first, &error) &&
                first.owner == 0 && (first.mode & 0022) == 0, "trusted NET.conf unavailable: " + error);
        generation = std::move(first);
    }
    const auto desired = captureMfaConfiguration();
    require(path == desired.netPath && AtomicFileWriter::targetStateMatches(path, *generation, &error), error);
}

static bool applySshMfaImpl(MutationJournal& ownership, const MfaConfiguration& desired,
                           const ExperimentalSshMfaIntent* experimental, std::string& diagnostic,
                           const char** preflightStage = nullptr) {
    const auto stage = [&](const char* name) { if (preflightStage) *preflightStage = name; };
    stage("policy-authority");
    const auto proveDesired = [&](std::string& error) {
        return experimental ? (experimental->systemGeneration || experimental->previewOnly) &&
                              experimental->proveDesired && experimental->proveDesired(error)
                            : desired.enabled && mfaConfigurationMatches(desired,error);
    };
    MutationId id = 0;
    bool offeredPublication = false;
    MutationJournal* journal = nullptr;
    try {
        const auto platform = fic::platform::makeBuildPlatformProfile();
        require(platform.id == "debian-13", "SSH MFA is unsupported on this platform");
        std::string error, path;
        AtomicTargetState generation;
        path = desired.netPath;
        generation = desired.net;
        require(proveDesired(error),
                "MFA is no longer enabled in the authoritative configuration: " + error);
        journal = &ownership;
        const auto recheck = [&] {
            require(proveDesired(error) &&
                    journal->proveCurrentSshMfaAuthority(error),
                    "SSH MFA policy configuration or journal changed: " + error);
        };
        stage("authority-recheck");
        recheck();
        for (const auto& record : journal->records())
            if (record.isActive() && record.policy != policy && record.undo.backend == MutationBackend::Ssh)
                require(record.status != MutationStatus::Prepared &&
                        (!std::holds_alternative<UndoRemoveSshManagedPolicy>(record.undo.payload) ||
                         !sshTransitionPending(std::get<UndoRemoveSshManagedPolicy>(record.undo.payload))),
                        "RecoveryRequired: another SSH transaction is pending");
        stage("ssh-config-read");
        const auto main = platform.ssh.configPath.string();
        SshConfigFileHandler config(main);
        require(config.loadConfig() && config.loadSnapshot(), "SSH main configuration unavailable");
        const auto before = *config.loadSnapshot();
        stage("ownership");
        const auto active = journal->activeRecords(policy);
        const bool alreadyOwned = !active.empty();
        require(!experimental || experimental->systemGeneration || !alreadyOwned,
                "generation-free preflight cannot adopt an existing owner");
        if (alreadyOwned) {
            const auto proof = experimental
                ? experimentalSshMfaReference(*journal, experimental->systemGeneration, error)
                : std::nullopt;
            const auto reference = experimental
                ? (proof ? std::optional<SshMfaReference>(proof->reference) : std::nullopt)
                : requiredMfaForOperation(*journal, path, generation);
            require(reference.has_value(), "SSH MFA journal ownership unproven");
            stage("reference");
            auto request = Adapter::captureReference({}, digest(before.content),
                SshActivationIntent::ConfigurationRelease, &*reference);
            std::string mixedProfile;
            if (experimental && reference->requirement.sssd) {
                stage("mixed-identity");
                require(bool(experimental->admitMixedIdentity),"experimental mixed identity admission unavailable");
                mixedProfile = experimental->admitMixedIdentity();
                const auto& prior = proof->owner.runtimeFacts;
                require(!mixedProfile.empty() && prior.count("mixed_identity_profile") &&
                        prior.at("mixed_identity_profile") == mixedProfile,
                        "experimental mixed identity profile changed or is unproven; release required");
            }
            stage("service-admission");
            const auto admission = Adapter::admitMfaPlan(request, experimental != nullptr);
            stage("session-drain");
            if (experimental) proveSshEnableBoundary(admission.service);
            if (experimental && experimental->previewOnly) {
                stage("release-preview");
                const auto preview = Adapter::validateReleasePlan(request, admission, before.content);
                require(preview.success(),preview.diagnostic);
                stage("authority-recheck");
                recheck();
                return true;
            }
            recheck();
            const auto result = Adapter::releaseConfiguration(request, admission);
            require(result.success(), result.diagnostic);
            if (experimental) {
                proveSshEnableBoundary(result.runtimeEvidence);
            }
            recheck();
            if (experimental) {
                auto facts = result.observedFacts();
                if (!mixedProfile.empty()) facts.emplace("mixed_identity_profile",mixedProfile);
                require(journal->refreshExperimentalSshMfa(active.front().id,
                    experimental->systemGeneration,facts,error),error);
            }
            return true;
        }
        stage("ssh-config-plan");
        require(planSshMfaManagedBlock(config.lines(), false, true, error), error);
        const auto planned = config.pendingContent();
        stage("pam-requirement");
        auto requirement = discoverRequirement(platform);
        if (experimental) requirement.factor = SshPamFactor::ExperimentalV2;
        (void)strategy(requirement); // compatibility gate before adapter admission or journal prepare
        stage("pam-sources");
        const auto pam = Adapter::captureMfaPamSources(requirement);
        stage("input-closure");
        auto baseline = Adapter::captureFirstMfaReference({}, digest(before.content), pam);
        std::string mixedProfile;
        if (experimental && requirement.sssd) {
            stage("mixed-identity");
            require(bool(experimental->admitMixedIdentity),"experimental mixed identity admission unavailable");
            mixedProfile = experimental->admitMixedIdentity();
            require(!mixedProfile.empty(),"experimental SSH MFA v2: mixed identity admission failed");
        }
        stage("service-admission");
        const auto admission = Adapter::admitMfaPlan(baseline, experimental != nullptr);
        stage("session-drain");
        if (experimental) proveSshEnableBoundary(admission.service);
        stage("pam-candidate");
        PamSshMfaCandidate candidate;
        require(buildDebian13SshMfaCandidate(platform, requirement.sssd, requirement.faillock, candidate, error, requirement.factor), error);
        stage("plan-validation");
        const auto preflight = Adapter::validateMfaPlan(baseline, admission, planned, requirement, &candidate);
        require(preflight.success(), preflight.diagnostic);
        stage("authority-recheck");
        recheck();
        stage("ssh-config-recheck");
        require(AtomicFileWriter::targetStateMatches(main, before, &error), error);
        if (experimental && experimental->previewOnly) return true;
        UndoReleaseSshMfa plan;
        plan.sssd = requirement.sssd;
        if (experimental) plan.experimentalGeneration = experimental->systemGeneration;
        plan.faillock = strategy(requirement);
        plan.service.targetSha256 = digest(candidate.service);
        plan.authSlot.targetSha256 = digest(candidate.authSlot);
        plan.beforeSshSha256 = digest(before.content);
        plan.targetSshSha256 = digest(planned);
        require(journal->prepareSshMfa(plan, id, error), error);
        const auto firstPublicationAdmission = Adapter::admitMfaPlan(baseline);
        require(firstPublicationAdmission.service == admission.service, "SSH service changed before PAM publication");
        const auto install = [&](const char* file, const std::string& bytes, bool service) {
            recheck();
            AtomicWriteOptions options;
            options.createIfMissing = true;
            options.exclusiveCreate = true;
            options.rejectSymlink = true;
            options.fileMode = 0644;
            options.fileOwner = 0;
            options.fileGroup = 0;
            options.beforePublish = [&](const AtomicTargetState& staged, std::string& detail) {
                offeredPublication = true;
                return journal->noteSshMfaPamReceipt(id, service, staged, false, detail) &&
                       proveDesired(detail) &&
                       journal->proveCurrentSshMfaAuthority(detail);
            };
            AtomicWriteResult result;
            require(AtomicFileWriter::writeWithResult(file, bytes, options, &error, &result) &&
                    result.installed && result.durabilityConfirmed && result.installedTargetState, error);
            require(journal->noteSshMfaPamReceipt(id, service, *result.installedTargetState, true, error), error);
        };
        install(slotPath, candidate.authSlot, false);
        install(servicePath, candidate.service, true);
        auto staged = baseline;
        for (auto& root : staged.reference.paths)
            if (root.path == "/etc/pam.d") {
                root.manifest.emplace(mfaSshAuthSlot, plan.authSlot.targetSha256);
                root.manifest.emplace(mfaSshService, plan.service.targetSha256);
            }
        staged.observedMetadata.clear();
        const auto stagedAdmission = Adapter::admitMfaPlan(staged);
        auto metadata = staged.observedMetadata;
        metadata.erase(std::string("entry:") + slotPath);
        metadata.erase(std::string("entry:") + servicePath);
        require(metadata == baseline.observedMetadata && admission.service == stagedAdmission.service,
                "SSH/PAM baseline generation changed during PAM publication");
        const auto installedPlan = Adapter::validateMfaPlan(staged, stagedAdmission, planned, requirement);
        require(installedPlan.success(), installedPlan.diagnostic);
        recheck();
        const auto written = restoreSshConfigContentIfCurrentState(main, planned, before, error,
            [&](const AtomicTargetState&, std::string& detail) {
                return proveDesired(detail) &&
                       journal->proveCurrentSshMfaAuthority(detail);
            });
        if (written.installed && written.installedState)
            require(journal->noteSshMfaPublication(id, *written.installedState, written.durable, error), error);
        require(written.installed && written.durable && written.installedState, error);
        recheck();
        auto target = staged;
        target.mfa = requirement;
        target.observedMetadata.clear();
        for (auto& root : target.reference.paths)
            if (root.path == main) root.sha256 = digest(planned);
        const auto finalAdmission = Adapter::admitMfaPlan(target);
        staged.mfa = requirement;
        require(Adapter::sameInputGeneration(staged, target, true) &&
                stagedAdmission.service == finalAdmission.service, "SSH/PAM generation changed after SSH publication");
        const auto result = Adapter::releaseConfiguration(target, finalAdmission);
        require(result.success(), result.diagnostic);
        recheck();
        auto facts = result.observedFacts();
        if (!mixedProfile.empty()) facts.emplace("mixed_identity_profile",mixedProfile);
        require(AtomicFileWriter::targetStateMatches(main, *written.installedState, &error) &&
                journal->commitSshMfaEnable(id, facts, error), error);
        // Record the verified listener even if an old login raced the restart.
        // This leaves a retryable SSH owner. System authority must still wait
        // for the worker barrier before it can publish Applied.
        if (experimental) proveSshEnableBoundary(result.runtimeEvidence);
        return true;
    } catch (const std::exception& failure) {
        std::string error;
        if (id && journal && !offeredPublication && journal->abortSshMfaNoEffect(id, error)) id = 0;
        diagnostic = (id ? "RecoveryRequired: " : "") + std::string(failure.what());
        return false;
    }
}

bool applySshMfa(MutationJournal& journal, const MfaConfiguration& desired, std::string& error) {
    return applySshMfaImpl(journal, desired, nullptr, error);
}
bool applyExperimentalSshMfa(MutationJournal& journal, const ExperimentalSshMfaIntent& intent,
                             std::string& error, const char** preflightStage) {
    return applySshMfaImpl(journal, {}, &intent, error, preflightStage);
}
std::optional<ExperimentalSshMfaProof> experimentalSshMfaReference(
    MutationJournal& journal, std::uint64_t generation, std::string& error) {
    try {
        require(generation && journal.proveCurrentSshMfaAuthority(error),error);
        const auto active = journal.activeRecords(policy);
        require(active.size() == 1, "experimental SSH MFA owner unavailable");
        const auto* owned = std::get_if<UndoReleaseSshMfa>(&active.front().undo.payload);
        require(owned && owned->experimentalGeneration == generation &&
                owned->phase == SshMfaPhase::Applied && active.front().error.empty(),
                "experimental SSH MFA owner does not match the System generation");
        SshConfigFileHandler config(fic::platform::makeBuildPlatformProfile().ssh.configPath.string());
        require(config.loadConfig() && planSshMfaManagedBlock(config.lines(), true, true, error),error);
        const auto snapshot = config.loadSnapshot();
        require(snapshot && owned->sshPublication && owned->sshPublication->durable,
                "durable experimental SSH main receipt is missing");
        const auto& publication = *owned->sshPublication;
        require(snapshot->identity.device == publication.device &&
                snapshot->identity.inode == publication.inode &&
                snapshot->mode == publication.mode && snapshot->owner == publication.owner &&
                snapshot->group == publication.group &&
                digest(snapshot->content) == publication.sha256 &&
                publication.sha256 == owned->targetSshSha256,
                "experimental SSH main changed outside the owned publication");
        return ExperimentalSshMfaProof{ownedMfaReference(*owned), *owned};
    } catch (const std::exception& failure) { error = failure.what(); return std::nullopt; }
}

namespace {

void proveSshChildrenDrained(const std::map<std::string, std::string>& service) {
    const auto pid = service.at("MainPID");
    require(!pid.empty() && pid != "0", "SSH listener identity unavailable");
    struct statfs proc {};
    require(::statfs("/proc", &proc) == 0 && proc.f_type == PROC_SUPER_MAGIC,
            "trusted SSH process inventory unavailable");
    struct stat running {}, installed {};
    require(::stat(("/proc/" + pid + "/exe").c_str(), &running) == 0 &&
            ::stat("/usr/sbin/sshd", &installed) == 0 &&
            running.st_dev == installed.st_dev && running.st_ino == installed.st_ino,
            "SSH listener executable changed before PAM detach");
    bool seenMain = false;
    for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
        const auto name = entry.path().filename().string();
        if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
        std::ifstream comm(entry.path() / "comm");
        std::string process;
        if (!std::getline(comm, process)) {
            require(!std::filesystem::exists(entry.path()), "SSH process inventory unprovable");
            continue;
        }
        if (name == pid) seenMain = process == "sshd";
        else require(process.rfind("sshd", 0) != 0,
                     "SSH sessions or authentication children are still present");
    }
    require(seenMain, "SSH main process changed during child inventory");
}

void proveNoForeignPamReferences(const fic::platform::PamPlatformConfig& pam) {
    std::vector<PamRule> rules;
    std::string error;
    require(PamConfiguration::readReferenceInventory(pam.configDirectories,0,rules,error),error);
    for(const auto& rule:rules) {
        if(rule.source==slotPath||rule.source==servicePath)continue;
        require(std::filesystem::path(rule.includeTarget).filename()!=mfaSshAuthSlot&&
                std::filesystem::path(rule.includeTarget).filename()!=mfaSshService&&
                std::filesystem::path(rule.module).filename()!="pam_fic_ssh_stage.so",
                "foreign PAM source references dedicated SSH MFA configuration");
    }
}

void proveReleasedImage(const UndoReleaseSshMfa& owned, const std::string& main, bool pamAbsent = true) {
    std::string error;
    AtomicTargetState installed;
    require(owned.sshPublication && AtomicFileWriter::captureTargetState(main, installed, &error), error);
    const auto& receipt = *owned.sshPublication;
    require(static_cast<std::uint64_t>(installed.identity.inode) == receipt.inode &&
            static_cast<std::uint64_t>(installed.identity.device) == receipt.device &&
            installed.mode == receipt.mode && installed.owner == receipt.owner && installed.group == receipt.group &&
            digest(installed.content) == receipt.sha256,
            "RecoveryRequired: released SSH configuration changed");
    if (pamAbsent) require(AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(servicePath, &error) &&
            AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(slotPath, &error), error);
}

}

static SshRollbackResult releaseSshMfaImpl(MutationJournal& journal, const SshMfaReleaseIntent& intent,
                                            const ExperimentalSshMfaIntent* experimental) {
    SshRollbackResult result;
    bool pending = false;
    const bool uninstall = intent.context == SshReleaseContext::Uninstall;
    try {
        const auto platform = fic::platform::makeBuildPlatformProfile();
        const auto main = platform.ssh.configPath.string();
        require(platform.id == "debian-13" && journal.usable(), "SSH MFA release unsupported or journal unavailable");
        const auto active = journal.activeRecords(policy);
        SshConfigFileHandler sshConfig(main);
        std::string error;
        const auto proveFence = [&] (std::string& detail) {
            return !uninstall || (intent.uninstallFence && intent.uninstallFence(detail));
        };
        require(proveFence(error), "SSH MFA uninstall fence unavailable: " + error);
        const auto desired = experimental ? MfaConfiguration{} : captureMfaConfiguration();
        const auto proveDesired = [&](std::string& detail) {
            return experimental ? experimental->systemGeneration && experimental->proveDesired &&
                                  experimental->proveDesired(detail)
                : intent.path == desired.netPath && mfaConfigurationMatches(desired,detail) &&
                  AtomicFileWriter::targetStateMatches(intent.path, intent.generation,&detail);
        };
        require(proveDesired(error),error);
        require(experimental || uninstall || intent.previewOnly || !desired.enabled,
                "SSH MFA release requires durable unified DISABLE");
        require(sshConfig.loadConfig() && sshConfig.loadSnapshot(), "SSH main configuration unavailable");
        if (active.empty()) {
            require(planSshMfaManagedBlock(sshConfig.lines(), false, false, error), error);
            for (const auto* path : {slotPath, servicePath})
                require(AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(path, &error),
                        "unowned dedicated PAM target: " + error);
            result.nothingToDo = true;
            return result;
        }
        require(active.size() == 1, "ambiguous SSH MFA ownership");
        const auto& record = active.front();
        const auto* owned = std::get_if<UndoReleaseSshMfa>(&record.undo.payload);
        require(owned && record.error.empty() && owned->experimentalGeneration ==
                (experimental ? experimental->systemGeneration : 0), "SSH MFA journal provenance unavailable");
        require(journal.proveCurrentSshMfaAuthority(error), "RecoveryRequired: SSH MFA journal is unproven: " + error);
        const auto recheck = [&] {
            require(proveFence(error) && proveDesired(error),
                    "SSH MFA release authority changed: " + error);
            require(journal.proveCurrentSshMfaAuthority(error), "SSH MFA journal is unproven: " + error);
        };
        auto survivingPolicies = intent.survivingPolicies;
        if (uninstall) {
            // Saved values may differ from applied ownership. Verify the
            // actual ordinary blocks that this MFA transaction preserves.
            SshManagedModel model;
            require(parseSshManagedModel(sshConfig.lines(), model, error) == SshManagedParseStatus::Ok, error);
            for (const auto& block : model.policies) {
                if (sshPolicyDirectiveSemantics(block.name) == SshDirectiveSemantics::Unsupported) continue;
                const auto parsed = parseSshConfigLine(block.directiveLine);
                require(parsed.ok && parsed.hasDirective &&
                        normalizeSshKeyword(parsed.directive.keyword) ==
                            normalizeSshKeyword(sshPolicyDirectiveKeyword(block.name)),
                        "unproven surviving SSH block: " + block.name);
                survivingPolicies.emplace(block.name, joinSshArguments(parsed.directive.arguments));
            }
        }
        if (owned->phase == SshMfaPhase::SshReleased) {
                pending = true;
                proveReleasedImage(*owned, main, false);
                const auto checkRemaining = [&](const char* path, const SshMfaPamFile& file, bool remove) {
                    if (std::filesystem::exists(path)) {
                        const auto state = proveOwnedPam(path, file);
                        if (remove) {
                            AtomicRemoveResult removed;
                            require(AtomicFileWriter::removeIfCurrentState(path, state, &error, &removed) &&
                                    removed.removed && removed.durabilityConfirmed, error);
                        }
                    } else require(AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(path, &error), error);
                };
                checkRemaining(servicePath, owned->service, false);
                checkRemaining(slotPath, owned->authSlot, false);
                auto source = Adapter::captureReference(survivingPolicies, owned->targetSshSha256,
                                                               SshActivationIntent::ConfigurationRelease);
                const auto admission = Adapter::admitMfaPlan(source);
                const auto preview = Adapter::validateReleasePlan(source, admission, sshConfig.loadSnapshot()->content);
                require(preview.success(), preview.diagnostic);
                if (!experimental || !intent.previewOnly) proveSshChildrenDrained(admission.service);
                proveNoForeignPamReferences(platform.pam);
                recheck();
                if (intent.previewOnly) { result.ok = true; return result; }
                const auto activated = Adapter::releaseConfiguration(source, admission);
                require(activated.success(), activated.diagnostic);
                proveSshChildrenDrained(activated.runtimeEvidence);
                recheck();
                proveNoForeignPamReferences(platform.pam);
                checkRemaining(servicePath, owned->service, true);
                checkRemaining(slotPath, owned->authSlot, true);
                proveReleasedImage(*owned, main);
                require(intent.previewOnly || (uninstall ? journal.commitSshMfaUninstallRelease(record.id, error)
                    : journal.finishSshMfaRelease(record.id, error)), error);
                result.ok = true;
                result.message = "verified SSH MFA package release acknowledged";
                return result;
        }
        if (!uninstall && owned->phase == SshMfaPhase::AwaitingDisable) {
            proveReleasedImage(*owned, main);
            result.ok = true;
            result.message = "verified SSH MFA release awaits durable DISABLE";
            return result;
        }
        require(owned->phase == SshMfaPhase::Applied, "RecoveryRequired: unresolved SSH MFA transition");
        for (const auto& other : journal.records())
            if (other.id != record.id && other.undo.backend == MutationBackend::Ssh && other.isActive())
                require(other.status != MutationStatus::Prepared, "RecoveryRequired: another SSH operation is pending");
        const auto slot = proveOwnedPam(slotPath, owned->authSlot);
        const auto service = proveOwnedPam(servicePath, owned->service);
        const auto mfa = ownedMfaReference(*owned);
        const auto before = *sshConfig.loadSnapshot();
        require(planSshMfaManagedBlock(sshConfig.lines(), true, false, error), error);
        const auto planned = sshConfig.pendingContent();
        auto baseline = Adapter::captureReference(survivingPolicies, digest(before.content),
            SshActivationIntent::ConfigurationRelease, &mfa);
        const auto admission = Adapter::admitMfaPlan(baseline);
        // Preview proves ownership without detaching anything. The experimental
        // coordinator must be able to save DISABLE and close all pending grants
        // even while an SSH worker exists; the actual release still drains.
        if (!experimental || !intent.previewOnly) proveSshChildrenDrained(admission.service);
        proveNoForeignPamReferences(platform.pam);
        const auto preview = Adapter::validateMfaPlan(baseline, admission, planned, std::nullopt);
        require(preview.success(), preview.diagnostic);
        recheck();
        auto fresh = Adapter::captureReference(survivingPolicies, digest(before.content),
            SshActivationIntent::ConfigurationRelease, &mfa);
        require(Adapter::sameInputGeneration(baseline, fresh, false), "SSH MFA release sources changed before publication");
        if (intent.previewOnly) {
            result.ok = true;
            return result;
        }
        require(journal.beginSshMfaRelease(record.id, digest(before.content), digest(planned), error), error);
        pending = true;
        const auto written = restoreSshConfigContentIfCurrentState(main, planned, before, error,
            [&](const AtomicTargetState&, std::string& detail) {
                return proveFence(detail) && proveDesired(detail) &&
                       journal.proveCurrentSshMfaAuthority(detail);
            });
        if (!written.installed) {
            const auto failedWrite = error;
            recheck();
            if (AtomicFileWriter::ensureTargetDurableIfCurrentState(main, before, &error) &&
                journal.abortSshMfaReleaseNoEffect(record, error)) pending = false;
            throw std::runtime_error(failedWrite);
        }
        if (written.installedState)
            require(journal.noteSshMfaPublication(record.id, *written.installedState, written.durable, error), error);
        require(written.installed && written.durable && written.installedState, error);
        recheck();
        auto target = baseline;
        target.mfa.reset();
        target.observedMetadata.clear();
        for (auto& root : target.reference.paths)
            if (root.path == main) root.sha256 = digest(planned);
        const auto next = Adapter::admitMfaPlan(target);
        baseline.mfa.reset();
        require(Adapter::sameInputGeneration(baseline, target, true) && admission.service == next.service,
                "SSH MFA release input generation changed after publication");
        const auto activated = Adapter::releaseConfiguration(target, next);
        require(activated.success(), activated.diagnostic);
        recheck();
        require(journal.noteSshMfaRuntimeReleased(record.id, activated.observedFacts(), error), error);
        proveSshChildrenDrained(activated.runtimeEvidence);
        proveNoForeignPamReferences(platform.pam);
        auto final = target;
        const auto finalService = Adapter::admitMfaPlan(final);
        require(finalService.service.at("MainPID") == activated.runtimeEvidence.at("MainPID") &&
                finalService.service.at("InvocationID") == activated.runtimeEvidence.at("InvocationID"),
                "new SSH listener changed before PAM detachment");
        recheck();
        const auto remove = [&](const char* file, const AtomicTargetState& state) {
            AtomicRemoveResult deleted;
            require(AtomicFileWriter::removeIfCurrentState(file, state, &error, &deleted) &&
                    deleted.removed && deleted.durabilityConfirmed, "SSH MFA PAM detach unproven: " + error);
        };
        remove(servicePath, service);
        remove(slotPath, slot);
        recheck();
        proveNoForeignPamReferences(platform.pam);
        const auto released = journal.activeRecords(policy);
        require(released.size() == 1 && released.front().id == record.id,
                "SSH MFA release provenance disappeared");
        proveReleasedImage(std::get<UndoReleaseSshMfa>(released.front().undo.payload), main);
        require(uninstall ? journal.commitSshMfaUninstallRelease(record.id, error)
                          : journal.finishSshMfaRelease(record.id, error), error);
        result.ok = true;
        result.message = uninstall ? "verified SSH MFA package release acknowledged"
                                   : "SSH MFA disabled in verified runtime; owned PAM files released";
    } catch (const std::exception& error) {
        result.disposition = pending ? SshReleaseDisposition::RecoveryRequired : SshReleaseDisposition::None;
        result.message = (pending ? "RecoveryRequired: " : "") + std::string(error.what());
    }
    return result;
}

SshRollbackResult releaseSshMfa(MutationJournal& journal, const SshMfaReleaseIntent& intent) {
    return releaseSshMfaImpl(journal,intent,nullptr);
}
SshRollbackResult releaseExperimentalSshMfa(MutationJournal& journal, const ExperimentalSshMfaIntent& intent) {
    SshMfaReleaseIntent release;
    release.previewOnly = intent.previewOnly;
    return releaseSshMfaImpl(journal,release,&intent);
}

bool proveSshMfaReleased(MutationJournal& journal, std::string& error) {
    try {
        require(journal.proveCurrentSshMfaAuthority(error), error);
        SshConfigFileHandler config(fic::platform::makeBuildPlatformProfile().ssh.configPath.string());
        require(config.loadConfig() && planSshMfaManagedBlock(config.lines(), false, false, error), error);
        for (const auto* path : {servicePath, slotPath})
            require(AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(path, &error), error);
        return true;
    } catch (const std::exception& failure) { error = failure.what(); return false; }
}

bool acknowledgeSshMfaDisable(MutationJournal& journal, const MutationRecord& record, std::string& error) {
    try {
        const auto configuration = captureMfaConfiguration();
        std::string durable;
        require(!configuration.enabled && mfaConfigurationMatches(configuration, durable) &&
                AtomicFileWriter::ensureTargetDurableIfCurrentState(configuration.identityPath, configuration.identity, &durable),
                "durable unified DISABLE is unproven: " + durable);
        const auto* owned = std::get_if<UndoReleaseSshMfa>(&record.undo.payload);
        require(owned && !owned->experimentalGeneration && owned->phase == SshMfaPhase::AwaitingDisable, "SSH MFA release has no acknowledgement proof");
        require(journal.proveCurrentSshMfaAuthority(error), "SSH MFA journal is unproven: " + error);
        proveReleasedImage(*owned, fic::platform::makeBuildPlatformProfile().ssh.configPath.string());
        return journal.acknowledgeSshMfaDisable(record.id, error);
    } catch (const std::exception& failure) {
        error = failure.what();
        return false;
    }
}

bool acknowledgeExperimentalSshMfaDisable(MutationJournal& journal,
    const ExperimentalSshMfaIntent& intent, std::string& error) {
    try {
        require(!intent.previewOnly && intent.systemGeneration && intent.proveDesired &&
                intent.proveDesired(error) && journal.proveCurrentSshMfaAuthority(error),error);
        const auto active = journal.activeRecords(policy);
        if (active.empty()) return proveSshMfaReleased(journal,error);
        require(active.size() == 1,"ambiguous experimental SSH owner");
        const auto& record = active.front();
        const auto* owned = std::get_if<UndoReleaseSshMfa>(&record.undo.payload);
        require(owned && owned->experimentalGeneration == intent.systemGeneration &&
                owned->phase == SshMfaPhase::AwaitingDisable && record.error.empty(),
                "experimental SSH MFA acknowledgement not admitted");
        proveReleasedImage(*owned,fic::platform::makeBuildPlatformProfile().ssh.configPath.string());
        require(intent.proveDesired(error),error);
        return journal.acknowledgeSshMfaDisable(record.id,error);
    } catch (const std::exception& failure) { error = failure.what(); return false; }
}

} // namespace fic::ssh
