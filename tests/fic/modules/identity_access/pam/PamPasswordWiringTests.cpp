// Production wiring tests: configuration intent -> PamPasswordTopology
// Coordinator -> C2 transition executor -> MutationJournal -> Rollback.
// Deterministic fake native pam-auth-update mutator + fake /etc/pam.d and
// /var/lib/pam trees; the rollback path goes through the REAL
// RollbackExecutor dispatch (rollbackPolicyBeforeDisable -> undoPamCapability
// -> joint C2 transition), exactly as the daemon wires it.
#include "modules/identity_access/IdentityAccessPolicy.h"
#include "modules/identity_access/pam/PamManagedPasswordSlots.h"
#include "modules/identity_access/pam/PamCapabilityVerifier.h"
#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamPasswordTopologyCoordinator.h"
#include "modules/identity_access/pam/PamPasswordTopologyState.h"
#include "modules/identity_access/pam/PamPlatformComposition.h"
#include "modules/identity_access/pam/PamProviderCatalog.h"
#include "modules/identity_access/pam/policies/PamCapabilityActivationPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryDepthPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryEnforceForRootPolicy.h"
#include "platform/PlatformProfile.h"
#include "rollback/DaemonMutationJournal.h"
#include "rollback/RollbackExecutor.h"

#include <fic/core/process/ProcessExecutor.h>
#include <fic/core/runtime/FicRuntimePaths.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

using fic::identity::pam::kFicPasswordHistoryHookProfileId;
using fic::identity::pam::kFicPasswordHistoryInitialHookProfileId;
using fic::identity::pam::kFicPasswordQualityHookProfileId;
using fic::identity::pam::kStockPwqualityProfileId;
using fic::identity::pam::ManagedPasswordSlotState;
using fic::identity::pam::ManagedPwhistorySlotOptions;
using fic::identity::pam::PamPasswordRequestedState;
using fic::identity::pam::PamPasswordStateInspectionOptions;
using fic::identity::pam::PamPasswordTopologyClass;
using fic::identity::pam::PamPasswordTopologyCoordinator;
using fic::identity::pam::PamPasswordTopologyExecutorOptions;
using fic::identity::pam::PamPasswordTopologySnapshot;
using fic::identity::pam::PamPasswordTransitionResult;
using fic::identity::pam::PamManagedPasswordSlots;
using fic::rollback::MutationJournal;
using fic::rollback::MutationStatus;

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory {
public:
    TemporaryDirectory() {
        const auto base = std::filesystem::temp_directory_path();
        root_ = base / ("fic-pam-wiring-test-" +
                        std::to_string(::getpid()) + "-" +
                        std::to_string(counter++));
        std::filesystem::create_directories(root_);
    }
    ~TemporaryDirectory() {
        std::error_code ec;
        std::filesystem::remove_all(root_, ec);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    const std::filesystem::path& path() const { return root_; }
    std::filesystem::path pamd() const { return root_ / "pam.d"; }
    std::filesystem::path state() const { return root_ / "state"; }
    std::filesystem::path conf() const { return root_ / "conf"; }

private:
    static int counter;
    std::filesystem::path root_;
};

int TemporaryDirectory::counter = 0;

std::string readFile(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(stream)),
                        std::istreambuf_iterator<char>());
    return content;
}

void writeFile(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << content;
    require(stream.good(), "test failed to write " + path.string());
}

// Deterministic fake native pam-auth-update mutator (same semantics as the
// executor test harness): "Module:" records in the password state database
// and generated include lines (with the real trailing-whitespace quirk) in
// common-password, ONE profile per invocation.
struct FakeNativeMutator {
    struct Invocation {
        std::string flag;
        std::string profileId;
    };

    TemporaryDirectory& tree;
    std::vector<Invocation> invocations;
    // Scripted exit code by invocation number (1-based); 0 applies.
    std::function<int(std::size_t, const Invocation&)> behavior;

    explicit FakeNativeMutator(TemporaryDirectory& tree) : tree(tree) {}

    ProcessResult run(const std::string& /*executable*/,
                      const std::vector<std::string>& arguments,
                      const ProcessOptions& /*options*/) {
        require(arguments.size() == 2,
                "fake mutator: exactly ONE profile per pam-auth-update "
                "invocation is required");
        require(arguments[0] == "--enable" || arguments[0] == "--disable",
                "fake mutator: unexpected pam-auth-update flag " +
                    arguments[0]);
        const Invocation invocation{arguments[0], arguments[1]};
        invocations.push_back(invocation);
        int exitCode = 0;
        if (behavior) {
            exitCode = behavior(invocations.size(), invocation);
        }
        if (exitCode == 0) {
            apply(invocation);
        }
        ProcessResult result;
        result.started = true;
        result.exitCode = exitCode;
        return result;
    }

    bool isSelected(const std::string& profileId) const {
        std::istringstream stream(readFile(stateFile()));
        std::string line;
        while (std::getline(stream, line)) {
            const std::string prefix = "Module: ";
            if (line.compare(0, prefix.size(), prefix) == 0 &&
                line.substr(prefix.size()) == profileId) {
                return true;
            }
        }
        return false;
    }

    std::filesystem::path stateFile() const {
        return tree.state() / "password";
    }

    void forceSelect(const std::string& profileId) {
        std::vector<std::string> selected = readSelected();
        bool found = false;
        for (const std::string& profile : selected) {
            if (profile == profileId) {
                found = true;
                break;
            }
        }
        if (!found) {
            selected.push_back(profileId);
        }
        writeSelected(selected);
    }

private:
    std::vector<std::string> readSelected() const {
        std::vector<std::string> selected;
        std::istringstream stream(readFile(stateFile()));
        std::string line;
        const std::string prefix = "Module: ";
        while (std::getline(stream, line)) {
            if (line.compare(0, prefix.size(), prefix) == 0) {
                selected.push_back(line.substr(prefix.size()));
            }
        }
        return selected;
    }

    void writeSelected(const std::vector<std::string>& selected) {
        std::string stateContent;
        for (const std::string& profile : selected) {
            stateContent += "Module: " + profile + "\n";
        }
        writeFile(stateFile(), stateContent);
        regenerateStack(selected);
    }

    void apply(const Invocation& invocation) {
        std::vector<std::string> selected = readSelected();
        bool changed = false;
        if (invocation.flag == "--disable") {
            for (std::size_t index = 0; index < selected.size();) {
                if (selected[index] == invocation.profileId) {
                    selected.erase(selected.begin() + index);
                    changed = true;
                } else {
                    ++index;
                }
            }
        } else {
            bool found = false;
            for (const std::string& profile : selected) {
                if (profile == invocation.profileId) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                selected.push_back(invocation.profileId);
                changed = true;
            }
        }
        if (changed) {
            writeSelected(selected);
        }
    }

    void regenerateStack(const std::vector<std::string>& selected) {
        bool quality = false;
        bool consumer = false;
        bool initial = false;
        for (const std::string& profile : selected) {
            if (profile == kFicPasswordQualityHookProfileId) {
                quality = true;
            } else if (profile == kFicPasswordHistoryHookProfileId) {
                consumer = true;
            } else if (profile == kFicPasswordHistoryInitialHookProfileId) {
                initial = true;
            }
        }
        std::string stack;
        if (isSelected(kStockPwqualityProfileId)) {
            stack += "password requisite pam_pwquality.so retry=3 \n";
        }
        if (quality) {
            stack += "password include fic-password-quality \n";
        }
        if (consumer) {
            stack += "password include fic-password-history \n";
        }
        if (initial) {
            stack += "password include fic-password-history-initial \n";
        }
        stack +=
            "password required pam_unix.so obscure use_authtok "
            "try_first_pass yescrypt \n";
        writeFile(tree.pamd() / "common-password", stack);
    }
};

// Full wiring environment: pam.d tree, state directory, IDENTITY_ACCESS
// configuration intent, daemon mutation journal (override path) and the
// production coordinator shape over the fake native mutator.
struct WiringEnvironment {
    TemporaryDirectory tree;
    FakeNativeMutator mutator{tree};
    // Managed history depth served by the fixture desired-state reader
    // (read at call time, so scenarios can change it between applies).
    unsigned optionDepth = 3;
    fic::platform::PlatformExecutableResolver resolver{
        fic::platform::PlatformExecutables{}};
    std::unique_ptr<PamPasswordTopologyCoordinator> coordinator;

    WiringEnvironment() {
        std::filesystem::create_directories(tree.pamd());
        std::filesystem::create_directories(tree.state());
        std::filesystem::create_directories(tree.conf());
        for (const auto& spec : PamManagedPasswordSlots::slots()) {
            writeFile(tree.pamd() / spec.fileName,
                PamManagedPasswordSlots::renderNeutral(spec));
        }
        writeFile(mutator.stateFile(), "Module: unix\n");
        writeFile(tree.pamd() / "common-password",
            "password required pam_unix.so obscure use_authtok "
            "try_first_pass yescrypt \n");
        // Empty IDENTITY_ACCESS config: nothing requested by default.
        writeFile(tree.conf() / "IDENTITY_ACCESS.conf", "");
        fic::rollback::DaemonMutationJournal::instance().setOverridePath(
            tree.path() / "mutation-journal.json");
        rebuildCoordinator();
    }

    ~WiringEnvironment() {
        fic::rollback::DaemonMutationJournal::instance().resetOverride();
    }

    void rebuildCoordinator() {
        PamPasswordTopologyCoordinator::Options options;
        options.configDirectory = tree.pamd();
        options.stateDirectory = tree.state();
        options.identityConfigDirectory = tree.conf();
        // Step 6 fixture reader: the joint intent comes from the test
        // config; the managed history options stay at the legacy test
        // fixture depth (remember=N, no root enforcement) unless a
        // scenario changes optionDepth.
        options.desiredStateReader =
            [this](PamPasswordRequestedState& requested,
                   std::string& readerError) {
                if (!readJointPasswordConfigIntent(
                        requested, readerError, tree.conf())) {
                    return false;
                }
                requested.historyOptions = ManagedPwhistorySlotOptions{
                    std::optional<unsigned>(optionDepth), false};
                return true;
            };
        options.executorOptions.runner =
            [this](const std::string& executable,
                const std::vector<std::string>& arguments,
                const ProcessOptions& processOptions) {
                return mutator.run(executable, arguments, processOptions);
            };
        coordinator = std::make_unique<PamPasswordTopologyCoordinator>(
            journal(), resolver, options);
    }

    MutationJournal& journal() {
        std::string error;
        MutationJournal* journal =
            fic::rollback::DaemonMutationJournal::instance().tryGet(error);
        require(journal != nullptr, "daemon journal unavailable: " + error);
        return *journal;
    }

    // Configuration intent is the authoritative desired state (production
    // reader shape: ModuleConfigFileHandler statuses).
    void setIntent(bool quality, bool history) {
        writeFile(tree.conf() / "IDENTITY_ACCESS.conf",
            std::string("enable_password_quality.status=") +
                (quality ? "ENABLE" : "DISABLE") + "\n" +
                "enable_password_history.status=" +
                (history ? "ENABLE" : "DISABLE") + "\n");
    }

    void applyOk() {
        std::string error;
        require(coordinator->applyJointRequestedState(error),
            "joint apply failed: " + error);
    }

    void applyFail(const std::string& why) {
        std::string error;
        require(!coordinator->applyJointRequestedState(error),
            why + ": joint apply unexpectedly succeeded");
    }

    PamPasswordTopologySnapshot inspect() {
        PamPasswordStateInspectionOptions options;
        options.configDirectory = tree.pamd();
        options.stateDirectory = tree.state();
        PamPasswordTopologySnapshot snapshot;
        std::string error;
        require(inspectPamPasswordTopology(options, journal(), snapshot,
                   error),
            "test inspection failed: " + error);
        return snapshot;
    }

    std::size_t appliedCount() {
        std::size_t count = 0;
        for (const auto& record : journal().records()) {
            if (record.status == MutationStatus::Applied) {
                ++count;
            }
        }
        return count;
    }

    MutationStatus statusOf(const std::string& policyName) {
        for (const auto& record : journal().records()) {
            if (record.policy.policyName == policyName) {
                return record.status;
            }
        }
        throw std::runtime_error("no journal record for " + policyName);
    }

    bool hasAppliedRecord(const std::string& policyName) {
        for (const auto& record : journal().records()) {
            if (record.policy.policyName == policyName &&
                record.status == MutationStatus::Applied) {
                return true;
            }
        }
        return false;
    }

    // Production rollback shape: RollbackExecutor dispatch -> C2 joint
    // transition; the joint requested state comes from the configuration
    // intent of the surviving capability.
    fic::rollback::RollbackReport rollback(const std::string& policyName) {
        fic::rollback::RollbackExecutorDeps deps;
        deps.pamPlatform = fic::platform::PamPlatformConfig{};
        deps.pamPasswordTopologyTransition =
            [this](bool qualityRequested, bool historyRequested,
                std::string& error) {
                return jointTransition(qualityRequested, historyRequested,
                    error);
            };
        deps.pamPasswordRequestedState =
            [this](bool& qualityRequested, bool& historyRequested,
                std::string& error) {
                PamPasswordRequestedState requested;
                if (!fic::identity::pam::readJointPasswordConfigIntent(
                        requested, error, tree.conf())) {
                    return false;
                }
                qualityRequested = requested.qualityRequested;
                historyRequested = requested.historyRequested;
                return true;
            };
        return fic::rollback::rollbackPolicyBeforeDisable(
            {"IDENTITY_ACCESS", "PAM", policyName}, "", deps);
    }

    fic::rollback::PamRollbackOptions::JointTransitionOutcome
    jointTransition(bool qualityRequested, bool historyRequested,
        std::string& error) {
        fic::rollback::PamRollbackOptions::JointTransitionOutcome outcome;
        // Same construction shape as the production wiring: a fresh
        // coordinator over the SAME daemon journal per rollback call.
        PamPasswordTopologyCoordinator::Options options;
        options.configDirectory = tree.pamd();
        options.stateDirectory = tree.state();
        options.identityConfigDirectory = tree.conf();
        // Same Step 6 fixture reader as rebuildCoordinator (see above):
        // legacy test fixture options for the managed history slots.
        options.desiredStateReader =
            [this](PamPasswordRequestedState& requested,
                   std::string& readerError) {
                if (!readJointPasswordConfigIntent(
                        requested, readerError, tree.conf())) {
                    return false;
                }
                requested.historyOptions = ManagedPwhistorySlotOptions{
                    std::optional<unsigned>(3), false};
                return true;
            };
        options.executorOptions.runner =
            [this](const std::string& executable,
                const std::vector<std::string>& arguments,
                const ProcessOptions& processOptions) {
                return mutator.run(executable, arguments, processOptions);
            };
        PamPasswordTopologyCoordinator rollbackCoordinator(
            journal(), resolver, options);
        const PamPasswordRequestedState requested{
            qualityRequested, historyRequested};
        outcome.success = rollbackCoordinator.transition(requested, error);
        outcome.changedSystemState =
            rollbackCoordinator.lastResult().changedSystemState;
        outcome.error = error;
        return outcome;
    }
};

// ---- R1-R8: apply matrix through the joint configuration intent ----

void testHistoryInitialAuxiliaryProviderIsNotQuality() {
    using namespace fic::identity::pam;
    using fic::platform::PamPlatformConfig;
    TemporaryDirectory tree;
    PamPlatformConfig platform;
    platform.configDirectories = {tree.pamd()};
    writeFile(tree.pamd() / "passwd", "password include common-password\n");
    writeFile(tree.pamd() / "fic-password-history-initial",
        "password requisite pam_pwhistory.so remember=3\n");
    const std::string auxiliary = "password requisite pam_pwquality.so retry=3 local_users_only\n";
    const std::string tail = "password required pam_unix.so use_authtok\n";
    const std::string canonical =
        "password [success=ignore perm_denied=1 default=die] pam_localuser.so\n"
        "password include fic-password-history-initial\n"
        "password [success=1 perm_denied=ignore default=die] pam_localuser.so\n"
        + auxiliary + tail;
    writeFile(tree.pamd() / "common-password", canonical);
    {
        PamConfiguration configuration(platform);
        PamProviderInspection inspection;
        PamProviderInspectionFailure failure;
        std::string error;
        require(!PamProviderInspector::inspect(configuration, {"passwd"},
                    PamCapability::PasswordQuality, PamProviderKind::PamPwquality,
                    inspection, error, &failure) &&
                failure == PamProviderInspectionFailure::Inactive,
            "an auxiliary HistoryInitial producer must not implement Quality");
        require(PamProviderInspector::inspect(configuration, {"passwd"},
                    PamCapability::PasswordHistory, PamProviderKind::PamPwhistory,
                    inspection, error),
            "HistoryInitial must retain its History provider");
    }
    writeFile(tree.pamd() / "common-password", auxiliary + tail);
    PamConfiguration configuration(platform);
    PamProviderInspection inspection;
    std::string error;
    require(PamProviderInspector::inspect(configuration, {"passwd"},
                PamCapability::PasswordQuality, PamProviderKind::PamPwquality,
                inspection, error),
        "local_users_only alone must not identify an auxiliary producer");
}

void testR1_noneToQuality() {
    WiringEnvironment env;
    env.setIntent(true, false);
    env.applyOk();
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass ==
            PamPasswordTopologyClass::FicQuality, "R1: FicQuality expected");
    require(snapshot.ownership.ficQualityOwned, "R1: quality owned");
    require(env.mutator.invocations.size() == 1 &&
            env.mutator.invocations[0].flag == "--enable" &&
            env.mutator.invocations[0].profileId ==
                kFicPasswordQualityHookProfileId,
        "R1: one native quality enable expected");
    require(env.appliedCount() == 1, "R1: one Applied record expected");
    require(env.statusOf("enable_password_quality") ==
            MutationStatus::Applied, "R1: quality record Applied");
}

void testR2_noneToHistory() {
    WiringEnvironment env;
    env.setIntent(false, true);
    env.applyOk();
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass ==
            PamPasswordTopologyClass::FicHistoryInitial,
        "R2: FicHistoryInitial expected");
    require(env.mutator.invocations.size() == 1 &&
            env.mutator.invocations[0].profileId ==
                kFicPasswordHistoryInitialHookProfileId,
        "R2: one native history-initial enable expected");
    require(env.statusOf("enable_password_history") ==
            MutationStatus::Applied, "R2: history record Applied");
}

void testR3_noneToQualityPlusHistory() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass ==
            PamPasswordTopologyClass::FicQualityPlusFicHistory,
        "R3: FicQualityPlusFicHistory expected");
    require(env.appliedCount() == 2,
        "R3: quality + history Applied records expected");
}

void testR4_qualityToQualityPlusHistory() {
    WiringEnvironment env;
    env.setIntent(true, false);
    env.applyOk();
    const std::size_t before = env.mutator.invocations.size();
    env.setIntent(true, true);
    env.applyOk();
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicQualityPlusFicHistory,
        "R4: Q+H expected");
    require(env.mutator.invocations.size() > before,
        "R4: history consumer attach expected");
    // The quality slot must NOT be re-mutated by the joint transition.
    for (std::size_t index = before;
         index < env.mutator.invocations.size(); ++index) {
        require(env.mutator.invocations[index].profileId !=
                kFicPasswordQualityHookProfileId,
            "R4: quality slot must stay untouched");
    }
}

void testR5_historyToQualityPlusHistory() {
    WiringEnvironment env;
    env.setIntent(false, true);
    env.applyOk();
    env.setIntent(true, true);
    env.applyOk();
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicQualityPlusFicHistory,
        "R5: Q+H expected (variant switch through the planner)");
    require(env.mutator.invocations.size() == 4,
        "R5: initial-enable, initial-disable, quality-enable, "
        "consumer-enable expected");
}

void testR6_qualityPlusHistoryToQuality() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    env.setIntent(true, false);
    env.applyOk();
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicQuality, "R6: FicQuality expected");
}

void testR7_qualityPlusHistoryToHistory() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    env.setIntent(false, true);
    env.applyOk();
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicHistoryInitial,
        "R7: FicHistoryInitial expected");
}

void testR8_toNone() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    env.setIntent(false, false);
    env.applyOk();
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass == PamPasswordTopologyClass::None,
        "R8: None expected");
    require(snapshot.qualitySlotState == ManagedPasswordSlotState::Neutral &&
            snapshot.historySlotState == ManagedPasswordSlotState::Neutral &&
            snapshot.historyInitialSlotState ==
                ManagedPasswordSlotState::Neutral,
        "R8: all FIC slots Neutral expected");
}

// ---- R9/R10: idempotent reapply and restart/reconstruct ----

void testR9_idempotentReapply() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    const std::size_t invocations = env.mutator.invocations.size();
    const std::size_t applied = env.appliedCount();
    env.applyOk();
    require(env.mutator.invocations.size() == invocations,
        "R9: no native mutation on idempotent reapply");
    require(env.appliedCount() == applied,
        "R9: no additional Applied ownership on idempotent reapply");
}

void testR10_restartReconcileIsNoOp() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    const std::size_t invocations = env.mutator.invocations.size();
    const std::size_t applied = env.appliedCount();
    // Daemon restart: the coordinator is reconstructed, the journal and
    // the configuration intent persist.
    env.rebuildCoordinator();
    env.applyOk();
    require(env.mutator.invocations.size() == invocations,
        "R10: restart reconcile must not re-mutate the proven topology");
    require(env.appliedCount() == applied,
        "R10: restart reconcile must not create a new mutation id");
}

// ---- R11/R12: foreign stock pwquality producer ----

void testR11_foreignPreExistingSatisfiesQuality() {
    WiringEnvironment env;
    env.mutator.forceSelect(kStockPwqualityProfileId);
    env.setIntent(true, false);
    env.applyOk();
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass ==
            PamPasswordTopologyClass::ForeignQuality,
        "R11: ForeignQuality expected");
    require(!snapshot.ownership.ficQualityOwned,
        "R11: FIC quality ownership must NOT be taken");
    require(env.mutator.invocations.empty(),
        "R11: no FIC native mutation for a satisfied foreign capability");
}

void testR12_foreignAddedDuringActivityPreservedOnRollback() {
    WiringEnvironment env;
    env.setIntent(true, false);
    env.applyOk();
    // Stock pwquality appears while FIC quality is active.
    env.mutator.forceSelect(kStockPwqualityProfileId);
    const auto report = env.rollback("enable_password_quality");
    require(report.rollbackCompleted(),
        "R12: rollback must succeed: " + report.message);
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass ==
            PamPasswordTopologyClass::ForeignQuality,
        "R12: stock pwquality must remain the quality producer");
    require(!snapshot.ownership.ficQualityOwned,
        "R12: FIC quality must be released");
    require(env.mutator.isSelected(kStockPwqualityProfileId),
        "R12: foreign stock profile must stay selected");
    require(env.statusOf("enable_password_quality") ==
            MutationStatus::RolledBack, "R12: quality record RolledBack");
}

// ---- R13-R16: rollback matrix ----

void testR13_applyQualityRollbackToNone() {
    WiringEnvironment env;
    env.setIntent(true, false);
    env.applyOk();
    const auto report = env.rollback("enable_password_quality");
    require(report.rollbackCompleted(), "R13: " + report.message);
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass == PamPasswordTopologyClass::None,
        "R13: None expected");
    require(snapshot.qualitySlotState == ManagedPasswordSlotState::Neutral,
        "R13: quality slot Neutral");
    require(env.statusOf("enable_password_quality") ==
            MutationStatus::RolledBack, "R13: record RolledBack");
}

void testR14_applyHistoryRollbackToNone() {
    WiringEnvironment env;
    env.setIntent(false, true);
    env.applyOk();
    const auto report = env.rollback("enable_password_history");
    require(report.rollbackCompleted(), "R14: " + report.message);
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::None, "R14: None expected");
    require(env.statusOf("enable_password_history") ==
            MutationStatus::RolledBack, "R14: record RolledBack");
}

void testR15_applyQualityPlusHistoryRollbackToNone() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    // Disable quality: the rollback runs while the config still requests
    // quality; the surviving history intent keeps the topology valid.
    auto report = env.rollback("enable_password_quality");
    require(report.rollbackCompleted(), "R15 (quality): " + report.message);
    // The disable flow then flips the configuration (quality released).
    env.setIntent(false, true);
    // Disable history: now nothing is requested anymore.
    report = env.rollback("enable_password_history");
    require(report.rollbackCompleted(), "R15 (history): " + report.message);
    const auto snapshot = env.inspect();
    require(snapshot.classification.topologyClass ==
            PamPasswordTopologyClass::None, "R15: None expected");
    require(snapshot.qualitySlotState == ManagedPasswordSlotState::Neutral &&
            snapshot.historySlotState == ManagedPasswordSlotState::Neutral &&
            snapshot.historyInitialSlotState ==
                ManagedPasswordSlotState::Neutral,
        "R15: all FIC slots Neutral expected");
}

void testR16_rollbackVariantSwitchRestoresJointState() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    // Q+H -> H-only through the production disable path.
    auto report = env.rollback("enable_password_quality");
    require(report.rollbackCompleted(), "R16 (disable): " + report.message);
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicHistoryInitial,
        "R16: H-only after the quality release");
    // The surviving history domain keeps journal-backed provenance (the
    // variant switch detached the consumer slot and attached the initial
    // slot with a fresh Applied record; joint semantics never orphan the
    // requested history capability).
    require(env.hasAppliedRecord("enable_password_history"),
        "R16: history provenance stays Applied");
    // Rollback of the change = re-requesting quality: the planner must
    // perform the variant switch DetachInitial -> AttachQuality ->
    // AttachConsumer (no special-casing).
    env.setIntent(true, true);
    const std::size_t mark = env.mutator.invocations.size();
    env.applyOk();
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicQualityPlusFicHistory,
        "R16: Q+H restored");
    require(env.mutator.invocations.size() - mark == 3 &&
                env.mutator.invocations[mark].flag == "--disable" &&
                env.mutator.invocations[mark].profileId ==
                    kFicPasswordHistoryInitialHookProfileId &&
                env.mutator.invocations[mark + 1].flag == "--enable" &&
                env.mutator.invocations[mark + 1].profileId ==
                    kFicPasswordQualityHookProfileId &&
                env.mutator.invocations[mark + 2].flag == "--enable" &&
                env.mutator.invocations[mark + 2].profileId ==
                    kFicPasswordHistoryHookProfileId,
        "R16: planner sequence DetachInitial, AttachQuality, "
        "AttachConsumer expected");
}

// ---- Rollback failure / unsafe states ----

void testRollbackFailureNeverMarksRolledBack() {
    WiringEnvironment env;
    env.setIntent(true, false);
    env.applyOk();
    // Inject a native failure for the FIRST rollback invocation.
    env.mutator.behavior =
        [](std::size_t, const FakeNativeMutator::Invocation&) { return 42; };
    const auto report = env.rollback("enable_password_quality");
    require(!report.rollbackCompleted(),
        "rollback failure must not be reported as completed");
    require(env.statusOf("enable_password_quality") !=
            MutationStatus::RolledBack,
        "originating record must NOT be marked RolledBack on failure");
    // Fail-closed recovery semantics (same as the legacy PAM path): after
    // a failed rollback the record is RollbackFailed and the provenance
    // chain is broken — a retried rollback/apply MUST NOT silently
    // succeed against the unproven state.
    env.mutator.behavior = nullptr;
    const auto retry = env.rollback("enable_password_quality");
    require(!retry.rollbackCompleted(),
        "recovery after a failed rollback must stay fail closed");
    require(env.statusOf("enable_password_quality") ==
            MutationStatus::RollbackFailed,
        "the failed record must stay RollbackFailed");
}

void testSelectedButUnownedFailsClosed() {
    WiringEnvironment env;
    // Physically selected FIC quality identity with NO provenance:
    // a canonical Active slot carrying a mutation id that matches no
    // journal record.
    std::string content;
    std::string error;
    require(PamManagedPasswordSlots::renderActiveQuality(
                7777, content, error),
        "test slot render failed: " + error);
    writeFile(env.tree.pamd() /
                  PamManagedPasswordSlots::qualitySlot().fileName,
        content);
    env.mutator.forceSelect(kFicPasswordQualityHookProfileId);
    // Configuration wants to disable it (joint target None).
    env.setIntent(false, false);
    const std::size_t invocations = env.mutator.invocations.size();
    env.applyFail("selected-but-unowned identity");
    require(env.mutator.invocations.size() == invocations,
        "no destructive mutation against an unowned identity");
}

void testUnsafeStateFailsBeforeMutation() {
    WiringEnvironment env;
    // Selected quality hook + Neutral slot: structurally unsafe.
    env.mutator.forceSelect(kFicPasswordQualityHookProfileId);
    env.setIntent(false, false);
    const std::size_t invocations = env.mutator.invocations.size();
    env.applyFail("unsafe selected+Neutral state");
    require(env.mutator.invocations.size() == invocations,
        "apply must fail BEFORE any mutation on an unsafe topology");
}

// ---- Policy layer: joint wiring through the activation policy ----

void testPolicyLayerUsesJointIntentForMode(
    fic::platform::PamCapabilityConfigurationMode mode) {
    WiringEnvironment env;
    // Production runtime paths pointing at the test config root: the
    // policy's module configuration AND the coordinator's default
    // desired-state reader both read the IDENTITY_ACCESS configuration
    // intent from the same place as the real daemon.
    auto paths = fic::core::FicProductPaths::production();
    paths.configDir = env.tree.conf();
    paths.logDir = env.tree.path() / "log";
    paths.dataDir = env.tree.path() / "data";
    paths.runtimeDir = env.tree.path() / "run";
    paths.commandHashFile = env.tree.path() / "data/commandhash.txt";
    std::string error;
    require(fic::core::FicRuntimePaths::initialize(paths, error), error);

    // Minimal PamAuthUpdate platform composition (quality + history), the
    // same shape the daemon registry sees on the lifted platforms.
    fic::platform::PamPlatformConfig platform;
    platform.configDirectories = {env.tree.pamd()};
    platform.moduleDirectories = {env.tree.path() / "security"};
    platform.scopes = {
        {fic::platform::PamScope::EffectivePasswordStack, {"passwd"}}};
    platform.capabilities = {
        {fic::platform::PamCapability::PasswordQuality,
         fic::platform::PamProviderKind::PamPwquality,
         fic::platform::PamScope::EffectivePasswordStack,
         env.tree.path() / "security/pwquality.conf",
         fic::platform::PamTopologyStrategyKind::PamAuthUpdate},
        {fic::platform::PamCapability::PasswordHistory,
         fic::platform::PamProviderKind::PamPwhistory,
         fic::platform::PamScope::EffectivePasswordStack, {},
         fic::platform::PamTopologyStrategyKind::PamAuthUpdate, {},
         std::nullopt, fic::platform::PamIdentitySubjectScope::AllPamSubjects,
         fic::platform::PamCapabilityConfigurationMode::ModuleArguments}};
    // Step 6 follow-up (P3): the ModuleArguments test platform carries the
    // full per-option evidence (the production reader fail-closes on a
    // remember rendering without it).
    platform.capabilities[1].moduleArgumentSupport = {true, true};
    platform.capabilities[1].configurationMode = mode;
    if (mode == fic::platform::PamCapabilityConfigurationMode::ProviderConfigFile) {
        auto& history = platform.capabilities[1];
        history.configPath = env.tree.path() / "security/pwhistory.conf";
        fic::platform::PamProviderConfigTopology topology;
        topology.primaryPath = history.configPath;
        history.configTopology = topology;
    }
    fic::platform::PamProviderConfigTopology qualityConfig;
    qualityConfig.primaryPath = env.tree.path() / "security/pwquality.conf";
    platform.capabilities[0].configTopology = qualityConfig;
    platform.passwordTopologyRuntimeMutable = true;
    bool corruptNativeGraph = false;
    PamCapabilityActivationPolicyOptions options;
    const fic::platform::PamPlatformConfig readerPlatform = platform;
    options.passwordCoordinatorFactory = [&env, readerPlatform, &corruptNativeGraph]() {
        PamPasswordTopologyCoordinator::Options coordinatorOptions;
        coordinatorOptions.configDirectory = env.tree.pamd();
        coordinatorOptions.stateDirectory = env.tree.state();
        // Step 6: the REAL production desired-state reader (joint Q/H
        // intent + managed history options from ONE config snapshot) over
        // the ModuleArguments test platform.
        coordinatorOptions.desiredStateReader =
            [&env, readerPlatform](PamPasswordRequestedState& requested,
                                   std::string& readerError) {
                return fic::identity::pam::readJointPasswordDesiredState(
                    requested, readerPlatform, readerError,
                    env.tree.conf());
            };
        coordinatorOptions.executorOptions.runner =
            [&env, &corruptNativeGraph](const std::string& executable,
                const std::vector<std::string>& arguments,
                const ProcessOptions& processOptions) {
                auto result = env.mutator.run(executable, arguments, processOptions);
                if (corruptNativeGraph)
                    writeFile(env.tree.pamd() / "common-password",
                        "password sufficient pam_permit.so\n" +
                        readFile(env.tree.pamd() / "common-password"));
                return result;
            };
        return std::unique_ptr<PamPasswordTopologyCoordinator>(
            new PamPasswordTopologyCoordinator(
                env.journal(), env.resolver, coordinatorOptions));
    };
    PamCapabilityActivationPolicy qualityPolicy(
        platform, fic::platform::PamCapability::PasswordQuality,
        options);
    // I1: C2 selection/slot postconditions cannot prove module trust.
    // An otherwise valid fresh joint transition must not report success
    // when the requested provider is missing.
    env.setIntent(true, true);
    writeFile(env.tree.pamd() / "passwd", "password include common-password\n");
    fic::identity::pam::PamConfiguration missingConfiguration(platform);
    fic::identity::pam::PamCapabilityVerification missingProof;
    require(!fic::identity::pam::PamCapabilityVerifier::verify(missingConfiguration,
                platform, {"passwd"}, fic::platform::PamCapability::PasswordQuality,
                fic::platform::PamProviderKind::PamPwquality, missingProof,
                fic::identity::pam::PamCapabilityVerificationMode::Structural) &&
            missingProof.state == fic::identity::pam::PamEnforcementState::Missing,
        "missing-provider fixture must have a real service and Missing proof");
    require(!qualityPolicy.apply(), "I1: C2 accepted missing provider module");
    require(env.mutator.invocations.empty() && env.journal().records().empty(),
        "I1: missing provider should fail before C2 mutation");
    // A joint request also needs the PEER provider before any native write.
    writeFile(env.tree.path() / "security/pam_pwquality.so", "fixture\n");
    writeFile(env.tree.path() / "security/pam_unix.so", "fixture\n");
    writeFile(env.tree.path() / "security/pwquality.conf", "enforcing=0\n");
    require(!qualityPolicy.apply() && env.mutator.invocations.empty() && env.journal().records().empty(),
        "I1: joint apply mutated slots before proving requested peer module");
    // The absent peer remains optional when it is NOT requested.
    env.setIntent(true, false);
    require(qualityPolicy.apply(), "missing unrequested peer must not block Quality-only");
    env.setIntent(false, false); env.applyOk();
    env.setIntent(true, true);
    // The configuration intent requests BOTH capabilities; a single
    // quality-policy apply must drive ONE joint transition to Q+H.
    // Real Structural inputs (the native operation itself remains fake).
    for (const auto* module : {"pam_pwquality.so", "pam_pwhistory.so", "pam_unix.so"})
        writeFile(env.tree.path() / "security" / module, "fixture\n");
    writeFile(env.tree.path() / "security/pwquality.conf", "enforcing=0\n");
    writeFile(env.tree.path() / "security/pwhistory.conf", "remember=3\n");
    writeFile(env.tree.pamd() / "passwd", "password include common-password\n");
    require(qualityPolicy.apply(), "policy-layer joint apply failed");
    require(env.inspect().classification.topologyClass ==
            PamPasswordTopologyClass::FicQualityPlusFicHistory,
        "policy-layer apply must honor the joint configuration intent");
    // Idempotent: the second policy apply is a proven no-op.
    const std::size_t invocations = env.mutator.invocations.size();
    require(qualityPolicy.apply(), "idempotent policy-layer apply failed");
    require(env.mutator.invocations.size() == invocations,
        "policy-layer idempotent reapply must not mutate");
    PamCapabilityActivationPolicy historyPolicy(platform,
        fic::platform::PamCapability::PasswordHistory, options);
    require(historyPolicy.apply(), "joint history Structural proof failed");
    const auto records = env.journal().records().size();
    const auto graph = readFile(env.tree.pamd() / "common-password");
    for (const auto* control : {"sufficient", "[success=done default=ignore]", "unsupported"}) {
        const auto invalid = std::string("password ") + control + " pam_permit.so\n" + graph;
        writeFile(env.tree.path() / "security/pam_permit.so", "fixture\n");
        writeFile(env.tree.pamd() / "common-password", invalid);
        require(!qualityPolicy.apply() && !historyPolicy.apply(), "C2 accepted bypass/unknown control");
        require(env.mutator.invocations.size() == invocations &&
                env.journal().records().size() == records &&
                readFile(env.tree.pamd() / "common-password") == invalid,
            "C2 preflight mutated unsupported graph or ownership");
    }
    writeFile(env.tree.pamd() / "common-password", graph);
    // Both native-only and joint policy states must reach the real verifier.
    for (bool quality : {false, true}) {
        env.setIntent(quality, !quality);
        require((quality ? qualityPolicy.apply() : historyPolicy.apply()),
            "single-capability C2 Structural apply failed");
    }
    // I4: exercise the REAL ModuleArguments parameter policy independently
    // of the selected profile's history route. Required ordering is not a
    // proof that modules/control flow stayed valid since activation.
    {
        auto modulePlatform = platform;
        modulePlatform.capabilities[1].configurationMode =
            fic::platform::PamCapabilityConfigurationMode::ModuleArguments;
        modulePlatform.capabilities[1].configPath.clear();
        modulePlatform.capabilities[1].configTopology.reset();
        auto factory = [&]() {
            PamPasswordTopologyCoordinator::Options opts;
            opts.configDirectory = env.tree.pamd(); opts.stateDirectory = env.tree.state();
            opts.desiredStateReader = [&](PamPasswordRequestedState& intent, std::string& why) {
                return fic::identity::pam::readJointPasswordDesiredState(intent, modulePlatform, why, env.tree.conf());
            };
            opts.executorOptions.runner = [&](const auto& executable, const auto& args, const auto& options) {
                return env.mutator.run(executable, args, options);
            };
            return std::make_unique<PamPasswordTopologyCoordinator>(env.journal(), env.resolver, opts);
        };
        const auto applyDepth = [&]() {
            PamPasswordHistoryDepthPolicy depth(modulePlatform, factory);
            return depth.apply();
        };
        env.setIntent(true, true);
        writeFile(env.tree.conf() / "IDENTITY_ACCESS.conf",
            readFile(env.tree.conf() / "IDENTITY_ACCESS.conf") + "password_history_depth.value=007\n");
        require(applyDepth(), "I4: healthy C2 depth apply failed");
        const auto slot = readFile(env.tree.pamd() / "fic-password-history");
        const auto journal = readFile(env.tree.path() / "mutation-journal.json");
        const auto calls = env.mutator.invocations.size();
        writeFile(env.tree.conf() / "IDENTITY_ACCESS.conf",
            "enable_password_quality.status=ENABLE\nenable_password_history.status=ENABLE\npassword_history_depth.value=11\n");
        std::filesystem::remove(env.tree.path() / "security/pam_pwhistory.so");
        require(!applyDepth(), "I4: parameter apply accepted missing provider after activation");
        require(readFile(env.tree.pamd() / "fic-password-history") == slot &&
                readFile(env.tree.path() / "mutation-journal.json") == journal &&
                env.mutator.invocations.size() == calls,
            "I4: missing-provider parameter apply mutated C2 state");
        writeFile(env.tree.path() / "security/pam_pwhistory.so", "fixture\n");
        writeFile(env.tree.pamd() / "passwd",
            "password sufficient pam_permit.so\npassword include common-password\n");
        writeFile(env.tree.path() / "security/pam_permit.so", "fixture\n");
        require(!applyDepth() && readFile(env.tree.pamd() / "fic-password-history") == slot &&
                readFile(env.tree.path() / "mutation-journal.json") == journal,
            "I4: parameter apply bypassed full-scope Structural proof");
        writeFile(env.tree.pamd() / "passwd", "password include common-password\n");
        require(applyDepth(), "I4: healthy C2 refresh failed");
        const auto refreshed = env.inspect();
        require(refreshed.ownership.ficHistoryOwned &&
                env.mutator.invocations.size() == calls,
            "I4: pure depth refresh lost ownership or invoked native mutator");
        const auto stableJournal = readFile(env.tree.path() / "mutation-journal.json");
        require(applyDepth() && readFile(env.tree.path() / "mutation-journal.json") == stableJournal,
            "I4: repeated depth apply was not idempotent");
        // An old policy instance must not report success for another target.
        PamPasswordHistoryDepthPolicy staleDepth(modulePlatform, factory);
        writeFile(env.tree.conf() / "IDENTITY_ACCESS.conf",
            "enable_password_quality.status=DISABLE\nenable_password_history.status=ENABLE\n"
            "password_history_depth.value=13\npassword_history_enforce_for_root.value=yes\n");
        require(!staleDepth.apply() && readFile(env.tree.path() / "mutation-journal.json") == stableJournal,
            "I4: cached parameter value silently applied another configuration generation");
        // Current joint intent switches Normal -> Initial; both parameter
        // policies still share that single writer and historical slot journal.
        require(applyDepth(), "I4: changed joint intent did not produce HistoryInitial");
        PamPasswordHistoryEnforceForRootPolicy rootPolicy(modulePlatform, factory);
        require(rootPolicy.apply(), "I4: root flag parameter failed for HistoryInitial");
        require(env.inspect().ownership.ficHistoryInitialOwned,
            "I4: parameter apply lost initial-slot ownership");
        const auto initialJournal = readFile(env.tree.path() / "mutation-journal.json");
        const auto initialCalls = env.mutator.invocations.size();
        require(rootPolicy.apply() && readFile(env.tree.path() / "mutation-journal.json") == initialJournal &&
                env.mutator.invocations.size() == initialCalls,
            "I4: root flag idempotency changed topology or journal");
        writeFile(env.tree.conf() / "IDENTITY_ACCESS.conf",
            "enable_password_quality.status=ENABLE\nenable_password_history.status=ENABLE\n"
            "password_history_depth.value=13\npassword_history_enforce_for_root.value=yes\n");
        std::filesystem::remove(env.tree.path() / "security/pam_pwquality.so");
        require(!rootPolicy.apply() && readFile(env.tree.path() / "mutation-journal.json") == initialJournal &&
                env.mutator.invocations.size() == initialCalls,
            "I4: parameter joint peer attach ignored missing quality provider");
        writeFile(env.tree.path() / "security/pam_pwquality.so", "fixture\n");
        // A stale Required traversal must not let a parameter detach History.
        env.setIntent(false, false);
        require(!rootPolicy.apply() && readFile(env.tree.path() / "mutation-journal.json") == initialJournal &&
                env.mutator.invocations.size() == initialCalls,
            "I4: parameter apply changed topology after activation intent disabled");

    }
    // I4 ALT legacy route: production option transaction, not persistent
    // managed-entry ownership. Inject only the postcondition failure seam.
    {
        class LegacyProbe final : public PamPasswordHistoryOptionPolicy {
        public:
            LegacyProbe(const fic::platform::PamPlatformConfig& config, fic::platform::PamPolicyFeature feature)
                : PamPasswordHistoryOptionPolicy(config, feature) {}
            bool run(const std::string& value) { return applyPam(value); }
            bool failPost = false;
        protected:
            bool verifyPostMutationPamState(const fic::platform::PamCapabilityConfig& config,
                const std::vector<std::string>& services,
                const fic::identity::pam::PamProviderPolicyBinding& binding,
                const std::string& value, bool flag, std::size_t& count, std::string& why) const override {
                if (failPost) { why = "injected legacy postcondition failure"; return false; }
                return PamOptionPolicy::verifyPostMutationPamState(config, services, binding, value, flag, count, why);
            }
        };
        auto legacy = platform;
        auto& history = legacy.capabilities[1];
        history.topology = fic::platform::PamTopologyStrategyKind::AltTcbManaged;
        history.configurationMode = fic::platform::PamCapabilityConfigurationMode::ProviderConfigFile;
        history.configPath = env.tree.path() / "legacy/fic-pwhistory.conf";
        fic::platform::PamProviderConfigTopology config; config.primaryPath = history.configPath;
        history.configTopology = config;
        legacy.configDirectories = {env.tree.path() / "legacy/pam.d"};
        writeFile(env.tree.path() / "legacy/pam.d/passwd",
            "password required pam_pwhistory.so use_authtok conf=" + history.configPath.string() +
            "\npassword required pam_unix.so use_authtok\n");
        writeFile(history.configPath, "# foreign\nretry=2\nremember=3\n");
        LegacyProbe depth(legacy, fic::platform::PamPolicyFeature::PasswordHistoryDepth);
        require(depth.run("7"), "I4: legacy depth apply failed");
        const auto seven = readFile(history.configPath);
        require(seven.find("retry=2") != std::string::npos && depth.run("7") && readFile(history.configPath) == seven,
            "I4: legacy idempotency/foreign preservation failed");
        depth.failPost = true;
        require(!depth.run("11") && readFile(history.configPath) == seven,
            "I4: failed legacy transaction did not restore its exact pre-write state");
        depth.failPost = false;
        require(depth.run("11"), "I4: legacy refresh failed");
        LegacyProbe root(legacy, fic::platform::PamPolicyFeature::PasswordHistoryEnforceForRoot);
        require(root.run("yes") && root.run("no"), "I4: legacy flag toggle failed");
        writeFile(env.tree.path() / "legacy/pam.d/passwd",
            "password required pam_pwhistory.so use_authtok remember=1 conf=" + history.configPath.string() +
            "\npassword required pam_unix.so use_authtok\n");
        const auto before = readFile(history.configPath);
        require(!depth.run("13") && readFile(history.configPath) == before,
            "I4: legacy inline override conflict mutated config");
    }
    env.setIntent(false, false); env.applyOk();
    env.mutator.forceSelect(kStockPwqualityProfileId);
    env.setIntent(true, false);
    const auto foreign = readFile(env.tree.pamd() / "common-password");
    const auto foreignCalls = env.mutator.invocations.size();
    const auto foreignRecords = env.journal().records().size();
    require(qualityPolicy.apply() && qualityPolicy.apply(), "foreign quality Structural rejected");
    require(env.mutator.invocations.size() == foreignCalls &&
            env.journal().records().size() == foreignRecords &&
            readFile(env.tree.pamd() / "common-password") == foreign,
        "foreign quality was adopted or mutated");
    // A compliant foreign producer cannot hide an active Applied record
    // whose physical slot is absent. Do not silently retire/adopt it.
    for (const auto member : {fic::platform::PamCapability::PasswordQuality,
                              fic::platform::PamCapability::PasswordHistory}) {
        for (const auto status : {MutationStatus::Prepared, MutationStatus::Applied,
                                  MutationStatus::RollbackFailed}) {
            fic::rollback::MutationRecord dangling;
            const std::string name = pamCapabilityActivationPolicyName(member);
            dangling.policy = {"IDENTITY_ACCESS", "PAM", name};
            dangling.resource = "capability/" + name;
            fic::rollback::UndoDisablePamCapability undo;
            undo.topology = fic::rollback::PamTopologyKind::PamAuthUpdate;
            undo.capability = name;
            undo.activationIdentifiers = {member == fic::platform::PamCapability::PasswordQuality
                ? kFicPasswordQualityHookProfileId : kFicPasswordHistoryHookProfileId};
            dangling.undo = {fic::rollback::MutationBackend::Pam, undo};
            fic::rollback::MutationId id = 0;
            require(env.journal().prepareMutation(dangling, id, error), error);
            if (status != MutationStatus::Prepared)
                require(env.journal().setStatus(id, status, error), error);
            require(!qualityPolicy.apply() && env.mutator.invocations.size() == foreignCalls &&
                    env.journal().activeRecords(dangling.policy).size() == 1 &&
                    env.journal().activeRecords(dangling.policy)[0].status == status &&
                    readFile(env.tree.pamd() / "common-password") == foreign,
                "I1: C2 foreign no-op bypassed unresolved active provenance");
            // Explicit fixture cleanup, not production recovery or adoption.
            require(env.journal().setStatus(id, MutationStatus::RolledBack, error), error);
        }
    }
    // C2 has no foreign-history state: reject it before creating a duplicate.
    writeFile(env.tree.pamd() / "common-password", foreign +
        "password required pam_pwhistory.so use_authtok remember=0\n");
    env.setIntent(true, true);
    require(!historyPolicy.apply() && !qualityPolicy.apply() && env.mutator.invocations.size() == foreignCalls,
        "unsupported foreign history duplicated by C2");
    env.mutator.run("pam-auth-update", {"--disable", kStockPwqualityProfileId}, ProcessOptions{});
    env.setIntent(true, true);
    corruptNativeGraph = true;
    require(!qualityPolicy.apply(), "C2 native success bypassed Structural AFTER proof");
    require(env.mutator.invocations.size() > foreignCalls && !env.journal().records().empty(),
        "failed AFTER proof lost existing C2 mutation provenance");
}

void testPolicyLayerUsesJointIntent() {
    // Exercise the selected profile's real history mode: ModuleArguments
    // on D12, ProviderConfigFile on D13/Ubuntu (and in the ALT fixture).
    const auto profile = fic::platform::makeBuildPlatformProfile();
    const auto capability = std::find_if(profile.pam.capabilities.begin(),
        profile.pam.capabilities.end(), [](const auto& config) {
            return config.capability == fic::platform::PamCapability::PasswordHistory;
        });
    require(capability != profile.pam.capabilities.end(), "missing history capability");
    testPolicyLayerUsesJointIntentForMode(capability->configurationMode);
}

// ---- Step 6 follow-up (P1): coordinator-level retry of the option-update
// completion failure. The production daemon goes through
// PamPasswordTopologyCoordinator::applyJointRequestedState(), so the
// recovery of the exact selected+Active+Prepared crash state MUST work at
// this layer, not only at the raw writer/executor layer.

// I2: a conflict in one domain must stop an actual new action in the other.
void testDanglingOwnershipBeforePeerMutation(bool quality) {
    for (const auto status : {MutationStatus::Prepared, MutationStatus::Applied, MutationStatus::RollbackFailed}) {
        WiringEnvironment env;
        const std::string name = quality ? "enable_password_quality" : "enable_password_history";
        fic::rollback::MutationRecord record;
        record.policy = {"IDENTITY_ACCESS", "PAM", name};
        record.resource = "capability/" + name;
        fic::rollback::UndoDisablePamCapability undo;
        undo.topology = fic::rollback::PamTopologyKind::PamAuthUpdate;
        undo.capability = name;
        undo.activationIdentifiers = {quality ? kFicPasswordQualityHookProfileId
                                             : kFicPasswordHistoryHookProfileId};
        record.undo = {fic::rollback::MutationBackend::Pam, undo};
        fic::rollback::MutationId id = 0;
        std::string error;
        require(env.journal().prepareMutation(record, id, error), error);
        if (status != MutationStatus::Prepared)
            require(env.journal().setStatus(id, status, error), error);
        if (quality) env.mutator.forceSelect(kStockPwqualityProfileId);
        env.setIntent(!quality, quality);
        std::vector<std::pair<std::filesystem::path, std::string>> before;
        for (const auto& entry : std::filesystem::directory_iterator(env.tree.pamd()))
            before.emplace_back(entry.path(), readFile(entry.path()));
        const auto state = readFile(env.mutator.stateFile());
        const auto journal = readFile(env.tree.path() / "mutation-journal.json");
        const auto calls = env.mutator.invocations.size();
        env.applyFail("dangling ownership before peer action");
        require(env.mutator.invocations.size() == calls,
            "I2: dangling " + name + " allowed native peer mutation");
        for (const auto& [path, bytes] : before)
            require(readFile(path) == bytes, "I2: changed " + path.string());
        require(readFile(env.mutator.stateFile()) == state &&
                readFile(env.tree.path() / "mutation-journal.json") == journal,
            "I2: changed selection or journal before admission");
        require(!env.coordinator->lastResult().changedSystemState,
            "admission rejection reported own mutation");
        if (status == MutationStatus::Applied) {
            env.setIntent(false, false);
            const auto release = env.rollback(name);
            require(release.rollbackCompleted(), "explicit absent-ownership release blocked: " + release.message);
            require(env.mutator.invocations.size() == calls &&
                    readFile(env.mutator.stateFile()) == state,
                "absent-ownership rollback reconstructed a slot or touched foreign selection");
        }
    }
}

// Exact recovery is independent of the newly requested goal/preflight.
// Both selected history variants must complete the OLD receipt before an
// unavailable new goal is rejected; no topology/options mutation is allowed.
void testExactRecoveryBeforeRejectedIntent() {
    for (const bool quality : {true, false}) {
        WiringEnvironment env;
        env.setIntent(quality, true);
        env.applyOk();
        env.optionDepth = 7;
        env.coordinator->setHistoryJournalCompletionFaultHookForTests([] { return false; });
        env.applyFail("completion fault");
        const auto crash = env.inspect();
        require(quality ? crash.ownership.ficHistoryPrepared : crash.ownership.ficHistoryInitialPrepared,
            "expected exact selected Prepared variant");
        const auto recordCount = env.journal().records().size();
        const auto calls = env.mutator.invocations.size();
        std::vector<std::pair<std::filesystem::path, std::string>> bytes;
        for (const auto& entry : std::filesystem::directory_iterator(env.tree.pamd()))
            bytes.emplace_back(entry.path(), readFile(entry.path()));
        env.optionDepth = 11; // must not become the historical recovery value
        env.setIntent(!quality, true);
        env.rebuildCoordinator(); // persisted Prepared recovery, fresh executor
        bool proofSawRecovered = false;
        std::string error;
        require(!env.coordinator->applyJointRequestedState(error,
            [&](const PamPasswordRequestedState& intent, std::string& proofError) {
                proofSawRecovered = env.statusOf("enable_password_history") == MutationStatus::Applied;
                require(intent.qualityRequested == !quality && intent.historyOptions.remember == 11,
                    "preflight received stale intent");
                proofError = "new requested provider unavailable";
                return false;
            }), "rejected new Structural goal succeeded");
        require(proofSawRecovered, "Structural preflight blocked existing exact recovery");
        require(env.mutator.invocations.size() == calls && env.journal().records().size() == recordCount,
            "recovery performed new action or added record");
        for (const auto& [path, value] : bytes)
            require(readFile(path) == value, "recovery rewrote slot/generated stack");
        const auto recovered = env.inspect();
        require(quality ? recovered.ownership.ficHistoryOwned : recovered.ownership.ficHistoryInitialOwned,
            "recovery did not prove historical ownership");
    }
}

void testPreflightDriftBeforeMutation() {
    WiringEnvironment env;
    env.setIntent(true, true);
    std::string error;
    require(!env.coordinator->applyJointRequestedState(error,
        [&](const PamPasswordRequestedState&, std::string&) {
            env.mutator.forceSelect(kStockPwqualityProfileId);
            return true;
        }), "preflight drift authorized stale plan");
    require(env.mutator.invocations.empty() && env.journal().records().empty(),
        "preflight drift mutated or acquired ownership");
}

void testJointOptionRetryPreparedCompletion() {
    WiringEnvironment env;
    // 1. Normal joint activation (Q + history consumer): selected + Active
    // + Applied, remember=3.
    env.setIntent(true, true);
    env.applyOk();
    const auto before = env.inspect();
    require(before.selections.ficHistorySelected &&
            before.ownership.ficHistoryOwned,
        "joint retry: normal owned activation expected");
    const std::uint64_t appliedId = before.historySlotMutationId;
    const std::size_t nativeCalls = env.mutator.invocations.size();
    const std::size_t recordCount = env.journal().records().size();

    // 2./3. remember=7 through the coordinator with an injected journal
    // completion failure AFTER the durable slot write.
    env.optionDepth = 7;
    env.coordinator->setHistoryJournalCompletionFaultHookForTests(
        [] { return false; });
    env.applyFail("joint retry: the completion failure must fail the apply");
    const auto crash = env.inspect();
    require(crash.selections.ficHistorySelected,
        "joint retry: the identity stays selected");
    require(crash.ownership.ficHistoryPrepared &&
                !crash.ownership.ficHistoryOwned,
        "joint retry: the exact Prepared binding stays");
    require(crash.historySlotMutationId == appliedId,
        "joint retry: same mutation id (journal refresh)");
    require(env.journal().records().size() == recordCount,
        "joint retry: no extra journal record");
    require(env.mutator.invocations.size() == nativeCalls,
        "joint retry: no pam-auth-update call from the failed option update");
    std::string expected;
    std::string error;
    require(PamManagedPasswordSlots::renderActiveHistoryNormal(
                appliedId,
                ManagedPwhistorySlotOptions{std::optional<unsigned>(7), false},
                expected, error),
        "joint retry: render");
    require(readFile(env.tree.pamd() / "fic-password-history") == expected,
        "joint retry: the new option bytes stay durable");

    // 4. Retry through the coordinator: the exact Prepared state is
    // recovered and the joint apply succeeds with the same mutation id.
    env.coordinator->setHistoryJournalCompletionFaultHookForTests(nullptr);
    env.applyOk();
    const auto after = env.inspect();
    require(after.selections.ficHistorySelected &&
            after.ownership.ficHistoryOwned,
        "joint retry: normal ownership after recovery");
    require(after.historySlotMutationId == appliedId,
        "joint retry: the exact same mutation id is preserved");
    require(env.journal().records().size() == recordCount,
        "joint retry: still no extra journal record");
    require(env.mutator.invocations.size() == nativeCalls,
        "joint retry: no pam-auth-update call during recovery");
    require(readFile(env.tree.pamd() / "fic-password-history") == expected,
        "joint retry: remember=7 proven on the slot");
}

// ---- Step 6 follow-up (P1, restart semantics): the journal object and the
// coordinator are reconstructed from the persistent state (daemon
// crash/restart shape) and the SAME config is applied: the exact Prepared
// option-update state is still recovered.

void testJointRestartRecoveryPreparedCompletion() {
    WiringEnvironment env;
    env.setIntent(true, true);
    env.applyOk();
    const auto before = env.inspect();
    require(before.ownership.ficHistoryOwned,
        "restart recovery: normal owned activation expected");
    const std::uint64_t appliedId = before.historySlotMutationId;
    const std::size_t nativeCalls = env.mutator.invocations.size();
    const std::size_t recordCount = env.journal().records().size();

    env.optionDepth = 7;
    env.coordinator->setHistoryJournalCompletionFaultHookForTests(
        [] { return false; });
    env.applyFail("restart recovery: completion failure expected");
    const auto crash = env.inspect();
    require(crash.ownership.ficHistoryPrepared &&
                !crash.ownership.ficHistoryOwned &&
                crash.historySlotMutationId == appliedId,
        "restart recovery: exact Prepared crash state expected");

    // Process restart: drop and reconstruct the journal object from the
    // SAME persistent path, then rebuild the coordinator over it.
    fic::rollback::DaemonMutationJournal::instance().resetOverride();
    fic::rollback::DaemonMutationJournal::instance().setOverridePath(
        env.tree.path() / "mutation-journal.json");
    env.rebuildCoordinator();
    env.coordinator->setHistoryJournalCompletionFaultHookForTests(nullptr);
    env.applyOk();
    const auto after = env.inspect();
    require(after.selections.ficHistorySelected &&
            after.ownership.ficHistoryOwned &&
            after.historySlotMutationId == appliedId,
        "restart recovery: the reconstructed apply completed the exact "
        "Prepared state with the same id");
    require(env.journal().records().size() == recordCount,
        "restart recovery: no extra journal record");
    require(env.mutator.invocations.size() == nativeCalls,
        "restart recovery: no pam-auth-update call during recovery");
}

// ---- Support contract (ReadOnly lift) ----

void testSupportContract() {
    const fic::platform::PlatformProfile profile =
        fic::platform::makeBuildPlatformProfile();
    const bool mutableDomain = profile.pam.passwordTopologyRuntimeMutable;
    // Evidence-based acceptance: exactly the gate-validated platforms are
    // lifted; every other platform keeps the safe state.
    if (profile.id == "debian-12" || profile.id == "ubuntu-24.04" ||
        profile.id == "debian-13" || profile.id == "ubuntu-26.04") {
        require(mutableDomain,
            "Debian 12 / Debian 13 / Ubuntu 24.04 / Ubuntu 26.04 must be "
                "lifted (real gates passed on each)");
    } else {
        require(!mutableDomain,
            "non-validated platform " + profile.id +
                " must stay ReadOnly");
    }

    const std::vector<fic::platform::PamPolicyFeature> passwordFeatures = {
        fic::platform::PamPolicyFeature::PasswordMinLength,
        fic::platform::PamPolicyFeature::PasswordMinClasses,
        fic::platform::PamPolicyFeature::PasswordCheckUsername,
        fic::platform::PamPolicyFeature::PasswordCheckGecos,
        fic::platform::PamPolicyFeature::PasswordQualityEnforceForRoot,
        fic::platform::PamPolicyFeature::PasswordMinChangedCharacters,
        fic::platform::PamPolicyFeature::PasswordMinLowercase,
        fic::platform::PamPolicyFeature::PasswordMinUppercase,
        fic::platform::PamPolicyFeature::PasswordMinDigits,
        fic::platform::PamPolicyFeature::PasswordMinOther,
        fic::platform::PamPolicyFeature::PasswordHistoryDepth,
        fic::platform::PamPolicyFeature::PasswordHistoryEnforceForRoot,
    };
    for (const fic::platform::PamPolicyFeature feature : passwordFeatures) {
        const auto support =
            fic::identity::pam::pamPolicySupport(profile.pam, feature);
        if (support ==
            fic::platform::PamPolicySupport::Unsupported) {
            continue; // provider binding absent on this platform
        }
        const auto capability = fic::identity::pam::pamPolicyCapability(feature);
        const auto config = std::find_if(profile.pam.capabilities.begin(),
            profile.pam.capabilities.end(), [capability](const auto& item) {
                return item.capability == capability;
            });
        require(config != profile.pam.capabilities.end(), "missing capability");
        if (config->topology != fic::platform::PamTopologyStrategyKind::PamAuthUpdate) {
            require(support == (config->topology == fic::platform::PamTopologyStrategyKind::AltTcbManaged
                        ? fic::platform::PamPolicySupport::RequiresTopologyActivation
                        : fic::platform::PamPolicySupport::Supported),
                    "non-PamAuthUpdate support must follow its own topology contract");
            continue;
        }
        require(mutableDomain
                    ? support == fic::platform::PamPolicySupport::
                          RequiresTopologyActivation
                    : support ==
                          fic::platform::PamPolicySupport::ReadOnly,
            "password feature support must follow the validated lift flag");
    }

    // Negative: clearing the flag restores the safe state on the SAME
    // platform composition.
    auto readOnlyPlatform = profile.pam;
    readOnlyPlatform.passwordTopologyRuntimeMutable = false;
    for (const fic::platform::PamPolicyFeature feature : passwordFeatures) {
        const auto support =
            fic::identity::pam::pamPolicySupport(readOnlyPlatform, feature);
        if (support ==
            fic::platform::PamPolicySupport::Unsupported) {
            continue;
        }
        const auto capability = fic::identity::pam::pamPolicyCapability(feature);
        const auto config = std::find_if(readOnlyPlatform.capabilities.begin(),
            readOnlyPlatform.capabilities.end(), [capability](const auto& item) {
                return item.capability == capability;
            });
        require(config != readOnlyPlatform.capabilities.end(), "missing capability");
        if (config->topology != fic::platform::PamTopologyStrategyKind::PamAuthUpdate) {
            require(support == fic::identity::pam::pamPolicySupport(profile.pam, feature),
                    "lift flag must not change non-PamAuthUpdate support");
            continue;
        }
        require(support == fic::platform::PamPolicySupport::ReadOnly,
            "without the validated lift flag password policies must stay "
            "ReadOnly");
    }

    // Negative: the flag must not create mutable support outside the
    // PamAuthUpdate topology.
    auto staticPlatform = readOnlyPlatform;
    staticPlatform.passwordTopologyRuntimeMutable = true;
    for (auto& capability : staticPlatform.capabilities) {
        if (capability.capability !=
                fic::platform::PamCapability::AuthenticationLockout) {
            capability.topology =
                fic::platform::PamTopologyStrategyKind::StaticVerifyOnly;
        }
    }
    require(fic::identity::pam::pamPolicySupport(
                staticPlatform,
                fic::platform::PamPolicyFeature::PasswordQualityEnforceForRoot) ==
            fic::platform::PamPolicySupport::Supported,
        "the flag must not lift non-PamAuthUpdate topologies");
}

// ---- Step 6 follow-up (P3/§20): per-option module-argument evidence gates
// the support classification on ModuleArguments history platforms. The
// capability-wide ModuleArguments mode is never sufficient for both
// options: Depth follows pwhistoryRemember, EnforceForRoot follows
// pwhistoryEnforceForRoot.

void testOptionEvidenceSupportContract() {
    fic::platform::PamPlatformConfig platform =
        fic::platform::makeBuildPlatformProfile().pam;
    auto historyIt = std::find_if(
        platform.capabilities.begin(), platform.capabilities.end(),
        [](const fic::platform::PamCapabilityConfig& capability) {
            return capability.capability ==
                fic::platform::PamCapability::PasswordHistory;
        });
    require(historyIt != platform.capabilities.end(),
        "option evidence contract: history capability expected");
    fic::platform::PamCapabilityConfig& history = *historyIt;
    history.topology = fic::platform::PamTopologyStrategyKind::PamAuthUpdate;
    history.configurationMode =
        fic::platform::PamCapabilityConfigurationMode::ModuleArguments;
    const bool mutableDomain = platform.passwordTopologyRuntimeMutable;
    const auto mutableSupport =
        mutableDomain
        ? fic::platform::PamPolicySupport::RequiresTopologyActivation
        : fic::platform::PamPolicySupport::ReadOnly;

    history.moduleArgumentSupport = {false, true};
    require(fic::identity::pam::pamPolicySupport(
                platform,
                fic::platform::PamPolicyFeature::PasswordHistoryDepth) ==
            fic::platform::PamPolicySupport::ReadOnly,
        "depth must be ReadOnly without the pwhistoryRemember evidence");
    require(fic::identity::pam::pamPolicySupport(
                platform,
                fic::platform::PamPolicyFeature::PasswordHistoryEnforceForRoot) ==
            mutableSupport,
        "enforce_for_root must follow its own evidence flag");

    history.moduleArgumentSupport = {true, false};
    require(fic::identity::pam::pamPolicySupport(
                platform,
                fic::platform::PamPolicyFeature::PasswordHistoryDepth) ==
            mutableSupport,
        "depth must follow its own evidence flag");
    require(fic::identity::pam::pamPolicySupport(
                platform,
                fic::platform::PamPolicyFeature::PasswordHistoryEnforceForRoot) ==
            fic::platform::PamPolicySupport::ReadOnly,
        "enforce_for_root must be ReadOnly without its evidence flag");

    history.moduleArgumentSupport = {true, true};
    require(fic::identity::pam::pamPolicySupport(
                platform,
                fic::platform::PamPolicyFeature::PasswordHistoryDepth) ==
            mutableSupport,
        "depth mutable with the full evidence");
    require(fic::identity::pam::pamPolicySupport(
                platform,
                fic::platform::PamPolicyFeature::PasswordHistoryEnforceForRoot) ==
            mutableSupport,
        "enforce_for_root mutable with the full evidence");
}

// ---- Step 6 follow-up (P2, Variant A): the option policies route through
// the C2 joint coordinator ONLY on ModuleArguments platforms. On
// provider-config-file production profiles (Ubuntu 24.04) the option
// policies MUST keep the classic path, and the profile must carry no
// module-argument evidence.

class HistoryOptionRoutingProbe final
    : public PamPasswordHistoryOptionPolicy {
public:
    explicit HistoryOptionRoutingProbe(
        fic::platform::PamPlatformConfig config)
        : PamPasswordHistoryOptionPolicy(
              std::move(config),
              fic::platform::PamPolicyFeature::PasswordHistoryDepth) {}
    bool c2RoutingProbe() const { return c2ManagedHistoryDomain(); }
};

void testOptionPolicyRoutingMatchesProfileMode() {
    const fic::platform::PlatformProfile profile =
        fic::platform::makeBuildPlatformProfile();
    const auto* history = fic::identity::pam::capabilityConfig(
        profile.pam, fic::platform::PamCapability::PasswordHistory);
    require(history != nullptr,
        "routing contract: history capability expected");
    HistoryOptionRoutingProbe probe(profile.pam);
    require(probe.c2RoutingProbe() ==
                (history->configurationMode ==
                    fic::platform::PamCapabilityConfigurationMode::
                        ModuleArguments),
        "the option-policy routing must match the profile configuration "
        "mode");
    if (profile.id == "ubuntu-24.04" || profile.id == "debian-13" ||
        profile.id == "ubuntu-26.04") {
        require(!probe.c2RoutingProbe(),
            "ProviderConfigFile-platform production option policies "
                "(Ubuntu 24.04 / Ubuntu 26.04 / Debian 13) must keep the "
                "classic path (the pwhistory options gate proves the "
                "production provider-config option path there, NOT "
                "ModuleArguments wiring)");
        require(!history->moduleArgumentSupport.pwhistoryRemember &&
                    !history->moduleArgumentSupport.pwhistoryEnforceForRoot,
            "ProviderConfigFile platforms must carry no module-argument "
                "evidence");
    } else if (profile.id == "debian-12") {
        require(probe.c2RoutingProbe(),
            "Debian 12 production option policies must route through the "
            "C2 joint coordinator");
    }
}

} // namespace

// ---- Step 6: joint desired-state reader (Q/H intent + history options) ----

void testJointDesiredStateReaderOptions() {
    const fic::platform::PamPlatformConfig moduleArgumentsPlatform = [] {
        fic::platform::PamPlatformConfig config;
        config.capabilities = {
            {fic::platform::PamCapability::PasswordHistory,
             fic::platform::PamProviderKind::PamPwhistory,
             fic::platform::PamScope::EffectivePasswordStack, {},
             fic::platform::PamTopologyStrategyKind::PamAuthUpdate, {},
             std::nullopt,
             fic::platform::PamIdentitySubjectScope::AllPamSubjects,
             fic::platform::PamCapabilityConfigurationMode::ModuleArguments}};
        return config;
    }();
    const fic::platform::PamPlatformConfig evidencedPlatform = [] {
        fic::platform::PamPlatformConfig config;
        config.capabilities = {
            {fic::platform::PamCapability::PasswordHistory,
             fic::platform::PamProviderKind::PamPwhistory,
             fic::platform::PamScope::EffectivePasswordStack, {},
             fic::platform::PamTopologyStrategyKind::PamAuthUpdate, {},
             std::nullopt,
             fic::platform::PamIdentitySubjectScope::AllPamSubjects,
             fic::platform::PamCapabilityConfigurationMode::ModuleArguments}};
        config.capabilities[0].moduleArgumentSupport = {true, true};
        return config;
    }();
    const fic::platform::PamPlatformConfig providerConfigPlatform = [] {
        fic::platform::PamPlatformConfig config;
        config.capabilities = {
            {fic::platform::PamCapability::PasswordHistory,
             fic::platform::PamProviderKind::PamPwhistory,
             fic::platform::PamScope::EffectivePasswordStack, {},
             fic::platform::PamTopologyStrategyKind::PamAuthUpdate}};
        return config;
    }();
    TemporaryDirectory tree;
    const auto confPath = tree.path() / "IDENTITY_ACCESS.conf";
    const auto writeConfig = [&](const std::string& content) {
        writeFile(confPath, content);
    };

    // Module-arguments platform WITHOUT the pwhistoryRemember evidence
    // (P3a): the reader fails closed EVEN for an unconfigured depth — it
    // must never silently render a remember token the platform profile
    // does not evidence.
    writeConfig(
        "enable_password_quality.status=DISABLE\n"
        "enable_password_history.status=ENABLE\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(!readJointPasswordDesiredState(
                    requested, moduleArgumentsPlatform, error, tree.path()),
            "reader: un-evidenced remember must fail closed even for the "
            "default depth");
    }
    // P3a (configured): a configured depth without the remember evidence
    // fails closed as well.
    writeConfig(
        "enable_password_history.status=ENABLE\n"
        "password_history_depth.value=7\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(!readJointPasswordDesiredState(
                    requested, moduleArgumentsPlatform, error, tree.path()),
            "reader: a configured depth without the remember evidence must "
            "fail closed");
    }
    // P3c: evidenced module-arguments platform — options from the SAME
    // config snapshot; an unconfigured depth uses the explicit policy
    // default.
    writeConfig(
        "enable_password_quality.status=DISABLE\n"
        "enable_password_history.status=ENABLE\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(readJointPasswordDesiredState(
                    requested, evidencedPlatform, error, tree.path()),
            "reader: baseline read failed: " + error);
        require(requested.qualityRequested == false &&
                requested.historyRequested == true,
            "reader: joint request");
        require(requested.historyOptions.remember ==
                    std::optional<unsigned>(kPasswordHistoryDepthDefault),
            "reader: unconfigured depth uses the policy default");
        require(!requested.historyOptions.enforceForRoot,
            "reader: unconfigured enforce token stays absent");
    }
    // P3c (configured): the configured depth is honored and the evidenced
    // enforce token is rendered.
    writeConfig(
        "enable_password_quality.status=ENABLE\n"
        "enable_password_history.status=ENABLE\n"
        "password_history_depth.value=7\n"
        "password_history_enforce_for_root.value=yes\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(readJointPasswordDesiredState(
                    requested, evidencedPlatform, error, tree.path()),
            "reader: configured read failed: " + error);
        require(requested.historyOptions.remember == std::optional<unsigned>(7),
            "reader: configured depth honored");
        require(requested.historyOptions.enforceForRoot,
            "reader: enforce token present with platform evidence");
    }
    // P3b: remember evidenced but enforce_for_root NOT evidenced — a
    // configured enforce=yes fails closed (per-option evidence gates).
    {
        auto halfEvidenced = moduleArgumentsPlatform;
        halfEvidenced.capabilities[0].moduleArgumentSupport = {true, false};
        writeConfig(
            "enable_password_history.status=ENABLE\n"
            "password_history_enforce_for_root.value=yes\n");
        PamPasswordRequestedState requested;
        std::string error;
        require(!readJointPasswordDesiredState(
                    requested, halfEvidenced, error, tree.path()),
            "reader: enforce token without the enforce evidence must fail "
            "closed");
    }
    // no -> token absent.
    writeConfig(
        "enable_password_history.status=ENABLE\n"
        "password_history_enforce_for_root.value=no\n");
    {
        auto evidenced = moduleArgumentsPlatform;
        evidenced.capabilities[0].moduleArgumentSupport = {true, true};
        PamPasswordRequestedState requested;
        std::string error;
        require(readJointPasswordDesiredState(
                    requested, evidenced, error, tree.path()),
            "reader: no-value read failed: " + error);
        require(!requested.historyOptions.enforceForRoot,
            "reader: no means the bare token is absent");
    }
    // Malformed depth fails closed (parser gate, on the evidenced
    // platform so the remember evidence gate is not the reason).
    writeConfig(
        "enable_password_history.status=ENABLE\n"
        "password_history_depth.value=51\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(!readJointPasswordDesiredState(
                    requested, evidencedPlatform, error, tree.path()),
            "reader: out-of-range depth must fail closed");
    }
    writeConfig(
        "enable_password_history.status=ENABLE\n"
        "password_history_depth.value=abc\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(!readJointPasswordDesiredState(
                    requested, evidencedPlatform, error, tree.path()),
            "reader: malformed depth must fail closed");
    }
    // Malformed enforce value fails closed.
    writeConfig(
        "enable_password_history.status=ENABLE\n"
        "password_history_enforce_for_root.value=maybe\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(!readJointPasswordDesiredState(
                    requested, evidencedPlatform, error, tree.path()),
            "reader: malformed enforce value must fail closed");
    }
    // Provider-config-file platform: slot bodies carry no optional
    // arguments; the reader leaves the options empty (options live in
    // pwhistory.conf via the classic option-policy path).
    writeConfig(
        "enable_password_history.status=ENABLE\n"
        "password_history_depth.value=7\n");
    {
        PamPasswordRequestedState requested;
        std::string error;
        require(readJointPasswordDesiredState(
                    requested, providerConfigPlatform, error, tree.path()),
            "reader: provider-config read failed: " + error);
        require(!requested.historyOptions.remember.has_value() &&
                !requested.historyOptions.enforceForRoot,
            "reader: provider-config platform keeps empty slot options");
    }
}

int main() {
    const std::vector<std::pair<const char*, void (*)()>> tests = {
        {"historyInitialAuxiliaryProviderIsNotQuality", testHistoryInitialAuxiliaryProviderIsNotQuality},
        {"R1_noneToQuality", testR1_noneToQuality},
        {"R2_noneToHistory", testR2_noneToHistory},
        {"R3_noneToQualityPlusHistory", testR3_noneToQualityPlusHistory},
        {"R4_qualityToQualityPlusHistory",
            testR4_qualityToQualityPlusHistory},
        {"R5_historyToQualityPlusHistory",
            testR5_historyToQualityPlusHistory},
        {"R6_qualityPlusHistoryToQuality",
            testR6_qualityPlusHistoryToQuality},
        {"R7_qualityPlusHistoryToHistory",
            testR7_qualityPlusHistoryToHistory},
        {"R8_toNone", testR8_toNone},
        {"R9_idempotentReapply", testR9_idempotentReapply},
        {"R10_restartReconcileIsNoOp", testR10_restartReconcileIsNoOp},
        {"R11_foreignPreExisting", testR11_foreignPreExistingSatisfiesQuality},
        {"R12_foreignAddedDuringActivity",
            testR12_foreignAddedDuringActivityPreservedOnRollback},
        {"R13_rollbackQuality", testR13_applyQualityRollbackToNone},
        {"R14_rollbackHistory", testR14_applyHistoryRollbackToNone},
        {"R15_rollbackQualityPlusHistory",
            testR15_applyQualityPlusHistoryRollbackToNone},
        {"R16_rollbackVariantSwitch",
            testR16_rollbackVariantSwitchRestoresJointState},
        {"rollbackFailure", testRollbackFailureNeverMarksRolledBack},
        {"selectedButUnowned", testSelectedButUnownedFailsClosed},
        {"unsafeState", testUnsafeStateFailsBeforeMutation},
        {"policyLayerJointIntent", testPolicyLayerUsesJointIntent},
        {"jointDesiredStateReaderOptions",
            testJointDesiredStateReaderOptions},
        {"danglingQualityBeforeHistoryMutation", [] { testDanglingOwnershipBeforePeerMutation(true); }},
        {"danglingHistoryBeforeQualityMutation", [] { testDanglingOwnershipBeforePeerMutation(false); }},
        {"exactRecoveryBeforeRejectedIntent", testExactRecoveryBeforeRejectedIntent},
        {"preflightDriftBeforeMutation", testPreflightDriftBeforeMutation},
        {"jointOptionRetryPreparedCompletion",
            testJointOptionRetryPreparedCompletion},
        {"jointRestartRecoveryPreparedCompletion",
            testJointRestartRecoveryPreparedCompletion},
        {"optionEvidenceSupportContract", testOptionEvidenceSupportContract},
        {"optionPolicyRoutingMatchesProfileMode",
            testOptionPolicyRoutingMatchesProfileMode},
        {"supportContract", testSupportContract},
    };

    std::size_t failed = 0;
    for (const auto& entry : tests) {
        try {
            entry.second();
            std::cout << "PASS " << entry.first << '\n';
        } catch (const std::exception& exception) {
            ++failed;
            std::cout << "FAIL " << entry.first << ": "
                      << exception.what() << '\n';
        } catch (...) {
            ++failed;
            std::cout << "FAIL " << entry.first << ": unknown exception\n";
        }
    }
    if (failed != 0) {
        std::cout << failed << " wiring test(s) FAILED\n";
        return 1;
    }
    std::cout << "all pam password wiring tests passed\n";
    return 0;
}








