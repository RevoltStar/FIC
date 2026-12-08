#include "modules/identity_access/pam/PamPasswordTopologyCoordinator.h"

#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/pam/PamPlatformComposition.h"

#include <rollback/DaemonMutationJournal.h>

#include <utility>

namespace fic::identity::pam {
namespace {

bool proveEffectiveLocalHistory(
    const fic::platform::PamPlatformConfig& platform,
    const PamPasswordTopologySnapshot& snapshot, std::string& error) {
    const bool initial = snapshot.selections.ficHistoryInitialSelected;
    if (!initial && !snapshot.selections.ficHistorySelected) return true;
    if (initial && !snapshot.generated.historyInitialDomainProducer) {
        error = "HistoryInitial has no proven domain token producer";
        return false;
    }
    if (!initial && !snapshot.generated.localHistoryConsumerHook) {
        error = "History consumer has no proven local-only hook";
        return false;
    }
    const auto* scope = scopeConfig(platform, fic::platform::PamScope::EffectivePasswordStack);
    PamConfiguration configuration(platform);
    std::vector<std::string> services;
    if (!scope || !configuration.existingServices(scope->services, services, error) ||
        services.empty()) {
        if (error.empty()) error = "no PAM service available for the C2 password proof";
        return false;
    }
    if (platform.configDirectories.empty()) {
        error = "no PAM configuration directory for the C2 password proof";
        return false;
    }
    const auto& directory = platform.configDirectories.front();
    const auto historySource = directory /
        (initial ? PamManagedPasswordSlots::historyInitialSlot().fileName
                 : PamManagedPasswordSlots::historyNormalSlot().fileName);
    const auto qualitySource = directory /
        (snapshot.selections.ficQualitySelected
            ? PamManagedPasswordSlots::qualitySlot().fileName : "common-password");
    for (const auto& service : services) {
        PamEffectiveStack stack;
        if (!configuration.buildEffectiveStack(service, PamManagementGroup::Password,
                                               stack, error))
            return false;
        // The symbolic proof must operate on the very providers authorized
        // by the generated C2 stack. Reject extra or substituted providers
        // from outer services and substacks before analyzing reachability.
        std::size_t historyCount = 0;
        std::size_t qualityCount = 0;
        std::vector<const PamStackEntry*> pending;
        for (const auto& entry : stack.entries) pending.push_back(&entry);
        while (!pending.empty()) {
            const auto* entry = pending.back();
            pending.pop_back();
            const auto module = std::filesystem::path(entry->rule.module).filename();
            if (module == "pam_pwhistory.so") {
                if (entry->rule.source != historySource) {
                    error = service + ": History provider is outside its managed slot";
                    return false;
                }
                ++historyCount;
            }
            if (module == "pam_pwquality.so") {
                if (entry->rule.source != qualitySource) {
                    error = service + ": Quality/token producer has an unexpected source";
                    return false;
                }
                ++qualityCount;
            }
            for (const auto& child : entry->substack) pending.push_back(&child);
        }
        if (historyCount != 1 || qualityCount != 1) {
            error = service + ": ambiguous History/Quality provider count (Rule I)";
            return false;
        }
        PamPasswordFlowAnalysis analysis;
        if (!analyzePasswordFlow(stack, platform, {!initial, true, true, initial},
                                 analysis, error))
            return false;
        if (!analysis.violations.empty()) {
            error = service + ": Rule G: " + analysis.violations.front().message;
            return false;
        }
    }
    return true;
}

} // namespace

std::unique_ptr<PamPasswordTopologyCoordinator>
PamPasswordTopologyCoordinator::makeProduction(
    const fic::platform::PlatformExecutableResolver& executables,
    const fic::platform::PlatformProfile& platform,
    std::string& error) {
    fic::rollback::MutationJournal* journal =
        fic::rollback::DaemonMutationJournal::instance().tryGet(error);
    if (journal == nullptr) {
        error = "PAM mutation journal unavailable: " + error;
        return nullptr;
    }
    Options options;
    const auto pamConfig = platform.pam;
    const auto* history = capabilityConfig(
        pamConfig, fic::platform::PamCapability::PasswordHistory);
    if (history && history->subjectScope ==
                       fic::platform::PamIdentitySubjectScope::LocalUsersOnly) {
        options.executorOptions.proveEffectiveHistory =
            [pamConfig](const PamPasswordTopologySnapshot& snapshot, std::string& proofError) {
                return proveEffectiveLocalHistory(pamConfig, snapshot, proofError);
            };
    }
    // One configuration snapshot carries joint intent and History options.
    options.desiredStateReader =
        [pamConfig](PamPasswordRequestedState& requested, std::string& readerError) {
            return readJointPasswordDesiredState(requested, pamConfig, readerError);
        };
    return std::make_unique<PamPasswordTopologyCoordinator>(
        *journal, executables, std::move(options));
}

} // namespace fic::identity::pam
