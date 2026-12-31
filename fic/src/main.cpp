#include "daemon/PeriodicApplySchedule.h"
#include "modules/global/system_settings/PeriodicApplySettings.h"
#include "modules/dc/DC.h"
#include "daemon/DeviceStartupReadiness.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <clocale>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <fstream>
#include <iostream>
#include <locale>
#include <limits>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <grp.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include <systemd/sd-daemon.h>
#include <systemd/sd-login.h>

#include "daemon/main_function.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "daemon/AdminAudit.h"
#include "daemon/CalcHashCommand.h"
#include "daemon/LogRecordsReader.h"
#include "daemon/DeviceIncidentEvent.h"
#include "modules/identity_access/pam/AltPamFaillockTopologyManager.h"
#include "modules/identity_access/pam/AltPamPasswordHistoryTopologyManager.h"
#include "modules/identity_access/pam/PamManagedPasswordSlotBootstrap.h"
#include "modules/identity_access/pam/PamPlatformComposition.h"
#include "modules/identity_access/pam/PamSlotAttachValidator.h"
#include "policy/registry/PolicyRegistryJson.h"
#include "policy/registry/PolicyRegistryMutation.h"
#include "rollback/DaemonMutationJournal.h"
#include "service/sssd/SssdTransactionCoordinator.h"
#include "daemon/DaemonInstanceLock.h"
#include "daemon/UninstallLifecycle.h"
#include "daemon/InstallationProof.h"
#include "daemon/UninstallRollback.h"
#include "modules/net/ssh/SshRollback.h"
#include "modules/net/ssh/SshMfaPolicy.h"
#include "modules/net/ssh/SshConfigFile.h"
#include <fic/core/integrity/ContentDigest.h>
#include "modules/identity_access/pam/PamMfaCoordinator.h"
#ifdef FIC_MFA_V2_BACKEND
#include "daemon/MfaV2Backend.h"
#include "SystemLogin.h"
#include "Administration.h"
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
#include "PolkitRuntime.h"
#endif
#endif
#include "modules/identity_access/pam/MfaEnrollment.h"
#include "modules/identity_access/pam/PamProviderManagedLock.h"
#include "modules/identity_access/IdentityAccessPolicy.h"
#include "modules/net/ssh/SshResourceLock.h"
#include "daemon/PackageWritersQuiescence.h"
#include <fic/core/process/ExclusivePidLock.h>
#include "daemon/MaintenanceAdmission.h"
#include "daemon/PackageLifecycleAdmission.h"
#include <fic/ipc/FicAdminSocket.h>
#include <fic/ipc/FicIpcClient.h>
#include <fic/ipc/FicReadinessStatus.h>
#include <fic/ipc/FicIpcPathDefaults.h>
#include <fic/version/BuildInfo.h>
#include <fic/version/ProductVersion.h>
#include <fic/core/logging/SecurityAudit.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/runtime/SystemBootInfo.h>
#include <fic/core/config/ConfigSchemaManager.h>
#include <fic/core/fs/AtomicFileWriter.h>
#include "platform/PlatformCompatibility.h"
#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"
#include "trust/PackageTrustSelection.h"
#include "trust/PackageTrustSync.h"
#include "session/SessionAgentClient.h"
#include "session/SessionAgentClientInternal.h"
#include "session/SessionEventServer.h"
#include "session/LogindSessionContainmentBackend.h"
#include "session/SessionReadyValidation.h"
#include "session/SessionPolicyReconciler.h"
#include "session/SystemGraphicalSessionInventory.h"
#include "incident/IncidentController.h"
#include "incident/FirewallIncidentNetworkAdapter.h"
#include "incident/IncidentModeTransition.h"
#include "incident/PamIncidentAccessGateVerifier.h"
#include "incident/SshIncidentPamBridgeVerifier.h"
#include "incident/SshAccessContainmentBackend.h"
#include "incident/AltIncidentAccessGateTopology.h"
#include "incident/DaemonReadiness.h"
#include "incident/UdevAccessReadiness.h"
#include "incident/IncidentNotificationLevel.h"
#include "incident/IncidentStateStore.h"
#include "incident/PolicyIncidentReporter.h"
#include <fic/core/fs/FileStats.h>
#include "modules/oss/desktop_environment/backends/DesktopEnvironmentBackend.h"
#include "modules/oss/desktop_environment/DesktopGlobalConfigReconciler.h"
#include "modules/oss/display_manager/policies/OSS_controlled_display_managers.h"
#include "rollback/ScopeTransition.h"
#include "modules/oss/desktop_environment/backends/GnomeSystemBackend.h"
#include "modules/oss/desktop_environment/backends/FlySystemBackend.h"

using json = nlohmann::json;

namespace {
std::atomic_bool g_stop{false};

using PeerCredentials = fic::core::security_audit::PeerCredentials;

void handle_signal(int) {
    g_stop = true;
}

std::string get_arg_value(int argc, char* argv[], int index) {
    if (index >= argc) {
        return "";
    }
    return argv[index];
}

std::string get_socket_path(int argc, char* argv[]) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--socket") {
            return argv[i + 1];
        }
    }
    return fic::ipc::DEFAULT_SOCKET_PATH;
}

std::string to_lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

PeerCredentials get_peer_credentials(int fd) {
    PeerCredentials peer;
#ifdef SO_PEERCRED
    struct ucred credentials {};
    socklen_t credentialsLength = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &credentialsLength) == 0) {
        peer.available = true;
        peer.pid = static_cast<std::int64_t>(credentials.pid);
        peer.uid = static_cast<std::int64_t>(credentials.uid);
        peer.gid = static_cast<std::int64_t>(credentials.gid);
        return peer;
    }
    peer.error = std::strerror(errno);
#else
    peer.error = "SO_PEERCRED is unavailable";
#endif
    return peer;
}

bool write_audit_log(const json& event) {
    // Security audit is always-on and intentionally bypasses Logger and
    // AUDIT/log_level, including its NoLog value.
    try {
        const std::string bootId = SystemBootInfo::get_boot_id();
        const std::filesystem::path auditDir = fic::core::FicRuntimePaths::get().logDir /
            (bootId.empty() ? "unknown_boot" : bootId) /
            "audit";
        std::filesystem::create_directories(auditDir);

        const std::filesystem::path auditFile = auditDir / ("audit_" + std::to_string(getpid()) + ".txt");
        std::string error;
        const bool ok = fic::core::security_audit::appendJsonLine(auditFile, event, error);
        if (!ok) {
            std::cerr << error << std::endl;
        }
        return ok;
    } catch (const std::exception& e) {
        std::cerr << "audit logging error: " << e.what() << std::endl;
        return false;
    }
}

void audit_ipc_request(const PeerCredentials& peer, const json& request, const json& response) {
    write_audit_log(make_admin_ipc_audit_event(peer, request, response));
}

std::string canonical_module_name(
    const PolicyRegistry& policyRegistry,
    const std::string& module
) {
    if (module.empty() || module == "all") {
        return module;
    }

    auto exact = policyRegistry.find(module);
    if (exact != policyRegistry.end()) {
        return module;
    }

    const std::string lowered = to_lower_ascii(module);
    for (const auto& [moduleName, _] : policyRegistry) {
        if (to_lower_ascii(moduleName) == lowered) {
            return moduleName;
        }
    }

    return module;
}
json policy_status_json(
    PolicyRegistry& policyRegistry,
    const std::string& module,
    const std::string& policy
) {
    Policy* policyClass = getPolicyClass(policyRegistry, module, policy);
    if (policyClass == nullptr) {
        return fic::ipc::make_error_response("policy not found: " + module + " " + policy);
    }

    const bool enabled = policyClass->isEnabled();
    return json{
        {"ok", true},
        {"message", "policy status loaded"},
        {"module", module},
        {"policy", policy},
        {"enabled", enabled},
        {"disabled", !enabled}
    };
}

json policy_value_json(
    PolicyRegistry& policyRegistry,
    const std::string& module,
    const std::string& policy
) {
    Policy* policyClass = getPolicyClass(policyRegistry, module, policy);
    if (policyClass == nullptr) {
        return fic::ipc::make_error_response("policy not found: " + module + " " + policy);
    }

    const bool configured = policyClass->hasConfiguredValue();
    std::optional<std::string> currentValue = policyClass->getValue();
    if (!currentValue.has_value()) {
        return fic::ipc::make_error_response(
            configured
                ? "policy value is invalid: " + module + " " + policy
                : "policy value is not set: " + module + " " + policy
        );
    }

    return json{
        {"ok", true},
        {"message", "policy value loaded"},
        {"module", module},
        {"policy", policy},
        {"value", currentValue.value()}
    };
}

constexpr std::size_t MAX_POLICY_DIAGNOSTICS_RESPONSE_BYTES = 256 * 1024;

json policy_apply_result_json(const PolicyApplyResult& result,
                              std::size_t& remainingDiagnosticsBytes,
                              bool& responseDiagnosticsTruncated) {
    json diagnostics = json::array();
    bool diagnosticsTruncated = result.diagnosticsTruncated;
    for (const PolicyDiagnostic& diagnostic : result.diagnostics) {
        json item = {
            {"timestamp", diagnostic.timestamp},
            {"level", diagnostic.level},
            {"category", diagnostic.category},
            {"message", diagnostic.message}
        };
        const std::size_t serializedSize = item.dump().size();
        if (serializedSize > remainingDiagnosticsBytes) {
            diagnosticsTruncated = true;
            break;
        }
        remainingDiagnosticsBytes -= serializedSize;
        diagnostics.push_back(std::move(item));
    }

    responseDiagnosticsTruncated = responseDiagnosticsTruncated || diagnosticsTruncated;
    std::string applyMessage = result.message;
    const bool dmPersistentApplied = result.moduleName == "OSS" && result.submoduleName == "DisplayManager" &&
        result.policyName == "disable_autologin" && result.status == PolicyApplyStatus::Applied;
    if (dmPersistentApplied) applyMessage += "; native persistent configuration verified; live runtime=NOT_VERIFIED (no DM restart)";
    json rendered = json{
        {"module", result.moduleName},
        {"submodule", result.submoduleName},
        {"policy", result.policyName},
        {"status", policyApplyStatusToString(result.status)},
        {"message", applyMessage},
        {"diagnostics", std::move(diagnostics)},
        {"diagnostics_truncated", diagnosticsTruncated}
    };
    if (dmPersistentApplied) rendered["verification"] = {
        {"native_persistent", "verified"}, {"live_runtime", "NOT_VERIFIED"}};
    return rendered;
}

json policy_apply_summary_json(const PolicyApplySummary& summary, bool ok, const std::string& message) {
    json results = json::array();
    std::size_t remainingDiagnosticsBytes = MAX_POLICY_DIAGNOSTICS_RESPONSE_BYTES;
    bool responseDiagnosticsTruncated = false;
    for (const PolicyApplyResult& result : summary.getResults()) {
        results.push_back(policy_apply_result_json(
            result,
            remainingDiagnosticsBytes,
            responseDiagnosticsTruncated
        ));
    }

    return json{
        {"ok", ok},
        {"message", message},
        {"summary", {
            {"total", summary.totalCount()},
            {"applied", summary.appliedCount()},
            {"failed", summary.failedCount()},
            {"disabled", summary.disabledCount()},
            {"not_found", summary.notFoundCount()}
        }},
        {"diagnostics_truncated", responseDiagnosticsTruncated},
        {"results", results}
    };
}

std::string policy_apply_message(const PolicyApplySummary& summary,
                                 bool ok,
                                 const std::string& successMessage,
                                 const std::string& failureMessage) {
    if (ok) {
        return successMessage;
    }

    const std::vector<PolicyApplyResult>& results = summary.getResults();
    if (results.size() == 1 && !results.front().message.empty()) {
        return results.front().message;
    }

    return failureMessage;
}

json policy_apply_summary_json(const PolicyApplySummary& summary) {
    return {
        {"total", summary.totalCount()},
        {"applied", summary.appliedCount()},
        {"failed", summary.failedCount()},
        {"disabled", summary.disabledCount()},
        {"not_found", summary.notFoundCount()}
    };
}

// The daemon owns the single IncidentController instance. Every detector -
// policy failures, device events, administrative actions - reports through it,
// so there is exactly one runtime owner of the shared incident state.
fic::incident::IncidentController& incidentController() {
    static fic::platform::PlatformExecutableResolver networkExecutables(
        fic::platform::makeBuildPlatformProfile().executables);
    static fic::firewall::FirewallBackend networkBackend(networkExecutables);
    static fic::firewall::FirewallCoordinator networkCoordinator(networkBackend);
    static fic::incident::IncidentController controller(
        fic::incident::IncidentStateStore(),
        std::make_shared<fic::session::LogindSessionContainmentBackend>(),
        std::make_shared<fic::incident::FirewallIncidentNetworkAdapter>(networkCoordinator));
    static const bool sinksInstalled = [] {
        controller.setAccessGateVerifier([](std::string& diagnostic) {
            return fic::incident::PamIncidentAccessGateVerifier::prove(
                fic::platform::makeBuildPlatformProfile().pam, diagnostic);
        });
        controller.setAuditSink([](const std::string& line) {
            write_audit_log(json::parse(line));
        });
        controller.setNotifySink([](fic::core::IncidentSeverity severity,
                                    const std::string& reason) {
            const notifyLevel level = fic::incident::incidentNotificationLevel(severity);
            NotifyUser::notify_user("fic-incident",
                fic::core::incidentSeverityToken(severity) + ": " + reason,
                level);
        });
        return true;
    }();
    (void)sinksInstalled;
    return controller;
}

fic::incident::DaemonReadiness& daemonReadiness() {
    static fic::incident::DaemonReadiness readiness;
    return readiness;
}

// In-memory first-apply result belongs to THIS daemon instance and kernel boot.
// Periodic/admin passes never overwrite it; systemd READY is independent.
fic::ipc::PreLoginStatus& startupLifecycle() {
    static fic::ipc::PreLoginStatus status = [] {
        fic::ipc::PreLoginStatus value;
        value.bootId = SystemBootInfo::get_boot_id();
        value.daemonPid = static_cast<int>(::getpid());
        return value;
    }();
    return status;
}
fic::incident::UdevAccessReadiness& udevAccessReadiness() {
    static fic::incident::UdevAccessReadiness check;
    return check;
}
fic::ipc::AccessGateStatus currentAccessStatus(
    const fic::platform::PlatformExecutableResolver& executables) {
    const auto status = incidentController().status();
    fic::ipc::AccessGateStatus value;
    value.state = fic::incident::daemonReadinessToken(daemonReadiness().state());
    value.mode = fic::incident::incidentResponseModeToken(status.responseMode.mode);
    value.modeProven = status.responseMode.proven;
    value.severity = fic::core::incidentSeverityToken(status.severity);
    value.stateProven = status.stateProven;
    value.provenance = fic::incident::incidentProvenanceToken(status.provenance);
    value = udevAccessReadiness().apply(std::move(value), executables);
    static std::string lastUdevFailure;
    const auto& failure = udevAccessReadiness().diagnostic();
    if (failure != lastUdevFailure) {
        if (!failure.empty()) std::cerr << "ACTIVE access degraded: " << failure << std::endl;
        else if (!lastUdevFailure.empty()) std::cerr << "udev access prerequisite "
            << (value.mode == "ACTIVE" ? "recovered" : "inactive outside ACTIVE") << std::endl;
        lastUdevFailure = failure;
    }
    return value;
}

fic::incident::SshAccessContainmentBackend& incidentSshGuard() {
    static fic::incident::SshAccessContainmentBackend guard;
    return guard;
}

fic::incident::IncidentResponseMode& lastReconciledResponseMode() {
    static auto mode = fic::incident::IncidentResponseMode::Off;
    return mode;
}

bool& registryRebuildFailedThisRequest() {
    static bool failed = false;
    return failed;
}

struct IncidentPrerequisiteResult {
    bool ready = false;
    std::string diagnostic;
    bool sshPrerequisiteFailed = false;
};

#ifdef FIC_MFA_V2_BACKEND
namespace {
using IncidentSshRoute = fic::incident::SshIncidentPamRoute;
using IncidentSshBridge = fic::incident::SshIncidentPamBridgeVerifier;
using IncidentSshAdapter = fic::service::ssh::SshVerifiedActivationAdapter;

struct IncidentSshPlan {
    fic::service::ssh::SshVerifiedActivationRequest inputs;
    std::string managerEnvironment;
    std::uint64_t generation{};
    IncidentSshRoute route = IncidentSshRoute::Stock;
};

std::uint64_t incidentSshGeneration(fic::rollback::MutationJournal& journal) {
    using fic::identity::pam::mfa_v2::admin::SystemLogin;
    if (journal.activeRecords({"NET","SshEdit","ssh_mfa_required"}).empty()) return 0;
    const auto system = journal.activeRecords(SystemLogin::policy);
    if (system.size() != 1 || !SystemLogin::owns(system.front()))
        throw std::runtime_error("System owner for the SSH MFA Incident route is unproven");
    return system.front().id;
}

std::optional<IncidentSshPlan> captureIncidentSshPlan(
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables, std::string& error,
    bool active) {
    try {
        auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(error);
        if (!journal) return std::nullopt;
        IncidentSshPlan plan;
        plan.generation = incidentSshGeneration(*journal);
        if (plan.generation) {
            const auto proof = fic::ssh::experimentalSshMfaReference(*journal,plan.generation,error);
            if (!proof) return std::nullopt;
            plan.route = IncidentSshRoute::VerifiedMfa;
            plan.inputs = IncidentSshAdapter::captureReference({},proof->owner.targetSshSha256,
                fic::service::ssh::SshActivationIntent::ConfigurationRelease,&proof->reference);
        } else {
            SshConfigFileHandler config(platform.ssh.configPath.string());
            if (!config.loadConfig() || !config.loadSnapshot()) {
                error = "SSH configuration snapshot unavailable";
                return std::nullopt;
            }
            plan.inputs = IncidentSshAdapter::captureReference({},
                fic::core::ContentDigest::sha256Hex(config.loadSnapshot()->content),
                fic::service::ssh::SshActivationIntent::ConfigurationRelease);
        }
        if (active) {
            const char* service = plan.generation ? "fic-sshd-mfa" : "sshd";
            if (!fic::incident::PamIncidentAccessGateVerifier::proveRequiredService(platform.pam,service,error) ||
                !IncidentSshBridge::proveFuture(platform.ssh,executables,error,{},plan.route,
                                                &plan.managerEnvironment))
                return std::nullopt;
        }
        return plan;
    } catch (const std::exception& failure) {
        error = failure.what();
    } catch (const fic::identity::pam::mfa_v2::admin::Failure& failure) {
        error = failure.reason;
    }
    return std::nullopt;
}

bool sameIncidentSshPlan(const IncidentSshPlan& before, const IncidentSshPlan& after) {
    return before.generation == after.generation && before.route == after.route &&
        before.managerEnvironment == after.managerEnvironment &&
        IncidentSshAdapter::sameInputGeneration(before.inputs,after.inputs,false);
}

bool restoreIncidentSsh(
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables,
    bool active, std::string& error,
    const IncidentSshPlan* prepared = nullptr) {
    auto& guard = incidentSshGuard();
    if (!guard.load(platform.ssh,error)) return false;
    const bool restoring = guard.ownsBlock();
    if (!restoring) {
        if (!active) return true;
        try {
            auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(error);
            if (!journal) return false;
            const auto generation = incidentSshGeneration(*journal);
            if (generation) {
                using namespace fic::identity::pam::mfa_v2;
                const auto state = fic::daemon::mfaV2Authority().read();
                if (state.facts.lifecycle != Lifecycle::Applied || state.generation != generation) {
                    error = "SSH MFA runtime receipt is unproven";
                    return false;
                }
            }
            return IncidentSshBridge::proveCurrent(platform.ssh,executables,error,{},{},
                generation ? IncidentSshRoute::VerifiedMfa : IncidentSshRoute::Stock);
        } catch (const std::exception& failure) {
            error = failure.what();
        } catch (const fic::identity::pam::mfa_v2::admin::Failure& failure) {
            error = failure.reason;
        }
        return false;
    }
    if (!guard.resetFailedOwnedUnits(platform.ssh,executables,error)) return false;
    try {
        if (!active) {
            auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(error);
            if (!journal) return false;
            if (!incidentSshGeneration(*journal))
                return guard.restore(platform.ssh,executables,error,{},
                                     [](std::string&) { return true; });
        }
        IncidentSshAdapter::prepareIncidentRestoreProbe();
    } catch (const std::exception& failure) {
        error = failure.what();
        return false;
    }
    const auto plan = captureIncidentSshPlan(platform,executables,error,active);
    if (!plan) return false;
    if (active && prepared && !sameIncidentSshPlan(*prepared,*plan)) {
        error = "SSH inputs changed after ACTIVE preparation";
        return false;
    }
    const auto verify = [&](std::string& detail) {
        const auto current = captureIncidentSshPlan(platform,executables,detail,active);
        if (!current) return false;
        if (!sameIncidentSshPlan(*plan,*current)) {
            detail = "SSH restoration inputs changed";
            return false;
        }
        if (plan->generation) {
            using namespace fic::identity::pam::mfa_v2;
            auto& authority = fic::daemon::mfaV2Authority();
            try {
                auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
                if (!journal) return false;
                authority.transition(true,journal);
                const auto state = authority.read();
                if (state.facts.lifecycle != Lifecycle::Applied || state.generation != plan->generation) {
                    detail = "SSH MFA runtime receipt is unproven";
                    return false;
                }
            } catch (const admin::Failure& failure) {
                detail = std::string("SSH MFA runtime receipt refresh failed: ") + failure.reason;
                return false;
            }
            const auto verified = captureIncidentSshPlan(platform,executables,detail,active);
            if (!verified || !sameIncidentSshPlan(*plan,*verified)) {
                if (detail.empty()) detail = "SSH inputs changed during MFA runtime receipt refresh";
                return false;
            }
        }
        if (!active) return true;
        std::string environment;
        if (!IncidentSshBridge::proveCurrent(platform.ssh,executables,detail,{},{},plan->route,&environment))
            return false;
        if (environment != plan->managerEnvironment) {
            detail = "systemd manager environment changed during SSH restoration";
            return false;
        }
        return true;
    };
    return guard.restore(platform.ssh,executables,error,{},verify);
}

std::optional<IncidentSshPlan> prepareIncidentSshPolicy(PolicyRegistry& registry,
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables, std::string& error) {
    const auto* policy = registry.findPolicy({"NET","SshEdit","ssh_use_pam"});
    if (!policy || !policy->isEnabled()) {
        error = "ACTIVE requires enabled ssh_use_pam";
        return std::nullopt;
    }
    SshRuntimeOptions options;
    options.configPath = platform.ssh.configPath;
    options.includeBasePath = platform.ssh.includeBasePath;
    options.serviceUnits = platform.ssh.serviceUnits;
    options.requireTrustedInputs = true;
    SshRuntime runtime(options,executables);
    const auto usePam = runtime.policyValueCompliance("UsePAM","yes");
    if (usePam.compliance == SshCompliance::Unknown) {
        error = "UsePAM configuration is unproven: " + usePam.error;
        return std::nullopt;
    }
    if (usePam.compliance != SshCompliance::Compliant) {
        const auto summary = applyPolicy(registry,"NET","ssh_use_pam");
        if (!isPolicyApplySuccessful(summary,"NET","ssh_use_pam")) {
            error = "verified ssh_use_pam apply failed before stopping SSH";
            return std::nullopt;
        }
    }
    return captureIncidentSshPlan(platform,executables,error,true);
}
} // namespace
#endif

IncidentPrerequisiteResult recomputeAccessReadiness(
    PolicyRegistry& policyRegistry,
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables,
    bool forceContainment = false
#ifdef FIC_MFA_V2_BACKEND
    , const IncidentSshPlan* prepared = nullptr
#endif
    ) {
    auto& sshGuard = incidentSshGuard();
    static bool activeEstablished = false;
    static std::string lastFailure;
    const auto mode = fic::incident::IncidentResponseModeResolver::production();
    if (mode.mode != fic::incident::IncidentResponseMode::Active) {
        activeEstablished = false;
        // A failed cleanup must not make a later OFF/PASSIVE -> ACTIVE write
        // look like an already-established ACTIVE mode.
        lastReconciledResponseMode() = mode.mode;
        std::string error;
#ifdef FIC_MFA_V2_BACKEND
        if (!restoreIncidentSsh(platform,executables,false,error)) {
#else
        if (!sshGuard.restore(platform.ssh, executables, error)) {
#endif
            daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
            return {false, "FIC SSH block cleanup failed: " + error};
        }
        const auto reconciled = incidentController().reconcile();
        if (!reconciled.ok) {
            daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
            return {false, "incident cleanup failed: " + reconciled.detail};
        }
        lastFailure.clear();
        daemonReadiness().set(fic::incident::DaemonReadinessState::Ready);
        return {true, mode.diagnostic};
    }

    std::string error;
    if (!activeEstablished ||
        lastReconciledResponseMode() != fic::incident::IncidentResponseMode::Active) {
        daemonReadiness().set(fic::incident::DaemonReadinessState::Applying);
        if (!sshGuard.block(platform.ssh, executables, error)) {
            daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
            return {false, "ACTIVE SSH preflight block failed: " + error, true};
        }
    }
    lastReconciledResponseMode() = fic::incident::IncidentResponseMode::Active;
    if (!sshGuard.load(platform.ssh, error)) {
        daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
        return {false, "ACTIVE SSH ownership is unproven: " + error, true};
    }
    const Policy* sshPolicy = policyRegistry.findPolicy(
        {"NET", "SshEdit", "ssh_use_pam"});
    bool proven = sshPolicy != nullptr && sshPolicy->isEnabled();
    if (!proven) error = "ACTIVE requires enabled ssh_use_pam";
#ifdef FIC_MFA_V2_BACKEND
    if (proven && !mode.proven) {
        error = "ACTIVE response mode is unproven";
        proven = false;
    }
    if (proven) proven = fic::incident::PamIncidentAccessGateVerifier::prove(platform.pam,error);
    if (proven) proven = restoreIncidentSsh(platform,executables,true,error,prepared);
#else
    if (proven && !activeEstablished) {
        const PolicyApplySummary summary = applyPolicy(
            policyRegistry, "GLOBAL", "incident_response_mode");
        proven = isPolicyApplySuccessful(
            summary, "GLOBAL", "incident_response_mode");
        if (!proven) error = "ACTIVE mode or required ssh_use_pam apply failed";
    }
    if (proven) proven = fic::incident::PamIncidentAccessGateVerifier::prove(
        platform.pam, error);
    const bool restoringBlock = proven && sshGuard.ownsBlock();
    if (restoringBlock) {
        proven = fic::incident::SshIncidentPamBridgeVerifier::activateBlocked(
            platform.ssh, executables, error,
            [&](std::string& detail) {
                return sshGuard.restore(platform.ssh, executables, detail);
            });
    } else if (proven) {
        proven = activeEstablished && !sshGuard.ownsBlock()
            ? fic::incident::SshIncidentPamBridgeVerifier::proveCurrent(
                  platform.ssh, executables, error)
            : fic::incident::SshIncidentPamBridgeVerifier::activate(
                  platform.ssh, executables, error);
    }
#endif
    if (!proven) {
        activeEstablished = false;
        std::string blockError;
        const bool blocked = sshGuard.block(
            platform.ssh, executables, blockError);
        daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
        const std::string diagnostic = "ACTIVE SSH prerequisite unproven: " +
            error + (blocked ? "" : "; SSH block failed: " + blockError);
        if (diagnostic != lastFailure) {
            lastFailure = diagnostic;
            write_audit_log(fic::core::security_audit::makeEvent("fic", {
                {"event", "ssh_bridge_degraded"},
                {"message", diagnostic},
                {"ssh_blocked", blocked}
            }));
            NotifyUser::notify_user("fic-incident", diagnostic,
                                    notifyLevel::ERROR);
        }
        return {false, diagnostic, true};
    }
    const bool needsContainment = forceContainment || !activeEstablished ||
        daemonReadiness().state() == fic::incident::DaemonReadinessState::Degraded ||
        incidentController().status().severity == fic::core::IncidentSeverity::Isolate ||
        incidentController().status().runtime == fic::incident::RuntimeState::Degraded;
    activeEstablished = true;
    if (needsContainment) {
        const auto reconciled = incidentController().reconcile();
        if (!reconciled.ok) {
            daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
            return {false, "ACTIVE containment unproven: " + reconciled.detail};
        }
    }
    lastFailure.clear();
    daemonReadiness().set(fic::incident::DaemonReadinessState::Ready);
    return {true, "ACTIVE SSH and PAM prerequisites proven"};
}

bool mayChangeSshPamBridge(const std::string& requestText) {
    const json request = json::parse(requestText, nullptr, false);
    if (!request.is_object() || !request.contains("command") ||
        !request["command"].is_string()) {
        return false;
    }
    const std::string command = request["command"].get<std::string>();
    return command == "enable_policy" || command == "disable_policy" ||
        command == "reload_config" || command == "apply_all" ||
        command == "apply_module" || command == "apply_policy" ||
        command == "set_policy_value";
}

bool mayPublishManagedActive(
    const json& request,
    const fic::incident::IncidentResponseModeResult& before) {
    if (!request.is_object() || !request.contains("command") ||
        !request["command"].is_string()) return false;
    const std::string command = request["command"].get<std::string>();
    return fic::incident::managedModeMutationMayActivate(
        command, request.value("module", ""), request.value("policy", ""),
        request.value("value", ""),
        before.proven && before.mode != fic::incident::IncidentResponseMode::Off,
        before.configuredValue);
}

bool run_daemon_apply_all_pass(
    PolicyRegistry& policyRegistry,
    DesktopGlobalConfigReconciler&,
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables,
    const std::string& reason,
    bool* registryReloadFailed = nullptr,
    const fic::daemon::DeviceStartupReadiness* startupDevice = nullptr
) {
    if (!policyRegistry.operational()) return false;
#ifdef FIC_MFA_V2_BACKEND
    const bool reconcileSshFirst =
        daemonReadiness().state() != fic::incident::DaemonReadinessState::Ready &&
        fic::incident::IncidentResponseModeResolver::production().mode ==
            fic::incident::IncidentResponseMode::Active;
#endif
    fic::incident::DaemonReadiness::ScopedApplying applying(daemonReadiness());
    if (registryReloadFailed != nullptr) {
        *registryReloadFailed = false;
    }
    std::string registryError;
    if (!initPolicyRegistry(
            platform, executables, policyRegistry, registryError)) {
        if (registryReloadFailed != nullptr) {
            *registryReloadFailed = true;
        }
        const json event = fic::core::security_audit::makeEvent("fic", {
            {"event", "policy_apply_pass"},
            {"reason", reason},
            {"result", {
                {"ok", false},
                {"registry_reload", false},
                {"message", registryError}
            }}
        });
        std::cerr << fic::core::security_audit::serializeJsonLine(event) << std::endl;
        write_audit_log(event);
        return false;
    }
#ifdef FIC_MFA_V2_BACKEND
    std::optional<IncidentPrerequisiteResult> restored;
    if (reconcileSshFirst) {
        restored = recomputeAccessReadiness(policyRegistry, platform, executables);
        daemonReadiness().set(fic::incident::DaemonReadinessState::Applying);
    }
#endif
    const auto admission = [&](const PolicyRef& ref, Policy&) -> std::optional<PolicyApplyResult> {
        const std::string* failure = nullptr;
#ifdef FIC_MFA_V2_BACKEND
        if (restored && restored->sshPrerequisiteFailed &&
            ref == PolicyRef{"NET", "SshEdit", "ssh_use_pam"}) {
            failure = &restored->diagnostic;
        }
#endif
        if (startupDevice && !startupDevice->ready() && ref.moduleName == "DC" &&
            ref.policyName != "permanent_device_missing_severity" &&
            ref.policyName != "static_device_present_severity" &&
            ref.policyName != "device_block_failed_severity") {
            // Detector severity settings are not udev configuration: they only
            // validate their own configured value, so they are applied even
            // while the device daemon is not ready.
            failure = &startupDevice->diagnostic;
        }
        if (!failure) return std::nullopt;
        PolicyApplyResult result{ref.moduleName, ref.submoduleName, ref.policyName,
                                 PolicyApplyStatus::Failed, *failure};
        result.failureOrigin = PolicyFailureOrigin::ExecutionInfrastructureFailure;
        result.ownApplyAttempted = false;
        return result;
    };
    const PolicyApplySummary summary = applyAllPoliciesExceptModule(
        policyRegistry, "FIREWALL", admission);
    const auto policyOk = [&](const std::string& name) {
        for (const auto& result : summary.getResults())
            if (result.moduleName == "OSS" && result.policyName == name)
                return !result.isFailure();
        return true;
    };
    auto* screenlock = dynamic_cast<OSS_screenlock_timeout*>(policyRegistry.findPolicy(
        {"OSS","DesktopEnvironment","screenlock_timeout"}));
    const auto* globalReport = screenlock ? screenlock->lastGlobalReport() : nullptr;
    const bool desktopGlobalConfigOk = globalReport ? globalReport->successful()
        : screenlock && !screenlock->isEnabled();
    const bool dmOk = policyOk("disable_autologin");
    // Policy failures are reported once, from the finished execution summary,
    // through the single incident controller. A failed registry reload above
    // returned early, so no incident is derived from a stale registry.
    const fic::core::IncidentSeverity policyIncident =
        fic::incident::PolicyIncidentReporter(incidentController()).report(
            policyRegistry, summary,
            "policy apply pass (" + reason + ")");
    std::string firewallError;
    const bool firewallOk = fic::firewall::reconcileFirewall(
        executables, firewallError);
    std::string deviceError = startupDevice && !startupDevice->ready() ? startupDevice->diagnostic : "";
    const bool deviceAttempted = !startupDevice || startupDevice->ready();
    const bool deviceOk = deviceAttempted && DC::reconcile(deviceError);
    const bool ok = isPolicyApplySuccessful(summary, "all", "") &&
        desktopGlobalConfigOk && dmOk && firewallOk && deviceOk;
    json result = {
        {"ok", ok},
        {"registry_reload", true},
        {"desktop_global_configuration", desktopGlobalConfigOk},
        {"desktop_policy_application", policyOk("screenlock_timeout")},
        {"display_manager_configuration", dmOk},
        {"display_manager_live_runtime", "NOT_VERIFIED"},
        {"firewall_reconciliation", firewallOk},
        {"device_reconciliation", deviceOk},
        {"incident_severity", fic::core::incidentSeverityToken(policyIncident)}
    };
    if (!dmOk) {
        auto* ban = dynamic_cast<OSS_disable_autologin*>(policyRegistry.findPolicy(
            {"OSS","DisplayManager","disable_autologin"}));
        result["display_manager_configuration_error"] = ban && !ban->reconciliationError().empty()
            ? ban->reconciliationError() : "Required DM dependency was not applied";
    }
    if (globalReport && !globalReport->successful())
        result["desktop_global_configuration_error"] = globalReport->diagnostic();
    if (!deviceError.empty()) result["device_error"] = deviceError;
    if (startupDevice) {
        result["startup_device_ipc_ready"] = startupDevice->ready();
        result["startup_device_wait_ms"] = startupDevice->elapsed.count();
        result["device_reconciliation_attempted"] = deviceAttempted;
    }
    if (!firewallError.empty()) {
        result["firewall_error"] = firewallError;
    }
    const json event = fic::core::security_audit::makeEvent("fic", {
        {"event", "policy_apply_pass"},
        {"reason", reason},
        {"summary", policy_apply_summary_json(summary)},
        {"result", std::move(result)}
    });

    if (ok) {
        std::cout << fic::core::security_audit::serializeJsonLine(event) << std::endl;
    } else {
        std::cerr << fic::core::security_audit::serializeJsonLine(event) << std::endl;
    }
    write_audit_log(event);
    return ok;
}

bool valid_boot_id(const std::string& bootId) {
    return !bootId.empty() && std::all_of(bootId.begin(), bootId.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '-' || ch == '_';
    });
}

json log_records_json(
    fic::daemon::LogRecordsReader& reader,
    const std::string& requestedBootId,
    const std::string& cursor,
    int limit)
{
    const std::string bootId = requestedBootId.empty()
        ? SystemBootInfo::get_boot_id()
        : requestedBootId;

    json categories = json::array();
    json records = json::array();
    if (bootId.empty()) {
        return json{{"ok", true}, {"message", "logs loaded"}, {"boot_id", bootId},
                    {"categories", categories}, {"records", records},
                    {"has_more", false}, {"reload_required", false},
                    {"next_cursor", ""}};
    }
    if (!valid_boot_id(bootId)) {
        return fic::ipc::make_error_response("invalid boot_id");
    }

    return reader.read(
        fic::core::FicRuntimePaths::get().logDir,
        bootId,
        cursor,
        limit);
}

// ---- Device-detector incident events --------------------------------------
//
// TRUST BOUNDARY. The privileged FIC device daemon (fic-dick) reports an
// ESTABLISHED violation: a permanent obligation whose device is absent, a
// present static device whose effective rule is blocked, or a forbidden
// dynamic device that could not be restricted. The event carries the FACT
// only; the main daemon resolves the reaction from its own trusted
// configuration (DC/DeviceControl/<kind>_severity) and owns the
// IncidentController. Access to the administrative socket alone does NOT make
// a sender a trusted device detector: the peer must be the root-UID system
// device daemon, which is how fic-dick runs in production.

// The production fic-dick runs as root; a non-root peer cannot be the device
// daemon by construction.
bool is_trusted_device_daemon_peer(const PeerCredentials& peer) {
    return peer.available && peer.uid == 0;
}

// Bounded event schema: command + bounded id list + truthful total.
//
// A failed block may be established for a device that has no database record
// yet, so `incident_device_block_failed` may carry bounded managed DEVPATH
// diagnostics in addition to (or instead of) device ids. The device-missing and
// static-present kinds keep the strict non-empty positive id list, so their
// existing contract is not weakened.
inline constexpr std::size_t MAX_DEVICE_MISSING_IDS = 64U;
inline constexpr std::size_t MAX_DEVICE_PATHS = 64U;
inline constexpr std::size_t MAX_DEVICE_PATH_BYTES = 512U;

bool valid_device_path(const std::string& path) {
    if (path.size() < 9U || path.size() > MAX_DEVICE_PATH_BYTES) return false;
    if (path.rfind("/devices/", 0) != 0) return false;
    for (const char ch : path) {
        const unsigned char byte = static_cast<unsigned char>(ch);
        if (byte < 0x20 || byte == 0x7f) return false;
    }
    return true;
}

bool validate_device_incident_event(
    const json& request,
    fic::ipc::DeviceIncidentKind kind,
    std::vector<int>& deviceIds,
    std::vector<std::string>& devicePaths,
    std::string& error) {
    const bool blockFailed =
        kind == fic::ipc::DeviceIncidentKind::DeviceBlockFailed;
    const bool fieldsOk = blockFailed
        ? fic::ipc::request_has_only_fields(
              request, {"command", "device_ids", "device_ids_total",
                        "device_paths"}, error)
        : fic::ipc::request_has_only_fields(
              request, {"command", "device_ids", "device_ids_total"}, error);
    if (!fieldsOk) return false;
    const auto& ids = request.at("device_ids");
    if (!ids.is_array()) {
        error = "request.device_ids must be an array";
        return false;
    }
    if (ids.empty() && !blockFailed) {
        error = "request.device_ids must be a non-empty array";
        return false;
    }
    if (ids.size() > MAX_DEVICE_MISSING_IDS) {
        error = "request.device_ids exceeds the bounded payload";
        return false;
    }
    deviceIds.reserve(ids.size());
    for (const auto& id : ids) {
        if (!id.is_number_integer()) {
            error = "request.device_ids entries must be integers";
            return false;
        }
        const std::int64_t value = id.get<std::int64_t>();
        if (value <= 0 || value > std::numeric_limits<int>::max()) {
            error = "request.device_ids entries must be positive device ids";
            return false;
        }
        deviceIds.push_back(static_cast<int>(value));
    }
    if (blockFailed) {
        if (request.contains("device_paths")) {
            const auto& paths = request.at("device_paths");
            if (!paths.is_array() || paths.size() > MAX_DEVICE_PATHS) {
                error = "request.device_paths must be a bounded array";
                return false;
            }
            for (const auto& path : paths) {
                if (!path.is_string() ||
                    !valid_device_path(path.get<std::string>())) {
                    error = "request.device_paths entries must be managed "
                            "DEVPATHs";
                    return false;
                }
                devicePaths.push_back(path.get<std::string>());
            }
        }
        if (deviceIds.empty() && devicePaths.empty()) {
            error = "request must carry device_ids or device_paths";
            return false;
        }
    }
    const auto& total = request.at("device_ids_total");
    if (!total.is_number_unsigned() ||
        total.get<std::uint64_t>() >
            static_cast<std::uint64_t>(std::numeric_limits<int>::max()) ||
        total.get<std::uint64_t>() < ids.size()) {
        error = "request.device_ids_total must be a bounded non-negative integer "
                "not smaller than device_ids";
        return false;
    }
    error.clear();
    return true;
}

// The authoritative detector reaction for a device violation event is
// resolved by fic::daemon::resolve_device_incident_severity() (see
// daemon/DeviceIncidentEvent.h): the typed outcome separates an INTENTIONAL
// ignore from an UNPROVEN configuration, which fails closed to ISOLATE.

json handle_request(json request,
                    const PeerCredentials& peer,
                    PolicyRegistry& policyRegistry,
                    DesktopGlobalConfigReconciler&,
                    const fic::platform::PlatformProfile& platform,
                    const fic::platform::PlatformExecutableResolver& executables,
                    fic::daemon::LogRecordsReader& logRecordsReader) {
    const std::string command = request.value("command", "");
    const std::string requestedModule = request.value("module", "");
    const std::string module = canonical_module_name(policyRegistry, requestedModule);
    const std::string policy = request.value("policy", "");
    const std::string value = request.value("value", "");
    const std::string violationSeverity = request.value("violation_severity", "");

    auto regenerateDevicePolicyIfNeeded = [&](bool required) -> std::optional<json> {
        if (!required) return std::nullopt;
        std::string error;
        if (!DC::reconcile(error)) return fic::ipc::make_error_response(
            "DC configuration is persistent, but device policy reconciliation failed: " + error);
        return std::nullopt;
    };
    auto reloadRegistryAndGlobalConfig =
        [&](bool requireAllBackends = true, bool reconcileDesktop = true) -> std::optional<std::string> {
        std::string reloadError;
        if (!initPolicyRegistry(
                platform, executables, policyRegistry, reloadError)) {
            registryRebuildFailedThisRequest() = true;
            return "PolicyRegistry reload failed: " +
                (reloadError.empty()
                    ? std::string("unknown initialization error")
                    : reloadError);
        }
        // Manual apply runs physical work only through its requested dependents.
        if (!reconcileDesktop || !requireAllBackends) return std::nullopt;
        std::vector<std::string> graphicalSubmodules;
        if (command == "reload_config") {
            graphicalSubmodules = {"DesktopEnvironment", "DisplayManager"};
        } else if (module == "OSS") {
            Policy* changed = getPolicyClass(policyRegistry, module, policy);
            if (changed && (changed->submoduleName == "DesktopEnvironment" ||
                            changed->submoduleName == "DisplayManager"))
                graphicalSubmodules.push_back(changed->submoduleName);
        }
        std::string graphicalError;
        for (const auto& submodule : graphicalSubmodules) {
            const auto summary = applySubmodulePolicies(policyRegistry, "OSS", submodule);
            fic::incident::PolicyIncidentReporter(incidentController()).report(
                policyRegistry, summary, "configuration apply " + std::string(submodule));
            if (summary.hasFailures()) graphicalError += "graphical policy apply failed: " + std::string(submodule) + "; ";
        }
        if (!graphicalError.empty()) return graphicalError;
        return std::nullopt;
    };

    const bool recoveryStatusMutation = module == "GLOBAL" &&
        policy == "lock_exempt_fic_members" &&
        (command == "enable_policy" || command == "disable_policy");
    const auto recoveryMutationResponse = [&](const std::optional<std::string>& reloadError) {
        Policy* changed = getPolicyClass(policyRegistry, module, policy);
        // Verify DISABLE too: the ordinary planner intentionally skips disabled
        // policies, but this administrative change must prove its new status.
        const bool verified = !reloadError && changed && changed->apply();
        return json{{"ok", verified}, {"saved", true}, {"applied", verified},
            {"message", reloadError ? "recovery status saved; registry reconciliation failed: " + *reloadError :
                verified ? "recovery status saved and verified" : "recovery status saved; effective status is not proven"}};
    };

    try {
        if (command == "mfa_status") {
            const auto* policyMfa=policyRegistry.findPolicy({"IDENTITY_ACCESS","PAM","mfa_required"});
            if (!policyMfa || !policyRegistry.operational())
                return fic::ipc::make_error_response("MFA unavailable");
            std::string detail;
            auto* journal=fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
            if (!journal || !journal->usable()) return fic::ipc::make_error_response("RecoveryRequired: journal unavailable");
            const auto system=journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_required"});
            const auto ssh=journal->activeRecords({"NET","SshEdit","ssh_mfa_required"});
            const bool enabled=policyMfa->isEnabled();
            const auto pending=[](const auto& records) {
                for (const auto& r:records) {
                    if (r.status!=fic::rollback::MutationStatus::Applied || !r.error.empty()) return true;
                    auto* owner=std::get_if<fic::rollback::UndoReleaseSshMfa>(&r.undo.payload);
                    if (owner && owner->phase!=fic::rollback::SshMfaPhase::Applied) return true;
                }
                return false;
            };
            const bool recovery=pending(system) || pending(ssh) || (!enabled && (!system.empty() || !ssh.empty()));
            // Ownership is durable. A successful runtime proof is scoped to one apply only.
            std::string state=recovery ? "RecoveryRequired" :
                enabled && system.empty() && !ssh.empty() ? "Partial application" : "Not confirmed";
            return json{{"ok",true},{"enabled",enabled},{"state",state},
                {"message",std::string("Desired ")+(enabled?"ENABLE":"DISABLE")+" / "+state+
                    " / System owners="+std::to_string(system.size())+" SSH owners="+std::to_string(ssh.size())}};
        }
        if (command == "mfa_registration") {
            if (!peer.available || platform.id!="debian-13" || !policyRegistry.operational())
                return fic::ipc::make_error_response("MFA administration unavailable");
            std::unique_lock identity(IdentityAccessPolicy::configurationMutex());
            std::unique_lock ssh(sshResourceMutex());
            fic::identity::pam::PamProviderManagedLock::Handle pam;
            std::string detail;
            if (!fic::identity::pam::PamProviderManagedLock::acquire(pam,detail))
                return fic::ipc::make_error_response("MFA provider busy");
            auto* journal=fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
            const bool active=!journal || !journal->usable() ||
                !journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_required"}).empty() ||
                !journal->activeRecords({"NET","SshEdit","ssh_mfa_required"}).empty();
            std::string target;
            auto reply=fic::identity::pam::MfaEnrollment{}.request(request,peer.uid,active,&target);
            if (!target.empty()) reply["_audit_target"]=target;
            return reply;
        }
        if (command == "status") {
            return json{
                {"ok", true},
                {"message", "fic daemon is running"},
                {"lifecycle_state", "INSTALLED"},
                {"product_version", fic::version::PRODUCT_VERSION},
                {"config_schema_version", fic::version::CONFIG_SCHEMA_VERSION}
            };
        }
        if (command == "boot_id") {
            return json{
                {"ok", true},
                {"message", "boot id loaded"},
                {"boot_id", SystemBootInfo::get_boot_id()}
            };
        }
        if (command == "localization_bundle") {
            json translations = json::object();
            for (const auto& [key, value] : LocalizationManager::getTranslations()) {
                translations[key] = value;
            }
            return json{
                {"ok", true},
                {"message", "localization loaded"},
                {"language", LocalizationManager::getCurrentLanguage()},
                {"translations", translations}
            };
        }
        if (command == "shutdown") {
            g_stop = true;
            return fic::ipc::make_ok_response("shutdown requested");
        }
        if (command == "module_list") {
            return json{
                {"ok", true},
                {"message", "modules listed"},
                {"modules", moduleDescriptorsJson(policyRegistry)}
            };
        }
        if (command == "policy_list") {
            if (module == "all") {
                json all = json::array();
                for (const auto& [moduleName, _] : policyRegistry) {
                    for (const auto& item : policyListJson(policyRegistry, moduleName)) {
                        all.push_back(item);
                    }
                }
                return json{{"ok", true}, {"message", "policies listed"}, {"policies", all}};
            }
            if (module.empty()) {
                return fic::ipc::make_error_response("module is required");
            }
            return json{{"ok", true}, {"message", "policies listed"}, {"policies", policyListJson(policyRegistry, module)}};
        }
        if (command == "policy_is_enabled" || command == "policy_is_disabled" || command == "policy_value") {
            if (module.empty() || policy.empty()) {
                return fic::ipc::make_error_response("module and policy are required");
            }
            if (command == "policy_value") {
            return policy_value_json(policyRegistry, module, policy);
            }
            return policy_status_json(policyRegistry, module, policy);
        }
        if (command == "set_policy_value") {
            if (module.empty() || policy.empty()) {
                return fic::ipc::make_error_response("module and policy are required");
            }
            std::string validationError;
            bool ok = setPolicyValue(policyRegistry, module, policy, value, validationError);
            if (ok) {
                const bool scopeMutation = module == "OSS" &&
                    (policy == "controlled_desktop_environments" || policy == "controlled_display_managers");
                if (auto reloadError = reloadRegistryAndGlobalConfig(true, !scopeMutation)) {
                    return json{{"ok", false}, {"saved", true}, {"applied", false},
                        {"message", "policy value was saved, but reconciliation failed: " + *reloadError}};
                }
                if (scopeMutation) {
                    const auto summary = applySubmodulePolicies(policyRegistry, "OSS",
                        policy == "controlled_desktop_environments" ? "DesktopEnvironment" : "DisplayManager");
                    fic::incident::PolicyIncidentReporter(incidentController()).report(
                        policyRegistry, summary, "saved graphical scope apply");
                    const bool applied = !summary.hasFailures();
                    auto response = policy_apply_summary_json(summary, applied,
                        applied ? "policy value saved; scoped policies applied" : "policy value saved; scoped policy apply failed");
                    response["saved"] = true;
                    response["applied"] = applied;
                    return response;
                }
                if (auto failure = regenerateDevicePolicyIfNeeded(module == "DC")) {
                    return failure.value();
                }
            }
            return ok ? fic::ipc::make_ok_response("policy value updated")
                      : fic::ipc::make_error_response("failed to update policy value: " + validationError);
        }
        if (command == "set_policy_violation_severity") {
            if (module.empty() || policy.empty()) {
                return fic::ipc::make_error_response("module and policy are required");
            }
            if (violationSeverity.empty()) {
                return fic::ipc::make_error_response("violation_severity is required");
            }
            std::string error;
            bool ok = setPolicyViolationSeverity(
                policyRegistry, module, policy, violationSeverity, error);
            if (ok) {
                if (auto reloadError =
                        reloadRegistryAndGlobalConfig(false, false)) {
                    return json{{"ok", false}, {"saved", true},
                                {"registry_reloaded", false},
                                {"message", "violation severity was saved, but "
                                            "registry reload failed: " +
                                                *reloadError}};
                }
            }
            return ok ? fic::ipc::make_ok_response("violation severity updated")
                      : fic::ipc::make_error_response(
                            "failed to update violation severity: " + error);
        }
        if (command == "enable_policy") {
            std::string validationError;
            bool ok = enable(policyRegistry, module, policy, &validationError);
            if (ok) {
                const auto reloadError = reloadRegistryAndGlobalConfig();
                if (recoveryStatusMutation) return recoveryMutationResponse(reloadError);
                if (reloadError) {
                    return fic::ipc::make_error_response(
                        "policy was enabled in configuration, but reconciliation failed: " +
                        reloadError.value());
                }
                if (auto failure = regenerateDevicePolicyIfNeeded(module == "DC")) {
                    return failure.value();
                }
            }
            if (ok && policy=="mfa_required")
                return json{{"ok",true},{"saved",true},{"applied",false},
                    {"message","Desired ENABLE saved. Not confirmed. Apply MFA separately. Unregistered local accounts cannot authenticate. Enroll administrators first. Enrollment grants no privileges."}};
            return ok ? fic::ipc::make_ok_response("policy enabled")
                      : fic::ipc::make_error_response(validationError.empty() ? "failed to enable policy" : validationError);
        }
        if (command == "disable_policy") {
            fic::daemon::PolicyMutationResult mutation = disable(
                policyRegistry, platform, executables, module, policy);
            if (mutation.ok || mutation.saved.value_or(false)) {
                const auto reloadError = reloadRegistryAndGlobalConfig();
                if (recoveryStatusMutation) return recoveryMutationResponse(reloadError);
                if (reloadError) {
                    auto response=fic::ipc::make_error_response(
                        "policy was disabled in configuration, but reconciliation failed: " +
                        reloadError.value());
                    if(mutation.saved){response["saved"]=*mutation.saved;response["applied"]=false;}
                    return response;
                }
                Policy* const changed=getPolicyClass(policyRegistry,module,policy);
                if(changed&&changed->moduleName=="IDENTITY_ACCESS"&&changed->submoduleName=="SSSD") {
                    std::string detail;auto* journal=fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
                    bool completed=false;
                    if(journal) {
                        fic::service::sssd::SssdTransactionCoordinator coordinator(*journal);
                        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(60);
                        completed=journal->activeRecords(changed->policyRef()).empty()?
                            coordinator.provePolicyUnowned(changed->policyRef(),deadline,detail,&policyRegistry):
                            coordinator.acknowledgeDisable(changed->policyRef(),policyRegistry,deadline,detail);
                    }
                    if(!completed) {
                        auto response=fic::ipc::make_error_response("DISABLE saved, but SSSD acknowledgement failed; release provenance retained: "+detail);
                        response["saved"]=true;response["applied"]=false;return response;
                    }
                    mutation.applied=true;
                }
                if(changed&&changed->moduleName=="NET"&&changed->submoduleName=="SshEdit") {
                    const auto deps=fic::rollback::productionRollbackDeps(platform,executables,&policyRegistry);
                    std::string acknowledgement;
                    const auto finalize = [&] {
                        const auto verified = fic::rollback::rollbackPolicyBeforeDisable(changed->policyRef(),{},deps);
                        if (!verified.rollbackCompleted()) { acknowledgement = verified.message; return false; }
                        return acknowledgeSshPolicyDisable(changed->policyRef(),policyRegistry,acknowledgement);
                    };
                    bool completed = false;
#ifdef FIC_MFA_V2_BACKEND
                    // This verification can restart sshd a second time after NET.conf is saved.
                    using namespace fic::identity::pam::mfa_v2::admin;
                    auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(acknowledgement);
                    try {
                        if (journal) completed = fic::daemon::mfaV2Authority().applyRelatedPolicy(
                            Authority::RelatedPolicy::Ssh,*journal,finalize);
                    } catch (const Failure& failure) { acknowledgement = failure.reason; }
#else
                    completed = finalize();
#endif
                    if (!completed) {
                        auto response = fic::ipc::make_error_response("DISABLE saved, but SSH release finalization failed: " +
                            acknowledgement);
                        response["saved"] = true;
                        response["applied"] = false;
                        return response;
                    }
                }
                if (auto failure = regenerateDevicePolicyIfNeeded(module == "DC")) {
                    return failure.value();
                }
            }
            return fic::daemon::policyMutationResponse(
                mutation,
                std::string(policy=="mfa_required"?"Desired DISABLE saved. Released":"policy disabled")+(mutation.detail.empty()?std::string():": "+mutation.detail),
                "failed to disable " + policy);
        }
        if (command == "reload_config") {
            if (auto reloadError = reloadRegistryAndGlobalConfig()) {
                return fic::ipc::make_error_response(
                    "failed to reload configuration: " + reloadError.value());
            }
            if (auto failure = regenerateDevicePolicyIfNeeded(true)) {
                return failure.value();
            }
            return fic::ipc::make_ok_response("config reloaded");
        }
        if (command == "apply_all") {
            fic::incident::DaemonReadiness::ScopedApplying applying(daemonReadiness());
            if (auto reloadError = reloadRegistryAndGlobalConfig(false)) {
                return fic::ipc::make_error_response(
                    "policies were not applied because reconciliation failed: " +
                    reloadError.value());
            }
            PolicyApplySummary summary = applyAllPolicies(policyRegistry);
            if (auto failure = regenerateDevicePolicyIfNeeded(true)) return *failure;
            fic::incident::PolicyIncidentReporter(incidentController()).report(
                policyRegistry, summary, "manual apply_all");
            const bool ok = isPolicyApplySuccessful(summary, "all", "");
            return policy_apply_summary_json(
                summary,
                ok,
                policy_apply_message(summary, ok,
                    fic::firewall::FirewallCoordinator::productionProfile() == fic::firewall::FirewallEffectiveProfile::IncidentQuarantine
                        ? "policy intent applied; ordinary FIREWALL enforcement deferred during quarantine"
                        : "all enabled policies applied", "failed to apply one or more policies")
            );
        }
        if (command == "apply_module") {
            fic::incident::DaemonReadiness::ScopedApplying applying(daemonReadiness());
            if (module.empty()) {
                return fic::ipc::make_error_response("module is required");
            }
            if (auto reloadError = reloadRegistryAndGlobalConfig(false)) {
                return fic::ipc::make_error_response(
                    "module policies were not applied because reconciliation failed: " +
                    reloadError.value());
            }
            PolicyApplySummary summary = applyModulePolicies(policyRegistry, module);
            if (auto failure = regenerateDevicePolicyIfNeeded(module == "DC")) return *failure;
            fic::incident::PolicyIncidentReporter(incidentController()).report(
                policyRegistry, summary, "manual apply_module " + module);
            const bool ok = isPolicyApplySuccessful(summary, module, "all");
            return policy_apply_summary_json(
                summary,
                ok,
                policy_apply_message(summary, ok,
                    module == "FIREWALL" && fic::firewall::FirewallCoordinator::productionProfile() == fic::firewall::FirewallEffectiveProfile::IncidentQuarantine
                        ? "quarantine verified; ordinary FIREWALL enforcement deferred"
                        : "module policies applied", "failed to apply module policies")
            );
        }
        if (command == "apply_policy") {
            fic::incident::DaemonReadiness::ScopedApplying applying(daemonReadiness());
            if (module.empty() || policy.empty()) {
                return fic::ipc::make_error_response("module and policy are required");
            }
            if (auto reloadError = reloadRegistryAndGlobalConfig(false)) {
                return fic::ipc::make_error_response(
                    "policy was not applied because reconciliation failed: " +
                    reloadError.value());
            }
            PolicyApplySummary summary =
                applyPolicy(policyRegistry, module, policy);
            fic::incident::PolicyIncidentReporter(incidentController()).report(
                policyRegistry, summary, "manual apply_policy " + module + "/" + policy);
            const bool ok = isPolicyApplySuccessful(summary, module, policy);
            return policy_apply_summary_json(
                summary,
                ok,
                policy_apply_message(summary, ok,
                    module == "FIREWALL" && policy != "incident_quarantine" &&
                    fic::firewall::FirewallCoordinator::productionProfile() == fic::firewall::FirewallEffectiveProfile::IncidentQuarantine
                        ? "quarantine verified; ordinary FIREWALL enforcement deferred"
                        : "policy applied", "failed to apply policy")
            );
        }
        if (command.rfind("device_", 0) == 0) {
            return fic::ipc::make_error_response(
                "device tree API is served by fic-dick on " +
                std::string(fic::ipc::DEFAULT_DEVICE_SOCKET_PATH)
            );
        }
        if (command == "log_records") {
            return log_records_json(
                logRecordsReader,
                request.value("boot_id", ""),
                request.value("cursor", ""),
                request.value("limit", fic::daemon::MAX_LOG_RECORDS_PER_PAGE));
        }
        if (command == "calc_hash") {
            return calcHashCommandResponse(value);
        }
        if (command == "incident_status") {
            const fic::incident::IncidentStatus status =
                incidentController().status();
            return json{
                {"ok", true},
                {"message", status.stateProven ? "incident state proven"
                                                : "incident state not proven"},
                {"severity", fic::core::incidentSeverityToken(status.severity)},
                {"state_proven", status.stateProven},
                {"persistent_provenance", fic::incident::incidentProvenanceToken(status.provenance)},
                {"persistent_state_broken", !status.stateProven},
                {"runtime", fic::incident::runtimeStateToString(status.runtime)},
                {"response_mode", fic::incident::incidentResponseModeToken(
                    status.responseMode.mode)},
                {"response_mode_proven", status.responseMode.proven},
                {"response_mode_diagnostic", status.responseMode.diagnostic},
                {"runtime_containment", {
                    {"pam_gate_active", status.containment.pamGateActive},
                    {"sessions_contained", status.containment.sessionsContained},
                    {"user_runtime_contained",
                     status.containment.userRuntimeContained},
                    {"network_quarantined",
                     status.containment.networkQuarantined}
                }},
                {"detail", status.detail}
            };
        }
        if (command == "access_gate_status")
            return fic::ipc::serializeAccessGateStatus(currentAccessStatus(executables));
        if (command == "prelogin_status") {
            auto status = startupLifecycle();
            status.access = currentAccessStatus(executables);
            if (status.access.state == "DEGRADED")
                status.diagnostic = "Incident prerequisites or containment are unproven";
            if (!udevAccessReadiness().diagnostic().empty()) {
                if (!status.diagnostic.empty()) status.diagnostic += "; ";
                status.diagnostic += udevAccessReadiness().diagnostic();
            }
            return fic::ipc::serializePreLoginStatus(status);
        }
        if (command == "incident_raise") {
            const std::optional<fic::core::IncidentSeverity> severity =
                fic::core::parseIncidentSeverityToken(value);
            if (!severity.has_value() ||
                *severity == fic::core::IncidentSeverity::Unlocked) {
                // UNLOCKED is not a raisable severity: lowering the incident
                // is an explicit administrative clear, never a raise.
                return fic::ipc::make_error_response(
                    "incident raise requires SOFT, STANDARD, HARD or ISOLATE");
            }
            fic::incident::IncidentSource source;
            source.name = "administrator";
            const fic::incident::IncidentResult raised =
                incidentController().raise(
                    *severity, source, "administrative raise via IPC");
            return json{
                {"ok", raised.ok},
                {"message", raised.detail.empty()
                                 ? "incident raised"
                                 : raised.detail},
                {"severity",
                 fic::core::incidentSeverityToken(raised.effectiveSeverity)},
                {"escalated", raised.escalated},
                {"persistent_state_broken", raised.persistentStateBroken},
                {"runtime", fic::incident::runtimeStateToString(raised.runtime)}
            };
        }
        fic::ipc::DeviceIncidentKind incidentKind{};
        if (fic::ipc::deviceIncidentKindFromCommand(command, incidentKind)) {
            const std::string incidentCommand =
                fic::ipc::deviceIncidentCommand(incidentKind);
            // 1. Trusted peer: only the root system device daemon may report
            //    established device violations. Socket membership in the fic
            //    group is NOT sufficient.
            if (!is_trusted_device_daemon_peer(peer)) {
                write_audit_log(fic::core::security_audit::makeEvent("fic", {
                    {"event", "device_incident_rejected"},
                    {"message", "untrusted peer for " + incidentCommand},
                    {"peer_uid", peer.uid},
                    {"peer_available", peer.available}
                }));
                return fic::ipc::make_error_response(
                    incidentCommand + " requires the trusted device daemon");
            }
            // 2. Strict bounded schema.
            std::vector<int> deviceIds;
            std::vector<std::string> devicePaths;
            std::string eventError;
            if (!validate_device_incident_event(request, incidentKind, deviceIds,
                                                devicePaths, eventError)) {
                return fic::ipc::make_error_response(eventError);
            }
            // 3. The authoritative reaction is resolved HERE, from the trusted
            //    configuration; the detector never chooses it. The typed
            //    outcome separates an INTENTIONAL ignore from an UNPROVEN
            //    configuration, which must fail closed to ISOLATE.
            const fic::daemon::DeviceIncidentSeveritySpec severitySpec =
                fic::daemon::device_incident_severity_spec(incidentKind);
            Policy* detectorPolicy = getPolicyClass(
                policyRegistry, "DC", severitySpec.policyName);
            const fic::daemon::DeviceMissingReaction reaction =
                detectorPolicy == nullptr
                    ? fic::daemon::DeviceMissingReaction{}
                    : fic::daemon::resolve_device_incident_severity(
                          *detectorPolicy, severitySpec);
            const fic::incident::IncidentResponseModeResult mode =
                fic::incident::IncidentResponseModeResolver::production();

            // 4. An INTENTIONAL ignore (proven DISABLE or proven NONE). The
            //    event is acknowledged without any incident write, and the
            //    response is distinguishable from an IPC error. No new
            //    persistence obligation exists, so persistence_confirmed=false
            //    is the correct, non-error answer.
            if (reaction.kind == fic::daemon::DeviceMissingReactionKind::Disabled ||
                reaction.kind == fic::daemon::DeviceMissingReactionKind::None) {
                return fic::daemon::make_device_incident_ack_response(
                    incidentKind,
                    reaction,
                    /*ignoredByMode=*/true,
                    /*persistenceConfirmed=*/false,
                    /*incidentOk=*/true,
                    /*requestedSeverityToken=*/"NONE",
                    /*effectiveSeverityToken=*/fic::core::incidentSeverityToken(
                        incidentController().status().severity),
                    /*responseModeToken=*/fic::incident::incidentResponseModeToken(mode.mode),
                    /*runtimeToken=*/fic::incident::runtimeStateToString(
                        fic::incident::RuntimeState::Inactive),
                    /*escalated=*/false,
                    /*persistentStateBroken=*/false,
                    /*detail=*/"");
            }

            // 5. ONE raise per detector batch: the controller is monotonic, so
            //    an aggregated event is enough and keeps the audit/notification
            //    deduplication meaningful. An UNPROVEN configuration raises the
            //    fail-closed ISOLATE instead of suppressing the incident.
            fic::incident::IncidentSource source;
            source.name = "device";
            std::string reason = fic::ipc::deviceIncidentReasonPrefix(incidentKind);
            for (const int deviceId : deviceIds) {
                reason += " device_id=" + std::to_string(deviceId);
            }
            for (const std::string& devicePath : devicePaths) {
                reason += " devpath=" + devicePath;
            }
            const fic::incident::IncidentResult raised =
                incidentController().raise(reaction.severity, source, reason);

            // 6. An explicit result. acknowledged=true means the EVENT was
            //    processed and its severity is durably recorded; it does NOT
            //    mean the host is contained. persistence_confirmed reflects the
            //    actual store outcome, independent of the containment result,
            //    and incident_ok carries the combined containment outcome.
            return fic::daemon::make_device_incident_ack_response(
                incidentKind,
                reaction,
                /*ignoredByMode=*/raised.ignoredByMode,
                /*persistenceConfirmed=*/raised.persistenceConfirmed,
                /*incidentOk=*/raised.ok,
                /*requestedSeverityToken=*/fic::core::incidentSeverityToken(reaction.severity),
                /*effectiveSeverityToken=*/fic::core::incidentSeverityToken(raised.effectiveSeverity),
                /*responseModeToken=*/fic::incident::incidentResponseModeToken(mode.mode),
                /*runtimeToken=*/fic::incident::runtimeStateToString(raised.runtime),
                /*escalated=*/raised.escalated,
                /*persistentStateBroken=*/raised.persistentStateBroken,
                /*detail=*/raised.detail);
        }
        if (command == "incident_clear") {
            const fic::incident::IncidentResult cleared =
                incidentController().clear("administrator");
            return json{
                {"ok", cleared.ok},
                {"message", cleared.detail.empty()
                                 ? "incident cleared"
                                 : cleared.detail},
                {"severity",
                 fic::core::incidentSeverityToken(cleared.effectiveSeverity)},
                {"runtime", fic::incident::runtimeStateToString(cleared.runtime)}
            };
        }

        return fic::ipc::make_error_response("unknown command: " + command);
    } catch (const std::exception& e) {
        return fic::ipc::make_error_response("exception: " + std::string(e.what()));
    }
}

bool validate_policy_request_schema(const json& request, std::string& error) {
    for (const char* field : {
             "module", "policy", "value", "violation_severity", "boot_id",
             "cursor"}) {
        if (request.contains(field) && !request[field].is_string()) {
            error = std::string("request.") + field + " must be a string";
            return false;
        }
    }
    for (const char* field : {"limit"}) {
        if (!request.contains(field)) {
            continue;
        }
        const json& value = request[field];
        const bool inRange = value.is_number_unsigned()
            ? value.get<std::uint64_t>() <= static_cast<std::uint64_t>(std::numeric_limits<int>::max())
            : value.is_number_integer() && value.get<std::int64_t>() >= 0 &&
                value.get<std::int64_t>() <= std::numeric_limits<int>::max();
        if (!inRange) {
            error = std::string("request.") + field + " must be a non-negative 32-bit integer";
            return false;
        }
    }
    if (request.contains("limit")) {
        const int limit = request["limit"].get<int>();
        if (limit < 1 || limit > fic::daemon::MAX_LOG_RECORDS_PER_PAGE) {
            error = "request.limit must be between 1 and 500";
            return false;
        }
    }

    const std::string command = request.at("command").get<std::string>();
    if (command == "mfa_status") return fic::ipc::request_has_only_fields(request,{"command"},error);
    if (command == "mfa_registration") {
        for (auto field:{"operation","user","ticket","code"})
            if (request.contains(field) && !request[field].is_string()) {
                error="Invalid TOTP request field";
                return false;
            }
        return fic::ipc::request_has_only_fields(request,
            {"command","operation","user","ticket","code"}, error);
    }
    if (command == "prepare_uninstall" || command == "rollback_all" ||
        command == "shutdown" || command == "reload_config" ||
        command == "apply_all" || command == "incident_status" ||
        command == "access_gate_status" || command == "prelogin_status" ||
        command == "incident_clear") {
        return fic::ipc::request_has_only_fields(request, {"command"}, error);
    }
    if (command == "incident_raise") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "value"}, error);
    }
    if (command == "incident_device_missing" ||
        command == "incident_device_present" ||
        command == "incident_device_block_failed") {
        // Strict bounded schema: the detector event carries the FACT only.
        // The full field/type/limit validation runs in the handler, which also
        // rejects an event with no identifiable subject.
        if (command == "incident_device_block_failed") {
            return fic::ipc::request_has_only_fields(
                request,
                {"command", "device_ids", "device_ids_total", "device_paths"},
                error);
        }
        return fic::ipc::request_has_only_fields(
            request, {"command", "device_ids", "device_ids_total"}, error);
    }
    if (command == "set_policy_value") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "module", "policy", "value"}, error);
    }
    if (command == "set_policy_violation_severity") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "module", "policy", "violation_severity"}, error);
    }
    if (command == "enable_policy" || command == "disable_policy" ||
        command == "apply_policy") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "module", "policy"}, error);
    }
    if (command == "apply_module") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "module"}, error);
    }
    if (command == "calc_hash") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "value"}, error);
    }
    if (command == "log_records") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "boot_id", "cursor", "limit"}, error);
    }
    return true;
}

std::string handle_client_packet(
                      int clientFd,
                      const std::string& requestText,
                      PolicyRegistry& policyRegistry,
                      DesktopGlobalConfigReconciler& desktopGlobalConfig,
                      const fic::platform::PlatformProfile& platform,
                      const fic::platform::PlatformExecutableResolver& executables,
                      fic::daemon::LogRecordsReader& logRecordsReader,
                      const fic::daemon::DaemonInstanceLock& daemonInstance
#ifdef FIC_MFA_V2_BACKEND
                      , fic::identity::pam::mfa_v2::admin::Administration* mfaAdministration
#endif
                      ) {
    const PeerCredentials peer = get_peer_credentials(clientFd);
    std::string error;
    json request;
    json response;
    const bool requestValidated = fic::ipc::parse_request_json(requestText, request, error) &&
        validate_policy_request_schema(request, error);
    if (requestValidated) {
        const auto command = request.at("command").get<std::string>();
        const auto lifecycle = fic::core::readPackageState();
        if (lifecycle.state == fic::core::PackageState::Uninstalling)
            policyRegistry.restrictToUninstall();
        const auto finish = [&](json reply) {
            audit_ipc_request(peer, request, reply);
            reply["api_version"] = fic::ipc::API_VERSION;
            return reply.dump();
        };
        if (command == "prepare_uninstall") {
            if (!peer.available || peer.uid != 0)
                return finish(fic::ipc::make_error_response("prepare-uninstall requires root"));
            if (platform.id == "debian-13" && lifecycle.state == fic::core::PackageState::Installed) {
                auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(error);
                if (!journal) return finish(fic::ipc::make_error_response(error));
                if (!fic::ssh::proveSshMfaPrepareUninstall(*journal,error) ||
                    !fic::identity::pam::preflightMfaUninstall(platform,*journal,error))
                    return finish(fic::ipc::make_error_response(error));
            }
            // Drain trust-sync under its existing resource lock. Once the state
            // is published, new trust-sync operations refuse inside this lock.
            const auto& paths = fic::core::FicRuntimePaths::get();
            ExclusivePidLock trustBarrier(paths.commandHashFile.string()+".lock",
                                          paths.lockDebugLogFile.string(),false);
            if (!trustBarrier.tryAcquire())
                return finish(fic::ipc::make_error_response("trust-sync is busy; retry prepare-uninstall"));
            if (!fic::daemon::UninstallLifecycle().prepare(daemonInstance,error)) {
                // Publication can precede a failure to confirm durability.
                if (fic::core::readPackageState().state == fic::core::PackageState::Uninstalling)
                    policyRegistry.restrictToUninstall();
                return finish(fic::ipc::make_error_response(error));
            }
            policyRegistry.restrictToUninstall();
            if (!fic::daemon::PackageWritersQuiescence(executables).stopAuxiliaryWriters(
                    std::chrono::steady_clock::now()+std::chrono::seconds(30),error))
                return finish(fic::ipc::make_error_response("UNINSTALLING saved; auxiliary writer drain failed: "+error));
            Logger::log("FIC находится в процессе удаления.",logLevel::INFO,"daemon");
            return finish(json{{"ok",true},{"message","FIC находится в процессе удаления."},
                               {"lifecycle_state","UNINSTALLING"}});
        }
        if (command == "rollback_all") {
            if (!peer.available || peer.uid != 0)
                return finish(fic::ipc::make_error_response("rollback all requires root"));
            return finish(fic::daemon::rollbackAllForUninstall(policyRegistry,daemonInstance,platform,executables));
        }
        if (!policyRegistry.operational() || lifecycle.state != fic::core::PackageState::Installed) {
            if (!fic::daemon::UninstallLifecycle::allowedRequest(command)) {
                const bool uninstalling=lifecycle.state==fic::core::PackageState::Uninstalling;
                const std::string message=uninstalling
                    ? "Ошибка ["+command+"]: FIC находится в процессе удаления."
                    : "Package lifecycle state is unproven; mutation refused";
                Logger::log(message,logLevel::ERROR,"daemon");
                auto reply=fic::ipc::make_error_response(message);
                reply["error_code"]=uninstalling?"UNINSTALL_IN_PROGRESS":"PACKAGE_STATE_UNPROVEN";
                return finish(std::move(reply));
            }
            if (command == "module_list" && policyRegistry.empty())
                return finish(fic::ipc::make_error_response("policy metadata unavailable"));
            if (command == "policy_list" || command == "policy_is_enabled" ||
                command == "policy_is_disabled" || command == "policy_value") {
                const auto module = canonical_module_name(policyRegistry, request.value("module", ""));
                const auto policy = command == "policy_list" ? "" : request.value("policy", "");
                if (!validateRestrictedPolicyRead(policyRegistry, module, policy, error))
                    return finish(fic::ipc::make_error_response(error));
            }
            // Read-only requests bypass incident preflight/post-reconciliation.
            // rollback_all gets its dedicated root-only handler separately.
            auto reply=handle_request(request,peer,policyRegistry,desktopGlobalConfig,
                                      platform,executables,logRecordsReader);
            if(command=="status" && lifecycle.state)
                reply["lifecycle_state"]=fic::core::packageStateName(*lifecycle.state);
            return finish(std::move(reply));
        }
#ifdef FIC_MFA_V2_BACKEND
        if (command == "mfa_v2") {
            if (!mfaAdministration)
                return finish(fic::ipc::make_error_response("MFA v2 requires the production administrative socket"));
            const auto policy = [&](const std::string& operation, const json& fields) {
                const auto requestPolicy = [&](const char* action, const char* name, json extra = json::object()) {
                    extra.update(json{{"api_version",fic::ipc::API_VERSION},{"command",action},
                                      {"module","IDENTITY_ACCESS"},{"policy",name}});
                    // Only the fixed commands below can enter this branch.
                    // Keep the same incident, registry and package gates as
                    // a standalone policy IPC request on this socket.
                    return json::parse(handle_client_packet(clientFd,extra.dump(),policyRegistry,
                        desktopGlobalConfig,platform,executables,logRecordsReader,daemonInstance,
                        mfaAdministration));
                };
                const bool grace = operation == "unlock-grace-period";
                const char* name = grace ? "mfa_unlock_grace_period" : "mfa_required";
                if (operation == "disable") return requestPolicy("disable_policy",name);
                auto saved = grace ? requestPolicy("set_policy_value",name,
                    {{"value",std::to_string(fields.at("minutes").get<std::int64_t>())}})
                    : requestPolicy("enable_policy",name);
                if (!saved.value("ok",false)) return saved;
                auto applied = requestPolicy("apply_policy",name);
                applied["saved"] = true;
                applied["applied"] = applied.value("ok",false);
                return applied;
            };
            return mfaAdministration->dispatch(clientFd,requestText,policy);
        }
        if (command == "mfa_registration")
            return finish(fic::ipc::make_error_response("MFA v1 registration is unavailable in the v2 backend"));
#endif
        fic::incident::canonicalizePolicyRequest(request,
            [&](const std::string& module) {
                return canonical_module_name(policyRegistry, module);
            });
        const auto before = fic::incident::IncidentResponseModeResolver::production();
        const bool leavingActive =
            request.value("module", "") == "GLOBAL" &&
            request.value("policy", "") == "incident_response_mode" &&
            (request.value("command", "") == "disable_policy" ||
             (request.value("command", "") == "set_policy_value" &&
              request.value("value", "") == "PASSIVE"));
        const bool enteringActive =
            mayChangeSshPamBridge(requestText) &&
            ((before.mode != fic::incident::IncidentResponseMode::Active &&
              mayPublishManagedActive(request, before)) ||
             (before.mode == fic::incident::IncidentResponseMode::Active &&
              (!before.proven ||
               (!leavingActive &&
                (lastReconciledResponseMode() !=
                     fic::incident::IncidentResponseMode::Active ||
                 daemonReadiness().state() !=
                     fic::incident::DaemonReadinessState::Ready)))));
        bool preflightFailed = false;
#ifdef FIC_MFA_V2_BACKEND
        std::optional<IncidentSshPlan> preparedSsh;
#endif
        const auto readinessBeforePreflight = daemonReadiness().state();
        if (enteringActive)
            daemonReadiness().set(fic::incident::DaemonReadinessState::Applying);
        registryRebuildFailedThisRequest() = false;
        response = fic::incident::runGuardedModeMutation<json>(
            enteringActive,
            [&](std::string& detail) {
#ifdef FIC_MFA_V2_BACKEND
                if (before.proven && before.mode != fic::incident::IncidentResponseMode::Active) {
                    preparedSsh = prepareIncidentSshPolicy(policyRegistry,platform,executables,detail);
                    if (!preparedSsh) return false;
                }
#endif
                return incidentSshGuard().block(
                    platform.ssh, executables, detail);
            },
            [&] {
                return handle_request(request, peer, policyRegistry,
                                      desktopGlobalConfig, platform,
                                      executables, logRecordsReader);
            },
            [&](const std::string& detail) {
                preflightFailed = true;
                std::string diagnostic =
                    "ACTIVE transition refused before configuration write: " + detail;
                if (before.proven && before.mode !=
                    fic::incident::IncidentResponseMode::Active) {
                    std::string cleanupError;
#ifdef FIC_MFA_V2_BACKEND
                    if (restoreIncidentSsh(platform,executables,false,cleanupError,
                                           preparedSsh ? &*preparedSsh : nullptr)) {
#else
                    if (incidentSshGuard().restore(
                            platform.ssh, executables, cleanupError)) {
#endif
                        daemonReadiness().set(readinessBeforePreflight);
                    } else {
                        daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
                        diagnostic += "; SSH block cleanup failed: " + cleanupError;
                    }
                } else {
                    daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
                }
                write_audit_log(fic::core::security_audit::makeEvent("fic", {
                    {"event", "incident_mode_preflight_failed"},
                    {"message", diagnostic}
                }));
                NotifyUser::notify_user("fic-incident", diagnostic,
                                        notifyLevel::ERROR);
                return fic::ipc::make_error_response(diagnostic);
            });
        const bool recoverySaved = request.value("module", "") == "GLOBAL" &&
            request.value("policy", "") == "lock_exempt_fic_members" &&
            (request.value("command", "") == "enable_policy" ||
             request.value("command", "") == "disable_policy") &&
            response.value("saved", false);
        const bool recoveryVerified = recoverySaved && response.value("ok", false);
        if (mayChangeSshPamBridge(requestText) && !preflightFailed) {
            const auto after = fic::incident::IncidentResponseModeResolver::production();
            if (registryRebuildFailedThisRequest() &&
                after.mode == fic::incident::IncidentResponseMode::Active) {
                std::string blockError;
                const bool blocked = incidentSshGuard().block(
                    platform.ssh, executables, blockError);
                daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
                const std::string diagnostic =
                    "ACTIVE registry rebuild failed; SSH block " +
                    std::string(blocked ? "retained" : "unproven: " + blockError);
                write_audit_log(fic::core::security_audit::makeEvent("fic", {
                    {"event", "incident_mode_registry_failed"},
                    {"message", diagnostic}
                }));
                NotifyUser::notify_user("fic-incident", diagnostic,
                                        notifyLevel::ERROR);
                response["ok"] = false;
                response["message"] = response.value("message", std::string("registry reload failed")) +
                    "; " + diagnostic;
            } else if (registryRebuildFailedThisRequest()) {
                daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
                response["ok"] = false;
                response["message"] = response.value("message", std::string("registry reload failed")) +
                    "; containment reconciliation skipped after failed registry rebuild";
            } else {
                const auto readiness = recomputeAccessReadiness(
                    policyRegistry, platform, executables, recoverySaved
#ifdef FIC_MFA_V2_BACKEND
                    , preparedSsh ? &*preparedSsh : nullptr
#endif
                    );
                const bool modePolicyTouched =
                    request.value("module", "") == "GLOBAL" &&
                    request.value("policy", "") == "incident_response_mode";
                if (!readiness.ready &&
                    (enteringActive || modePolicyTouched || recoverySaved ||
                     before.mode != after.mode ||
                     after.mode == fic::incident::IncidentResponseMode::Active) &&
                    response.value("ok", false)) {
                    response = fic::ipc::make_error_response(
                        std::string(recoverySaved ? "recovery status was saved, but incident reconciliation failed: " :
                                    "configuration may be saved, but incident reconciliation failed: ") +
                        readiness.diagnostic);
                } else if (!readiness.ready && enteringActive &&
                           before.proven && before.mode !=
                               fic::incident::IncidentResponseMode::Active) {
                    response = fic::ipc::make_error_response(
                        response.value("message", std::string("policy mutation failed")) +
                        "; SSH block cleanup failed: " + readiness.diagnostic);
                }
            }
        }
        if (recoverySaved) {
            response["saved"] = true;
            response["applied"] = recoveryVerified && response.value("ok", false);
            if (response["applied"].get<bool>())
                response["message"] = "recovery status saved; current incident containment reconciled";
        }
    } else {
        response = fic::ipc::make_error_response("invalid request: " + error);
    }

    if (should_audit_ipc_request(request, requestValidated)) {
        audit_ipc_request(peer, request, response);
    }
    response.erase("_audit_target");
    response["api_version"] = fic::ipc::API_VERSION;
    return response.dump();
}

bool custom_socket_requested(int argc, char* argv[]) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--socket") {
            return true;
        }
    }
    return false;
}

bool validate_session_ready(
    uid_t peerUid,
    const std::string& sessionId,
    ClassifiedGraphicalSession& classified,
    std::string& error)
{
    uid_t sessionUid = 0;
    if (::sd_session_get_uid(sessionId.c_str(), &sessionUid) < 0) {
        error = "session does not belong to the event peer";
        return false;
    }
    char* sessionClass = nullptr;
    char* state = nullptr;
    char* type = nullptr;
    const int classResult = ::sd_session_get_class(sessionId.c_str(), &sessionClass);
    const int stateResult = ::sd_session_get_state(sessionId.c_str(), &state);
    const int typeResult = ::sd_session_get_type(sessionId.c_str(), &type);
    const std::string classValue = sessionClass == nullptr ? "" : sessionClass;
    const std::string stateValue = state == nullptr ? "" : state;
    const std::string typeValue = type == nullptr ? "" : type;
    std::free(sessionClass);
    std::free(state);
    std::free(type);
    const bool safeAgentEndpointPresent = typeValue == "tty" &&
        session_agent_client_detail::safeEndpointPresent(
            SessionAgentClient::socketPath(
                UserSession{sessionId, peerUid, {}, typeValue}),
            peerUid);
    if (classResult < 0 || stateResult < 0 || typeResult < 0) {
        error = "session is not a live graphical user session";
        return false;
    }
    return session_ready_validation::buildSession(
        peerUid, sessionUid, sessionId, classValue, stateValue, typeValue,
        safeAgentEndpointPresent, classified.session, error);
}

void reconcile_session_ready(
    PolicyRegistry& registry,
    DesktopGlobalConfigReconciler& desktopGlobalConfig,
    GraphicalSessionInventory& inventory,
    const ClassifiedGraphicalSession& queuedSession)
{
    ClassifiedGraphicalSession session = queuedSession;
    std::string error;
    std::vector<ClassifiedGraphicalSession> current;
    const bool inventoryLoaded = inventory.currentSessions(current, error);
    const std::string inventoryError = inventoryLoaded ? "" : error;
    const auto reconcilePolicies = [&](const SessionReconcileContext* context,
                                       const DesktopGlobalReconcileReport& report) {
        const auto summary = fic::session::reconcileSessionReadyPolicies(registry,
            incidentController(),session,context,current,inventoryLoaded,inventoryError,report);
        write_audit_log(fic::core::security_audit::makeEvent("fic", {
            {"event","session_ready"}, {"session_id",session.session.id},
            {"uid",session.session.uid}, {"desktop",DesktopEnvironmentBackend::kindName(session.desktop)},
            {"phase","policy_reconciliation"}, {"result",policy_apply_summary_json(
                summary,!summary.hasFailures(),"targeted session policies evaluated")}}));
    };

    if (!SessionAgentClient::query(
            session.session, session.context, error)) {
        write_audit_log(fic::core::security_audit::makeEvent("fic", {
            {"event", "session_ready"},
            {"session_id", session.session.id},
            {"phase", "context_query"},
            {"result", {{"ok", false}, {"message", error}}}
        }));
        reconcilePolicies(nullptr,{});
        return;
    }
    session.desktop = DesktopEnvironmentBackend::kindFromName(
        session.context.desktop);
    if (session.desktop == DesktopEnvironmentKind::Unknown) {
        write_audit_log(fic::core::security_audit::makeEvent("fic", {
            {"event", "session_ready"},
            {"session_id", session.session.id},
            {"phase", "desktop_classification"},
            {"result", {{"ok", false}, {"message", "unknown desktop environment"}}}
        }));
        reconcilePolicies(nullptr,{});
        return;
    }
    const SessionReconcileContext reconcileContext{
        session, current, inventoryLoaded};
    const DesktopGlobalReconcileReport globalReport =
        desktopGlobalConfig.reconcile(registry);
    if (!globalReport.successful()) {
        write_audit_log(fic::core::security_audit::makeEvent("fic", {
            {"event", "session_ready"},
            {"session_id", session.session.id},
            {"phase", "desktop_global_configuration"},
            {"result", {
                {"ok", false}, {"message", globalReport.diagnostic()}}}
        }));
    }
    reconcilePolicies(&reconcileContext,globalReport);
}
// Registry initialization must still fail closed. When the effective mode is
// ACTIVE, stop the declared SSH entry point before exiting without IPC.
void blockSshBeforeStartupFailure(
    const fic::platform::PlatformProfile& platform,
    const std::string& failure) {
    if (fic::incident::IncidentResponseModeResolver::production().mode !=
        fic::incident::IncidentResponseMode::Active) return;
    const fic::platform::PlatformExecutableResolver executables(
        platform.executables);
    fic::incident::SshAccessContainmentBackend guard;
    std::string error;
    if (!guard.block(platform.ssh, executables, error))
        std::cerr << "ACTIVE startup failure: " << failure
                  << "; SSH blocking failed: " << error << std::endl;
    else
        std::cerr << "ACTIVE startup failure: " << failure
                  << "; SSH entry point blocked (local recovery required)"
                  << std::endl;
}

} // namespace

int main(int argc, char* argv[]) {
    const fic::platform::PlatformProfile platform =
        fic::platform::makeBuildPlatformProfile();
    std::string platformError;
    if (!fic::platform::validatePlatformProfile(platform, platformError)) {
        std::cerr << "invalid compiled platform profile: " << platformError << std::endl;
        return 1;
    }
    if (get_arg_value(argc, argv, 1) == "--version") {
        std::cout << "fic " << fic::version::PRODUCT_VERSION
                  << " target-platform=" << platform.id
                  << " ipc-api=" << fic::version::IPC_API_VERSION
                  << " config-schema=" << fic::version::CONFIG_SCHEMA_VERSION
                  << std::endl;
        return 0;
    }
    if (get_arg_value(argc, argv, 1) == "--build-info") {
        fic::version::writeBuildInfo(std::cout, "fic");
        std::cout << "target_platform=" << platform.id << std::endl;
        return 0;
    }
    if (get_arg_value(argc, argv, 1) == "--trust-list-platform-paths") {
        for (const fic::platform::PlatformExecutableSpec& spec :
             platform.executables.entries) {
            for (const std::filesystem::path& candidate : spec.candidates) {
                std::cout << candidate.string() << '\n';
            }
        }
        return 0;
    }
    const bool packageTrustSync =
        get_arg_value(argc, argv, 1) == "--trust-sync-platform";
    const bool affectedPackageTrustSync =
        get_arg_value(argc, argv, 1) == "--trust-sync-platform-affected";
    std::vector<fic::platform::ExecutableId> affectedExecutableIds;
    if (affectedPackageTrustSync) {
        if (::geteuid() != 0) {
            std::cerr << "package trust sync must be run as root" << std::endl;
            return 1;
        }
        affectedExecutableIds =
            fic::trust::selectAffectedExecutableIds(
                platform.executables, std::cin);
        if (affectedExecutableIds.empty()) {
            return 0;
        }
    }
    if (!fic::platform::validateHostCompatibility(
            platform, "/etc/os-release", platformError)) {
        std::cerr << "incompatible host platform: " << platformError << std::endl;
        return 1;
    }

    std::string pathError;
    if (!fic::core::FicRuntimePaths::initializeProduction(pathError)) {
        std::cerr << "failed to initialize FIC runtime paths: " << pathError << std::endl;
        return 1;
    }

    // Runtime-path initialization above is memory-only. This must precede
    // config checks whose failure can trigger incident/SSH containment, all
    // journal access and the startup policy pass. Custom sockets share it.
    fic::daemon::DaemonInstanceLock daemonInstance;
    const bool daemonMode = get_arg_value(argc, argv, 1) != "--maintenance" &&
                            !packageTrustSync && !affectedPackageTrustSync;
    const auto maintenanceAdmission = get_arg_value(argc, argv, 1) == "--maintenance"
        ? fic::daemon::maintenanceIntent(get_arg_value(argc, argv, 2), get_arg_value(argc, argv, 3))
        : fic::daemon::MaintenanceIntent::ReadOnly;
    if (get_arg_value(argc, argv, 1) == "--maintenance" &&
        maintenanceAdmission == fic::daemon::MaintenanceIntent::Invalid) {
        std::cerr << "unsupported maintenance command/action" << std::endl;
        return 1;
    }
    const auto packageSnapshot=fic::core::readPackageState();
    const bool installTrustSync=(packageTrustSync||affectedPackageTrustSync)&&
        packageSnapshot.state==fic::core::PackageState::Installing;
    const bool installationMaintenance=packageSnapshot.state==fic::core::PackageState::Installing&&
        get_arg_value(argc,argv,1)=="--maintenance"&&fic::daemon::installationMaintenanceCommand(
            get_arg_value(argc,argv,2),get_arg_value(argc,argv,3));
    if ((daemonMode || installTrustSync || fic::daemon::requiresInstanceLock(maintenanceAdmission)) && !daemonInstance.tryAcquire(
            fic::core::FicRuntimePaths::get().runtimeDir, pathError)) {
        std::cerr << (daemonMode ? "refusing daemon startup: " : "refusing maintenance admission: ") << pathError << std::endl;
        return 1;
    }
    if (installationMaintenance) {
        const auto current=fic::core::readPackageState();
        if (!daemonInstance.heldByCurrentProcess() ||
            current.state!=fic::core::PackageState::Installing ||
            !AtomicFileWriter::ensureTargetDurableIfCurrentState(
                fic::core::PACKAGE_STATE_FILE,current.file.targetState,&pathError)) {
            std::cerr << "installation admission changed before lock acquisition: " << pathError << std::endl;
            return 1;
        }
    }

    const bool uninstallMode = daemonMode &&
        fic::core::readPackageState().state == fic::core::PackageState::Uninstalling;
    if (((daemonMode && !uninstallMode) || fic::daemon::requiresInstanceLock(maintenanceAdmission)) && !installationMaintenance) {
        // No config failure containment, journal opening or policy mutation is
        // allowed before durable lifecycle completion. Absence is not recovery.
        fic::daemon::PackageLifecycleAdmission lifecycle;
        if (!lifecycle.requireInstalled(daemonInstance,pathError)) {
            std::cerr << "refusing lifecycle admission: " << pathError << std::endl;
            return 1;
        }
    }

    if ((packageTrustSync || affectedPackageTrustSync) && !installTrustSync) {
        fic::daemon::PackageLifecycleAdmission lifecycle;
        if(!lifecycle.inspectInstalled(pathError)) {
            std::cerr << "refusing trust-sync lifecycle admission: " << pathError << std::endl;
            return 1;
        }
    }

    if (get_arg_value(argc, argv, 1) == "--maintenance") {
        if(get_arg_value(argc,argv,2)=="check-persistent") {
#ifdef FIC_MFA_V2_BACKEND
            constexpr bool requireMfaRelease = true;
#else
            constexpr bool requireMfaRelease = false;
#endif
            if (!fic::daemon::checkPackagePersistentState(pathError, requireMfaRelease)) {
                std::cerr << pathError << std::endl;
                return 1;
            }
            return 0;
        }
        if(get_arg_value(argc,argv,2)=="initialize-journal") {
            if(!installationMaintenance||!fic::rollback::DaemonMutationJournal::instance().tryGet(pathError)) {
                std::cerr<<"installation journal initialization refused: "<<pathError<<std::endl;return 1;
            }
            return 0;
        }
        if(get_arg_value(argc,argv,2)=="complete-install") {
            if(!fic::daemon::completePackageInstallation(daemonInstance,platform,pathError)) {
                std::cerr<<"installation completion refused: "<<pathError<<std::endl;return 1;
            }
            return 0;
        }
        const std::string command = get_arg_value(argc, argv, 2);
        const auto& paths = fic::core::FicRuntimePaths::get();
        std::string maintenanceError;
        if (command == "incident-pam-verify") {
            if (::geteuid() != 0 ||
                !fic::incident::PamIncidentAccessGateVerifier::prove(
                    platform.pam, maintenanceError)) {
                std::cerr << "incident PAM gate topology is not proven: "
                          << maintenanceError << std::endl;
                return 1;
            }
            std::cout << "incident PAM gate topology proven" << std::endl;
            return 0;
        }
        if (command == "incident-pam-prove-detached") {
            if (::geteuid() != 0) {
                std::cerr << "incident PAM detach proof requires root" << std::endl;
                return 1;
            }
            const auto proof =
                fic::incident::PamIncidentAccessGateVerifier::proveDetached(
                    platform.pam, maintenanceError);
            if (proof != fic::incident::IncidentGateDetachProof::ProvenDetached) {
                std::cerr << "incident PAM gate is not proven detached: "
                          << maintenanceError << std::endl;
                return 1;
            }
            std::cout << "incident PAM gate proven detached" << std::endl;
            return 0;
        }
        if (command == "incident-pam-alt") {
            if (::geteuid() != 0 ||
                platform.pam.incidentAccessGate.packageTopologyTarget.empty()) {
                std::cerr << "ALT incident PAM package topology requires root"
                          << std::endl;
                return 1;
            }
            const auto& target =
                platform.pam.incidentAccessGate.packageTopologyTarget;
            const std::string action = get_arg_value(argc, argv, 3);
            bool ok = false;
            if (action == "attach") {
                ok = fic::incident::AltIncidentAccessGateTopology::attach(
                    target, maintenanceError);
            } else if (action == "detach") {
                ok = fic::incident::AltIncidentAccessGateTopology::detach(
                    target, maintenanceError);
            } else if (action == "status") {
                bool attached = false;
                ok = fic::incident::AltIncidentAccessGateTopology::inspect(
                    target, attached, maintenanceError);
                if (ok) std::cout << (attached ? "attached" : "detached") << std::endl;
            } else {
                maintenanceError = "unknown ALT incident PAM topology action";
            }
            if (!ok) {
                std::cerr << maintenanceError << std::endl;
                return 1;
            }
            return 0;
        }
        if (command == "incident-init") {
            // The ONLY sanctioned creator of the initial incident state, and it
            // belongs to the main fic package lifecycle alone.
            //
            // Invariants:
            //   * an existing object is NEVER repaired, replaced or recreated -
            //     a corrupt or foreign state file stays BROKEN (ISOLATE);
            //   * creation is conditional (exclusive) so it cannot race another
            //     writer into overwriting a state that appeared meanwhile;
            //   * the new state is fsynced and then re-read through the same
            //     fail-closed parser, so "created" means "proven UNLOCKED".
            if (::geteuid() != 0) {
                std::cerr << "incident state bootstrap must be run as root"
                          << std::endl;
                return 1;
            }
            fic::incident::IncidentStateStore store(paths.lockStatusFile);
            const auto existing = store.read();
            if (existing.provenance !=
                fic::incident::IncidentStateStore::Provenance::Absent) {
                std::cerr << "FIC incident state already exists ("
                          << incidentProvenanceReason(existing.provenance)
                          << "); leaving it untouched" << std::endl;
                return 0;
            }

            AtomicWriteOptions options;
            options.createIfMissing = true;
            options.rejectSymlink = true;
            // Exclusive: fail rather than clobber an object that appeared
            // between the absence proof and this write.
            options.exclusiveCreate = true;
            options.metadataPolicy = FileMetadataPolicy::EnforceProvided;
            options.fileMode = 0640;
            options.fileOwner = 0;
            uid_t rootId = 0;
            gid_t ficGroupId = 0;
            const auto groupLookup = FileStats::resolve_owner_group(
                "root", "fic", rootId, ficGroupId);
            if (!groupLookup) {
                std::cerr << "fic group is unavailable: " << groupLookup.message
                          << std::endl;
                return 1;
            }
            options.fileGroup = ficGroupId;

            AtomicWriteResult writeResult;
            std::string writeError;
            const bool written = AtomicFileWriter::writeWithResult(
                paths.lockStatusFile.string(), "UNLOCKED\n", options,
                &writeError, &writeResult);
            if (!written) {
                std::cerr << "could not create FIC incident state: "
                          << writeError << std::endl;
                return 1;
            }

            // Durability barrier, then an independent re-read through the
            // fail-closed parser. Only a proven UNLOCKED may report success.
            if (!AtomicFileWriter::ensureTargetDurable(
                    paths.lockStatusFile.string(), &writeError)) {
                std::cerr << "could not confirm FIC incident state durability: "
                          << writeError << std::endl;
                return 1;
            }
            const auto proven = store.read();
            if (proven.provenance !=
                    fic::incident::IncidentStateStore::Provenance::Proven ||
                !fic::core::incidentSeverityIsUnlocked(proven.severity)) {
                std::cerr << "FIC incident state could not be proven UNLOCKED"
                          << std::endl;
                return 1;
            }
            std::cout << "FIC incident state proven UNLOCKED" << std::endl;
            return 0;
        }
        if (command == "ensure-config" ||
            command == "ensure-config-first-install") {
            if (!fic::core::ConfigSchemaManager::ensureConfigs(
                    paths.defaultConfigDir, paths.configDir,
                    maintenanceError,
                    command == "ensure-config-first-install")) {
                std::cerr << "configuration bootstrap failed: "
                          << maintenanceError << std::endl;
                return 1;
            }
            std::cout << "working configuration is present" << std::endl;
            return 0;
        }
        if (command == "check-config") {
            if (!fic::core::ConfigSchemaManager::verifyConfigs(
                    paths.configDir, maintenanceError)) {
                std::cerr << "configuration schema check failed: "
                          << maintenanceError << std::endl;
                return 1;
            }
            std::cout << "configuration schema is current: "
                      << fic::version::CONFIG_SCHEMA_VERSION << std::endl;
            return 0;
        }
        if (command == "wait-daemon") {
            int timeoutSeconds = 10;
            const std::string timeoutArgument = get_arg_value(argc, argv, 3);
            if (!timeoutArgument.empty()) {
                try {
                    timeoutSeconds = std::max(0, std::stoi(timeoutArgument));
                } catch (const std::exception&) {
                    std::cerr << "invalid daemon readiness timeout: "
                              << timeoutArgument << std::endl;
                    return 1;
                }
            }
            const auto deadline = std::chrono::steady_clock::now() +
                std::chrono::seconds(timeoutSeconds);
            json response;
            do {
                response = fic::ipc::Client(
                    std::string(fic::ipc::DEFAULT_SOCKET_PATH),
                    std::chrono::seconds(1)).request({{"command", "status"}});
                if (response.value("ok", false) &&
                    response.value("product_version", "") ==
                        fic::version::PRODUCT_VERSION &&
                    response.value("config_schema_version", -1) ==
                        fic::version::CONFIG_SCHEMA_VERSION) {
                    return 0;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            } while (std::chrono::steady_clock::now() < deadline);
            std::cerr << "fic daemon did not become version-compatible and ready: "
                      << response.value("message", "unknown error") << std::endl;
            return 1;
        }
        if (command == "validate-pam-slots-before-attach") {
            // Read-only package-side pre-attach validation: proves that the
            // existing /etc/pam.d/fic-faillock-* slots are canonical neutral
            // or journal-bound FIC-owned state BEFORE the maintainer script
            // may attach the permanent fic-faillock-hook-* profiles to the
            // live PAM graph. Never writes, repairs or neutralizes anything.
            if (::geteuid() != 0) {
                std::cerr << "FIC PAM slot attach validation must be run as root"
                          << std::endl;
                return 1;
            }
            const fic::platform::PlatformExecutableResolver executables(
                platform.executables);
            fic::identity::pam::PamSlotAttachVerdict verdict;
            std::string validationError;

            // Faillock slots (existing Step 2 validation).
            const fic::platform::PamCapabilityConfig* capability = nullptr;
            const std::vector<std::string>* services = nullptr;
            if (!fic::identity::pam::resolveCapability(
                    platform.pam,
                    fic::platform::PamCapability::AuthenticationLockout,
                    capability, services, maintenanceError)) {
                std::cerr << "FIC PAM slot attach validation failed: "
                          << maintenanceError << std::endl;
                return 1;
            }
            if (!fic::identity::pam::validatePamSlotAttach(
                    platform.pam, *capability, *services, executables,
                    paths.mutationJournalFile, {}, verdict, validationError)) {
                std::cerr << "FIC PAM slot attach validation failed: "
                          << validationError << std::endl;
                return 1;
            }
            if (!verdict.safeToAttach) {
                std::cerr << "FIC faillock PAM slots are not safe to attach "
                             "permanent hooks (fail closed): "
                          << verdict.detail << std::endl;
                return 1;
            }
            // Password slots (Step 5B): the managed password slots and the
            // fic-password-*-hook profiles are now package infrastructure,
            // so the password PreAttach verdict participates in the same
            // package-side gate. On pam-auth-update password platforms the
            // two capabilities are platform-configured; a platform without
            // a pam-auth-update password topology (ALT) has no managed
            // password slots and no password hook profiles to attach.
            const fic::platform::PamCapabilityConfig* qualityCapability =
                nullptr;
            const std::vector<std::string>* qualityServices = nullptr;
            if (fic::identity::pam::resolveCapability(
                    platform.pam,
                    fic::platform::PamCapability::PasswordQuality,
                    qualityCapability, qualityServices,
                    maintenanceError) &&
                qualityCapability->topology ==
                    fic::platform::PamTopologyStrategyKind::PamAuthUpdate) {
                // Current C2 owns individual selected slots. The earlier
                // pair-slot validator describes a different topology and
                // cannot validate an installed C2 history-normal/initial state.
                // Reuse its existing read-only release eligibility proof;
                // no recovery, rollback or provenance mutation is allowed.
                if (!fic::daemon::checkPackagePasswordTopology(
                        platform, executables, validationError)) {
                    std::cerr << "FIC password topology is unproven: "
                              << validationError << std::endl;
                    return 1;
                }
            } else if (!qualityCapability &&
                       fic::identity::pam::resolveCapability(
                           platform.pam,
                           fic::platform::PamCapability::PasswordHistory,
                           qualityCapability, qualityServices,
                           maintenanceError)) {
                // A declared PasswordHistory capability without a
                // PasswordQuality capability still implies a pam-auth-update
                // password topology that must carry the managed slots.
                std::cerr << "FIC password PAM platform is configured "
                             "without a password quality capability; "
                             "refusing to prove the managed password slot "
                             "topology"
                          << std::endl;
                return 1;
            }
            if (!platform.pam.emptyPasswordAuthSelection.empty()) {
                fic::rollback::MutationJournal journal(paths.mutationJournalFile);
                if (!journal.validatePersistentStateReadOnly(validationError) ||
                    !fic::identity::pam::proveEmptyPasswordSlot(
                        platform.pam, journal, validationError)) {
                    std::cerr << "FIC empty-password slot is unproven: "
                              << validationError << std::endl;
                    return 1;
                }
            }
            std::cout << "safe to attach" << std::endl;
            return 0;
        }
        if (command == "bootstrap-pam-password-slots") {
            // Step 5B package/bootstrap existence provisioning: exclusively
            // create every absent managed password slot as the exact
            // canonical neutral file. Existing regular files are never
            // touched (bootstrap owns existence only; structural validity
            // belongs to validate-pam-slots-before-attach). No journal
            // record, no witness, no pam-auth-update, no common-* access.
            if (::geteuid() != 0) {
                std::cerr << "FIC managed password slot bootstrap must be "
                             "run as root"
                          << std::endl;
                return 1;
            }
            const fic::platform::PamCapabilityConfig* bootstrapQuality =
                nullptr;
            const std::vector<std::string>* bootstrapQualityServices =
                nullptr;
            if (!fic::identity::pam::resolveCapability(
                    platform.pam,
                    fic::platform::PamCapability::PasswordQuality,
                    bootstrapQuality, bootstrapQualityServices,
                    maintenanceError) ||
                bootstrapQuality->topology !=
                    fic::platform::PamTopologyStrategyKind::PamAuthUpdate) {
                std::cerr << "FIC managed password slot bootstrap requires "
                             "a pam-auth-update password topology; this "
                             "platform does not provide one"
                          << (maintenanceError.empty()
                                  ? ""
                                  : (": " + maintenanceError))
                          << std::endl;
                return 1;
            }
            const std::filesystem::path pamDirectory =
                platform.pam.configDirectories.empty()
                    ? std::filesystem::path("/etc/pam.d")
                    : platform.pam.configDirectories.front();
            fic::identity::pam::PamManagedPasswordSlotBootstrapResult
                bootstrapResult;
            fic::identity::pam::PamManagedPasswordSlotBootstrap bootstrap(
                pamDirectory);
            if (!bootstrap.run(bootstrapResult, maintenanceError)) {
                std::cerr << "FIC managed password slot bootstrap failed "
                             "(fail closed): "
                          << maintenanceError << std::endl;
                for (const auto& slot : bootstrapResult.slots) {
                    if (slot.failed) {
                        std::cerr << "FIC managed password slot bootstrap "
                                     "slot failure: "
                                  << slot.path.string() << ": "
                                  << slot.error << std::endl;
                    }
                }
                return 1;
            }
            std::cout << "managed password slots are provisioned"
                      << std::endl;
            return 0;
        }
        if (command == "pam-alt-faillock") {
            if (::geteuid() != 0) {
                std::cerr << "ALT PAM topology maintenance must be run as root"
                          << std::endl;
                return 1;
            }
            fic::identity::pam::AltPamFaillockTopologyOptions options;
            options.lockFilePath =
                paths.runtimeDir / "pam-alt-faillock-topology.lock";
            options.lockDebugLogPath = paths.lockDebugLogFile;
            fic::identity::pam::AltPamFaillockTopologyManager manager(
                platform.pam, std::move(options));
            const std::string action = get_arg_value(argc, argv, 3);
            if (action == "status") {
                fic::identity::pam::AltPamFaillockTopologyState state;
                if (!manager.inspectReadOnly(state, maintenanceError)) {
                    std::cerr << "ALT pam_faillock topology status failed: "
                              << maintenanceError << std::endl;
                    return 1;
                }
                std::cout <<
                    fic::identity::pam::altPamFaillockTopologyStateName(state)
                          << std::endl;
                return 0;
            }
            std::cerr << "unknown ALT pam_faillock topology action: "
                      << action << std::endl;
            return 1;
        }
        if (command == "pam-alt-pwhistory") {
            if (::geteuid() != 0) {
                std::cerr << "ALT PAM topology maintenance must be run as root"
                          << std::endl;
                return 1;
            }
            const struct group* shadowGroup = ::getgrnam("shadow");
            if (shadowGroup == nullptr) {
                std::cerr << "ALT pam_pwhistory requires the shadow group"
                          << std::endl;
                return 1;
            }
            fic::identity::pam::AltPamPasswordHistoryTopologyOptions options;
            options.lockFilePath =
                paths.runtimeDir / "pam-alt-pwhistory-topology.lock";
            options.lockDebugLogPath = paths.lockDebugLogFile;
            options.storageGroup = shadowGroup->gr_gid;
            fic::identity::pam::AltPamPasswordHistoryTopologyManager manager(
                platform.pam, std::move(options));
            const std::string action = get_arg_value(argc, argv, 3);
            if (action == "prepare") {
                if (!manager.prepareStorage(maintenanceError)) {
                    std::cerr << "ALT pam_pwhistory storage preparation failed: "
                              << maintenanceError << std::endl;
                    return 1;
                }
                return 0;
            }
            if (action == "status") {
                fic::identity::pam::AltPamPasswordHistoryTopologyState state;
                if (!manager.inspectReadOnly(state, maintenanceError)) {
                    std::cerr << "ALT pam_pwhistory topology status failed: "
                              << maintenanceError << std::endl;
                    return 1;
                }
                std::cout << fic::identity::pam::
                    altPamPasswordHistoryTopologyStateName(state) << std::endl;
                return 0;
            }
            std::cerr << "unknown ALT pam_pwhistory topology action: "
                      << action << std::endl;
            return 1;
        }
        std::cerr << "unknown maintenance command: " << command << std::endl;
        return 1;
    }

    if (!packageTrustSync && !affectedPackageTrustSync && !uninstallMode) {
        if (get_arg_value(argc, argv, 1) != "--maintenance") {
            (void)::sd_notify(0, "STATUS=Validating startup configuration");
        }
        std::string configError;
        if (!fic::core::ConfigSchemaManager::verifyConfigs(
                fic::core::FicRuntimePaths::get().configDir, configError)) {
            std::cerr << "refusing to start with incompatible configuration: "
                      << configError << std::endl;
            blockSshBeforeStartupFailure(platform, configError);
            return 1;
        }
    }

    const fic::platform::PlatformExecutableResolver executables(
        platform.executables);
    if (packageTrustSync || affectedPackageTrustSync) {
        if (::geteuid() != 0) {
            std::cerr << "package trust sync must be run as root" << std::endl;
            return 1;
        }
        fic::trust::PackageTrustSyncResult result;
        std::string syncError;
        // Advisory early check above avoids writes for an already pending
        // lifecycle. Repeat under the existing hash-store lock which fence
        // publication/final proof must also hold to close the check/write race.
        const auto admission=[&](std::string& error) {
            if(installTrustSync&&daemonInstance.heldByCurrentProcess()) {
                const auto state=fic::core::readPackageState();
                return state.state==fic::core::PackageState::Installing&&
                    AtomicFileWriter::ensureTargetDurableIfCurrentState(fic::core::PACKAGE_STATE_FILE,state.file.targetState,&error);
            }
            return fic::daemon::PackageLifecycleAdmission().inspectInstalled(error);
        };
        const bool synchronized =
            affectedPackageTrustSync
                ? fic::trust::syncSelectedPackageManagedExecutables(
                      platform, executables, affectedExecutableIds,
                      result, syncError, admission)
                : fic::trust::syncPackageManagedExecutables(
                      platform, executables, result, syncError, admission);
        if (!synchronized) {
            std::cerr << "package trust sync failed: " << syncError << std::endl;
            return 1;
        }
        std::cout << "package trust sync completed: updated=" << result.updated
                  << ", unavailable=" << result.unavailable << std::endl;
        return 0;
    }

    try {
        std::locale::global(std::locale("ru_RU.UTF-8"));
    } catch (const std::exception&) {
        std::setlocale(LC_ALL, "");
    }

    (void)::sd_notify(0, "STATUS=Initializing policy registry");
    PolicyRegistry policyRegistry(uninstallMode
        ? PolicyRegistryPurpose::UninstallRollback
        : PolicyRegistryPurpose::Operational);
    auto gnomeSystemBackend =
        std::make_shared<GnomeSystemBackend>(executables);
    auto flySystemBackend = std::make_shared<FlySystemBackend>();
    DesktopGlobalConfigReconciler desktopGlobalConfig(
        {gnomeSystemBackend, flySystemBackend});
    std::string registryError;
    if (!initPolicyRegistry(
            platform, executables, policyRegistry, registryError)) {
        std::cerr << "failed to initialize PolicyRegistry: "
                  << registryError << std::endl;
        if (!uninstallMode) {
            blockSshBeforeStartupFailure(platform, registryError);
            return 1;
        }
    }

    if (!uninstallMode && fic::incident::IncidentResponseModeResolver::production().mode ==
        fic::incident::IncidentResponseMode::Active) {
        daemonReadiness().set(fic::incident::DaemonReadinessState::Applying);
        std::string blockError;
        if (!incidentSshGuard().block(platform.ssh, executables, blockError)) {
            daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
            std::cerr << "ACTIVE startup SSH preflight block failed: "
                      << blockError << std::endl;
        }
    }

    const std::string socketPath = get_socket_path(argc, argv);
    ModuleConfigFileHandler periodicConfig("GLOBAL");
    fic::daemon::PeriodicApplySettings loadedPeriodicSettings;
    std::string periodicSettingsError;
    if (!uninstallMode && !fic::daemon::readPeriodicApplySettings(
            periodicConfig, fic::daemon::periodicIntervalOverride(argc, argv),
            loadedPeriodicSettings, periodicSettingsError)) {
        std::cerr << periodicSettingsError << std::endl;
        return 1;
    }
    const auto periodicSettings = loadedPeriodicSettings;

    std::signal(SIGTERM, handle_signal);
    std::signal(SIGINT, handle_signal);

    // Crash reconciliation. The persistent state is read with the fail-closed
    // parser FIRST, so a missing/corrupt/unprovable state is already treated as
    // ISOLATE before any containment decision is made. Reconciliation never
    // changes the severity - it only re-proves the containment it requires.
    if (!uninstallMode) {
        const fic::incident::IncidentResult reconciled =
            incidentController().reconcile();
        if (!reconciled.ok) {
            std::cerr << "FIC incident reconciliation is DEGRADED: "
                      << reconciled.detail << std::endl;
        }
    }

    startupLifecycle().started = true;
    fic::daemon::DeviceStartupReadiness startupDevice;
    if (!uninstallMode) {
        (void)::sd_notify(0, "STATUS=Waiting for device administrative IPC");
        startupDevice = fic::daemon::waitForDeviceStartup([] { return g_stop.load(); });
        if (startupDevice.state == fic::daemon::DeviceStartupState::Stopped || g_stop.load()) return 0;
        if (!startupDevice.ready()) std::cerr << startupDevice.diagnostic << std::endl;
    }
#ifdef FIC_MFA_V2_BACKEND
    std::optional<fic::identity::pam::mfa_v2::admin::Administration> mfaAdministration;
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
    std::optional<fic::identity::pam::mfa_v2::admin::PolkitRuntime> polkitRuntime;
#endif
    if (!uninstallMode) {
        try {
            auto& authority = fic::daemon::mfaV2Authority();
            authority.provisionBackend();
            if (!custom_socket_requested(argc,argv))
                mfaAdministration.emplace(authority,std::chrono::seconds(60),write_audit_log);
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
            if (!custom_socket_requested(argc,argv)) {
                std::string error;
                polkitRuntime.emplace(authority,error);
                if (!error.empty()) std::cerr << "polkit MFA runtime: " << error << std::endl;
            }
#endif
        } catch (const fic::identity::pam::mfa_v2::admin::Failure& error) {
            std::cerr << "MFA backend initialization failed: " << error.reason << std::endl;
            return 1;
        } catch (const std::exception&) {
            std::cerr << "MFA backend initialization failed" << std::endl;
            return 1;
        }
    }
#endif
    (void)::sd_notify(0, "STATUS=Applying startup policies");
    bool startupRegistryReloadFailed = false;
    const bool startupApplyOk = !uninstallMode && run_daemon_apply_all_pass(
        policyRegistry, desktopGlobalConfig, platform, executables, "startup",
        &startupRegistryReloadFailed, &startupDevice);
    startupLifecycle().completed = true;
    startupLifecycle().applyOk = startupApplyOk;
    startupLifecycle().diagnostic = startupApplyOk ? "" : "Startup policy apply completed with errors";
    if (!uninstallMode && !startupDevice.ready())
        startupLifecycle().diagnostic += ": " + startupDevice.diagnostic;
    if (startupRegistryReloadFailed) {
        std::cerr << "fic daemon startup aborted because PolicyRegistry reload failed"
                  << std::endl;
        blockSshBeforeStartupFailure(platform, "PolicyRegistry reload failed");
        return 1;
    }
    if (!startupApplyOk) {
        std::cerr << "fic daemon startup policy apply completed with errors; "
                     "daemon will continue running"
                  << std::endl;
    }

    (void)::sd_notify(
        0,
        startupApplyOk
            ? "STATUS=Creating administrative socket"
            : "STATUS=Startup policy apply completed with errors; creating administrative socket");
    fic::ipc::AdminSocketOptions socketOptions;
    socketOptions.socketPath = socketPath;
    socketOptions.security = custom_socket_requested(argc, argv)
        ? fic::ipc::AdminSocketSecurityProfile::Development
        : fic::ipc::AdminSocketSecurityProfile::ProductionAdmin;
    socketOptions.backlog = 32;
    socketOptions.label = "fic daemon socket";
    fic::ipc::AdminSocketResult socketResult =
        fic::ipc::create_admin_server_socket(socketOptions);
    if (socketResult.fileDescriptor < 0) {
        std::cerr << socketResult.error;
        if (socketResult.existingPeerPid.has_value()) {
            std::cerr << ", pid=" << socketResult.existingPeerPid.value();
        }
        std::cerr << std::endl;
        return 1;
    }
    const int serverFd = socketResult.fileDescriptor;
    fic::ipc::AdminSocketTransport transport(serverFd);
    fic::daemon::LogRecordsReader logRecordsReader;

    (void)::sd_notify(
        0,
        startupApplyOk
            ? "STATUS=Creating session event socket"
            : "STATUS=Startup policy apply completed with errors; creating session event socket");
    const bool developmentSocket = custom_socket_requested(argc, argv);
    const std::string sessionEventSocketPath = developmentSocket
        ? (std::filesystem::path(socketPath).parent_path() /
           "fic-session-events.sock").string()
        : fic::ipc::path_defaults::SESSION_EVENT_SOCKET;
    fic::ipc::AdminSocketOptions eventSocketOptions;
    eventSocketOptions.socketPath = sessionEventSocketPath;
    eventSocketOptions.security = developmentSocket
        ? fic::ipc::AdminSocketSecurityProfile::Development
        : fic::ipc::AdminSocketSecurityProfile::ProductionSessionEvents;
    eventSocketOptions.backlog = 32;
    eventSocketOptions.label = "FIC session event socket";
    const fic::ipc::AdminSocketResult eventSocketResult =
        fic::ipc::create_admin_server_socket(eventSocketOptions);
    if (eventSocketResult.fileDescriptor < 0) {
        std::cerr << eventSocketResult.error << std::endl;
        ::close(serverFd);
        ::unlink(socketPath.c_str());
        return 1;
    }
    const int sessionEventFd = eventSocketResult.fileDescriptor;
    SystemGraphicalSessionInventory runtimeInventory(executables);
    SessionEventServer sessionEvents(
        sessionEventFd,
        [&](uid_t uid, const std::string& sessionId,
            ClassifiedGraphicalSession& session, std::string& error) {
            return validate_session_ready(
                uid, sessionId, session, error);
        },
        [&](const ClassifiedGraphicalSession& session) {
            if (!policyRegistry.operational() ||
                fic::core::readPackageState().state != fic::core::PackageState::Installed) return;
            reconcile_session_ready(
                policyRegistry, desktopGlobalConfig, runtimeInventory, session);
        });

    bool accessReady = false;
    if (!uninstallMode) {
        const auto accessReadiness = recomputeAccessReadiness(policyRegistry, platform, executables);
        accessReady = accessReadiness.ready;
        if (!accessReady) std::cerr << accessReadiness.diagnostic << std::endl;
    }
    startupLifecycle().lifecycleCompleted = true;
    (void)::sd_notify(
        0,
        uninstallMode ? "READY=1\nSTATUS=UNINSTALLING; policy mutations disabled"
        : !accessReady
            ? "READY=1\nSTATUS=Running in degraded incident response mode"
        : startupApplyOk
            ? "READY=1\nSTATUS=Running"
            : "READY=1\nSTATUS=Running; startup policy apply completed with errors");

    std::cout << "fic daemon started, socket=" << socketPath
              << ", interval=" << periodicSettings.intervalSeconds << "s"
              << ", periodic-min-pause=" << periodicSettings.minPauseSeconds << "s"
              << ", target-platform=" << platform.id << std::endl;

    fic::daemon::PeriodicApplySchedule periodicSchedule(
        std::chrono::steady_clock::now(),
        std::chrono::seconds(periodicSettings.intervalSeconds),
        std::chrono::seconds(periodicSettings.minPauseSeconds));
    bool periodicRegistryReloadFailed = false;
    auto nextSshCheck = std::chrono::steady_clock::now() + std::chrono::seconds(30);

    while (!g_stop) {
#ifdef FIC_MFA_V2_BACKEND
        if (mfaAdministration) mfaAdministration->reap();
#endif
        std::string transportError;
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
        if (polkitRuntime && !polkitRuntime->poll(transportError)) {
            std::cerr << transportError << std::endl;
            polkitRuntime.reset();
        }
#endif
        if (!transport.pollOnce(100,
                [&](int clientFd, const std::string& requestText) {
                    const std::string response = handle_client_packet(
                        clientFd, requestText,
                        policyRegistry, desktopGlobalConfig, platform,
                        executables, logRecordsReader, daemonInstance
#ifdef FIC_MFA_V2_BACKEND
                        , mfaAdministration ? &*mfaAdministration : nullptr
#endif
                        );
                    return response;
                },
                transportError)) {
            std::cerr << transportError << std::endl;
            break;
        }
        if (!sessionEvents.pollOnce(0, transportError)) {
            std::cerr << transportError << std::endl;
            break;
        }
        sessionEvents.processOne();

        auto now = std::chrono::steady_clock::now();
        const bool mayMutate = policyRegistry.operational() &&
            fic::core::readPackageState().state == fic::core::PackageState::Installed;
        if (mayMutate && periodicSchedule.due(now)) {
            bool mayApply = true;
            const auto periodicMode =
                fic::incident::IncidentResponseModeResolver::production();
            if (periodicMode.mode ==
                    fic::incident::IncidentResponseMode::Active &&
                (!periodicMode.proven || lastReconciledResponseMode() !=
                     fic::incident::IncidentResponseMode::Active ||
                 daemonReadiness().state() !=
                     fic::incident::DaemonReadinessState::Ready)) {
                daemonReadiness().set(fic::incident::DaemonReadinessState::Applying);
                std::string blockError;
                if (!incidentSshGuard().block(platform.ssh, executables,
                                              blockError)) {
                    mayApply = false;
                    daemonReadiness().set(
                        fic::incident::DaemonReadinessState::Degraded);
                    std::cerr << "ACTIVE periodic SSH preflight block failed: "
                              << blockError << std::endl;
                }
            }
            if (mayApply) {
                periodicSchedule.attempted(std::chrono::steady_clock::now());
                run_daemon_apply_all_pass(
                    policyRegistry, desktopGlobalConfig, platform, executables,
                    "periodic", &periodicRegistryReloadFailed);
            } else {
                // Refused preflight retains the original attempt-based delay;
                // it must not invent a completed policy pass.
                periodicSchedule.attempted(now);
            }
            if (!periodicRegistryReloadFailed)
                recomputeAccessReadiness(policyRegistry, platform, executables);
            else
                daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
            if (mayApply)
                periodicSchedule.finished(std::chrono::steady_clock::now());
        }
        if (mayMutate && now >= nextSshCheck) {
            if (!periodicRegistryReloadFailed && !registryRebuildFailedThisRequest()) {
                // Network drift must still be re-proven when SSH prerequisites
                // fail. Registry failure, however, must suppress dependent apply.
                if (!incidentController().reconcile().ok)
                    daemonReadiness().set(fic::incident::DaemonReadinessState::Degraded);
                recomputeAccessReadiness(policyRegistry, platform, executables);
            }
            nextSshCheck = now + std::chrono::seconds(30);
        }
    }

    daemonReadiness().set(fic::incident::DaemonReadinessState::Stopping);
    (void)::sd_notify(0, "STOPPING=1\nSTATUS=Stopping");
    ::close(serverFd);
    ::unlink(socketPath.c_str());
    ::close(sessionEventFd);
    ::unlink(sessionEventSocketPath.c_str());
    std::cout << "fic daemon stopped" << std::endl;
    return 0;
}
