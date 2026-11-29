#include "enforcement/DeviceEnforcerSysfs.h"
#include <fic/device-db/DeviceCategoryPolicy.h>
#include "DeviceControlDaemon.h"
#include "daemon/DeviceAudit.h"
#include "daemon/BlockFailureObligation.h"
#include "daemon/DeviceIncidentSender.h"
#include "daemon/DeviceRuleChange.h"
#include "daemon/PermanentDeviceIncident.h"
#include "daemon/PermanentDeviceRetry.h"
#include "daemon/ReconciliationOutcome.h"
#include "daemon/StaticProofWatch.h"
#include "device/EffectiveDevicePolicy.h"
#include "device/DeviceLifecycle.h"
#include "device/DevicePaths.h"
#include "device/DeviceTreeSnapshot.h"
#include "device/StaticInventoryProof.h"
#include "policy/DevicePolicyCompiler.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <map>
#include <memory>
#include <limits>
#include <optional>
#include <poll.h>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#include <nlohmann/json.hpp>

#include <systemd/sd-daemon.h>

#include <fic/core/logging/Logger.h>
#include <fic/core/logging/SecurityAudit.h>
#include <fic/core/process/ProcessExecutor.h>
#include <fic/core/runtime/SystemBootInfo.h>
#include <fic/device-db/DB.h>
#include <fic/ipc/FicAdminSocket.h>
#include <fic/ipc/FicIpcClient.h>

#include "collectors/BlockInfoCollector.h"
#include "collectors/PCIInfoCollector.h"
#include "collectors/UDEVInfoCollector.h"
#include "collectors/USBInfoCollector.h"

using json = nlohmann::json;

namespace fic::device_control {
namespace {

std::atomic_bool g_stop{false};

// Bounded retry state for the permanent-device incident delivery. It is
// intentionally IN-MEMORY: a device daemon restart re-runs the startup
// reconciliation, which re-derives the violations from the authoritative
// database and re-reports them, so no persistent incident queue is needed.
// The interval is bounded and there is no busy-loop: a failed delivery only
// schedules a recheck, and the recheck re-derives the violations from the
// database instead of replaying a fixed payload.
// The retry obligation and its transition authority live in
// daemon/PermanentDeviceRetry.h: updatePermanentIncidentRetry is the SAME
// production function the tests exercise. Only the throttling timestamps are
// local to the daemon loop. A failed reconciliation pass is retried with the
// same bounded interval, so a persistent failure cannot become a busy loop.
std::chrono::steady_clock::time_point g_nextPermanentIncidentRetry{};
std::chrono::steady_clock::time_point g_nextReconciliationAttempt{};

// The static-inventory watch: which publication was fully processed, plus the
// bounded retry timestamps. A collector that finishes after the daemon started
// is picked up without a new subsystem and without waiting for a udev event.
StaticProofWatch g_staticProofWatch;
std::chrono::steady_clock::time_point g_nextStaticProofCheck{};
std::chrono::steady_clock::time_point g_nextStaticProofRetry{};
std::chrono::steady_clock::time_point g_nextStaticIncidentRetry{};
std::chrono::steady_clock::time_point g_nextBlockFailureRetry{};

using PeerCredentials = fic::core::security_audit::PeerCredentials;

// PermanentViolation is shared with the incident sender: see
// daemon/PermanentDeviceIncident.h.
struct DeviceEventEnvelope {
    std::string action;
    std::string devpath;
    std::string subsystem;
    std::map<std::string, std::string> env;
    bool enforcementExpected = true;
};

inline constexpr std::size_t MAX_DEVICE_EVENT_BYTES = 64U * 1024U;
inline constexpr std::size_t MAX_DEVICE_EVENT_QUEUE = 256U;
inline constexpr const char* DEVICE_EVENT_SOCKET_BASENAME = "fic-device-events.sock";
inline constexpr const char* DEVICE_RECONCILE_MARKER_BASENAME = "fic-device-reconcile.required";

void handle_signal(int) {
    g_stop = true;
}

bool log_device(const std::string& message, logLevel level) {
    if (message.empty()) {
        return true;
    }
    return Logger::log(message, level, "devices");
}

std::string current_boot_id() {
    return SystemBootInfo::get_boot_id();
}

bool is_connected(const DeviceInfo& device, const std::string& bootId) {
    return !bootId.empty() && device.boot_id == bootId;
}

bool is_static_container(const DeviceInfo& device) {
    return device.boot_id == "-1";
}

bool should_include_child_in_tree(const DeviceInfo& device,
                                  const std::string& bootId,
                                  bool includeDisconnected) {
    return includeDisconnected || is_static_container(device) || is_connected(device, bootId);
}

bool is_valid_control_level(const std::string& level) {
    return level == "blocked" || level == "allowed" || level == "permanent" || level == "ignored";
}

bool is_valid_children_control(const std::string& level) {
    return level == "allow" || level == "deny" || level == "inherit";
}

PeerCredentials peer_credentials(int fd) {
    PeerCredentials peer;
#ifdef SO_PEERCRED
    struct ucred credentials {};
    socklen_t credentialsLength = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &credentialsLength) == 0) {
        peer.available = true;
        peer.uid = static_cast<std::int64_t>(credentials.uid);
        peer.gid = static_cast<std::int64_t>(credentials.gid);
        peer.pid = static_cast<std::int64_t>(credentials.pid);
    } else {
        peer.error = std::strerror(errno);
    }
#else
    peer.error = "SO_PEERCRED is unavailable";
#endif
    return peer;
}

void write_device_audit_log(const json& event) {
    try {
        const std::string bootId = current_boot_id();
        const std::filesystem::path auditDir = DeviceRuntimePaths::get().logDir /
            (bootId.empty() ? "unknown_boot" : bootId) /
            "audit";
        std::filesystem::create_directories(auditDir);

        const std::filesystem::path auditFile = auditDir / ("device_audit_" + std::to_string(getpid()) + ".txt");
        std::string error;
        if (!fic::core::security_audit::appendJsonLine(auditFile, event, error)) {
            std::cerr << error << std::endl;
        }
    } catch (const std::exception& e) {
        std::cerr << "device audit logging error: " << e.what() << std::endl;
    }
}

void audit_device_request(const PeerCredentials& peer, const json& request, const json& response) {
    const std::string command = device_audit_command(request);
    if (!is_mutating_device_command(command)) {
        return;
    }
    write_device_audit_log(make_device_ipc_audit_event(peer, request, response));
}

std::optional<std::string> find_udevadm();

bool enforce_connected_category_denials(DB& db, std::string& error);

// The failed-dynamic-block detector (defined with the other incident paths).
// Declared here because both the sysfs enforcement pass and the udev event
// pipeline report the same established fact.
json report_block_failed_violations(
    DB& db, const std::vector<PermanentViolation>& violations);

bool regenerate_device_policy(DB& db, const std::string& reason, std::string& error) {
    log_device("device policy compilation started: " + reason, logLevel::INFO);
    DevicePolicyCompiler compiler({
        std::string(FIC_PRIVATE_BINDIR) + "/fic-dick"
    });
    const DevicePolicyCompilation compilation = compiler.compile(db);
    if (!compilation.ok) {
        error = compilation.error;
        log_device("device policy compilation failed: " + error, logLevel::ERROR);
        return false;
    }
    log_device("device policy compilation succeeded", logLevel::INFO);

    const std::optional<std::string> udevadm = find_udevadm();
    if (!udevadm.has_value()) {
        error = "udevadm not found";
        log_device("device policy activation failed: " + error, logLevel::ERROR);
        return false;
    }
    DevicePolicyActivator activator({
        std::filesystem::path(FIC_UDEV_RULES_DIR) / "99-fic-devices.rules",
        udevadm.value()
    });
    if (!activator.activate(compilation.rules, error)) {
        log_device("device policy activation failed: " + error, logLevel::ERROR);
        return false;
    }
    log_device("device policy activation and udev reload succeeded", logLevel::INFO);

    if (!enforce_connected_category_denials(db, error)) {
        if (!db.setActivePolicyRevision(-1)) error += "; cannot persist unconfirmed active revision";
        log_device("current category DENY enforcement unconfirmed: " + error, logLevel::ERROR);
        return false;
    }

    const std::int64_t desiredRevision = db.getDesiredPolicyRevision();
    if (desiredRevision < 0 || (db.getActivePolicyRevision() != desiredRevision &&
        !db.setActivePolicyRevision(desiredRevision))) {
        error = "active udev rules were published but active policy revision could not be recorded";
        log_device(error, logLevel::ERROR);
        return false;
    }
    return true;
}

json policy_activation_error(DB& db, const std::string& operation, const std::string& error) {
    return json{
        {"ok", false},
        {"message", operation + " was saved as desired policy, but udev policy activation failed: " + error},
        {"desired_policy_revision", db.getDesiredPolicyRevision()},
        {"active_policy_revision", db.getActivePolicyRevision()}
    };
}

std::string attribute_value(const std::map<std::string, std::string>& attributes,
                            const std::string& name) {
    auto it = attributes.find(name);
    return it == attributes.end() ? "" : it->second;
}


std::optional<std::filesystem::path> find_parent_sysfs_file(const std::string& devpath,
                                                            const std::string& filename) {
    if (devpath.empty() || devpath[0] != '/') {
        return std::nullopt;
    }

    std::filesystem::path current = std::filesystem::path("/sys") / devpath.substr(1);
    while (!current.empty() && current != "/sys" && current != "/") {
        std::filesystem::path candidate = current / filename;
        if (std::filesystem::exists(candidate)) {
            return candidate;
        }
        current = current.parent_path();
    }

    return std::nullopt;
}

bool deny_enforcement_observed(const DeviceInfo& device, std::string& details) {
    const std::filesystem::path sysDevice =
        std::filesystem::path("/sys") / device.devpath.substr(1);
    std::error_code error;
    if (!std::filesystem::exists(sysDevice, error) && !error) {
        details = "device sysfs path is absent after udev enforcement";
        return true;
    }
    if (device.subsystem == "usb" || device.subsystem == "usbmisc") {
        const auto authorized = find_parent_sysfs_file(device.devpath, "authorized");
        if (!authorized.has_value()) {
            details = "USB authorized state is unavailable after udev enforcement";
            return false;
        }
        std::ifstream input(authorized.value());
        std::string value;
        input >> value;
        if (value == "0") {
            details = "USB authorized=0 observed after udev enforcement";
            return true;
        }
        details = "USB remains authorized after generated deny rule";
        return false;
    }
    details = "device sysfs path still exists after generated deny rule";
    return false;
}

std::vector<DeviceEventEnvelope> parse_udevadm_export_db(const std::string& text);
std::unique_ptr<UDEVInfoCollector> create_collector_for_subsystem(const std::string& subsystem);

// Enumerate actual current udev state before bounded enforcement. Stale DB
// paths are never sufficient to authorize a write to a replacement device.
bool enforce_connected_category_denials(DB& db, std::string& error) {
    const auto inventory = db.getAllDevicesChecked();
    if (!inventory.ok) { error = inventory.error; return false; }
    const auto udevadm = find_udevadm();
    if (!udevadm) { error = "udevadm unavailable for current-device proof"; return false; }
    ProcessOptions options;
    options.timeout = std::chrono::milliseconds(10000);
    options.maxOutputBytes = 16 * 1024 * 1024;
    const auto exported = ProcessExecutor::execute(*udevadm, {"info", "--export-db"}, options);
    if (!exported.success()) { error = "current udev inventory unavailable: " + exported.standardError; return false; }
    const auto state = db.getDeviceCategoryPolicyState();
    for (const auto& event : parse_udevadm_export_db(exported.standardOutput)) {
        auto collector = create_collector_for_subsystem(event.subsystem);
        collector->set_udev_env(event.env);
        collector->collect_udev_params();
        const auto attributes = collector->collect_all_udev_attributes();
        DeviceInfo live = db.getDeviceByDevpathSubsystemAndBootId(event.devpath, event.subsystem, current_boot_id());
        live.subsystem = event.subsystem;
        live.devpath = event.devpath;
        live.device_hash = collector->create_hash();
        if (live.id <= 0) live.control_explicit = false;
        const bool mustDeny = categoryDenial(state, live, attributes, false).has_value() &&
                              effective_device_policy(db, live, std::nullopt, attributes).level == "blocked";
        if (!mustDeny) continue;
        if (live.devpath.rfind("/devices/", 0) != 0) {
            error = "category DENY has unsafe device path"; return false;
        }
        std::string details;
        if (deny_enforcement_observed(live, details)) continue;
        if (!internal::enforceDenyThroughSysfs(live.subsystem, live.devpath, {}, details) ||
            !deny_enforcement_observed(live, details)) {
            error = live.devpath + ": " + details;
            // A forbidden CONNECTED device that the existing backend could not
            // restrict is an ESTABLISHED violation of the configured category
            // policy: report the fact before failing the pass. A device-local
            // record failure must never suppress it.
            //
            // The category policy is evaluated against LIVE udev state, so the
            // device may legitimately have no database record yet (the daemon
            // can enforce before the startup reconciliation finished). The
            // event therefore carries the real occurrence id when it is known
            // and always the managed DEVPATH of the live device; a synthetic id
            // is never invented.
            log_device("category DENY enforcement failed for " + live.devpath +
                           ": " + details,
                       logLevel::ERROR);
            const int knownId = live.id > 0 ? live.id : 0;
            (void)report_block_failed_violations(
                db, {PermanentViolation{knownId, knownId, live.devpath,
                                        "dc:category"}});
            return false;
        }
    }
    return true;
}

// Reports the established device violation to the main fic daemon.
//
// The delivery mechanics (bounded request, strict acknowledgement validation)
// live in daemon/DeviceIncidentSender.*, so every violation kind shares ONE
// implementation. The incident kind selects the command and therefore the
// policy the main daemon resolves.
DeviceIncidentDelivery call_fic_device_incident(
    fic::ipc::DeviceIncidentKind kind,
    const std::vector<PermanentViolation>& violations) {
    return deliver_device_incident(kind, violations);
}

void add_event(DB& db,
               int deviceId,
               const std::string& type,
               const std::string& result,
               const std::string& details) {
    if (deviceId <= 0) {
        // A device event references a device row. A fact established for a live
        // device that has no database record yet is delivered by its DEVPATH,
        // and a synthetic device id is never invented just to journal it.
        log_device("device event not journalled: the fact is not tied to a "
                   "device record",
                   logLevel::DEBUG);
        return;
    }
    db.addDeviceEvent(DeviceEvent{0, deviceId, type, result, details, ""});
}

bool identity_connected(DB& db, const DeviceInfo& device, const std::string& bootId) {
    if (device.id <= 0 || bootId.empty()) {
        return false;
    }

    if (is_static_container(device)) {
        return true;
    }

    for (const DeviceInfo& occurrence : db.getDevicesByHashAndSubsystem(device.device_hash, device.subsystem)) {
        if (is_connected(occurrence, bootId)) {
            return true;
        }
    }

    return false;
}

json device_to_json(DB& db, const DeviceInfo& device) {
    const EffectivePolicy policy = effective_device_policy(db, device);
    const std::string bootId = current_boot_id();
    return json{
        {"id", device.id},
        {"device_hash", device.device_hash},
        {"devpath", device.devpath},
        {"subsystem", device.subsystem},
        {"device_type", device.device_type},
        {"parent_id", device.parent_id},
        {"control_level", device.control_level},
        {"control_explicit", device.control_explicit},
        {"ignore_hierarchy", device.ignore_hierarchy},
        {"children_control", device.children_control},
        {"effective_control_level", policy.level},
        {"effective_source", policy.source},
        {"effective_source_device_id", policy.sourceDeviceId},
        {"effective_reason", policy.reason},
        {"connected", is_connected(device, bootId)},
        {"boot_id", device.boot_id},
        {"created_at", device.created_at},
        {"last_event_at", device.last_event_at},
        {"notes", device.notes}
    };
}

json event_to_json(const DeviceEvent& event) {
    return json{
        {"id", event.id},
        {"device_id", event.device_id},
        {"event_type", event.event_type},
        {"event_result", event.event_result},
        {"event_details", event.event_details},
        {"created_at", event.created_at}
    };
}

json connected_devices_to_json(const std::vector<DeviceInfo>& devices) {
    json result = json::array();
    for (const DeviceInfo& device : devices) {
        result.push_back({
            {"device_id", device.id},
            {"devpath", device.devpath},
            {"subsystem", device.subsystem},
            {"device_type", device.device_type}
        });
    }
    return result;
}

// Rejection of an individual rule change that would restrict CONNECTED dynamic
// devices. Nothing is persisted: the administrator must detach the devices
// first (the same contract the GUI and CLI surface).
json rule_change_blocked_response(DB& db,
                                  const DeviceRuleChangeAssessment& assessment) {
    return json{
        {"ok", false},
        {"message",
         "connected devices must be disconnected before they can be blocked; "
         "the rule change was not applied"},
        {"blocking_connected_devices",
         connected_devices_to_json(assessment.connected_dynamic_blockers)},
        {"desired_policy_revision", db.getDesiredPolicyRevision()},
        {"active_policy_revision", db.getActivePolicyRevision()}
    };
}

bool permanent_satisfied(DB& db, const DeviceInfo& device, const EffectivePolicy& policy) {
    const std::string bootId = current_boot_id();
    if (bootId.empty()) {
        return false;
    }

    DeviceInfo source = policy.sourceDeviceId > 0 ? db.getDeviceById(policy.sourceDeviceId) : device;
    if (source.id == -1) {
        source = device;
    }

    return identity_connected(db, source, bootId);
}

// Collects the permanent-device violations. Returns ok=false when the full
// inventory read itself FAILED: then the violation list is meaningless and a
// caller must never treat the result as "no violations". For a partial
// (candidate-limited) check ok is always true, because the full inventory is
// not read.
struct PermanentViolationScan {
    bool ok = true;
    std::string error;
    // False when at least one static subsystem could not be proven for the
    // current boot, so its obligations were skipped. Such a pass examined
    // every PROVABLE obligation only and must never discharge a global retry
    // obligation.
    bool staticInventoryProven = true;
    std::vector<PermanentViolation> violations;
};

// The per-boot static inventory proof, as observed by the device daemon. An
// absent, unsafe, malformed or foreign-boot proof leaves every static
// subsystem unproven; the diagnostic explains why.
std::optional<StaticInventoryProof> current_static_inventory_proof(
    std::string& diagnostic) {
    std::string error;
    const std::optional<StaticInventoryProof> proof =
        read_static_inventory_proof(error);
    if (!proof.has_value()) {
        diagnostic = error;
        return std::nullopt;
    }
    return proof;
}

bool static_subsystem_proven(
    const std::optional<StaticInventoryProof>& proof,
    const std::string& subsystem,
    const std::string& bootId) {
    return proof.has_value() && proof->proven(subsystem, bootId);
}

PermanentViolationScan collect_missing_permanent_devices_checked(
    DB& db,
    const std::optional<std::vector<int>>& candidateIds = std::nullopt) {
    PermanentViolationScan scan;
    std::vector<DeviceInfo> candidates;
    if (candidateIds.has_value()) {
        for (int deviceId : candidateIds.value()) {
            DeviceInfo device = db.getDeviceById(deviceId);
            if (device.id != -1) {
                candidates.push_back(device);
            }
        }
    } else {
        // The FULL check must be based on a PROVEN complete inventory read: a
        // failed or partial SQLite read can never be presented as
        // "all permanent obligations were examined".
        DB::DeviceListResult inventory = db.getAllDevicesChecked();
        if (!inventory.ok) {
            scan.ok = false;
            scan.error = inventory.error;
            return scan;
        }
        candidates = std::move(inventory.devices);
    }

    std::set<std::string> seenObligations;
    const std::string bootId = current_boot_id();
    // Static hardware presence/absence is only meaningful when this boot's
    // static inventory is PROVEN. A placeholder record or a not-yet-finished
    // collector must never produce a "permanent device is missing" incident.
    std::string proofDiagnostic;
    const std::optional<StaticInventoryProof> staticProof =
        current_static_inventory_proof(proofDiagnostic);
    for (const DeviceInfo& device : candidates) {
        if (is_static_hardware_subsystem(device.subsystem) &&
            !static_subsystem_proven(staticProof, device.subsystem, bootId)) {
            scan.staticInventoryProven = false;
            continue;
        }
        const EffectivePolicy policy = effective_device_policy(db, device);
        if (policy.level != "permanent") {
            continue;
        }
        if (permanent_satisfied(db, device, policy)) {
            continue;
        }

        DeviceInfo source = policy.sourceDeviceId > 0 ? db.getDeviceById(policy.sourceDeviceId) : device;
        if (source.id == -1) {
            source = device;
        }

        const std::string obligationKey = source.device_hash + "\n" + source.subsystem;
        if (!seenObligations.insert(obligationKey).second) {
            continue;
        }

        scan.violations.push_back(
            PermanentViolation{device.id, source.id, device.devpath, policy.source});
    }

    return scan;
}

std::vector<PermanentViolation> collect_missing_permanent_devices(DB& db,
                                                                  const std::optional<std::vector<int>>& candidateIds = std::nullopt) {
    const PermanentViolationScan scan =
        collect_missing_permanent_devices_checked(db, candidateIds);
    // The unchecked wrapper keeps the pre-existing contract for callers that
    // have no retry state to protect; the security-critical path uses the
    // checked variant.
    return scan.violations;
}

// ---- Forbidden static hardware -------------------------------------------
//
// Static hardware (cpu/board/memory) is never deactivated by the device
// daemon: a blocked PRESENT device is reported to the main daemon, which owns
// the incident reaction. Detection is gated on the per-boot inventory proof,
// so an unfinished or unproven collection never produces an incident.
struct StaticViolationScan {
    bool ok = true;
    std::string error;
    // True only when cpu, board and memory are all proven for this boot.
    bool inventoryProven = false;
    std::vector<PermanentViolation> violations;
};

StaticViolationScan collect_blocked_static_devices_checked(
    DB& db, const std::string& bootId) {
    StaticViolationScan scan;
    if (bootId.empty()) {
        scan.ok = false;
        scan.error = "current boot_id is unavailable";
        return scan;
    }
    DB::DeviceListResult inventory = db.getAllDevicesChecked();
    if (!inventory.ok) {
        scan.ok = false;
        scan.error = inventory.error;
        return scan;
    }
    std::string proofDiagnostic;
    const std::optional<StaticInventoryProof> proof =
        current_static_inventory_proof(proofDiagnostic);
    scan.inventoryProven = true;
    for (const char* subsystem : {"cpu", "board", "memory"}) {
        if (!static_subsystem_proven(proof, subsystem, bootId)) {
            scan.inventoryProven = false;
        }
    }
    for (const DeviceInfo& device : inventory.devices) {
        if (!is_static_hardware_subsystem(device.subsystem)) {
            continue;
        }
        // Presence must be proven for THIS boot.
        if (device.boot_id != bootId) {
            continue;
        }
        if (!static_subsystem_proven(proof, device.subsystem, bootId)) {
            continue;
        }
        const EffectivePolicy policy = effective_device_policy(db, device);
        if (policy.level != "blocked") {
            continue;
        }
        scan.violations.push_back(
            PermanentViolation{device.id, device.id, device.devpath, policy.source});
    }
    return scan;
}

json check_static_device_violations(DB& db);
json missing_permanent_to_json(const std::vector<PermanentViolation>& violations);

// Reports every forbidden static device a pass could prove.
//
// There is deliberately NO per-device "already reported" cache: the Incident
// Controller is monotonic and deduplicates the escalation, exactly like the
// permanent-device path. A cache would suppress a legitimate NEW violation
// after the device was allowed and blocked again, and a partial set produced by
// a single rule change proves nothing about the rest of the inventory.
json deliver_static_present_violations(
    DB& db,
    const std::vector<PermanentViolation>& violations,
    bool fullCheck) {
    if (violations.empty()) {
        updateDeviceIncidentRetry(DeviceIncidentRetryKind::StaticPresent,
                                  /*scanOk=*/true, fullCheck,
                                  /*violationsEmpty=*/true,
                                  /*delivered=*/true);
        return json{
            {"ok", true},
            {"message", "no forbidden static device is present"},
            {"static_blocked", json::array()},
            {"static_incident_delivered", true},
            {"retry_required",
             deviceIncidentRetryRequired(DeviceIncidentRetryKind::StaticPresent)}
        };
    }

    const DeviceIncidentDelivery delivery = call_fic_device_incident(
        fic::ipc::DeviceIncidentKind::StaticDevicePresent, violations);
    const bool success = delivery.delivered;
    updateDeviceIncidentRetry(DeviceIncidentRetryKind::StaticPresent,
                              /*scanOk=*/true, fullCheck,
                              /*violationsEmpty=*/false, /*delivered=*/success);

    for (const PermanentViolation& violation : violations) {
        add_event(db,
                  violation.deviceId,
                  "incident",
                  success ? "success" : "error",
                  std::string("forbidden static device is present; ") +
                      fic::ipc::deviceIncidentCommand(
                          fic::ipc::DeviceIncidentKind::StaticDevicePresent) +
                      ": " + (success ? "delivered" : "delivery failed") +
                      "; mode=" + delivery.mode +
                      "; requested=" + delivery.requestedSeverity +
                      "; effective=" + delivery.effectiveSeverity +
                      "; escalated=" + (delivery.escalated ? "true" : "false") +
                      "; runtime=" + delivery.runtime +
                      "; detail=" + delivery.message);
    }

    return json{
        {"ok", success},
        {"message", success
            ? "forbidden static device present; incident reported"
            : "forbidden static device present; incident delivery failed"},
        {"static_blocked", missing_permanent_to_json(violations)},
        {"static_incident_delivered", success},
        {"incident_mode", delivery.mode},
        {"incident_requested_severity", delivery.requestedSeverity},
        {"incident_effective_severity", delivery.effectiveSeverity},
        {"incident_escalated", delivery.escalated},
        {"incident_ignored", delivery.ignored},
        {"retry_required",
         deviceIncidentRetryRequired(DeviceIncidentRetryKind::StaticPresent)}
    };
}

json check_static_device_violations(DB& db) {
    const std::string bootId = current_boot_id();
    const StaticViolationScan scan =
        collect_blocked_static_devices_checked(db, bootId);
    if (!scan.ok) {
        // The pass did NOT run: the caller must be able to see that without
        // inferring it from the absence of a violation list.
        json response = fic::ipc::make_error_response(
            "static device inventory is unproven: " + scan.error);
        response["scan_completed"] = false;
        return response;
    }
    json response = deliver_static_present_violations(
        db, scan.violations, /*fullCheck=*/scan.inventoryProven);
    // The pass completed whether or not it found a violation, and whether or not
    // the detected violation could be delivered: a delivery failure keeps its own
    // incident retry obligation.
    response["scan_completed"] = true;
    response["static_inventory_proven"] = scan.inventoryProven;
    return response;
}

// ---- Failed dynamic block ------------------------------------------------
//
// A forbidden dynamic device that the existing udev/sysfs enforcement could not
// restrict is an established violation of the configured policy. The device
// daemon reports the FACT only; the main daemon chooses the severity and owns
// the IncidentController.
//
// The fact can NOT be re-derived from the inventory: reconciliation never
// re-attempts enforcement, so it must not report a failure it never observed.
// The obligations therefore live in memory (daemon/BlockFailureObligation.h)
// and are retried with the same bounded interval as the other detector events.
// After a daemon restart the device's next add/change event re-establishes the
// fact.
BlockFailureObligation g_blockFailureObligations;

bool blockFailureIncidentPending() {
    return !g_blockFailureObligations.empty();
}

json report_block_failed_violations(
    DB& db, const std::vector<PermanentViolation>& violations) {
    if (violations.empty()) {
        return json{{"ok", true}, {"message", "no failed block to report"}};
    }
    // MERGE before the attempt: a crash between the attempt and the record must
    // not lose an established fact, and a new violation must never replace an
    // obligation that is still undelivered.
    g_blockFailureObligations.remember(violations);
    const std::vector<PermanentViolation> attempted =
        g_blockFailureObligations.snapshot();
    const DeviceIncidentDelivery delivery = call_fic_device_incident(
        fic::ipc::DeviceIncidentKind::DeviceBlockFailed, attempted);
    const bool success = delivery.delivered;
    if (success) {
        // Close exactly the obligations carried by the acknowledged event.
        g_blockFailureObligations.acknowledge(attempted);
    }
    for (const PermanentViolation& violation : attempted) {
        add_event(db,
                  violation.deviceId,
                  "incident",
                  success ? "success" : "error",
                  std::string("block enforcement failed; ") +
                      fic::ipc::deviceIncidentCommand(
                          fic::ipc::DeviceIncidentKind::DeviceBlockFailed) +
                      ": " + (success ? "delivered" : "delivery failed") +
                      "; pending=" +
                      std::to_string(g_blockFailureObligations.size()) +
                      "; mode=" + delivery.mode +
                      "; requested=" + delivery.requestedSeverity +
                      "; effective=" + delivery.effectiveSeverity +
                      "; escalated=" + (delivery.escalated ? "true" : "false") +
                      "; runtime=" + delivery.runtime +
                      "; detail=" + delivery.message);
    }
    return json{
        {"ok", success},
        {"message", success
            ? "failed block incident reported"
            : "failed block incident delivery failed"},
        {"incident_delivered", success},
        {"incident_mode", delivery.mode},
        {"incident_requested_severity", delivery.requestedSeverity},
        {"incident_effective_severity", delivery.effectiveSeverity},
        {"incident_escalated", delivery.escalated},
        {"incident_ignored", delivery.ignored},
        {"pending_incidents", g_blockFailureObligations.size()},
        {"retry_required", blockFailureIncidentPending()}
    };
}

json retry_block_failed_violations(DB& db) {
    if (g_blockFailureObligations.empty()) {
        return json{{"ok", true}, {"message", "no pending failed block incident"}};
    }
    // Re-deliver the WHOLE pending set: the aggregated event carries the fact
    // for every still-unacknowledged occurrence.
    return report_block_failed_violations(db, g_blockFailureObligations.snapshot());
}

// After a rule change was persisted: report a PRESENT static device that the
// rule just made effectively blocked. The device daemon only reports the FACT;
// the main daemon chooses the severity and owns the IncidentController. The
// persistent rule is never rolled back because of a failed incident delivery.
json attach_static_rule_change_incident(
    DB& db, json response, const DeviceRuleChangeAssessment& assessment) {
    if (assessment.connected_static_blockers.empty()) {
        return response;
    }
    std::string proofDiagnostic;
    const std::optional<StaticInventoryProof> proof =
        current_static_inventory_proof(proofDiagnostic);
    const std::string bootId = current_boot_id();
    std::vector<PermanentViolation> violations;
    for (const DeviceInfo& device : assessment.connected_static_blockers) {
        if (!static_subsystem_proven(proof, device.subsystem, bootId)) {
            continue;
        }
        violations.push_back(PermanentViolation{
            device.id, device.id, device.devpath, "rule-change"});
    }
    if (violations.empty()) {
        response["static_device_incident"] = json{
            {"ok", true},
            {"reported", false},
            {"reason", "the static inventory of the affected hardware is "
                       "unproven; no incident is derived from it"}};
        return response;
    }
    response["static_device_incident"] =
        deliver_static_present_violations(db, violations, /*fullCheck=*/false);
    return response;
}

json missing_permanent_to_json(const std::vector<PermanentViolation>& violations) {
    json result = json::array();
    for (const PermanentViolation& violation : violations) {
        result.push_back({
            {"device_id", violation.deviceId},
            {"source_device_id", violation.sourceDeviceId},
            {"devpath", violation.devpath},
            {"source", violation.source}
        });
    }
    return result;
}

json check_permanent_devices(DB& db, const std::optional<std::vector<int>>& candidateIds = std::nullopt) {
    // A PARTIAL check only sees the affected subtree: proving THAT subset has
    // no violations proves nothing about the rest of the database, so it must
    // never clear the global retry obligation for an undelivered violation
    // elsewhere. Only a FULL check of every permanent obligation may do that,
    // and only after the full inventory read itself was PROVEN successful: a
    // failed SQLite read is an unproven inventory, never "no violations".
    const bool fullCheck = !candidateIds.has_value();
    const PermanentViolationScan scan =
        collect_missing_permanent_devices_checked(db, candidateIds);
    if (!scan.ok) {
        // The inventory is unproven: an existing retry obligation MUST
        // survive, and the diagnostic must not claim that all devices are
        // connected. The pass did NOT run, which the caller must be able to see
        // without guessing from the absence of a violation list.
        json response = fic::ipc::make_error_response(
            "permanent device inventory is unproven: " + scan.error);
        response["scan_completed"] = false;
        return response;
    }
    // A pass that had to skip a static subsystem is a PARTIAL pass: it cannot
    // prove that no static obligation is violated, so it must never clear the
    // global retry obligation.
    const bool provenFullCheck = fullCheck && scan.staticInventoryProven;
    const std::vector<PermanentViolation>& violations = scan.violations;

    if (violations.empty()) {
        if (fullCheck) {
            // A later successful FULL check clears the retry obligation: every
            // permanent obligation was re-derived from a PROVEN complete
            // inventory and none is violated any more, so nothing must be
            // re-reported.
            updatePermanentIncidentRetry(
                /*scanOk=*/true, /*fullCheck=*/provenFullCheck,
                /*violationsEmpty=*/true, /*delivered=*/false);
            return json{
                {"ok", true},
                {"message", provenFullCheck
                    ? "all permanent devices are connected"
                    : "all provable permanent devices are connected; static "
                      "inventory is unproven"},
                {"scan_completed", true},
                {"static_inventory_proven", scan.staticInventoryProven}
            };
        }
        // Partial empty: the global retry obligation, if any, stays untouched.
        // The pass itself completed, so a caller waiting for the pass to finish
        // must not retry it.
        json response = fic::ipc::make_ok_response(
            "affected permanent devices are connected");
        response["scan_completed"] = true;
        return response;
    }

    // ONE aggregated detector event per pass: the main daemon resolves the
    // severity once and the IncidentController deduplicates the escalation.
    const DeviceIncidentDelivery delivery = call_fic_device_incident(
        fic::ipc::DeviceIncidentKind::PermanentDeviceMissing, violations);
    const bool success = delivery.delivered;
    updatePermanentIncidentRetry(
        /*scanOk=*/true, /*fullCheck=*/provenFullCheck,
        /*violationsEmpty=*/false, /*delivered=*/success);

    // Device-local audit records the FACT of the violation and the delivery
    // result. It is independent of the incident response mode: even OFF must be
    // visible here, while incident audit/notifications stay owned by the main
    // daemon. The containment runtime is reported but is NOT the delivery
    // criterion.
    for (const PermanentViolation& violation : violations) {
        add_event(db,
                  violation.deviceId,
                  "incident",
                  success ? "success" : "error",
                  std::string("permanent device is missing; incident_device_missing: ") +
                      (success ? "delivered" : "delivery failed") +
                      "; mode=" + delivery.mode +
                      "; requested=" + delivery.requestedSeverity +
                      "; effective=" + delivery.effectiveSeverity +
                      "; escalated=" + (delivery.escalated ? "true" : "false") +
                      "; runtime=" + delivery.runtime +
                      "; detail=" + delivery.message);
    }

    return json{
        {"ok", success},
        {"message", success
            ? "missing permanent device; incident reported"
            : "missing permanent device; incident delivery failed"},
        {"scan_completed", true},
        {"missing", missing_permanent_to_json(violations)},
        {"incident_mode", delivery.mode},
        {"incident_requested_severity", delivery.requestedSeverity},
        {"incident_effective_severity", delivery.effectiveSeverity},
        {"incident_escalated", delivery.escalated},
        {"incident_ignored", delivery.ignored},
        {"retry_required", permanentIncidentRetryRequired()}
    };
}

std::unique_ptr<UDEVInfoCollector> create_collector_for_subsystem(const std::string& subsystem) {
    if (subsystem == "usb") {
        return std::make_unique<USBInfoCollector>();
    }
    if (subsystem == "block") {
        return std::make_unique<BlockInfoCollector>();
    }
    if (subsystem == "pci") {
        return std::make_unique<PCIInfoCollector>();
    }
    if (subsystem == "usbmisc") {
        return std::make_unique<UDEVInfoCollector>(
            std::vector<std::string>{"DEVNAME", "DEVPATH", "MAJOR", "MINOR"}
        );
    }
    return std::make_unique<UDEVInfoCollector>(
        std::vector<std::string>{"DEVPATH", "SUBSYSTEM", "DEVTYPE", "MODALIAS"}
    );
}

bool is_managed_subsystem(const std::string& subsystem) {
    return is_dynamic_hardware_subsystem(subsystem);
}

DeviceEventEnvelope envelope_from_request(const json& request) {
    DeviceEventEnvelope event;
    event.action = request.value("action", "");
    event.devpath = request.value("devpath", "");
    event.subsystem = request.value("subsystem", "");
    if (request.contains("env") && request["env"].is_object()) {
        for (auto it = request["env"].begin(); it != request["env"].end(); ++it) {
            if (it.value().is_string()) {
                event.env[it.key()] = it.value().get<std::string>();
            }
        }
    }
    return event;
}

json process_device_event(const DeviceEventEnvelope& event) {
    const std::string& action = event.action;
    const std::string& devpath = event.devpath;
    const std::string& subsystem = event.subsystem;

    if (action.empty() || devpath.empty() || subsystem.empty()) {
        return fic::ipc::make_error_response("action, devpath and subsystem are required");
    }
    if (!is_managed_subsystem(subsystem)) {
        return fic::ipc::make_ok_response("udev event ignored: unmanaged subsystem");
    }

    UDEVInfoCollector baseCollector;
    if (!baseCollector.check_devpath(devpath.c_str())) {
        return fic::ipc::make_ok_response("udev event ignored: non-physical devpath");
    }

    if (action == "add" || action == "change") {
        std::unique_ptr<UDEVInfoCollector> collector =
            create_collector_for_subsystem(subsystem);
        collector->set_udev_env(event.env);
        if (!collector->create_device_config(devpath, subsystem)) {
            return fic::ipc::make_error_response("failed to add/update device");
        }

        DB db(DeviceRuntimePaths::get().databaseOptions());
        db.initializeDatabase();
        DeviceInfo device = db.getDeviceByDevpathSubsystemAndBootId(devpath, subsystem, current_boot_id());
        if (device.id == -1) {
            device = db.getDeviceByDevpathAndSubsystem(devpath, subsystem);
        }
        if (device.id == -1) {
            return fic::ipc::make_error_response("device was updated but cannot be found in database");
        }

        const std::string generatedLevel = attribute_value(event.env, "FIC_EFFECTIVE_LEVEL");
        const std::string generatedSource = attribute_value(event.env, "FIC_POLICY_SOURCE");
        const std::string effectiveLevel = generatedLevel.empty() ? "ALLOW" : generatedLevel;
        const std::string effectiveSource = generatedSource.empty() ? "bootstrap-rule" : generatedSource;
        add_event(db, device.id, "connect", "success",
                  "generated_effective=" + effectiveLevel + "; source=" + effectiveSource);

        if (effectiveLevel == "DENY") {
            if (!event.enforcementExpected) {
                return json{
                    {"ok", true},
                    {"message", "device inventory reconciled with deny policy"},
                    {"device", device_to_json(db, device)}
                };
            }
            std::string enforcementDetails;
            const bool enforced = deny_enforcement_observed(device, enforcementDetails);
            DeviceLifecycle lifecycle(db);
            std::string lifecycleError;
            const bool recorded = lifecycle.recordDenyResult(
                device.id, enforced,
                enforcementDetails + "; source=" + effectiveSource,
                lifecycleError);
            json response = json{
                {"ok", enforced},
                {"message", enforced ? "device blocked by policy"
                                     : "device is blocked but enforcement failed"},
                {"device", device_to_json(db, device)},
                {"enforcement", enforcementDetails}
            };
            if (!recorded) {
                // A journaling failure is a DIFFERENT state: it is reported,
                // never confused with the enforcement result, and it never
                // suppresses the incident an actual failure establishes.
                response["log_recorded"] = false;
                response["log_error"] = lifecycleError;
                log_device("failed to record deny enforcement result for " +
                               devpath + ": " + lifecycleError,
                           logLevel::ERROR);
            } else {
                response["log_recorded"] = true;
            }
            if (!enforced) {
                response["incident"] = report_block_failed_violations(
                    db, {PermanentViolation{device.id, device.id, device.devpath,
                                            effectiveSource}});
            }
            return response;
        }

        add_event(db, device.id, "allow", "success",
                  "no deny enforcement requested; source=" + effectiveSource);

        return json{
            {"ok", true},
            {"message", "device accepted"},
            {"device", device_to_json(db, device)}
        };
    }

    if (action == "remove") {
        const std::string bootId = current_boot_id();
        if (bootId.empty()) {
            return fic::ipc::make_error_response(
                "failed to read current boot_id while removing device");
        }

        DB db(DeviceRuntimePaths::get().databaseOptions());
        if (!db.initializeDatabase()) {
            return fic::ipc::make_error_response(
                "failed to initialize device database while removing device");
        }
        DeviceLifecycle lifecycle(db);
        const DeviceRemovalResult removal =
            lifecycle.removeCurrentOccurrence(devpath, subsystem, bootId);

        if (!removal.ok) {
            return fic::ipc::make_error_response(
                "failed to mark device as removed: " + removal.error);
        }
        if (removal.alreadyRemoved) {
            log_device("duplicate/already removed udev event ignored for " +
                           subsystem + " " + devpath,
                       logLevel::DEBUG);
            return fic::ipc::make_ok_response("device was already removed");
        }
        if (!removal.affectedIds.empty()) {
            json permanentCheck =
                check_permanent_devices(db, removal.affectedIds);
            if (!permanentCheck.value("ok", true)) {
                permanentCheck["message"] = permanentCheck.value(
                    "message",
                    "permanent device disconnected; incident delivery failed");
                permanentCheck["device_id"] = removal.deviceId;
                return permanentCheck;
            }
        }

        return json{
            {"ok", true},
            {"message", "device removed"},
            {"device_id", removal.deviceId}
        };
    }

    return fic::ipc::make_error_response("unsupported udev action: " + action);
}

json handle_udev_event(const json& request) {
    return process_device_event(envelope_from_request(request));
}

json update_device_control(DB& db, const json& request) {
    const int deviceId = request.value("device_id", 0);
    const std::string controlLevel = request.value("control_level", "");
    if (deviceId <= 0 || !is_valid_control_level(controlLevel)) {
        return fic::ipc::make_error_response("valid device_id and control_level are required");
    }

    DeviceInfo device = db.getDeviceById(deviceId);
    if (device.id == -1) {
        return fic::ipc::make_error_response("device not found");
    }

    const bool ignoreHierarchy = request.value("ignore_hierarchy", device.ignore_hierarchy);
    const std::string bootId = current_boot_id();
    if (controlLevel == "permanent" && !identity_connected(db, device, bootId)) {
        return fic::ipc::make_error_response("cannot mark absent device as permanent");
    }

    ControlOverride override{
        deviceId, controlLevel, true, ignoreHierarchy, device.children_control
    };
    // Pre-flight: a rule that would restrict an already connected dynamic
    // device is rejected HERE, before any persistent change.
    const DeviceRuleChangeAssessment assessment =
        assess_device_rule_change(db, device, override, bootId);
    if (assessment.rejected()) {
        return rule_change_blocked_response(db, assessment);
    }

    if (!db.updateDeviceControl(
            deviceId, controlLevel, true, ignoreHierarchy, device.children_control)) {
        return fic::ipc::make_error_response("failed to update device control");
    }

    std::string activationError;
    if (!regenerate_device_policy(db, "device control update", activationError)) {
        // The persistent rule is saved: an activation failure is a DIFFERENT
        // state, and a static violation it creates must still be reported.
        return attach_static_rule_change_incident(
            db, policy_activation_error(db, "device control update", activationError), assessment);
    }

    DeviceInfo updated = db.getDeviceById(deviceId);
    json response = json{
        {"ok", true},
        {"message", "device control updated"},
        {"device", device_to_json(db, updated)},
        {"desired_policy_revision", db.getDesiredPolicyRevision()},
        {"active_policy_revision", db.getActivePolicyRevision()}
    };
    // The persistent rule is saved: report a present static device that it
    // just made effectively blocked (the main daemon owns the reaction).
    return attach_static_rule_change_incident(db, std::move(response), assessment);
}

json update_device_ignore_hierarchy(DB& db, const json& request) {
    const int deviceId = request.value("device_id", 0);
    if (deviceId <= 0 || !request.contains("ignore_hierarchy") || !request["ignore_hierarchy"].is_boolean()) {
        return fic::ipc::make_error_response("device_id and boolean ignore_hierarchy are required");
    }

    DeviceInfo device = db.getDeviceById(deviceId);
    if (device.id == -1) {
        return fic::ipc::make_error_response("device not found");
    }

    const bool ignoreHierarchy = request.value("ignore_hierarchy", false);
    ControlOverride override{
        deviceId,
        device.control_level,
        device.control_explicit,
        ignoreHierarchy,
        device.children_control
    };
    const DeviceRuleChangeAssessment assessment = assess_device_rule_change(
        db, device, override, current_boot_id());
    if (assessment.rejected()) {
        return rule_change_blocked_response(db, assessment);
    }

    if (!db.updateDeviceIgnoreHierarchy(deviceId, ignoreHierarchy)) {
        return fic::ipc::make_error_response("failed to update ignore_hierarchy");
    }

    std::string activationError;
    if (!regenerate_device_policy(db, "ignore_hierarchy update", activationError)) {
        // The persistent rule is saved: an activation failure is a DIFFERENT
        // state, and a static violation it creates must still be reported.
        return attach_static_rule_change_incident(
            db, policy_activation_error(db, "ignore_hierarchy update", activationError), assessment);
    }

    DeviceInfo updated = db.getDeviceById(deviceId);
    json response = json{
        {"ok", true},
        {"message", "ignore_hierarchy updated"},
        {"device", device_to_json(db, updated)},
        {"desired_policy_revision", db.getDesiredPolicyRevision()},
        {"active_policy_revision", db.getActivePolicyRevision()}
    };
    // The persistent rule is saved: report a present static device that it
    // just made effectively blocked (the main daemon owns the reaction).
    return attach_static_rule_change_incident(db, std::move(response), assessment);
}

json update_device_children_control(DB& db, const json& request) {
    const int deviceId = request.value("device_id", 0);
    const std::string childrenControl = request.value("children_control", "");
    if (deviceId <= 0 || !is_valid_children_control(childrenControl)) {
        return fic::ipc::make_error_response(
            "valid device_id and children_control are required");
    }
    DeviceInfo device = db.getDeviceById(deviceId);
    if (device.id == -1) {
        return fic::ipc::make_error_response("device not found");
    }

    ControlOverride override{
        deviceId,
        device.control_level,
        device.control_explicit,
        device.ignore_hierarchy,
        childrenControl
    };
    const DeviceRuleChangeAssessment assessment = assess_device_rule_change(
        db, device, override, current_boot_id());
    if (assessment.rejected()) {
        return rule_change_blocked_response(db, assessment);
    }
    if (!db.updateDeviceChildrenControl(deviceId, childrenControl)) {
        return fic::ipc::make_error_response("failed to update children_control");
    }
    std::string activationError;
    if (!regenerate_device_policy(db, "children_control update", activationError)) {
        // The persistent rule is saved: an activation failure is a DIFFERENT
        // state, and a static violation it creates must still be reported.
        return attach_static_rule_change_incident(
            db, policy_activation_error(db, "children_control update", activationError), assessment);
    }

    json response = json{
        {"ok", true},
        {"message", "children_control updated"},
        {"device", device_to_json(db, db.getDeviceById(deviceId))},
        {"desired_policy_revision", db.getDesiredPolicyRevision()},
        {"active_policy_revision", db.getActivePolicyRevision()}
    };
    // The persistent rule is saved: report a present static device that it
    // just made effectively blocked (the main daemon owns the reaction).
    return attach_static_rule_change_incident(db, std::move(response), assessment);
}

json reset_device_control(DB& db, const json& request) {
    const int deviceId = request.value("device_id", 0);
    if (deviceId <= 0) {
        return fic::ipc::make_error_response("device_id is required");
    }

    DeviceInfo device = db.getDeviceById(deviceId);
    if (device.id == -1) {
        return fic::ipc::make_error_response("device not found");
    }

    ControlOverride override{deviceId, device.control_level, false, false, "inherit"};
    const DeviceRuleChangeAssessment assessment = assess_device_rule_change(
        db, device, override, current_boot_id());
    if (assessment.rejected()) {
        return rule_change_blocked_response(db, assessment);
    }

    if (!db.updateDeviceControl(deviceId, device.control_level, false, false, "inherit")) {
        return fic::ipc::make_error_response("failed to reset device control");
    }

    std::string activationError;
    if (!regenerate_device_policy(db, "device policy reset", activationError)) {
        // The persistent rule is saved: an activation failure is a DIFFERENT
        // state, and a static violation it creates must still be reported.
        return attach_static_rule_change_incident(
            db, policy_activation_error(db, "device policy reset", activationError), assessment);
    }

    DeviceInfo updated = db.getDeviceById(deviceId);
    json response = json{
        {"ok", true},
        {"message", "device control reset to inheritance"},
        {"device", device_to_json(db, updated)},
        {"desired_policy_revision", db.getDesiredPolicyRevision()},
        {"active_policy_revision", db.getActivePolicyRevision()}
    };
    // The persistent rule is saved: report a present static device that it
    // just made effectively blocked (the main daemon owns the reaction).
    return attach_static_rule_change_incident(db, std::move(response), assessment);
}

bool can_delete_subtree(DB& db, const DeviceInfo& device, const std::string& bootId) {
    if (device.id <= 0 || device.parent_id <= 0 || device.boot_id == "-1" || is_connected(device, bootId)) {
        return false;
    }

    for (const DeviceInfo& child : db.getChildDevices(device.id)) {
        if (!can_delete_subtree(db, child, bootId)) {
            return false;
        }
    }

    return true;
}

json handle_db_request(const json& request) {
    DB db(DeviceRuntimePaths::get().databaseOptions());
    if (!db.initializeDatabase()) {
        return fic::ipc::make_error_response("failed to initialize device database");
    }

    const std::string command = request.value("command", "");
    if (command == "boot_id") {
        return json{{"ok", true}, {"message", "boot id loaded"}, {"boot_id", current_boot_id()}};
    }
    if (command == "device_tree_revision") {
        const std::int64_t revision = db.getDeviceTreeRevision();
        if (revision < 0) {
            return fic::ipc::make_error_response("failed to load device tree revision");
        }
        return json{
            {"ok", true},
            {"message", "device tree revision loaded"},
            {"revision", revision}
        };
    }
    if (command == "device_tree_snapshot") {
        return device_tree_snapshot_response(db, request, current_boot_id());
    }
    if (command == "device_policy_status") {
        const std::int64_t desired = db.getDesiredPolicyRevision();
        const std::int64_t active = db.getActivePolicyRevision();
        if (desired < 0 || active < 0) {
            return fic::ipc::make_error_response("failed to load device policy revisions");
        }
        return json{
            {"ok", true},
            {"message", "device policy status loaded"},
            {"desired_policy_revision", desired},
            {"active_policy_revision", active},
            {"policy_active", desired == active}
        };
    }
    if (command == "device_root") {
        DeviceInfo root = db.getComputerRoot();
        if (root.id == -1) {
            return fic::ipc::make_error_response("device root not found");
        }
        return json{{"ok", true}, {"message", "device root loaded"}, {"device", device_to_json(db, root)}};
    }
    if (command == "device_get") {
        const int deviceId = request.value("device_id", 0);
        if (deviceId <= 0) {
            return fic::ipc::make_error_response("device_id is required");
        }
        DeviceInfo device = db.getDeviceById(deviceId);
        if (device.id == -1) {
            return fic::ipc::make_error_response("device not found");
        }
        return json{{"ok", true}, {"message", "device loaded"}, {"device", device_to_json(db, device)}};
    }
    if (command == "device_children") {
        const int parentId = request.value("parent_id", 0);
        const bool includeDisconnected = request.value("include_disconnected", false);
        if (parentId <= 0) {
            return fic::ipc::make_error_response("parent_id is required");
        }
        json children = json::array();
        const std::string bootId = current_boot_id();
        for (const DeviceInfo& child : db.getChildDevices(parentId)) {
            if (!should_include_child_in_tree(child, bootId, includeDisconnected)) {
                continue;
            }
            children.push_back(device_to_json(db, child));
        }
        return json{
            {"ok", true},
            {"message", "children loaded"},
            {"children", children},
            {"include_disconnected", includeDisconnected}
        };
    }
    if (command == "device_attributes") {
        const int deviceId = request.value("device_id", 0);
        if (deviceId <= 0) {
            return fic::ipc::make_error_response("device_id is required");
        }
        json attributes = json::object();
        for (const auto& [name, value] : db.getDeviceAttributes(deviceId)) {
            attributes[name] = value;
        }
        return json{{"ok", true}, {"message", "attributes loaded"}, {"attributes", attributes}};
    }
    if (command == "device_update_control_level") {
        return update_device_control(db, request);
    }
    if (command == "device_update_ignore_hierarchy") {
        return update_device_ignore_hierarchy(db, request);
    }
    if (command == "device_update_children_control") {
        return update_device_children_control(db, request);
    }
    if (command == "device_reset_control") {
        return reset_device_control(db, request);
    }
    if (command == "device_delete") {
        const int deviceId = request.value("device_id", 0);
        if (deviceId <= 0) {
            return fic::ipc::make_error_response("device_id is required");
        }
        DeviceInfo device = db.getDeviceById(deviceId);
        if (device.id == -1) {
            return fic::ipc::make_error_response("device not found");
        }
        if (!can_delete_subtree(db, device, current_boot_id())) {
            return fic::ipc::make_error_response("only disconnected non-system device subtrees can be deleted");
        }
        if (!db.deleteDevice(deviceId)) {
            return fic::ipc::make_error_response("failed to delete device");
        }
        std::string activationError;
        if (!regenerate_device_policy(db, "device policy deletion", activationError)) {
            return policy_activation_error(db, "device deletion", activationError);
        }
        return fic::ipc::make_ok_response("device deleted and udev policy regenerated");
    }
    if (command == "device_events") {
        const int deviceId = request.value("device_id", 0);
        const int limit = request.value("limit", 100);
        json events = json::array();
        if (deviceId > 0) {
            for (const DeviceEvent& event : db.getDeviceEvents(deviceId, limit)) {
                events.push_back(event_to_json(event));
            }
        } else {
            for (const DeviceEvent& event : db.getRecentEvents(request.value("event_type", ""), limit)) {
                events.push_back(event_to_json(event));
            }
        }
        return json{{"ok", true}, {"message", "device events loaded"}, {"events", events}};
    }
    if (command == "device_check_permanent") {
        // Two independent checks: dynamic reconciliation owns dynamic devices,
        // the static check owns cpu/board/memory. Both must report their own
        // result, and a failed delivery of one kind must not hide the other.
        json response = check_permanent_devices(db);
        const json staticCheck = check_static_device_violations(db);
        response["static_blocked"] = staticCheck.value("static_blocked", json::array());
        response["static_inventory_proven"] =
            staticCheck.value("static_inventory_proven", false);
        response["static_incident_delivered"] =
            staticCheck.value("static_incident_delivered", false);
        response["static_retry_required"] = deviceIncidentRetryRequired(
            DeviceIncidentRetryKind::StaticPresent);
        // The merged command ran only if BOTH underlying passes ran; a caller
        // must never infer that from the absence of a violation list.
        response["scan_completed"] =
            response.value("scan_completed", false) &&
            staticCheck.value("scan_completed", false);
        if (!staticCheck.value("ok", false)) {
            response["ok"] = false;
            response["static_message"] =
                staticCheck.value("message", "static device check failed");
            if (response.value("message", "") ==
                    "all permanent devices are connected" ||
                response.value("message", "") ==
                    "all provable permanent devices are connected; static "
                    "inventory is unproven") {
                response["message"] = response["static_message"];
            }
        }
        return response;
    }

    return fic::ipc::make_error_response("unknown device command: " + command);
}
bool run_device_reconciliation(const std::string& reason);
json handle_request(
    const json& request,
    const PeerCredentials& peer) {

    const std::string command =
        request.value("command", "");

    if (command == "status") {
        return json{
            {"ok", true},
            {"message", "fic device daemon is running"},
            {"product_version", fic::version::PRODUCT_VERSION},
            {"database_schema_version",
             fic::version::DEVICE_DB_SCHEMA_VERSION}
        };
    }

    if (command == "shutdown") {
        g_stop = true;
        return fic::ipc::make_ok_response(
            "shutdown requested");
    }

    if (command == "udev_event") {
        if (!peer.available || peer.uid != 0) {
            return fic::ipc::make_error_response(
                "udev_event requires root peer credentials");
        }

        return handle_udev_event(request);
    }

    if (command == "device_reconcile") {
        if (!peer.available || peer.uid != 0) {
            return fic::ipc::make_error_response(
                "device_reconcile requires root peer credentials");
        }

        if (!run_device_reconciliation(
                "explicit reconciliation request")) {
            return fic::ipc::make_error_response(
                "device reconciliation failed");
        }

        return fic::ipc::make_ok_response(
            "device reconciliation completed");
    }

    if (command == "device_regenerate_policy") {
        if (!peer.available || peer.uid != 0) {
            return fic::ipc::make_error_response(
                "device_regenerate_policy requires root peer credentials");
        }
        DB db(DeviceRuntimePaths::get().databaseOptions());
        const DeviceCategoryPolicyState categories{
            request.at("block_usb_storage").get<std::string>(),
            request.at("block_printers_scanners").get<std::string>(),
            request.at("block_optical_drives").get<std::string>()
        };
        if (!db.initializeDatabase() ||
            !db.updateDeviceCategoryPolicyState(categories)) {
            return fic::ipc::make_error_response(
                "failed to save category policy state in device database");
        }
        std::string activationError;
        if (!regenerate_device_policy(db, "DC configuration changed", activationError)) {
            return policy_activation_error(db, "DC configuration update", activationError);
        }
        return json{
            {"ok", true},
            {"message", "device policy regenerated"},
            {"desired_policy_revision", db.getDesiredPolicyRevision()},
            {"active_policy_revision", db.getActivePolicyRevision()}
        };
    }

    return handle_db_request(request);
}

bool validate_device_request_schema(const json& request, std::string& error) {
    for (const char* field : {
             "action", "devpath", "subsystem", "control_level",
             "children_control", "event_type"}) {
        if (request.contains(field) && !request[field].is_string()) {
            error = std::string("request.") + field + " must be a string";
            return false;
        }
    }
    for (const char* field : {"device_id", "parent_id", "limit"}) {
        if (!request.contains(field)) {
            continue;
        }
        const json& value = request[field];
        const bool inRange = value.is_number_unsigned()
            ? value.get<std::uint64_t>() <= static_cast<std::uint64_t>(std::numeric_limits<int>::max())
            : value.is_number_integer() &&
                value.get<std::int64_t>() >= std::numeric_limits<int>::min() &&
                value.get<std::int64_t>() <= std::numeric_limits<int>::max();
        if (!inRange) {
            error = std::string("request.") + field + " must be a 32-bit integer";
            return false;
        }
    }
    for (const char* field : {
             "include_disconnected", "ignore_hierarchy"}) {
        if (request.contains(field) && !request[field].is_boolean()) {
            error = std::string("request.") + field + " must be a boolean";
            return false;
        }
    }
    if (request.contains("env")) {
        if (!request["env"].is_object()) {
            error = "request.env must be an object";
            return false;
        }
        for (auto item = request["env"].begin(); item != request["env"].end(); ++item) {
            if (!item.value().is_string()) {
                error = "request.env values must be strings";
                return false;
            }
        }
    }
    if (request.contains("limit")) {
        const int limit = request["limit"].get<int>();
        if (limit < 1 || limit > 500) {
            error = "request.limit must be between 1 and 500";
            return false;
        }
    }

    const std::string command = request.at("command").get<std::string>();
    if (command == "shutdown" ||
        command == "device_check_permanent" ||
        command == "device_reconcile") {

        return fic::ipc::request_has_only_fields(
            request,
            {"command"},
            error);
    }
    if (command == "device_regenerate_policy") {
        for (const char* field : {
                 "block_usb_storage", "block_printers_scanners",
                 "block_optical_drives"}) {
            if (!request.contains(field) || !request[field].is_string() ||
                (request[field] != "disabled" && request[field] != "new" && request[field] != "all")) {
                error = std::string("request.") + field + " must be disabled, new or all";
                return false;
            }
        }
        return fic::ipc::request_has_only_fields(
            request,
            {"command", "block_usb_storage", "block_printers_scanners",
             "block_optical_drives"},
            error);
    }
    if (command == "udev_event") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "action", "devpath", "subsystem", "env"}, error);
    }
    if (command == "device_update_control_level") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "device_id", "control_level", "ignore_hierarchy"}, error);
    }
    if (command == "device_update_ignore_hierarchy") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "device_id", "ignore_hierarchy"}, error);
    }
    if (command == "device_update_children_control") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "device_id", "children_control"}, error);
    }
    if (command == "device_reset_control" || command == "device_delete") {
        return fic::ipc::request_has_only_fields(
            request, {"command", "device_id"}, error);
    }
    return true;
}

std::string handle_client_packet(int clientFd, const std::string& requestText) {
    const PeerCredentials peer = peer_credentials(clientFd);
    std::string error;
    json response;
    json request;
    if (fic::ipc::parse_request_json(requestText, request, error) &&
        validate_device_request_schema(request, error)) {
        response = handle_request(request, peer);
    } else {
        response = fic::ipc::make_error_response("invalid request: " + error);
    }

    audit_device_request(peer, request, response);
    response["api_version"] = fic::ipc::API_VERSION;
    return response.dump();
}

std::string get_device_socket_path_from_env() {
    return fic::ipc::endpoint_socket_path(fic::ipc::Endpoint::DeviceDaemon);
}

bool is_missing_device_socket_error(const json& response, const std::string& socketPath) {
    const std::string message = response.value("message", "");
    const std::string prefix = "connect(" + socketPath + ") failed: ";
    if (message.rfind(prefix, 0) != 0) {
        return false;
    }

    return message.find("No such file or directory", prefix.size()) != std::string::npos ||
           message.find("Нет такого файла", prefix.size()) != std::string::npos;
}

std::string device_event_socket_path() {
    const char* environmentPath = std::getenv("FIC_DEVICE_EVENT_SOCKET_PATH");
    if (environmentPath != nullptr && environmentPath[0] != '\0') {
        return environmentPath;
    }
    return (std::filesystem::path(fic::ipc::DEFAULT_RUNTIME_DIR) /
            DEVICE_EVENT_SOCKET_BASENAME).string();
}

std::filesystem::path device_reconcile_marker_path() {
    return std::filesystem::path(fic::ipc::DEFAULT_RUNTIME_DIR) /
           DEVICE_RECONCILE_MARKER_BASENAME;
}

bool write_reconcile_marker() {
    try {
        const std::filesystem::path marker = device_reconcile_marker_path();

        // Runtime directory is owned by the FIC/systemd lifecycle.
        // The udev helper must not manufacture the IPC/runtime directory itself.
        if (!std::filesystem::is_directory(marker.parent_path())) {
            return false;
        }

        const int fd = ::open(
            marker.c_str(),
            O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
            0600);

        if (fd < 0) {
            return false;
        }

        bool ok = true;

        struct stat st {};
        if (::fstat(fd, &st) != 0 ||
            !S_ISREG(st.st_mode) ||
            st.st_uid != 0) {
            ok = false;
        }

        if (ok && ::fchmod(fd, 0600) != 0) {
            ok = false;
        }

        // The file is a boolean marker, not an event log.
        // Keeping it empty guarantees bounded size even during an event storm.
        if (ok && ::ftruncate(fd, 0) != 0) {
            ok = false;
        }

        if (::close(fd) != 0) {
            ok = false;
        }

        return ok;
    } catch (const std::exception&) {
        return false;
    }
}

std::string event_key(const DeviceEventEnvelope& event) {
    return event.subsystem + "\n" + event.devpath;
}

bool parse_event_payload(const std::string& payload,
                         DeviceEventEnvelope& event,
                         std::string& error) {
    json request;
    try {
        request = json::parse(payload);
    } catch (const std::exception& exception) {
        error = exception.what();
        return false;
    }
    if (!request.is_object()) {
        error = "event payload must be a JSON object";
        return false;
    }
    for (const char* field : {"action", "devpath", "subsystem"}) {
        if (!request.contains(field) || !request[field].is_string() ||
            request[field].get_ref<const std::string&>().empty()) {
            error = std::string("event.") + field + " must be a non-empty string";
            return false;
        }
    }
    if (request["devpath"].get_ref<const std::string&>().size() > 4096 ||
        request["subsystem"].get_ref<const std::string&>().size() > 64 ||
        request["action"].get_ref<const std::string&>().size() > 32) {
        error = "event header exceeds size limit";
        return false;
    }
    if (request.contains("env")) {
        if (!request["env"].is_object() || request["env"].size() > 4096) {
            error = "event.env must be a bounded object";
            return false;
        }
        for (auto item = request["env"].begin(); item != request["env"].end(); ++item) {
            if (item.key().size() > 1024 || !item.value().is_string() ||
                item.value().get_ref<const std::string&>().size() > 16U * 1024U) {
                error = "event.env contains an invalid key or value";
                return false;
            }
        }
    }
    event = envelope_from_request(request);
    if (!is_managed_subsystem(event.subsystem)) {
        error = "event subsystem is unmanaged";
        return false;
    }
    return true;
}

int create_event_socket(const std::string& socketPath, std::string& error) {
    const std::filesystem::path path(socketPath);
    if (path.empty() || !path.is_absolute() || path.lexically_normal() != path) {
        error = "device event socket path must be absolute and normalized";
        return -1;
    }
    std::error_code fsError;
    std::filesystem::create_directories(path.parent_path(), fsError);
    if (fsError) {
        error = "could not create event socket runtime directory: " + fsError.message();
        return -1;
    }
    if (::chown(path.parent_path().c_str(), 0, 0) != 0 ||
        ::chmod(path.parent_path().c_str(), 0755) != 0) {
        error = "failed to enforce event socket runtime directory metadata: " +
                std::string(std::strerror(errno));
        return -1;
    }

    struct stat existing {};
    if (::lstat(socketPath.c_str(), &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode) || existing.st_uid != geteuid()) {
            error = "refusing to replace unsafe device event socket path";
            return -1;
        }
        if (::unlink(socketPath.c_str()) != 0) {
            error = "could not remove stale device event socket: " +
                    std::string(std::strerror(errno));
            return -1;
        }
    } else if (errno != ENOENT) {
        error = "lstat event socket failed: " + std::string(std::strerror(errno));
        return -1;
    }

    const int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        error = "event socket() failed: " + std::string(std::strerror(errno));
        return -1;
    }
    const int enable = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)) != 0) {
        error = "SO_PASSCRED failed: " + std::string(std::strerror(errno));
        ::close(fd);
        return -1;
    }

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    if (socketPath.size() >= sizeof(address.sun_path)) {
        error = "event socket path is too long";
        ::close(fd);
        return -1;
    }
    std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
    const socklen_t addressLength = static_cast<socklen_t>(
        offsetof(sockaddr_un, sun_path) + socketPath.size() + 1U);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), addressLength) != 0) {
        error = "bind event socket failed: " + std::string(std::strerror(errno));
        ::close(fd);
        return -1;
    }
    if (::chmod(socketPath.c_str(), 0600) != 0) {
        error = "chmod event socket failed: " + std::string(std::strerror(errno));
        ::close(fd);
        ::unlink(socketPath.c_str());
        return -1;
    }
    return fd;
}

class DeviceEventQueue {
public:
    bool enqueue(DeviceEventEnvelope event) {
        const std::string key = event_key(event);
        if (event.action == "change") {
            auto it = pendingChangeByKey_.find(key);
            if (it != pendingChangeByKey_.end() && it->second < queue_.size() &&
                queue_[it->second].action == "change") {
                queue_[it->second] = std::move(event);
                ++coalesced_;
                return true;
            }
        }
        if (queue_.size() >= MAX_DEVICE_EVENT_QUEUE) {
            reconciliationRequired_ = true;
            ++overflowed_;
            return false;
        }
        queue_.push_back(std::move(event));
        if (queue_.back().action == "change") {
            pendingChangeByKey_[key] = queue_.size() - 1;
        }
        return true;
    }

    bool pop(DeviceEventEnvelope& event) {
        if (queue_.empty()) {
            return false;
        }
        event = std::move(queue_.front());
        queue_.pop_front();
        rebuildChangeIndex();
        return true;
    }

    bool reconciliationRequired() const {
        return reconciliationRequired_;
    }

    void requestReconciliation() {
        reconciliationRequired_ = true;
    }

    void clearReconciliationRequired() {
        reconciliationRequired_ = false;
    }

    std::size_t coalesced() const {
        return coalesced_;
    }

    std::size_t overflowed() const {
        return overflowed_;
    }

private:
    void rebuildChangeIndex() {
        pendingChangeByKey_.clear();
        for (std::size_t i = 0; i < queue_.size(); ++i) {
            if (queue_[i].action == "change") {
                pendingChangeByKey_[event_key(queue_[i])] = i;
            }
        }
    }

    std::deque<DeviceEventEnvelope> queue_;
    std::unordered_map<std::string, std::size_t> pendingChangeByKey_;
    bool reconciliationRequired_ = false;
    std::size_t coalesced_ = 0;
    std::size_t overflowed_ = 0;
};

bool receive_event_datagrams(int eventFd, DeviceEventQueue& queue) {
    bool receivedAny = false;
    while (true) {
        std::vector<char> buffer(MAX_DEVICE_EVENT_BYTES + 1U);
        char control[CMSG_SPACE(sizeof(struct ucred))] {};
        iovec iov {buffer.data(), buffer.size()};
        msghdr message {};
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        const ssize_t received = ::recvmsg(eventFd, &message, 0);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return receivedAny;
            }
            log_device("device event socket recvmsg failed: " + std::string(std::strerror(errno)), logLevel::ERROR);
            return receivedAny;
        }
        receivedAny = true;
        if ((message.msg_flags & MSG_TRUNC) != 0 ||
            received <= 0 ||
            static_cast<std::size_t>(received) > MAX_DEVICE_EVENT_BYTES) {
            queue.requestReconciliation();
            log_device("device event ingestion received oversized payload; reconciliation scheduled", logLevel::WARN);
            continue;
        }
        bool trustedRoot = false;
        for (cmsghdr* cmsg = CMSG_FIRSTHDR(&message); cmsg != nullptr; cmsg = CMSG_NXTHDR(&message, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_CREDENTIALS &&
                cmsg->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
                auto* credentials = reinterpret_cast<struct ucred*>(CMSG_DATA(cmsg));
                trustedRoot = credentials != nullptr && credentials->uid == 0;
            }
        }
        if (!trustedRoot) {
            log_device("device event rejected: sender is not root", logLevel::WARN);
            continue;
        }
        DeviceEventEnvelope event;
        std::string error;
        if (!parse_event_payload(std::string(buffer.data(), static_cast<std::size_t>(received)), event, error)) {
            queue.requestReconciliation();
            log_device("device event rejected: " + error + "; reconciliation scheduled", logLevel::WARN);
            continue;
        }
        if (!queue.enqueue(std::move(event))) {
            log_device("device event queue overflow; reconciliation scheduled", logLevel::WARN);
        }
    }
}

bool process_queued_event(DeviceEventQueue& queue) {
    DeviceEventEnvelope event;
    if (!queue.pop(event)) {
        return false;
    }
    json result = process_device_event(event);
    if (!result.value("ok", false)) {
        queue.requestReconciliation();
        log_device("queued udev event failed: " + result.value("message", "unknown error") +
                   "; reconciliation scheduled", logLevel::ERROR);
    }
    return true;
}

std::vector<DeviceEventEnvelope> parse_udevadm_export_db(const std::string& text) {
    std::vector<DeviceEventEnvelope> events;
    DeviceEventEnvelope current;
    auto flush = [&]() {
        if (!current.devpath.empty()) {
            if (current.env.count("DEVPATH") == 0) {
                current.env["DEVPATH"] = current.devpath;
            }
            if (current.env.count("SUBSYSTEM") > 0) {
                current.subsystem = current.env["SUBSYSTEM"];
            }
            current.action = "add";
            current.enforcementExpected = false;
            if (is_managed_subsystem(current.subsystem)) {
                events.push_back(current);
            }
        }
        current = DeviceEventEnvelope{};
    };

    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty()) {
            flush();
            continue;
        }
        if (line.rfind("P: ", 0) == 0) {
            current.devpath = line.substr(3);
            current.env["DEVPATH"] = current.devpath;
        } else if (line.rfind("E: ", 0) == 0) {
            const std::string entry = line.substr(3);
            const std::size_t separator = entry.find('=');
            if (separator != std::string::npos && separator > 0) {
                current.env[entry.substr(0, separator)] = entry.substr(separator + 1);
            }
        }
    }
    flush();
    return events;
}

std::optional<std::string> find_udevadm() {
    for (const char* candidate : {"/usr/bin/udevadm", "/usr/sbin/udevadm", "/sbin/udevadm", "/bin/udevadm"}) {
        if (::access(candidate, X_OK) == 0) {
            return std::string(candidate);
        }
    }
    return std::nullopt;
}

bool sysfs_devpath_exists(const std::string& devpath) {
    if (devpath.empty() || devpath[0] != '/') {
        return false;
    }
    std::error_code error;
    return std::filesystem::exists(std::filesystem::path("/sys") / devpath.substr(1), error) && !error;
}
bool run_device_reconciliation(const std::string& reason) {
    log_device("device reconciliation started: " + reason, logLevel::INFO);
    const std::optional<std::string> udevadm = find_udevadm();
    if (!udevadm.has_value()) {
        log_device("device reconciliation failed: udevadm not found", logLevel::ERROR);
        return false;
    }

    ProcessOptions options;
    options.timeout = std::chrono::milliseconds(15000);
    // Whole device database, including properties for large device topologies.
    options.maxOutputBytes = 32 * 1024 * 1024;
    ProcessResult result = ProcessExecutor::execute(udevadm.value(), {"info", "--export-db"}, options);
    if (!result.success()) {
        log_device("device reconciliation failed: udevadm info --export-db failed: " +
                   result.error + " " + result.standardError, logLevel::ERROR);
        return false;
    }

    bool reconciliationOk = true;
    std::size_t processed = 0;
    for (const DeviceEventEnvelope& event : parse_udevadm_export_db(result.standardOutput)) {
        UDEVInfoCollector checker;
        if (!checker.check_devpath(event.devpath.c_str())) {
            continue;
        }
        json response = process_device_event(event);
        if (response.value("ok", false)) {
            ++processed;
        } else {
            reconciliationOk = false;
            log_device("device reconciliation event failed: " +
                       response.value("message", "unknown error"), logLevel::ERROR);
        }
    }

    DB db(DeviceRuntimePaths::get().databaseOptions());
    if (!db.initializeDatabase()) {
        log_device("device reconciliation failed: device database initialization failed",
                   logLevel::ERROR);
        return false;
    }
    const std::string bootId = current_boot_id();
    if (bootId.empty()) {
        log_device("device reconciliation failed: current boot_id is unavailable",
                   logLevel::ERROR);
        return false;
    }
    DeviceLifecycle lifecycle(db);
    std::size_t removed = 0;
    for (const DeviceInfo& device : db.getAllDevices()) {
        if (device.boot_id != bootId || !is_managed_subsystem(device.subsystem) ||
            sysfs_devpath_exists(device.devpath)) {
            continue;
        }
        const DeviceRemovalResult removal = lifecycle.disconnectCurrentSubtree(
            device.id, bootId, "device absent during reconciliation");
        if (removal.ok && !removal.alreadyRemoved) {
            ++removed;
        } else if (!removal.ok) {
            reconciliationOk = false;
            log_device("failed to disconnect absent device during reconciliation: " +
                           removal.error,
                       logLevel::ERROR);
        }
    }

    json permanentCheck = check_permanent_devices(db);
    const bool permanentCheckOk = permanentCheck.value("ok", true);
    if (!permanentCheckOk) {
        log_device("device reconciliation permanent check failed: " +
                   permanentCheck.value("message", "unknown error"), logLevel::ERROR);
    }
    log_device("device reconciliation completed: processed=" + std::to_string(processed) +
               " removed=" + std::to_string(removed), logLevel::INFO);
    // The permanent check is a MANDATORY stage: an unreadable inventory, a
    // failed delivery or an unverifiable main-daemon response fails the whole
    // pass, so the reconciliation obligation survives and is retried instead
    // of the system falsely believing the inventory is reconciled.
    return fic::device_control::deviceReconciliationSucceeded(
        reconciliationOk, permanentCheckOk);
}

} // namespace

int run_daemon(const std::string& socketPathArg) {
    const std::string socketPath = socketPathArg.empty()
        ? std::string(fic::ipc::DEFAULT_DEVICE_SOCKET_PATH)
        : socketPathArg;

    {
        DB db(DeviceRuntimePaths::get().databaseOptions());
        if (!db.initializeDatabase()) {
            std::cerr << "failed to initialize device database" << std::endl;
            return 1;
        }
        std::string activationError;
        if (!regenerate_device_policy(db, "daemon startup", activationError)) {
            std::cerr << "failed to activate device policy: " << activationError << std::endl;
            return 1;
        }
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    fic::ipc::AdminSocketOptions socketOptions;
    socketOptions.socketPath = socketPath;
    socketOptions.security = socketPathArg.empty()
        ? fic::ipc::AdminSocketSecurityProfile::ProductionAdmin
        : fic::ipc::AdminSocketSecurityProfile::Development;
    socketOptions.backlog = 16;
    socketOptions.label = "fic device daemon socket";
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

    std::string eventSocketError;
    const std::string eventSocketPath = device_event_socket_path();
    const int eventFd = create_event_socket(eventSocketPath, eventSocketError);
    if (eventFd < 0) {
        std::cerr << eventSocketError << std::endl;
        ::close(serverFd);
        ::unlink(socketPath.c_str());
        return 1;
    }

    DeviceEventQueue eventQueue;

    log_device("fic-dick device daemon started on " + socketPath +
               ", event_socket=" + eventSocketPath, logLevel::INFO);
    // Service readiness contract (systemd Type=notify, same model as the
    // main fic daemon): by this point the device database is initialized,
    // regenerate_device_policy() has compiled and activated the udev policy
    // (including enforcement checks for already-connected devices), and both
    // mandatory IPC sockets exist. READY=1 therefore proves "service ready",
    // not "administrative IPC responsive" during the synchronous startup
    // reconciliation below, and never "reconciliation completed/succeeded".
    // Reconciliation keeps its existing synchronous execution and retry path.
    (void)::sd_notify(0,
        "READY=1\n"
        "STATUS=Device policy activated; startup reconciliation pending");
    if (!run_device_reconciliation("daemon startup")) {
        eventQueue.requestReconciliation();
    }

    while (!g_stop) {
        receive_event_datagrams(eventFd, eventQueue);

        const std::filesystem::path marker = device_reconcile_marker_path();
        std::error_code markerError;

        const bool markerExists =
            std::filesystem::exists(marker, markerError);

        if (markerError) {
            log_device(
                "failed to inspect device reconciliation marker: " +
                markerError.message(),
                logLevel::ERROR);
        } else if (markerExists) {
            // Сам факт существования marker уже достаточен.
            eventQueue.requestReconciliation();

            std::filesystem::remove(marker, markerError);
            if (markerError) {
                log_device(
                    "device reconciliation marker could not be removed: " +
                    markerError.message(),
                    logLevel::WARN);
            } else {
                log_device(
                    "device reconciliation marker consumed",
                    logLevel::WARN);
            }
        }
        if (eventQueue.reconciliationRequired() &&
            std::chrono::steady_clock::now() >= g_nextReconciliationAttempt) {
            // The first attempt is immediate (the timestamp starts at epoch);
            // a FAILED pass is retried with the same bounded interval the
            // permanent-incident retry uses, so a persistently unavailable
            // main daemon or database cannot turn the failure into a 250 ms
            // full-reconciliation busy loop. New udev events keep flowing:
            // the poll/pump below is independent of this throttle.
            g_nextReconciliationAttempt =
                std::chrono::steady_clock::now() +
                fic::device_control::PERMANENT_INCIDENT_RETRY_INTERVAL;
            if (run_device_reconciliation("event ingestion recovery")) {
                eventQueue.clearReconciliationRequired();
            } else {
                log_device(
                    "device reconciliation will be retried",
                    logLevel::WARN);
            }
        }
        for (int i = 0; i < 8; ++i) {
            if (!process_queued_event(eventQueue)) {
                break;
            }
        }

        // Bounded retry for an undelivered permanent-device incident. The
        // recheck re-derives the violations from the authoritative database, so
        // a violation that no longer exists is simply not re-reported and the
        // retry obligation clears. The interval keeps this off the busy path.
        if (permanentIncidentRetryRequired() &&
            std::chrono::steady_clock::now() >= g_nextPermanentIncidentRetry) {
            g_nextPermanentIncidentRetry =
                std::chrono::steady_clock::now() +
                PERMANENT_INCIDENT_RETRY_INTERVAL;
            // A failed database initialization or an unusable database means
            // the inventory is UNPROVEN: the retry obligation must survive,
            // and the failure must not be masked as "all devices connected".
            try {
                DB db(DeviceRuntimePaths::get().databaseOptions());
                if (!db.initializeDatabase()) {
                    log_device(
                        "permanent device incident retry skipped: device "
                        "database is unavailable: " + db.lastError(),
                        logLevel::ERROR);
                } else {
                    const json retryCheck = check_permanent_devices(db);
                    if (retryCheck.value("ok", false)) {
                        log_device(
                            "permanent device incident retry delivered",
                            logLevel::INFO);
                    }
                }
            } catch (const std::exception& databaseError) {
                log_device(
                    std::string("permanent device incident retry skipped: "
                                "device database error: ") +
                        databaseError.what(),
                    logLevel::ERROR);
            }
        }

        // Static inventory watch. The static collector publishes a per-boot
        // proof; the static checks (missing permanent hardware and forbidden
        // present hardware) run as soon as a NEW publication is available, so a
        // collector that finishes after the daemon started is handled without
        // delaying any dynamic device check.
        if (std::chrono::steady_clock::now() >= g_nextStaticProofCheck) {
            g_nextStaticProofCheck =
                std::chrono::steady_clock::now() + std::chrono::seconds(1);
            std::string proofDiagnostic;
            const std::optional<StaticInventoryProof> proof =
                current_static_inventory_proof(proofDiagnostic);
            const std::string proofKey =
                static_inventory_proof_key(proof, current_boot_id());
            if (g_staticProofWatch.pending(proofKey) &&
                std::chrono::steady_clock::now() >= g_nextStaticProofRetry) {
                if (!proof.has_value()) {
                    log_device("static inventory proof is unavailable: " +
                                   proofDiagnostic +
                                   "; static device checks are suspended",
                               logLevel::WARN);
                } else {
                    log_device(
                        "static inventory proof observed: boot=" + proof->bootId +
                            " cpu=" + (proof->cpu ? "proven" : "unproven") +
                            " board=" + (proof->board ? "proven" : "unproven") +
                            " memory=" + (proof->memory ? "proven" : "unproven") +
                            " published_at_ns=" +
                            std::to_string(proof->publishedAtNs),
                        logLevel::INFO);
                }
                // The publication is marked processed ONLY when both checks
                // actually ran. A failed database read keeps it pending so it
                // is retried with the bounded interval set below instead of
                // being silently dropped; a failed incident DELIVERY is a
                // different state and keeps its own retry obligation.
                bool checksRan = false;
                try {
                    DB db(DeviceRuntimePaths::get().databaseOptions());
                    if (!db.initializeDatabase()) {
                        log_device(
                            "static device checks skipped: device database is "
                            "unavailable: " + db.lastError(),
                            logLevel::ERROR);
                    } else {
                        const json permanentCheck = check_permanent_devices(db);
                        const json staticCheck = check_static_device_violations(db);
                        // The pass result is EXPLICIT: a completed pass that
                        // found nothing carries no violation list at all, so it
                        // must not be mistaken for a failed pass. A delivery
                        // failure is not a processing failure either - it keeps
                        // the incident retry obligation.
                        checksRan = device_static_check_pass_completed(
                            permanentCheck, staticCheck);
                        if (!permanentCheck.value("ok", false)) {
                            log_device(
                                "static inventory permanent check incomplete: " +
                                    permanentCheck.value("message",
                                                         "unknown error"),
                                logLevel::WARN);
                        }
                        if (!staticCheck.value("ok", false)) {
                            log_device(
                                "forbidden static device check incomplete: " +
                                    staticCheck.value("message",
                                                      "unknown error"),
                                logLevel::WARN);
                        }
                    }
                } catch (const std::exception& databaseError) {
                    log_device(
                        std::string("static device checks skipped: device "
                                    "database error: ") +
                            databaseError.what(),
                        logLevel::ERROR);
                }
                if (checksRan) {
                    g_staticProofWatch.markProcessed(proofKey);
                } else {
                    g_nextStaticProofRetry =
                        std::chrono::steady_clock::now() +
                        PERMANENT_INCIDENT_RETRY_INTERVAL;
                }
            }
        }

        // Bounded retry for an undelivered forbidden-static-device incident.
        // The violation is re-derived from the authoritative database, so a
        // rule that no longer blocks anything is simply not re-reported.
        if (deviceIncidentRetryRequired(DeviceIncidentRetryKind::StaticPresent) &&
            std::chrono::steady_clock::now() >= g_nextStaticIncidentRetry) {
            g_nextStaticIncidentRetry =
                std::chrono::steady_clock::now() +
                PERMANENT_INCIDENT_RETRY_INTERVAL;
            try {
                DB db(DeviceRuntimePaths::get().databaseOptions());
                if (!db.initializeDatabase()) {
                    log_device(
                        "forbidden static device incident retry skipped: device "
                        "database is unavailable: " + db.lastError(),
                        logLevel::ERROR);
                } else {
                    const json retryCheck = check_static_device_violations(db);
                    if (retryCheck.value("ok", false)) {
                        log_device(
                            "forbidden static device incident retry delivered",
                            logLevel::INFO);
                    }
                }
            } catch (const std::exception& databaseError) {
                log_device(
                    std::string("forbidden static device incident retry "
                                "skipped: device database error: ") +
                        databaseError.what(),
                    logLevel::ERROR);
            }
        }

        // Bounded retry of an undelivered failed-block incident. The fact is
        // not re-derivable from the inventory (reconciliation never re-attempts
        // enforcement), so the established ids stay in memory until the main
        // daemon acknowledges them.
        if (blockFailureIncidentPending() &&
            std::chrono::steady_clock::now() >= g_nextBlockFailureRetry) {
            g_nextBlockFailureRetry =
                std::chrono::steady_clock::now() +
                PERMANENT_INCIDENT_RETRY_INTERVAL;
            try {
                DB db(DeviceRuntimePaths::get().databaseOptions());
                if (!db.initializeDatabase()) {
                    log_device(
                        "failed block incident retry skipped: device database is "
                        "unavailable: " + db.lastError(),
                        logLevel::ERROR);
                } else {
                    const json retryCheck = retry_block_failed_violations(db);
                    if (retryCheck.value("ok", false)) {
                        log_device("failed block incident retry delivered",
                                   logLevel::INFO);
                    }
                }
            } catch (const std::exception& databaseError) {
                log_device(
                    std::string("failed block incident retry skipped: device "
                                "database error: ") +
                        databaseError.what(),
                    logLevel::ERROR);
            }
        }

        std::string transportError;
        if (!transport.pollOnce(50,
                [](int clientFd, const std::string& requestText) {
                    return handle_client_packet(clientFd, requestText);
                },
                transportError)) {
            std::cerr << transportError << std::endl;
            break;
        }
    }

    ::close(eventFd);
    ::unlink(eventSocketPath.c_str());
    ::close(serverFd);
    ::unlink(socketPath.c_str());
    log_device("fic-dick device daemon stopped", logLevel::INFO);
    return 0;
}

int forward_udev_event_to_daemon(const std::map<std::string, std::string>& env) {
    auto value = [&](const std::string& key) {
        auto it = env.find(key);
        return it == env.end() ? std::string() : it->second;
    };

    const std::string action = value("ACTION");
    const std::string devpath = value("DEVPATH");
    const std::string subsystem = value("SUBSYSTEM");
    if (action.empty() || devpath.empty() || subsystem.empty()) {
        log_device("udev event not sent: ACTION, DEVPATH and SUBSYSTEM are required", logLevel::ERROR);
        return 1;
    }
    if (!is_managed_subsystem(subsystem)) {
        return 0;
    }

    json envJson = json::object();
    for (const auto& [key, val] : env) {
        envJson[key] = val;
    }

    json payload = {
        {"action", action},
        {"devpath", devpath},
        {"subsystem", subsystem},
        {"env", envJson}
    };
    const std::string payloadText = payload.dump();

    if (payloadText.empty() || payloadText.size() > MAX_DEVICE_EVENT_BYTES) {
        if (!write_reconcile_marker()) {
            log_device(
                "udev event not sent and reconciliation marker could not be created: "
                "payload exceeds event socket limit",
                logLevel::ERROR);
            return 1;
        }

        log_device(
            "udev event not sent: payload exceeds event socket limit; "
            "reconciliation marked",
            logLevel::WARN);
        return 0;
    }

    const std::string socketPath = device_event_socket_path();
    const auto deadline =
        std::chrono::steady_clock::now() +
        std::chrono::milliseconds(250);

    std::string lastError;
    int lastErrno = 0;

    while (std::chrono::steady_clock::now() < deadline) {
        const int fd =
        ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);

        if (fd < 0) {
            lastErrno = errno;
            lastError = std::strerror(lastErrno);
            break;
        }

        sockaddr_un address {};
        address.sun_family = AF_UNIX;

        if (socketPath.size() >= sizeof(address.sun_path)) {
            ::close(fd);

            log_device(
                "udev event socket path is too long",
                logLevel::ERROR);

            return 1;
        }

        std::strncpy(
            address.sun_path,
            socketPath.c_str(),
            sizeof(address.sun_path) - 1);

        const socklen_t addressLength =
            static_cast<socklen_t>(
                offsetof(sockaddr_un, sun_path) +
                socketPath.size() +
                1U);

        if (::connect(
                fd,
                reinterpret_cast<sockaddr*>(&address),
                addressLength) == 0) {

        const ssize_t sent =
            ::send(
                fd,
                payloadText.data(),
                payloadText.size(),
                MSG_NOSIGNAL);

        if (sent ==
            static_cast<ssize_t>(payloadText.size())) {
            ::close(fd);
            return 0;
        }

        lastErrno = errno;
        lastError = std::strerror(lastErrno);
    } else {
        lastErrno = errno;
        lastError = std::strerror(lastErrno);
    }

    ::close(fd);

    /*
     * ENOENT/ENOTDIR means the runtime event endpoint does not
     * exist yet. This is normal during early boot or while the
     * device daemon is stopped.
     *
     * Every fic-device daemon start performs full reconciliation
     * from authoritative udev/sysfs state, therefore preserving
     * this individual incremental event is unnecessary.
     *
     * Do not create a reconciliation marker here: the runtime directory may
     * not exist yet either, and daemon startup itself is the
     * recovery guarantee.
     */
    if (lastErrno == ENOENT || lastErrno == ENOTDIR) {
        return 0;
    }

    std::this_thread::sleep_for(
        std::chrono::milliseconds(25));
}

const std::string reason =
    "udev event delivery failed: " + lastError;

/*
 * For failures where the runtime infrastructure exists but
 * incremental delivery failed, explicitly request reconciliation.
 */
if (!write_reconcile_marker()) {
    log_device(
        "udev event delivery failed and reconciliation marker "
        "could not be created: " +
        lastError,
        logLevel::ERROR);
    return 1;
}

log_device(
    reason + "; reconciliation marked",
    logLevel::WARN);

return 0;
}

int wait_for_daemon(int timeoutSeconds) {
    if (timeoutSeconds < 0) {
        timeoutSeconds = 0;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
    json response;
    do {
        response = fic::ipc::Client(
            get_device_socket_path_from_env(),
            std::chrono::seconds(1)).request({{"command", "status"}});
        if (response.value("ok", false) &&
            response.value("product_version", "") ==
                fic::version::PRODUCT_VERSION &&
            response.value("database_schema_version", -1) ==
                fic::version::DEVICE_DB_SCHEMA_VERSION) {
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    } while (std::chrono::steady_clock::now() < deadline);

    log_device("device daemon did not become ready: " + response.value("message", "unknown error"), logLevel::ERROR);
    return 1;
}

int request_permanent_check() {
    json response = fic::ipc::Client(get_device_socket_path_from_env()).request({{"command", "device_check_permanent"}});
    if (!response.value("ok", false)) {
        log_device("permanent device check failed: " + response.value("message", "unknown error"), logLevel::ERROR);
        return 1;
    }
    return 0;
}
int request_reconciliation() {
    json response =
        fic::ipc::Client(
            get_device_socket_path_from_env(),
            std::chrono::seconds(60))
            .request({
                {"command", "device_reconcile"}
            });

    if (!response.value("ok", false)) {
        log_device(
            "device reconciliation request failed: " +
            response.value(
                "message",
                "unknown error"),
            logLevel::ERROR);

        return 1;
    }

    return 0;
}

} // namespace fic::device_control
