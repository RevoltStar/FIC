#include "daemon/AdminAudit.h"

#include <utility>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace {

bool response_ok(const json& response) {
    return response.is_object() && response.contains("ok") &&
           response["ok"].is_boolean() && response["ok"].get<bool>();
}

std::string response_message(const json& response) {
    if (response.is_object() && response.contains("message") &&
        response["message"].is_string()) {
        return response["message"].get<std::string>();
    }
    return {};
}

} // namespace

std::string admin_audit_command(const json& request) {
    if (!request.is_object()) {
        return "<invalid-json>";
    }
    if (!request.contains("command") || !request["command"].is_string()) {
        return "<invalid-command>";
    }
    return request["command"].get<std::string>();
}

json admin_audit_request_fields(const json& request) {
    json fields = json::object();
    if (!request.is_object()) {
        return fields;
    }
    if (admin_audit_command(request) == "mfa_v2") return fields;

    if (admin_audit_command(request) == "mfa_registration") {
        for (const char* op : {"list", "create", "replace", "confirm", "cancel", "remove"}) {
            if (request.contains("operation") && request.at("operation") == op)
                return json{{"operation", op}};
        }
        return json{{"operation", "invalid"}};
    }
    for (const char* field : {"module", "policy", "control_level"}) {
        if (request.contains(field) && request[field].is_string()) {
            fields[field] = request[field].get<std::string>();
        }
    }
    for (const char* field : {"device_id", "parent_id"}) {
        if (request.contains(field) && request[field].is_number_integer()) {
            fields[field] = request[field];
        }
    }
    return fields;
}

namespace {
json auditFields(const json& request, const json& response) {
    auto fields = admin_audit_request_fields(request);
    if (admin_audit_command(request) == "mfa_registration" &&
        response.contains("_audit_target") && response.at("_audit_target").is_string())
        fields["user"] = response.at("_audit_target");
    return fields;
}

std::string diagnostic(const json& request, const json& response) {
    if (admin_audit_command(request) != "mfa_registration") return response_message(response);
    if (!response_ok(response)) return "TOTP operation failed";
    const auto op = admin_audit_request_fields(request).at("operation");
    if (op == "create" || op == "replace") return "TOTP enrollment pending";
    if (op == "confirm") return "TOTP registration confirmed";
    return "TOTP operation completed";
}
}

json make_admin_ipc_audit_event(
    const fic::core::security_audit::PeerCredentials& peer,
    const json& request,
    const json& response) {
    return fic::core::security_audit::makeIpcEvent(
        "fic", peer, admin_audit_command(request),
        auditFields(request, response), response_ok(response),
        diagnostic(request, response));
}

json make_admin_ipc_audit_event(
    const fic::core::security_audit::PeerCredentials& peer,
    const json& request,
    const json& response,
    const std::string& timestamp) {
    return fic::core::security_audit::makeIpcEvent(
        "fic", peer, admin_audit_command(request),
        auditFields(request, response), response_ok(response),
        diagnostic(request, response), timestamp);
}


bool should_audit_ipc_request(const json& request, bool requestValidated) {
    if (!request.is_object()) return true;
    const auto command = admin_audit_command(request);
    // Preserve the existing exclusions, including their validation semantics.
    if (command == "boot_id" || command == "log_records" ||
        command == "access_gate_status" || command == "prelogin_status") return false;
    if (command != "incident_status" || !requestValidated) return true;
    // Defense against callers incorrectly claiming validation of extra fields.
    for (const auto& field : request.items())
        if (field.key() != "command" && field.key() != "api_version") return true;
    return false;
}
