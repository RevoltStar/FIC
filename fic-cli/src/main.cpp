#if defined(FIC_MFA_EXPERIMENT) || defined(FIC_MFA_V2_CLIENT)
#include "MfaCommands.h"
#endif
#ifndef FIC_MFA_EXPERIMENT
#include <cstdint>
#include <cstdio>
#include <termios.h>
#include <unistd.h>
#include <memory>
#include <iostream>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

#include <fic/ipc/FicIpcClient.h>
#include <fic/version/BuildInfo.h>
#include <fic/version/ProductVersion.h>

#include "PolicySetCommand.h"
#include "DeviceIdParser.h"

using json = nlohmann::json;

namespace {
std::string arg(int argc, char* argv[], int index) {
    if (index >= argc) {
        return "";
    }
    return argv[index];
}

void print_help() {
    std::cout << "FREE INTEGRITY CONTROL CLI\n"
              << "Commands:\n"
#ifdef FIC_MFA_V2_CLIENT
              << "  mfa help\n"
              << "  Enrollment needs a private terminal.\n"
#else
              << "  mfa status | mfa list\n"
              << "  mfa create|replace <local-user>\n"
              << "  mfa remove <registered-user> (local or orphan)\n"
              << "  Enrollment needs a private terminal. TOTP: SHA1, six digits, 30 seconds.\n"
              << "  Enroll administrators before MFA. Enrollment grants no privileges. Unregistered local accounts lose access.\n"
#endif
              << "  prepare-uninstall\n"
              << "  policy rollback all\n"
              << "  --version | version\n"
              << "  --build-info | build-info\n"
              << "  help\n"
              << "  policy set <module> <policy> <value>\n"
              << "  policy enable <module> <policy>\n"
              << "  policy disable <module> <policy>\n"
              << "  policy isenable <module> <policy>\n"
              << "  policy isdisable <module> <policy>\n"
              << "  policy value <module> <policy>\n"
              << "  policy severity <module> <policy>\n"
              << "  policy severity set <module> <policy> <NONE|SOFT|STANDARD|HARD|ISOLATE> (or lowercase)\n"
              << "  policy apply all\n"
              << "  policy apply <module> all\n"
              << "  policy apply <module> <policy>\n"
              << "  policy list [<module|all>]\n"
              << "  policy info restriction <module> <policy>\n"
              << "  module list\n"
              << "  device revision\n"
              << "  device root\n"
              << "  device get <id>\n"
              << "  device children <parent_id> [--all|--history|all|history]\n"
              << "  device set <id> <blocked|allowed|permanent|ignored>\n"
              << "  device ignore-hierarchy <id> <true|false|1|0|yes|no|on|off>\n"
              << "  device children-control <id> <allow|deny|inherit>\n"
              << "  device policy-status\n"
              << "  device reset <id>\n"
              << "  device check-permanent\n"
              << "  hash calc <path>\n"
              << "  incident status\n"
              << "  incident raise <soft|standard|hard|isolate>\n"
              << "  incident clear\n"
              << "  status | shutdown\n";
}

// Strict validation of the CLI severity argument against the five
// authoritative tokens the daemon accepts. Returns false for unknown values.
bool parseSeverityToken(const std::string& severity, std::string& token) {
    if (severity == "NONE" || severity == "none") {
        token = "NONE";
        return true;
    }
    if (severity == "SOFT" || severity == "soft") {
        token = "SOFT";
        return true;
    }
    if (severity == "STANDARD" || severity == "standard") {
        token = "STANDARD";
        return true;
    }
    if (severity == "HARD" || severity == "hard") {
        token = "HARD";
        return true;
    }
    if (severity == "ISOLATE" || severity == "isolate") {
        token = "ISOLATE";
        return true;
    }
    return false;
}

int print_response(const json& response) {
    bool ok = response.value("ok", false);

    if (response.contains("modules")) {
        for (const auto& module : response["modules"]) {
            if (!module.is_object() || !module.contains("name") ||
                !module["name"].is_string() || !module.contains("view") ||
                !module["view"].is_string()) {
                std::cout << "invalid module descriptor" << std::endl;
                return 1;
            }
            const std::string view = module["view"].get<std::string>();
            if (view != "standard" && view != "device" && view != "audit") {
                std::cout << "unknown module view: " << view << std::endl;
                return 1;
            }
            std::cout << module["name"].get<std::string>() << " " << view << std::endl;
        }
    }

    if (response.contains("policies")) {
        for (const auto& item : response["policies"]) {
            std::cout << item.value("module", "") << ":"
                      << item.value("submodule", "") << ":"
                      << item.value("policy", "") << " "
                      << (item.value("enabled", false) ? "ENABLE" : "DISABLE");
#ifdef FIC_MFA_V2_CLIENT
            if (item.value("policy", "") == "mfa_required") {
                for (const auto& dep : item.value("dependencies", json::array()))
                    if (dep.value("strength", "") == "recommended" && dep.value("active", false))
                        std::cout << " recommended=" << dep.at("module").get<std::string>()
                                  << ":" << dep.at("policy").get<std::string>();
            }
#endif
            std::cout << std::endl;
        }
    }

    if (!response.contains("modules") && !response.contains("policies")) {
        std::cout << response.value("message", ok ? "OK" : "ERROR") << std::endl;
    }

    return ok ? 0 : 1;
}

std::string format_policy_ref(const json& item) {
    std::ostringstream out;
    out << item.value("module", "");
    const std::string submodule = item.value("submodule", "");
    if (!submodule.empty()) {
        out << ":" << submodule;
    }
    out << ":" << item.value("policy", "");
    return out.str();
}

int print_policy_apply_response(const json& response) {
    const bool ok = response.value("ok", false);

    std::cout << response.value("message", ok ? "OK" : "ERROR") << std::endl;

    if (response.contains("summary") && response["summary"].is_object()) {
        const auto& summary = response["summary"];
        std::cout << "summary: total=" << summary.value("total", 0)
                  << ", applied=" << summary.value("applied", 0)
                  << ", failed=" << summary.value("failed", 0)
                  << ", disabled=" << summary.value("disabled", 0)
                  << ", not_found=" << summary.value("not_found", 0)
                  << std::endl;
    }

    if (response.contains("results") && response["results"].is_array()) {
        for (const auto& item : response["results"]) {
            std::cout << format_policy_ref(item) << " "
                      << item.value("status", "unknown");

            const std::string message = item.value("message", "");
            if (!message.empty()) {
                std::cout << " - " << message;
            }
            std::cout << std::endl;

            if (item.contains("diagnostics") && item["diagnostics"].is_array()) {
                for (const auto& diagnostic : item["diagnostics"]) {
                    std::cout << "  [" << diagnostic.value("timestamp", "") << "]"
                              << " [" << diagnostic.value("level", "UNKNOWN") << "]";
                    const std::string category = diagnostic.value("category", "");
                    if (!category.empty()) {
                        std::cout << " [" << category << "]";
                    }
                    std::cout << " " << diagnostic.value("message", "") << std::endl;
                }
            }
            if (item.value("diagnostics_truncated", false)) {
                std::cout << "  ... diagnostics truncated" << std::endl;
            }
        }
    }

    return ok ? 0 : 1;
}

int print_policy_restriction(const json& response, const std::string& module, const std::string& policy) {
    if (!response.value("ok", false)) {
        return print_response(response);
    }

    if (!response.contains("policies") || !response["policies"].is_array()) {
        std::cout << "policy information is unavailable" << std::endl;
        return 1;
    }

    for (const auto& item : response["policies"]) {
        if (item.value("policy", "") != policy) {
            continue;
        }

        const std::string restriction = item.value("restriction", "");
        std::cout << restriction;
        if (restriction.empty() || restriction.back() != '\n') {
            std::cout << std::endl;
        }
        return 0;
    }

    std::cout << "policy not found: " << module << " " << policy << std::endl;
    return 1;
}

int print_policy_state(const json& response, bool expectedEnabled) {
    if (!response.value("ok", false)) {
        return print_response(response);
    }
    if (!response.contains("enabled")) {
        std::cout << "policy status is unavailable" << std::endl;
        return 1;
    }

    std::cout << (response.value("enabled", false) == expectedEnabled ? "true" : "false") << std::endl;
    return 0;
}

int print_policy_value(const json& response) {
    if (!response.value("ok", false)) {
        return print_response(response);
    }
    if (!response.contains("value")) {
        std::cout << "policy value is unavailable" << std::endl;
        return 1;
    }

    std::cout << response.value("value", "") << std::endl;
    return 0;
}

int print_policy_severity(const json& response, const std::string& module,
                          const std::string& policy) {
    if (!response.value("ok", false)) {
        return print_response(response);
    }
    if (!response.contains("policies") || !response["policies"].is_array()) {
        std::cout << "policy information is unavailable" << std::endl;
        return 1;
    }
    for (const auto& item : response["policies"]) {
        if (item.value("policy", "") != policy) {
            continue;
        }
        if (!item.contains("violation_severity") ||
            !item["violation_severity"].is_string()) {
            std::cout << "violation severity is unavailable" << std::endl;
            return 1;
        }
        std::cout << item["violation_severity"].get<std::string>() << std::endl;
        return 0;
    }
    std::cout << "policy not found: " << module << " " << policy << std::endl;
    return 1;
}

fic::ipc::Client device_client()
{
    return fic::ipc::Client(fic::ipc::Endpoint::DeviceDaemon);
}

void print_device_item(const json& item)
{
    std::cout << item.value("id", 0)
              << " parent=" << item.value("parent_id", 0)
              << " subsystem=" << item.value("subsystem", "")
              << " assigned=" << item.value("control_level", "")
              << (item.value("control_explicit", true) ? "(explicit)" : "(inherited)")
              << " effective=" << item.value("effective_control_level", "")
              << " ignore_hierarchy=" << (item.value("ignore_hierarchy", false) ? "true" : "false")
              << " children_control=" << item.value("children_control", "inherit")
              << " connected=" << (item.value("connected", false) ? "true" : "false")
              << " devpath=" << item.value("devpath", "")
              << std::endl;
}

int print_device_response(const json& response)
{
    const bool ok = response.value("ok", false);
    if (!ok) {
        std::cout << response.value("message", "ERROR") << std::endl;
        if (response.contains("blockers") && response["blockers"].is_array()) {
            for (const auto& blocker : response["blockers"]) {
                std::cout << "blocker: id=" << blocker.value("device_id", 0)
                          << " source=" << blocker.value("source", "")
                          << " devpath=" << blocker.value("devpath", "")
                          << std::endl;
            }
        }
        if (response.contains("blocking_connected_devices") &&
            response["blocking_connected_devices"].is_array()) {
            for (const auto& blocker : response["blocking_connected_devices"]) {
                std::cout << "connected_device: id=" << blocker.value("device_id", 0)
                          << " subsystem=" << blocker.value("subsystem", "")
                          << " devpath=" << blocker.value("devpath", "")
                          << std::endl;
            }
        }
        return 1;
    }

    std::cout << response.value("message", "OK") << std::endl;
    if (response.contains("revision") && response["revision"].is_number_integer()) {
        std::cout << "revision=" << response["revision"].get<std::int64_t>() << std::endl;
    }
    if (response.contains("desired_policy_revision")) {
        std::cout << "desired_policy_revision="
                  << response.value("desired_policy_revision", -1) << '\n'
                  << "active_policy_revision="
                  << response.value("active_policy_revision", -1) << '\n'
                  << "policy_active="
                  << (response.value("policy_active", false) ? "true" : "false")
                  << std::endl;
    }
    if (response.contains("device") && response["device"].is_object()) {
        print_device_item(response["device"]);
    }
    if (response.contains("static_device_incident") &&
        response["static_device_incident"].is_object()) {
        const auto& incident = response["static_device_incident"];
        std::cout << "notice: the rule was applied; present static hardware "
                     "(CPU, board or memory) is now blocked and the system may "
                     "process an incident immediately"
                  << std::endl;
        if (!incident.value("ok", true)) {
            std::cout << "warning: the incident event could not be delivered; "
                         "delivery will be retried"
                      << std::endl;
        }
    }
    if (response.contains("incident") && response["incident"].is_object()) {
        const auto& incident = response["incident"];
        std::cout << "warning: the device could not be blocked; incident "
                  << (incident.value("ok", false)
                          ? "reported"
                          : "delivery failed and will be retried")
                  << std::endl;
    }
    if (response.contains("log_error")) {
        std::cout << "warning: the enforcement result could not be recorded: "
                  << response.value("log_error", "") << std::endl;
    }
    if (response.contains("children") && response["children"].is_array()) {
        for (const auto& child : response["children"]) {
            if (child.is_object()) {
                print_device_item(child);
            }
        }
    }
    if (response.contains("missing") && response["missing"].is_array()) {
        for (const auto& missing : response["missing"]) {
            std::cout << "missing: id=" << missing.value("device_id", 0)
                      << " source=" << missing.value("source", "")
                      << " devpath=" << missing.value("devpath", "")
                      << std::endl;
        }
    }
    return 0;
}

bool parse_bool_arg(const std::string& value, bool& result)
{
    if (value == "true" || value == "1" || value == "yes" || value == "on") {
        result = true;
        return true;
    }
    if (value == "false" || value == "0" || value == "no" || value == "off") {
        result = false;
        return true;
    }
    return false;
}

bool parse_device_id_arg(const std::string& text, int& deviceId)
{
    std::string error;
    if (fic::cli::parseDeviceId(text, deviceId, error)) {
        return true;
    }
    std::cerr << error << std::endl;
    return false;
}
} // namespace

#endif
int main(int argc, char* argv[]) {
#ifdef FIC_MFA_EXPERIMENT
    return mfaCommands(argc, argv);
#else
    if (argc < 2) {
        print_help();
        return 1;
    }

    fic::ipc::Client client;
    const std::string command = arg(argc, argv, 1);

    if (command == "--version" || command == "version") {
        std::cout << "fic-cli " << fic::version::PRODUCT_VERSION
                  << " ipc-api=" << fic::version::IPC_API_VERSION << std::endl;
        return 0;
    }
    if (command == "--build-info" || command == "build-info") {
        fic::version::writeBuildInfo(std::cout, "fic-cli");
        return 0;
    }

    if (command == "help") {
        print_help();
        return 0;
    }

    if (command == "mfa" && argc == 3 && arg(argc, argv, 2) == "--commands") {
#ifdef FIC_MFA_V2_CLIENT
        std::cout << "status list profile enable disable grace create replace add-key remove-key revoke token retire-orphan help\n";
#else
        std::cout << "status list create replace remove\n";
#endif
        return 0;
    }
#ifdef FIC_MFA_V2_CLIENT
    if (command == "mfa") return mfaCommands(argc, argv);
#else
    if (command == "mfa") {
        const auto operation=arg(argc,argv,2);
        if (operation=="status" && argc==3)
            return print_response(client.request({{"command","mfa_status"}}));
        if (operation=="list" && argc==3) {
            auto result=client.request({{"command","mfa_registration"},{"operation","list"}});
            if (!result.value("ok",false)) return print_response(result);
            for (const auto& row:result.at("users"))
                std::cout<<row.at("user").get<std::string>()<<'\t'
                         <<(row.value("local",false)?"local":"orphan")<<'\t'
                         <<row.at("status").get<std::string>()<<'\n';
            return 0;
        }
        if (argc!=4 || (operation!="create" && operation!="replace" && operation!="remove")) {
            print_help(); return 2;
        }
        json request={{"command","mfa_registration"},{"operation",operation},{"user",argv[3]}};
        if (operation=="remove") return print_response(client.request(request));
        const auto closeTty=[](FILE* file) { fclose(file); };
        std::unique_ptr<FILE,decltype(closeTty)> tty(fopen("/dev/tty","r+e"),closeTty);
        termios original{};
        if (!tty || tcgetattr(fileno(tty.get()),&original)) {
            std::cerr<<"Enrollment requires a private terminal\n"; return 1;
        }
        auto setup=client.request(request);
        if (!setup.value("ok",false)) return print_response(setup);
        auto hidden=original;
        hidden.c_lflag&=~ECHO;
        char input[16]{};
        if (tcsetattr(fileno(tty.get()),TCSAFLUSH,&hidden)==0) {
            fprintf(tty.get(),"TOTP SHA1 / 6 digits / 30s\nManual key: %s\nCode (empty cancels): ",
                    setup.at("manual_key").get_ref<const std::string&>().c_str());
            fflush(tty.get());
            if (!fgets(input,sizeof(input),tty.get())) input[0]=0;
            tcsetattr(fileno(tty.get()),TCSAFLUSH,&original);
            fputc('\n',tty.get());
        }
        std::string code(input);
        if (!code.empty() && code.back()=='\n') code.pop_back();
        request["operation"]=code.empty()?"cancel":"confirm";
        request["ticket"]=setup.at("ticket");
        request["code"]=code;
        return print_response(client.request(request));
    }
#endif

    if (command == "prepare-uninstall" && argc == 2) {
        return print_response(fic::ipc::Client(fic::ipc::endpoint_socket_path(fic::ipc::Endpoint::PolicyDaemon),std::chrono::minutes(10)).request({{"command", "prepare_uninstall"}}));
    }

    if (command == "status" || command == "shutdown") {
        return print_response(client.request({{"command", command}}));
    }

    if (command == "policy") {
        const std::string action = arg(argc, argv, 2);
        const std::string module = arg(argc, argv, 3);
        const std::string policy = arg(argc, argv, 4);

        if (action == "rollback" && module == "all" && argc == 4) {
            const auto response=fic::ipc::Client(fic::ipc::endpoint_socket_path(fic::ipc::Endpoint::PolicyDaemon),std::chrono::minutes(10)).request({{"command","rollback_all"}});
            const int code=print_response(response);
            if(response.contains("results"))for(const auto& result:response["results"]) {
                std::cout << result.value("policy",result.value("resource_group",result.value("domain",""))) << " "
                          << result.value("status","") << " " << result.value("message","");
                if(result.contains("mutation_id"))std::cout << " mutation_id=" << result["mutation_id"];
                if(result.contains("resource"))std::cout << " resource=" << result["resource"];
                std::cout << std::endl;
                for(const auto* detail:{"provider","password"})
                    if(result.contains(detail))std::cout << "  " << detail << ": " << result[detail].dump() << std::endl;
            }
            return code;
        }

        if (action == "info") {
            const std::string infoType = arg(argc, argv, 3);
            const std::string infoModule = arg(argc, argv, 4);
            const std::string infoPolicy = arg(argc, argv, 5);
            if (infoType != "restriction" || infoModule.empty() || infoPolicy.empty()) {
                print_help();
                return 1;
            }
            return print_policy_restriction(
                client.request({{"command", "policy_list"}, {"module", infoModule}}),
                infoModule,
                infoPolicy
            );
        }

        if (action == "set") {
            json request;
            std::string error;
            if (!fic::cli::makePolicySetRequest(
                    argc, argv, request, error)) {
                print_help();
                return 1;
            }
            return print_response(client.request(request));
        }
        if (action == "enable") {
            return print_response(client.request({{"command", "enable_policy"}, {"module", module}, {"policy", policy}}));
        }
        if (action == "disable") {
            return print_response(client.request({{"command", "disable_policy"}, {"module", module}, {"policy", policy}}));
        }
        if (action == "isenable" || action == "isdisable" || action == "value") {
            if (module.empty() || policy.empty()) {
                print_help();
                return 1;
            }
            if (action == "value") {
                return print_policy_value(client.request({{"command", "policy_value"}, {"module", module}, {"policy", policy}}));
            }
            return print_policy_state(
                client.request({{"command", action == "isenable" ? "policy_is_enabled" : "policy_is_disabled"}, {"module", module}, {"policy", policy}}),
                action == "isenable"
            );
        }
        if (action == "severity") {
            // fic-cli policy severity set <module> <policy> <severity>
            if (argc >= 4 && arg(argc, argv, 3) == "set") {
                if (argc != 7) {
                    print_help();
                    return 1;
                }
                json request;
                std::string error;
                if (!fic::cli::makePolicySeveritySetRequest(
                        argc, argv, request, error)) {
                    std::cerr << error << std::endl;
                    return 1;
                }
                return print_response(client.request(request));
            }
            // fic-cli policy severity <module> <policy>
            if (argc != 5) {
                print_help();
                return 1;
            }
            if (module.empty() || policy.empty()) {
                print_help();
                return 1;
            }
            return print_policy_severity(
                client.request({{"command", "policy_list"}, {"module", module}}),
                module, policy);
        }
        if (action == "apply") {
            if (module == "all") {
                return print_policy_apply_response(client.request({{"command", "apply_all"}}));
            }
            if (policy == "all") {
                return print_policy_apply_response(client.request({{"command", "apply_module"}, {"module", module}}));
            }
            return print_policy_apply_response(client.request({{"command", "apply_policy"}, {"module", module}, {"policy", policy}}));
        }
        if (action == "list") {
            return print_response(client.request({{"command", "policy_list"}, {"module", module.empty() ? "all" : module}}));
        }
    }

    if (command == "module" && arg(argc, argv, 2) == "list") {
        return print_response(client.request({{"command", "module_list"}}));
    }

    if (command == "device") {
        const std::string action = arg(argc, argv, 2);
        fic::ipc::Client devices = device_client();

        if (action == "revision") {
            return print_device_response(devices.request({{"command", "device_tree_revision"}}));
        }
        if (action == "policy-status") {
            return print_device_response(devices.request({{"command", "device_policy_status"}}));
        }
        if (action == "root") {
            return print_device_response(devices.request({{"command", "device_root"}}));
        }
        if (action == "get") {
            const std::string id = arg(argc, argv, 3);
            int deviceId = 0;
            if (!parse_device_id_arg(id, deviceId)) {
                return 1;
            }
            return print_device_response(devices.request({{"command", "device_get"}, {"device_id", deviceId}}));
        }
        if (action == "children") {
            const std::string id = arg(argc, argv, 3);
            const std::string mode = arg(argc, argv, 4);
            const bool includeDisconnected = mode == "--all" || mode == "--history" || mode == "all" || mode == "history";
            if (!mode.empty() && !includeDisconnected) {
                print_help();
                return 1;
            }
            int parentId = 0;
            if (!parse_device_id_arg(id, parentId)) {
                return 1;
            }
            return print_device_response(devices.request({
                {"command", "device_children"},
                {"parent_id", parentId},
                {"include_disconnected", includeDisconnected}
            }));
        }
        if (action == "set") {
            const std::string id = arg(argc, argv, 3);
            const std::string level = arg(argc, argv, 4);
            if (level.empty()) {
                print_help();
                return 1;
            }
            int deviceId = 0;
            if (!parse_device_id_arg(id, deviceId)) {
                return 1;
            }
            return print_device_response(devices.request({{"command", "device_update_control_level"}, {"device_id", deviceId}, {"control_level", level}}));
        }
        if (action == "ignore-hierarchy") {
            const std::string id = arg(argc, argv, 3);
            bool ignoreHierarchy = false;
            if (!parse_bool_arg(arg(argc, argv, 4), ignoreHierarchy)) {
                print_help();
                return 1;
            }
            int deviceId = 0;
            if (!parse_device_id_arg(id, deviceId)) {
                return 1;
            }
            return print_device_response(devices.request({{"command", "device_update_ignore_hierarchy"}, {"device_id", deviceId}, {"ignore_hierarchy", ignoreHierarchy}}));
        }
        if (action == "children-control") {
            const std::string id = arg(argc, argv, 3);
            const std::string level = arg(argc, argv, 4);
            if (level != "allow" && level != "deny" && level != "inherit") {
                print_help();
                return 1;
            }
            int deviceId = 0;
            if (!parse_device_id_arg(id, deviceId)) {
                return 1;
            }
            return print_device_response(devices.request({
                {"command", "device_update_children_control"},
                {"device_id", deviceId},
                {"children_control", level}
            }));
        }
        if (action == "reset") {
            const std::string id = arg(argc, argv, 3);
            int deviceId = 0;
            if (!parse_device_id_arg(id, deviceId)) {
                return 1;
            }
            return print_device_response(devices.request({{"command", "device_reset_control"}, {"device_id", deviceId}}));
        }
        if (action == "check-permanent") {
            return print_device_response(devices.request({{"command", "device_check_permanent"}}));
        }
    }

    if (command == "hash" && arg(argc, argv, 2) == "calc") {
        const std::string path = arg(argc, argv, 3);
        if (path.empty()) {
            print_help();
            return 1;
        }
        return print_response(client.request({{"command", "calc_hash"}, {"value", path}}));
    }

    if (command == "incident") {
        const std::string action = arg(argc, argv, 2);
        if (action == "status") {
            return print_response(
                client.request({{"command", "incident_status"}}));
        }
        if (action == "clear") {
            return print_response(
                client.request({{"command", "incident_clear"}}));
        }
        if (action == "raise") {
            const std::string severity = arg(argc, argv, 3);
            if (severity != "soft" && severity != "standard" &&
                severity != "hard" && severity != "isolate") {
                std::cerr << "incident raise requires one of: "
                          << "soft, standard, hard, isolate" << std::endl;
                return 1;
            }
            // The severity travels to the daemon as its authoritative token;
            // the daemon parses it strictly, so the CLI never has to decide
            // what a severity means.
            std::string token;
            parseSeverityToken(severity, token);
            return print_response(client.request({
                {"command", "incident_raise"},
                {"value", token}
            }));
        }
        std::cerr << "Unknown incident action: " << action << std::endl;
        print_help();
        return 1;
    }

    std::cout << "Unknown command" << std::endl;
    print_help();
    return 1;
#endif
}
