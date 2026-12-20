#include "modules/oss/display_manager/DisplayManagerInventory.h"
#include <fic/core/fs/AtomicFileWriter.h>
#include <algorithm>
#include <sstream>
#ifdef FIC_MFA_DM_TESTS
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <memory>
#include <systemd/sd-bus.h>
#endif

using fic::platform::ExecutableId;
namespace {
std::map<std::string, std::string> properties(const std::string& text) {
    std::map<std::string, std::string> p;
    std::istringstream in(text); std::string line;
    while (std::getline(in, line)) {
        auto at = line.find('='); if (at != std::string::npos) p[line.substr(0, at)] = line.substr(at+1);
    }
    return p;
}
constexpr std::size_t kUnitPropertyBatchSize = 32;
constexpr const char* kUnitProperties =
    "--property=Id,Names,LoadState,ActiveState,Description,ExecStart,UnitFileState";
using UnitProperties = std::map<std::string, std::string>;

bool parseUnitBatch(const std::string& output, const std::vector<std::string>& requested,
                    std::map<std::string, UnitProperties>& results, std::string& error,
                    bool& aliasesChanged) {
    results.clear();
    error.clear();
    aliasesChanged = false;
    const auto fail = [&](const std::string& detail) {
        error = "invalid systemctl show batch: " + detail;
        return false;
    };
    if (output.empty() || output.back() != '\n') return fail("empty or truncated output");
    std::map<std::string, UnitProperties> identities;
    UnitProperties block;
    const auto finish = [&]() {
        if (block.empty()) return true;
        for (const auto* field : {"Id", "Names", "Description", "LoadState", "ActiveState", "UnitFileState"})
            if (!block.count(field)) return fail(std::string("missing ") + field);
        if (block.at("Id").empty() || block.at("ActiveState").empty() ||
            block.at("LoadState").empty()) return fail("empty identity/state");
        // systemctl omits an empty ExecStart even for a loaded service.
        // The existing classifier treats that as an empty executable.
        std::istringstream input(block.at("Names"));
        std::set<std::string> names;
        std::string name;
        while (input >> name) names.insert(name);
        if (!names.count(block.at("Id"))) return fail("Id absent from Names");
        bool matched = false;
        for (const auto& unit : requested) matched = matched || names.count(unit);
        if (!matched) return fail("unsolicited unit");
        block["Names"].clear();
        for (const auto& alias : names) {
            if (!block["Names"].empty()) block["Names"] += ' ';
            block["Names"] += alias;
        }
        const auto [found, inserted] = identities.emplace(block.at("Id"), block);
        if (!inserted && found->second != block) {
            std::string fields;
            for (const auto& [key,value] : block) {
                const auto existing = found->second.find(key);
                if (existing == found->second.end() || existing->second != value) fields += " " + key;
            }
            if (found->second.count("ExecStart") && !block.count("ExecStart")) fields += " ExecStart";
            aliasesChanged = fields == " Names";
            return fail("conflicting duplicate Id " + block.at("Id") + ", properties:" + fields);
        }
        block.clear();
        return true;
    };
    std::istringstream input(output);
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty()) {
            if (!finish()) return false;
            continue;
        }
        const auto separator = line.find('=');
        if (separator == std::string::npos || separator == 0)
            return fail("malformed property");
        const auto key = line.substr(0,separator);
        const auto value = line.substr(separator+1);
        if (key == "ExecStart") {
            // systemctl prints one line per command on older releases.
            // Preserve the existing classifier's last-command projection.
            block.insert_or_assign(key, value);
        } else if (!block.emplace(key,value).second) {
            return fail("repeated property");
        }
    }
    if (!finish()) return false;
    for (const auto& unit : requested) {
        for (const auto& [id, values] : identities) {
            std::istringstream names(values.at("Names"));
            std::string name;
            while (names >> name) {
                if (name != unit) continue;
                if (!results.emplace(unit, values).second) return fail("ambiguous requested identity");
                break;
            }
        }
        if (!results.count(unit)) return fail("missing response for " + unit);
    }
    return true;
}
// list-unit-files includes templates; only concrete instances have runtime
// properties. Keep malformed lookalikes on the ordinary fail-closed path.
bool uninstantiatedServiceTemplate(const std::string& unit) {
    const auto at = unit.find('@');
    if (at == std::string::npos || at == 0 || unit.size() > 255 ||
        unit.substr(at) != "@.service") return false;
    return std::all_of(unit.begin(), unit.begin() + at, [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == ':' || c == '-' ||
            c == '_' || c == '.' || c == '\\';
    });
}
bool active(const std::string& s) { return s == "active" || s == "activating" || s == "reloading"; }

#ifdef FIC_MFA_DM_TESTS
ProcessResult busFailure(int status) {
    ProcessResult result;
    result.timedOut = status == -ETIMEDOUT;
    result.error = std::strerror(-status);
    result.exitCode = 1;
    return result;
}

using Bus = std::unique_ptr<sd_bus, decltype(&sd_bus_unref)>;
using Message = std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)>;

int connectInventoryBus(Bus& bus) {
    sd_bus* connection = nullptr;
    int status = sd_bus_new(&connection);
    bus.reset(connection);
    if (status < 0 ||
        (status = sd_bus_set_address(bus.get(), "unix:path=/run/dbus/system_bus_socket")) < 0 ||
        (status = sd_bus_set_bus_client(bus.get(), 1)) < 0 ||
        (status = sd_bus_set_method_call_timeout(bus.get(), 5000000)) < 0) return status;
    return sd_bus_start(bus.get());
}

bool inventoryField(std::string_view field) {
    return field.size() <= 256 && field.find_first_of(" \t\r\n") == std::string_view::npos;
}

ProcessResult listManagerUnitFiles(sd_bus* bus) {
    ProcessResult result;
    result.started = true;
    sd_bus_message* reply = nullptr;
    int status = sd_bus_call_method(bus, "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
        "ListUnitFiles", nullptr, &reply, nullptr);
    std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)> response(reply, sd_bus_message_unref);
    if (status < 0) return busFailure(status);
    status = sd_bus_message_enter_container(response.get(), 'a', "(ss)");
    if (status <= 0) return busFailure(status == 0 ? -EBADMSG : status);

    const char* path = nullptr;
    const char* state = nullptr;
    std::size_t entries = 0;
    while ((status = sd_bus_message_read(response.get(), "(ss)", &path, &state)) > 0) {
        const auto unitPath = std::filesystem::path(path).filename();
        if (unitPath.extension() != ".service") continue;
        const auto name = unitPath.string();
        if (++entries > 2048 || name.size() > 256 ||
            name.find_first_of(" \t\r\n") != std::string::npos ||
            std::string_view(state).find_first_of(" \t\r\n") != std::string_view::npos) {
            return busFailure(-EBADMSG);
        }
        result.standardOutput += name + " " + state + "\n";
    }
    if (status < 0 || (status = sd_bus_message_exit_container(response.get())) < 0)
        return busFailure(status);
    result.exitCode = 0;
    return result;
}
ProcessResult listLoadedServices(sd_bus* bus) {
    sd_bus_message* reply = nullptr;
    int status = sd_bus_call_method(bus, "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
        "ListUnitsByPatterns", nullptr, &reply, "asas", 0, 1, "*.service");
    Message response(reply, sd_bus_message_unref);
    if (status < 0) return busFailure(status);
    status = sd_bus_message_enter_container(response.get(), 'a', "(ssssssouso)");
    if (status <= 0) return busFailure(status < 0 ? status : -EBADMSG);
    ProcessResult result;
    result.started = true;
    const char* unit = nullptr;
    std::set<std::string> units;
    while ((status = sd_bus_message_enter_container(response.get(), 'r', "ssssssouso")) > 0) {
        if (sd_bus_message_read(response.get(), "s", &unit) <= 0 ||
            sd_bus_message_skip(response.get(), "sssssouso") <= 0 ||
            sd_bus_message_exit_container(response.get()) < 0 ||
            !inventoryField(unit) || std::filesystem::path(unit).extension() != ".service" ||
            !units.insert(unit).second || units.size() > 2048) return busFailure(-EBADMSG);
        result.standardOutput += std::string(unit) + '\n';
    }
    if (status < 0 || (status = sd_bus_message_exit_container(response.get())) < 0)
        return busFailure(status);
    result.exitCode = 0;
    return result;
}

ProcessResult listLogindSessions(sd_bus* bus) {
    sd_bus_message* reply = nullptr;
    int status = sd_bus_call_method(bus, "org.freedesktop.login1",
        "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
        "ListSessions", nullptr, &reply, nullptr);
    Message response(reply, sd_bus_message_unref);
    if (status < 0) return busFailure(status);
    status = sd_bus_message_enter_container(response.get(), 'a', "(susso)");
    if (status <= 0) return busFailure(status < 0 ? status : -EBADMSG);
    ProcessResult result;
    result.started = true;
    const char* id = nullptr;
    std::set<std::string> sessions;
    while ((status = sd_bus_message_enter_container(response.get(), 'r', "susso")) > 0) {
        if (sd_bus_message_read(response.get(), "s", &id) <= 0 ||
            sd_bus_message_skip(response.get(), "usso") <= 0 ||
            sd_bus_message_exit_container(response.get()) < 0 ||
            !inventoryField(id) || !*id || !sessions.insert(id).second ||
            sessions.size() > 2048) return busFailure(-EBADMSG);
        result.standardOutput += std::string(id) + '\n';
    }
    if (status < 0 || (status = sd_bus_message_exit_container(response.get())) < 0)
        return busFailure(status);
    result.exitCode = 0;
    return result;
}

ProcessResult inspectLogindSession(sd_bus* bus, const std::string& id) {
    sd_bus_message* reply = nullptr;
    int status = sd_bus_call_method(bus, "org.freedesktop.login1",
        "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
        "GetSession", nullptr, &reply, "s", id.c_str());
    Message response(reply, sd_bus_message_unref);
    if (status < 0) return busFailure(status);
    const char* path = nullptr;
    status = sd_bus_message_read(response.get(), "o", &path);
    if (status <= 0) return busFailure(status < 0 ? status : -EBADMSG);
    ProcessResult result;
    result.started = true;
    for (const auto* key : {"Class", "Service"}) {
        char* value = nullptr;
        status = sd_bus_get_property_string(bus, "org.freedesktop.login1", path,
            "org.freedesktop.login1.Session", key, nullptr, &value);
        const std::unique_ptr<char, decltype(&std::free)> property(value, std::free);
        if (status < 0) return busFailure(status);
        if (!value || !inventoryField(value)) return busFailure(-EBADMSG);
        result.standardOutput += std::string(key) + '=' + value + '\n';
        if (std::string_view(key) == "Class" && std::string_view(value) != "greeter") break;
    }
    result.exitCode = 0;
    return result;
}
#endif
}
SystemDisplayManagerInventory::SystemDisplayManagerInventory(
    const fic::platform::PlatformExecutableResolver& executables,
    fic::platform::DisplayManagerPlatformConfig config, DisplayManagerUnitFileSource source)
    : SystemDisplayManagerInventory([&executables](ExecutableId id, const std::vector<std::string>& args) {
        std::filesystem::path path; std::string error;
        if (!executables.resolve(id, path, error)) { ProcessResult r; r.error = error; return r; }
        ProcessOptions options; options.clearEnvironment = true;
        options.environment = {{"LC_ALL", "C"}, {"PATH", "/usr/sbin:/usr/bin:/sbin:/bin"}};
        return ProcessExecutor::execute(path.string(), args, options);
    }, std::move(config),source) {
#ifdef FIC_MFA_DM_TESTS
    useLiveTransport_ = source == DisplayManagerUnitFileSource::SystemManager;
#endif
    executableProof_ = [&executables](const std::string& manager,std::string& error) {
        std::filesystem::path path;
        const auto id = manager=="SDDM"?ExecutableId::Sddm:manager=="GDM"?ExecutableId::Gdm:ExecutableId::LightDm;
        return executables.resolve(id,path,error);
    };
    unitExecutableProof_ = [&executables](const std::string& manager,const std::string& observed) {
        std::filesystem::path trusted;std::string error;std::error_code ec;
        const auto id=manager=="SDDM"?ExecutableId::Sddm:manager=="GDM"?ExecutableId::Gdm:ExecutableId::LightDm;
        return executables.resolve(id,trusted,error) &&
            std::filesystem::equivalent(trusted,observed,ec) && !ec;
    };
}
SystemDisplayManagerInventory::SystemDisplayManagerInventory(Run run,
    fic::platform::DisplayManagerPlatformConfig config, DisplayManagerUnitFileSource source)
    : run_(std::move(run)), config_(std::move(config)), unitFileSource_(source) {}
std::string SystemDisplayManagerInventory::canonicalName(const std::string& identity) {
    auto name = std::filesystem::path(identity).filename().string();
    if (name == "sddm" || name == "sddm.service" || name == "SDDM") return "SDDM";
    if (name == "gdm" || name == "gdm3" || name == "gdm.service" || name == "gdm3.service" || name == "GDM") return "GDM";
    if (name == "lightdm" || name == "lightdm.service" || name == "LIGHTDM") return "LIGHTDM";
    return {};
}
bool SystemDisplayManagerInventory::inspect(DisplayManagerSnapshot& result, std::string& error,
    DisplayManagerInventoryMode mode) const {
    result = {};
    for (const auto* name : {"SDDM", "GDM", "LIGHTDM"}) result.managers[name] = {};
#ifdef FIC_MFA_DM_TESTS
    Bus bus(nullptr, sd_bus_unref);
    const auto run = [&](ExecutableId id, const std::vector<std::string>& args) {
        const bool systemdList = id == ExecutableId::Systemctl && !args.empty() &&
            (args.front() == "list-unit-files" || args.front() == "list-units");
        const bool logindRead = id == ExecutableId::Loginctl && !args.empty() &&
            (args.front() == "list-sessions" || (args.front() == "show-session" && args.size() > 1));
        if (!useLiveTransport_ || (!systemdList && !logindRead)) return run_(id, args);
        if (!bus) {
            const int status = connectInventoryBus(bus);
            if (status < 0) return busFailure(status);
        }
        if (systemdList)
            return args.front() == "list-unit-files" ? listManagerUnitFiles(bus.get()) : listLoadedServices(bus.get());
        return args.front() == "list-sessions" ? listLogindSessions(bus.get()) : inspectLogindSession(bus.get(), args[1]);
    };
#else
    const auto& run = run_;
#endif
    const auto query = [&](ExecutableId id, const std::vector<std::string>& args, std::string& output) {
        const auto r = run(id, args);
        if (!r.success()) {
            error = std::string("DM inventory ") + fic::platform::executableIdName(id) +
                (args.empty() ? "" : " " + args.front()) +
                (r.timedOut ? " timed out" : " failed (exit " + std::to_string(r.exitCode) + ")") +
                ": " + r.error + r.standardError;
            return false;
        }
        output = r.standardOutput; return true;
    };
    std::string output;
    std::string line;
    if (mode == DisplayManagerInventoryMode::InstalledAndRuntime) {
        const auto packageArgs = config_.packageManagerKind == fic::platform::PackageManagerKind::Dpkg
            ? std::vector<std::string>{"--show", "--showformat=${binary:Package}\t${db:Status-Status}\n"}
            : std::vector<std::string>{"-qa", "--qf", "%{NAME}\tinstalled\n"};
        if(!query(ExecutableId::PackageQuery,packageArgs,output))return false;
        std::istringstream packages(output);
        while(std::getline(packages,line)) {
            const auto tab=line.find('\t');if(tab==std::string::npos){error="incomplete native package inventory";return false;}
            auto name=line.substr(0,tab);const auto architecture=name.find(':');if(architecture!=std::string::npos)name=name.substr(0,architecture);
            const auto dm=canonicalName(name);
            if(!dm.empty() && line.substr(tab+1)=="installed")result.managers[dm].installed=true;
        }
    }
    // Enumerate actual unit files and loaded units. Querying nonexistent
    // well-known names can itself fail and must not turn a proven headless
    // inventory into an infrastructure error. Alias selection is read from
    // complete unit-file enumeration and each loaded unit Names property.
    std::set<std::string> units;
    // Unit inventory needs its own command output after package enumeration.
    std::vector<std::string> unitFiles{"list-unit-files", "--type=service", "--no-legend", "--no-pager"};
    if (unitFileSource_ == DisplayManagerUnitFileSource::Filesystem)
        unitFiles.insert(unitFiles.begin(),"--root=/");
    if (!query(ExecutableId::Systemctl, unitFiles, output)) return false;
    std::istringstream files(output);
    while (std::getline(files,line)) {
        std::istringstream row(line); std::string unit, state; row >> unit >> state;
        if (unit.empty()) continue;
        if (unit.find('/') != std::string::npos || unit.front() == '-' || unit.size() > 256) { error = "invalid service identity"; return false; }
        if (uninstantiatedServiceTemplate(unit)) continue;
        units.insert(unit);
        auto dm = canonicalName(unit);
        if (!dm.empty() && (state == "enabled" || state == "enabled-runtime")) result.managers[dm].selected = true;
    }
    if (!query(ExecutableId::Systemctl, {"list-units", "--all", "--type=service", "--no-legend", "--no-pager", "--plain"}, output)) return false;
    std::istringstream loaded(output);
    while (std::getline(loaded, line)) { std::istringstream row(line); std::string unit; row >> unit;
        if (!unit.empty()) units.insert(unit); }
    if (units.size() > 2048) { error = "DM inventory service limit exceeded"; return false; }
    for (const auto& unit : units) {
        if (unit.find('/') != std::string::npos || unit.front() == '-' || unit.size() > 256) {
            error = "invalid service identity"; return false;
        }
    }
    const std::vector<std::string> orderedUnits(units.begin(), units.end());
    for (std::size_t offset = 0; offset < orderedUnits.size(); offset += kUnitPropertyBatchSize) {
        const auto end = std::min(orderedUnits.size(), offset + kUnitPropertyBatchSize);
        const std::vector<std::string> batch(orderedUnits.begin() + offset, orderedUnits.begin() + end);
        std::vector<std::string> args{"show"};
        args.insert(args.end(), batch.begin(), batch.end());
        args.insert(args.end(), {"--no-pager", kUnitProperties});
        if (!query(ExecutableId::Systemctl, args, output)) return false;
        std::map<std::string, UnitProperties> replies;
        bool aliasesChanged = false;
        if (!parseUnitBatch(output,batch,replies,error,aliasesChanged)) {
            // Loading an alias during live enumeration can extend Names for
            // later responses. Admit only a new complete, consistent read.
            if (!aliasesChanged || unitFileSource_ != DisplayManagerUnitFileSource::SystemManager ||
                !query(ExecutableId::Systemctl,args,output) ||
                !parseUnitBatch(output,batch,replies,error,aliasesChanged)) return false;
        }
        for (const auto& unit : batch) {
            const auto& p = replies.at(unit);
            if (p.at("LoadState") == "not-found") continue;
            if (p.at("LoadState") != "loaded" && p.at("LoadState") != "masked") { error = "unclassifiable service: " + unit; return false; }
            auto get = [&](const char* k) { auto it=p.find(k); return it==p.end()?std::string():it->second; };
            std::string dm = canonicalName(get("Id"));
            const auto names = get("Names");
            const bool alias = unit == "display-manager.service" || names.find("display-manager.service") != std::string::npos;
            const bool running = active(p.at("ActiveState"));
            const auto description = get("Description");
            std::string lower = description; std::transform(lower.begin(),lower.end(),lower.begin(),[](unsigned char c){return std::tolower(c);});
            const bool candidate = alias || !dm.empty() || lower.find("display manager") != std::string::npos ||
                unit == "xdm.service" || unit == "lxdm.service" || unit == "greetd.service";
            // A differently named unit invoking a known DM is still a DM; unit
            // identity and executable must agree and custom config arguments fail closed.
            const auto exec = get("ExecStart");
            auto at = exec.find("path="); std::string executable;
            if (at != std::string::npos) { at += 5; auto end=exec.find_first_of(" ;}",at); executable=exec.substr(at,end-at); }
            const auto executableDm = canonicalName(executable);
            if (!candidate && executableDm.empty()) continue;
            if (dm.empty()) dm = executableDm;
            if (dm.empty() || (!executableDm.empty() && executableDm != dm) || exec.find("--config") != std::string::npos ||
                exec.find(" -c ") != std::string::npos || (!exec.empty() && executableDm.empty()) ||
                (running && executableDm.empty()) ||
                (!dm.empty() && !executable.empty() && unitExecutableProof_ && !unitExecutableProof_(dm,executable))) {
                if (!dm.empty()) result.managers[dm].configurationSupported = false;
                if (alias || running || get("UnitFileState") == "enabled") result.unknownSelectedOrRunning.push_back(unit);
                continue;
            }
            auto& state = result.managers[dm]; state.installed = true;
            state.running = state.running || running; state.selected = state.selected || alias;
        }
    }
    // Debian/Ubuntu's selected executable is independent of the systemd alias.
    if (!config_.defaultDisplayManagerPath.empty()) {
        std::error_code ec; const bool exists = std::filesystem::exists(config_.defaultDisplayManagerPath, ec);
        if (ec) { error = ec.message(); return false; }
        if (exists) {
            AtomicTargetState state;
            if (!AtomicFileWriter::captureTargetState(config_.defaultDisplayManagerPath.string(), state, &error) ||
                state.owner != 0 || (state.mode & 0022)) { error = "unsafe selected DM file: " + error; return false; }
            std::istringstream in(state.content); std::string executable, extra; in >> executable >> extra;
            const auto dm = canonicalName(executable);
            if (!extra.empty() || dm.empty()) result.unknownSelectedOrRunning.push_back("selected executable: " + executable);
            else result.managers[dm].selected = true;
        }
    }
    // Independently launched greeters are visible through logind, even if
    // no display-manager.service alias or recognizable service is present.
    if (!query(ExecutableId::Loginctl, {"list-sessions", "--no-legend", "--no-pager"}, output)) return false;
    std::istringstream sessions(output); std::vector<std::string> ids;
    while (std::getline(sessions,line)) { std::istringstream row(line); std::string id; row >> id; if (!id.empty()) ids.push_back(id); }
    for (const auto& id : ids) {
        if (id.find('/') != std::string::npos || id.front()=='-') { error="invalid session identity"; return false; }
        if (!query(ExecutableId::Loginctl, {"show-session",id,"--property=Class", "--property=Service", "--no-pager"},output)) return false;
        const auto p=properties(output);
        if (!p.count("Class") || p.at("Class").empty()) { error="incomplete greeter inventory: missing Class"; return false; }
        if (p.at("Class") != "greeter") continue;
        if (!p.count("Service") || p.at("Service").empty()) { error="incomplete greeter inventory: missing Service"; return false; }
        auto dm = canonicalName(p.at("Service"));
        if (p.at("Service") == "sddm-greeter") dm="SDDM";
        if (p.at("Service") == "gdm-launch-environment") dm="GDM";
        if (p.at("Service") == "lightdm-greeter") dm="LIGHTDM";
        if (dm.empty()) result.unknownSelectedOrRunning.push_back("greeter " + id + ": " + p.at("Service"));
        else { result.managers[dm].running=true; result.managers[dm].installed=true; }
    }
    if(executableProof_) for(const auto& [manager,state]:result.managers) if((mode == DisplayManagerInventoryMode::InstalledAndRuntime
        ? state.installed : (state.selected || state.running)) && !executableProof_(manager,error)) {
        error="installed DM executable unavailable/untrusted: "+manager+": "+error;return false;
    }
    result.complete=true; error.clear(); return true;
}
