#include "SystemLogin.h"
#include "PreflightReason.h"
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
#include "PolkitRuntime.h"
#endif
#ifdef FIC_MFA_V2_BACKEND
#include "incident/PamIncidentAccessGateVerifier.h"
#endif
#ifdef FIC_MFA_V2_SSH
#include "modules/net/ssh/SshMfaPolicy.h"
#include "service/ssh/SshVerifiedActivationAdapter.h"
#endif
#ifdef FIC_MFA_V2_VNC
#include "ManagedVnc.h"
#endif
#ifdef FIC_MFA_V2_UNLOCK
#include "pam-modules/UnlockTotp.h"
#endif

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <nlohmann/json.hpp>
#include <sstream>
#include <syslog.h>
#include <tuple>
#include <unistd.h>

#ifdef FIC_MFA_V2_DM
#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamNopasswdloginPackageProof.h"
#include "modules/oss/display_manager/DisplayManagerConfigTransaction.h"
#include <fic/core/process/ProcessExecutor.h>
#endif

namespace fic::identity::pam::mfa_v2::admin {
namespace {
using Path = std::filesystem::path;
using Json = nlohmann::json;
using fic::core::SecureStateReadStatus;

const Path login = "/etc/pam.d/login";
const Path nss = "/etc/nsswitch.conf";
const Path vendorPolkit = "/usr/lib/pam.d/polkit-1";
constexpr char polkitHelper[] = "/usr/libexec/polkit-agent-helper-1";
constexpr std::array<std::string_view,13> routes{
    "login", "su", "sudo", "sudo-i", "polkit-1", "lightdm", "sddm", "gdm-password",
    "xfce4-screensaver", "kde", "kde-fingerprint", "xrdp-sesman", "tigervnc"
};
const Path vendorKde = "/usr/lib/pam.d/kde";
#ifdef FIC_MFA_V2_DM
bool managedTigerVncAbsent();
std::string gdmConfigurationGraph();
#endif

Path serviceFile(const std::string& service) {
    return login.parent_path() / service;
}

bool localSystemHost(bool sshSupported) {
    const auto absent = [](const char* path) {
        std::error_code error;
        const auto status = std::filesystem::symlink_status(path, error);
        return status.type() == std::filesystem::file_type::not_found &&
               (!error || error == std::errc::no_such_file_or_directory);
    };
    // When enabled, SSH has its own package, ownership and live proof in Authority.
    if (!sshSupported &&
        (!absent("/usr/sbin/sshd") || !absent("/usr/bin/sshd"))) return false;
    for (const auto* path : {"/usr/sbin/lightdm",
             "/usr/bin/sddm", "/usr/sbin/gdm3", "/usr/sbin/gdm",
             "/usr/sbin/xrdp", "/usr/sbin/xrdp-sesman", "/usr/bin/Xtigervnc",
             "/etc/systemd/system/display-manager.service"}) {
        if (!absent(path)) return false;
    }
    return true;
}

std::vector<std::string> installedRoutes() {
    std::vector<std::string> result{"login"};
    if (std::filesystem::exists("/usr/bin/su")) result.emplace_back("su");
    if (std::filesystem::exists("/usr/bin/sudo")) {
        result.emplace_back("sudo");
        result.emplace_back("sudo-i");
    }
    if (SystemLogin::polkitInstalled()) result.emplace_back("polkit-1");
#ifdef FIC_MFA_V2_DM
    if (std::filesystem::exists("/usr/sbin/lightdm")) result.emplace_back("lightdm");
    if (std::filesystem::exists("/usr/bin/sddm")) result.emplace_back("sddm");
    if (std::filesystem::exists("/usr/sbin/gdm3")) result.emplace_back("gdm-password");
    if (std::filesystem::exists("/usr/sbin/xrdp") || std::filesystem::exists("/usr/sbin/xrdp-sesman"))
        result.emplace_back("xrdp-sesman");
#endif
#ifdef FIC_MFA_V2_UNLOCK
    if (std::filesystem::exists("/usr/bin/xfce4-screensaver")) result.emplace_back("xfce4-screensaver");
    if (std::filesystem::exists(vendorKde)) {
        result.emplace_back("kde-fingerprint");
        result.emplace_back("kde");
    }
#endif
#ifdef FIC_MFA_V2_VNC
    if (!managedTigerVncAbsent()) result.emplace_back("tigervnc");
#endif
    return result;
}

fic::platform::PlatformProfile platform() {
    auto profile = fic::platform::makeBuildPlatformProfile();
    profile.pam.configDirectories = {login.parent_path()};
    profile.pam.moduleDirectories = {"/usr/lib/" FIC_SYSTEM_MULTIARCH "/security"};
    return profile;
}

#ifdef FIC_MFA_V2_DM
std::optional<std::string> displayManagerGraph(
    const std::vector<std::string>& services, std::string& error,
    std::string& failedService, const char*& stage) {
    stage = "inventory";
    failedService = "display-manager";
    const auto profile = platform();
    const fic::platform::PlatformExecutableResolver executables(profile.executables);
    // Native SDDM workers exhausted the deadline during systemctl's offline
    // filesystem walk. Ask the live system manager for the same inventory.
    const SystemDisplayManagerInventory inventory(executables,profile.displayManager,
        DisplayManagerUnitFileSource::SystemManager);
    DisplayManagerSnapshot snapshot;
    if (!inventory.inspect(snapshot,error) || !snapshot.complete) return {};
    if (!snapshot.unknownSelectedOrRunning.empty()) {
        error = "unproven active or selected display manager";
        return {};
    }
    const std::map<std::string,std::string> routes{
        {"LIGHTDM","lightdm"},{"SDDM","sddm"},{"GDM","gdm-password"}
    };
    std::vector<std::string> managers;
    for (const auto& [manager, state] : snapshot.managers) {
        if (!state.installed && !state.selected && !state.running) continue;
        const auto route = routes.find(manager);
        if (route != routes.end()) failedService = route->second;
        else failedService = "display-manager";
        if (route == routes.end() || !state.configurationSupported || !state.installed ||
            !std::count(services.begin(),services.end(),route->second)) {
            error = "unsupported or uncovered display manager: " + manager;
            return {};
        }
        managers.push_back(manager);
    }
    for (const auto& [manager, service] : routes) {
        if (bool(std::count(services.begin(),services.end(),service)) != snapshot.managers.at(manager).installed) {
            failedService = service;
            error = manager + " package and PAM scope disagree";
            return {};
        }
    }
    if (managers.empty()) return std::string{};

    failedService = "display-manager";
    stage = "lock-directory";
    const auto product = fic::core::FicProductPaths::production();
    const auto lock = product.runtimeDir/"display-manager-config.lock";
    const int parent = fic::core::openRootControlledDirectory(lock.parent_path(),error);
    if (parent < 0) return {};
    close(parent);
    rollback::MutationJournal journal(product.mutationJournalFile);
    const auto missing = [](const Path& path) {
        std::error_code ec;
        return std::filesystem::symlink_status(path,ec).type() == std::filesystem::file_type::not_found;
    };
    const bool virgin = missing(product.mutationJournalFile) && missing(journal.witnessPath());
    stage = "journal";
    if (!(virgin ? journal.load(error) : journal.validatePersistentStateReadOnly(error))) return {};
    const DisplayManagerConfigTransaction transaction(executables,profile.displayManager,lock.string());
    PamNopasswdloginTransaction passwordLogin(productionNopasswdloginOptions(profile.pam),journal);
    stage = "nopasswdlogin";
    if (!passwordLogin.verifyDisabled(error)) {
        for (const auto& service : services)
            if (error.find(service + ": passwordless authentication not excluded.") == 0) {
                failedService = service;
                break;
            }
        return {};
    }
    std::string graph;
    for (const auto& manager : managers) {
        std::string digest;
        failedService = routes.at(manager);
        stage = "password-route";
        if (!transaction.provePasswordRoute(manager,journal,digest,error)) return {};
        graph += digest;
        if (manager == "GDM") {
            const auto configuration = gdmConfigurationGraph();
            if (configuration.empty()) {
                error = "GDM password-only greeter and locker settings are unproven";
                return {};
            }
            graph += configuration;
        }
    }
    return graph;
}
#endif

fic::core::SecureStateReadResult readFile(const Path& path, bool secret = false) {
    std::string detail;
    const int dir = fic::core::openRootControlledDirectory(path.parent_path(), detail);
    if (dir < 0) return {};
    close(dir);
    fic::core::SecureStateFileExpectation expectation;
    expectation.owner = expectation.group = 0;
    expectation.exactMode = secret ? 0600 : 0644;
    expectation.requireSingleLink = true;
    return fic::core::readSecureFileBounded(path, expectation, 65536);
}

#ifdef FIC_MFA_V2_DM
std::string gdmConfigurationGraph() {
    const Path profiles = "/etc/dconf/profile";
    const auto greeter = readFile(profiles/"gdm");
    const auto debianGreeter = readFile(profiles/"Debian-gdm");
    const auto user = readFile(profiles/"user");
    constexpr std::string_view profile = "user-db:user\nsystem-db:local\n";
    if (greeter.status != SecureStateReadStatus::Proven || greeter.content != profile ||
        debianGreeter.status != SecureStateReadStatus::Proven || debianGreeter.content != profile ||
        user.status != SecureStateReadStatus::Proven || user.content != profile) return {};

    std::string material = greeter.content + debianGreeter.content + user.content;
    const auto unit = readFile("/usr/lib/systemd/system/gdm.service");
    // Debian 13 gdm3 48.0-2. The unit names the only environment file
    // consumed before launching the stock greeter.
    constexpr char packagedUnit[] = "fd99a9bfde5a9034c4048abbe653375f120399a64baa246864117462c1cf8bdb";
    if (unit.status != SecureStateReadStatus::Proven ||
        fic::core::ContentDigest::sha256Hex(unit.content) != packagedUnit) return {};
    material += packagedUnit;
    Path locale("/etc/default/locale");
    std::error_code ec;
    const auto localeType = std::filesystem::symlink_status(locale,ec).type();
    if (localeType == std::filesystem::file_type::symlink) {
        if (std::filesystem::read_symlink(locale,ec) != "../locale.conf" || ec) return {};
        locale = "/etc/locale.conf";
    }
    const auto localeFile = readFile(locale);
    if (localeFile.status != SecureStateReadStatus::Proven &&
        localeFile.status != SecureStateReadStatus::Missing) return {};
    std::istringstream localeLines(localeFile.content);
    for (std::string line; std::getline(localeLines,line);) {
        const auto start = line.find_first_not_of(" \t");
        if (start == line.npos || line[start] == '#') continue;
        const auto equals = line.find('=',start);
        if (equals == line.npos) return {};
        const auto key = line.substr(start,equals-start);
        if (key != "LANG" && key != "LANGUAGE" &&
            (key.rfind("LC_",0) != 0 || key.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != key.npos))
            return {};
        auto value = line.substr(equals+1);
        if (value.size() >= 2 && (value.front() == '\'' || value.front() == '"') && value.back() == value.front())
            value = value.substr(1,value.size()-2);
        if (value.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.:@") !=
            value.npos) return {};
    }
    material += fic::core::ContentDigest::sha256Hex(localeFile.content);
    const auto witness = [&](const Path& path, mode_t mode) {
        std::string detail;
        const int parent = fic::core::openRootControlledDirectory(path.parent_path(),detail);
        if (parent < 0) return false;
        close(parent);
        fic::core::SecureStateFileExpectation expectation;
        expectation.owner = expectation.group = 0;
        expectation.exactMode = mode;
        expectation.requireSingleLink = true;
        const auto input = fic::core::readSecureFileBounded(path,expectation,16 * 1024 * 1024);
        if (input.status != SecureStateReadStatus::Proven) return false;
        material += fic::core::ContentDigest::sha256Hex(input.content);
        return true;
    };
    if (!witness("/etc/dconf/db/local",0644) ||
        !witness("/usr/share/glib-2.0/schemas/gschemas.compiled",0644) ||
        !witness("/usr/bin/systemctl",0755) ||
        !witness("/usr/bin/gsettings",0755) ||
        !witness("/usr/libexec/gdm-session-worker",0755) ||
        !witness("/usr/share/gdm/generate-config",0755) ||
        !witness("/usr/sbin/gdm3",0755) || !witness("/usr/bin/gnome-shell",0755)) return {};

    ProcessOptions options;
    options.clearEnvironment = true;
    options.maxOutputBytes = 1024;
    options.environment = {{"LC_ALL","C"}};
    const auto loaded = ProcessExecutor::execute("/usr/bin/systemctl",
        {"show","--all","--no-pager","--property=FragmentPath,DropInPaths","gdm.service"},options);
    constexpr std::string_view fragment = "FragmentPath=/usr/lib/systemd/system/gdm.service\n";
    constexpr std::string_view noDropins = "DropInPaths=\n";
    if (!loaded.success() || (loaded.standardOutput != std::string(fragment) + std::string(noDropins) &&
        loaded.standardOutput != std::string(noDropins) + std::string(fragment))) return {};
    constexpr char schema[] = "org.gnome.login-screen";
    for (const auto* name : {"gdm","user"}) {
        options.environment = {{"LC_ALL","C"},{"HOME","/nonexistent"},{"GSETTINGS_BACKEND","dconf"},
            {"DCONF_PROFILE",(profiles/name).string()}};
        for (const auto& [key,expected] : std::array<std::pair<const char*,const char*>,3>{{
                {"enable-password-authentication","true\n"},
                {"enable-fingerprint-authentication","false\n"},
                {"enable-smartcard-authentication","false\n"}}}) {
            const auto value = ProcessExecutor::execute("/usr/bin/gsettings",{"get",schema,key},options);
            const auto writable = ProcessExecutor::execute("/usr/bin/gsettings",{"writable",schema,key},options);
            if (!value.success() || value.standardOutput != expected ||
                !writable.success() || writable.standardOutput != "false\n") return {};
        }
    }
    return fic::core::ContentDigest::sha256Hex(material);
}

bool managedTigerVncAbsent() {
    std::error_code error;
    const auto launcher = std::filesystem::symlink_status("/usr/sbin/tigervncsession",error);
    if (launcher.type() == std::filesystem::file_type::not_found) return true;
    if (launcher.type() != std::filesystem::file_type::regular) return false;
    const auto owners = readFile("/etc/tigervnc/vncserver.users");
    if (owners.status != SecureStateReadStatus::Proven) return false;
    std::istringstream lines(owners.content);
    for (std::string line; std::getline(lines,line);) {
        const auto start = line.find_first_not_of(" \t\r");
        if (start != line.npos && line[start] != '#') return false;
    }
    return true;
}

std::string xrdpConfigurationGraph() {
    const auto config = readFile("/etc/xrdp/xrdp.ini");
    const auto sesman = readFile("/etc/xrdp/sesman.ini");
    const auto defaults = readFile("/etc/default/xrdp");
    if (config.status != SecureStateReadStatus::Proven || sesman.status != SecureStateReadStatus::Proven ||
        defaults.status != SecureStateReadStatus::Proven) return {};
    std::error_code ec;
    if (std::filesystem::symlink_status("/etc/sysconfig/xrdp",ec).type() != std::filesystem::file_type::not_found)
        return {};
    std::istringstream environment(defaults.content);
    for (std::string line; std::getline(environment,line);) {
        if (line.empty() || line.front() == '#') continue;
        if (line != "SESMAN_START=yes" && line != "SESMAN_OPTIONS=" && line != "XRDP_OPTIONS=") return {};
    }
    std::istringstream lines(config.content);
    std::map<std::string,std::map<std::string,std::string>> sections;
    std::string section;
    for (std::string line; std::getline(lines,line);) {
        const auto start = line.find_first_not_of(" \t\r");
        if (start == line.npos || line[start] == '#' || line[start] == ';') continue;
        if (start != 0 || line.back() == '\r') return {};
        if (line.front() == '[' && line.back() == ']') {
            section = line.substr(1,line.size()-2);
            if (section != "Globals" && section != "Logging" && section != "LoggingPerLogger" &&
                section != "Channels" && section != "Xorg") return {};
            if (!sections.try_emplace(section).second) return {};
            continue;
        }
        const auto equal = line.find('=');
        if (section.empty() || equal == line.npos || equal == 0) return {};
        auto key = line.substr(0,equal);
        if (!std::all_of(key.begin(),key.end(),[](unsigned char c) {
                return std::isalnum(c) || c == '_';
            })) return {};
        std::transform(key.begin(),key.end(),key.begin(),[](unsigned char c) { return std::tolower(c); });
        if (!sections.at(section).emplace(key,line.substr(equal+1)).second) return {};
    }
    const auto& global = sections["Globals"];
    const auto set = [&](std::string_view key, std::string_view value) {
        const auto found = global.find(std::string(key));
        return found != global.end() && found->second == value;
    };
    const std::map<std::string,std::string> xorg{{"name","Xorg"},{"lib","libxup.so"},
        {"username","ask"},{"password","ask"},{"port","-1"},{"code","20"}};
    if (!set("autorun","Xorg") || !set("require_credentials","true") || sections["Xorg"] != xorg) return {};

    std::string graph = config.content + '\0' + sesman.content + '\0' + defaults.content;
    for (const auto* binary : {"/usr/sbin/xrdp","/usr/sbin/xrdp-sesman",
             "/usr/lib/" FIC_SYSTEM_MULTIARCH "/xrdp/xrdp-sesexec",
             "/usr/lib/" FIC_SYSTEM_MULTIARCH "/xrdp/libxup.so"}) {
        std::string error;
        const Path path(binary);
        const int parent = fic::core::openRootControlledDirectory(path.parent_path(),error);
        if (parent < 0) return {};
        close(parent);
        fic::core::SecureStateFileExpectation expectation;
        expectation.owner = expectation.group = 0;
        expectation.exactMode = path.extension() == ".so" ? 0644 : 0755;
        expectation.requireSingleLink = true;
        const auto object = fic::core::readSecureFileBounded(path,expectation,4*1024*1024);
        if (object.status != SecureStateReadStatus::Proven) return {};
        graph += fic::core::ContentDigest::sha256Hex(object.content);
    }
    return fic::core::ContentDigest::sha256Hex(graph);
}
#endif

std::optional<std::string> project(const std::string& source, std::string_view rules) {
    // Preserve every byte outside the single canonical common-auth include.
    // The topology verifier separately admits the effective stock common-auth.
    const std::string include = "\n@include common-auth\n";
    auto offset = source.find(include);
    if (offset == source.npos || source.find(include, offset + 1) != source.npos)
        return {};
    auto candidate = source;
    candidate.replace(offset + 1, include.size() - 1, rules);
    return candidate;
}

#ifdef FIC_MFA_V2_UNLOCK
constexpr std::string_view xfceBaseline =
    "auth include common-auth\nauth optional pam_gnome_keyring.so\n";
constexpr std::string_view xfceProjected =
    "auth [success=ok default=die] pam_fic_unlock_v2.so transaction\n"
    "auth optional pam_gnome_keyring.so\n";

// Debian trixie libkscreenlocker6 6.3.5-1.
constexpr std::string_view kdeBaselineHash =
    "31443948fe5c2c0c1a9670578925bdd6e19a7678066a6d468089af10c0714353";
constexpr std::string_view fingerprintBaselineHash =
    "a7e7b0d00197dc8920d9841968675e851661443701cdeb86bc10bb657db64b3e";
constexpr std::string_view smartcardBaselineHash =
    "a82b6eac82c3d89a6a3343c5179e6dda5f874a05d2db50e71ca5ec0ebe6fc32f";
constexpr std::string_view denyKdeAlternative = "auth requisite pam_deny.so\n";

bool vendorServiceMatches(const std::string& service, std::string_view hash) {
    const auto vendor = readFile(vendorKde.parent_path()/service);
    return vendor.status == SecureStateReadStatus::Proven &&
        fic::core::ContentDigest::sha256Hex(vendor.content) == hash;
}

bool unavailableKdeModule(const std::string& service, const char* module) {
    if (readFile(serviceFile(service)).status != SecureStateReadStatus::Missing) return false;
    std::error_code error;
    return std::filesystem::symlink_status(Path("/usr/lib/" FIC_SYSTEM_MULTIARCH "/security")/module,
                                           error).type() == std::filesystem::file_type::not_found;
}

bool kdeSmartcardUnavailable() {
    const std::string service = "kde-smartcard";
    if (!vendorServiceMatches(service,smartcardBaselineHash)) return false;
    const auto local = readFile(serviceFile(service));
    // The administrator may deny smartcard unlock while keeping password SSSD.
    return (local.status == SecureStateReadStatus::Proven && local.content == denyKdeAlternative) ||
        unavailableKdeModule(service,"pam_sss.so");
}

std::optional<std::string> projectKde(const std::string& source) {
    if (fic::core::ContentDigest::sha256Hex(source) != kdeBaselineHash) return {};
    constexpr std::string_view auth =
        "auth    requisite       pam_nologin.so\n"
        "auth\trequired\tpam_succeed_if.so user != root quiet_success\n"
        "@include common-auth\n";
    const auto offset = source.find(auth);
    if (offset == source.npos) return {};
    auto projected = source;
    projected.replace(offset,auth.size(),
        "auth [success=ok default=die] pam_fic_unlock_v2.so transaction forward_pass\n");
    return projected;
}

std::string lockerResources() {
    std::string material;
    for (const auto& [path, mode] : std::array<std::pair<Path, mode_t>,2>{{
        {unlock::v2HelperPath(),04755},
        {"/usr/lib/" FIC_SYSTEM_MULTIARCH "/security/pam_fic_unlock_v2.so",0644}
    }}) {
        std::string error;
        const int parent = fic::core::openRootControlledDirectory(path.parent_path(),error);
        if (parent < 0) return {};
        close(parent);
        fic::core::SecureStateFileExpectation expectation;
        expectation.owner = expectation.group = 0;
        expectation.exactMode = mode;
        expectation.requireSingleLink = true;
        const auto read = fic::core::readSecureFileBounded(path,expectation,32 * 1024 * 1024);
        if (read.status != SecureStateReadStatus::Proven) return {};
        material += fic::core::ContentDigest::sha256Hex(read.content);
    }
    return material;
}
#endif

std::optional<std::string> projectService(const std::string& source, const std::string& service,
                                          [[maybe_unused]] bool create = false) {
#ifdef FIC_MFA_V2_UNLOCK
    if (service == "xfce4-screensaver")
        return source == xfceBaseline ? std::optional(std::string(xfceProjected)) : std::nullopt;
    if (service == "kde") return projectKde(source);
    if (service == "kde-fingerprint") {
        const bool supported = create ? fic::core::ContentDigest::sha256Hex(source) == fingerprintBaselineHash
                                      : source == denyKdeAlternative;
        if (!supported) return {};
        return std::string(denyKdeAlternative);
    }
#endif
#ifdef FIC_MFA_V2_VNC
    if (service == "tigervnc") {
        if (source != "#%PAM-1.0\n\n@include common-auth\n@include common-account\n@include common-session\n")
            return {};
        return "#%PAM-1.0\n\nauth requisite pam_fic_unlock_v2.so transaction forward_pass\n"
               "account requisite pam_fic_unlock_v2.so transaction\n@include common-session\n";
    }
#endif
    const bool singleInput = service == "sddm" || service == "xrdp-sesman";
    const auto rules = projectSystemLoginAuth(platform(),singleInput);
    auto candidate = rules ? project(source,*rules) : std::nullopt;
#ifdef FIC_MFA_V2_DM
    if ((service == "sddm" || service == "gdm-password" || service == "xrdp-sesman") && candidate) {
        std::vector<PamRule> entries;
        std::string error;
        if (!PamConfiguration::parseRulesContent(serviceFile(service),*candidate,entries,error)) return {};
        std::size_t changed = 0;
        for (const auto& entry : entries) {
            if (entry.group != PamManagementGroup::Auth || entry.control != "required" ||
                entry.line != entry.endLine) continue;
            const bool guard = service != "xrdp-sesman" && entry.module == "pam_succeed_if.so" &&
                entry.arguments == std::vector<std::string>{"user","!=","root","quiet_success"};
            const bool environment = service == "xrdp-sesman" && entry.module == "pam_env.so" &&
                (entry.arguments == std::vector<std::string>{"readenv=1"} ||
                 entry.arguments == std::vector<std::string>{"readenv=1","envfile=/etc/default/locale"});
            if (!guard && !environment) continue;
            std::size_t offset = 0;
            for (std::size_t line = 1; line < entry.line; ++line) offset = candidate->find('\n',offset) + 1;
            const auto control = candidate->find("required",offset);
            if (control >= candidate->find('\n',offset)) return {};
            // A failed guard must stop before combined credentials are collected.
            candidate->replace(control,sizeof("required") - 1,"requisite");
            ++changed;
        }
        if (changed != (service == "xrdp-sesman" ? 2U : 1U)) return {};
    }
#endif
#ifdef FIC_MFA_V2_UNLOCK
    if (candidate && (service == "lightdm" || service == "sddm" || service == "gdm-password"))
        candidate->append("\nsession optional pam_fic_factor.so unlock-session\n");
#endif
    return candidate;
}

std::string prove(const std::string& service, const std::string& candidate, std::string& detail,
                  const std::string* earlierFaillockConfig = nullptr) {
#ifdef FIC_MFA_V2_VNC
    if (service == "tigervnc") {
        const auto projection = projectSystemLoginAuth(platform());
        const auto configuration = readManagedVncConfiguration();
        const auto resources = lockerResources();
        if (!configuration || resources.empty() || !projection || *projection != loginFactorRules()) {
            detail = "managed TigerVNC requires proved TLSPlain loopback configuration and files-only primary";
            return {};
        }
        return fic::core::ContentDigest::sha256Hex(candidate + configuration->digest + resources);
    }
#endif
#ifdef FIC_MFA_V2_UNLOCK
    if (service == "kde-fingerprint") {
        const auto module = readFile(Path("/usr/lib/" FIC_SYSTEM_MULTIARCH "/security")/"pam_deny.so");
        if (candidate != denyKdeAlternative || !vendorServiceMatches(service,fingerprintBaselineHash) ||
            module.status != SecureStateReadStatus::Proven) {
            detail = "unsupported KDE fingerprint service or untrusted deny module";
            return {};
        }
        return fic::core::ContentDigest::sha256Hex(candidate + module.content);
    }
    if (service == "xfce4-screensaver" || service == "kde") {
        const auto projection = projectLockerPrimary(platform());
        const auto vendor = service == "kde" ? readFile(vendorKde) : fic::core::SecureStateReadResult{};
        const auto kde = service == "kde" && vendor.status == SecureStateReadStatus::Proven
            ? projectKde(vendor.content) : std::nullopt;
        const bool matching = service == "kde"
            ? kde && *kde == candidate && kdeSmartcardUnavailable()
            : candidate == xfceProjected;
        if (!matching || !projection) {
            detail = "unsupported private locker envelope or alternative provider";
            return {};
        }
        auto resources = lockerResources();
        if (service == "kde" && !resources.empty()) {
            for (const auto* module : {"pam_nologin.so","pam_succeed_if.so"}) {
                const auto read = readFile(Path("/usr/lib/" FIC_SYSTEM_MULTIARCH "/security")/module);
                if (read.status != SecureStateReadStatus::Proven) {
                    detail = "untrusted PAM module";
                    return {};
                }
                resources += fic::core::ContentDigest::sha256Hex(read.content);
            }
        }
        if (resources.empty()) { detail = "locker resources unavailable"; return {}; }
        return fic::core::ContentDigest::sha256Hex(
            resources + projection->local + '\0' + projection->domain.value_or(""));
    }
#endif
    if (service != "login") {
        auto graph = proveSystemPrivilegeAuth(platform(),service,candidate,detail);
#ifdef FIC_MFA_V2_DM
        if (service == "xrdp-sesman" && !graph.empty()) {
            const auto configuration = xrdpConfigurationGraph();
            if (configuration.empty()) {
                detail = "XRDP requires the managed internal Xorg backend and credential-based login";
                return {};
            }
            graph += configuration;
        }
#endif
        return graph;
    }
    auto topology = verifySystemLoginTopology(platform(), nss, detail, &candidate, earlierFaillockConfig);
    return topology && topology->loginOnly ? topology->digest : std::string{};
}

Path witness(const Path& root, std::uint64_t id, const std::string& service) {
    return root / ("system-login-" + std::to_string(id) + (service == "login" ? "" : "-" + service));
}

Path scopeFile(const Path& root, std::uint64_t id) {
    return root / ("system-scope-" + std::to_string(id));
}

std::uint64_t persistentInode(const AtomicTargetState& state) {
    // In the trusted PAM directory, durable ownership binds the inode and
    // exact bytes. The kernel may assign a different st_dev after reboot.
    // AtomicFileWriter still compares the complete current target state.
    return state.identity.inode;
}

std::optional<Json> loadWitness(const Path& path) {
    const auto file = readFile(path, true);
    if (file.status != SecureStateReadStatus::Proven) return {};
    auto record = Json::parse(file.content, nullptr, false);
    if (!record.is_object() || !record.contains("original") || !record["original"].is_string() ||
        !record.contains("source") || !record["source"].is_number_unsigned() ||
        !record.contains("target") || !record["target"].is_number_unsigned()) return {};
    if (record.contains("published") && !record["published"].is_string()) return {};
    return record;
}

std::optional<std::string> publishedBytes(const Json& receipt) {
    if (receipt.contains("published")) return receipt.at("published").get<std::string>();
    return project(receipt.at("original").get<std::string>(), loginFactorRules());
}

bool saveWitness(const Path& path, const Json& value) {
    const auto current = readFile(path, true);
    AtomicWriteOptions options;
    options.fileOwner = options.fileGroup = 0;
    options.fileMode = 0600;
    options.rejectSymlink = true;
    if (current.status == SecureStateReadStatus::Missing)
        options.createIfMissing = options.exclusiveCreate = true;
    else if (current.status == SecureStateReadStatus::Proven)
        options.expectedTargetState = current.targetState;
    else return false;
    return AtomicFileWriter::write(path, value.dump(), options);
}

std::optional<std::vector<std::string>> scope(const Path& root, std::uint64_t id) {
    const auto file = readFile(scopeFile(root,id), true);
    if (file.status == SecureStateReadStatus::Missing) {
        // Only the original login-only format was written without a scope.
        // Missing scope must never forget partially published routes.
        for (auto name : routes) {
            if (name == "login") continue;
            if (readFile(witness(root,id,std::string(name)),true).status != SecureStateReadStatus::Missing)
                return {};
        }
        return std::vector<std::string>{"login"};
    }
    if (file.status != SecureStateReadStatus::Proven) return {};
    const auto json = Json::parse(file.content, nullptr, false);
    if (!json.is_array() || json.empty() || json.size() > routes.size() || json.front() != "login")
        return {};
    std::vector<std::string> scope;
    for (const auto& entry : json) {
        if (!entry.is_string()) return {};
        const auto name = entry.get<std::string>();
        if (!std::count(routes.begin(), routes.end(), name) ||
            std::count(scope.begin(), scope.end(), name)) return {};
        scope.push_back(name);
    }
    return scope;
}

std::optional<Path> vendorService(const std::string& service) {
    if (service == "polkit-1") return vendorPolkit;
    if (service == "kde" || service == "kde-fingerprint") return vendorKde.parent_path()/service;
    return {};
}

bool activateService(const Path& root, std::uint64_t id, const std::string& service) {
    const auto target = serviceFile(service);
    const auto receipt = witness(root,id,service);
    const auto current = readFile(target);
    const auto vendor = vendorService(service);
    const bool create = current.status == SecureStateReadStatus::Missing && vendor.has_value();
    const auto original = create ? readFile(*vendor) : current;
    if (original.status != SecureStateReadStatus::Proven) return false;
    const auto prior = loadWitness(receipt);
    std::string detail;
    if (!create && prior && publishedBytes(*prior) == current.content) {
        return prior->at("target") == persistentInode(current.targetState) &&
            !prove(service,current.content,detail).empty() &&
            AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState);
    }
    const auto candidate = projectService(original.content,service,create);
    const auto source = create ? 0 : persistentInode(current.targetState);
    if (!candidate || prove(service,*candidate,detail).empty()) return false;
    if (prior && (prior->at("original") != original.content || publishedBytes(*prior) != candidate ||
                  prior->at("source") != source)) return false;
    if (!prior && readFile(receipt,true).status != SecureStateReadStatus::Missing) return false;
    if (!create && *candidate == current.content) {
        // Record the existing deny rule for runtime proof without replacing it.
        return AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState) &&
            saveWitness(receipt, {{"original",original.content}, {"published",*candidate},
                                  {"source",source}, {"target",source}});
    }
    AtomicWriteOptions options;
    if (create) {
        options.createIfMissing = options.exclusiveCreate = true;
        options.fileOwner = options.fileGroup = 0;
        options.fileMode = 0644;
    } else {
        options.expectedTargetState = current.targetState;
    }
    options.rejectSymlink = true;
    options.beforePublish = [&](const AtomicTargetState& prepared, std::string&) {
        return saveWitness(receipt, {{"original",original.content}, {"published",*candidate},
                                     {"source",source},
                                     {"target",persistentInode(prepared)}});
    };
    return AtomicFileWriter::write(target,*candidate,options);
}

bool deactivateService(const Path& root, std::uint64_t id, const std::string& service) {
    const auto target = serviceFile(service);
    const auto path = witness(root,id,service);
    const auto receipt = readFile(path,true);
    const auto current = readFile(target);
    const auto prior = loadWitness(path);
    const bool mayCreate = vendorService(service).has_value();
    const bool created = mayCreate && prior && prior->at("source") == 0;
    if (mayCreate && current.status == SecureStateReadStatus::Missing &&
        (created || receipt.status == SecureStateReadStatus::Missing))
        return AtomicFileWriter::ensureTargetAbsentDurableIfCurrentState(target);
    if (service == "kde-fingerprint" && receipt.status == SecureStateReadStatus::Missing)
        return true; // No publication was attempted for this service.
    if (current.status != SecureStateReadStatus::Proven) return false;
    if (receipt.status == SecureStateReadStatus::Missing) {
#ifdef FIC_MFA_V2_UNLOCK
        if (service == "xfce4-screensaver") return current.content == xfceBaseline;
        if (service == "kde") return projectKde(current.content).has_value();
#endif
        return project(current.content, loginFactorRules()).has_value();
    }
    if (!prior) return false;
    const auto before = prior->at("original").get<std::string>();
    if (!created && current.content == before)
        return AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState);
    const auto candidate = publishedBytes(*prior);
    if (!candidate || *candidate != current.content ||
        prior->at("target") != persistentInode(current.targetState)) return false;
    if (created) {
        AtomicRemoveResult removed;
        return AtomicFileWriter::removeIfCurrentState(target,current.targetState,nullptr,&removed) &&
            removed.removed && removed.durabilityConfirmed;
    }
    AtomicWriteOptions options;
    options.expectedTargetState = current.targetState;
    options.rejectSymlink = true;
    if (!AtomicFileWriter::write(target,before,options)) return false;
    const auto restored = readFile(target);
    return restored.status == SecureStateReadStatus::Proven && restored.content == before;
}
}

const PolicyRef SystemLogin::policy{"IDENTITY_ACCESS","PAM","mfa_v2_system_login"};

std::filesystem::path SystemLogin::backendStateDirectory() {
    return fic::core::FicProductPaths::production().dataDir / "mfa-v2";
}

bool SystemLogin::polkitInstalled() {
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
    if (std::filesystem::exists(vendorPolkit) ||
        std::filesystem::exists("/usr/lib/polkit-1/polkit-agent-helper-1")) return true;
#endif
    return std::filesystem::exists(polkitHelper);
}

bool SystemLogin::proveLockoutScope(rollback::MutationJournal& journal,
                                    const std::vector<std::string>& services, std::string& error) {
    const auto owners = journal.activeRecords(policy);
    const auto root = backendStateDirectory();
    if (owners.size() != 1 || !owns(owners.front()) || !enabled(root,owners.front().id)) {
        error = "unproven System MFA v2 lockout graph";
        return false;
    }
    for (const auto& service : services) {
#ifdef FIC_MFA_V2_SSH
        if (service == "sshd" && platform().pam.experimentalSystemMfaLocal) {
            const auto ssh = fic::ssh::experimentalSshMfaReference(journal,owners.front().id,error);
            if (!ssh || !ssh->reference.requirement.faillock) {
                if (error.empty()) error = "unproven SSH MFA lockout owner";
                return false;
            }
            try {
                using namespace fic::service::ssh;
                // This postcondition runs after the option write. Prove the
                // owned SSH PAM closure with the new bytes, then Authority
                // refreshes the runtime receipt before reporting success.
                SshVerifiedActivationAdapter::captureReference({},ssh->owner.targetSshSha256,
                    SshActivationIntent::ConfigurationRelease,&ssh->reference);
            } catch (const std::exception& failure) {
                error = failure.what();
                return false;
            }
            continue;
        }
#endif
        if (!covers(root,owners.front().id,service)) {
            error = "PAM service outside System MFA v2 lockout graph: " + service;
            return false;
        }
    }
    return true;
}

bool SystemLogin::owns(const rollback::MutationRecord& owner) {
    const auto* undo = std::get_if<rollback::UndoDisablePamCapability>(&owner.undo.payload);
    return owner.policy == policy && owner.resource == "capability/mfa_v2_system_login" &&
        owner.undo.backend == rollback::MutationBackend::Pam && undo &&
        undo->capability == "mfa_v2_system_login" &&
        undo->topology == rollback::PamTopologyKind::ExperimentalSystemLogin &&
        undo->activationIdentifiers == std::vector<std::string>{"fic-mfa-v2-login"};
}

namespace {
bool preflightRoutes(const std::vector<std::string>& services, const char*& reason) {
    const auto reject = [&](const char* stage, const std::string& service, PreflightFailure failure) {
        reason = logPreflight("SystemLogin", stage, service, failure);
        return false;
    };
    reason = "MfaComponent";
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
    if (std::count(services.begin(),services.end(),"polkit-1") && !polkitAdmission())
        return reject("inventory", "polkit-1", {reason, "unproven polkit deployment or MFA runtime endpoint"});
#endif
    if (platform().pam.experimentalSystemMfaLocal &&
        (services != installedRoutes() || !localSystemHost(platform().ssh.sshMfaRequiredSupported)))
        return reject("inventory", "login", {reason, "experimental System MFA found an unsupported login route"});
#ifdef FIC_MFA_V2_BACKEND
    const auto modules = platform().pam.moduleDirectories;
    if (modules.size() != 1)
        return reject("module-directory", "login", {reason, "expected exactly one PAM module directory"});
    const auto path = modules.front()/"pam_fic_factor.so";
    std::string error;
    if (!fic::incident::PamIncidentAccessGateVerifier::proveRequiredService(platform().pam,"login",error)) {
        return reject("incident-account", "login", classifyPreflight(error, "MfaIncident",
            "required incident account gate could not be verified"));
    }
    const int parent = fic::core::openRootControlledDirectory(path.parent_path(),error);
    if (parent < 0) return reject("module-directory", "login", {reason, "untrusted pam_fic_factor.so directory"});
    close(parent);
    fic::core::SecureStateFileExpectation expected;
    expected.owner = expected.group = 0;
    expected.exactMode = 0644;
    expected.requireSingleLink = true;
    const auto status = fic::core::readSecureFileBounded(path,expected,16*1024*1024).status;
    if (status != SecureStateReadStatus::Proven)
        return reject("factor-module", "login", {reason, status == SecureStateReadStatus::Missing
            ? "pam_fic_factor.so missing" : "pam_fic_factor.so metadata or contents unproven"});
#endif
#ifdef FIC_MFA_V2_DM
    reason = "MfaVnc";
#ifdef FIC_MFA_V2_VNC
    if (std::count(services.begin(),services.end(),"tigervnc")) {
        const auto configuration = readManagedVncConfiguration();
        if (!configuration) return reject("configuration", "tigervnc", {reason, "managed VNC configuration unproven"});
        if (!verifyManagedVncServer(*configuration))
            return reject("runtime", "tigervnc", {reason, "managed VNC server configuration unproven"});
    }
#else
    if (!managedTigerVncAbsent()) {
        return reject("inventory", "tigervnc", {reason, "managed TigerVNC absence unproven"});
    }
#endif
    std::string managerError, managerService;
    const char* stage = nullptr;
    reason = "MfaDm";
    if (!displayManagerGraph(services,managerError,managerService,stage)) {
        const auto failure = classifyPreflight(managerError,
            std::string_view(stage) == "nopasswdlogin" ? "MfaNopasswd" :
            std::string_view(stage) == "password-route" ? "MfaAutologin" : "MfaDm",
            std::string_view(stage) == "nopasswdlogin" ? "passwordless PAM route not proven disabled" :
            "display manager prerequisite unproven");
        reason = logPreflight("DisplayManager", stage, managerService, failure);
        return false;
    }
#endif
    for (const auto& service : services) {
        reason = "MfaComponent";
        auto current = readFile(serviceFile(service));
        const auto vendor = vendorService(service);
        const bool create = current.status == SecureStateReadStatus::Missing && vendor.has_value();
        if (create) current = readFile(*vendor);
        if (current.status != SecureStateReadStatus::Proven)
            return reject("service-read", service, {reason, current.status == SecureStateReadStatus::Missing
                ? "PAM service missing" : "PAM service metadata or contents unproven"});
        const auto candidate = projectService(current.content,service,create);
        if (!candidate && service == "kde-fingerprint")
            return reject("projection", service, {"MfaKdeFingerprintProfile",
                "unrecognized vendor profile or conflicting local KDE fingerprint service"});
        if (!candidate) return reject("projection", service,
            {"MfaPam", "missing canonical common-auth include or unsupported baseline"});
        std::string detail;
        if (prove(service,*candidate,detail).empty())
            return reject("topology", service, classifyPreflight(detail, "MfaPam",
                "projected PAM service graph could not be verified"));
    }
    return true;
}
}

bool SystemLogin::preflight(const char*& reason) {
    reason = "MfaPam";
    try {
        return preflightRoutes(installedRoutes(), reason);
    } catch (const std::exception&) {
        logPreflight("SystemLogin", "routes", "system", {reason, "service inspection raised an exception"});
        return false;
    }
}

std::optional<SystemLoginTopology> SystemLogin::currentLogin() {
    std::string detail;
    return verifySystemLoginTopology(platform(),nss,detail);
}

std::string SystemLogin::graph(const Path& root, std::uint64_t id, const std::string* earlierFaillockConfig) {
    const auto services = scope(root,id);
    if (!services) return {};
    if (platform().pam.experimentalSystemMfaLocal &&
        (*services != installedRoutes() || !localSystemHost(platform().ssh.sshMfaRequiredSupported))) return {};
#ifdef FIC_MFA_V2_POLKIT_RUNTIME
    if (std::count(services->begin(),services->end(),"polkit-1") && !polkitDeploymentReady()) return {};
#endif
    std::string graph;
#ifdef FIC_MFA_V2_UNLOCK
    const auto installed = installedRoutes();
    for (const auto* service : {"xfce4-screensaver","kde"})
        if (std::count(services->begin(),services->end(),service) !=
            std::count(installed.begin(),installed.end(),service)) return {};
    const bool hasKde = std::count(services->begin(),services->end(),"kde") != 0;
    if (std::count(services->begin(),services->end(),"kde-fingerprint")) {
        if (!hasKde) return {};
    } else if (hasKde) {
        // Older activations can retain their original graph only while the
        // original unavailability proof still holds.
        if (!vendorServiceMatches("kde-fingerprint",fingerprintBaselineHash) ||
            !unavailableKdeModule("kde-fingerprint","pam_fprintd.so")) return {};
    }
#else
    if (std::count(services->begin(),services->end(),"kde-fingerprint")) return {};
#endif
#ifdef FIC_MFA_V2_DM
#ifdef FIC_MFA_V2_VNC
    if (bool(std::count(services->begin(),services->end(),"tigervnc")) == managedTigerVncAbsent()) return {};
#else
    if (!managedTigerVncAbsent()) return {};
#endif
    const auto installedXrdp = std::filesystem::exists("/usr/sbin/xrdp") ||
        std::filesystem::exists("/usr/sbin/xrdp-sesman");
    if (bool(std::count(services->begin(),services->end(),"xrdp-sesman")) != installedXrdp) return {};
    std::string managerError, managerService;
    const char* stage = nullptr;
    const auto managers = displayManagerGraph(*services,managerError,managerService,stage);
    if (!managers) {
        const auto failure = classifyPreflight(managerError, "MfaDm", "display manager graph unproven");
        syslog(LOG_NOTICE, "FIC MFA v2 graph component=DisplayManager stage=%s service=%s cause=%s",
               stage, managerService.c_str(), std::string(failure.cause).c_str());
        return {};
    }
    graph = *managers;
#else
    if (std::count(services->begin(),services->end(),"lightdm") ||
        std::count(services->begin(),services->end(),"sddm") ||
        std::count(services->begin(),services->end(),"gdm-password") ||
        std::count(services->begin(),services->end(),"xrdp-sesman")) return {};
#endif
    for (const auto& service : *services) {
        const auto target = serviceFile(service);
        const auto previous = loadWitness(witness(root,id,service));
        const auto current = readFile(target);
        if (!previous || current.status != SecureStateReadStatus::Proven ||
            previous->at("target") != persistentInode(current.targetState) ||
            publishedBytes(*previous) != current.content ||
            !AtomicFileWriter::ensureTargetDurableIfCurrentState(target,current.targetState)) return {};
        std::string detail;
        const auto digest = prove(service,current.content,detail,earlierFaillockConfig);
        if (digest.empty()) return {};
        graph += digest;
    }
    return graph;
}

bool SystemLogin::enabled(const Path& root, std::uint64_t id) {
    return !graph(root,id).empty();
}

bool SystemLogin::activate(const Path& root, std::uint64_t id) {
    const auto plan = scopeFile(root,id);
    if (readFile(plan,true).status == SecureStateReadStatus::Missing &&
        readFile(witness(root,id,"login"),true).status == SecureStateReadStatus::Missing) {
        const auto services = installedRoutes();
        const char* reason = nullptr;
        if (!preflightRoutes(services, reason) || !saveWitness(plan,services)) return false;
    }
    const auto services = scope(root,id);
    if (!services) return false;
#ifndef FIC_MFA_V2_VNC
    if (std::count(services->begin(),services->end(),"tigervnc")) return false;
#endif
#ifndef FIC_MFA_V2_DM
    if (std::count(services->begin(),services->end(),"lightdm") ||
        std::count(services->begin(),services->end(),"sddm") ||
        std::count(services->begin(),services->end(),"gdm-password") ||
        std::count(services->begin(),services->end(),"xrdp-sesman")) return false;
#endif
    for (const auto& service : *services)
        if (!activateService(root,id,service)) return false;
#ifdef FIC_MFA_V2_VNC
    if (std::count(services->begin(),services->end(),"tigervnc")) {
        const auto configuration = readManagedVncConfiguration();
        if (!configuration || !verifyManagedVncServer(*configuration)) {
            logPreflight("SystemLogin", "runtime", "tigervnc",
                {"MfaVnc", "managed VNC server configuration unproven after publication"});
            return false;
        }
    }
#endif
    return enabled(root,id);
}

bool SystemLogin::deactivate(const Path& root, std::uint64_t id) {
    const auto services = scope(root,id);
    if (!services) return false;
    for (auto service = services->rbegin(); service != services->rend(); ++service)
        if (!deactivateService(root,id,*service)) return false;
    return true;
}

bool SystemLogin::covers(const Path& root, std::uint64_t id, const std::string& service) {
    const auto services = scope(root,id);
    return service != "kde-fingerprint" && services &&
        std::count(services->begin(), services->end(), service == "su-l" ? "su" : service);
}
bool SystemLogin::restrictsKdeFingerprint(const Path& root, std::uint64_t id) {
#ifdef FIC_MFA_V2_UNLOCK
    const auto services = scope(root,id);
    return services && std::count(services->begin(),services->end(),"kde-fingerprint");
#else
    return false;
#endif
}
#ifdef FIC_MFA_V2_UNLOCK
std::optional<std::string> SystemLogin::unlockEnvelope(
    const Path& root, std::uint64_t id, const std::string& service, bool domain) {
    if (!covers(root,id,service)) return {};
    const bool managedVnc = service == "tigervnc";
#ifndef FIC_MFA_V2_VNC
    if (managedVnc) return {};
#endif
    if (!managedVnc && service != "xfce4-screensaver" && service != "kde") return {};
    const auto previous = loadWitness(witness(root,id,service));
    if (!previous) return {};
    const auto projected = projectService(previous->at("original").get<std::string>(),service);
    if (!projected || publishedBytes(*previous) != projected) return {};
    if (managedVnc) {
        if (domain) return {};
        return "auth include /etc/pam.d/common-auth\naccount include /etc/pam.d/common-account\n";
    }
    const auto primary = projectLockerPrimary(platform());
    if (!primary || (domain && !primary->domain)) return {};
    const auto& rules = domain ? *primary->domain : primary->local;
    if (service == "kde")
        return "auth requisite pam_nologin.so\n"
               "auth requisite pam_succeed_if.so user != root quiet_success\n" + rules;
    return rules;
}
#endif
} // namespace fic::identity::pam::mfa_v2::admin
