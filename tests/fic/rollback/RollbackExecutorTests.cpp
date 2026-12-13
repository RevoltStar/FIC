#include "modules/identity_access/pam/PamNopasswdloginTransaction.h"
#include "modules/dac/sudo/SudoersAuthenticationTransaction.h"
#include "modules/dac/sudo/SudoersAuthenticationGrammar.h"
#include "rollback/DaemonMutationJournal.h"
#include "rollback/RollbackExecutor.h"
#include "rollback/UnrecordedResourceInspection.h"
#include "rollback/PamRollback.h"
#include "daemon/PolicyDisableFlow.h"

#include "modules/dac/mode_and_owner/ModeAndOwnerProfilesPolicy.h"
#include "modules/dac/sudo/SudoersConfiguration.h"
#include "modules/dac/sudo/SudoersGlobalDefaultsTransaction.h"
#include "modules/identity_access/pam/PamProviderManagedBlock.h"
#include "modules/identity_access/user_creation/UserCreationManagedConfig.h"
#include "modules/identity_access/user_creation/UserCreationManagedTransaction.h"

#include <fic/core/runtime/FicRuntimePaths.h>
#include "modules/net/ssh/SshConfigFile.h"
#include "modules/net/ssh/SshConfigSyntax.h"
#include "modules/net/ssh/SshManagedBlock.h"
#include "modules/sysctl/SysctlConfiguration.h"
#include "modules/sysctl/SysctlRuntime.h"
#include "modules/sysctl/SysctlTransaction.h"

#include <fic/core/fs/AtomicFileWriter.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>

namespace {

using namespace fic::rollback;

class TempTree {
public:
    TempTree(const std::string& pattern) {
        char* created = ::mkdtemp(const_cast<char*>(pattern.data()));
        if (created == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        root = created;
    }

    ~TempTree() {
        std::error_code ignored;
        std::filesystem::permissions(root,
            std::filesystem::perms::owner_all, ignored);
        std::filesystem::remove_all(root, ignored);
    }

    std::filesystem::path root;
};

void writeFile(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream.is_open()) {
        throw std::runtime_error("could not create " + path.string());
    }
    stream << content;
    if (!stream.good()) {
        throw std::runtime_error("could not write " + path.string());
    }
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream),
                       std::istreambuf_iterator<char>());
}

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

// RAII guard for the daemon journal override.
class JournalOverride {
public:
    explicit JournalOverride(std::filesystem::path path) {
        DaemonMutationJournal::instance().setOverridePath(std::move(path));
    }
    ~JournalOverride() { DaemonMutationJournal::instance().resetOverride(); }
};

class TempJournal {
public:
    TempJournal()
        : tree("/tmp/fic-rollback-journal-XXXXXX") {
        std::filesystem::create_directories(tree.root);
    }
    TempTree tree;
};

// Records a committed Applied mutation for the given policy.
MutationId recordApplied(const PolicyRef& policy,
                         const std::string& resource,
                         const UndoAction& undo) {
    MutationId id = 0;
    std::string error;
    require(fic::rollback::recordPreparedMutation(policy, resource, undo, id, error),
            error);
    require(fic::rollback::commitMutation(id, error), error);
    return id;
}

// ---------------------------------------------------------------- sysctl ----
void testSessionOnlyMediaDisableDoesNotRollback() {
    const PolicyRef media{"OSS","DesktopEnvironment","disable_kde_lock_screen_media_controls"};
    RollbackExecutorDeps deps;
    deps.releaseDesktopOwner = [](const PolicyRef&,MutationJournal&,std::string&,bool) {
        throw std::runtime_error("SessionOnly disable invoked physical rollback"); return false;
    };
    require(rollbackEnrollment(media)==RollbackEnrollment::NotEnrolled &&
            effectiveRollbackEnrollment(media,deps)==RollbackEnrollment::NotEnrolled &&
            rollbackPolicyBeforeDisable(media,"",deps).rollbackCompleted(),
            "media disable must succeed without undoing user settings");
}

void testSessionOnlyScreenlockDisableWithoutGlobalOwnership() {
    TempJournal tree;
    JournalOverride override(tree.tree.root / "mutations.json");
    const PolicyRef timeout{"OSS","DesktopEnvironment","screenlock_timeout"};
    RollbackExecutorDeps deps;
    int calls = 0;
    deps.releaseDesktopOwner = [&](const PolicyRef& owner, MutationJournal& journal, std::string&, bool) {
        require(owner==timeout && journal.records().empty(), "SessionOnly gained physical journal records");
        ++calls; return true;
    };
    require(rollbackPolicyBeforeDisable(timeout,"",deps).rollbackCompleted() && calls==2,
            "absence of GNOME/FLY ownership blocked SessionOnly screenlock disable");
}

void testDesktopJointOwnerRelease() {
    TempJournal tree;
    JournalOverride override(tree.tree.root / "mutations.json");
    std::string error;
    auto* journal = DaemonMutationJournal::instance().tryGet(error); require(journal != nullptr, error);
    MutationRecord record;
    record.policy = {"OSS", "DesktopEnvironment", "screenlock_timeout"};
    record.resource = "FLY/themerc/Variables/ScreenSaverDelay";
    UndoRestoreDesktopScalar scalar;
    scalar.desktop = "FLY"; scalar.setting = "themerc/Variables/ScreenSaverDelay";
    scalar.appliedLine = "ScreenSaverDelay=300\n"; scalar.originalLine = "ScreenSaverDelay=900\n";
    scalar.owners = {{"OSS", "DesktopEnvironment", "disable_kde_lock_screen_media_controls"}};
    record.undo = {MutationBackend::Desktop, scalar};
    MutationId id = 0; require(journal->prepareMutation(record, id, error), error);
    scalar.hadApplied = true; record.undo.payload = scalar;
    require(journal->prepareMutation(record, id, error) && journal->setStatus(id, MutationStatus::Applied, error), error);
    RollbackExecutorDeps deps;
    require(rollbackPolicyBeforeDisable(record.policy, "", deps).status == RollbackStatus::Unsupported,
            "missing joint DE route silently closed shared ownership");
    std::vector<bool> calls;
    deps.releaseDesktopOwner = [&](const PolicyRef& owner, MutationJournal& current, std::string&, bool preview) {
        require(owner == record.policy && current.records().size() == 1, "joint release identity lost");
        calls.push_back(preview); return true;
    };
    require(rollbackPolicyBeforeDisable(record.policy, "", deps).rollbackCompleted() && calls == std::vector<bool>{true, false},
            "DE disable did not preflight joint release before action");
    require(journal->records().front().status == MutationStatus::Applied &&
            std::get<UndoRestoreDesktopScalar>(journal->records().front().undo.payload).owners == scalar.owners,
            "generic per-record rollback abandoned surviving DE owner");
    calls.clear();
    deps.releaseDesktopOwner = [&](const PolicyRef&, MutationJournal&, std::string& error, bool preview) {
        calls.push_back(preview); error = "ownership conflict"; return false;
    };
    require(!rollbackPolicyBeforeDisable(record.policy, "", deps).rollbackCompleted() && calls == std::vector<bool>{true},
            "failed DE preflight executed release");
}

void testDisplayManagerJointRelease() {
    for(const auto* name : {"controlled_display_managers","absence_of_uncontrolled_display_managers"})
        require(rollbackEnrollment({"OSS","DisplayManager",name})==RollbackEnrollment::NotEnrolled,name);
    const PolicyRef owner{"OSS","DisplayManager","disable_autologin"};
    require(rollbackEnrollment(owner)==RollbackEnrollment::Supported,"autologin rollback is not enrolled");
    require(rollbackEnrollment({"OSS","DisplayManager","future"})==RollbackEnrollment::Unsupported,"future DM silently enrolled");
    TempJournal tree;JournalOverride override(tree.tree.root/"dm-journal.json");
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);require(journal!=nullptr,error);
    MutationRecord r;r.policy=owner;r.resource="DM/GDM/autologin";
    UndoRemoveDisplayManagerBlock p;p.manager="GDM";r.undo={MutationBackend::DisplayManager,p};MutationId id=0;
    require(journal->prepareMutation(r,id,error),error);p.hadApplied=true;r.undo.payload=p;
    require(journal->prepareMutation(r,id,error)&&journal->setStatus(id,MutationStatus::Applied,error),error);
    RollbackExecutorDeps deps;
    require(rollbackPolicyBeforeDisable(owner,"",deps).status==RollbackStatus::Unsupported,"missing DM route closed records");
    std::vector<bool> calls;
    deps.releaseDisplayManagers=[&](MutationJournal& current,std::string&,bool preview){
        calls.push_back(preview);require(current.records().front().id==id,"DM callback lost journal identity");return true;
    };
    require(rollbackPolicyBeforeDisable(owner,"",deps).rollbackCompleted()&&calls==std::vector<bool>{true,false},"DM typed route omitted preflight/release");
    require(journal->records().front().status==MutationStatus::Applied,"generic per-record undo closed DM ownership");
    calls.clear();deps.releaseDisplayManagers=[&](MutationJournal&,std::string& e,bool preview){calls.push_back(preview);e="native ownership conflict";return false;};
    require(!rollbackPolicyBeforeDisable(owner,"",deps).rollbackCompleted()&&calls==std::vector<bool>{true},"DM preflight failure ran physical release");
}

class SysctlTree {
public:
    SysctlTree()
        : tree("/tmp/fic-rollback-sysctl-XXXXXX") {
        for (const char* directory : {"etc/sysctl.d", "run/sysctl.d",
                                      "usr/local/lib/sysctl.d",
                                      "usr/lib/sysctl.d", "lib/sysctl.d",
                                      "proc/sys/vm"}) {
            std::filesystem::create_directories(tree.root / directory);
        }
    }

    SysctlConfigurationOptions options() const {
        SysctlConfigurationOptions value;
        value.platform.loader = fic::platform::SysctlLoaderKind::SystemdSysctl;
        value.platform.managedConfigPath = tree.root / "etc/sysctl.d/zzzz-fic.conf";
        value.directories = {
            tree.root / "etc/sysctl.d",
            tree.root / "run/sysctl.d",
            tree.root / "usr/local/lib/sysctl.d",
            tree.root / "usr/lib/sysctl.d",
            tree.root / "lib/sysctl.d"
        };
        value.procpsMainPath = tree.root / "etc/sysctl.conf";
        value.enforceOwnership = false;
        return value;
    }

    void createManagedValue(const std::string& key, const std::string& value) const {
        SysctlConfiguration configuration(options());
        std::string error;
        require(configuration.load(error), error);
        const SysctlOperationResult operation =
            configuration.ensureManagedValue(key, value);
        require(operation.ok && operation.changed, operation.message);
    }

    RollbackExecutorDeps deps() const {
        RollbackExecutorDeps value;
        SysctlConfigurationOptions options = this->options();
        value.sysctlOptions = [options]() { return options; };
        value.sysctlRuntimeRoot = tree.root / "proc/sys";
        return value;
    }

    TempTree tree;
};

const PolicyRef kSysctlPolicy{"SYSCTL", "Global", "swappiness_policy"};

UndoAction sysctlUndo(const std::string& value) {
    return UndoAction{MutationBackend::Sysctl,
                      UndoRemoveManagedSetting{"vm.swappiness", value}};
}

// ----------------------------------------------------------------- sudo -----

class SudoersTree {
public:
    SudoersTree()
        : tree("/tmp/fic-rollback-sudoers-XXXXXX") {
        std::filesystem::create_directories(tree.root / "sudoers.d");
    }

    SudoersConfigurationOptions options(const std::string& mainContent) const {
        SudoersConfigurationOptions value;
        value.mainPath = tree.root / "sudoers";
        value.managedPath = tree.root / "sudoers.d" / "99-fic.conf";
        value.validatorPath.clear();
        value.verifyValidatorHash = false;
        value.enforceOwnership = false;
        if (!std::filesystem::exists(value.mainPath))
            writeFile(value.mainPath, mainContent +
                "\n@includedir " + (tree.root / "sudoers.d").string() + "\n");
        return value;
    }

    RollbackExecutorDeps deps(const std::string& mainContent) const {
        RollbackExecutorDeps value;
        SudoersConfigurationOptions options = this->options(mainContent);
        value.sudoersOptions = [options]() { return options; };
        return value;
    }

    TempTree tree;
};

// Step 7F: the contextual (platform-aware) enrollment of the managed
// provider configuration policies.
void testContextualManagedProviderEnrollment() {
    using namespace fic::platform;
    RollbackExecutorDeps deps;

    // Managed ProviderConfigFile platform (Debian 13 / Ubuntu 24.04 / 26.04
    // style): faillock scalars + flags route through the managed provider
    // configuration and become rollback-supported.
    PamCapabilityConfig faillock;
    faillock.capability = PamCapability::AuthenticationLockout;
    faillock.provider = PamProviderKind::PamFaillock;
    faillock.configurationMode =
        PamCapabilityConfigurationMode::ProviderConfigFile;
    faillock.configPath = "/etc/security/faillock.conf";
    PamProviderConfigTopology faillockTopology;
    faillockTopology.primaryPath = faillock.configPath;
    faillock.configTopology = faillockTopology;
    deps.pamPlatform.capabilities.push_back(faillock);
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "PAM", "failed_authentication_attempts"},
                deps) == RollbackEnrollment::Supported,
            "managed faillock scalar must be contextually enrolled");
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "PAM",
                 "failed_authentication_enforce_for_root"},
                deps) == RollbackEnrollment::Supported,
            "managed faillock flag must be contextually enrolled");
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "PAM", "enable_password_quality"}, deps) ==
                RollbackEnrollment::Supported,
            "static PAM capability policies stay enrolled");

    // Debian 12 style: pwhistory capability is ModuleArguments-only — the
    // Step 6 history policies must NOT be routed into provider rollback.
    PamCapabilityConfig historyModuleArguments;
    historyModuleArguments.capability = PamCapability::PasswordHistory;
    historyModuleArguments.provider = PamProviderKind::PamPwhistory;
    historyModuleArguments.configurationMode =
        PamCapabilityConfigurationMode::ModuleArguments;
    deps.pamPlatform.capabilities.push_back(historyModuleArguments);
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "PAM", "password_history_depth"}, deps) ==
                RollbackEnrollment::NotEnrolled,
            "D12 pwhistory ModuleArguments must stay outside provider "
            "rollback");
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "PAM",
                 "password_history_enforce_for_root"},
                deps) == RollbackEnrollment::NotEnrolled,
            "D12 pwhistory flag must stay outside provider rollback");

    // Unknown future PAM option policy never receives default-positive
    // enrollment (§96): it keeps the exact static answer — Unsupported —
    // which refuses the disable fail-closed instead of silently proceeding.
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "PAM", "future_managed_option"}, deps) ==
                RollbackEnrollment::Unsupported,
            "unknown future PAM policy must not be auto-enrolled");
}

const PolicyRef kSudoPolicy{"DAC", "SudoEdit", "sudo_passwd_tries"};

MutationId applySudoFixture(const SudoersConfigurationOptions& options,
    const PolicyRef& policy, const std::string& key, const std::string& line, const std::string& value) {
    std::string error;
    auto* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    const auto applied = fic::sudoers::GlobalDefaultsTransaction(options, *journal).reconcile(policy, key, line, value);
    require(applied.ok, applied.message);
    return journal->activeRecords(policy).front().id;
}

void replaceSudoFixture(const std::filesystem::path& path, const std::string& content) {
    AtomicWriteOptions options;
    options.createIfMissing = true;
    options.rejectSymlink = true;
    std::string error;
    require(AtomicFileWriter::write(path.string(), content, options, &error), error);
}

// ---------------------------------------------------------------- tests -----

void testEnrollmentMatrix() {
    for (const std::string name : {
             "user_home_base_directory", "user_create_home",
             "user_skeleton_directory", "user_default_shell",
             "user_create_private_group", "user_default_primary_group",
             "user_default_supplementary_groups"}) {
        require(rollbackEnrollment(
                    {"IDENTITY_ACCESS", "USER_CREATION", name}) ==
                    RollbackEnrollment::Supported,
                "known USER_CREATION policy must be explicitly enrolled");
    }
    require(rollbackEnrollment(
                {"IDENTITY_ACCESS", "USER_CREATION", "future_policy"}) ==
                RollbackEnrollment::Unsupported,
            "future USER_CREATION policy must not be auto-enrolled");
    RollbackExecutorDeps unsupportedGroups;
    unsupportedGroups.userCreationPlatform.supplementaryGroupsProvider =
        fic::platform::UserSupplementaryGroupsProviderKind::Unsupported;
    require(effectiveRollbackEnrollment(
                {"IDENTITY_ACCESS", "USER_CREATION",
                 "user_default_supplementary_groups"}, unsupportedGroups) ==
                RollbackEnrollment::NotEnrolled,
            "unsupported supplementary route must be contextually not enrolled");
    for (const std::string name : {"enable_authentication_lockout",
                                    "enable_password_history",
                                    "enable_password_quality"}) {
        require(rollbackEnrollment({"IDENTITY_ACCESS", "PAM", name}) ==
                    RollbackEnrollment::Supported,
                "PAM capability topology policy must be enrolled");
    }
    require(rollbackEnrollment({"IDENTITY_ACCESS", "PAM", "mfa_required"}) ==
                RollbackEnrollment::Supported,
            "Debian 13 system MFA core resources must stay releasable even while "
            "the user-facing policy is not registered");
    require(rollbackEnrollment({"IDENTITY_ACCESS", "PAM",
                                "future_pam_policy"}) ==
                RollbackEnrollment::Unsupported,
            "future PAM policy must not be auto-enrolled");
    require(rollbackEnrollment({"SYSCTL", "Global", "anything"}) ==
                RollbackEnrollment::Supported,
            "all SYSCTL policies must be enrolled");
    require(rollbackEnrollment({"DAC", "SudoEdit", "sudo_passwd_tries"}) ==
                RollbackEnrollment::Supported,
            "SudoEdit must be enrolled");
    require(rollbackEnrollment({"DAC", "SudoEdit", "sudo_env_reset"}) ==
                RollbackEnrollment::Supported,
            "known supported sudo policies stay enrolled");
    require(rollbackEnrollment({"DAC", "SudoEdit",
                                "sudo_require_authentication"}) ==
                RollbackEnrollment::Supported,
            "authentication typed journal rollback must be enrolled");
    require(rollbackEnrollment({"DAC", "SudoEdit", "sudo_future_policy"}) ==
                RollbackEnrollment::Unsupported,
            "unknown future sudo policy must not be auto-enrolled");
    require(rollbackEnrollment({"DAC", "SudoEdit",
                                "sudo_exempt_group_disable"}) ==
                RollbackEnrollment::Supported,
            "sudo_exempt_group_disable must be explicitly enrolled");
    require(rollbackEnrollment({"DAC", "SudoEdit",
                                "sudo_disable_scoped_defaults"}) ==
                RollbackEnrollment::Supported,
            "sudo_disable_scoped_defaults must be explicitly enrolled");
    require(rollbackEnrollment({"FIREWALL", "HostFiltering", "block_rdp"}) ==
                RollbackEnrollment::Supported,
            "HostFiltering policies must be enrolled");
    require(rollbackEnrollment({"FIREWALL", "HostFiltering", "custom_rules"}) ==
                RollbackEnrollment::Supported,
            "known supported firewall policies stay enrolled");
    require(rollbackEnrollment({"FIREWALL", "HostFiltering", "incident_quarantine"}) ==
                RollbackEnrollment::NotEnrolled,
            "quarantine exceptions can be disabled without ordinary firewall undo");
    require(rollbackEnrollment({"FIREWALL", "HostFiltering",
                                "exclusive_firewall_control"}) ==
                RollbackEnrollment::Unsupported,
            "exclusive_firewall_control must refuse automatic rollback");
    require(rollbackEnrollment({"FIREWALL", "HostFiltering", "future_firewall"}) ==
                RollbackEnrollment::Unsupported,
            "unknown future firewall policy must not be auto-enrolled");
    require(rollbackEnrollment({"DC", "DeviceControl", "block_usb_storage"}) ==
                RollbackEnrollment::NotEnrolled,
            "DC category features intentionally do not revert");
    require(rollbackEnrollment({"DC", "DeviceControl", "unknown_feature"}) ==
                RollbackEnrollment::Unsupported,
            "unknown DC features must refuse automatic rollback");
    for (const auto* name : {"controlled_desktop_environments",
                             "absence_of_uncontrolled_desktop_environments",
                             "disable_kde_lock_screen_media_controls"})
        require(rollbackEnrollment({"OSS", "DesktopEnvironment", name}) ==
                    RollbackEnrollment::NotEnrolled,
                "DE intent/compliance must not claim physical policy rollback");
    require(rollbackEnrollment({"OSS", "DesktopEnvironment", "screenlock_timeout"}) == RollbackEnrollment::Supported,
            "screenlock global mutations enroll; session writes have no inverse");
    for (const auto* name : {"unknown_desktop_policy"})
        require(rollbackEnrollment({"OSS", "DesktopEnvironment", name}) ==
                    RollbackEnrollment::Unsupported,
                "incomplete or unknown DE rollback must fail closed, not abandon ownership");
    require(rollbackEnrollment({"NET", "SshEdit", "ssh_port"}) ==
                RollbackEnrollment::Supported,
            "NET/SshEdit ssh_port must be enrolled");
    require(rollbackEnrollment({"NET", "SshEdit", "ssh_max_auth_tries"}) ==
                RollbackEnrollment::Supported,
            "NET/SshEdit ssh_max_auth_tries must be enrolled");
    require(rollbackEnrollment({"NET", "SshEdit", "ssh_root_login"}) ==
                RollbackEnrollment::Supported,
            "NET/SshEdit ssh_root_login must be enrolled");
    require(rollbackEnrollment({"NET", "SshEdit", "ssh_pubkey_auth"}) ==
                RollbackEnrollment::Supported,
            "NET/SshEdit ssh_pubkey_auth must be enrolled");
    require(rollbackEnrollment({"NET", "SshEdit", "ssh_use_pam"}) ==
                RollbackEnrollment::Supported,
            "NET/SshEdit ssh_use_pam must be enrolled");
    require(rollbackEnrollment({"NET", "SshEdit", "ssh_future_policy"}) ==
                RollbackEnrollment::Unsupported,
            "unknown future SSH policy must not be auto-enrolled");
    require(rollbackEnrollment({"OSS", "Grub", "grub_timeout"}) ==
                RollbackEnrollment::Supported,
            "whitelisted GRUB policies are rollback-supported");
    require(rollbackEnrollment({"OSS", "Grub", "grub_cmdline_linux"}) ==
                RollbackEnrollment::Supported,
            "grub_cmdline_linux must be enrolled");
    require(rollbackEnrollment({"OSS", "Grub", "grub_disable_recovery"}) ==
                RollbackEnrollment::Supported,
            "grub_disable_recovery must be enrolled");
    require(rollbackEnrollment({"OSS", "Grub", "grub_future_policy"}) ==
                RollbackEnrollment::Unsupported,
            "unknown future GRUB policies must not be auto-enrolled");
    require(rollbackEnrollment({"IDENTITY_ACCESS", "SSSD",
                                "sssd_offline_credentials_expiration"}) ==
                RollbackEnrollment::Supported,
            "sssd_offline_credentials_expiration must be enrolled");
    require(rollbackEnrollment(
                {"IDENTITY_ACCESS", "SSSD", "sssd_future_policy"}) ==
                RollbackEnrollment::Unsupported,
            "unknown future SSSD policies must not be auto-enrolled");
    for(const auto* name:{"sssd_cache_credentials","sssd_account_cache_expiration"})
        require(rollbackEnrollment({"IDENTITY_ACCESS","SSSD",name})==RollbackEnrollment::Supported,
            "I6 SSSD policies must be enrolled explicitly");
    require(rollbackEnrollment({"IDENTITY_ACCESS", "KERBEROS",
                                "kerberos_ticket_lifetime"}) ==
                RollbackEnrollment::Supported,
            "kerberos_ticket_lifetime must be enrolled");
    require(rollbackEnrollment(
                {"IDENTITY_ACCESS", "KERBEROS", "kerberos_future_policy"}) ==
                RollbackEnrollment::Unsupported,
            "unknown future Kerberos policies must not be auto-enrolled");
    require(rollbackEnrollment(
                {"IDENTITY_ACCESS", "Pam", "pam_future_policy"}) ==
                RollbackEnrollment::NotEnrolled,
            "other IDENTITY_ACCESS submodules stay outside the rollback "
            "system");
    // Lasting contract: the five scalar login.defs PASSWORD_AGING policies
    // are journal-backed; the two operational policies intentionally use a
    // non-reverting NotEnrolled lifecycle (disable stops future chage
    // enforcement and preserves account aging state); an unknown future
    // PASSWORD_AGING policy must never silently inherit NotEnrolled.
    for (const std::string name : {"password_min_age_days",
                                    "password_max_age_days",
                                    "password_expiration_warning_days",
                                    "regular_user_uid_min",
                                    "regular_user_uid_max"}) {
        require(rollbackEnrollment({"IDENTITY_ACCESS", "PASSWORD_AGING",
                                    name}) == RollbackEnrollment::Supported,
                "scalar PASSWORD_AGING policy must stay rollback-supported: " +
                    name);
    }
    for (const std::string name :
         {"password_aging_apply_to_existing_accounts",
          "password_aging_enforce_for_root"}) {
        const PolicyRef policy{"IDENTITY_ACCESS", "PASSWORD_AGING", name};
        require(rollbackEnrollment(policy) ==
                    RollbackEnrollment::NotEnrolled,
                "operational PASSWORD_AGING policy must be intentionally "
                "NotEnrolled: " + name);
        require(effectiveRollbackEnrollment(policy, RollbackExecutorDeps{}) ==
                    RollbackEnrollment::NotEnrolled,
                "operational PASSWORD_AGING policy must stay NotEnrolled in "
                "the contextual enrollment: " + name);
    }
    const PolicyRef futureAging{
        "IDENTITY_ACCESS", "PASSWORD_AGING", "future_policy"};
    require(rollbackEnrollment(futureAging) ==
                RollbackEnrollment::Unsupported,
            "unknown future PASSWORD_AGING policy must be Unsupported, "
            "never a silent NotEnrolled");
    require(effectiveRollbackEnrollment(futureAging,
                                        RollbackExecutorDeps{}) ==
                RollbackEnrollment::Unsupported,
            "unknown future PASSWORD_AGING policy must stay Unsupported in "
            "the contextual enrollment");
}

void testUserCreationExecutorOwnershipRelease() {
    using namespace fic::identity::user_creation;
    TempTree tree("/tmp/fic-rollback-user-creation-XXXXXX");
    TempJournal journalTree;
    JournalOverride overrideGuard(journalTree.tree.root / "journal.json");
    fic::platform::UserCreationPlatformConfig platform;
    platform.useraddDefaultsPath = tree.root / "etc/default/useradd";
    platform.loginDefsPath = tree.root / "etc/login.defs";
    platform.adduserConfigPath = tree.root / "etc/adduser.conf";
    writeFile(platform.useraddDefaultsPath, "HOME=/home\n");

    const std::vector<Assignment> applied{{"HOME", "HOME=/srv/home"}};
    std::string content;
    std::string error;
    bool changed = false;
    require(upsertPolicyBlock(readFile(platform.useraddDefaultsPath),
                ConfigKind::UseraddDefaults, "user_home_base_directory",
                applied, content, changed, error),
            error);
    writeFile(platform.useraddDefaultsPath, content);

    const PolicyRef policy{"IDENTITY_ACCESS", "USER_CREATION",
                           "user_home_base_directory"};
    UndoRemoveUserCreationManagedPolicy undo;
    undo.policyName = policy.policyName;
    undo.configKind = UserCreationConfigKind::UseraddDefaults;
    undo.configPath = platform.useraddDefaultsPath.string();
    undo.appliedAssignments = {{"HOME", "HOME=/srv/home"}};
    recordApplied(policy, undo.configPath,
                  {MutationBackend::UserCreation, undo});

    RollbackExecutorDeps deps;
    deps.userCreationPlatform = platform;
    const RollbackReport report = rollbackPolicyBeforeDisable(
        policy, undo.configPath, deps);
    require(report.status == RollbackStatus::Success, report.message);
    require(readFile(platform.useraddDefaultsPath) == "HOME=/home\n",
            "executor restored history instead of releasing owned sub-block");

    std::string journalError;
    MutationJournal* journal =
        DaemonMutationJournal::instance().tryGet(journalError);
    require(journal != nullptr, journalError);
    const auto records = journal->records();
    require(records.size() == 1 &&
                records.front().status == MutationStatus::RolledBack,
            "executor did not commit physical ownership release to journal");
}

struct FakePamState {
    fic::identity::pam::PamTopologyState state =
        fic::identity::pam::PamTopologyState::Enabled;
    bool manageable = true;
    bool disableSucceeds = true;
    int disableCalls = 0;
};

class FakePamManager final : public fic::identity::pam::PamTopologyManager {
public:
    bool confirmDurable(std::string& error) const override {
        error.clear(); return true;
    }
    explicit FakePamManager(std::shared_ptr<FakePamState> state)
        : state_(std::move(state)) {}
    bool inspect(fic::identity::pam::PamTopologyStatus& status,
                 std::string& error) override {
        status = {state_->state, state_->manageable, {}, {}};
        error.clear();
        return true;
    }
    bool canEnable(std::string& error) const override {
        error.clear(); return true;
    }
    bool enable(std::string& error) override {
        error.clear(); return true;
    }
    bool disable(std::string& error) override {
        ++state_->disableCalls;
        if (!state_->disableSucceeds) {
            error = "injected PAM disable failure";
            return false;
        }
        state_->state = fic::identity::pam::PamTopologyState::Disabled;
        error.clear();
        return true;
    }
private:
    std::shared_ptr<FakePamState> state_;
};

void testPamOwnershipRelease() {
    using namespace fic::platform;
    PamRollbackOptions options;
    options.platform.scopes = {{PamScope::EffectivePasswordStack, {"passwd"}}};
    PamCapabilityConfig capability;
    capability.capability = PamCapability::PasswordHistory;
    capability.scope = PamScope::EffectivePasswordStack;
    capability.topology = PamTopologyStrategyKind::PamAuthUpdate;
    capability.activationIdentifiers = {"fic-pwhistory"};
    options.platform.capabilities = {capability};
    auto state = std::make_shared<FakePamState>();
    options.managerFactory = [state](const auto&, const auto&,
                                     std::string& error) {
        error.clear();
        return std::make_unique<FakePamManager>(state);
    };
    const UndoDisablePamCapability undo{
        "enable_password_history", PamTopologyKind::PamAuthUpdate,
        {"fic-pwhistory"}};
    const auto orphan = inspectUnrecordedPamCapability(
        options, "enable_password_history");
    require(orphan.state == PamRollbackState::Conflict,
            "FIC marker without provenance must fail closed");
    auto mismatched = undo;
    mismatched.activationIdentifiers = {"foreign"};
    require(undoPamCapability(options, 42, mismatched).state ==
                PamRollbackState::Conflict,
            "recorded selection domain must match current profile");
    require(state->disableCalls == 0,
            "mismatched provenance must not invoke native disable");
    state->manageable = false;
    require(undoPamCapability(options, 42, undo).state ==
                PamRollbackState::AlreadyReleased,
            "external equivalent topology must not be disabled");
    state->manageable = true;
    require(undoPamCapability(options, 42, undo).state ==
                PamRollbackState::Conflict,
            "legacy profile-backed password history must not be "
            "destructively released");
    require(state->disableCalls == 0,
            "legacy profile-backed rollback invoked native disable");
    PamRollbackOptions staticOptions;
    staticOptions.platform.scopes = {
        {PamScope::EffectivePasswordStack, {"passwd"}}};
    PamCapabilityConfig staticCapability;
    staticCapability.capability = PamCapability::PasswordQuality;
    staticCapability.scope = PamScope::EffectivePasswordStack;
    staticCapability.topology = PamTopologyStrategyKind::StaticVerifyOnly;
    staticOptions.platform.capabilities = {staticCapability};
    require(inspectUnrecordedPamCapability(staticOptions,
                "enable_password_quality").state ==
                PamRollbackState::AlreadyReleased,
            "StaticVerifyOnly must not require a native deactivation manager");

    PamRollbackOptions qualityOptions;
    qualityOptions.platform.scopes = {
        {PamScope::EffectivePasswordStack, {"passwd"}}};
    PamCapabilityConfig quality = capability;
    quality.capability = PamCapability::PasswordQuality;
    quality.activationIdentifiers = {"fic-pwquality"};
    qualityOptions.platform.capabilities = {quality};
    auto qualityState = std::make_shared<FakePamState>();
    qualityOptions.managerFactory = [qualityState](const auto&, const auto&,
                                                   std::string& error) {
        error.clear();
        return std::make_unique<FakePamManager>(qualityState);
    };
    const UndoDisablePamCapability qualityUndo{
        "enable_password_quality", PamTopologyKind::PamAuthUpdate,
        {"fic-pwquality"}};

    // Exact profile name + journal record is still not causal provenance.
    require(undoPamCapability(qualityOptions, 42, qualityUndo).state ==
                PamRollbackState::Conflict &&
                qualityState->disableCalls == 0,
            "FIC-specific pwquality profile must fail closed without a "
            "physical ownership witness");

    // ABA regression: the old journal remains, but the FIC marker disappeared
    // and an administrator supplied an equivalent distro topology. Rollback
    // must close the FIC provenance without touching the external selection.
    qualityState->state = fic::identity::pam::PamTopologyState::Enabled;
    qualityState->manageable = false;
    qualityState->disableCalls = 0;
    require(undoPamCapability(qualityOptions, 42, qualityUndo).state ==
                PamRollbackState::AlreadyReleased &&
                qualityState->disableCalls == 0,
            "external pwquality replacement must never be disabled");

    // Records from the old shared-identifier architecture are not migrated:
    // their ownership domain no longer matches the platform profile.
    auto legacySharedUndo = qualityUndo;
    legacySharedUndo.activationIdentifiers = {"pwquality"};
    require(undoPamCapability(qualityOptions, 42, legacySharedUndo).state ==
                PamRollbackState::Conflict &&
                qualityState->disableCalls == 0,
            "legacy shared pwquality provenance must require reconciliation");
}

void testPamExecutorJournalLifecycle() {
    using namespace fic::platform;
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    RollbackExecutorDeps deps;
    deps.pamPlatform.scopes = {{PamScope::EffectivePasswordStack, {"passwd"}}};
    PamCapabilityConfig capability;
    capability.capability = PamCapability::PasswordHistory;
    capability.scope = PamScope::EffectivePasswordStack;
    capability.topology = PamTopologyStrategyKind::PamAuthUpdate;
    capability.activationIdentifiers = {"fic-pwhistory"};
    deps.pamPlatform.capabilities = {capability};
    auto state = std::make_shared<FakePamState>();
    deps.pamManagerFactory = [state](const auto&, const auto&,
                                     std::string& error) {
        error.clear();
        return std::make_unique<FakePamManager>(state);
    };
    const PolicyRef policy{"IDENTITY_ACCESS", "PAM",
                           "enable_password_history"};
    const std::string resource = "capability/enable_password_history";
    const UndoAction undo{MutationBackend::Pam, UndoDisablePamCapability{
        "enable_password_history", PamTopologyKind::PamAuthUpdate,
        {"fic-pwhistory"}}};
    require(rollbackPolicyBeforeDisable(policy, resource, deps).status ==
                RollbackStatus::Conflict,
            "unrecorded FIC-owned PAM topology must refuse disable");
    const MutationId id = recordApplied(policy, resource, undo);
    const RollbackReport report =
        rollbackPolicyBeforeDisable(policy, resource, deps);
    require(report.status == RollbackStatus::Conflict &&
                state->disableCalls == 0,
            "legacy journal-backed PAM profile rollback must fail closed");
    std::string error;
    auto* persisted = DaemonMutationJournal::instance().tryGet(error);
    require(persisted != nullptr, error);
    require(persisted->records().front().id == id &&
                persisted->records().front().status !=
                    MutationStatus::RolledBack,
            "conflicting legacy PAM rollback closed its journal record");
    state->state = fic::identity::pam::PamTopologyState::Enabled;
    state->manageable = false;
    recordApplied(policy, resource, undo);
    require(rollbackPolicyBeforeDisable(policy, resource, deps).status ==
                RollbackStatus::NothingToDo && state->disableCalls == 0,
            "external equivalent PAM topology must remain untouched");
    state->manageable = true;
    state->disableSucceeds = false;
    recordApplied(policy, resource, undo);
    require(rollbackPolicyBeforeDisable(policy, resource, deps).status ==
                RollbackStatus::Conflict &&
                state->disableCalls == 0,
            "legacy PAM profile rollback must refuse native disable");
}

// --------------------------------------------------- PAM provider guard ----
// Step 7F follow-up: the managed provider OPTION policy no-journal guard
// (§58) must be REACHABLE through the production executor. The generic
// capability inspector understands only enable_* names, so the provider
// branch must run BEFORE it.

fic::platform::PamCapabilityConfig providerGuardCapability(
    const std::filesystem::path& configPath) {
    using namespace fic::platform;
    PamCapabilityConfig capability;
    capability.capability = PamCapability::AuthenticationLockout;
    capability.provider = PamProviderKind::PamFaillock;
    capability.configurationMode =
        PamCapabilityConfigurationMode::ProviderConfigFile;
    capability.configPath = configPath;
    PamProviderConfigTopology topology;
    topology.primaryPath = configPath;
    capability.configTopology = topology;
    return capability;
}

void testManagedProviderNoRecordNoMarkerIsNothingToDo() {
    TempTree tree("/tmp/fic-pam-provider-guard-XXXXXX");
    JournalOverride overrideGuard(tree.root / "journal.json");
    RollbackExecutorDeps deps;
    deps.pamPlatform.capabilities = {
        providerGuardCapability(tree.root / "faillock.conf")};
    // No journal record, no physical FIC state: the disable proceeds.
    const RollbackReport report = rollbackPolicyBeforeDisable(
        {"IDENTITY_ACCESS", "PAM", "failed_authentication_attempts"}, "",
        deps);
    require(report.status == RollbackStatus::NothingToDo,
            "managed provider option without record/marker must be a "
            "no-op: " + report.message);
    require(!std::filesystem::exists(tree.root / "faillock.conf"),
            "the no-record path must never create the primary");
}

void testManagedProviderOrphanEntryIsConflict() {
    TempTree tree("/tmp/fic-pam-provider-guard-XXXXXX");
    JournalOverride overrideGuard(tree.root / "journal.json");
    RollbackExecutorDeps deps;
    const std::filesystem::path configPath = tree.root / "faillock.conf";
    deps.pamPlatform.capabilities = {providerGuardCapability(configPath)};
    // Orphan FIC entry WITHOUT journal provenance: adopted never, deleted
    // never — the disable is refused and the file stays byte-identical.
    fic::identity::pam::PamProviderEntrySpec spec;
    spec.provider = "pam_faillock";
    spec.policy = "failed_authentication_attempts";
    spec.managedKey = "deny";
    spec.value = "5";
    spec.mutationId = 7;
    fic::identity::pam::PamProviderMutationResult applied =
        fic::identity::pam::setPamProviderManagedEntry(
            "# admin\n", spec,
            fic::identity::pam::PamProviderBlockPlacementRequest::End);
    require(applied.ok, "orphan entry fixture: " + applied.error);
    writeFile(configPath, applied.content);
    const std::string before = readFile(configPath);
    const RollbackReport report = rollbackPolicyBeforeDisable(
        {"IDENTITY_ACCESS", "PAM", "failed_authentication_attempts"}, "",
        deps);
    require(report.status == RollbackStatus::Conflict,
            "orphan managed entry must conflict: " + report.message);
    require(readFile(configPath) == before,
            "orphan marker must remain byte-identical");
}

void testManagedProviderOrphanWrapperIsConflict() {
    TempTree tree("/tmp/fic-pam-provider-guard-XXXXXX");
    JournalOverride overrideGuard(tree.root / "journal.json");
    RollbackExecutorDeps deps;
    const std::filesystem::path configPath = tree.root / "faillock.conf";
    deps.pamPlatform.capabilities = {providerGuardCapability(configPath)};
    // Orphan suppression wrapper WITHOUT journal provenance.
    writeFile(configPath,
              std::string("# admin\n") +
                  fic::identity::pam::pamProviderSuppressionWrapperLine(
                      "pam_faillock", "failed_authentication_enforce_for_root",
                      "even_deny_root", 9, "s1", "even_deny_root") +
                  "\n");
    const std::string before = readFile(configPath);
    const RollbackReport report = rollbackPolicyBeforeDisable(
        {"IDENTITY_ACCESS", "PAM", "failed_authentication_enforce_for_root"},
        "", deps);
    require(report.status == RollbackStatus::Conflict,
            "orphan suppression wrapper must conflict: " + report.message);
    require(readFile(configPath) == before,
            "orphan wrapper must remain byte-identical");
}

void testLegacyCapabilityPolicyStaysWithCapabilityInspector() {
    TempTree tree("/tmp/fic-pam-provider-guard-XXXXXX");
    JournalOverride overrideGuard(tree.root / "journal.json");
    RollbackExecutorDeps deps;
    using namespace fic::platform;
    PamCapabilityConfig capability;
    capability.capability = PamCapability::PasswordQuality;
    capability.scope = PamScope::EffectivePasswordStack;
    capability.topology = PamTopologyStrategyKind::StaticVerifyOnly;
    capability.activationIdentifiers = {"fic-pwquality"};
    deps.pamPlatform.capabilities = {capability};
    deps.pamPlatform.scopes = {
        {PamScope::EffectivePasswordStack, {"passwd"}}};
    // enable_* policies keep the legacy capability inspector: a
    // StaticVerifyOnly topology answers AlreadyReleased ("Static PAM
    // topology is not FIC-owned") — a message the provider guard never
    // produces, proving the dispatch stayed on the capability branch.
    const RollbackReport report = rollbackPolicyBeforeDisable(
        {"IDENTITY_ACCESS", "PAM", "enable_password_quality"}, "", deps);
    require(report.status == RollbackStatus::NothingToDo &&
                report.message.find("Static PAM topology") !=
                    std::string::npos,
            "enable_* policies must stay on the legacy capability "
            "inspector: " + report.message);
}

void testNotEnrolledPolicyKeepsLegacyDisable() {
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        {"TCB", "Unknown", "legacy_policy"}, "", RollbackExecutorDeps{});
    require(report.status == RollbackStatus::Success,
            "not enrolled policy must allow legacy disable");
    require(report.rollbackCompleted(), "legacy disable must not be refused");
}

// Operational PASSWORD_AGING policies intentionally use a non-reverting
// NotEnrolled lifecycle: disable stops future enforcement and preserves the
// account aging state that exists at the moment of disable. No journal
// provenance, no chage undo, no baseline exists for them by design.
void testPasswdqcContextualEnrollment() {
    RollbackExecutorDeps deps;
    fic::platform::PamCapabilityConfig quality;
    quality.capability = fic::platform::PamCapability::PasswordQuality;
    quality.provider = fic::platform::PamProviderKind::PamPasswdqc;
    quality.topology = fic::platform::PamTopologyStrategyKind::StaticVerifyOnly;
    quality.configPath = "/etc/passwdqc.conf";
    deps.pamPlatform.capabilities.push_back(quality);
    for (const std::string name : {"passwdqc_strength_thresholds",
            "passwdqc_passphrase_words", "passwdqc_match_length",
            "passwdqc_similar_password", "passwdqc_retry_count",
            "password_quality_enforce_for_root"}) {
        require(effectiveRollbackEnrollment({"IDENTITY_ACCESS", "PAM", name}, deps) ==
                    RollbackEnrollment::Supported,
                "ALT passwdqc policy must use shared managed enrollment: " + name);
    }
    deps.pamPlatform.capabilities.front().configurationMode =
        fic::platform::PamCapabilityConfigurationMode::ModuleArguments;
    require(effectiveRollbackEnrollment({"IDENTITY_ACCESS", "PAM", "passwdqc_match_length"}, deps) ==
                RollbackEnrollment::NotEnrolled, "module arguments must not mutate provider primary");
}

void testFstabNonRevertingLifecycle() {
    for (const std::string name : {
             "fstab_tmp_profile",
             "fstab_var_tmp_profile",
             "fstab_dev_shm_profile",
             "fstab_home_profile",
             "fstab_removable_media_profile",
             "fstab_var_log_secure_options",
             "fstab_var_log_audit_secure_options",
             "fstab_boot_profile",
             "fstab_boot_efi_profile",
             "fstab_srv_profile",
             "fstab_opt_profile"}) {
        const PolicyRef policy{"OSS", "Fstab", name};
        require(rollbackEnrollment(policy) == RollbackEnrollment::NotEnrolled,
                "FSTAB must be explicitly NotEnrolled: " + name);
        require(effectiveRollbackEnrollment(policy, RollbackExecutorDeps{}) ==
                    RollbackEnrollment::NotEnrolled,
                "contextual FSTAB enrollment changed: " + name);
        const auto report = rollbackPolicyBeforeDisable(
            policy, "/etc/fstab", RollbackExecutorDeps{});
        require(report.status == RollbackStatus::Success &&
                    report.rollbackCompleted() && report.outcomes.empty() &&
                    report.message == "Policy не участвует в системе rollback",
                "FSTAB disable must perform no rollback: " + name);
    }
    const PolicyRef future{"OSS", "Fstab", "future_fstab_policy"};
    require(rollbackEnrollment(future) == RollbackEnrollment::Unsupported &&
                effectiveRollbackEnrollment(future, RollbackExecutorDeps{}) ==
                    RollbackEnrollment::Unsupported,
            "unknown FSTAB policy must be Unsupported");
    const auto report = rollbackPolicyBeforeDisable(
        future, "/etc/fstab", RollbackExecutorDeps{});
    require(report.status == RollbackStatus::Unsupported &&
                !report.rollbackCompleted(),
            "unknown FSTAB policy must refuse disable");
}

void testPasswordAgingOperationalNotEnrolledLifecycle() {
    const PolicyRef bulk{"IDENTITY_ACCESS", "PASSWORD_AGING",
                         "password_aging_apply_to_existing_accounts"};
    const PolicyRef root{"IDENTITY_ACCESS", "PASSWORD_AGING",
                         "password_aging_enforce_for_root"};

    for (const PolicyRef& policy : {bulk, root}) {
        // NotEnrolled early-return branch: no journal access by construction
        // (the message is unique to that branch and no outcomes are produced).
        const RollbackReport report =
            rollbackPolicyBeforeDisable(policy, "", RollbackExecutorDeps{});
        require(report.status == RollbackStatus::Success &&
                    report.rollbackCompleted() && report.outcomes.empty() &&
                    report.message.find("не участвует в системе rollback") !=
                        std::string::npos,
            "operational PASSWORD_AGING disable must complete without "
            "rollback work: " + policy.policyName + " — " + report.message);
    }

    // Production disable flow: allowed for both operational policies and
    // must not create any mutation journal records.
    TempJournal journal;
    const std::filesystem::path journalPath =
        journal.tree.root / "journal.json";
    JournalOverride overrideGuard(journalPath);
    writeFile(fic::core::FicRuntimePaths::get().configDir /
                  "IDENTITY_ACCESS.conf",
              "_schema_version=1\n"
              "password_aging_apply_to_existing_accounts.status=ENABLE\n"
              "password_aging_apply_to_existing_accounts.value=yes\n"
              "password_aging_enforce_for_root.status=ENABLE\n"
              "password_aging_enforce_for_root.value=yes\n");
    for (const PolicyRef& policy : {bulk, root}) {
        const fic::daemon::PolicyMutationResult result =
            fic::daemon::disablePolicyAfterLookup(policy, "",
                                                  RollbackExecutorDeps{});
        require(result.ok,
                "production disable refused for operational PASSWORD_AGING "
                "policy: " + policy.policyName + " — " + result.detail);
    }
    const std::string config = readFile(
        fic::core::FicRuntimePaths::get().configDir / "IDENTITY_ACCESS.conf");
    require(config.find("password_aging_apply_to_existing_accounts."
                        "status=DISABLE") != std::string::npos &&
                config.find("password_aging_enforce_for_root.status=DISABLE") !=
                    std::string::npos,
            "production disable flow did not persist DISABLE for both "
            "operational policies");
    require(!std::filesystem::exists(journalPath),
            "operational PASSWORD_AGING disable created journal records");

    // Unknown future PASSWORD_AGING policy: Unsupported refuses the disable
    // fail-closed instead of silently inheriting NotEnrolled.
    const RollbackReport future = rollbackPolicyBeforeDisable(
        {"IDENTITY_ACCESS", "PASSWORD_AGING", "future_policy"}, "",
        RollbackExecutorDeps{});
    require(future.status == RollbackStatus::Unsupported &&
                !future.rollbackCompleted(),
            "unknown future PASSWORD_AGING policy must refuse disable");
}

void testSddmRootDisable() {
    namespace fs = std::filesystem;
    TempJournal fixture;
    const auto journal = fixture.tree.root / "journal.json";
    JournalOverride guard(journal);
    std::string error;
    auto* store = DaemonMutationJournal::instance().tryGet(error);
    require(store && store->usable() && store->records().empty(), "empty journal required: " + error);
    const auto dir = fixture.tree.root / "pam.d";
    const auto target = dir / "sddm";
    const auto other = dir / "gdm-password";
    const auto config = fic::core::FicRuntimePaths::get().configDir / "IDENTITY_ACCESS.conf";
    const PolicyRef policy{"IDENTITY_ACCESS", "PAM", "disable_root_sddm_login"};
    const std::string enabled = "_schema_version=1\ndisable_root_sddm_login.status=ENABLE\n"
                                "disable_root_sddm_login.value=ENABLE\n";
    RollbackExecutorDeps deps;
    deps.pamPlatform.trustedAuthenticationExclusions = {
        {"sddm", "pam_succeed_if.so",
         fic::platform::PamTrustedAuthenticationExclusionReason::ExplicitSubjectExclusion,
         "root", "required", {"user", "!=", "root", "quiet_success"},
         target, "common-auth", "requisite"}};
    require(effectiveRollbackEnrollment(policy, deps) == RollbackEnrollment::Unsupported,
            "SDDM must not claim automatic rollback");
    writeFile(other, "unchanged\n");
    fs::permissions(dir, fs::perms::owner_all);
    const auto check = [&](bool allowed, const std::string& label) {
        writeFile(config, enabled);
        const auto result = fic::daemon::disablePolicyAfterLookup(policy, "", deps);
        require(result.ok == allowed, label + ": unexpected disable result " + result.detail);
        const auto saved = readFile(config);
        if (allowed) {
            require(saved.find("disable_root_sddm_login.status=DISABLE") != std::string::npos &&
                    saved.find("disable_root_sddm_login.value=ENABLE") != std::string::npos,
                    label + ": incorrect saved state");
        } else {
            require(saved == enabled, label + ": changed config on refusal");
        }
        require(readFile(other) == "unchanged\n" && store->records().empty(),
                label + ": unrelated PAM or journal mutation");
    };
    deps.pamPlatform.trustedAuthenticationExclusions.front().source = dir / "missing" / "sddm";
    check(false, "absent parent");
    deps.pamPlatform.trustedAuthenticationExclusions.front().source = target;
    require(rollbackPolicyBeforeDisable(policy, "", deps).status == RollbackStatus::NothingToDo,
            "missing SDDM service must require no rollback");
    check(true, "absent");
    require(!fs::exists(fs::symlink_status(target)), "disable created SDDM");
    const std::string include = "@include common-auth\n";
    const std::string native = "auth required pam_succeed_if.so user != root quiet_success\n";
    const std::string enforced = "auth requisite pam_succeed_if.so user != root quiet_success\n";
    for (const auto& content : {include, native + include, enforced + include,
                                native + native + include, include + native, include + include,
                                "auth optional pam_succeed_if.so user != root quiet_success\n" + include,
                                "-auth requisite pam_succeed_if.so user != root quiet_success\n" + include,
                                "auth [success=ok default=bad] pam_succeed_if.so user != root\n" + include,
                                "invalid\n" + include, native, include + '\0'}) {
        writeFile(target, content);
        fs::permissions(target, fs::perms::owner_read | fs::perms::owner_write);
        check(content == include || content == native + include, content);
        require(readFile(target) == content, "disable modified SDDM");
    }
    fs::remove(target);
    fs::create_symlink("missing", target);
    check(false, "dangling symlink");
    require(fs::is_symlink(target), "removed symlink");
    fs::remove(target);
    fs::create_directory(target);
    check(false, "directory");
    fs::remove(target);
    writeFile(target, include);
    fs::permissions(target, fs::perms::owner_read | fs::perms::owner_write);
    fs::create_hard_link(target, dir / "alias");
    check(false, "hard link");
    fs::remove(dir / "alias");
    fs::permissions(target, fs::perms::others_write, fs::perm_options::add);
    check(false, "writable");
    if (::geteuid() != 0) {
        fs::permissions(target, fs::perms::none);
        check(false, "unreadable");
        fs::permissions(target, fs::perms::owner_all);
    }
    require(readFile(target) == include, "changed untrusted target");
    fs::remove(target);
    fs::permissions(dir, fs::perms::others_write, fs::perm_options::add);
    check(false, "untrusted parent");
    fs::permissions(dir, fs::perms::owner_all);
    const PolicyRef future{"IDENTITY_ACCESS", "PAM", "future_pam_policy"};
    require(effectiveRollbackEnrollment(future, deps) == RollbackEnrollment::Unsupported &&
            !fic::daemon::disablePolicyAfterLookup(future, "", deps).ok,
            "unknown PAM policy allowed");
}

void testModeAndOwnerProductionDisableFlowIsReleaseOnly() {
    TempJournal journal;
    const std::filesystem::path journalPath=journal.tree.root/"journal.json";
    JournalOverride overrideGuard(journalPath);
    const std::filesystem::path managed=journal.tree.root/"managed";
    writeFile(managed,"data");
    require(::chmod(managed.c_str(),0644)==0,"system fixture chmod failed");

    const struct passwd* user=::getpwuid(::geteuid());
    const struct group* group=::getgrgid(::getegid());
    require(user!=nullptr&&group!=nullptr,"test identity lookup failed");
    fic::platform::DacPlatformConfig platform;
    fic::platform::DacPlatformConfig::PathContract system;
    system.metadata={user->pw_name,group->gr_name,0644};
    fic::platform::DacPlatformConfig::PathContract strict;
    strict.metadata={user->pw_name,group->gr_name,0600};
    platform.modeAndOwnerObjects.push_back({"fixture",
        fic::platform::DacPlatformConfig::StaticPathObject{managed,{
            {fic::platform::DacPlatformConfig::Profile::System,system},
            {fic::platform::DacPlatformConfig::Profile::Strict,strict}}}});

    writeFile(fic::core::FicRuntimePaths::get().configDir/"DAC.conf",
              "_schema_version=1\n"
              "mode_and_owner_profiles.status=ENABLE\n"
              "mode_and_owner_profiles.value={\"fixture\":\"strict\"}\n");
    DAC_mode_and_owner_profiles policy(platform);
    require(policy.apply(),"strict profile apply failed");
    struct stat before {};
    require(::stat(managed.c_str(),&before)==0&&
                (before.st_mode&07777)==0600,
            "strict profile was not applied before disable");

    const fic::daemon::PolicyMutationResult result =
        fic::daemon::disablePolicyAfterLookup(
            {"DAC","Mode_and_Owner","mode_and_owner_profiles"},"",
            RollbackExecutorDeps{});
    require(result.ok,"production DAC disable flow failed: "+result.detail);
    const std::string config=readFile(
        fic::core::FicRuntimePaths::get().configDir/"DAC.conf");
    require(config.find("mode_and_owner_profiles.status=DISABLE")!=
                std::string::npos,
            "production disable flow did not persist DISABLE");
    require(config.find("mode_and_owner_profiles.value={\"fixture\":\"strict\"}")!=
                std::string::npos,
            "production disable flow changed the selected value");
    struct stat after {};
    require(::stat(managed.c_str(),&after)==0,"disabled fixture stat failed");
    require(before.st_uid==after.st_uid&&before.st_gid==after.st_gid&&
                (before.st_mode&07777)==(after.st_mode&07777),
            "DISABLE changed managed object metadata");
    require(!std::filesystem::exists(journalPath),
            "DAC disable created rollback records");
}

void testAuthenticationProductionDisable() {
    TempJournal tree;
    JournalOverride overrideGuard(tree.tree.root / "journal.json");
    SudoersConfigurationOptions options;
    options.mainPath = tree.tree.root / "sudoers";
    options.managedPath = tree.tree.root / "99-fic.conf";
    options.enforceOwnership = false;
    const std::string original = "Defaults:alice !authenticate\r\n"
        "alice ALL=(root) NOPASSWD: /bin/echo allowed, \\\n    /bin/true";
    writeFile(options.mainPath, original);
    std::string error;
    auto* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    const auto applied = fic::sudoers::AuthenticationTransaction(options, *journal).reconcile();
    require(applied.ok, applied.message);
    const PolicyRef auth{"DAC", "SudoEdit", "sudo_require_authentication"};
    const auto owned = readFile(options.mainPath);
    bool scopeRequested = true;
    RollbackExecutorDeps deps;
    deps.sudoersOptions = [options] { return options; };
    deps.sudoRequestedState = [&](bool& a, bool& scoped, std::string&) { a = true; scoped = scopeRequested; return true; };
    auto report = rollbackPolicyBeforeDisable(auth, fic::sudoers::kAuthenticationResource, deps);
    require(report.status == RollbackStatus::Conflict && readFile(options.mainPath) == owned,
            "production disable ignored requested scope without its record");
    require(journal->activeRecords(auth).front().status == MutationStatus::RollbackFailed,
            "failed disable lost authentication provenance");
    scopeRequested = false;
    report = rollbackPolicyBeforeDisable(auth, fic::sudoers::kAuthenticationResource, deps);
    require(report.rollbackCompleted() && readFile(options.mainPath) == original && journal->activeRecords(auth).empty(),
            "production auth disable did not restore exact bytes: " + report.message);
    report = rollbackPolicyBeforeDisable(auth, fic::sudoers::kAuthenticationResource, deps);
    require(report.status == RollbackStatus::NothingToDo, "no-record auth disable failed");
    std::string replacement; bool scoped;
    require(fic::sudoers::authenticationReplacement(original.substr(original.find("alice ALL=")), replacement, scoped, error), error);
    auto frame = fic::sudoers::makeAuthenticationWrapper(fic::sudoers::generateSudoWrapperMutationId(0),
        original.substr(original.find("alice ALL=")), replacement);
    writeFile(options.mainPath, fic::sudoers::joinPhysicalLines(frame));
    const auto orphan = readFile(options.mainPath);
    report = rollbackPolicyBeforeDisable(auth, fic::sudoers::kAuthenticationResource, deps);
    require(!report.rollbackCompleted() && readFile(options.mainPath) == orphan, "orphan auth ownership adopted by disable");
}

void testUnsupportedPolicyRefusesDisable() {
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        {"DAC", "SudoEdit", "sudo_future_policy"}, "",
        RollbackExecutorDeps{});
    require(report.status == RollbackStatus::Unsupported,
            "enrolled but unsupported policy must refuse disable");
    require(!report.rollbackCompleted(),
            "unsupported rollback must refuse the disable");
}

void testSysctlPendingReleaseSurvivesExecutorFailure() {
    SysctlTree tree;tree.createManagedValue("vm.swappiness","10");
    TempJournal storage;auto path=storage.tree.root/"journal.json";JournalOverride overrideGuard(path);
    auto id=recordApplied(kSysctlPolicy,"vm.swappiness",sysctlUndo("10"));
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);require(journal!=nullptr,error);
    SysctlConfiguration config(tree.options());require(config.loadManaged(error),error);
    std::optional<AtomicTargetState> target;
    require(SysctlConfiguration::planRemoval(config.snapshot(),"vm.swappiness","10",true,target,error)&&journal->beginSysctlRelease(id,config.snapshot(),target,error),error);
    writeFile(tree.options().platform.managedConfigPath,"vm.swappiness = 99\n");
    auto report=rollbackPolicyBeforeDisable(kSysctlPolicy,"vm.swappiness",tree.deps());
    require(!report.rollbackCompleted(),"third-state release succeeded");
    const auto active=journal->activeRecords(kSysctlPolicy);require(active.size()==1&&active.front().status==MutationStatus::Prepared&&std::get<UndoRemoveManagedSetting>(active.front().undo.payload).sysctl->release.has_value(),"executor overwrote pending intent with RollbackFailed");
    MutationJournal reopened(path);require(reopened.initializeOrLoad(error),error);
    require(reopened.activeRecords(kSysctlPolicy).front().status==MutationStatus::Prepared,"restart lost unresolved release");
}

void testSysctlRollbackRemovesManagedKeyAndMovesRuntime() {
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");
    writeFile(tree.tree.root / "etc/sysctl.d/10-base.conf",
              "vm.swappiness = 30\n");
    writeFile(tree.tree.root / "proc/sys/vm/swappiness", "10\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const MutationId id = recordApplied(
        kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);
    require(report.rollbackCompleted(), "successful rollback must allow disable");
    require(report.outcomes.size() == 1 &&
                report.outcomes.front().status == RollbackStatus::Success,
            report.message);

    // The managed override must be gone; the base configuration value stays.
    SysctlConfiguration verification(tree.options());
    std::string error;
    require(verification.load(error), error);
    const SysctlValueObservation after = verification.inspect("vm.swappiness");
    require(!after.found, "FIC must not calculate the foreign effective value");
    require(readFile(tree.tree.root / "etc/sysctl.d/10-base.conf") == "vm.swappiness = 30\n",
            "rollback must preserve the foreign source");

    // No native callback is supplied by this fixture: release succeeds with a
    // warning, without reading or writing its fake runtime tree.
    SysctlRuntime runtime({tree.tree.root / "proc/sys"});
    std::string runtimeValue;
    require(runtime.readValue("vm.swappiness", runtimeValue, error), error);
    require(runtimeValue == "10",
            "FIC rollback must not calculate/write foreign runtime values");

    // Journal must record the rollback.
    MutationJournal stored(journal.tree.root / "journal.json");
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().id == id &&
                stored.records().front().status == MutationStatus::RolledBack,
            "rollback must be persisted as rolled_back");
}

void testSysctlRollbackConflictOnDrift() {
    SysctlTree tree;
    // The managed value drifted from the recorded applied value.
    tree.createManagedValue("vm.swappiness", "20");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Conflict,
            "drifted managed value must fail closed as conflict: " +
                report.message);
    require(!report.rollbackCompleted(),
            "conflict must refuse the disable");

    // The drifted value must be left untouched.
    SysctlConfiguration verification(tree.options());
    std::string error;
    require(verification.loadManaged(error), error);
    const SysctlValueObservation after = verification.inspect("vm.swappiness");
    require(after.found && after.value == "20",
            "conflicting managed value must not be modified");
}

void testSysctlRollbackRemovesShadowedManagedEntry() {
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");
    // A later external source shadows the FIC entry: the effective value is
    // not FIC-owned anymore, but the FIC-owned persistent entry must still be
    // removed so it cannot become effective again after the override is gone.
    writeFile(tree.tree.root / "etc/sysctl.d/zzzzz-external.conf",
              "vm.swappiness = 1\n");
    writeFile(tree.tree.root / "proc/sys/vm/swappiness", "1\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const MutationId id = recordApplied(
        kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);
    require(report.rollbackCompleted(), "successful rollback must allow disable");

    // The FIC entry is gone from the managed artifact.
    SysctlConfiguration verification(tree.options());
    std::string error;
    require(verification.loadManaged(error), error);
    const SysctlValueObservation managedAfter =
        verification.inspectManagedValue("vm.swappiness");
    require(!managedAfter.found,
            "shadowed FIC managed entry must still be removed by rollback");

    // The external source keeps ownership of the effective value.
    const SysctlValueObservation after = verification.inspect("vm.swappiness");
    require(!after.found,
            "rollback must not parse the late foreign source");

    // Runtime follows the recomputed external value.
    SysctlRuntime runtime({tree.tree.root / "proc/sys"});
    std::string runtimeValue;
    require(runtime.readValue("vm.swappiness", runtimeValue, error), error);
    require(runtimeValue == "1",
            "runtime sysctl must follow the remaining external value");

    // Journal must record the rollback.
    MutationJournal stored(journal.tree.root / "journal.json");
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().id == id &&
                stored.records().front().status == MutationStatus::RolledBack,
            "shadowed entry rollback must be persisted as rolled_back");
}

void testSysctlProvenanceUnavailableWithoutJournal() {
    SysctlTree tree;
    // The FIC managed file owns the resource, but no journal records exist
    // (legacy apply before the rollback system): disable must be refused.
    tree.createManagedValue("vm.swappiness", "10");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Unsupported,
            "unprovenanced FIC-owned sysctl change must refuse disable: " +
                report.message);
    require(!report.rollbackCompleted(),
            "provenance failure must refuse the disable");
}

void testSysctlLegacyProvenanceRefusedWhenShadowed() {
    SysctlTree tree;
    // Legacy state: the FIC managed file contains the key, but an external
    // source currently shadows it and no journal records exist. The hidden
    // FIC-owned state must refuse the disable (fail closed), not be ignored.
    tree.createManagedValue("vm.swappiness", "10");
    writeFile(tree.tree.root / "etc/sysctl.d/zzzzz-external.conf",
              "vm.swappiness = 1\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Unsupported,
            "unprovenanced FIC-owned sysctl state must refuse disable even "
            "when shadowed by an external source: " + report.message);
    require(!report.rollbackCompleted(),
            "provenance failure must refuse the disable");

    // The shadowed FIC entry must be left untouched.
    SysctlConfiguration verification(tree.options());
    std::string error;
    require(verification.loadManaged(error), error);
    const SysctlValueObservation managed =
        verification.inspectManagedValue("vm.swappiness");
    require(managed.found && managed.value == "10",
            "refused rollback must not remove the FIC managed entry");
}

void testSysctlNoRecordsAndNotOwnedIsNothingToDo() {
    SysctlTree tree;
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::NothingToDo,
            "no records and no FIC-owned resource must allow legacy disable: " +
                report.message);
    require(report.rollbackCompleted(), "nothing to do must allow disable");
}


void testSudoRollbackRemovesManagedDefault() {
    SudoersTree tree;
    const auto options = tree.options("Defaults passwd_tries=2");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const auto id = applySudoFixture(options, kSudoPolicy, "passwd_tries", "Defaults passwd_tries=3", "3");
    const auto report = rollbackPolicyBeforeDisable(kSudoPolicy, "passwd_tries", tree.deps(""));
    require(report.status == RollbackStatus::Success, report.message);
    require(!std::filesystem::exists(options.managedPath), "last owned file must be released");
    MutationJournal stored(journal.tree.root / "journal.json");
    std::string error;
    require(stored.load(error), error);
    require(stored.records().size() == 1 && stored.records().front().id == id &&
            stored.records().front().status == MutationStatus::RolledBack, "release journal lifecycle incorrect");
}

void testSudoRollbackConflictOnDrift() {
    SudoersTree tree;
    const auto options = tree.options("Defaults passwd_tries=2");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    applySudoFixture(options, kSudoPolicy, "passwd_tries", "Defaults passwd_tries=3", "3");
    auto drifted = readFile(options.managedPath);
    drifted.replace(drifted.find("passwd_tries=3"), 14, "passwd_tries=5");
    replaceSudoFixture(options.managedPath, drifted);
    const auto report = rollbackPolicyBeforeDisable(kSudoPolicy, "passwd_tries", tree.deps(""));
    require(report.status == RollbackStatus::Conflict && !report.rollbackCompleted(), report.message);
    require(readFile(options.managedPath) == drifted, "foreign drift was overwritten");
}

void testSudoRollbackMissingManagedEntryIsNothingToDo() {
    SudoersTree tree;
    // The journal proves a FIC mutation, but the FIC managed entry is already
    // gone (e.g. a previous rollback): nothing FIC-owned persists, so the
    // external sudoers value must not be touched and disable may proceed.
    const std::string mainSudoers = "Defaults passwd_tries=7";
    const auto options = tree.options(mainSudoers);
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(
        kSudoPolicy, "passwd_tries",
        UndoAction{MutationBackend::Sudo,
                   UndoRemoveManagedSetting{"passwd_tries", "3"}});

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSudoPolicy, "passwd_tries", tree.deps(mainSudoers));
    require(report.status == RollbackStatus::Conflict, report.message);
    require(!report.rollbackCompleted(), "legacy provenance must not be resolved by path absence");
    require(readFile(options.mainPath).find("passwd_tries=7") !=
                std::string::npos,
            "external sudoers content must not be touched");
}

void testSudoRollbackRemovesShadowedManagedEntry() {
    SudoersTree tree;
    const auto options = tree.options("Defaults timestamp_timeout=2");
    const auto external = tree.tree.root / "sudoers.d" / "zzzzz-external";
    writeFile(external, "Defaults timestamp_timeout=10\n");
    const PolicyRef policy{"DAC", "SudoEdit", "sudo_timeout"};
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    applySudoFixture(options, policy, "timestamp_timeout", "Defaults timestamp_timeout=5", "5");
    SudoersConfiguration before(options);
    std::string error;
    require(before.load(error), error);
    require(before.inspectGlobalDefault("timestamp_timeout").value == "5", "owned EOF override must win");
    const auto report = rollbackPolicyBeforeDisable(policy, "timestamp_timeout", tree.deps(""));
    require(report.status == RollbackStatus::Success, report.message);
    SudoersConfiguration after(options);
    require(after.load(error), error);
    require(after.inspectGlobalDefault("timestamp_timeout").value == "10", "foreign default not preserved");
    require(!std::filesystem::exists(options.managedPath), "owned container must be released");
}

void testSudoLegacyProvenanceRefusedWhenShadowed() {
    SudoersTree tree;
    const auto options = tree.options("Defaults timestamp_timeout=2");
    const std::filesystem::path external =
        tree.tree.root / "sudoers.d" / "zzzzz-external";
    const std::string externalContent = "Defaults timestamp_timeout=10\n";
    const std::string managedContent = "Defaults timestamp_timeout=5\n";
    writeFile(external, externalContent);
    writeFile(options.managedPath, managedContent);

    // No journal records: the managed entry may be a legacy FIC mutation and
    // its provenance cannot be proven, even though an external source
    // currently shadows it.
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");

    const PolicyRef policy{"DAC", "SudoEdit", "sudo_timeout"};
    const RollbackReport report = rollbackPolicyBeforeDisable(
        policy, "timestamp_timeout", tree.deps("Defaults timestamp_timeout=2"));
    require(report.status == RollbackStatus::NothingToDo,
            "shadowed legacy managed entry must refuse the disable: " +
                report.message);
    require(report.rollbackCompleted(), "foreign candidate is not FIC ownership");
    require(readFile(options.managedPath) == managedContent,
            "legacy managed entry must not be modified");
    require(readFile(external) == externalContent,
            "external source must not be modified");
}

void testSysctlRollbackKeepsOtherPolicySetting() {
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");
    tree.createManagedValue("kernel.dmesg_restrict", "1");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));
    // A second policy owns another key of the same FIC managed file.
    const PolicyRef other{"SYSCTL", "Global", "dmesg_policy"};
    recordApplied(other, "kernel.dmesg_restrict",
                  UndoAction{MutationBackend::Sysctl,
                             UndoRemoveManagedSetting{"kernel.dmesg_restrict", "1"}});

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);

    const std::string managed =
        readFile(tree.options().platform.managedConfigPath);
    require(managed.find("vm.swappiness") == std::string::npos,
            "rolled back key must be removed from the managed file");
    require(managed.find("kernel.dmesg_restrict") != std::string::npos,
            "another policy setting in the same managed file must survive");

    MutationJournal stored(journal.tree.root / "journal.json");
    std::string error;
    require(stored.load(error), error);
    for (const MutationRecord& record : stored.records()) {
        if (record.resource == "vm.swappiness") {
            require(record.status == MutationStatus::RolledBack,
                    "first policy mutation must be rolled back");
        } else if (record.resource == "kernel.dmesg_restrict") {
            require(record.status == MutationStatus::Applied,
                    "other policy mutation must stay applied");
        }
    }
}

void testSudoRollbackVisudoFailureFailsClosed() {
    SudoersTree tree;
    auto options = tree.options("Defaults passwd_tries=2");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const auto id = applySudoFixture(options, kSudoPolicy, "passwd_tries", "Defaults passwd_tries=3", "3");
    const auto validator = tree.tree.root / "validator";
    writeFile(validator, "#!/bin/sh\ngrep -q 'passwd_tries=3' '" + options.managedPath.string() + "'\n");
    require(::chmod(validator.c_str(), 0700) == 0, "validator fixture mode");
    options.validatorPath = validator;
    RollbackExecutorDeps deps;
    deps.sudoersOptions = [options]() { return options; };
    const auto report = rollbackPolicyBeforeDisable(kSudoPolicy, "passwd_tries", deps);
    require(report.status == RollbackStatus::Failed && !report.rollbackCompleted(), report.message);
    require(std::filesystem::exists(options.managedPath), "unresolved inert container must retain ownership");
    MutationJournal stored(journal.tree.root / "journal.json");
    std::string error;
    require(stored.load(error), error);
    require(stored.records().front().id == id &&
            stored.records().front().status == MutationStatus::RollbackFailed, "failed release lost durable provenance");
}

void testSudoRepeatedDisableIsIdempotent() {
    SudoersTree tree;
    const auto options = tree.options("Defaults passwd_tries=2");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    applySudoFixture(options, kSudoPolicy, "passwd_tries", "Defaults passwd_tries=3", "3");
    applySudoFixture(options, {"DAC", "SudoEdit", "sudo_securepath"}, "secure_path",
                     "Defaults secure_path=/usr/sbin:/usr/bin", "/usr/sbin:/usr/bin");
    const auto first = rollbackPolicyBeforeDisable(kSudoPolicy, "passwd_tries", tree.deps(""));
    require(first.status == RollbackStatus::Success, first.message);
    const auto second = rollbackPolicyBeforeDisable(kSudoPolicy, "passwd_tries", tree.deps(""));
    require(second.status == RollbackStatus::NothingToDo && second.rollbackCompleted(), second.message);
    require(readFile(options.managedPath).find("secure_path") != std::string::npos, "other owner lost");
}

void testSysctlRollbackRetryIsIdempotent() {
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));

    const RollbackReport first = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(first.status == RollbackStatus::Success, first.message);

    // Retry (e.g. after daemon restart): the record is already rolled back
    // and the managed file is gone, the retry must be nothing-to-do.
    const RollbackReport retry = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(retry.status == RollbackStatus::NothingToDo, retry.message);
    require(retry.rollbackCompleted(), "retry must allow the disable");
}

void testSysctlRepeatedApplyRepairsDriftThenRollback() {
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");
    writeFile(tree.tree.root / "proc/sys/vm/swappiness", "10\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const MutationId originalId = recordApplied(
        kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));

    // Repairable drift appears after the initial apply: the FIC managed
    // entry itself is changed externally to 20.
    writeFile(tree.tree.root / "etc/sysctl.d/zzzz-fic.conf",
              "vm.swappiness = 20\n");

    // External persistent drift is a provenance conflict, never repair/adoption.
    std::string error;auto* live=DaemonMutationJournal::instance().tryGet(error);require(live,error);
    const auto unchanged=readFile(journal.tree.root/"journal.json");
    const auto rejected=applySysctlOwned(*live,kSysctlPolicy,"vm.swappiness","10",tree.options(),{tree.tree.root/"proc/sys"});
    require(!rejected.ok&&unchanged==readFile(journal.tree.root/"journal.json"),"persistent drift changed provenance");
    // Explicit administrator restoration for the following independent release check.
    writeFile(tree.options().platform.managedConfigPath,"vm.swappiness = 10\n");

    MutationJournal stored(journal.tree.root / "journal.json");
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().id == originalId &&
                stored.records().front().status == MutationStatus::Applied,
            "repeated apply must keep a single refreshed active record");

    // Disable after the drift repair must still roll back correctly: the
    // recorded undo value must match the repaired managed value.
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);

    SysctlConfiguration verification(tree.options());
    require(verification.load(error), error);
    const SysctlValueObservation managedAfter =
        verification.inspectManagedValue("vm.swappiness");
    require(!managedAfter.found,
            "repaired-state rollback must remove the FIC managed entry");
    // No remaining persistent source exists: the runtime value is left as is
    // (never guessed), and the last applied runtime value was 10.
    SysctlRuntime runtime({tree.tree.root / "proc/sys"});
    std::string runtimeValue;
    require(runtime.readValue("vm.swappiness", runtimeValue, error), error);
    require(runtimeValue == "10",
            "rollback must not guess a new runtime value without a "
            "remaining persistent source");
}

void testExecutorResolvesPreparedRecordAfterFailedCommit() {
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    // Backend invariant scenario: the system mutation succeeded, the
    // Prepared -> Applied commit failed, and the Prepared record stays
    // active on disk. The disable must still resolve this state safely.
    MutationId id = 0;
    std::string error;
    require(recordPreparedMutation(kSysctlPolicy, "vm.swappiness",
                                   sysctlUndo("10"), id, error),
            error);

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);
    require(report.rollbackCompleted(),
            "prepared provenance must be resolvable by the rollback executor");

    SysctlConfiguration verification(tree.options());
    require(verification.load(error), error);
    const SysctlValueObservation managedAfter =
        verification.inspectManagedValue("vm.swappiness");
    require(!managedAfter.found,
            "prepared provenance must still lead to managed entry removal");

    MutationJournal stored(journal.tree.root / "journal.json");
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().id == id &&
                stored.records().front().status == MutationStatus::RolledBack,
            "prepared record resolution must be persisted as rolled_back");
}

void testSudoRollbackKeepsOtherManagedDefault() {
    SudoersTree tree;
    const auto options = tree.options("Defaults passwd_tries=2");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    applySudoFixture(options, kSudoPolicy, "passwd_tries", "Defaults passwd_tries=3", "3");
    applySudoFixture(options, {"DAC", "SudoEdit", "sudo_securepath"}, "secure_path",
                     "Defaults secure_path=/usr/sbin:/usr/bin", "/usr/sbin:/usr/bin");
    const auto report = rollbackPolicyBeforeDisable(kSudoPolicy, "passwd_tries", tree.deps(""));
    require(report.status == RollbackStatus::Success, report.message);
    const auto managed = readFile(options.managedPath);
    require(managed.find("passwd_tries") == std::string::npos &&
            managed.find("secure_path") != std::string::npos, "independent ownership release incorrect");
}

void testFirewallUndoInvokesBackend() {
    const PolicyRef policy{"FIREWALL", "HostFiltering", "block_rdp"};
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(policy, "block_rdp",
                  UndoAction{MutationBackend::Firewall,
                             UndoRemoveFirewallPolicy{"fic_block_rdp"}});

    std::string undonePolicy;
    RollbackExecutorDeps deps;
    deps.undoFirewallPolicy = [&undonePolicy](const std::string& policyName,
                                              std::string&) {
        undonePolicy = policyName;
        return true;
    };

    const RollbackReport report =
        rollbackPolicyBeforeDisable(policy, "block_rdp", deps);
    require(report.status == RollbackStatus::Success, report.message);
    require(undonePolicy == "fic_block_rdp",
            "firewall undo must call the reconciliation backend with the "
            "recorded policy name");

    MutationJournal stored(journal.tree.root / "journal.json");
    std::string error;
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().status == MutationStatus::RolledBack,
            "firewall rollback must be persisted");
}

void testFirewallUndoFailureFailsClosed() {
    const PolicyRef policy{"FIREWALL", "HostFiltering", "block_ftp"};
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const MutationId id = recordApplied(
        policy, "block_ftp",
        UndoAction{MutationBackend::Firewall,
                   UndoRemoveFirewallPolicy{"fic_block_ftp"}});

    RollbackExecutorDeps deps;
    deps.undoFirewallPolicy = [](const std::string&, std::string& error) {
        error = "nft reconciliation failed";
        return false;
    };

    const RollbackReport report =
        rollbackPolicyBeforeDisable(policy, "block_ftp", deps);
    require(report.status == RollbackStatus::Failed,
            "failed firewall undo must fail closed: " + report.message);
    require(!report.rollbackCompleted(), "failed rollback must refuse disable");

    MutationJournal stored(journal.tree.root / "journal.json");
    std::string error;
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().id == id &&
                stored.records().front().status == MutationStatus::RollbackFailed,
            "failed rollback must be persisted as rollback_failed");
}

void testDeviceCategoriesAreNotEnrolled() {
    require(rollbackEnrollment({"GLOBAL","lock_settings","lock_exempt_fic_members"}) == RollbackEnrollment::NotEnrolled,"recovery exemption must not enroll rollback");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    RollbackExecutorDeps deps;
    for (const auto* name : {"block_usb_storage", "block_printers_scanners", "block_optical_drives"}) {
        const PolicyRef policy{"DC", "DeviceControl", name};
        require(rollbackEnrollment(policy) == RollbackEnrollment::NotEnrolled, name);
        require(rollbackPolicyBeforeDisable(policy, name, deps).rollbackCompleted(), name);
    }
}
// Mode_and_Owner is a release-only desired-state controller.  Disabling it
// must not enter the rollback system or mutate filesystem metadata.
void testModeAndOwnerProfilesIsNotRollbackEnrolled() {
    const PolicyRef policy{"DAC", "Mode_and_Owner",
                           "mode_and_owner_profiles"};
    require(rollbackEnrollment(policy) == RollbackEnrollment::NotEnrolled,
            "mode_and_owner_profiles unexpectedly enrolled in rollback");
    const RollbackReport report =
        rollbackPolicyBeforeDisable(policy, "", RollbackExecutorDeps{});
    require(report.status == RollbackStatus::Success,
            "release-only disable did not complete successfully");
}
void testJournalUpdateFailureFailsClosed() {
    // A successful backend undo with a journal that can no longer be written
    // must still fail closed: provenance must reflect the actual state.
    SysctlTree tree;
    tree.createManagedValue("vm.swappiness", "10");

    TempJournal journal;
    {
        JournalOverride overrideGuard(journal.tree.root / "journal.json");
        recordApplied(kSysctlPolicy, "vm.swappiness", sysctlUndo("10"));
    }
    // Simulate a journal that cannot be updated anymore (broken content).
    const std::filesystem::path journalPath = journal.tree.root / "journal.json";
    writeFile(journalPath, "{ broken");

    JournalOverride overrideGuard(journalPath);
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::Failed,
            "broken journal must fail closed: " + report.message);
    require(!report.rollbackCompleted(),
            "unprovenanced rollback must refuse the disable");
}

void testEmptyJournalWithSysctlHintAndNoManagedOwnership() {
    // No records at all and the resource hint points to a key that is not
    // owned by the FIC managed file: legacy disable must proceed.
    SysctlTree tree;
    writeFile(tree.tree.root / "etc/sysctl.d/10-base.conf",
              "vm.swappiness = 30\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSysctlPolicy, "vm.swappiness", tree.deps());
    require(report.status == RollbackStatus::NothingToDo,
            "resource not owned by FIC must allow legacy disable: " +
                report.message);
    require(report.rollbackCompleted(), "legacy disable must proceed");
}

// ------------------------------------------------------------------ ssh -----

const PolicyRef kSshPolicy{"NET", "SshEdit", "ssh_port"};

ProcessResult sshFailing(const std::string& errorText) {
    ProcessResult result;
    result.started = true;
    result.exitCode = 1;
    result.standardError = errorText;
    return result;
}

ProcessResult sshSuccess(const std::string& output = {}) {
    ProcessResult result;
    result.started = true;
    result.exitCode = 0;
    result.standardOutput = output;
    return result;
}

ProcessResult sshInactive() {
    ProcessResult result;
    result.started = true;
    result.exitCode = 3;
    return result;
}

struct FakeSshCommands {
    ProcessResult sshdT = sshSuccess();
    ProcessResult isActive = sshInactive();
    ProcessResult reload = sshSuccess();
    int reloadCalls = 0;
};

class SshTree {
public:
    SshTree()
        : tree("/tmp/fic-rollback-ssh-XXXXXX"),
          commands_(std::make_shared<FakeSshCommands>()) {
        createExecutable("sshd");
        createExecutable("systemctl");
        fic::platform::PlatformExecutables registry;
        registry.entries = {
            {fic::platform::ExecutableId::Sshd, {tree.root / "sshd"}},
            {fic::platform::ExecutableId::Systemctl, {tree.root / "systemctl"}}};
        fic::platform::PlatformExecutableResolverOptions resolverOptions;
        resolverOptions.enforceTrustedOwnership = false;
        executables_ =
            std::make_unique<fic::platform::PlatformExecutableResolver>(
                std::move(registry), resolverOptions);
    }

    std::filesystem::path configPath() const { return tree.root / "sshd_config"; }

    void writeConfig(const std::string& content) { writeFile(configPath(), content); }

    SshCommandRunner runner() const {
        std::shared_ptr<FakeSshCommands> commands = commands_;
        return [commands](const std::string&,
                          const std::vector<std::string>& arguments,
                          const ProcessOptions&) {
            for (const std::string& argument : arguments) {
                if (argument == "-T") {
                    return commands->sshdT;
                }
                if (argument == "is-active") {
                    return commands->isActive;
                }
                if (argument == "reload") {
                    ++commands->reloadCalls;
                    return commands->reload;
                }
            }
            return commands->isActive;
        };
    }

    SshRollbackOptions options() const {
        SshRollbackOptions value;
        value.enforceOwnership = false;
        value.configPath = configPath();
        value.includeBasePath = tree.root;
        value.serviceUnits = {"ssh.service", "sshd.service"};
        value.executables = executables_.get();
        value.runner = runner();
        value.beforeRestore = beforeRestore;
        value.beforeWrite = beforeWrite;
        return value;
    }

    RollbackExecutorDeps deps() const {
        RollbackExecutorDeps value;
        SshRollbackOptions options = this->options();
        value.sshOptions = [options]() { return options; };
        return value;
    }

    // Simulates the explicit FIC ownership mutation Ssh::apply performs and
    // returns the undo payload the backend would record in the journal.
    UndoRemoveSshManagedPolicy applyMutation(const std::string& policyName,
                                             const std::string& directive,
                                             const std::string& value) {
        SshConfigFileHandler handler(configPath().string());
        require(handler.loadConfig(), "sshd_config must load");
        std::string error;
        bool changed = false;
        require(upsertSshManagedPolicyBlock(
                    handler.lines(), policyName,
                    sshManagedDirectiveLine(directive, value), changed, error),
                error);
        SshManagedModel model;
        require(parseSshManagedModel(handler.lines(), model, error) ==
                    SshManagedParseStatus::Ok,
                error);
        UndoRemoveSshManagedPolicy undo;
        undo.policyName = policyName;
        undo.directive = directive;
        undo.appliedValue = value;
        if (directive == "Port") {
            std::vector<bool> covered(handler.lines().size(), false);
            if (model.blockPresent) {
                for (std::size_t i = model.blockBegin; i <= model.blockEnd;
                     ++i) {
                    covered[i] = true;
                }
            }
            for (const SshDisabledBlock& disabled : model.disabled) {
                for (std::size_t i = disabled.beginLine;
                     i <= disabled.endLine; ++i) {
                    covered[i] = true;
                }
            }
            int ordinal = 1;
            for (std::size_t i = handler.lines().size(); i-- > 0;) {
                if (covered[i]) {
                    continue;
                }
                const SshLineParseResult parsed =
                    parseSshConfigLine(handler.lines()[i]);
                if (!parsed.ok || !parsed.hasDirective ||
                    normalizeSshKeyword(parsed.directive.keyword) !=
                        normalizeSshKeyword("Port")) {
                    continue;
                }
                const std::string wrapperId =
                    generateSshDisabledMutationId(ordinal++);
                disableSshLine(handler.lines(), i, policyName, wrapperId);
                undo.disabledMutationIds.push_back(wrapperId);
            }
        }
        require(handler.saveFileIfUnchanged(error).installed,
                "sshd_config must save");
        return undo;
    }

    // Records an applied mutation for an arbitrary SSH policy/resource pair
    // (multi-policy scenarios need more than the fixed Port resource).
    MutationId recordMutation(const PolicyRef& policy,
                        const std::string& resource,
                        const UndoRemoveSshManagedPolicy& undo) {
        return recordApplied(policy, resource, UndoAction{MutationBackend::Ssh, undo});
    }

    std::string sshResource(const std::string& parameter) const {
        return "ssh:" + configPath().string() + ":" + parameter;
    }

    std::string sshResource() const {
        return sshResource("Port");
    }

    // Deterministic seams: beforeWrite fires before the conditional atomic
    // write, beforeRestore before the compensation restore.
    std::function<void()> beforeWrite;
    std::function<void()> beforeRestore;

    TempTree tree;
    std::shared_ptr<FakeSshCommands> commands_;

private:
    void createExecutable(const std::string& name) {
        writeFile(tree.root / name, "#!/bin/sh\nexit 0\n");
        std::error_code ignored;
        std::filesystem::permissions(
            tree.root / name,
            std::filesystem::perms::owner_all |
                std::filesystem::perms::group_exec |
                std::filesystem::perms::others_exec,
            ignored);
    }

    std::unique_ptr<fic::platform::PlatformExecutableResolver> executables_;
};
// ------------------------------------------------------------ ssh rollback ----
//
// The rollback backend owns only explicit FIC state: the managed policy
// sub-block (ownership proven by the exact recorded directive line) and the
// FIC_DISABLED wrappers whose mutation ids are listed in the journal payload.

const PolicyRef kSshPortPolicy{"NET", "SshEdit", "ssh_port"};
const PolicyRef kSshRootLoginPolicy{"NET", "SshEdit", "ssh_root_login"};

MutationId recordPrepared(const PolicyRef& policy, const std::string& resource,
                          const UndoAction& undo) {
    MutationId id = 0;
    std::string error;
    require(fic::rollback::recordPreparedMutation(policy, resource, undo, id,
                                                  error),
            error);
    return id;
}

UndoRemoveUserCreationManagedPolicy userCreationUndo(
    const std::string& policy, const std::string& path,
    const std::string& target, const std::string& previous = {}) {
    UndoRemoveUserCreationManagedPolicy undo;
    undo.policyName = policy;
    undo.configKind = UserCreationConfigKind::UseraddDefaults;
    undo.configPath = path;
    undo.appliedAssignments = {{policy == "user_default_shell" ? "SHELL" :
                                    "HOME", target}};
    if (!previous.empty()) {
        undo.previousAppliedAssignments = {{"HOME", previous}};
    }
    return undo;
}

struct UserCreationRollbackTree {
    UserCreationRollbackTree()
        : tree("/tmp/fic-rollback-user-creation-refresh-XXXXXX"),
          journal(), guard(journal.tree.root / "journal.json") {
        platform.useraddDefaultsPath = tree.root / "etc/default/useradd";
        platform.loginDefsPath = tree.root / "etc/login.defs";
        platform.adduserConfigPath = tree.root / "etc/adduser.conf";
        writeFile(platform.useraddDefaultsPath, "HOME=/home\n");
    }

    void writeBlocks(const std::string& homeLine, bool peer) {
        using namespace fic::identity::user_creation;
        std::string content = "HOME=/home\n";
        std::string transformed;
        std::string error;
        bool changed = false;
        require(upsertPolicyBlock(content, ConfigKind::UseraddDefaults,
                    "user_home_base_directory", {{"HOME", homeLine}},
                    transformed, changed, error), error);
        content = transformed;
        if (peer) {
            require(upsertPolicyBlock(content, ConfigKind::UseraddDefaults,
                        "user_default_shell", {{"SHELL", "SHELL=/bin/zsh"}},
                        transformed, changed, error), error);
            content = transformed;
        }
        writeFile(platform.useraddDefaultsPath, content);
    }

    RollbackExecutorDeps deps() const {
        RollbackExecutorDeps result;
        result.userCreationPlatform = platform;
        return result;
    }

    TempTree tree;
    TempJournal journal;
    JournalOverride guard;
    fic::platform::UserCreationPlatformConfig platform;
};

void testUserCreationPreparedPreviousRollbackRetry() {
    using namespace fic::identity::user_creation;
    UserCreationRollbackTree fixture;
    fixture.writeBlocks("HOME=/a", true);
    const PolicyRef home{"IDENTITY_ACCESS", "USER_CREATION",
                         "user_home_base_directory"};
    const PolicyRef shell{"IDENTITY_ACCESS", "USER_CREATION",
                          "user_default_shell"};
    recordApplied(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(), "HOME=/a")});
    recordPrepared(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(),
             "HOME=/b", "HOME=/a")});
    recordApplied(shell, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(shell.policyName,
             fixture.platform.useraddDefaultsPath.string(),
             "SHELL=/bin/zsh")});

    int targetFsyncs = 0;
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&](const std::string& path) {
            if (path != fixture.platform.useraddDefaultsPath.string())
                return true;
            return ++targetFsyncs > 1;
        });
    const RollbackReport failed = rollbackPolicyBeforeDisable(
        home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    require(failed.status == RollbackStatus::Failed,
            "Prepared previous-side transient failure was not reported");

    std::string error;
    MutationJournal* journal =
        DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    const auto active = journal->activeRecords(home);
    const auto* normalized = active.empty() ? nullptr : std::get_if<
        UndoRemoveUserCreationManagedPolicy>(&active.front().undo.payload);
    require(active.size() == 1 &&
                active.front().status == MutationStatus::RollbackFailed &&
                normalized != nullptr &&
                normalized->previousAppliedAssignments.empty() &&
                normalized->appliedAssignments.front().appliedLine ==
                    "HOME=/a",
            "failed rollback lost unambiguous previous-side authority");

    const RollbackReport retried = rollbackPolicyBeforeDisable(
        home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    require(retried.status == RollbackStatus::Success, retried.message);
    const std::string released = readFile(fixture.platform.useraddDefaultsPath);
    require(released.find("HOME=/a") == std::string::npos &&
                released.find("SHELL=/bin/zsh") != std::string::npos,
            "retry failed to release HOME or damaged peer block");
}

void testUserCreationPreparedTargetRollbackRetry() {
    using namespace fic::identity::user_creation;
    UserCreationRollbackTree fixture;
    fixture.writeBlocks("HOME=/b", false);
    const PolicyRef home{"IDENTITY_ACCESS", "USER_CREATION",
                         "user_home_base_directory"};
    recordApplied(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(), "HOME=/a")});
    recordPrepared(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(),
             "HOME=/b", "HOME=/a")});
    int targetFsyncs = 0;
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&](const std::string& path) {
            if (path != fixture.platform.useraddDefaultsPath.string())
                return true;
            return ++targetFsyncs > 1;
        });
    const RollbackReport failed = rollbackPolicyBeforeDisable(
        home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    require(failed.status == RollbackStatus::Failed,
            "Prepared target-side transient failure was not reported");
    const RollbackReport retried = rollbackPolicyBeforeDisable(
        home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    require(retried.status == RollbackStatus::Success &&
                readFile(fixture.platform.useraddDefaultsPath) ==
                    "HOME=/home\n",
            "Prepared target-side retry did not release B");
}

void testUserCreationPreparedThirdStateConflict() {
    using namespace fic::identity::user_creation;
    UserCreationRollbackTree fixture;
    fixture.writeBlocks("HOME=/c", false);
    const PolicyRef home{"IDENTITY_ACCESS", "USER_CREATION",
                         "user_home_base_directory"};
    recordApplied(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(), "HOME=/a")});
    recordPrepared(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(),
             "HOME=/b", "HOME=/a")});
    const std::string before = readFile(fixture.platform.useraddDefaultsPath);
    const RollbackReport report = rollbackPolicyBeforeDisable(
        home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    require(report.status == RollbackStatus::Conflict &&
                readFile(fixture.platform.useraddDefaultsPath) == before,
            "Prepared third state was normalized or overwritten");
}

void testUserCreationCrashAfterRollbackNormalization() {
    using namespace fic::identity::user_creation;
    UserCreationRollbackTree fixture;
    fixture.writeBlocks("HOME=/a", false);
    const PolicyRef home{"IDENTITY_ACCESS", "USER_CREATION",
                         "user_home_base_directory"};
    recordApplied(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(), "HOME=/a")});
    recordPrepared(home, fixture.platform.useraddDefaultsPath.string(),
        {MutationBackend::UserCreation,
         userCreationUndo(home.policyName,
             fixture.platform.useraddDefaultsPath.string(),
             "HOME=/b", "HOME=/a")});
    setBeforeUserCreationWriteHookForTests(
        []() { throw std::runtime_error("simulated crash after normalization"); });
    bool crashed = false;
    try {
        (void)rollbackPolicyBeforeDisable(
            home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    } catch (const std::runtime_error&) {
        crashed = true;
    }
    setBeforeUserCreationWriteHookForTests({});
    require(crashed, "normalization crash seam did not fire");
    DaemonMutationJournal::instance().setOverridePath(
        fixture.journal.tree.root / "journal.json");
    const RollbackReport retried = rollbackPolicyBeforeDisable(
        home, fixture.platform.useraddDefaultsPath.string(), fixture.deps());
    require(retried.status == RollbackStatus::Success &&
                readFile(fixture.platform.useraddDefaultsPath) ==
                    "HOME=/home\n",
            "normalized Prepared state was not recoverable after reopen");
}

std::string markerLine(const std::string& directive, const std::string& value) {
    return sshManagedDirectiveLine(directive, value);
}

bool fileContains(const std::filesystem::path& path,
                  const std::string& needle) {
    return readFile(path).find(needle) != std::string::npos;
}



void testSshRollbackRemovesScalarManagedBlock() {
    SshTree tree;
    tree.writeConfig("PermitRootLogin prohibit-password\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_root_login", "PermitRootLogin", "no");
    require(undo.disabledMutationIds.empty(),
            "scalar semantics must never disable lines");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshRootLoginPolicy,
                        tree.sshResource("PermitRootLogin"), undo);

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshRootLoginPolicy, "PermitRootLogin", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);
    const std::string content = readFile(tree.configPath());
    require(content.find("PermitRootLogin prohibit-password\n") !=
                    std::string::npos,
            "the user directive must be untouched");
    require(content.find("#@FIC_") == std::string::npos,
            "the FIC policy block must be removed");
}

void testSshRollbackConflictOnManagedBlockDrift() {
    SshTree tree;
    tree.writeConfig("PermitRootLogin prohibit-password\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_root_login", "PermitRootLogin", "no");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshRootLoginPolicy,
                        tree.sshResource("PermitRootLogin"), undo);

    // Manual edit of the FIC-owned block line destroys the ownership proof.
    SshConfigFileHandler drift(tree.configPath().string());
    require(drift.loadConfig(), "drift load must succeed");
    for (std::string& line : drift.lines()) {
        if (line == markerLine("PermitRootLogin", "no")) {
            line = "PermitRootLogin yes";
        }
    }
    std::string error;
    require(drift.saveFileIfUnchanged(error).installed, error);

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshRootLoginPolicy, "PermitRootLogin", tree.deps());
    require(report.status == RollbackStatus::Conflict, report.message);
    require(fileContains(tree.configPath(), "PermitRootLogin yes"),
            "the drifted state must be preserved (fail closed)");
    require(fileContains(tree.configPath(), kSshPolicyBeginPrefix),
            "nothing may be removed on conflict");
}

void testSshRollbackConflictOnUnknownDisabledId() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");
    undo.disabledMutationIds.clear(); // payload "loses" the wrapper id

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), undo);

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Conflict, report.message);
    require(fileContains(tree.configPath(), kSshDisabledLinePrefix),
            "the unproven disabled block must not be uncommented");
}



void testSshRollbackRemovesManagedBlockAndRestoresDisabled() {
    SshTree tree;
    tree.writeConfig("# user comment\nPort 22\nPort 2022\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");
    require(undo.disabledMutationIds.size() == 2,
            "both user Port lines must be disabled");
    require(fileContains(tree.configPath(), kSshDisabledLinePrefix),
            "the disabled wrapper must be present before rollback");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const MutationId id = tree.recordMutation(
        kSshPortPolicy, tree.sshResource("Port"), undo);

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Success, report.message);
    require(report.rollbackCompleted(), "successful rollback must allow disable");

    const std::string content = readFile(tree.configPath());
    require(content.find("Port 22\n") != std::string::npos &&
                content.find("Port 2022\n") != std::string::npos,
            "the exact user lines must be restored byte-exact");
    require(content.find("#@FIC_") == std::string::npos,
            "no FIC markers of the rolled back policy may remain");
    require(content.find("# user comment\n") != std::string::npos,
            "user content must be preserved");

    MutationJournal stored(journal.tree.root / "journal.json");
    std::string error;
    require(stored.load(error), error);
    require(stored.records().size() == 1 &&
                stored.records().front().id == id &&
                stored.records().front().status == MutationStatus::RolledBack,
            "rollback must be persisted as rolled_back");
}

void testSshRollbackValidationFailureRestoresPreRollbackState() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), undo);

    const std::string rollbackInput = readFile(tree.configPath());
    tree.commands_->sshdT = sshFailing("sshd -t failed");

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Failed, report.message);
    require(readFile(tree.configPath()) == rollbackInput,
            "compensation must restore the exact pre-rollback content");
    require(fileContains(tree.configPath(), kSshDisabledLinePrefix),
            "the FIC-owned state must be intact after compensation");
}

void testSshRollbackReloadFailureRestoresPreRollbackState() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), undo);

    const std::string rollbackInput = readFile(tree.configPath());
    tree.commands_->isActive = sshSuccess();
    tree.commands_->reload = sshFailing("sshd -t failed");

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Failed, report.message);
    require(readFile(tree.configPath()) == rollbackInput,
            "reload failure must trigger the compensation restore");
}

void testSshRollbackMalformedMarkersFailClosed() {
    SshTree tree;
    tree.writeConfig("Port 22\nMatch User admin\n#@FIC_POLICY_BEGIN x\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"),
                        UndoRemoveSshManagedPolicy{"ssh_port", "Port",
                                                   "2222", {}});

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    // Malformed FIC markers are a drifted FIC ownership state: the rollback
    // reports a conflict (manual resolution required), not a transient
    // failure, and never rewrites the file.
    require(report.status == RollbackStatus::Conflict, report.message);
    require(fileContains(tree.configPath(), "Match User admin"),
            "the malformed file must not be rewritten");
}

void testSshRollbackKeepsOtherPolicyState() {
    SshTree tree;
    tree.writeConfig("Port 22\nPermitRootLogin prohibit-password\n");
    const UndoRemoveSshManagedPolicy portUndo =
        tree.applyMutation("ssh_port", "Port", "2222");
    const UndoRemoveSshManagedPolicy rootUndo =
        tree.applyMutation("ssh_root_login", "PermitRootLogin", "no");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), portUndo);
    tree.recordMutation(kSshRootLoginPolicy,
                        tree.sshResource("PermitRootLogin"), rootUndo);

    const RollbackReport portReport = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(portReport.status == RollbackStatus::Success,
            portReport.message);
    require(fileContains(tree.configPath(), kSshPolicyBeginPrefix),
            "the other policy block must survive");
    require(fileContains(tree.configPath(),
                         markerLine("PermitRootLogin", "no")),
            "the other policy directive must survive");
    require(!fileContains(tree.configPath(), kSshDisabledLinePrefix),
            "the rolled back policy wrappers must be restored");

    const RollbackReport rootReport = rollbackPolicyBeforeDisable(
        kSshRootLoginPolicy, "PermitRootLogin", tree.deps());
    require(rootReport.status == RollbackStatus::Success, rootReport.message);
    require(readFile(tree.configPath()).find("#@FIC_") == std::string::npos,
            "both policies rolled back: no FIC markers remain");
}

void testSshRollbackNothingToDoAfterCrash() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    tree.commands_->isActive = sshSuccess();

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    // Crash scenario: the journal record exists, but the file state was
    // already factually rolled back (no FIC markers at all).
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"),
                        UndoRemoveSshManagedPolicy{"ssh_port", "Port",
                                                   "2222", {}});

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::NothingToDo, report.message);
    require(report.rollbackCompleted(), "nothing-to-do must allow disable");
    require(tree.commands_->reloadCalls > 0,
            "runtime reconciliation must reload the active service");
    require(readFile(tree.configPath()) == "Port 22\n",
            "nothing may be written");
}

void testSshRollbackNothingToDoReloadFailureRefusesDisable() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    tree.commands_->isActive = sshSuccess();
    tree.commands_->reload = sshFailing("sshd -t failed");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"),
                        UndoRemoveSshManagedPolicy{"ssh_port", "Port",
                                                   "2222", {}});

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Failed, report.message);
    require(!report.rollbackCompleted(),
            "unconfirmed runtime reconciliation must refuse the disable");
}

void testSshRepeatedDisableIsIdempotent() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), undo);

    const RollbackReport first = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(first.status == RollbackStatus::Success, first.message);

    // A retry must not guess anything: no markers, no ownership, no writes.
    const RollbackReport second = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(second.status == RollbackStatus::NothingToDo, second.message);
    require(readFile(tree.configPath()).find("#@FIC_") == std::string::npos,
            "the retried rollback must not write anything");
}

void testSshProvenanceRefusedWhenMarkersPresentWithoutRecords() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    (void)tree.applyMutation("ssh_port", "Port", "2222");
    // No journal records at all: the markers cannot be attributed.
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Unsupported,
            "unrecorded FIC markers must fail closed");
    require(fileContains(tree.configPath(), kSshPolicyBeginPrefix),
            "nothing may be removed without provenance");
}

void testSshNoRecordsNoMarkersIsNothingToDo() {
    SshTree tree;
    tree.writeConfig("Port 22\n");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::NothingToDo, report.message);
    require(readFile(tree.configPath()) == "Port 22\n",
            "a foreign configuration must not be touched");
}

void testSshPreparedRecordBlocksDisable() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    // Crash after prepare, before commit: the record stays Prepared while
    // the file already carries the FIC-owned state.
    recordPrepared(kSshPortPolicy, tree.sshResource("Port"),
                   UndoAction{MutationBackend::Ssh, undo});

    const auto owned=readFile(tree.configPath());
    const auto provenance=readFile(journal.tree.root / "journal.json");
    int writes=0;tree.beforeWrite=[&] { ++writes; };
    for(const auto& policy:{kSshPortPolicy,kSshRootLoginPolicy}) {
        const auto report=rollbackPolicyBeforeDisable(policy,"Port",tree.deps());
        require(report.status==RollbackStatus::Failed && report.message.find("Prepared")!=std::string::npos,report.message);
        require(!report.rollbackCompleted(),"unresolved shared resource allowed disable");
        require(readFile(tree.configPath())==owned && readFile(journal.tree.root / "journal.json")==provenance &&
                writes==0 && tree.commands_->reloadCalls==0,"disable changed ambiguous SSH state/provenance/runtime");
    }
}

void testSshRollbackCompensationRacePreservesExternalEdit() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), undo);

    const std::string rollbackInput = readFile(tree.configPath());
    // External edit racing with the compensation restore: the restore must
    // refuse to overwrite the foreign state.
    tree.commands_->sshdT = sshFailing("sshd -t failed");
    tree.beforeRestore = [&tree]() {
        SshConfigFileHandler external(tree.configPath().string());
        require(external.loadConfig(), "external load must succeed");
        external.lines().push_back("# external concurrent edit");
        std::string error;
        require(external.saveFileIfUnchanged(error).installed, error);
    };

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Failed, report.message);
    require(fileContains(tree.configPath(), "# external concurrent edit"),
            "the external edit must be preserved");
    require(readFile(tree.configPath()) == rollbackInput ||
                !fileContains(tree.configPath(), kSshDisabledBeginPrefix),
            "either the compensation succeeded exactly or it was refused");
}

void testSshRollbackRefusedOnConcurrentModification() {
    SshTree tree;
    tree.writeConfig("Port 22\n");
    const UndoRemoveSshManagedPolicy undo =
        tree.applyMutation("ssh_port", "Port", "2222");

    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    tree.recordMutation(kSshPortPolicy, tree.sshResource("Port"), undo);

    // Concurrent external modification between snapshot and write: the
    // conditional write must refuse and nothing may be changed.
    tree.beforeWrite = [&tree]() {
        SshConfigFileHandler external(tree.configPath().string());
        require(external.loadConfig(), "external load must succeed");
        external.lines().push_back("# external concurrent edit");
        std::string error;
        require(external.saveFileIfUnchanged(error).installed, error);
    };

    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSshPortPolicy, "Port", tree.deps());
    require(report.status == RollbackStatus::Conflict ||
                report.status == RollbackStatus::Failed,
            report.message);
    require(fileContains(tree.configPath(), "# external concurrent edit"),
            "the external edit must be preserved");
    require(fileContains(tree.configPath(), kSshDisabledLinePrefix),
            "the FIC-owned state must be intact");
}

void testNopasswdloginExecutorRelease() {
    TempJournal holder;
    JournalOverride override(holder.tree.root / "journal");
    TempTree files("/tmp/fic-suppression-executor-XXXXXX");
    std::string error;
    auto* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    const auto service = files.root / "pam.d/lightdm";
    const std::string original =
        "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n"
        "auth required pam_unix.so\n";
    writeFile(service, original);
    RollbackExecutorDeps deps;
    deps.pamPlatform.configDirectories = {service.parent_path()};
    deps.pamPlatform.passwordlessLoginTargets = {{"lightdm", service, {"lightdm"}}};
    fic::identity::pam::PamNopasswdloginOptions options;
    options.platform = deps.pamPlatform;
    options.services = {"lightdm"};
    fic::identity::pam::PamNopasswdloginTransaction transaction(options, *journal);
    require(transaction.apply(error), error);
    const auto ownedBytes = readFile(service);
    const PolicyRef policy{"IDENTITY_ACCESS", "PAM", "disable_nopasswdlogin"};
    require(rollbackEnrollment(policy) == RollbackEnrollment::Supported, "suppression must enroll");
    const auto result = rollbackPolicyBeforeDisable(policy, "", deps);
    require(result.status == RollbackStatus::Success, result.message);
    require(readFile(service) == original, "executor must restore only the owned fragment");
    const auto repeated = rollbackPolicyBeforeDisable(policy, "", deps);
    require(repeated.status == RollbackStatus::NothingToDo, repeated.message);
    writeFile(service, ownedBytes);
    const auto orphan = rollbackPolicyBeforeDisable(policy, "", deps);
    require(orphan.status != RollbackStatus::NothingToDo && orphan.status != RollbackStatus::Success,
            "orphan physical marker must prevent a false successful release");
    require(readFile(service) == ownedBytes, "orphan inspection must not mutate files");
    writeFile(service, "auth include foreign\n");
    writeFile(service.parent_path() / "foreign", ownedBytes);
    const auto includedOrphan = rollbackPolicyBeforeDisable(policy, "", deps);
    require(includedOrphan.status != RollbackStatus::NothingToDo &&
            includedOrphan.status != RollbackStatus::Success,
            "included orphan marker must block final absence proof");

    // Missing primary service must inspect Linux-PAM's applicable "other".
    std::filesystem::remove(service);
    writeFile(service.parent_path() / "other", ownedBytes);
    const auto fallbackOrphan = rollbackPolicyBeforeDisable(policy, "", deps);
    require(fallbackOrphan.status != RollbackStatus::NothingToDo &&
            fallbackOrphan.status != RollbackStatus::Success,
            "fallback orphan marker must block absence proof");
    require(readFile(service.parent_path() / "other") == ownedBytes,
            "fallback must remain untouched");
    writeFile(service.parent_path() / "other", "auth required pam_deny.so\n");
    require(rollbackPolicyBeforeDisable(policy, "", deps).status == RollbackStatus::NothingToDo,
            "safe other must allow ownership absence");
    std::filesystem::remove(service.parent_path() / "other");
    require(rollbackPolicyBeforeDisable(policy, "", deps).status == RollbackStatus::NothingToDo,
            "missing other must allow ownership absence");

}


void testNopasswdloginExecutorReleaseDurability() {
    for (bool afterPublication : {true, false}) {
        TempJournal holder;
        JournalOverride override(holder.tree.root / "journal");
        TempTree files("/tmp/fic-suppression-retry-XXXXXX");
        std::string error;
        auto* journal = DaemonMutationJournal::instance().tryGet(error);
        require(journal != nullptr, error);
        const auto service = files.root / "pam.d/lightdm";
        const std::string original =
            "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n"
            "auth required pam_unix.so\n";
        writeFile(service, original);
        RollbackExecutorDeps deps;
        deps.pamPlatform.configDirectories = {service.parent_path()};
        deps.pamPlatform.passwordlessLoginTargets = {{"lightdm", service, {"lightdm"}}};
        fic::identity::pam::PamNopasswdloginOptions options;
        options.platform = deps.pamPlatform;
        options.services = {"lightdm"};
        fic::identity::pam::PamNopasswdloginTransaction transaction(options, *journal);
        require(transaction.apply(error), error);
        const auto owned = std::string("# administrator\n") + readFile(service);
        writeFile(service, owned);
        const PolicyRef policy{"IDENTITY_ACCESS", "PAM", "disable_nopasswdlogin"};
        if (afterPublication) {
            AtomicFileWriter::setDirectoryFsyncHookForTests(
                [&](const std::string& path) { return path != service.string(); });
        } else {
            AtomicFileWriter::setPreInstallHookForTests([&](const std::string& path) {
                if (path == service.string()) writeFile(service, owned + "# concurrent\n");
            });
        }
        const auto failed = rollbackPolicyBeforeDisable(policy, "", deps);
        AtomicFileWriter::setDirectoryFsyncHookForTests({});
        AtomicFileWriter::setPreInstallHookForTests({});
        require(failed.status == RollbackStatus::Failed, "writer failure must remain visible");
        require(readFile(service) == (afterPublication ? "# administrator\n" + original :
                                     owned + "# concurrent\n"), "publication state mismatch");
        const auto records = journal->activeRecords(policy);
        require(records.size() == 1, "failed release must retain ownership");
        require(records.front().status == MutationStatus::Prepared &&
                std::get<UndoRestorePamSuppression>(records.front().undo.payload).releasing,
                "executor must retain typed Prepared release intent");
        if (afterPublication) {
            const auto restoredBytes = readFile(service);
            writeFile(service, "# administrator\nauth required pam_deny.so\n");
            const auto conflictBytes = readFile(service);
            const auto conflict = rollbackPolicyBeforeDisable(policy, "", deps);
            require(conflict.status == RollbackStatus::Failed,
                    "unproven foreign replacement must not complete release");
            require(readFile(service) == conflictBytes, "conflict changed foreign state");
            writeFile(service, restoredBytes);
            AtomicFileWriter::setDirectoryFsyncHookForTests(
                [&](const std::string& path) { return path != service.string(); });
            const auto notDurable = rollbackPolicyBeforeDisable(policy, "", deps);
            AtomicFileWriter::setDirectoryFsyncHookForTests({});
            require(notDurable.status == RollbackStatus::Failed,
                    "already restored bytes still need durability proof");
        }
        const auto retried = rollbackPolicyBeforeDisable(policy, "", deps);
        require(retried.status == RollbackStatus::Success, retried.message);
        require(journal->activeRecords(policy).empty(), "retry must finish ownership");
        require(readFile(service) == "# administrator\n" + original +
                (afterPublication ? "" : "# concurrent\n"), "retry lost foreign text");
        const auto repeated = rollbackPolicyBeforeDisable(policy, "", deps);
        require(repeated.status == RollbackStatus::NothingToDo, repeated.message);
    }
}

} // namespace

// An Indeterminate journal must fail the rollback closed BEFORE any backend
// runs: read-based ownership decisions (including "no active records →
// NothingToDo") must never be made on ambiguous provenance.
void testIndeterminateJournalFailsRollbackClosed() {
    TempJournal file;
    JournalOverride overrideGuard(file.tree.root / "journal.json");

    std::string error;
    MutationId id = 0;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);

    UndoRemoveSshManagedPolicy undo;
    undo.policyName = "ssh_port";
    undo.directive = "Port";
    undo.appliedValue = "2222";
    require(recordPreparedMutation(
                PolicyRef{"NET", "SshEdit", "ssh_port"},
                "ssh:/etc/ssh/sshd_config:Port",
                UndoAction{MutationBackend::Ssh, undo}, id, error),
            error);

    // Poison the open singleton journal: the post-rename durability of the
    // journal update cannot be confirmed.
    const std::string journalPath = (file.tree.root / "journal.json").string();
    auto remaining = std::make_shared<int>(1000);
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [journalPath, remaining](const std::string& targetPath) {
            if (targetPath != journalPath) {
                return true;
            }
            if (*remaining > 0) {
                --*remaining;
                return false;
            }
            return true;
        });
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;

    std::string poisonError;
    require(!journal->setStatus(id, MutationStatus::Applied, poisonError),
            poisonError);
    require(journal->health() == JournalHealth::Indeterminate, poisonError);

    // The rollback executor must refuse the journal-backed decision instead
    // of consulting the ambiguous in-memory state (which no longer contains
    // an active record the executor could reason about).
    const RollbackExecutorDeps deps;
    const RollbackReport report = rollbackPolicyBeforeDisable(
        PolicyRef{"NET", "SshEdit", "ssh_port"}, "Port", deps);
    require(report.status == RollbackStatus::Failed, report.message);
    require(report.message.find("Indeterminate") != std::string::npos,
            report.message);
    require(report.status != RollbackStatus::NothingToDo &&
                report.status != RollbackStatus::Success,
            report.message);
}

// Same poisoning scenario as above, but the journal file additionally
// disappears before the rollback: the lazy recovery must not heal the
// Indeterminate singleton into an empty Healthy journal, and the executor
// must not run any backend (especially not resolve the inactive in-memory
// record into NothingToDo) on vanished provenance.
void testIndeterminateMissingJournalFailsRollbackClosed() {
    TempJournal file;
    const std::filesystem::path journalPath = file.tree.root / "journal.json";
    JournalOverride overrideGuard(journalPath);

    std::string error;
    MutationId id = 0;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);

    UndoRemoveSshManagedPolicy undo;
    undo.policyName = "ssh_port";
    undo.directive = "Port";
    undo.appliedValue = "2222";
    require(recordPreparedMutation(
                PolicyRef{"NET", "SshEdit", "ssh_port"},
                "ssh:/etc/ssh/sshd_config:Port",
                UndoAction{MutationBackend::Ssh, undo}, id, error),
            error);

    // Poison: rename succeeds, journal durability cannot be confirmed.
    const std::string journalPathStr = journalPath.string();
    auto remaining = std::make_shared<int>(1000);
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [journalPathStr, remaining](const std::string& targetPath) {
            if (targetPath != journalPathStr) {
                return true;
            }
            if (*remaining > 0) {
                --*remaining;
                return false;
            }
            return true;
        });
    {
        std::string poisonError;
        require(!journal->setStatus(id, MutationStatus::Applied, poisonError),
                poisonError);
        require(journal->health() == JournalHealth::Indeterminate, poisonError);
    }
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);

    // The journal file disappears externally.
    std::error_code ec;
    require(std::filesystem::remove(journalPath, ec), ec.message());

    const RollbackExecutorDeps deps;
    const RollbackReport report = rollbackPolicyBeforeDisable(
        PolicyRef{"NET", "SshEdit", "ssh_port"}, "Port", deps);
    require(report.status == RollbackStatus::Failed, report.message);
    require(report.status != RollbackStatus::NothingToDo &&
                report.status != RollbackStatus::Success,
            report.message);
    // With the persistent initialization witness present, a fresh object over
    // the now-missing path fails closed too (provenance loss, not a virgin
    // bootstrap); the poisoned live singleton must have stayed unusable.
    require(journal->health() == JournalHealth::Indeterminate, report.message);
    require(!journal->usable(), report.message);
    require(!journal->records().empty(),
            "the inactive in-memory record must be preserved for diagnostics");
}

void testProvenanceLossAfterRestartFailsRollbackClosed() {
    TempJournal file;
    const std::filesystem::path journalPath = file.tree.root / "journal.json";
    const PolicyRef policy{"NET", "SshEdit", "ssh_port"};

    // Bootstrap with a real committed SSH provenance record.
    {
        JournalOverride overrideGuard(journalPath);
        std::string error;
        MutationId id = 0;
    UndoRemoveSshManagedPolicy undo;
    undo.policyName = "ssh_port";
    undo.directive = "Port";
    undo.appliedValue = "2222";
        require(recordPreparedMutation(policy,
                                       "ssh:/etc/ssh/sshd_config:Port",
                                       UndoAction{MutationBackend::Ssh, undo},
                                       id, error),
                error);
        require(commitMutation(id, error), error);
        require(std::filesystem::exists(journalPath), "journal must exist");
        require(std::filesystem::exists(journalPath.string() +
                                        ".initialized"),
                "the bootstrap must create the witness");
    }

    // Journal deletion + daemon restart (fresh singleton state, fresh
    // journal object): the witness alone proves the lifecycle was
    // initialized, so provenance is lost.
    std::error_code ec;
    require(std::filesystem::remove(journalPath, ec), ec.message());
    JournalOverride overrideGuard(journalPath);

    const RollbackExecutorDeps deps;
    const RollbackReport report = rollbackPolicyBeforeDisable(
        policy, "Port", deps);
    require(report.status == RollbackStatus::Failed,
            "provenance loss must fail rollback closed after a restart: " +
                report.message);
    require(report.status != RollbackStatus::NothingToDo &&
                report.status != RollbackStatus::Success,
            report.message);

    // A new baseline can no longer be recorded either.
    std::string error;
    MutationId newId = 0;
    UndoRemoveSshManagedPolicy freshUndo;
    freshUndo.policyName = "ssh_port";
    freshUndo.directive = "Port";
    freshUndo.appliedValue = "22";
    require(!recordPreparedMutation(policy, "ssh:/etc/ssh/sshd_config:Port",
                                    UndoAction{MutationBackend::Ssh, freshUndo},
                                    newId, error),
            "a new baseline must be impossible after provenance loss");
    require(error.find("provenance may have been lost") != std::string::npos,
            error);
}

// ----------------------------------------------------- sssd / kerberos ------

const PolicyRef kSssdPolicy{
    "IDENTITY_ACCESS", "SSSD", "sssd_offline_credentials_expiration"};
const PolicyRef kKerberosPolicy{
    "IDENTITY_ACCESS", "KERBEROS", "kerberos_ticket_lifetime"};

class IdentityConfigTree {
public:
    IdentityConfigTree()
        : tree("/tmp/fic-rollback-identity-XXXXXX") {
        std::filesystem::create_directories(sssdConfd());
        std::filesystem::create_directories(tree.root / "bin");
        writeFile(tree.root / "bin/systemctl", "test executable\n");
        ::chmod((tree.root / "bin/systemctl").c_str(), 0755);
    }

    std::filesystem::path sssdMain() const {
        return tree.root / "etc/sssd/sssd.conf";
    }
    std::filesystem::path sssdConfd() const {
        return tree.root / "etc/sssd/conf.d";
    }
    std::filesystem::path sssdDropIn() const {
        return sssdConfd() / "zzzz-fic.conf";
    }
    std::filesystem::path krb5Main() const {
        return tree.root / "etc/krb5.conf";
    }

    const fic::platform::PlatformExecutableResolver& resolver() const {
        if (!resolver_) {
            fic::platform::PlatformExecutables executables;
            executables.entries.push_back(
                {fic::platform::ExecutableId::Systemctl,
                 {tree.root / "bin/systemctl"}});
            fic::platform::PlatformExecutableResolverOptions options;
            options.enforceTrustedOwnership = false;
            resolver_ = std::make_unique<fic::platform::PlatformExecutableResolver>(
                std::move(executables), options);
        }
        return *resolver_;
    }

    SssdRollbackOptions sssdOptions() const {
        SssdRollbackOptions options;
        options.configuration.mainFile.path = sssdMain();
        options.configuration.mainFile.expectedOwner = ::geteuid();
        options.configuration.mainFile.expectedGroup = ::getegid();
        options.configuration.mainFile.exactMode = 0600;
        options.configuration.mainFile.forbiddenMode = 0022;
        options.configuration.mainDirectory.expectedOwner = ::geteuid();
        options.configuration.mainDirectory.expectedGroup = std::nullopt;
        options.configuration.mainDirectory.forbiddenMode = 0022;
        options.configuration.snippetDirectory.expectedOwner = ::geteuid();
        options.configuration.snippetDirectory.expectedGroup = std::nullopt;
        options.configuration.snippetDirectory.forbiddenMode = 0022;
        options.configuration.snippetDirectories = {sssdConfd()};
        options.configuration.managedSnippetFile = sssdDropIn();
        options.executables = &resolver();
        options.runner = [](const std::string&,
                            const std::vector<std::string>&,
                            const ProcessOptions&) {
            ProcessResult result;
            result.started = true;
            result.exitCode = 0;
            return result;
        };
        return options;
    }

    KerberosRollbackOptions kerberosOptions() const {
        KerberosRollbackOptions options;
        options.configuration.mainFile.path = krb5Main();
        options.configuration.mainFile.expectedOwner = ::geteuid();
        options.configuration.mainFile.expectedGroup = ::getegid();
        options.configuration.mainFile.forbiddenMode = 0022;
        return options;
    }

    RollbackExecutorDeps sssdDeps() const {
        RollbackExecutorDeps deps;
        SssdRollbackOptions options = sssdOptions();
        deps.sssdOptions = [options]() { return options; };
        return deps;
    }

    RollbackExecutorDeps kerberosDeps() const {
        RollbackExecutorDeps deps;
        KerberosRollbackOptions options = kerberosOptions();
        deps.kerberosOptions = [options]() { return options; };
        return deps;
    }

    TempTree tree;
    mutable std::unique_ptr<fic::platform::PlatformExecutableResolver> resolver_;
};

void testSssdExecutorLegacyRefusesFallback() {
    IdentityConfigTree env;
    writeFile(env.sssdMain(), "[pam]\noffline_credentials_expiration = 7\n");
    ::chmod(env.sssdMain().c_str(), 0600);
    writeFile(env.sssdDropIn(),
              "# FIC managed configuration\n[pam]\n"
              "offline_credentials_expiration = 30\n");
    ::chmod(env.sssdDropIn().c_str(), 0600);
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kSssdPolicy, "pam/offline_credentials_expiration",
                  UndoAction{MutationBackend::Sssd,
                             UndoRemoveSssdManagedSetting{
                                 "pam", "offline_credentials_expiration",
                                 "30"}});
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSssdPolicy, "pam/offline_credentials_expiration", env.sssdDeps());
    require(report.status == RollbackStatus::Failed,
            "legacy SSSD release must refuse production fallback: " + report.message);
    require(std::filesystem::exists(env.sssdDropIn()),
            "legacy provenance and managed file must be retained");
    require(readFile(env.sssdMain()) ==
                "[pam]\noffline_credentials_expiration = 7\n",
            "the foreign sssd.conf must remain byte-for-byte unchanged");
}

void testSssdExecutorLegacyDriftRefusesDisable() {
    IdentityConfigTree env;
    writeFile(env.sssdMain(), "[pam]\noffline_credentials_expiration = 7\n");
    ::chmod(env.sssdMain().c_str(), 0600);
    writeFile(env.sssdDropIn(),
              "# FIC managed configuration\n[pam]\n"
              "offline_credentials_expiration = 40\n");
    ::chmod(env.sssdDropIn().c_str(), 0600);
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kSssdPolicy, "pam/offline_credentials_expiration",
                  UndoAction{MutationBackend::Sssd,
                             UndoRemoveSssdManagedSetting{
                                 "pam", "offline_credentials_expiration",
                                 "30"}});
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kSssdPolicy, "pam/offline_credentials_expiration", env.sssdDeps());
    require(report.status == RollbackStatus::Failed,
            "legacy SSSD release must fail closed before mutation");
    require(!report.rollbackCompleted(),
            "a Conflict must refuse the policy disable");
    require(readFile(env.sssdDropIn()).find(
                "offline_credentials_expiration = 40") !=
                std::string::npos,
            "the drifted drop-in must never be overwritten");
}

void testKerberosExecutorRollbackRestoresExactLine() {
    IdentityConfigTree env;
    writeFile(env.krb5Main(), "[libdefaults]\n    ticket_lifetime = 36000s\n");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kKerberosPolicy, "libdefaults/ticket_lifetime",
                  UndoAction{MutationBackend::Kerberos,
                             UndoRestoreKerberosScalar{
                                 "libdefaults", "ticket_lifetime", "36000s",
                                 KerberosBeforeKind::Present,
                                 "    ticket_lifetime = 8h", true}});
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kKerberosPolicy, "libdefaults/ticket_lifetime", env.kerberosDeps());
    require(report.status == RollbackStatus::Success,
            "kerberos executor rollback must succeed: " + report.message);
    require(readFile(env.krb5Main()) ==
                "[libdefaults]\n    ticket_lifetime = 8h\n",
            "the exact original raw line must be restored");
}

void testKerberosExecutorDriftConflictRefusesDisable() {
    IdentityConfigTree env;
    writeFile(env.krb5Main(), "[libdefaults]\nticket_lifetime = 2h\n");
    TempJournal journal;
    JournalOverride overrideGuard(journal.tree.root / "journal.json");
    recordApplied(kKerberosPolicy, "libdefaults/ticket_lifetime",
                  UndoAction{MutationBackend::Kerberos,
                             UndoRestoreKerberosScalar{
                                 "libdefaults", "ticket_lifetime", "36000s",
                                 KerberosBeforeKind::Present,
                                 "ticket_lifetime = 8h", true}});
    const RollbackReport report = rollbackPolicyBeforeDisable(
        kKerberosPolicy, "libdefaults/ticket_lifetime", env.kerberosDeps());
    require(report.status == RollbackStatus::Conflict,
            "kerberos executor drift must Conflict");
    require(!report.rollbackCompleted(),
            "a Conflict must refuse the policy disable");
    require(readFile(env.krb5Main()) ==
                "[libdefaults]\nticket_lifetime = 2h\n",
            "the administrator value must be preserved");
}

int runFirewallProvenanceTests(const std::string& scenario);

// Exercise the same final bulk proof used by rollback_all after real recorded
// releases. Other domains point at absent paths inside this test's own tree.
UnrecordedResourceState finalDomain(const std::string& domain, RollbackExecutorDeps deps,
                                    const std::filesystem::path& root) {
    if(!deps.sshOptions)deps.sshOptions=[root]{SshRollbackOptions o;o.enforceOwnership=false;o.configPath=root/"absent/sshd_config";return o;};
    if(!deps.sudoersOptions)deps.sudoersOptions=[root]{SudoersConfigurationOptions o;o.enforceOwnership=false;o.mainPath=root/"absent/sudoers";o.managedPath=root/"absent/sudoers.d/99-fic.conf";return o;};
    if(!deps.sysctlOptions)deps.sysctlOptions=[root]{SysctlConfigurationOptions o;o.enforceOwnership=false;o.platform.managedConfigPath=root/"absent/sysctl.d/zzzz-fic.conf";return o;};
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);require(journal,error);
    for(const auto& proof:inspectReleasedOptionalResources(deps,*journal))
        if(proof.domain==domain)return proof.state;
    throw std::runtime_error("missing final domain");
}
void testFinalSysctlPhysicalArtifactProof() {
    TempJournal j;JournalOverride override(j.tree.root/"journal.json");SysctlTree tree;
    const auto path=tree.options().platform.managedConfigPath;
    require(finalDomain("SYSCTL",tree.deps(),tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"absent SYSCTL must pass");
    for(const auto& bytes:std::vector<std::string>{"","# Managed by FIC. Manual changes may be overwritten.\n","unknown.key = 1\n","invalid line\n"}) {
        writeFile(path,bytes);
        require(finalDomain("SYSCTL",tree.deps(),tree.tree.root)!=UnrecordedResourceState::ProvenEmpty,"existing SYSCTL orphan falsely released");
        require(readFile(path)==bytes,"final inspection changed orphan bytes");
    }
    std::filesystem::remove(path);
    tree.createManagedValue("vm.swappiness","10");
    const auto id=recordApplied(kSysctlPolicy,"vm.swappiness",sysctlUndo("10"));
    require(rollbackPolicyBeforeDisable(kSysctlPolicy,"vm.swappiness",tree.deps()).rollbackCompleted(),"last SYSCTL release failed");
    require(!std::filesystem::exists(path),"last SYSCTL owner must delete file");
    require(finalDomain("SYSCTL",tree.deps(),tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"valid last-owner deletion rejected");
    require([&]{std::string e;auto* journal=DaemonMutationJournal::instance().tryGet(e);return journal&&journal->records().back().id==id;}(),"journal identity changed");
}
void testFinalMixedSysctlOwnership() {
    TempJournal j;JournalOverride override(j.tree.root/"journal.json");SysctlTree tree;
    tree.createManagedValue("vm.swappiness","10");
    tree.createManagedValue("unknown.orphan","7");
    const auto path=tree.options().platform.managedConfigPath;
    const auto id=recordApplied(kSysctlPolicy,"vm.swappiness",sysctlUndo("10"));
    require(finalDomain("SYSCTL",tree.deps(),tree.tree.root)==UnrecordedResourceState::Continue,"active owner must use strict rollback");
    require(rollbackPolicyBeforeDisable(kSysctlPolicy,"vm.swappiness",tree.deps()).rollbackCompleted(),"recorded SYSCTL release failed");
    const auto bytes=readFile(path);require(bytes.find("unknown.orphan = 7")!=std::string::npos&&bytes.find("vm.swappiness")==std::string::npos,"orphan/owner bytes incorrect");
    require(finalDomain("SYSCTL",tree.deps(),tree.tree.root)==UnrecordedResourceState::UnprovenOwnership,"mixed orphan skipped after release");
    require(readFile(path)==bytes,"orphan changed by final proof");
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);
    require(journal&&journal->activeRecords(kSysctlPolicy).empty()&&journal->records().back().id==id,"recorded owner not resolved");
    std::filesystem::remove(path); // explicit administrator repair, never adoption
    require(finalDomain("SYSCTL",tree.deps(),tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"repaired SYSCTL retry failed");
}
void testSshIncludePhysicalAbsence() {
    TempJournal j;JournalOverride override(j.tree.root/"journal.json");SshTree tree;
    writeFile(tree.configPath(),"# foreign main\n");
    const auto directory=tree.configPath().parent_path()/"sshd_config.d";
    std::filesystem::create_directories(directory);
    const auto file=directory/"unused.conf";writeFile(file,"# administrator\nPort 2222\n");
    auto deps=tree.deps();const auto previous=deps.sshOptions;
    deps.sshOptions=[previous,directory]{auto options=previous();options.includeDirectory=directory;return options;};
    require(finalDomain("SSH",deps,tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"foreign unused Include rejected");
    const std::string orphan="#@FIC_DISABLED_BEGIN policy=ssh_port mutation=orphan@\n#@FIC_DISABLED_LINE@Port 2222\n#@FIC_DISABLED_END policy=ssh_port mutation=orphan@\n";
    writeFile(file,orphan);
    require(finalDomain("SSH",deps,tree.tree.root)==UnrecordedResourceState::UnprovenOwnership&&readFile(file)==orphan,
        "unused Include orphan was ignored/adopted by uninstall");
    writeFile(file,"# foreign\n");const auto alias=directory/"alias.conf";std::filesystem::create_symlink(file,alias);
    require(finalDomain("SSH",deps,tree.tree.root)!=UnrecordedResourceState::ProvenEmpty,"symlink inventory was declared empty");
    std::filesystem::remove(alias);
    require(finalDomain("SSH",deps,tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"safe Include inventory retry failed");
    std::string large(2*1024*1024,'#');for(std::size_t i=4095;i<large.size();i+=4096)large[i]='\n';
    writeFile(file,large);
    require(finalDomain("SSH",deps,tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"SSH absence proof imposed smaller file bound than adapter");
    const auto stage=directory/".unused.conf.tmp.orphan";writeFile(stage,"");
    require(finalDomain("SSH",deps,tree.tree.root)!=UnrecordedResourceState::ProvenEmpty,"unresolved SSH staging artifact declared released");
}
void testSshMfaPhysicalAbsence() {
    TempJournal j;JournalOverride override(j.tree.root/"journal.json");SshTree tree;
    const auto directory=tree.configPath().parent_path()/"pam.d";
    std::filesystem::create_directories(directory);
    auto deps=tree.deps();
    deps.sshMfaPamDirectories={directory};
    std::filesystem::remove(tree.configPath());
    const auto proof=[&]{return finalDomain("SSH_MFA",deps,tree.tree.root);};
    require(proof()==UnrecordedResourceState::ProvenEmpty,
            "unapplied MFA required SSH configuration or prerequisites");
    const auto slot=directory/"fic-mfa-ssh-auth";
    const auto foreign=directory/"foreign";
    writeFile(slot,"");
    require(proof()==UnrecordedResourceState::UnprovenOwnership&&std::filesystem::exists(slot),
            "orphan MFA slot declared absent");
    std::filesystem::remove(slot);
    for(const std::string body : {"auth include fic-sshd-mfa\n",
                                  "auth substack fic-mfa-ssh-auth\n",
                                  "auth required /usr/lib/security/pam_fic_ssh_stage.so\n"}) {
        writeFile(foreign,body);
        require(proof()==UnrecordedResourceState::UnprovenOwnership&&readFile(foreign)==body,
                "foreign MFA reference was ignored or changed");
    }
    std::filesystem::remove(foreign);
    writeFile(tree.configPath(),"PamServiceName fic-sshd-mfa\n");
    require(proof()==UnrecordedResourceState::UnprovenOwnership,"orphan SSH route declared absent");
    writeFile(tree.configPath(),"#@FIC_POLICY_BEGIN name=d13_mfa_usepam@\nUsePAM yes\n");
    require(proof()==UnrecordedResourceState::UnprovenOwnership,"orphan SSH MFA markers declared absent");
    writeFile(tree.configPath(),"# administrator SSH\n");
    const auto undo=tree.applyMutation("ssh_port","Port","2222");
    tree.recordMutation({"NET","SshEdit","ssh_port"},tree.sshResource(),undo);
    require(proof()==UnrecordedResourceState::ProvenEmpty,
            "ordinary active SSH owner prevented independent MFA absence proof");
}

void testFinalMixedSshOwnership() {
    TempJournal j;JournalOverride override(j.tree.root/"journal.json");SshTree tree;
    writeFile(tree.configPath(),"# foreign bytes\n");
    const PolicyRef owner{"NET","SshEdit","ssh_port"};
    const auto undo=tree.applyMutation("ssh_port","Port","2222");
    tree.recordMutation(owner,tree.sshResource(),undo);
    tree.applyMutation("future_orphan","MaxSessions","7");
    require(rollbackPolicyBeforeDisable(owner,"Port",tree.deps()).rollbackCompleted(),"recorded SSH release failed");
    const auto bytes=readFile(tree.configPath());
    require(bytes.find("future_orphan")!=std::string::npos&&bytes.find("ssh_port")==std::string::npos,"SSH orphan/owner bytes incorrect");
    require(finalDomain("SSH",tree.deps(),tree.tree.root)==UnrecordedResourceState::UnprovenOwnership,"SSH orphan skipped after recorded release");
    require(readFile(tree.configPath())==bytes,"SSH final proof changed foreign/orphan bytes");
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);require(journal&&journal->activeRecords(owner).empty(),error);
    writeFile(tree.configPath(),"# foreign bytes\n");
    require(finalDomain("SSH",tree.deps(),tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"SSH repaired retry failed");
    const auto last=tree.applyMutation("ssh_port","Port","2222");
    tree.recordMutation(owner,tree.sshResource(),last);
    require(rollbackPolicyBeforeDisable(owner,"Port",tree.deps()).rollbackCompleted(),"last SSH owner release failed");
    require(finalDomain("SSH",tree.deps(),tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"valid released SSH container rejected");
    require(readFile(tree.configPath())=="# foreign bytes\n","last SSH release changed foreign bytes");
}
void testFinalMixedSudoOwnership() {
    TempJournal j;JournalOverride override(j.tree.root/"journal.json");SudoersTree tree;
    const auto options=tree.options("Defaults passwd_tries=2");
    const auto id=applySudoFixture(options,kSudoPolicy,"passwd_tries","Defaults passwd_tries=3","3");
    const auto detached=options.managedPath.parent_path()/"detached.backup";
    const std::string orphan="#@FIC_SUDO_AUTH_ORPHAN\n";writeFile(detached,orphan);
    require(rollbackPolicyBeforeDisable(kSudoPolicy,"passwd_tries",tree.deps("")).rollbackCompleted(),"recorded SUDO release failed");
    require(!std::filesystem::exists(options.managedPath),"last SUDO container was not deleted");
    const auto foreign=readFile(options.mainPath);
    require(finalDomain("SUDO",tree.deps(""),tree.tree.root)!=UnrecordedResourceState::ProvenEmpty,"detached SUDO orphan skipped");
    require(readFile(detached)==orphan&&readFile(options.mainPath)==foreign,"SUDO final proof changed bytes");
    std::string error;auto* journal=DaemonMutationJournal::instance().tryGet(error);
    require(journal&&journal->activeRecords(kSudoPolicy).empty()&&journal->records().back().id==id,"SUDO recorded owner not resolved");
    std::filesystem::remove(detached);
    require(finalDomain("SUDO",tree.deps(""),tree.tree.root)==UnrecordedResourceState::ProvenEmpty,"valid released SUDO container rejected");
}

void testOptionalResourcesRequirePhysicalAbsenceProof() {
    TempJournal journal;
    JournalOverride override(journal.tree.root / "mutations.json");
    TempTree files("/tmp/fic-optional-resource-XXXXXX");
    RollbackExecutorDeps deps;
    SudoersConfigurationOptions sudo;
    sudo.mainPath=files.root/"etc/sudoers";
    sudo.managedPath=files.root/"etc/sudoers.d/99-fic.conf";
    sudo.enforceOwnership=false;sudo.requireValidator=true;
    sudo.validatorPath="/no-such-visudo";
    deps.sudoersOptions=[sudo]{return sudo;};
    const PolicyRef auth{"DAC","SudoEdit","sudo_require_authentication"};
    require(rollbackPolicyBeforeDisable(auth,"",deps).status==RollbackStatus::NothingToDo,
            "missing sudo with proven empty domain must not require installation");
    writeFile(sudo.managedPath,"# FIC container=orphan\n");
    require(!rollbackPolicyBeforeDisable(auth,"",deps).rollbackCompleted(),"orphan sudo container was skipped");
    std::filesystem::remove(sudo.managedPath);
    const auto fragment=sudo.managedPath.parent_path()/"foreign.backup";
    writeFile(fragment,"#@FIC_SUDO_AUTH_BROKEN\n");
    require(!rollbackPolicyBeforeDisable(auth,"",deps).rollbackCompleted(),"detached sudo wrapper was skipped");
    std::filesystem::remove(fragment);
    const auto staged=sudo.managedPath.parent_path()/".99-fic.conf.tmp.unfinished";
    writeFile(staged,"");
    require(!rollbackPolicyBeforeDisable(auth,"",deps).rollbackCompleted(),"empty staged sudo file was skipped");
    std::filesystem::remove(staged);
    writeFile(sudo.mainPath,"root ALL=(ALL:ALL) ALL\n@includedir "+sudo.managedPath.parent_path().string()+"\n");
    require(rollbackPolicyBeforeDisable(auth,"",deps).status==RollbackStatus::NothingToDo,
            "retained foreign sudoers must not require absent visudo for no-op");

    SshRollbackOptions ssh;
    ssh.enforceOwnership=false;ssh.configPath=files.root/"etc/ssh/sshd_config";
    deps.sshOptions=[ssh]{return ssh;};
    const PolicyRef port{"NET","SshEdit","ssh_port"};
    require(rollbackPolicyBeforeDisable(port,"Port",deps).status==RollbackStatus::NothingToDo,
            "missing SSH domain was not proven empty");
    writeFile(ssh.configPath,"Port 22\n");
    require(rollbackPolicyBeforeDisable(port,"Port",deps).status==RollbackStatus::NothingToDo,
            "foreign config without sshd is not owned");
    writeFile(ssh.configPath,"#@FIC_POLICY_BEGIN name=future_policy\n");
    require(!rollbackPolicyBeforeDisable(port,"Port",deps).rollbackCompleted(),"unknown SSH orphan was skipped");
    std::filesystem::remove(ssh.configPath);
    const auto sshTemp=ssh.configPath.parent_path()/".sshd_config.tmp.pending";
    writeFile(sshTemp,"");
    require(!rollbackPolicyBeforeDisable(port,"Port",deps).rollbackCompleted(),"staged SSH artifact was skipped");
    std::filesystem::remove(sshTemp);
    std::filesystem::remove(ssh.configPath.parent_path());
    std::filesystem::create_directory_symlink(files.root/"missing",ssh.configPath.parent_path());
    require(!rollbackPolicyBeforeDisable(port,"Port",deps).rollbackCompleted(),"dangling parent alias was treated as absence");
    std::filesystem::remove(ssh.configPath.parent_path());

    SysctlConfigurationOptions sysctl;
    sysctl.enforceOwnership=false;
    sysctl.platform.managedConfigPath=files.root/"etc/sysctl.d/zzzz-fic.conf";
    sysctl.directories={sysctl.platform.managedConfigPath.parent_path()};
    deps.sysctlOptions=[sysctl]{return sysctl;};
    std::filesystem::create_directories(sysctl.directories.front());
    std::filesystem::create_symlink(files.root/"missing-sysctl.conf",sysctl.directories.front()/"99-sysctl.conf");
    const PolicyRef kernel{"SYSCTL","Global","swappiness_policy"};
    require(rollbackPolicyBeforeDisable(kernel,"vm.swappiness",deps).status==RollbackStatus::NothingToDo,
            "unowned SYSCTL must not need foreign procps configuration");
    writeFile(sysctl.platform.managedConfigPath,"future.unknown = 1\n");
    require(!rollbackPolicyBeforeDisable(kernel,"vm.swappiness",deps).rollbackCompleted(),"unknown managed SYSCTL key was skipped");
    std::filesystem::remove(sysctl.platform.managedConfigPath);
    writeFile(sysctl.directories.front()/".zzzz-fic.conf.tmp.pending","");
    require(!rollbackPolicyBeforeDisable(kernel,"vm.swappiness",deps).rollbackCompleted(),"staged SYSCTL artifact was skipped");
}

void testSystemMfaReleaseRouting() {
    const std::vector<std::string> fullDomain{"fic-mfa-before",
                                              "fic-mfa-empty-password-guard",
                                              "fic-mfa-after", "fic-sss-failfast"};
    fic::rollback::PamRollbackOptions options;
    bool called = false;
    options.systemMfaRelease = [&](std::uint64_t id,
                                   const std::vector<std::string>& domain, bool& changed,
                                   std::string&) {
        called = true;
        changed = true;
        return id == 7 && domain == fullDomain;
    };
    UndoDisablePamCapability undo;
    undo.capability = "mfa_required";
    undo.topology = PamTopologyKind::PamAuthUpdate;
    undo.activationIdentifiers = fullDomain;
    auto result = fic::rollback::undoPamCapability(options, 7, undo);
    require(called && result.state == PamRollbackState::Released,
            "system MFA release must route through the production hook");

    called = false;
    undo.activationIdentifiers = {"fic-mfa-before"};
    result = fic::rollback::undoPamCapability(options, 7, undo);
    require(!called && result.state == PamRollbackState::Conflict,
            "an invalid system MFA activation domain must fail closed");

    options.systemMfaRelease = {};
    undo.activationIdentifiers = {"fic-mfa-before", "fic-mfa-empty-password-guard",
                                  "fic-mfa-after"};
    result = fic::rollback::undoPamCapability(options, 7, undo);
    require(result.state == PamRollbackState::Failed,
            "a missing system MFA release hook must fail closed");

    bool present = false;
    options.systemMfaPresent = [&](bool& value, std::string&) {
        value = present;
        return true;
    };
    require(fic::rollback::inspectUnrecordedPamCapability(options, "mfa_required").state ==
                PamRollbackState::AlreadyReleased,
            "proven absence without provenance is AlreadyReleased");
    present = true;
    require(fic::rollback::inspectUnrecordedPamCapability(options, "mfa_required").state ==
                PamRollbackState::Conflict,
            "present MFA resources without provenance are a conflict");
    options.systemMfaPresent = [](bool&, std::string& error) {
        error = "unprovable";
        return false;
    };
    require(fic::rollback::inspectUnrecordedPamCapability(options, "mfa_required").state ==
                PamRollbackState::Conflict,
            "unprovable state must not be reported as AlreadyReleased");
}

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--firewall-provenance")
        return runFirewallProvenanceTests(argv[2]);
    TempTree runtimeTree("/tmp/fic-rollback-runtime-XXXXXX");
    fic::core::FicProductPaths paths=fic::core::FicProductPaths::production();
    paths.configDir=runtimeTree.root/"config";
    paths.defaultConfigDir=runtimeTree.root/"defaults";
    paths.logDir=runtimeTree.root/"log";
    paths.notifyDir=runtimeTree.root/"notify";
    paths.dataDir=runtimeTree.root/"data";
    paths.runtimeDir=runtimeTree.root/"run";
    std::filesystem::create_directories(paths.configDir);
    std::filesystem::create_directories(paths.logDir);
    std::filesystem::create_directories(paths.notifyDir);
    std::string pathsError;
    require(fic::core::FicRuntimePaths::initialize(paths,pathsError),pathsError);
    const struct {
        const char* name;
        void (*test)();
    } tests[] = {
        {"enrollment matrix", testEnrollmentMatrix},
        {"system MFA release routing", testSystemMfaReleaseRouting},
        {"DE joint owner release", testDesktopJointOwnerRelease},
        {"DM joint release and enrollment", testDisplayManagerJointRelease},
        {"FSTAB non-reverting lifecycle", testFstabNonRevertingLifecycle},
        {"passwdqc contextual enrollment", testPasswdqcContextualEnrollment},
        {"USER_CREATION executor ownership release",
         testUserCreationExecutorOwnershipRelease},
        {"USER_CREATION Prepared previous-side rollback retry",
         testUserCreationPreparedPreviousRollbackRetry},
        {"USER_CREATION Prepared target-side rollback retry",
         testUserCreationPreparedTargetRollbackRetry},
        {"USER_CREATION Prepared third-state conflict",
         testUserCreationPreparedThirdStateConflict},
        {"USER_CREATION crash after rollback normalization",
         testUserCreationCrashAfterRollbackNormalization},
        {"contextual managed provider enrollment",
         testContextualManagedProviderEnrollment},
        {"nopasswdlogin executor release", testNopasswdloginExecutorRelease},
        {"nopasswdlogin executor release durability", testNopasswdloginExecutorReleaseDurability},
        {"PAM ownership release", testPamOwnershipRelease},
        {"PAM executor journal lifecycle", testPamExecutorJournalLifecycle},
        {"managed provider option without record/marker is nothing to do",
         testManagedProviderNoRecordNoMarkerIsNothingToDo},
        {"managed provider orphan entry is conflict",
         testManagedProviderOrphanEntryIsConflict},
        {"managed provider orphan wrapper is conflict",
         testManagedProviderOrphanWrapperIsConflict},
        {"legacy capability policy stays with capability inspector",
         testLegacyCapabilityPolicyStaysWithCapabilityInspector},
        {"sssd executor retains legacy ownership without fallback",
         testSssdExecutorLegacyRefusesFallback},
        {"sssd executor refuses legacy drift without writes",
         testSssdExecutorLegacyDriftRefusesDisable},
        {"kerberos executor rollback restores exact line",
         testKerberosExecutorRollbackRestoresExactLine},
        {"kerberos executor drift conflict refuses disable",
         testKerberosExecutorDriftConflictRefusesDisable},
        {"not enrolled policy keeps legacy disable", testNotEnrolledPolicyKeepsLegacyDisable},
        {"operational password aging policies are not enrolled",
         testPasswordAgingOperationalNotEnrolledLifecycle},
        {"SDDM root disable", testSddmRootDisable},
        {"mode-and-owner production disable is release-only",
         testModeAndOwnerProductionDisableFlowIsReleaseOnly},
        {"authentication production disable and requested-state guard", testAuthenticationProductionDisable},
        {"unsupported policy refuses disable", testUnsupportedPolicyRefusesDisable},
        {"final SYSCTL artifact proof",testFinalSysctlPhysicalArtifactProof},
        {"final mixed SYSCTL ownership",testFinalMixedSysctlOwnership},
        {"final mixed SSH ownership",testFinalMixedSshOwnership},
        {"final mixed SUDO ownership",testFinalMixedSudoOwnership},
        {"optional resources require physical absence proof", testOptionalResourcesRequirePhysicalAbsenceProof},
        {"SSH MFA independently proves physical absence", testSshMfaPhysicalAbsence},
        {"SYSCTL unresolved release survives executor failure",testSysctlPendingReleaseSurvivesExecutorFailure},
        {"sysctl rollback removes managed key and moves runtime",
         testSysctlRollbackRemovesManagedKeyAndMovesRuntime},
        {"sysctl rollback conflict on drift", testSysctlRollbackConflictOnDrift},
        {"sysctl rollback removes shadowed managed entry",
         testSysctlRollbackRemovesShadowedManagedEntry},
        {"sysctl provenance unavailable without journal",
         testSysctlProvenanceUnavailableWithoutJournal},
        {"sysctl legacy provenance refused when shadowed",
         testSysctlLegacyProvenanceRefusedWhenShadowed},
        {"sysctl no records and not owned is nothing to do",
         testSysctlNoRecordsAndNotOwnedIsNothingToDo},
        {"sudo rollback removes managed default", testSudoRollbackRemovesManagedDefault},
        {"sudo rollback conflict on drift", testSudoRollbackConflictOnDrift},
        {"sudo rollback missing managed entry is nothing to do",
         testSudoRollbackMissingManagedEntryIsNothingToDo},
        {"sudo rollback removes shadowed managed entry",
         testSudoRollbackRemovesShadowedManagedEntry},
        {"sudo legacy provenance refused when shadowed",
         testSudoLegacyProvenanceRefusedWhenShadowed},
        {"sudo rollback visudo failure fails closed",
         testSudoRollbackVisudoFailureFailsClosed},
        {"sudo repeated disable is idempotent", testSudoRepeatedDisableIsIdempotent},
        {"sysctl rollback keeps other policy setting",
         testSysctlRollbackKeepsOtherPolicySetting},
        {"sysctl rollback retry is idempotent", testSysctlRollbackRetryIsIdempotent},
        {"sysctl repeated apply repairs drift then rollback",
         testSysctlRepeatedApplyRepairsDriftThenRollback},
        {"executor resolves prepared record after failed commit",
         testExecutorResolvesPreparedRecordAfterFailedCommit},
        {"sudo rollback keeps other managed default",
         testSudoRollbackKeepsOtherManagedDefault},
        {"firewall undo invokes backend", testFirewallUndoInvokesBackend},
        {"firewall undo failure fails closed", testFirewallUndoFailureFailsClosed},
        {"ssh rollback removes managed block and restores disabled lines",
         testSshRollbackRemovesManagedBlockAndRestoresDisabled},
        {"ssh rollback removes scalar managed block",
         testSshRollbackRemovesScalarManagedBlock},
        {"ssh rollback conflict on managed block drift",
         testSshRollbackConflictOnManagedBlockDrift},
        {"ssh rollback conflict on unknown disabled id",
         testSshRollbackConflictOnUnknownDisabledId},
        {"ssh rollback keeps other policy state",
         testSshRollbackKeepsOtherPolicyState},
        {"ssh rollback malformed markers fail closed",
         testSshRollbackMalformedMarkersFailClosed},
        {"ssh rollback validation failure restores pre-rollback state",
         testSshRollbackValidationFailureRestoresPreRollbackState},
        {"ssh rollback reload failure restores pre-rollback state",
         testSshRollbackReloadFailureRestoresPreRollbackState},
        {"ssh rollback nothing to do after crash",
         testSshRollbackNothingToDoAfterCrash},
        {"ssh rollback nothing-to-do reload failure refuses disable",
         testSshRollbackNothingToDoReloadFailureRefusesDisable},
        {"ssh prepared shared resource blocks disable", testSshPreparedRecordBlocksDisable},
        {"ssh Include physical absence",testSshIncludePhysicalAbsence},
        {"ssh repeated disable is idempotent", testSshRepeatedDisableIsIdempotent},
        {"ssh provenance refused when markers present without records",
         testSshProvenanceRefusedWhenMarkersPresentWithoutRecords},
        {"ssh no records and no markers is nothing to do",
         testSshNoRecordsNoMarkersIsNothingToDo},
        {"ssh rollback compensation race preserves external edit",
         testSshRollbackCompensationRacePreservesExternalEdit},
        {"ssh rollback refused on concurrent modification",
         testSshRollbackRefusedOnConcurrentModification},
        {"SessionOnly timeout disable without global ownership", testSessionOnlyScreenlockDisableWithoutGlobalOwnership},
        {"SessionOnly media disable does not rollback", testSessionOnlyMediaDisableDoesNotRollback},
        {"device categories intentionally not enrolled", testDeviceCategoriesAreNotEnrolled},
        {"mode-and-owner profiles is not rollback enrolled",
         testModeAndOwnerProfilesIsNotRollbackEnrolled},
        {"journal update failure fails closed", testJournalUpdateFailureFailsClosed},
        {"empty journal with sysctl hint and no managed ownership",
         testEmptyJournalWithSysctlHintAndNoManagedOwnership},
        {"indeterminate journal fails rollback closed",
         testIndeterminateJournalFailsRollbackClosed},
        {"indeterminate missing journal fails rollback closed",
         testIndeterminateMissingJournalFailsRollbackClosed},
        {"provenance loss after restart fails rollback closed",
         testProvenanceLossAfterRestartFailsRollbackClosed},
    };

    std::size_t failures = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS: " << name << '\n';
        } catch (const std::exception& exception) {
            ++failures;
            std::cerr << "FAIL: " << name << ": " << exception.what() << '\n';
        }
    }
    return failures == 0 ? 0 : 1;
}
