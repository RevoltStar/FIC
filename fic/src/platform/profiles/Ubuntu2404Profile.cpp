#include "platform/PlatformProfile.h"

namespace fic::platform {

PlatformProfile makeBuildPlatformProfile() {
    PlatformProfile profile;
    profile.id = "ubuntu-24.04";
    profile.displayName = "Ubuntu 24.04";
    profile.hostCompatibility.osIds = {"ubuntu"};
    profile.hostCompatibility.versionIds = {"24.04"};
    profile.userCreation.supplementaryGroupsProvider =
        UserSupplementaryGroupsProviderKind::DebianAdduser;
    // Verified with Ubuntu passwd 4.13+dfsg1-4ubuntu3.2: useradd -D uses exact
    // assignment keys and later duplicate assignments win.
    profile.userCreation.useraddDefaultsLookup =
        UseraddDefaultsLookupSemantics::ExactKey;
    profile.executables.entries = {
        {ExecutableId::SystemdSysctl, {"/usr/lib/systemd/systemd-sysctl", "/lib/systemd/systemd-sysctl"}, false},
        {ExecutableId::Sddm, {"/usr/bin/sddm"}, false},
        {ExecutableId::Gdm, {"/usr/sbin/gdm3", "/usr/sbin/gdm"}, false},
        {ExecutableId::LightDm, {"/usr/sbin/lightdm"}, false},
        {
            ExecutableId::Sshd,
            {"/usr/sbin/sshd", "/usr/bin/sshd"}
        },
        {
            ExecutableId::Systemctl,
            {"/usr/bin/systemctl", "/bin/systemctl"}
        },
        {
            ExecutableId::Loginctl,
            {"/usr/bin/loginctl", "/bin/loginctl"}
        },
        {
            ExecutableId::Sudo,
            {"/usr/bin/sudo"}
        },
        {
            ExecutableId::Visudo,
            {"/usr/sbin/visudo"}
        },
        {
            ExecutableId::Lscpu,
            {"/usr/bin/lscpu", "/bin/lscpu"}
        },
        {
            ExecutableId::Dmidecode,
            {"/usr/sbin/dmidecode", "/sbin/dmidecode"}
        },
        {
            ExecutableId::Udevadm,
            {"/usr/bin/udevadm", "/usr/sbin/udevadm", "/bin/udevadm", "/sbin/udevadm"}
        },
        {
            ExecutableId::UpdateGrub,
            {"/usr/sbin/update-grub", "/usr/bin/update-grub"}
        },
        {
            ExecutableId::Nft,
            {"/usr/sbin/nft"}
        },
        {
            ExecutableId::Chage,
            {"/usr/bin/chage"}
        },
        {
            ExecutableId::Gpasswd,
            {"/usr/bin/gpasswd", "/usr/sbin/gpasswd"}
        },
        {
            ExecutableId::PamAuthUpdate,
            {"/usr/sbin/pam-auth-update", "/usr/bin/pam-auth-update"}
        },
        {
            ExecutableId::Dconf,
            {"/usr/bin/dconf"},
            false
        },
        {
            ExecutableId::Gsettings,
            {"/usr/bin/gsettings"},
            false
        }
    };
    profile.packageManager.kind = PackageManagerKind::Dpkg;
    profile.packageManager.queryCandidates = {"/usr/bin/dpkg-query", "/bin/dpkg-query"};
    profile.packageManager.transactionLocks = {"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"};
    profile.ssh.configPath = "/etc/ssh/sshd_config";
    profile.ssh.includeBasePath = "/etc/ssh";
    profile.ssh.verifiedIncludeDirectory = "/etc/ssh/sshd_config.d";
    profile.executables.entries.push_back({ExecutableId::SshSocketGenerator,{"/usr/lib/systemd/system-generators/sshd-socket-generator"}});
    profile.ssh.applyContract = SshApplyContract::UbuntuSocketVerified;
    profile.ssh.serviceUnits = {"ssh.service", "sshd.service"};
    profile.ssh.socketUnits = {"ssh.socket", "sshd.socket"};
    profile.ssh.optionVariable = "SSHD_OPTS";
    profile.ssh.optionFile = "/etc/default/ssh";
    profile.ssh.pamServiceRouting = SshPamServiceRouting::LegacyExecutableName;
    profile.sudo.mainConfigPath = "/etc/sudoers";
    profile.sudo.managedConfigPath = "/etc/sudoers.d/99-fic.conf";
    profile.sysctl.loader = SysctlLoaderKind::SystemdSysctl;
    profile.sysctl.managedConfigPath = "/etc/sysctl.d/zzzz-fic.conf";
    profile.pam.configDirectories = {
        "/etc/pam.d",
        "/usr/lib/pam.d",
        "/usr/share/pam/pam.d"
    };
    profile.pam.moduleDirectories = {
        "/lib/security", "/lib64/security",
        "/usr/lib/security", "/usr/lib64/security"
    };
#ifdef FIC_LIBRARY_ARCHITECTURE
    profile.pam.moduleDirectories.push_back(
        std::filesystem::path("/lib") / FIC_LIBRARY_ARCHITECTURE / "security");
    profile.pam.moduleDirectories.push_back(
        std::filesystem::path("/usr/lib") / FIC_LIBRARY_ARCHITECTURE / "security");
#endif
    profile.pam.scopes = {
        {PamScope::EffectiveAuthenticationStack,
         {"login", "sshd", "sudo", "su", "su-l", "sddm",
          "gdm-password", "lightdm"}},
        {PamScope::EffectivePasswordStack, {"passwd", "common-password"}}
    };
    profile.pam.incidentAccessGate.controlledServices = {
        "login", "sshd", "sddm", "sddm-autologin",
        "gdm-password", "gdm-autologin", "gdm-fingerprint",
        "gdm-smartcard-pkcs11-exclusive",
        "gdm-smartcard-sssd-exclusive",
        "gdm-smartcard-sssd-or-password",
        "lightdm", "lightdm-autologin"};
    profile.pam.incidentAccessGate.trustedLocalRootServices = {"login"};
    profile.pam.trustedAuthenticationBypasses = {
        {"su", "pam_rootok.so",
         PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller},
        {"su-l", "pam_rootok.so",
         PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller}
    };
    profile.pam.trustedAuthenticationExclusions = {
        {"sddm", "pam_succeed_if.so",
         PamTrustedAuthenticationExclusionReason::ExplicitSubjectExclusion,
         "root", "required", {"user", "!=", "root", "quiet_success"},
         "/etc/pam.d/sddm", "common-auth", "requisite"}
    };
    profile.pam.capabilities = {
        {PamCapability::AuthenticationLockout, PamProviderKind::PamFaillock,
         PamScope::EffectiveAuthenticationStack,
         "/etc/security/faillock.conf",
         PamTopologyStrategyKind::PamAuthUpdate, {}, std::nullopt,
         PamIdentitySubjectScope::LocalUsersOnly},
        {PamCapability::PasswordQuality, PamProviderKind::PamPwquality,
         PamScope::EffectivePasswordStack,
         "/etc/security/pwquality.conf",
         PamTopologyStrategyKind::PamAuthUpdate, {}, std::nullopt,
         PamIdentitySubjectScope::LocalUsersOnly},
        {PamCapability::PasswordHistory, PamProviderKind::PamPwhistory,
         PamScope::EffectivePasswordStack,
         "/etc/security/pwhistory.conf",
         PamTopologyStrategyKind::PamAuthUpdate, {}, std::nullopt,
         PamIdentitySubjectScope::LocalUsersOnly}
    };
    // Native functional and production wiring gates qualified C2 on this profile.
    profile.pam.passwordTopologyRuntimeMutable = true;
    profile.pam.capabilities[0].supportedFaillockStrategies = {
        PamFaillockStrategy::PreauthRequired,
        PamFaillockStrategy::PreauthRequisite,
        PamFaillockStrategy::Authsucc};
    profile.pam.capabilities[0].defaultFaillockStrategy =
        PamFaillockStrategy::PreauthRequired;
    // Permanent pam-auth-update hooks are infrastructure, not policy
    // ownership. Every strategy uses the same four hooks; the actual policy
    // state lives in /etc/pam.d/fic-faillock-* slots and is tagged with the
    // journal mutation id.
    const std::vector<std::string> faillockHooks = {
        "fic-faillock-hook-preauth",
        "fic-faillock-hook-authfail",
        "fic-faillock-hook-authsucc",
        "fic-faillock-hook-account"};
    profile.pam.capabilities[0].strategyActivations = {
        {PamFaillockStrategy::PreauthRequisite, faillockHooks},
        {PamFaillockStrategy::PreauthRequired, faillockHooks},
        {PamFaillockStrategy::Authsucc, faillockHooks}
    };
    profile.pam.capabilities[1].activationIdentifiers = {"fic-pwquality"};
    profile.pam.capabilities[2].activationIdentifiers = {"fic-pwhistory"};
    profile.executables.entries.push_back({ExecutableId::PackageQuery, profile.packageManager.queryCandidates, false});
    // Optional managed software/tools: trust-sync verifies installed programs,
    // never installs them or makes them unconditional FIC dependencies.
    profile.executables.entries.push_back({ExecutableId::Sssd, {"/usr/sbin/sssd"}, false});
    profile.executables.entries.push_back({ExecutableId::Sssctl, {"/usr/sbin/sssctl"}, false});
    profile.executables.entries.push_back({ExecutableId::Ldbsearch, {"/usr/bin/ldbsearch"}, false});
    profile.executables.entries.push_back({ExecutableId::DbusSend, {"/usr/bin/dbus-send"}, false});
    profile.displayManager.packageManagerKind = profile.packageManager.kind;
    profile.displayManager.defaultDisplayManagerPath = "/etc/X11/default-display-manager";
    profile.displayManager.gdmRuntimeConfigPath = "/run/gdm3/custom.conf";
    profile.displayManager.sddmConfigDirectories = {"/usr/lib/sddm/sddm.conf.d", "/etc/sddm.conf.d"};
    profile.displayManager.lightDmConfigDirectories = {"/usr/share/lightdm/lightdm.conf.d", "/usr/local/share/lightdm/lightdm.conf.d", "/etc/xdg/lightdm/lightdm.conf.d", "/etc/lightdm/lightdm.conf.d"};
    profile.displayManager.sddmConfigPath = "/etc/sddm.conf";
    profile.displayManager.lightDmConfigPath = "/etc/lightdm/lightdm.conf";
    profile.displayManager.gdmConfigCandidates = {
        "/etc/gdm3/custom.conf",
        "/etc/gdm3/daemon.conf"
    };
    profile.grub.topology = GrubConfigTopology::OwnedDefaultsDropIn;
    profile.grub.managedConfigPath = "/etc/default/grub.d/zzzz-fic.cfg";
    profile.grub.baseDefaultsPath = "/etc/default/grub";
    profile.grub.rebuildArguments = {};
    profile.dac.modeAndOwnerObjects = {
        makeModeAndOwnerPathObject("bashrc", {"/etc/bash.bashrc", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        // Ubuntu ships /etc/crontab as 0644 root:root (cron-daemon-common
        // package archive). FIC hardens it to 0600 and exposes packaged 0644 as the explicit system profile.
        makeModeAndOwnerPathObject("crontab", {"/etc/crontab", {"root", "root", 0600}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("fstab", {"/etc/fstab", {"root", "root", 0644}, {"root", "root", 0644}, false}),
        makeModeAndOwnerPathObject("hostname", {"/etc/hostname", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("hosts", {"/etc/hosts", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("hosts_allow", {"/etc/hosts.allow", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("hosts_deny", {"/etc/hosts.deny", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("group", {"/etc/group", {"root", "root", 0644}, {"root", "root", 0644}, false}),
        makeModeAndOwnerPathObject("resolv", {"/etc/resolv.conf", {"root", "root", 0644}, {"root", "root", 0644}, true, {}, {
            // Provider metadata is the штатное provider state: baseline ==
            // enforced for every provider-managed final target.
            {"/run/systemd/resolve/stub-resolv.conf",
             ManagedFileProvider::SystemdResolved,
             {"systemd-resolve", "systemd-resolve", 0644},
             {"systemd-resolve", "systemd-resolve", 0644}},
            {"/run/systemd/resolve/resolv.conf",
             ManagedFileProvider::SystemdResolved,
             {"systemd-resolve", "systemd-resolve", 0644},
             {"systemd-resolve", "systemd-resolve", 0644}},
            {"/usr/lib/systemd/resolv.conf",
             ManagedFileProvider::SystemdResolved,
             {"root", "root", 0644}, {"root", "root", 0644}},
            {"/run/NetworkManager/resolv.conf",
             ManagedFileProvider::NetworkManager,
             {"root", "root", 0644}, {"root", "root", 0644}}
        }}),
        makeModeAndOwnerPathObject("sysctl_config", {"/etc/sysctl.conf", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("logrotate_config", {"/etc/logrotate.conf", {"root", "root", 0644}, {"root", "root", 0644}, true}),
        makeModeAndOwnerPathObject("passwd", {"/etc/passwd", {"root", "root", 0644}, {"root", "root", 0644}, false}),
        // shadowconfig on (passwd package postinst) provisions
        // /etc/shadow as root:shadow 0640 on Debian/Ubuntu.
        makeModeAndOwnerPathObject("shadow", {"/etc/shadow", {"root", "shadow", 0640}, {"root", "shadow", 0640}, false}),
        makeModeAndOwnerPathObject("grub_config", {"/boot/grub/grub.cfg", {"root", "root", 0600}, {"root", "root", 0600}, true}),
        makeModeAndOwnerPathObject("securetty", {"/etc/securetty", {"root", "root", 0600}, {"root", "root", 0600}, true}),
        makeModeAndOwnerPathObject("sudoers", {profile.sudo.mainConfigPath, {"root", "root", 0440}, {"root", "root", 0440}, false}),
    // Packaged executable metadata is root:root 0755 (coreutils, e2fsprogs,
    // net-tools, iproute2 archives); FIC exposes packaged 0755 as system and 0750 as strict.
        makeModeAndOwnerPathObject("df", {"/usr/bin/df", {"root", "root", 0750}, {"root", "root", 0755}, false}),
        makeModeAndOwnerPathObject("chattr", {"/usr/bin/chattr", {"root", "root", 0750}, {"root", "root", 0755}, false}),
        makeModeAndOwnerPathObject("arp", {"/usr/sbin/arp", {"root", "root", 0750}, {"root", "root", 0755}, true}),
        makeModeAndOwnerPathObject("ip", {"/usr/sbin/ip", {"root", "root", 0750}, {"root", "root", 0755}, false})
    };
    profile.pam.passwordlessLoginTargets = {
        {"gdm-password", "/etc/pam.d/gdm-password", {"gdm3"}},
        {"lightdm", "/etc/pam.d/lightdm", {"lightdm"}},
        {"sddm", "/etc/pam.d/sddm", {"sddm"}}
    };
    return profile;
}

} // namespace fic::platform
