#include "platform/PlatformProfile.h"

namespace fic::platform {

PlatformProfile makeBuildPlatformProfile() {
    PlatformProfile profile;
    profile.id = "debian-13";
    profile.displayName = "Debian 13";
    profile.hostCompatibility.osIds = {"debian"};
    profile.hostCompatibility.versionIds = {"13"};
    profile.userCreation.supplementaryGroupsProvider =
        UserSupplementaryGroupsProviderKind::ShadowUseraddDefaults;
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
    profile.ssh.applyContract = SshApplyContract::DebianVerified;
    profile.ssh.sshMfaRequiredSupported = true;
    profile.ssh.serviceUnits = {"ssh.service", "sshd.service"};
    profile.ssh.socketUnits = {"ssh.socket", "sshd.socket"};
    profile.ssh.optionVariable = "SSHD_OPTS";
    profile.ssh.optionFile = "/etc/default/ssh";
    profile.ssh.pamServiceRouting = SshPamServiceRouting::ConfigurablePamServiceName;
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
    profile.pam.emptyPasswordAuthSelection = "/var/lib/pam/auth";
    profile.pam.scopes = {
        {PamScope::EffectiveAuthenticationStack,
         {"login", "sshd", "sudo", "su", "su-l", "sddm",
          "gdm-password", "lightdm"}},
        {PamScope::EffectivePasswordStack, {"passwd", "common-password"}}
    };
    profile.pam.incidentAccessGate.controlledServices = {
        "login", "sshd", "fic-sshd-mfa", "sddm", "sddm-autologin",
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
    // Evidence-based lift (real disposable-container gates on Debian 13
    // trixie, libpam 1.7.0): C2 topology G1-G11 PASS, production wiring
    // W1-W9 PASS, and the pwhistory options gate PASS with the production
    // ProviderConfigFile option path (pwhistory.conf remember=N window and
    // enforce_for_root proven functionally). The joint C2 password topology
    // is runtime mutable here. Like Ubuntu, Debian 13 keeps the
    // ProviderConfigFile configuration mode: the package ships
    // /etc/security/pwhistory.conf and the option policies use the classic
    // path, so NO module-argument evidence is claimed.
    profile.pam.passwordTopologyRuntimeMutable = true;
    // System-wide MFA is a private owner of the authentication stack on this
    // profile: the mandatory MFA backend pins faillock presence and strategy.
    // The generic lockout activation policy therefore has to prove MFA /
    // faillock compatibility through the composition-supplied proofs below.
    profile.pam.systemMfaFaillockCompatibilityGuard = true;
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
        "/etc/gdm3/daemon.conf",
        "/etc/gdm3/custom.conf"
    };
    profile.grub.topology = GrubConfigTopology::OwnedDefaultsDropIn;
    profile.grub.managedConfigPath = "/etc/default/grub.d/zzzz-fic.cfg";
    profile.grub.baseDefaultsPath = "/etc/default/grub";
    profile.grub.rebuildArguments = {};
    std::vector<ModeAndOwnerPathProfiles> modeAndOwnerPaths = {
        {"/etc/bash.bashrc", {"root", "root", 0644}, {"root", "root", 0644}, true},
        // Debian 12/13 ship /etc/crontab as 0644 root:root
        // (cron-daemon-common package archive). FIC hardens it to 0600 and
        // exposes packaged 0644 as system and 0600 as strict.
        {"/etc/crontab", {"root", "root", 0600}, {"root", "root", 0644}, true},
        {"/etc/fstab", {"root", "root", 0644}, {"root", "root", 0644}, false},
        {"/etc/hostname", {"root", "root", 0644}, {"root", "root", 0644}, true},
        {"/etc/hosts", {"root", "root", 0644}, {"root", "root", 0644}, true},
        {"/etc/hosts.allow", {"root", "root", 0644}, {"root", "root", 0644}, true},
        {"/etc/hosts.deny", {"root", "root", 0644}, {"root", "root", 0644}, true},
        {"/etc/group", {"root", "root", 0644}, {"root", "root", 0644}, false},
        {"/etc/resolv.conf", {"root", "root", 0644}, {"root", "root", 0644}, true, {}, {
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
             {"root", "root", 0644}, {"root", "root", 0644}},
            {"/run/resolvconf/resolv.conf",
             ManagedFileProvider::Resolvconf,
             {"root", "root", 0644}, {"root", "root", 0644}}
        }},
        {"/etc/sysctl.conf", {"root", "root", 0644}, {"root", "root", 0644}, true},
        {"/etc/logrotate.conf", {"root", "root", 0644}, {"root", "root", 0644}, true},
        {"/etc/passwd", {"root", "root", 0644}, {"root", "root", 0644}, false},
        // shadowconfig on (passwd package postinst) provisions
        // /etc/shadow as root:shadow 0640 on Debian.
        {"/etc/shadow", {"root", "shadow", 0640}, {"root", "shadow", 0640}, false},
        {"/boot/grub/grub.cfg", {"root", "root", 0600}, {"root", "root", 0600}, true},
        // util-linux no longer ships /etc/securetty on Debian 12+; the rule
        // exposes the allow-missing selection variant and the baseline matches the legacy
        // securetty file mode.
        {"/etc/securetty", {"root", "root", 0600}, {"root", "root", 0600}, true}
    };
    modeAndOwnerPaths.push_back(
        {profile.sudo.mainConfigPath, {"root", "root", 0440}, {"root", "root", 0440}, true});
    // Packaged executable metadata is root:root 0755 (coreutils, e2fsprogs,
    // net-tools, iproute2 archives); FIC exposes packaged 0755 as system and 0750 as strict. Debian 13 uses the merged-/usr paths; the
    // packaged /usr/sbin/ip is a symlink to /usr/bin/ip.
    std::vector<ModeAndOwnerPathProfiles> modeAndOwnerCommands = {
        {"/usr/bin/df", {"root", "root", 0750}, {"root", "root", 0755}, false},
        {"/usr/bin/chattr", {"root", "root", 0750}, {"root", "root", 0755}, false},
        {"/usr/sbin/arp", {"root", "root", 0750}, {"root", "root", 0755}, true},
        {
            "/usr/sbin/ip",
            {"root", "root", 0750},
            {"root", "root", 0755},
            false,
            {"/usr/bin/ip"}
        }
    };
    appendModeAndOwnerObjects(profile.dac, modeAndOwnerPaths, {
        "bashrc", "crontab", "fstab", "hostname", "hosts", "hosts_allow",
        "hosts_deny", "group", "resolv", "sysctl_config",
        "logrotate_config", "passwd", "shadow", "grub_config", "securetty",
        "sudoers"}, modeAndOwnerCommands, {"df", "chattr", "arp", "ip"});
    profile.pam.passwordlessLoginTargets = {
        {"gdm-password", "/etc/pam.d/gdm-password", {"gdm3"}},
        {"lightdm", "/etc/pam.d/lightdm", {"lightdm"}},
        {"sddm", "/etc/pam.d/sddm", {"sddm"}}
    };
    return profile;
}

} // namespace fic::platform
