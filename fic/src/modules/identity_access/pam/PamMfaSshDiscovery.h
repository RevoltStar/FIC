#pragma once

#include "modules/identity_access/pam/PamMfaCoordinator.h"
#include <fic/core/process/ProcessExecutor.h>
#include <cerrno>
#include <stdexcept>
#include <sys/stat.h>

namespace fic::identity::pam {
inline bool proveSshPresence(const fic::platform::PlatformProfile& platform, rollback::MutationJournal& journal) {
    std::string error;
    if (!journal.proveCurrentSshMfaAuthority(error)) throw std::runtime_error(error);
    std::filesystem::path query;
    fic::platform::PlatformExecutableResolver resolver(platform.executables);
    if (!resolver.resolve(fic::platform::ExecutableId::PackageQuery, query, error))
        throw std::runtime_error(error);
    ProcessOptions options;
    options.clearEnvironment = true;
    options.environment = {{"LC_ALL","C"}, {"PATH","/usr/sbin:/usr/bin:/sbin:/bin"}};
    const auto inventory = ProcessExecutor::execute(query.string(),
        {"--show","--showformat=${binary:Package}\t${db:Status-Status}\n"}, options);
    if (!inventory.success() || !inventory.standardError.empty())
        throw std::runtime_error("Cannot prove SSH package state");
    bool artifacts = false, configuration = false;
    for (const char* path : {"/usr/sbin/sshd", "/usr/bin/sshd", "/etc/ssh/sshd_config",
                             "/usr/lib/systemd/system/ssh.service", "/etc/systemd/system/ssh.service",
                             "/etc/pam.d/sshd", "/etc/pam.d/fic-sshd-mfa", "/etc/pam.d/fic-mfa-ssh-auth"}) {
        struct stat st {};
        if (::lstat(path, &st) == 0) {
            // Debian retains the PAM conffile and the ucf-managed main file on remove.
            const std::string name(path);
            if ((name == "/etc/pam.d/sshd" || name == "/etc/ssh/sshd_config") &&
                S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0022) && st.st_nlink == 1)
                configuration = true;
            else
                artifacts = true;
        }
        else if (errno != ENOENT) throw std::runtime_error("SSH installation inspection failed");
    }
    if (platform.ssh.applyContract == fic::platform::SshApplyContract::UbuntuSocketVerified) {
        for (const char* path : {"/usr/lib/systemd/system/ssh.socket",
                                 "/etc/systemd/system/ssh.socket",
                                 "/usr/lib/systemd/system-generators/sshd-socket-generator"}) {
            struct stat st {};
            if (::lstat(path, &st) == 0) artifacts = true;
            else if (errno != ENOENT) throw std::runtime_error("SSH socket installation inspection failed");
        }
    }
    return sshRequired(inventory.standardOutput, artifacts, !journal.activeRecords({"NET", "SshEdit", rollback::sshMfaPolicy}).empty(), configuration);
}

} // namespace fic::identity::pam
