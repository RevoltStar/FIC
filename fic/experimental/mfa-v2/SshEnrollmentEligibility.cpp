#include "SshEnrollmentEligibility.h"
#include "LoginEligibility.h"
#include "incident/IncidentResponseMode.h"
#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamMfaTopology.h"
#include "modules/identity_access/pam/PamTrustedFile.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {

bool missingNologin(const std::filesystem::path& directory) {
    std::string detail;
    const int fd = fic::core::openRootControlledDirectory(directory,detail);
    if (fd < 0) return false;
    struct stat status{};
    const bool absent = fstatat(fd,"nologin",&status,AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
    close(fd);
    return absent;
}

bool noNologin() {
    // Debian 13 pam_nologin uses /var/run/nologin and /etc/nologin.
    std::error_code error;
    return std::filesystem::canonical("/var/run",error) == "/run" && !error &&
           missingNologin("/run") && missingNologin("/etc");
}
bool experimentalIncidentCompatible() {
#ifdef FIC_MFA_V2_BACKEND
    // LoginEnrollment checks the real decision for the bound PAM request.
    return true;
#else
    const auto mode = fic::incident::IncidentResponseModeResolver::production();
    return mode.proven && mode.mode == fic::incident::IncidentResponseMode::Passive;
#endif
}
}

bool eligibleSshEnrollment(const Subject& subject) {
    const auto platform = fic::platform::makeBuildPlatformProfile();
    if (!platform.ssh.sshMfaRequiredSupported || platform.pam.configDirectories.empty() ||
        !subject.uid || !noNologin() || !experimentalIncidentCompatible()) return false;
    const std::filesystem::path directory = platform.pam.configDirectories.front();
    const auto service = directory / mfaSshService;
    const auto common = directory / "common-account";
    std::string detail;
    const auto serviceBytes = readTrustedPamFile(service,0,1024 * 1024,detail);
    const auto commonBytes = readTrustedPamFile(common,0,1024 * 1024,detail);
    if (serviceBytes.status != fic::core::SecureStateReadStatus::Proven ||
        commonBytes.status != fic::core::SecureStateReadStatus::Proven) return false;

    const auto session = directory / "common-session";
    const auto password = directory / "common-password";
    const auto faillock = directory / "fic-faillock-account";
    const auto sessionBytes = readTrustedPamFile(session,0,1024 * 1024,detail);
    const auto passwordBytes = readTrustedPamFile(password,0,1024 * 1024,detail);
    if (sessionBytes.status != fic::core::SecureStateReadStatus::Proven ||
        passwordBytes.status != fic::core::SecureStateReadStatus::Proven) return false;

    PamConfiguration configuration(platform.pam);
    PamEffectiveStack account;
    if (!configuration.projectService(mfaSshService,serviceBytes.content,detail) ||
        !configuration.projectService("common-account",commonBytes.content,detail) ||
        !configuration.projectService("common-session",sessionBytes.content,detail) ||
        !configuration.projectService("common-password",passwordBytes.content,detail) ||
        !configuration.buildEffectiveStack(mfaSshService,PamManagementGroup::Account,account,detail)) return false;
    std::set<std::filesystem::path> sources{service,common,session,password};
    const bool managed = account.sourceFiles.count(faillock) != 0;
    if (managed) sources.insert(faillock);
    if (account.sourceFiles != sources || account.entries.size() < 5) return false;

    const auto matches = [](const PamStackEntry& entry,const auto& source,const char* control,
                            const char* module, const std::vector<std::string>& arguments = {}) {
        const auto& rule = entry.rule;
        return rule.source == source && !entry.isSubstack() &&
               rule.includeKind == PamIncludeKind::None && rule.control == control &&
               rule.module == module && rule.arguments == arguments;
    };
    const auto& rules = account.entries;
    // The incident hook may precede the service's nologin rule, or be
    // inserted after nologin and ahead of the stock Unix numeric controls.
    const bool incidentFirst = matches(rules[0],service,"required","pam_fic_access.so");
    const auto& incident = rules[incidentFirst ? 0 : 1];
    if ((!matches(incident,service,"required","pam_fic_access.so") &&
         !matches(incident,common,"required","pam_fic_access.so")) ||
        !matches(rules[incidentFirst ? 1 : 0],service,"required","pam_nologin.so")) return false;

    std::size_t unixRule = 2;
    if (managed || matches(rules[2],common,"required","pam_faillock.so",{"local_users_only"})) {
        const auto& origin = managed ? faillock : common;
        if (!matches(rules[2],origin,"required","pam_faillock.so",{"local_users_only"}) &&
            !(managed && matches(rules[2],origin,"optional","pam_deny.so"))) return false;
        ++unixRule;
    }
    const auto firstAfterUnix = unixRule + 3;
    if (rules.size() != firstAfterUnix && rules.size() != firstAfterUnix + 2) return false;
    if (!matches(rules[unixRule],common,"[success=1 new_authtok_reqd=done default=ignore]","pam_unix.so") ||
        !matches(rules[unixRule+1],common,"requisite","pam_deny.so") ||
        !matches(rules[unixRule+2],common,"required","pam_permit.so")) return false;
    // On the known mixed stack a successful local account ends at
    // pam_localuser. An unresolved local account cannot reach pam_sss
    // successfully after the requisite Unix-account denial.
    if (rules.size() != firstAfterUnix &&
        (!matches(rules[firstAfterUnix],common,"sufficient","pam_localuser.so") ||
         !matches(rules[firstAfterUnix+1],common,"[default=bad success=ok user_unknown=ignore]","pam_sss.so")))
        return false;

    // This uses the existing checked local shadow reader and rejects
    // locks and expiry; it does not ask for or verify the Unix password.
    return eligibleLoginAccount(subject) &&
        ::AtomicFileWriter::targetStateMatches(service,serviceBytes.targetState,&detail) &&
        ::AtomicFileWriter::targetStateMatches(common,commonBytes.targetState,&detail) &&
        ::AtomicFileWriter::targetStateMatches(session,sessionBytes.targetState,&detail) &&
        ::AtomicFileWriter::targetStateMatches(password,passwordBytes.targetState,&detail) &&
        noNologin() && experimentalIncidentCompatible();
}

}
