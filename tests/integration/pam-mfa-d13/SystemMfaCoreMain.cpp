#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
// Disposable Debian 13 native driver for the production system MFA PAM core.
// Runs as root inside a throwaway container only. It calls the production
// backend directly because the user-facing policy is intentionally not
// registered yet; it is NOT part of the product interface.
#include "modules/identity_access/pam/PamMfaActivationState.h"
#include "modules/identity_access/pam/PamUnlockGraceDecision.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "platform/PlatformExecutableResolver.h"
#include "platform/PlatformProfile.h"
#include "rollback/MutationJournal.h"
#include "rollback/MutationRecord.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/process/VerifiedProcessExecutor.h>
#include <fic/core/runtime/FicRuntimePaths.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
namespace pam = fic::identity::pam;
using fic::rollback::MutationJournal;

constexpr char kJournalPath[] = "/var/lib/fic-mfa-native/journal.json";

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::string envOr(const char* name, const std::string& fallback = {}) {
    const char* value = std::getenv(name);
    return value == nullptr ? fallback : value;
}

void writeFile(const fs::path& path, const std::string& content, mode_t mode) {
    std::error_code ignored;
    fs::create_directories(path.parent_path(), ignored);
    fs::remove(path, ignored);
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    require(stream.is_open(), "cannot create " + path.string());
    stream << content;
    stream.close();
    require(::chmod(path.c_str(), mode) == 0, "chmod failed: " + path.string());
    require(::chown(path.c_str(), 0, 0) == 0, "chown failed: " + path.string());
}

std::string readFile(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary);
    require(stream.is_open(), "cannot read " + path.string());
    return std::string(std::istreambuf_iterator<char>(stream),
                       std::istreambuf_iterator<char>());
}

fic::platform::PlatformProfile platformProfile() {
    fic::platform::PlatformProfile platform;
    platform.id = "debian-13";
    platform.pam.emptyPasswordAuthSelection = "/var/lib/pam/auth";
    platform.pam.scopes = fic::platform::makeBuildPlatformProfile().pam.scopes;
    platform.pam.configDirectories = {"/etc/pam.d", "/usr/lib/pam.d"};
    platform.pam.moduleDirectories = {"/usr/lib/x86_64-linux-gnu/security",
                                      "/lib/x86_64-linux-gnu/security", "/lib/security"};
    platform.pam.trustedAuthenticationBypasses = {
        {"su", "pam_rootok.so",
         fic::platform::PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller},
        {"su-l", "pam_rootok.so",
         fic::platform::PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller},
        {"chfn", "pam_rootok.so",
         fic::platform::PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller},
        {"chsh", "pam_rootok.so",
         fic::platform::PamTrustedAuthenticationBypassReason::AlreadyPrivilegedCaller}};
    return platform;
}

fic::platform::PlatformExecutableResolver resolver() {
    fic::platform::PlatformExecutables executables;
    executables.entries.push_back({fic::platform::ExecutableId::PamAuthUpdate,
                                   {"/usr/sbin/pam-auth-update", "/usr/bin/pam-auth-update"},
                                   true});
    return fic::platform::PlatformExecutableResolver(std::move(executables));
}

MutationJournal& journal() {
    static MutationJournal instance(kJournalPath);
    static bool loaded = false;
    if (!loaded) {
        std::string error;
        require(instance.initializeOrLoad(error), "journal init: " + error);
        loaded = true;
    }
    return instance;
}

int run(const std::vector<std::string>& arguments) {
    const std::string executable = envOr("FIC_TEST_PAM_AUTH_UPDATE", "/usr/sbin/pam-auth-update");
    ProcessOptions options;
    options.environment = {{"DEBIAN_FRONTEND", "noninteractive"}};
    const ProcessResult result = ProcessExecutor::execute(executable, arguments, options);
    std::cout << "pam-auth-update exit=" << result.exitCode << " error=" << result.error
              << " stderr=" << result.standardError << "\n";
    return result.success() ? 0 : 1;
}

void install(const fs::path& packaging, const std::string& strategy,
             const std::string& user, const std::string& secret) {
    require(strategy == "none" || strategy == "preauth_required" ||
                strategy == "preauth_requisite" || strategy == "authsucc",
            "unknown fixture faillock strategy");
    const fs::path profileDir = "/usr/share/pam-configs";
    const fs::path slotDir = "/etc/pam.d";
    std::error_code ignored;
    fs::create_directories(profileDir, ignored);
    for (const auto& name : {"fic-faillock-hook-preauth", "fic-faillock-hook-authfail",
                             "fic-faillock-hook-authsucc", "fic-faillock-hook-account",
                             "fic-empty-password-hook", "fic-mfa-before",
                             "fic-mfa-empty-password-guard", "fic-mfa-after",
                             "fic-sss-failfast"}) {
        writeFile(profileDir / name, readFile(packaging / "pam-configs" / name), 0644);
    }
    // FIC-owned slots hold the selected faillock strategy; the production
    // manager writes exactly these bodies at runtime.
    const std::string neutral = "auth optional pam_deny.so\n";
    const std::string accountNeutral = "account optional pam_deny.so\n";
    writeFile(slotDir / "fic-empty-password",
              "# FIC empty-password slot v1 neutral\n" + neutral, 0644);
    writeFile(slotDir / "fic-faillock-preauth",
              strategy == "preauth_required"
                  ? "auth required pam_faillock.so preauth local_users_only\n"
                  : strategy == "preauth_requisite"
                        ? "auth requisite pam_faillock.so preauth local_users_only\n"
                        : neutral,
              0644);
    writeFile(slotDir / "fic-faillock-authfail",
              strategy == "none" ? neutral : "auth [default=die] pam_faillock.so authfail local_users_only\n", 0644);
    writeFile(slotDir / "fic-faillock-authsucc",
              strategy == "authsucc" ? "auth required pam_faillock.so authsucc local_users_only\n" : neutral,
              0644);
    writeFile(slotDir / "fic-faillock-account",
              strategy == "authsucc" || strategy == "none" ? accountNeutral
                                     : "account required pam_faillock.so local_users_only\n",
              0644);
    require(run({"--force"}) == 0, "pam-auth-update --force failed");
    require(run({"--enable", "fic-faillock-hook-preauth", "fic-faillock-hook-authfail",
                 "fic-faillock-hook-authsucc", "fic-faillock-hook-account",
                 "fic-empty-password-hook"}) == 0,
            "pam-auth-update permanent hook selection failed");
    const fs::path store = "/etc/security/fic-mfa";
    fs::create_directories(store, ignored);
    require(::chmod(store.c_str(), 0700) == 0 && ::chown(store.c_str(), 0, 0) == 0,
            "cannot provision the TOTP store");
    writeFile(store / ("totp-" + user), secret + "\n\" TOTP_AUTH\n", 0600);
    std::cout << "INSTALLED strategy=" << strategy << "\n";
}

ProcessResult backendRunner(const std::string &executable,
                            const std::vector<std::string> &arguments,
                            const ProcessOptions &options) {
    if (envOr("FIC_NATIVE_VERIFIED_EXECUTION") == "1")
        return VerifiedProcessExecutor::execute(executable, arguments, options);
    // Disposable Level C images intentionally lack the installed hash store.
    return ProcessExecutor::execute(executable, arguments, options);
}

void apply(bool compensateAfterMutation, bool journalStatusFailure,
           bool unlockTransactions = false, std::int64_t graceMinutes = 0,
           bool busyPublication = false) {
    pam::PamSystemMfaTransactionOptions options;
    // The disposable test image does not install FIC's command-hash database,
    // so the verified executor is replaced by the plain executor seam.
    options.runner = backendRunner;
    if (unlockTransactions) {
        options.publishUnlockTransactions = true;
        options.activationStateFile = pam::MfaActivationPaths::production().file;
        options.unlockGraceMinutes = graceMinutes;
    }
    std::string leaseError;
    std::unique_ptr<pam::MfaActivationContextLease> lease;
    if (busyPublication) {
        lease = std::make_unique<pam::MfaActivationContextLease>(
            pam::MfaActivationPaths::production(), false, leaseError);
        require(lease->held(), leaseError);
    }
    if (compensateAfterMutation) {
        auto failedOnce = std::make_shared<bool>(false);
        options.runner = [failedOnce](const std::string& executable,
                                      const std::vector<std::string>& arguments,
                                      const ProcessOptions& processOptions) {
            ProcessResult result =
                ProcessExecutor::execute(executable, arguments, processOptions);
            if (!*failedOnce) {
                // The first (publication) invocation really mutated the system
                // and is reported as failed; the compensation invocation must
                // behave normally.
                *failedOnce = true;
                result.exitCode = 1;
                result.started = true;
            }
            return result;
        };
    }
    std::string error;
    if (journalStatusFailure) {
        // Fail ONLY the Applied transition, after the real publication. The
        // narrow journal seam is deterministic: prepare/other statuses are
        // untouched.
        MutationJournal::setStatusHookForTests(
            [](fic::rollback::MutationId, fic::rollback::MutationStatus status,
               std::string& reason) {
                if (status != fic::rollback::MutationStatus::Applied) return true;
                reason = "injected Applied journal write failure";
                return false;
            });
        const bool ok =
            pam::applySystemMfa(platformProfile(), resolver(), journal(), options, error);
        MutationJournal::setStatusHookForTests({});
        std::cout << "apply=" << ok << " error=" << error << "\n";
        return;
    }
    const bool ok =
        pam::applySystemMfa(platformProfile(), resolver(), journal(), options, error);
    std::cout << "apply=" << ok << " error=" << error << "\n";
}

void applyCompensateExternalChange() {
    pam::PamSystemMfaTransactionOptions options;
    auto failedOnce = std::make_shared<bool>(false);
    options.runner = [failedOnce](const std::string& executable,
                                  const std::vector<std::string>& arguments,
                                  const ProcessOptions& processOptions) {
        ProcessResult result = ProcessExecutor::execute(executable, arguments, processOptions);
        if (!*failedOnce) {
            *failedOnce = true;
            // A third party changes common-auth immediately after the real
            // publication; compensation must preserve these bytes.
            std::ofstream external("/etc/pam.d/common-auth", std::ios::app);
            external << "# FIC-NATIVE-EXTERNAL-CHANGE\n";
            external.close();
            result.exitCode = 1;
            result.started = true;
        }
        return result;
    };
    std::string error;
    const bool ok =
        pam::applySystemMfa(platformProfile(), resolver(), journal(), options, error);
    std::cout << "apply=" << ok << " error=" << error << "\n";
}

void releaseWithInjectedFailure() {
    std::string error;
    const auto records = journal().activeRecords({"IDENTITY_ACCESS", "PAM", "mfa_required"});
    require(records.size() == 1, "expected exactly one active system MFA record");
    const auto* undo =
        std::get_if<fic::rollback::UndoDisablePamCapability>(&records.front().undo.payload);
    require(undo != nullptr, "system MFA record lacks the capability payload");
    pam::PamSystemMfaTransactionOptions options;
    auto failedOnce = std::make_shared<bool>(false);
    options.runner = [failedOnce](const std::string& executable,
                                  const std::vector<std::string>& arguments,
                                  const ProcessOptions& processOptions) {
        ProcessResult result = ProcessExecutor::execute(executable, arguments, processOptions);
        if (!*failedOnce) {
            // The real invocation already restored the state; report failure.
            *failedOnce = true;
            result.exitCode = 1;
            result.started = true;
        }
        return result;
    };
    bool changed = false;
    const bool ok = pam::releaseSystemMfa(platformProfile(), resolver(), records.front().id,
                                          undo->activationIdentifiers, options, changed, error);
    std::cout << "release=" << ok << " changed=" << changed << " error=" << error << "\n";
    if (ok) {
        std::string discardError;
        require(journal().discard(records.front().id, discardError),
                "journal discard failed: " + discardError);
    }
}

const char* stateName(pam::PamSystemMfaState state) {
    switch (state) {
    case pam::PamSystemMfaState::Absent: return "ABSENT";
    case pam::PamSystemMfaState::Present: return "PRESENT";
    case pam::PamSystemMfaState::Partial: return "PARTIAL";
    case pam::PamSystemMfaState::Unprovable: return "UNPROVABLE";
    }
    return "UNKNOWN";
}

void inspect() {
    const auto result = pam::inspectSystemMfa(platformProfile(), "/usr/share/pam-configs",
                                              "/var/lib/pam");
    std::cout << "inspect=" << stateName(result.state)
              << " derivative=" << result.sssdDerivative << " detail=" << result.detail
              << "\n";
}

void verify() {
    std::string error;
    const bool ok = pam::verifyDebian13SystemMfa(platformProfile(), "/usr/share/pam-configs",
                                                 "/var/lib/pam", error);
    std::cout << "verify=" << (ok ? "PRESENT" : "FAIL") << " error=" << error << "\n";
}

void release(bool unlockTransactions = false) {
    std::string error;
    const auto records = journal().activeRecords({"IDENTITY_ACCESS", "PAM", "mfa_required"});
    require(records.size() == 1, "expected exactly one active system MFA record");
    const auto* undo =
        std::get_if<fic::rollback::UndoDisablePamCapability>(&records.front().undo.payload);
    require(undo != nullptr, "system MFA record lacks the capability payload");
    bool changed = false;
    pam::PamSystemMfaTransactionOptions options;
    options.runner = backendRunner;
    if (unlockTransactions)
        options.activationStateFile = pam::MfaActivationPaths::production().file;
    const bool ok = pam::releaseSystemMfa(platformProfile(), resolver(), records.front().id,
                                          undo->activationIdentifiers, options, changed, error);
    std::cout << "release=" << ok << " changed=" << changed << " error=" << error << "\n";
    if (ok) {
        std::string discardError;
        require(journal().discard(records.front().id, discardError),
                "journal discard failed: " + discardError);
    }
}

void reset(bool unlockTransactions = false) {
    const auto records = journal().activeRecords({"IDENTITY_ACCESS", "PAM", "mfa_required"});
    require(records.size() <= 1, "ambiguous system MFA records during reset");
    if (records.size() == 1) {
        const auto* undo =
            std::get_if<fic::rollback::UndoDisablePamCapability>(&records.front().undo.payload);
        require(undo != nullptr, "system MFA record lacks the capability payload");
        bool changed = false;
        std::string error;
        pam::PamSystemMfaTransactionOptions options;
        options.runner = backendRunner;
        if (unlockTransactions)
            options.activationStateFile = pam::MfaActivationPaths::production().file;
        require(pam::releaseSystemMfa(platformProfile(), resolver(), records.front().id,
                                     undo->activationIdentifiers, options, changed, error),
                "reset release failed: " + error);
        std::string discardError;
        require(journal().discard(records.front().id, discardError),
                "reset discard failed: " + discardError);
    }
    const auto inspection = pam::inspectSystemMfa(platformProfile(), "/usr/share/pam-configs",
                                                  "/var/lib/pam");
    require(inspection.state == pam::PamSystemMfaState::Absent,
            "reset could not reach a proven absent state: " + inspection.detail);
    std::cout << "RESET\n";
}

void journalDump(bool standalone) {
    const PolicyRef policy{
        "IDENTITY_ACCESS", "PAM", standalone ? pam::emptyPasswordPolicy : "mfa_required"};
    const auto records = journal().activeRecords(policy);
    std::cout << "records=" << records.size();
    for (const auto& record : records)
        std::cout << " id=" << record.id << " status=" << static_cast<int>(record.status)
                  << " resource=" << record.resource;
    std::cout << " total=" << journal().records().size() << "\n";
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc >= 2, "subcommand required");
        std::string pathsError;
        if (!fic::core::FicRuntimePaths::isInitialized())
            require(fic::core::FicRuntimePaths::initializeProduction(pathsError), pathsError);
        std::error_code ignored;
        const fs::path journalDirectory = fs::path(kJournalPath).parent_path();
        fs::create_directories(journalDirectory, ignored);
        require(::chmod(journalDirectory.c_str(), 0700) == 0 &&
                    ::chown(journalDirectory.c_str(), 0, 0) == 0,
                "cannot provision the journal directory");
        const fs::path lockDirectory = "/run/fic";
        fs::create_directories(lockDirectory, ignored);
        require(::chmod(lockDirectory.c_str(), 0755) == 0 &&
                    ::chown(lockDirectory.c_str(), 0, 0) == 0,
                "cannot provision the FIC runtime lock directory");
        const std::string command = argv[1];
        if (command == "install") {
            require(argc == 5, "install <packaging-dir> <strategy> <user>; secret on stdin");
            std::string secret;
            require(static_cast<bool>(std::getline(std::cin, secret)), "enrollment input required");
            install(argv[2], argv[3], argv[4], secret);
            ::explicit_bzero(secret.data(), secret.size());
        } else if (command == "apply-empty" || command == "release-empty") {
            std::string error;
            if (command == "apply-empty") {
                const bool ok = pam::applyEmptyPasswordLogin(platformProfile().pam, journal(), error);
                require(ok, error);
            } else {
                const auto records = journal().activeRecords({"IDENTITY_ACCESS", "PAM", pam::emptyPasswordPolicy});
                require(records.size() == 1, "expected one standalone empty-password owner");
                bool changed = false;
                const auto id = records.front().id;
                const bool ok = pam::releaseEmptyPasswordLogin(platformProfile().pam, id, changed, error);
                require(ok, error);
                require(journal().setStatus(id, fic::rollback::MutationStatus::RolledBack, error), error);
            }
        } else if (command == "apply") {
            apply(false, false);
        } else if (command == "apply-unlock") {
            require(argc >= 2 && argc <= 4, "apply-unlock [grace] [busy]");
            const auto grace = argc >= 3 ? pam::parseUnlockGracePeriod(argv[2])
                                        : std::optional<std::int64_t>(0);
            require(grace.has_value(), "invalid desired Grace");
            require(argc < 4 || std::string(argv[3]) == "busy", "invalid publication fault");
            apply(false, false, true, *grace, argc == 4);
        } else if (command == "revise-unlock-grace") {
            require(argc == 3 || argc == 4, "revise-unlock-grace value [busy]");
            const auto value=pam::parseUnlockGracePeriod(argv[2]);
            require(value.has_value(),"invalid desired Grace");
            std::string error;
            std::unique_ptr<pam::MfaActivationContextLease> lease;
            if(argc==4) {
                require(std::string(argv[3])=="busy","unknown publication fault");
                lease=std::make_unique<pam::MfaActivationContextLease>(
                    pam::MfaActivationPaths::production(),false,error);
                require(lease->held(),error);
            }
            const bool ok=pam::reviseSystemMfaUnlockGrace(platformProfile(),journal(),*value,error);
            std::cout << "apply=" << ok << " error=" << error << "\n";
        } else if (command == "grace") {
            require(argc == 3, "grace <-1..60>");
            const auto result = pam::MfaActivationStore(pam::MfaActivationPaths::production())
                                    .noteGracePeriod(std::stoll(argv[2]));
            require(result.authoritative, result.detail);
        } else if (command == "apply-compensate") {
            apply(true, false);
        } else if (command == "apply-compensate-external") {
            applyCompensateExternalChange();
        } else if (command == "release-error-after-mutation") {
            releaseWithInjectedFailure();
        } else if (command == "apply-journal-failure") {
            apply(false, true);
        } else if (command == "apply-journal-durability-failure") {
            apply(false, true);
        } else if (command == "release-absent") {
            std::string error;
            const bool ok = pam::verifyDebian13SystemMfaAbsent(
                platformProfile(), "/usr/share/pam-configs", "/var/lib/pam", error);
            std::cout << "absent=" << ok << " error=" << error << "\n";
        } else if (command == "inspect") {
            inspect();
        } else if (command == "verify") {
            verify();
        } else if (command == "verify-unlock-lockout") {
            std::string error;
            require(pam::verifySystemMfaLockoutScope(platformProfile(),
                                                     {"kde", "xfce4-screensaver"}, error),
                    error);
            std::cout << "unlock-lockout=1\n";
        } else if (command == "release") {
            release();
        } else if (command == "release-unlock") {
            release(true);
        } else if (command == "reset-unlock") {
            reset(true);
        } else if (command == "journal" || command == "journal-empty") {
            journalDump(command == "journal-empty");
        } else if (command == "reset") {
            reset();
        } else {
            throw std::runtime_error("unknown subcommand: " + command);
        }
    } catch (const std::exception& failure) {
        std::cerr << "FAIL: " << failure.what() << "\n";
        return 1;
    }
    return 0;
}
