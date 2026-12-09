#include "modules/identity_access/composite/CompositePolicy.h"
#include "modules/identity_access/kerberos/KerberosPolicy.h"
#include "modules/identity_access/nss/NssPolicy.h"
#include "modules/identity_access/pam/PamOptionFile.h"
#include "modules/identity_access/pam/PamOptionPolicy.h"
#include "modules/identity_access/pam/PamConfigFileTransaction.h"
#include "modules/identity_access/pam/PamPolicy.h"
#include "modules/identity_access/pam/PamProviderCatalog.h"
#include "modules/identity_access/pam/PamProviderSemanticVerifier.h"
#include "modules/identity_access/pam/PasswdqcConfigFile.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationCountingPeriodPolicy.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationAttemptsPolicy.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationEnforceForRootPolicy.h"
#include "modules/identity_access/pam/policies/PamFailedAuthenticationUnlockTimePolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryEnforceForRootPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordHistoryDepthPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswdqcPolicies.h"
#include "modules/identity_access/pam/policies/PamPasswordMinLengthPolicy.h"
#include "modules/identity_access/pam/policies/PamPasswordQualityPolicies.h"
#include "modules/identity_access/sssd/policies/SssdCacheCredentialsPolicy.h"

#include "rollback/DaemonMutationJournal.h"
#include "rollback/MutationJournal.h"
#include "rollback/MutationRecord.h"

#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/fs/AtomicFileWriter.h>

#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace {

struct TestPamPlatformConfig : fic::platform::PamPlatformConfig {
    std::vector<std::string>& authenticationServices;
    std::vector<std::string>& passwordServices;
    std::filesystem::path& faillockConfigPath;
    std::filesystem::path& passwordQualityConfigPath;
    std::filesystem::path& passwordHistoryConfigPath;

    TestPamPlatformConfig()
        : fic::platform::PamPlatformConfig(initial()),
          authenticationServices(scopes[0].services),
          passwordServices(scopes[1].services),
          faillockConfigPath(capabilities[0].configPath),
          passwordQualityConfigPath(capabilities[1].configPath),
          passwordHistoryConfigPath(capabilities[2].configPath) {}

    TestPamPlatformConfig(const TestPamPlatformConfig& other)
        : fic::platform::PamPlatformConfig(other),
          authenticationServices(scopes[0].services),
          passwordServices(scopes[1].services),
          faillockConfigPath(capabilities[0].configPath),
          passwordQualityConfigPath(capabilities[1].configPath),
          passwordHistoryConfigPath(capabilities[2].configPath) {}

private:
    static fic::platform::PamPlatformConfig initial() {
        fic::platform::PamPlatformConfig result;
        result.scopes = {
            {fic::platform::PamScope::EffectiveAuthenticationStack, {}},
            {fic::platform::PamScope::EffectivePasswordStack, {}}
        };
        result.capabilities = {
            {fic::platform::PamCapability::AuthenticationLockout,
             fic::platform::PamProviderKind::PamFaillock,
             fic::platform::PamScope::EffectiveAuthenticationStack, {},
             fic::platform::PamTopologyStrategyKind::StaticVerifyOnly, {}},
            {fic::platform::PamCapability::PasswordQuality,
             fic::platform::PamProviderKind::PamPwquality,
             fic::platform::PamScope::EffectivePasswordStack, {},
             fic::platform::PamTopologyStrategyKind::StaticVerifyOnly, {}},
            {fic::platform::PamCapability::PasswordHistory,
             fic::platform::PamProviderKind::PamPwhistory,
             fic::platform::PamScope::EffectivePasswordStack, {},
             fic::platform::PamTopologyStrategyKind::StaticVerifyOnly, {}}
        };
        return result;
    }
};

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void writeFile(const std::filesystem::path& path,
               const std::string& content,
               mode_t mode = 0644) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    require(output.is_open(), "could not write " + path.string());
    output << content;
    output.close();
    require(::chmod(path.c_str(), mode) == 0,
            "could not chmod " + path.string());
}

void writeIdentityConfig(const std::filesystem::path& root,
                         const std::string& rootHistoryValue,
                         const std::string& rootLockoutValue = "yes",
                         const std::string& additionalConfig = "") {
    writeFile(
        root / "config/IDENTITY_ACCESS.conf",
        "dummy.status=ENABLE\n"
        "dummy.value=expected\n"
        "password_history_enforce_for_root.status=ENABLE\n"
        "password_history_enforce_for_root.value=" + rootHistoryValue + "\n"
        "failed_authentication_enforce_for_root.status=ENABLE\n"
        "failed_authentication_enforce_for_root.value=" + rootLockoutValue +
            "\n" +
            additionalConfig);
}

void initializeRuntimePaths(const std::filesystem::path& root) {
    auto paths = fic::core::FicProductPaths::production();
    paths.privateBinDir = root / "bin";
    paths.configDir = root / "config";
    paths.languageDir = root / "lang";
    paths.logDir = root / "log";
    paths.notifyDir = root / "notify";
    paths.dataDir = root / "data";
    paths.shareDir = root / "share";
    paths.imageDir = root / "image";
    paths.runtimeDir = root / "run";
    paths.lockStatusFile = root / "lockstatus";
    paths.commandHashFile = root / "data/commandhash.txt";
    paths.deviceDatabaseFile = root / "data/devices.db";
    paths.deviceDatabaseLockFile = root / "log/devices.lock";
    paths.lockDebugLogFile = root / "log/db-lock.log";
    // Step 7C: the managed pwquality/faillock policy path opens the
    // daemon mutation journal (fail closed without it).
    paths.mutationJournalFile = root / "data/mutation-journal.json";

    std::filesystem::create_directories(paths.configDir);
    std::filesystem::create_directories(paths.logDir);
    std::filesystem::create_directories(paths.dataDir);
    // Step 7F: the managed-provider mutation lock lives in the runtime dir;
    // the production daemon creates it at startup, the test harness must
    // mirror that (the lock itself must stay fail-closed).
    std::filesystem::create_directories(paths.runtimeDir);

    writeIdentityConfig(root, "yes");
    std::string error;
    require(fic::core::FicRuntimePaths::initialize(paths, error), error);
}

// Step 7C/7D helper: some test phases externally rewrite a provider
// primary (pwquality.conf, pwhistory.conf) after a managed apply, which is
// exactly the AppliedMissing drift/fail-closed state of the managed entry
// executor. Rotating to a fresh journal file gives each phase its own
// independent provenance namespace; it is a TEST fixture device, NOT a
// model of a normal production restart (a real restart MUST re-read the
// same persistent journal and fail closed on the drift it legitimately
// reports).
void rotateTestJournal(const std::filesystem::path& root, unsigned sequence) {
    fic::rollback::DaemonMutationJournal::instance().setOverridePath(
        root / ("data/mutation-journal-" + std::to_string(sequence) +
                ".json"));
}

TestPamPlatformConfig makePasswordHistoryPlatform(
    const std::filesystem::path& root) {
    TestPamPlatformConfig platform;
    platform.configDirectories = {root / "pam.d"};
    platform.moduleDirectories = {root / "security"};
    platform.passwordServices = {"passwd"};
    platform.passwordHistoryConfigPath =
        root / "security-config/pwhistory.conf";
    // Step 7D: the typed pwhistory config backend evaluates the REAL
    // topology; bind the descriptor default topology to the temporary
    // primary path (no drop-ins upstream).
    auto historyTopology = fic::identity::pam::pamProviderDescriptor(
        fic::platform::PamProviderKind::PamPwhistory).defaultConfigTopology;
    historyTopology.primaryPath = platform.passwordHistoryConfigPath;
    platform.capabilities[2].configTopology = std::move(historyTopology);
    return platform;
}

TestPamPlatformConfig makeLegacyPasswordHistoryPlatform(
    const std::filesystem::path& root) {
    TestPamPlatformConfig platform = makePasswordHistoryPlatform(root);
    platform.passwordHistoryConfigPath.clear();
    platform.capabilities[2].configurationMode =
        fic::platform::PamCapabilityConfigurationMode::ModuleArguments;
    return platform;
}

TestPamPlatformConfig makePasswordQualityPlatform(
    const std::filesystem::path& root) {
    TestPamPlatformConfig platform;
    platform.configDirectories = {root / "pam.d"};
    platform.moduleDirectories = {root / "security"};
    platform.passwordServices = {"passwd"};
    platform.passwordQualityConfigPath =
        root / "security-config/pwquality.conf";
    auto topology = fic::identity::pam::pamProviderDescriptor(
        fic::platform::PamProviderKind::PamPwquality).defaultConfigTopology;
    topology.primaryPath = platform.passwordQualityConfigPath;
    topology.dropInDirectories = {
        std::filesystem::path(
            platform.passwordQualityConfigPath.string() + ".d")};
    platform.capabilities[1].configTopology = std::move(topology);
    return platform;
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.is_open(), "could not read " + path.string());
    return std::string(
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>());
}

std::string configuredValue(const std::string& content,
                            const std::string& key) {
    const std::string prefix = key + "=";
    const std::size_t position = content.find(prefix);
    require(position == 0 ||
                (position != std::string::npos && content[position - 1] == '\n'),
            "missing generated config key: " + key);
    const std::size_t valueStart = position + prefix.size();
    const std::size_t lineEnd = content.find('\n', valueStart);
    return content.substr(valueStart, lineEnd - valueStart);
}

template <typename PolicyType>
void applyPasswordQualityAssignment(
    const std::filesystem::path& root,
    const TestPamPlatformConfig& platform,
    const std::string& policyName,
    const std::string& logicalValue,
    const std::string& option,
    const std::string& nativeValue) {
    writeIdentityConfig(
        root, "yes", "yes",
        policyName + ".status=ENABLE\n" +
            policyName + ".value=" + logicalValue + "\n");
    PolicyType policy(platform);
    require(policy.policyName == policyName, "wrong policy name: " + policyName);
    require(policy.apply(), "failed to apply " + policyName + "=" + logicalValue);
    std::string error;
    require(
        fic::identity::pam::PamOptionFile::hasOnlyValue(
            platform.passwordQualityConfigPath,
            option, nativeValue, error),
        error);
    const std::string firstContent =
        readFile(platform.passwordQualityConfigPath);
    require(policy.apply(), "idempotent apply failed for " + policyName);
    require(
        readFile(platform.passwordQualityConfigPath) == firstContent,
        "idempotent apply changed the file for " + policyName);
}

template <typename PolicyType>
void testMinimumCreditPolicy(
    const std::filesystem::path& root,
    const TestPamPlatformConfig& platform,
    const std::string& policyName,
    const std::string& option) {
    for (const auto& value : std::vector<std::pair<std::string, std::string>>{
             {"1", "-1"}, {"2", "-2"}, {"0", "0"}}) {
        applyPasswordQualityAssignment<PolicyType>(
            root, platform, policyName, value.first, option, value.second);
    }
}

TestPamPlatformConfig makeAuthenticationPlatform(
    const std::filesystem::path& root) {
    TestPamPlatformConfig platform;
    platform.configDirectories = {root / "pam.d"};
    platform.moduleDirectories = {root / "security"};
    platform.authenticationServices = {"login"};
    platform.faillockConfigPath = root / "security-config/faillock.conf";
    return platform;
}

template <typename Base>
void initializeDummyPolicy(Base& policy) {
    policy.policyName = "dummy";
}

class DummyPamPolicy final : public PamPolicy {
public:
    DummyPamPolicy() {
        initializeDummyPolicy(*this);
        policyTypeValue =
            std::make_unique<FixedPolicyTypeValue>("expected");
    }

    std::string observed;

private:
    bool applyPam(const std::string& expectedValue) override {
        observed = expectedValue;
        return true;
    }
};

class DummyKerberosPolicy final : public KerberosPolicy {
public:
    DummyKerberosPolicy() {
        initializeDummyPolicy(*this);
        policyTypeValue =
            std::make_unique<FixedPolicyTypeValue>("expected");
    }

    std::string observed;

private:
    bool applyKerberos(
        fic::identity::kerberos::KerberosConfiguration&,
        const std::string& expectedValue) override {
        observed = expectedValue;
        return true;
    }
};

class DummyNssPolicy final : public NssPolicy {
public:
    DummyNssPolicy() {
        initializeDummyPolicy(*this);
        policyTypeValue =
            std::make_unique<FixedPolicyTypeValue>("expected");
    }

    std::string observed;

private:
    bool applyNss(
        fic::identity::nss::NssConfiguration&,
        const std::string& expectedValue) override {
        observed = expectedValue;
        return true;
    }
};

class NoOpPreparedChange final
    : public fic::identity::PreparedConfigurationChange {
public:
    NoOpPreparedChange(std::string identifier,
                       std::vector<std::string>& events)
        : identifier_(std::move(identifier)),
          events_(events) {
    }

    std::string id() const override {
        return identifier_;
    }

    bool needsCommit() const noexcept override {
        return false;
    }

    bool needsActivation() const noexcept override {
        return false;
    }

    fic::identity::ConfigurationStepResult commitPersistent() override {
        return unexpected("commit");
    }

    fic::identity::ConfigurationStepResult verifyPersistent() override {
        events_.push_back(identifier_ + ":verify-persistent");
        return fic::identity::ConfigurationStepResult::success();
    }

    fic::identity::ConfigurationStepResult activate() override {
        return unexpected("activate");
    }

    fic::identity::ConfigurationStepResult verifyEffective() override {
        events_.push_back(identifier_ + ":verify-effective");
        return fic::identity::ConfigurationStepResult::success();
    }

    fic::identity::ConfigurationStepResult rollbackPersistent() override {
        return unexpected("rollback-persistent");
    }

    fic::identity::ConfigurationStepResult
    restoreRuntimeAfterRollback() override {
        return unexpected("restore-runtime");
    }

    fic::identity::ConfigurationStepResult verifyRollback() override {
        return unexpected("verify-rollback");
    }

private:
    fic::identity::ConfigurationStepResult unexpected(
        const std::string& step) {
        events_.push_back(identifier_ + ":unexpected-" + step);
        return fic::identity::ConfigurationStepResult::failure(
            "unexpected transaction step");
    }

    std::string identifier_;
    std::vector<std::string>& events_;
};

class RecordingParticipant final
    : public fic::identity::ConfigurationParticipant {
public:
    RecordingParticipant(std::string identifier,
                         std::vector<std::string>& observedValues,
                         std::vector<std::string>& events,
                         bool failPreparation = false)
        : identifier_(std::move(identifier)),
          observedValues_(observedValues),
          events_(events),
          failPreparation_(failPreparation) {
    }

    std::string id() const override {
        return identifier_;
    }

    fic::identity::ConfigurationPreparationResult prepare(
        const std::string& expectedValue) override {
        observedValues_.push_back(identifier_ + "=" + expectedValue);
        events_.push_back(identifier_ + ":prepare");
        if (failPreparation_) {
            return {nullptr, "injected preparation failure"};
        }
        return {
            std::make_unique<NoOpPreparedChange>(identifier_, events_),
            {}};
    }

private:
    std::string identifier_;
    std::vector<std::string>& observedValues_;
    std::vector<std::string>& events_;
    bool failPreparation_;
};

class DummyCompositePolicy final : public CompositePolicy {
public:
    DummyCompositePolicy(std::vector<std::string>& observedValues,
                         std::vector<std::string>& events,
                         bool failSecondPreparation = false) {
        initializeDummyPolicy(*this);
        policyTypeValue =
            std::make_unique<FixedPolicyTypeValue>("expected");
        addParticipant(std::make_unique<RecordingParticipant>(
            "kerberos", observedValues, events));
        addParticipant(std::make_unique<RecordingParticipant>(
            "sssd", observedValues, events, failSecondPreparation));
    }
};

class FaultInjectedPamOptionPolicy final : public PamOptionPolicy {
public:
    using VerificationHook =
        std::function<void(const std::filesystem::path&)>;

    explicit FaultInjectedPamOptionPolicy(
        TestPamPlatformConfig platform,
        VerificationHook verificationHook = {},
        fic::platform::PamPolicyFeature feature =
            fic::platform::PamPolicyFeature::PasswordMinLength)
        : PamOptionPolicy(
              std::move(platform), feature),
          verificationHook_(std::move(verificationHook)) {
        moduleName = "IDENTITY_ACCESS";
        submoduleName = "PAM";
        policyName = "fault_injected_password_min_length";
    }

    bool applyValue(const std::string& value) {
        return PamOptionPolicy::applyPam(value);
    }

protected:
    bool verifyPostMutationPamState(
        const fic::platform::PamCapabilityConfig& capability,
        const std::vector<std::string>&,
        const fic::identity::pam::PamProviderPolicyBinding&,
        const std::string&,
        bool,
        std::size_t&,
        std::string& error) const override {
        if (verificationHook_) {
            verificationHook_(capability.configPath);
        }
        error = "injected final verification failure";
        return false;
    }

private:
    VerificationHook verificationHook_;
};

bool commitTransactionContent(
    fic::identity::pam::PamConfigFileSnapshot& snapshot,
    const std::string& content,
    std::string& error)
{
    return fic::identity::pam::PamConfigFileTransaction::mutate(
        snapshot,
        [&](const fic::identity::pam::PamConfigFileTransaction::Writer& writer,
            std::string& mutationError) {
            AtomicWriteOptions options;
            options.createIfMissing = true;
            options.rejectSymlink = true;
            options.metadataPolicy = FileMetadataPolicy::EnforceProvided;
            options.fileMode = 0644;
            options.fileOwner = ::geteuid();
            options.fileGroup = ::getegid();
            if (!writer(
                    snapshot.path.string(), content, options,
                    &mutationError)) {
                return false;
            }
            return true;
        },
        error);
}

template <typename PolicyType>
void requireLeaf(PolicyType& policy, const std::string& submodule) {
    require(
        policy.moduleName == "IDENTITY_ACCESS",
        "leaf policy has the wrong module name");
    require(
        policy.submoduleName == submodule,
        "leaf policy has the wrong submodule name");
    require(policy.apply(), "leaf apply wrapper failed");
    require(
        policy.observed == "expected",
        "leaf hook did not receive the configured value");
}

} // namespace

int main() {
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() /
        ("fic-identity-hierarchy-test-" + std::to_string(::getpid()));
    fs::remove_all(root);

    try {
        initializeRuntimePaths(root);

        const auto passwordQualityPlatform =
            makePasswordQualityPlatform(root);
        const auto writePasswordQualityGraph =
            [&](const std::string& arguments = "") {
                writeFile(
                    root / "pam.d/passwd",
                    "password requisite pam_pwquality.so" + arguments +
                        "\npassword required pam_unix.so\n");
                const auto provider = root / "security/pam_pwquality.so";
                if (!std::filesystem::exists(provider)) {
                    writeFile(provider, "test", 0555);
                }
            };
        writePasswordQualityGraph();
        writeFile(passwordQualityPlatform.passwordQualityConfigPath, "");

        writeIdentityConfig(
            root, "yes", "yes",
            "password_min_length.status=ENABLE\n"
            "password_min_length.value=20\n");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "minlen = 20\n"
            "enforcing = 0\n");
        const std::string nonEnforcingConfig =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        PamPasswordMinLengthPolicy nonEnforcingMinLength(
            passwordQualityPlatform);
        require(
            !nonEnforcingMinLength.apply(),
            "password_min_length accepted pwquality enforcing=0");
        require(
            readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                nonEnforcingConfig,
            "failed non-enforcing pwquality policy changed managed config");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "minlen = 20\n"
            "enforcing = 1\n");
        PamPasswordMinLengthPolicy enforcingMinLength(passwordQualityPlatform);
        require(
            enforcingMinLength.apply(),
            "enforcing pwquality was rejected by policy semantic verification");

        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "minlen = 20\n"
            "enforcing = 1\n"
            "local_users_only\n");
        PamPasswordMinLengthPolicy localOnlyMinLength(passwordQualityPlatform);
        require(
            !localOnlyMinLength.apply(),
            "password_min_length accepted local-users-only enforcement");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "minlen = 20\n"
            "enforcing = 1\n");

        const auto qualityDropIn =
            passwordQualityPlatform.passwordQualityConfigPath.parent_path() /
            "pwquality.conf.d/10-root.conf";
        writeFile(qualityDropIn, "enforce_for_root\n");
        writeFile(passwordQualityPlatform.passwordQualityConfigPath, "");
        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=no\n");
        PamPasswordQualityEnforceForRootPolicy hiddenRootEnforcement(
            passwordQualityPlatform);
        require(
            !hiddenRootEnforcement.apply(),
            "main-file absence hid drop-in enforce_for_root");
        std::filesystem::remove(qualityDropIn);
        writeFile(passwordQualityPlatform.passwordQualityConfigPath, "");

        const fs::path transactionRoot = root / "pam-transaction";
        const auto transactionPlatform =
            makePasswordQualityPlatform(transactionRoot);
        writeFile(
            transactionRoot / "pam.d/passwd",
            "password requisite pam_pwquality.so\n"
            "password required pam_unix.so\n");
        writeFile(
            transactionRoot / "security/pam_pwquality.so", "test", 0555);
        const std::string transactionOriginal = "minlen = 12\n";
        writeFile(
            transactionPlatform.passwordQualityConfigPath,
            transactionOriginal);

        const auto transactionPath =
            transactionPlatform.passwordQualityConfigPath;
        std::string transactionError;
        fic::identity::pam::PamConfigFileSnapshot replacedSnapshot;
        require(
            fic::identity::pam::PamConfigFileTransaction::capture(
                transactionPath, replacedSnapshot, transactionError),
            transactionError);
        require(
            AtomicFileWriter::write(
                transactionPath.string(), "external replacement\n", {},
                &transactionError),
            transactionError);
        require(
            !commitTransactionContent(
                replacedSnapshot, "fic mutation\n", transactionError),
            "transaction replaced a target changed after capture");
        require(
            readFile(transactionPath) == "external replacement\n",
            "transaction overwrote the replacement made after capture");
        require(
            fic::identity::pam::PamConfigFileTransaction::rollback(
                replacedSnapshot, transactionError) &&
                readFile(transactionPath) == "external replacement\n",
            "uncommitted transaction rollback changed external state");

        writeFile(transactionPath, transactionOriginal);
        fic::identity::pam::PamConfigFileSnapshot inPlaceSnapshot;
        require(
            fic::identity::pam::PamConfigFileTransaction::capture(
                transactionPath, inPlaceSnapshot, transactionError),
            transactionError);
        struct stat beforeInPlace {};
        require(::stat(transactionPath.c_str(), &beforeInPlace) == 0,
                "could not stat in-place race fixture");
        writeFile(transactionPath, "external same-inode rewrite\n");
        struct stat afterInPlace {};
        require(::stat(transactionPath.c_str(), &afterInPlace) == 0 &&
                    beforeInPlace.st_dev == afterInPlace.st_dev &&
                    beforeInPlace.st_ino == afterInPlace.st_ino,
                "same-inode race fixture unexpectedly replaced its inode");
        require(
            !commitTransactionContent(
                inPlaceSnapshot, "fic mutation\n", transactionError) &&
                readFile(transactionPath) ==
                    "external same-inode rewrite\n",
            "transaction missed a same-inode content change");

        writeFile(transactionPath, transactionOriginal, 0644);
        fic::identity::pam::PamConfigFileSnapshot metadataSnapshot;
        require(
            fic::identity::pam::PamConfigFileTransaction::capture(
                transactionPath, metadataSnapshot, transactionError),
            transactionError);
        require(::chmod(transactionPath.c_str(), 0600) == 0,
                "could not inject PAM config metadata change");
        require(
            !commitTransactionContent(
                metadataSnapshot, "fic mutation\n", transactionError),
            "transaction missed a metadata change after capture");
        struct stat preservedMetadata {};
        require(::stat(transactionPath.c_str(), &preservedMetadata) == 0 &&
                    (preservedMetadata.st_mode & 07777) == 0600 &&
                    readFile(transactionPath) == transactionOriginal,
                "transaction overwrote external metadata state");

        const fs::path missingTransactionPath =
            transactionRoot / "security-config/appeared.conf";
        fic::identity::pam::PamConfigFileSnapshot missingSnapshot;
        require(
            fic::identity::pam::PamConfigFileTransaction::capture(
                missingTransactionPath, missingSnapshot, transactionError),
            transactionError);
        writeFile(missingTransactionPath, "external appeared file\n");
        require(
            !commitTransactionContent(
                missingSnapshot, "fic mutation\n", transactionError) &&
                readFile(missingTransactionPath) ==
                    "external appeared file\n",
            "transaction replaced a file created after missing capture");
        require(
            fic::identity::pam::PamConfigFileTransaction::rollback(
                missingSnapshot, transactionError) &&
                readFile(missingTransactionPath) ==
                    "external appeared file\n",
            "uncommitted missing-target rollback removed external file");

        writeFile(transactionPath, transactionOriginal, 0644);
        // Step 7C: password_min_length owns its state through the
        // journal-backed managed provider block path. A final verification
        // failure must NOT restore a whole-file snapshot: the physical FIC
        // entry and its Prepared journal provenance stay recoverable and
        // the foreign bytes outside the FIC block survive byte-exact.
        FaultInjectedPamOptionPolicy rollbackPolicy(transactionPlatform);
        require(
            !rollbackPolicy.applyValue("13"),
            "injected final verification failure must fail apply");
        const std::string faultedConfig =
            readFile(transactionPlatform.passwordQualityConfigPath);
        require(
            faultedConfig.find(transactionOriginal) == 0 &&
                faultedConfig.find("minlen = 13") != std::string::npos,
            "failed final PAM verification must keep the recoverable "
            "managed entry and the foreign bytes (no snapshot rollback)");
        std::string faultJournalError;
        auto* faultJournal = fic::rollback::DaemonMutationJournal::instance()
                                 .tryGet(faultJournalError);
        require(
            faultJournal != nullptr, faultJournalError);
        const auto faultRecords = faultJournal->activeRecords(
            {"IDENTITY_ACCESS", "PAM", "fault_injected_password_min_length"});
        require(
            faultRecords.size() == 1 &&
                faultRecords.front().status ==
                    fic::rollback::MutationStatus::Prepared &&
                faultRecords.front().resource ==
                    transactionPlatform.passwordQualityConfigPath.string(),
            "the failed managed apply must leave a recoverable Prepared "
            "journal record");

        FaultInjectedPamOptionPolicy rollbackFailurePolicy(
            transactionPlatform,
            [&](const fs::path& configPath) {
                writeFile(configPath, "external concurrent change\n");
            });
        require(
            !rollbackFailurePolicy.applyValue("13"),
            "concurrent rollback target change must fail apply");
        require(
            readFile(transactionPlatform.passwordQualityConfigPath) ==
                "external concurrent change\n",
            "the managed path never rewrites physical state after a failed "
            "postcondition");

        applyPasswordQualityAssignment<PamPasswordCheckUsernamePolicy>(
            root, passwordQualityPlatform,
            "password_check_username", "yes", "usercheck", "1");
        applyPasswordQualityAssignment<PamPasswordCheckUsernamePolicy>(
            root, passwordQualityPlatform,
            "password_check_username", "no", "usercheck", "0");
        writePasswordQualityGraph(" usercheck=1");
        writeIdentityConfig(
            root, "yes", "yes",
            "password_check_username.status=ENABLE\n"
            "password_check_username.value=no\n");
        const std::string usernameBefore =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        PamPasswordCheckUsernamePolicy conflictingUsername(
            passwordQualityPlatform);
        require(
            !conflictingUsername.apply(),
            "usercheck PAM argument override must fail");
        require(
            readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                usernameBefore,
            "usercheck override failure modified canonical config");

        writePasswordQualityGraph();
        applyPasswordQualityAssignment<PamPasswordCheckGecosPolicy>(
            root, passwordQualityPlatform,
            "password_check_gecos", "yes", "gecoscheck", "1");
        applyPasswordQualityAssignment<PamPasswordCheckGecosPolicy>(
            root, passwordQualityPlatform,
            "password_check_gecos", "no", "gecoscheck", "0");
        writePasswordQualityGraph(" gecoscheck=1");
        writeIdentityConfig(
            root, "yes", "yes",
            "password_check_gecos.status=ENABLE\n"
            "password_check_gecos.value=no\n");
        PamPasswordCheckGecosPolicy conflictingGecos(passwordQualityPlatform);
        require(
            !conflictingGecos.apply(),
            "gecoscheck PAM argument override must fail");

        writePasswordQualityGraph();
        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=yes\n");
        PamPasswordQualityEnforceForRootPolicy qualityForRootEnabled(
            passwordQualityPlatform);
        require(
            qualityForRootEnabled.apply(),
            "failed to enable pam_pwquality enforce_for_root");
        std::string optionError;
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                passwordQualityPlatform.passwordQualityConfigPath,
                "enforce_for_root", true, optionError),
            optionError);
        const std::string enabledFlagContent =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        require(
            qualityForRootEnabled.apply() &&
                readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                    enabledFlagContent,
            "enforce_for_root enable is not idempotent");

        // Step 7C: password_min_length owns its state through the managed
        // provider block path. Foreign (even case-variant/duplicate)
        // assignments are NEVER canonicalized or removed — the FIC EOF
        // entry wins under the sequential primary evaluation, which the
        // policy postcondition proves on every apply.
        writeIdentityConfig(
            root, "yes", "yes",
            "password_min_length.status=ENABLE\n"
            "password_min_length.value=20\n");
        rotateTestJournal(root, 1);
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "MINLEN = 10\n");
        PamPasswordMinLengthPolicy uppercaseMinLength(
            passwordQualityPlatform);
        require(
            uppercaseMinLength.apply(),
            "case-insensitive pwquality assignment mutation failed");
        const std::string uppercaseManagedConfig =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        require(
            uppercaseManagedConfig.find("MINLEN = 10\n") == 0 &&
                uppercaseManagedConfig.find("minlen = 20") !=
                    std::string::npos,
            "foreign case-variant pwquality assignment must stay byte-exact "
            "while the FIC EOF entry carries minlen = 20");

        rotateTestJournal(root, 2);
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "minlen = 15\n"
            "MINLEN = 10\n");
        PamPasswordMinLengthPolicy duplicateCaseMinLength(
            passwordQualityPlatform);
        require(
            duplicateCaseMinLength.apply(),
            "case-variant pwquality assignment duplicate caused rollback");
        const std::string duplicateManagedConfig =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        require(
            duplicateManagedConfig.find("minlen = 15\nMINLEN = 10\n") == 0 &&
                duplicateManagedConfig.find("minlen = 20") !=
                    std::string::npos,
            "foreign duplicate case-variant assignments must stay byte-exact "
            "while the FIC EOF entry carries minlen = 20");

        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=no\n");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "ENFORCE_FOR_ROOT\n");
        PamPasswordQualityEnforceForRootPolicy uppercaseRootFlagDisabled(
            passwordQualityPlatform);
        require(
            uppercaseRootFlagDisabled.apply(),
            "case-insensitive pwquality flag disable failed");
        const std::string disabledRootFlagContent =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        require(
            disabledRootFlagContent.rfind(
                "# FIC_PAM_SUPPRESS version=1 provider=pam_pwquality "
                "policy=password_quality_enforce_for_root "
                "key=enforce_for_root mutation=",
                0) == 0 &&
                disabledRootFlagContent.find("raw=ENFORCE_FOR_ROOT\n") !=
                    std::string::npos &&
                disabledRootFlagContent.find(
                    "# FIC_PAM_PROVIDER_BLOCK_BEGIN version=1 "
                    "provider=pam_pwquality") != std::string::npos &&
                disabledRootFlagContent.find(
                    "# FIC_PAM_FLAG_DISABLED version=1 "
                    "key=enforce_for_root") != std::string::npos &&
                disabledRootFlagContent.find(
                    "# FIC_PAM_PROVIDER_BLOCK_END") != std::string::npos,
            "uppercase pwquality SET flag disable must keep the line "
            "wrapped byte-exactly");

        // Step 7E: the journal still proves an Applied disabled flag state
        // from the disable above; externally resetting the physical file
        // without rotating the journal is AppliedDrifted (fail closed).
        // The platform-level re-enable starts from a fresh provenance
        // namespace (a fresh journal FILE — reusing the same sequence
        // number would re-read the old record).
        rotateTestJournal(root, 21);
        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=yes\n");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "EnFoRcE_FoR_RoOt\n");
        PamPasswordQualityEnforceForRootPolicy mixedCaseRootFlagEnabled(
            passwordQualityPlatform);
        require(
            mixedCaseRootFlagEnabled.apply(),
            "case-insensitive pwquality flag enable failed");
        const std::string enabledRootFlagContent =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        require(
            enabledRootFlagContent ==
                "EnFoRcE_FoR_RoOt\n"
                "\n"
                "# FIC_PAM_PROVIDER_BLOCK_BEGIN version=1 "
                "provider=pam_pwquality lead=newline\n"
                "# FIC_PAM_ENTRY_BEGIN version=1 "
                "policy=password_quality_enforce_for_root mutation=1\n"
                "enforce_for_root\n"
                "# FIC_PAM_ENTRY_END\n"
                "# FIC_PAM_PROVIDER_BLOCK_END\n",
            "pwquality SET flag enable content mismatch: [" +
                enabledRootFlagContent + "]");
        require(
            mixedCaseRootFlagEnabled.apply() &&
                readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                    enabledRootFlagContent,
            "pwquality SET flag enable created a semantic duplicate");

        writePasswordQualityGraph(" enforce_for_root=0");
        writeFile(passwordQualityPlatform.passwordQualityConfigPath, "");
        // Step 7E: PAM module argv cannot be outranked by any config
        // topology — a conflicting flag argv fails the managed flag
        // preflight BEFORE any physical mutation.
        require(
            !qualityForRootEnabled.apply(),
            "SET-style enforce_for_root=0 argv was accepted despite being "
            "unreachable through config");
        require(
            readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                "",
            "enforce_for_root argv-conflict preflight failure modified the "
            "managed config");

        writePasswordQualityGraph(" minlen=10 minlen=20");
        writeFile(passwordQualityPlatform.passwordQualityConfigPath, "");
        rotateTestJournal(root, 3);
        writeIdentityConfig(
            root, "yes", "yes",
            "password_min_length.status=ENABLE\n"
            "password_min_length.value=20\n");
        PamPasswordMinLengthPolicy lastWinningMinLength(
            passwordQualityPlatform);
        require(
            lastWinningMinLength.apply(),
            "last-wins repeated minlen argv was rejected by preflight");
        const std::string lastWinningConfig =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        writePasswordQualityGraph(" minlen=20 minlen=10");
        PamPasswordMinLengthPolicy lastLosingMinLength(
            passwordQualityPlatform);
        require(
            !lastLosingMinLength.apply(),
            "last-wins repeated minlen argv accepted the wrong final value");
        require(
            readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                lastWinningConfig,
            "repeated minlen preflight failure modified managed config");

        writePasswordQualityGraph();
        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=no\n");
        PamPasswordQualityEnforceForRootPolicy qualityForRootDisabled(
            passwordQualityPlatform);
        require(
            qualityForRootDisabled.apply(),
            "failed to disable pam_pwquality enforce_for_root");
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                passwordQualityPlatform.passwordQualityConfigPath,
                "enforce_for_root", false, optionError),
            optionError);
        // Step 7E: the disable above proves an Applied state in the
        // current journal; the externally rewritten physical file without
        // rotating the journal is AppliedDrifted (fail closed). Start a
        // fresh provenance namespace for the SET-assignment re-enable.
        rotateTestJournal(root, 22);
        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=yes\n");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "enforce_for_root=0\n");
        PamPasswordQualityEnforceForRootPolicy assignedQualityFlagEnabled(
            passwordQualityPlatform);
        require(
            assignedQualityFlagEnabled.apply(),
            "pwquality SET assignment was not treated as enabled");
        const std::string assignedFlagContent =
            readFile(passwordQualityPlatform.passwordQualityConfigPath);
        require(
            assignedFlagContent.rfind("enforce_for_root=0\n", 0) == 0 &&
                assignedQualityFlagEnabled.apply() &&
                readFile(passwordQualityPlatform.passwordQualityConfigPath) ==
                    assignedFlagContent,
            "enabled pwquality SET assignment was not idempotent: [" +
                assignedFlagContent + "]");

        // Step 7E: fresh provenance namespace — the enabled record above
        // must not strangle the externally rewritten disable sub-case
        // (physical drift without rotation is AppliedDrifted, fail closed).
        rotateTestJournal(root, 23);
        writeIdentityConfig(
            root, "yes", "yes",
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=no\n");
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "ENFORCE_FOR_ROOT=0\n");
        PamPasswordQualityEnforceForRootPolicy assignedQualityFlagDisabled(
            passwordQualityPlatform);
        require(
            assignedQualityFlagDisabled.apply(),
            "uppercase pwquality SET assignment could not be disabled");
        {
            const std::string disabledSetAssignment =
                readFile(passwordQualityPlatform.passwordQualityConfigPath);
            require(
                disabledSetAssignment.rfind(
                    "# FIC_PAM_SUPPRESS version=1 provider=pam_pwquality "
                    "policy=password_quality_enforce_for_root "
                    "key=enforce_for_root mutation=",
                    0) == 0 &&
                    disabledSetAssignment.find("raw=ENFORCE_FOR_ROOT=0\n") !=
                        std::string::npos &&
                    disabledSetAssignment.find(
                        "# FIC_PAM_PROVIDER_BLOCK_BEGIN version=1 "
                        "provider=pam_pwquality") != std::string::npos &&
                    disabledSetAssignment.find(
                        "# FIC_PAM_FLAG_DISABLED version=1 "
                        "key=enforce_for_root") != std::string::npos &&
                    disabledSetAssignment.find(
                        "# FIC_PAM_PROVIDER_BLOCK_END") !=
                        std::string::npos,
                "uppercase pwquality SET assignment remained active");
        }

        // Step 7E: fresh provenance namespace for the multi-occurrence
        // disable sub-case (externally rewritten file + stale Applied
        // record would be AppliedDrifted, fail closed).
        rotateTestJournal(root, 24);
        writeFile(
            passwordQualityPlatform.passwordQualityConfigPath,
            "enforce_for_root\n"
            "EnFoRcE_FoR_RoOt=0\n");
        PamPasswordQualityEnforceForRootPolicy duplicateQualityFlagsDisabled(
            passwordQualityPlatform);
        require(
            duplicateQualityFlagsDisabled.apply(),
            "mixed pwquality SET forms could not be disabled together");
        {
            const std::string mixedDisabled =
                readFile(passwordQualityPlatform.passwordQualityConfigPath);
            std::size_t wrapperCount = 0;
            std::size_t searchFrom = 0;
            while ((searchFrom = mixedDisabled.find(
                        "# FIC_PAM_SUPPRESS version=1", searchFrom)) !=
                   std::string::npos) {
                ++wrapperCount;
                ++searchFrom;
            }
            require(
                wrapperCount == 2 &&
                    mixedDisabled.find("raw=enforce_for_root\n") !=
                        std::string::npos &&
                    mixedDisabled.find("raw=EnFoRcE_FoR_RoOt=0\n") !=
                        std::string::npos &&
                    mixedDisabled.find("suppression=s1") !=
                        std::string::npos &&
                    mixedDisabled.find("suppression=s2") !=
                        std::string::npos &&
                    mixedDisabled.find(
                        "# FIC_PAM_FLAG_DISABLED version=1 "
                        "key=enforce_for_root") != std::string::npos &&
                    mixedDisabled.find("# FIC_PAM_PROVIDER_BLOCK_END") !=
                        std::string::npos,
                "not all active pwquality SET forms were neutralized");
        }

        writeFile(passwordQualityPlatform.passwordQualityConfigPath, "");
        applyPasswordQualityAssignment<
            PamPasswordMinChangedCharactersPolicy>(
                root, passwordQualityPlatform,
                "password_min_changed_characters", "5", "difok", "5");
        writePasswordQualityGraph(" difok=4");
        writeIdentityConfig(
            root, "yes", "yes",
            "password_min_changed_characters.status=ENABLE\n"
            "password_min_changed_characters.value=5\n");
        PamPasswordMinChangedCharactersPolicy conflictingDifok(
            passwordQualityPlatform);
        require(
            !conflictingDifok.apply(),
            "difok PAM argument override must fail");
        writePasswordQualityGraph();
        writeIdentityConfig(
            root, "yes", "yes",
            "password_min_changed_characters.status=ENABLE\n"
            "password_min_changed_characters.value=-1\n");
        PamPasswordMinChangedCharactersPolicy invalidDifok(
            passwordQualityPlatform);
        require(!invalidDifok.apply(), "negative difok FIC value must fail");

        testMinimumCreditPolicy<PamPasswordMinLowercasePolicy>(
            root, passwordQualityPlatform,
            "password_min_lowercase", "lcredit");
        testMinimumCreditPolicy<PamPasswordMinUppercasePolicy>(
            root, passwordQualityPlatform,
            "password_min_uppercase", "ucredit");
        testMinimumCreditPolicy<PamPasswordMinDigitsPolicy>(
            root, passwordQualityPlatform,
            "password_min_digits", "dcredit");
        testMinimumCreditPolicy<PamPasswordMinOtherPolicy>(
            root, passwordQualityPlatform,
            "password_min_other", "ocredit");

        const fs::path legacyRoot = root / "legacy-pwhistory";
        const auto legacyHistoryPlatform =
            makeLegacyPasswordHistoryPlatform(legacyRoot);
        writeFile(
            legacyRoot / "pam.d/passwd",
            "-password requisite pam_pwhistory.so use_authtok remember=3 "
            "debug retry=2  # managed history\n"
            "password required pam_unix.so use_authtok\n");
        writeFile(
            legacyRoot / "security/pam_pwhistory.so", "test", 0555);
        const fs::path ignoredLegacyConfig =
            legacyRoot / "security-config/pwhistory.conf";
        writeFile(ignoredLegacyConfig, "remember = 99\n");
        writeFile(
            legacyRoot / "pam.d/passwd",
            "password requisite pam_pwhistory.so use_authtok debug retry=2\n"
            "password required pam_unix.so use_authtok\n");
        writeIdentityConfig(
            root, "no", "yes",
            "password_history_depth.status=ENABLE\n"
            "password_history_depth.value=3\n");
        PamPasswordHistoryDepthPolicy legacyAbsentDepth(
            legacyHistoryPlatform);
        require(legacyAbsentDepth.apply() &&
                    readFile(legacyRoot / "pam.d/passwd").find(
                        "remember=3") != std::string::npos,
                "legacy pwhistory absent remember was not mutated to 3");
        writeFile(
            legacyRoot / "pam.d/passwd",
            "-password requisite pam_pwhistory.so use_authtok remember=3 "
            "debug retry=2  # managed history\n"
            "password required pam_unix.so use_authtok\n");
        writeIdentityConfig(
            root, "no", "yes",
            "password_history_depth.status=ENABLE\n"
            "password_history_depth.value=5\n");
        PamPasswordHistoryDepthPolicy legacyDepth(legacyHistoryPlatform);
        require(legacyDepth.apply(),
                "legacy pwhistory depth mutation failed");
        const std::string legacyDepthContent =
            readFile(legacyRoot / "pam.d/passwd");
        require(
            legacyDepthContent.find("remember=5") != std::string::npos &&
                legacyDepthContent.find("remember=3") == std::string::npos &&
                legacyDepthContent.find("-password requisite") !=
                    std::string::npos &&
                legacyDepthContent.find("use_authtok") != std::string::npos &&
                legacyDepthContent.find("debug retry=2") != std::string::npos,
            "legacy pwhistory mutation did not preserve safe argv");
        require(
            legacyDepthContent.find("  # managed history") !=
                std::string::npos,
            "legacy pwhistory mutation did not preserve inline comment");
        require(readFile(ignoredLegacyConfig) == "remember = 99\n",
                "legacy pwhistory mutated non-authoritative config file");
        const std::string legacyIdempotent = legacyDepthContent;
        require(legacyDepth.apply() &&
                    readFile(legacyRoot / "pam.d/passwd") == legacyIdempotent,
                "legacy pwhistory depth apply is not idempotent");

        writeIdentityConfig(root, "yes");
        PamPasswordHistoryEnforceForRootPolicy legacyRootEnabled(
            legacyHistoryPlatform);
        require(legacyRootEnabled.apply() &&
                    readFile(legacyRoot / "pam.d/passwd").find(
                        "enforce_for_root") != std::string::npos,
                "legacy pwhistory enforce_for_root enable failed");
        writeIdentityConfig(root, "no");
        PamPasswordHistoryEnforceForRootPolicy legacyRootDisabled(
            legacyHistoryPlatform);
        require(legacyRootDisabled.apply() &&
                    readFile(legacyRoot / "pam.d/passwd").find(
                        "enforce_for_root") == std::string::npos,
                "legacy pwhistory enforce_for_root disable failed");

        const std::string validLegacy =
            readFile(legacyRoot / "pam.d/passwd");
        writeFile(
            legacyRoot / "pam.d/passwd",
            "password requisite pam_pwhistory.so use_authtok remember=3 "
            "remember=4\n");
        writeIdentityConfig(
            root, "no", "yes",
            "password_history_depth.status=ENABLE\n"
            "password_history_depth.value=5\n");
        PamPasswordHistoryDepthPolicy duplicateRemember(legacyHistoryPlatform);
        require(!duplicateRemember.apply() &&
                    readFile(legacyRoot / "pam.d/passwd").find(
                        "remember=3 remember=4") != std::string::npos,
                "duplicate legacy remember was not rejected unchanged");
        writeFile(
            legacyRoot / "pam.d/passwd",
            "password requisite pam_pwhistory.so use_authtok remember=3 "
            "conf=/tmp/ignored\n");
        PamPasswordHistoryDepthPolicy invalidLegacyArgument(
            legacyHistoryPlatform);
        require(!invalidLegacyArgument.apply(),
                "unsupported legacy pwhistory argv was accepted");

        writeFile(
            legacyRoot / "pam.d/passwd",
            "password requisite pam_pwhistory.so use_authtok remember=3\n"
            "password required pam_pwhistory.so use_authtok remember=3\n");
        const std::string duplicateProviderContent =
            readFile(legacyRoot / "pam.d/passwd");
        PamPasswordHistoryDepthPolicy duplicateLegacyProvider(
            legacyHistoryPlatform);
        require(!duplicateLegacyProvider.apply() &&
                    readFile(legacyRoot / "pam.d/passwd") ==
                        duplicateProviderContent,
                "duplicate legacy pwhistory provider was not rejected unchanged");

        writeFile(legacyRoot / "pam.d/passwd",
                  "password [success=1 pam_pwhistory.so use_authtok\n");
        const std::string malformedLegacy =
            readFile(legacyRoot / "pam.d/passwd");
        PamPasswordHistoryDepthPolicy malformedLegacyPolicy(
            legacyHistoryPlatform);
        require(!malformedLegacyPolicy.apply() &&
                    readFile(legacyRoot / "pam.d/passwd") == malformedLegacy,
                "malformed legacy PAM source was not rejected unchanged");

        writeFile(legacyRoot / "pam.d/passwd",
                  "password include common-password\n");
        writeFile(legacyRoot / "pam.d/common-password",
                  "password include passwd\n");
        PamPasswordHistoryDepthPolicy legacyIncludeCycle(
            legacyHistoryPlatform);
        require(!legacyIncludeCycle.apply(),
                "legacy pwhistory include cycle was accepted");
        std::filesystem::remove(legacyRoot / "pam.d/common-password");
        writeFile(legacyRoot / "pam.d/passwd", validLegacy);

        writeIdentityConfig(root, "no", "yes");
        writeFile(legacyRoot / "pam.d/passwd", validLegacy);

        FaultInjectedPamOptionPolicy legacyRollback(
            legacyHistoryPlatform, {},
            fic::platform::PamPolicyFeature::PasswordHistoryDepth);
        require(!legacyRollback.applyValue("7") &&
                    readFile(legacyRoot / "pam.d/passwd") == validLegacy,
                "legacy pwhistory final-verification failure did not rollback");

        const fs::path symlinkRoot = root / "pam-service-symlink";
        const auto symlinkHistoryPlatform =
            makePasswordHistoryPlatform(symlinkRoot);
        writeFile(
            symlinkRoot / "pam-target",
            "password required pam_pwhistory.so conf=" +
                symlinkHistoryPlatform.passwordHistoryConfigPath.string() +
                "\n");
        std::filesystem::create_directories(symlinkRoot / "pam.d");
        std::filesystem::create_symlink(
            symlinkRoot / "pam-target", symlinkRoot / "pam.d/passwd");
        writeFile(symlinkRoot / "security/pam_pwhistory.so", "test", 0555);
        writeFile(
            symlinkHistoryPlatform.passwordHistoryConfigPath,
            "remember = 5\n");
        PamPasswordHistoryDepthPolicy symlinkedTopLevel(
            symlinkHistoryPlatform);
        require(!symlinkedTopLevel.apply() &&
                    readFile(symlinkHistoryPlatform.passwordHistoryConfigPath) ==
                        "remember = 5\n",
                "symlinked PAM service mutated provider configuration");

        std::filesystem::remove(symlinkRoot / "pam.d/passwd");
        writeFile(symlinkRoot / "pam.d/passwd",
                  "password include common-password\n");
        std::filesystem::create_symlink(
            symlinkRoot / "pam-target",
            symlinkRoot / "pam.d/common-password");
        PamPasswordHistoryDepthPolicy symlinkedInclude(
            symlinkHistoryPlatform);
        require(!symlinkedInclude.apply() &&
                    readFile(symlinkHistoryPlatform.passwordHistoryConfigPath) ==
                        "remember = 5\n",
                "symlinked included PAM service mutated provider configuration");

        writeIdentityConfig(root, "yes");
        const auto passwordHistoryPlatform =
            makePasswordHistoryPlatform(root);
        writeFile(
            root / "pam.d/passwd",
            "password required pam_pwhistory.so conf=" +
                passwordHistoryPlatform.passwordHistoryConfigPath.string() +
                "\n");
        writeFile(root / "security/pam_pwhistory.so", "test", 0555);
        writeFile(
            passwordHistoryPlatform.passwordHistoryConfigPath,
            "remember = 5\n");

        PamPasswordHistoryEnforceForRootPolicy rootHistoryEnabled(
            passwordHistoryPlatform);
        require(
            rootHistoryEnabled.moduleName == "IDENTITY_ACCESS" &&
                rootHistoryEnabled.submoduleName == "PAM" &&
                rootHistoryEnabled.policyName ==
                    "password_history_enforce_for_root",
            "root-history policy has the wrong identity metadata");
        require(
            rootHistoryEnabled.getDefaultValue() == "yes" &&
                rootHistoryEnabled.validate("yes") &&
                rootHistoryEnabled.validate("no") &&
                !rootHistoryEnabled.validate("true"),
            "root-history policy value contract is incorrect");
        const PolicyEditorSpec rootHistoryEditor =
            rootHistoryEnabled.getPolicyTypeValue().getEditorSpec();
        require(
            rootHistoryEditor.editor == "combobox" &&
                rootHistoryEditor.possibleValues ==
                    std::vector<std::string>{"yes", "no"},
            "root-history policy has the wrong editor values");
        require(rootHistoryEnabled.apply(),
                "root-history policy failed to enable the PAM flag");
        std::string flagError;
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                passwordHistoryPlatform.passwordHistoryConfigPath,
                "enforce_for_root",
                true,
                flagError),
            flagError);

        writeIdentityConfig(root, "no");
        PamPasswordHistoryEnforceForRootPolicy rootHistoryDisabled(
            passwordHistoryPlatform);
        require(rootHistoryDisabled.apply(),
                "root-history policy failed to disable the PAM flag");
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                passwordHistoryPlatform.passwordHistoryConfigPath,
                "enforce_for_root",
                false,
                flagError),
            flagError);

        // ----------------------------------------------------------------
        // Step 7D: password_history_depth owns its state through the
        // journal-backed managed provider block path on the
        // ProviderConfigFile + PamAuthUpdate contract (Debian 13 /
        // Ubuntu 24.04 / Ubuntu 26.04 style). Upstream
        // pam_modutil_search_key is FIRST-match per key, so the FIC
        // block lands at the BEGINNING of pwhistory.conf and outranks
        // every later foreign remember assignment; foreign bytes stay
        // byte-exact after the block; a pre-existing primary never
        // receives container provenance.
        // ----------------------------------------------------------------
        const fs::path managedHistoryRoot = root / "managed-pwhistory";
        auto managedHistoryPlatform =
            makePasswordHistoryPlatform(managedHistoryRoot);
        managedHistoryPlatform.capabilities[2].topology =
            fic::platform::PamTopologyStrategyKind::PamAuthUpdate;
        writeFile(managedHistoryRoot / "pam.d/passwd", "@include common-password\n");
        writeFile(managedHistoryRoot / "pam.d/login", "auth required pam_unix.so\n");
        managedHistoryPlatform.authenticationServices = {"login"};
        const auto writeManagedHistoryStack = [&](const std::string& arguments) {
            writeFile(managedHistoryRoot / "pam.d/common-password",
                "password requisite pam_pwquality.so retry=3\n"
                "password requisite pam_pwhistory.so use_authtok conf=" +
                managedHistoryPlatform.passwordHistoryConfigPath.string() + arguments + "\n"
                "password required pam_unix.so use_authtok\n");
        };
        writeManagedHistoryStack("");
        writeFile(managedHistoryRoot / "security/pam_pwquality.so", "test", 0555);
        writeFile(managedHistoryRoot / "security/pam_pwhistory.so", "test", 0555);
        const std::string managedHistoryForeign =
            "# admin comment\nremember = 3\nretry = 4\nremember = 7\n";
        writeFile(
            managedHistoryPlatform.passwordHistoryConfigPath,
            managedHistoryForeign);
        rotateTestJournal(root, 4);
        writeIdentityConfig(
            root, "yes", "yes",
            "password_history_depth.status=ENABLE\n"
            "password_history_depth.value=10\n");
        PamPasswordHistoryDepthPolicy managedDepth(managedHistoryPlatform);
        require(
            managedDepth.apply(),
            "managed pwhistory depth BOF apply failed");
        const std::string managedHistoryConfig =
            readFile(managedHistoryPlatform.passwordHistoryConfigPath);
        const std::string managedHistoryTail =
            managedHistoryConfig.substr(
                managedHistoryConfig.size() - managedHistoryForeign.size());
        require(
            managedHistoryConfig.find(
                "# FIC_PAM_PROVIDER_BLOCK_BEGIN version=1 "
                "provider=pam_pwhistory") == 0 &&
                managedHistoryConfig.find("remember = 10") !=
                    std::string::npos &&
                managedHistoryTail == managedHistoryForeign,
            "the managed pwhistory block must sit at BOF with the foreign "
            "bytes preserved byte-exact after it");
        require(
            managedDepth.apply() &&
                readFile(
                    managedHistoryPlatform.passwordHistoryConfigPath) ==
                    managedHistoryConfig,
            "managed pwhistory depth apply is not idempotent");

        // Step 7E: password_history_enforce_for_root is MANAGED in the SAME
        // provider block as the depth entry (Step 7D) — the flag apply must
        // extend the existing block with its own journal record id (NEVER
        // reuse the depth entry's mutation id) and must not disturb the
        // remember entry.
        writeIdentityConfig(
            root, "yes", "yes",
            "password_history_enforce_for_root.status=ENABLE\n"
            "password_history_enforce_for_root.value=yes\n");
        PamPasswordHistoryEnforceForRootPolicy flagAfterManagedDepth(
            managedHistoryPlatform);
        require(
            flagAfterManagedDepth.apply(),
            "managed enforce_for_root apply failed after a managed depth "
            "apply");
        const std::string afterFlagConfig =
            readFile(managedHistoryPlatform.passwordHistoryConfigPath);
        require(
            afterFlagConfig.find(
                "# FIC_PAM_PROVIDER_BLOCK_BEGIN version=1 "
                "provider=pam_pwhistory") == 0 &&
                afterFlagConfig.find("remember = 10") != std::string::npos &&
                afterFlagConfig.find("\nenforce_for_root\n") !=
                    std::string::npos,
            "the managed flag apply must keep the managed BOF block valid "
            "and its remember entry unchanged");

        {
            using namespace fic::rollback;
            std::string journalError;
            auto* journal = DaemonMutationJournal::instance().tryGet(journalError);
            require(journal != nullptr, journalError);
            const auto depth = journal->activeRecords(
                {"IDENTITY_ACCESS", "PAM", "password_history_depth"});
            const auto flag = journal->activeRecords(
                {"IDENTITY_ACCESS", "PAM", "password_history_enforce_for_root"});
            require(depth.size() == 1 && flag.size() == 1 &&
                    depth.front().id != flag.front().id &&
                    depth.front().status == MutationStatus::Applied &&
                    flag.front().status == MutationStatus::Applied,
                "managed History depth and root flag must have independent applied ownership");
        }

        const auto requireRememberPreflightFailure = [&](const std::string& diagnostic) {
            using namespace fic::identity::pam;
            const auto& capability = managedHistoryPlatform.capabilities[2];
            PamConfiguration configuration(managedHistoryPlatform);
            PamProviderInspection inspection;
            std::string error;
            require(PamProviderInspector::inspect(configuration, {"passwd"},
                capability.capability, capability.provider, inspection, error), error);
            require(!PamProviderSemanticVerifier::canApplyOption(
                inspection, capability, "remember", "10", error) &&
                error.find(diagnostic) != std::string::npos, error);
        };

        // §29 at policy level: a conflicting PAM argv remember must fail
        // the semantic preflight BEFORE any journal mutation — config and
        // journal stay untouched.
        rotateTestJournal(root, 6);
        writeIdentityConfig(root, "yes", "yes",
            "password_history_depth.status=ENABLE\n"
            "password_history_depth.value=10\n");
        writeManagedHistoryStack(" remember=20");
        requireRememberPreflightFailure("effective pwhistory remember is 20, expected 10");
        PamPasswordHistoryDepthPolicy conflictingArgvDepth(
            managedHistoryPlatform);
        require(
            !conflictingArgvDepth.apply(),
            "a conflicting PAM argv remember must fail the managed depth "
            "apply closed");
        require(
            readFile(managedHistoryPlatform.passwordHistoryConfigPath) ==
                afterFlagConfig,
            "the refused argv-override apply must not mutate the config");
        {
            std::string journalError;
            auto* conflictJournal =
                fic::rollback::DaemonMutationJournal::instance().tryGet(
                    journalError);
            require(conflictJournal != nullptr, journalError);
            require(
                conflictJournal
                    ->activeRecords(
                        {"IDENTITY_ACCESS", "PAM",
                         "password_history_depth"})
                    .empty(),
                "the refused argv-override apply must prepare NO journal "
                "records");
        }

        // §29b at policy level: a DUPLICATE known PAM argv option
        // (remember=10 REMEMBER=20) must fail the semantic preflight
        // closed BEFORE any journal mutation — the typed evaluator
        // rejects the ambiguous argv set before state evaluation, so
        // neither pwhistory.conf nor the journal is touched and the
        // upstream last-wins effective value (20) is never accepted.
        writeManagedHistoryStack(" remember=10 REMEMBER=20");
        requireRememberPreflightFailure("duplicate");
        PamPasswordHistoryDepthPolicy duplicateArgvDepth(
            managedHistoryPlatform);
        require(
            !duplicateArgvDepth.apply(),
            "a duplicate PAM argv remember must fail the managed depth "
            "apply closed");
        require(
            readFile(managedHistoryPlatform.passwordHistoryConfigPath) ==
                afterFlagConfig,
            "the refused duplicate-argv apply must not mutate the config");
        {
            std::string journalError;
            auto* duplicateJournal =
                fic::rollback::DaemonMutationJournal::instance().tryGet(
                    journalError);
            require(duplicateJournal != nullptr, journalError);
            require(
                duplicateJournal
                    ->activeRecords(
                        {"IDENTITY_ACCESS", "PAM",
                         "password_history_depth"})
                    .empty(),
                "the refused duplicate-argv apply must prepare NO journal "
                "records");
        }

        // §29c at policy level (Step 7D semantic cleanup): a case-
        // insensitive PAM argv enforce_for_root override
        // ("EnFoRcE_FoR_RoOt") must fail the
        // password_history_enforce_for_root=no apply closed at the typed
        // semantic preflight — BEFORE any legacy config mutation /
        // snapshot commit. The legacy flag writer cannot change module
        // argv, so the case-variant override is unreachable.
        const fs::path argvOverrideRoot = root / "pwhistory-argv-override";
        const auto argvOverridePlatform =
            makePasswordHistoryPlatform(argvOverrideRoot);
        writeFile(
            argvOverrideRoot / "pam.d/passwd",
            "password required pam_pwhistory.so conf=" +
                argvOverridePlatform.passwordHistoryConfigPath.string() +
                " EnFoRcE_FoR_RoOt\n");
        writeFile(
            argvOverrideRoot / "security/pam_pwhistory.so", "test", 0555);
        const std::string argvOverrideForeign = "remember = 5\n";
        writeFile(
            argvOverridePlatform.passwordHistoryConfigPath,
            argvOverrideForeign);
        rotateTestJournal(root, 7);
        writeIdentityConfig(root, "no");
        PamPasswordHistoryEnforceForRootPolicy argvOverrideDisabled(
            argvOverridePlatform);
        require(
            !argvOverrideDisabled.apply(),
            "a mixed-case argv enforce_for_root override must fail the "
            "disabled flag policy apply closed");
        require(
            readFile(argvOverridePlatform.passwordHistoryConfigPath) ==
                argvOverrideForeign,
            "the refused argv-override flag apply must not mutate "
            "pwhistory.conf");
        {
            std::string journalError;
            auto* flagJournal =
                fic::rollback::DaemonMutationJournal::instance().tryGet(
                    journalError);
            require(flagJournal != nullptr, journalError);
            require(
                flagJournal
                    ->activeRecords(
                        {"IDENTITY_ACCESS", "PAM",
                         "password_history_enforce_for_root"})
                    .empty(),
                "the refused argv-override flag apply must prepare NO "
                "journal records");
        }

        // §29d at policy level: the SAME-EFFECTIVE argv must NOT block a
        // requested enabled state — the legacy path stays semantically
        // valid for case-variant argv (no case-sensitive preflight
        // fallback).
        writeIdentityConfig(root, "yes");
        PamPasswordHistoryEnforceForRootPolicy argvOverrideEnabled(
            argvOverridePlatform);
        require(
            argvOverrideEnabled.apply(),
            "the same-effective mixed-case argv must not block the "
            "enabled flag policy apply");

        const auto authenticationPlatform =
            makeAuthenticationPlatform(root);
        writeFile(
            root / "pam.d/login",
            "auth required pam_faillock.so preauth conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth [success=2 default=bad] pam_unix.so\n"
            "auth [default=die] pam_faillock.so authfail conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth requisite pam_deny.so\n"
            "auth required pam_permit.so\n"
            "account required pam_faillock.so conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "account required pam_unix.so\n");
        writeFile(root / "security/pam_faillock.so", "test", 0555);
        writeFile(
            authenticationPlatform.faillockConfigPath,
            "deny = 5\n"
            "unlock_time = 600\n");

        PamFailedAuthenticationEnforceForRootPolicy rootLockoutEnabled(
            authenticationPlatform);
        require(
            rootLockoutEnabled.moduleName == "IDENTITY_ACCESS" &&
                rootLockoutEnabled.submoduleName == "PAM" &&
                rootLockoutEnabled.policyName ==
                    "failed_authentication_enforce_for_root",
            "root-lockout policy has the wrong identity metadata");
        require(
            rootLockoutEnabled.getDefaultValue() == "yes" &&
                rootLockoutEnabled.validate("yes") &&
                rootLockoutEnabled.validate("no") &&
                !rootLockoutEnabled.validate("true"),
            "root-lockout policy value contract is incorrect");
        const PolicyEditorSpec rootLockoutEditor =
            rootLockoutEnabled.getPolicyTypeValue().getEditorSpec();
        require(
            rootLockoutEditor.editor == "combobox" &&
                rootLockoutEditor.possibleValues ==
                    std::vector<std::string>{"yes", "no"},
            "root-lockout policy has the wrong editor values");
        require(rootLockoutEnabled.apply(),
                "root-lockout policy failed to enable the PAM flag");
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                authenticationPlatform.faillockConfigPath,
                "even_deny_root",
                true,
                flagError),
            flagError);

        writeIdentityConfig(root, "no", "no");
        PamFailedAuthenticationEnforceForRootPolicy rootLockoutDisabled(
            authenticationPlatform);
        require(rootLockoutDisabled.apply(),
                "root-lockout policy failed to disable the PAM flag");
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                authenticationPlatform.faillockConfigPath,
                "even_deny_root",
                false,
                flagError),
            flagError);

        auto requiredPlatform = authenticationPlatform;
        requiredPlatform.passwordServices =
            passwordHistoryPlatform.passwordServices;
        requiredPlatform.passwordHistoryConfigPath =
            passwordHistoryPlatform.passwordHistoryConfigPath;
        const std::string generatedIdentityConfig =
            readFile(FIC_GENERATED_IDENTITY_CONFIG_PATH);
        require(
            configuredValue(generatedIdentityConfig,
                            "enable_authentication_lockout.status") ==
                    "DISABLE" &&
                configuredValue(generatedIdentityConfig,
                                "enable_password_history.status") ==
                    "DISABLE" &&
                configuredValue(generatedIdentityConfig,
                                "enable_password_quality.status") ==
                    "DISABLE",
            "PAM capability activation defaults must remain disabled");
        writeIdentityConfig(root, "no", "no");

        writeFile(
            root / "pam.d/login",
            "auth sufficient pam_permit.so\n"
            "auth required pam_faillock.so preauth conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth [success=1 default=bad] pam_unix.so\n"
            "auth [default=die] pam_faillock.so authfail conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth required pam_faillock.so authsucc conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth required pam_deny.so\n");
        require(rootHistoryDisabled.apply(),
                "broken faillock must not block an independent history policy");
        writeFile(
            root / "pam.d/login",
            "auth required pam_faillock.so preauth conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth [success=2 default=bad] pam_unix.so\n"
            "auth [default=die] pam_faillock.so authfail conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "auth requisite pam_deny.so\n"
            "auth required pam_permit.so\n"
            "account required pam_faillock.so conf=" +
                authenticationPlatform.faillockConfigPath.string() + "\n"
            "account required pam_unix.so\n");

        writeIdentityConfig(root, "no", "no");
        auto passwdqcPlatform = requiredPlatform;
        passwdqcPlatform.capabilities[1].provider =
            fic::platform::PamProviderKind::PamPasswdqc;
        passwdqcPlatform.capabilities[1].configPath =
            root / "security-config/passwdqc.conf";
        writeFile(
            root / "pam.d/passwd",
            "password required pam_passwdqc.so config=" +
                passwdqcPlatform.passwordQualityConfigPath.string() + "\n"
            "password required pam_unix.so\n");
        writeFile(root / "security/pam_passwdqc.so", "test", 0555);
        writeFile(
            passwdqcPlatform.passwordQualityConfigPath,
            "enforce=everyone\n");
        writeIdentityConfig(
            root, "no", "no",
            "passwdqc_strength_thresholds.status=ENABLE\n"
            "passwdqc_strength_thresholds.value=disabled,24,11,8,7\n"
            "password_quality_enforce_for_root.status=ENABLE\n"
            "password_quality_enforce_for_root.value=yes\n");
        writeFile(
            root / "pam.d/passwd",
            "password required pam_passwdqc.so config=" +
                passwdqcPlatform.passwordQualityConfigPath.string() + "\n"
            "password required pam_unix.so\n");
        PamPasswdqcStrengthThresholdsPolicy passwdqcMinimums(
            passwdqcPlatform);
        PamPasswdqcSimilarPasswordPolicy passwdqcSimilar(
            passwdqcPlatform);
        PamPasswdqcRetryCountPolicy passwdqcRetry(passwdqcPlatform);
        PamPasswordQualityEnforceForRootPolicy passwdqcRoot(
            passwdqcPlatform);
        require(passwdqcMinimums.getDefaultValue() ==
                    "disabled,24,11,8,7" &&
                    passwdqcMinimums.validate("24,24,11,8,7") &&
                    !passwdqcMinimums.validate("24,25,11,8,7") &&
                    passwdqcSimilar.getDefaultValue() == "deny" &&
                    passwdqcRetry.validate("0") &&
                    !passwdqcRetry.validate("-1"),
                "passwdqc policy defaults/validation are inconsistent");
        require(passwdqcMinimums.apply() && passwdqcRoot.apply(),
                "native passwdqc policies failed to apply");
        const std::string passwdqcConfig = readFile(
            passwdqcPlatform.passwordQualityConfigPath);
        std::string passwdqcError;
        require(passwdqcConfig.find(
                    "min=disabled,24,11,8,7\n") != std::string::npos &&
                    fic::identity::pam::PasswdqcConfigFile::hasEffectiveValue(
                        passwdqcPlatform.passwordQualityConfigPath,
                        "enforce", "everyone", passwdqcError),
                "passwdqc policies did not emit exact native syntax/mapping: " +
                    passwdqcConfig + passwdqcError);
        writeFile(
            root / "pam.d/passwd",
            "password required pam_pwhistory.so conf=" +
                passwordHistoryPlatform.passwordHistoryConfigPath.string() +
                "\n");

        writeFile(
            authenticationPlatform.faillockConfigPath,
            "deny = 5\n"
            "root_unlock_time = 60\n");
        PamFailedAuthenticationEnforceForRootPolicy conflictingRootLockout(
            authenticationPlatform);
        require(
            !conflictingRootLockout.apply(),
            "root_unlock_time must prevent disabling root lockout");
        require(
            fic::identity::pam::PamOptionFile::hasFlag(
                authenticationPlatform.faillockConfigPath,
                "even_deny_root",
                false,
                flagError),
            "root-lockout conflict must not add even_deny_root");

        DummyPamPolicy pam;
        PamFailedAuthenticationCountingPeriodPolicy countingPeriod({});
        TestPamPlatformConfig dependencyPlatform;
        dependencyPlatform.capabilities[0].topology =
            fic::platform::PamTopologyStrategyKind::AltTcbManaged;
        dependencyPlatform.capabilities[1].topology =
            fic::platform::PamTopologyStrategyKind::PamAuthUpdate;
        dependencyPlatform.capabilities[2].topology =
            fic::platform::PamTopologyStrategyKind::AltTcbManaged;
        dependencyPlatform.passwordlessLoginTargets = {
            {"lightdm", "/etc/pam.d/lightdm", {"lightdm"}}};
        PamFailedAuthenticationAttemptsPolicy attempts(dependencyPlatform);
        PamFailedAuthenticationCountingPeriodPolicy period(dependencyPlatform);
        PamFailedAuthenticationEnforceForRootPolicy rootLockout(
            dependencyPlatform);
        PamFailedAuthenticationUnlockTimePolicy unlock(dependencyPlatform);
        PamPasswordHistoryDepthPolicy history(dependencyPlatform);
        PamPasswdqcRetryCountPolicy quality(dependencyPlatform);
        PamPasswordMinLengthPolicy readOnlyQuality(dependencyPlatform);
        TestPamPlatformConfig staticPlatform(dependencyPlatform);
        staticPlatform.capabilities[1].topology =
            fic::platform::PamTopologyStrategyKind::StaticVerifyOnly;
        PamPasswordMinLengthPolicy staticQuality(staticPlatform);
        using Feature = fic::platform::PamPolicyFeature;
        using Support = fic::platform::PamPolicySupport;
        using fic::identity::pam::pamPolicySupport;
        // Faillock/pwhistory have bindings and managed topology. Pwquality
        // on non-mutable pam-auth-update is ReadOnly, but still has an
        // activation prerequisite. It has no binding for passwdqc options.
        require(pamPolicySupport(dependencyPlatform,
                                 Feature::FailedAuthenticationAttempts) ==
                    Support::RequiresTopologyActivation &&
                    pamPolicySupport(dependencyPlatform,
                                     Feature::PasswordHistoryDepth) ==
                        Support::RequiresTopologyActivation &&
                    pamPolicySupport(dependencyPlatform,
                                     Feature::PasswordMinLength) ==
                        Support::ReadOnly &&
                    pamPolicySupport(staticPlatform,
                                     Feature::PasswordMinLength) ==
                        Support::Supported &&
                    pamPolicySupport(dependencyPlatform,
                                     Feature::PasswdqcRetryCount) ==
                        Support::Unsupported &&
                    pamPolicySupport({},
                                     Feature::FailedAuthenticationCountingPeriod) ==
                        Support::Unsupported,
                "PAM dependency fixtures no longer match provider/topology support");
        const PolicyRef passwordlessRef{
            "IDENTITY_ACCESS", "PAM", "disable_nopasswdlogin"};
        const PolicyRef lockoutActivationRef{
            "IDENTITY_ACCESS", "PAM", "enable_authentication_lockout"};
        const PolicyRef historyActivationRef{
            "IDENTITY_ACCESS", "PAM", "enable_password_history"};
        const PolicyRef qualityActivationRef{
            "IDENTITY_ACCESS", "PAM", "enable_password_quality"};
        const auto requiredCount = [&](const Policy& policy,
                                       const PolicyRef& expected) {
            return std::count_if(
                policy.dependencies().begin(), policy.dependencies().end(),
                [&](const PolicyDependency& dependency) {
                    return dependency.policy == expected &&
                        dependency.strength ==
                            PolicyDependencyStrength::Required;
                });
        };
        const auto hasRecommendedPasswordless = [&](const Policy& policy) {
            return std::count_if(
                policy.dependencies().begin(), policy.dependencies().end(),
                [&](const PolicyDependency& dependency) {
                    return dependency.policy == passwordlessRef &&
                        dependency.strength ==
                            PolicyDependencyStrength::Recommended;
                }) == 1;
        };
        require(hasRecommendedPasswordless(attempts) &&
                    hasRecommendedPasswordless(period) &&
                    hasRecommendedPasswordless(rootLockout) &&
                    hasRecommendedPasswordless(unlock),
                "authentication/lockout policies lack passwordless recommendation");
        require(!hasRecommendedPasswordless(history) &&
                    !hasRecommendedPasswordless(quality),
                "password-only PAM policy gained passwordless dependency");
        require(requiredCount(attempts, lockoutActivationRef) == 1 &&
                    requiredCount(period, lockoutActivationRef) == 1 &&
                    requiredCount(rootLockout, lockoutActivationRef) == 1 &&
                    requiredCount(unlock, lockoutActivationRef) == 1 &&
                    requiredCount(history, historyActivationRef) == 1 &&
                    requiredCount(readOnlyQuality, qualityActivationRef) == 1 &&
                    requiredCount(staticQuality, qualityActivationRef) == 1 &&
                    requiredCount(quality, qualityActivationRef) == 0,
                "PAM option policies lack unique capability activation "
                "requirements");
        require(attempts.dependencies().size() == 2 &&
                    period.dependencies().size() == 2 &&
                    rootLockout.dependencies().size() == 2 &&
                    unlock.dependencies().size() == 2 &&
                    history.dependencies().size() == 1 &&
                    readOnlyQuality.dependencies().size() == 1 &&
                    staticQuality.dependencies().size() == 1 &&
                    quality.dependencies().empty() &&
                    countingPeriod.dependencies().empty(),
                "PAM option dependency mapping contains duplicates");
        SssdCacheCredentialsPolicy sssd;
        DummyKerberosPolicy kerberos;
        DummyNssPolicy nss;
        std::vector<std::string> observedValues;
        std::vector<std::string> compositeEvents;
        DummyCompositePolicy composite(observedValues, compositeEvents);

        requireLeaf(pam, "PAM");
        require(
            countingPeriod.moduleName == "IDENTITY_ACCESS" &&
                countingPeriod.submoduleName == "PAM" &&
                countingPeriod.policyName ==
                    "failed_authentication_counting_period",
            "counting-period policy has the wrong identity metadata");
        require(
            countingPeriod.getDefaultValue() == "900",
            "counting-period policy has the wrong default");
        const PolicyEditorSpec countingPeriodEditor =
            countingPeriod.getPolicyTypeValue().getEditorSpec();
        require(
            countingPeriodEditor.editor == "spinbox" &&
                countingPeriodEditor.min == 1 &&
                countingPeriodEditor.max == 86400,
            "counting-period policy has the wrong editor bounds");
        require(
            countingPeriod.validate("1") &&
                countingPeriod.validate("86400") &&
                !countingPeriod.validate("0") &&
                !countingPeriod.validate("86401") &&
                !countingPeriod.validate("not-a-number"),
            "counting-period policy validation is incorrect");
        require(sssd.moduleName=="IDENTITY_ACCESS"&&sssd.submoduleName=="SSSD"&&
                    sssd.getValue()==std::optional<std::string>("true"),
                "production SSSD policy keeps shared hierarchy/value metadata");
        require(!sssd.apply(),"production SSSD cannot invoke a legacy leaf hook without its authoritative registry");
        requireLeaf(kerberos, "KERBEROS");
        requireLeaf(nss, "NSS");
        require(
            composite.moduleName == "IDENTITY_ACCESS" &&
                composite.submoduleName == "COMPOSITE",
            "composite policy has the wrong module hierarchy");
        require(composite.apply(), "composite apply wrapper failed");
        require(
            observedValues == std::vector<std::string>{
                "kerberos=expected", "sssd=expected"},
            "composite participants did not receive one policy value");
        require(
            compositeEvents == std::vector<std::string>{
                "kerberos:prepare", "sssd:prepare",
                "kerberos:verify-persistent", "sssd:verify-persistent",
                "kerberos:verify-effective", "sssd:verify-effective"},
            "composite did not prepare every participant before execution");

        std::vector<std::string> failedObservedValues;
        std::vector<std::string> failedEvents;
        DummyCompositePolicy failingComposite(
            failedObservedValues, failedEvents, true);
        require(
            !failingComposite.apply(),
            "composite preparation failure must fail apply");
        require(
            failedEvents == std::vector<std::string>{
                "kerberos:prepare", "sssd:prepare"},
            "preflight failure must not execute prepared changes");
    } catch (const std::exception& error) {
        std::cerr << "IdentityPolicyHierarchyTests failed: "
                  << error.what() << '\n';
        fs::remove_all(root);
        return 1;
    }

    fs::remove_all(root);
    std::cout << "IdentityPolicyHierarchyTests passed\n";
    return 0;
}
