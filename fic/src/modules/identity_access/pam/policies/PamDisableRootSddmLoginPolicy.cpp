#include "modules/identity_access/pam/policies/PamDisableRootSddmLoginPolicy.h"

#include <fic/core/fs/TrustedFileReader.h>

#include "modules/identity_access/pam/PamSddmRootInspection.h"

#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using namespace fic::identity::pam::sddm;

std::string joinLines(const std::vector<std::string>& lines) {
    std::string result;
    for (const auto& line : lines) {
        result += line;
        result.push_back('\n');
    }
    return result;
}

bool readTarget(const std::filesystem::path& path,
                std::string& content,
                fic::core::TrustedFileMetadata& metadata,
                std::string& error) {
    fic::core::TrustedFileReadOptions options;
    options.expectedOwner = ::geteuid();
    options.forbiddenMode = S_IWGRP | S_IWOTH;
    options.requireRegularFile = true;
    options.requireSingleLink = true;
    int systemError = 0;
    if (fic::core::readTrustedFile(path, options, content, error, &metadata, {}, &systemError))
        return true;
    if (systemError == ENOENT)
        error = "SDDM PAM service file is missing: " + path.string();
    return false;
}

AtomicTargetState atomicState(const fic::core::TrustedFileMetadata& metadata,
                              const std::string& content) {
    AtomicTargetState state;
    state.identity.device = metadata.device;
    state.identity.inode = metadata.inode;
    state.content = content;
    state.mode = metadata.mode & 07777;
    state.owner = metadata.owner;
    state.group = metadata.group;
    return state;
}

AtomicWriteOptions writeOptions(
    const fic::core::TrustedFileMetadata& metadata,
    const std::string& content) {
    AtomicWriteOptions options;
    options.createIfMissing = false;
    options.rejectSymlink = true;
    options.metadataPolicy = FileMetadataPolicy::PreserveExisting;
    options.expectedTargetState = atomicState(metadata, content);
    return options;
}

std::string canonicalRule(const ExclusionRule& rule) {
    std::string line =
        "auth " + enforcedControl(rule) + " " + rule.module;
    for (const auto& argument : rule.arguments) {
        line += " " + argument;
    }
    return line;
}

} // namespace

PamDisableRootSddmLoginPolicy::PamDisableRootSddmLoginPolicy(
    fic::platform::PamPlatformConfig platform,
    Writer writer)
    : platform_(std::move(platform)), writer_(std::move(writer)) {
    policyName = "disable_root_sddm_login";
    policyTypeValue = std::make_unique<FixedPolicyTypeValue>("ENABLE");
    if (!writer_) {
        writer_ = [](const std::string& path,
                     const std::string& content,
                     const AtomicWriteOptions& options,
                     std::string* error) {
            return AtomicFileWriter::write(path, content, options, error);
        };
    }
}

bool PamDisableRootSddmLoginPolicy::applyPam(const std::string&) {
    std::string error;
    const ExclusionRule* contract = rootSddmContract(platform_, error);
    if (contract == nullptr) {
        log("Cannot enforce SDDM root-login restriction: " + error,
            logLevel::ERROR);
        return false;
    }

    const std::filesystem::path target = *contract->source;
    std::string original;
    fic::core::TrustedFileMetadata originalMetadata;
    if (!readTarget(target, original, originalMetadata, error)) {
        log("Could not inspect SDDM PAM service: " + error, logLevel::ERROR);
        return false;
    }

    const Inspection inspection = inspectContent(original, *contract, error);
    if (inspection.state == RuleState::Conflict) {
        log("Refusing to modify SDDM PAM topology: " + error,
            logLevel::ERROR);
        return false;
    }
    if (inspection.state == RuleState::Compliant) {
        return true;
    }

    auto lines = splitLines(original);
    if (inspection.state == RuleState::Upgradeable) {
        if (inspection.ruleIndex >= lines.size()) {
            log("Refusing to modify SDDM PAM topology: invalid rule position",
                logLevel::ERROR);
            return false;
        }
        lines[inspection.ruleIndex] = canonicalRule(*contract);
    } else {
        if (inspection.includeIndex > lines.size()) {
            log("Refusing to modify SDDM PAM topology: invalid include position",
                logLevel::ERROR);
            return false;
        }
        lines.insert(lines.begin() + inspection.includeIndex,
                     canonicalRule(*contract));
    }
    const std::string candidate = joinLines(lines);

    AtomicWriteOptions options = writeOptions(originalMetadata, original);
    if (!writer_(target.string(), candidate, options, &error)) {
        log("Could not atomically enforce SDDM root-login restriction: " +
                error,
            logLevel::ERROR);
        return false;
    }

    std::string verified;
    fic::core::TrustedFileMetadata verifiedMetadata;
    std::string verifyError;
    const bool postcondition =
        readTarget(target, verified, verifiedMetadata, verifyError) &&
        inspectContent(verified, *contract, verifyError).state ==
            RuleState::Compliant;
    if (postcondition) {
        return true;
    }

    std::string rollbackError;
    bool rollbackOk = false;
    std::string current;
    fic::core::TrustedFileMetadata currentMetadata;
    if (readTarget(target, current, currentMetadata, rollbackError)) {
        AtomicWriteOptions rollbackOptions =
            writeOptions(currentMetadata, current);
        rollbackOk = writer_(target.string(), original, rollbackOptions,
                             &rollbackError);
        if (rollbackOk) {
            std::string restored;
            fic::core::TrustedFileMetadata restoredMetadata;
            rollbackOk = readTarget(
                target, restored, restoredMetadata, rollbackError) &&
                restored == original;
        }
    }

    std::string message =
        "SDDM root-login restriction postcondition failed: " +
        (verifyError.empty() ? "managed rule was not effective" : verifyError);
    if (!rollbackOk) {
        message += "; rollback failed: " +
            (rollbackError.empty() ? "unknown rollback error" : rollbackError);
    } else {
        message += "; original PAM configuration restored";
    }
    log(message, logLevel::ERROR);
    return false;
}
