#include "modules/identity_access/pam/PamMfaCompatibility.h"
#include "rollback/DaemonMutationJournal.h"
#include "rollback/MutationJournal.h"
#include "rollback/MutationRecord.h"
#include "rollback/ScopeTransition.h"
#include "modules/dac/sudo/SudoersDisabledWrapper.h"

#include <fic/core/fs/AtomicFileWriter.h>
#include <fic/core/integrity/ContentDigest.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace fic::rollback;

class TempFile {
public:
    TempFile() {
        std::string pattern = "/tmp/fic-mutation-journal-test-XXXXXX";
        char* created = ::mkdtemp(pattern.data());
        if (created == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        directory = created;
        path = directory / "mutations.json";
    }

    ~TempFile() {
        std::error_code ignored;
        std::filesystem::remove_all(directory, ignored);
    }

    std::string read() const {
        std::ifstream stream(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(stream),
                           std::istreambuf_iterator<char>());
    }

    void write(const std::string& content) const {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        if (!stream.is_open()) {
            throw std::runtime_error("could not write " + path.string());
        }
        stream << content;
        if (!stream.good()) {
            throw std::runtime_error("failed to write " + path.string());
        }
    }

    std::filesystem::path directory;
    std::filesystem::path path;
};

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

PolicyRef sysctlPolicy() {
    return PolicyRef{"SYSCTL", "Global", "kernel_test_policy"};
}

UndoAction sysctlUndo(const std::string& value = "10") {
    return UndoAction{MutationBackend::Sysctl,
                      UndoRemoveManagedSetting{"vm.swappiness", value}};
}

MutationRecord preparedRecord(const PolicyRef& policy) {
    MutationRecord record;
    record.policy = policy;
    record.resource = "vm.swappiness";
    record.undo = sysctlUndo();
    return record;
}

MutationRecord pamRecord() {
    MutationRecord record;
    record.policy = {"IDENTITY_ACCESS", "PAM", "enable_authentication_lockout"};
    record.resource = "capability/enable_authentication_lockout";
    record.undo = {MutationBackend::Pam, UndoDisablePamCapability{
        "enable_authentication_lockout", PamTopologyKind::PamAuthUpdate,
        {"fic-faillock-authfail", "fic-faillock-preauth-required"}}};
    std::get<UndoDisablePamCapability>(record.undo.payload).targetStrategy =
        "preauth_required";
    return record;
}

void testPamJournalContract() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    auto invalid = pamRecord();
    invalid.resource = "capability/enable_password_history";
    require(!journal.prepareMutation(invalid, id, error),
            "writer must reject resource/payload mismatch");
    invalid = pamRecord();
    std::get<UndoDisablePamCapability>(invalid.undo.payload).previousStrategy =
        "authsucc";
    require(!journal.prepareMutation(invalid, id, error),
            "writer must reject previous strategy without prior provenance");
    invalid = pamRecord();
    std::get<UndoDisablePamCapability>(invalid.undo.payload)
        .hadAppliedProvenance = true;
    require(!journal.prepareMutation(invalid, id, error),
            "writer must reject reused transition without previous strategy");
    invalid = pamRecord();
    std::get<UndoDisablePamCapability>(invalid.undo.payload).targetStrategy =
        "invalid_strategy";
    require(!journal.prepareMutation(invalid, id, error),
            "writer must reject invalid persisted transition target");
    invalid = pamRecord();
    std::get<UndoDisablePamCapability>(invalid.undo.payload)
        .activationIdentifiers = {"fic-ok", "bad\nidentifier"};
    require(!journal.prepareMutation(invalid, id, error),
            "writer must reject control characters");
    invalid = pamRecord();
    std::get<UndoDisablePamCapability>(invalid.undo.payload).topology =
        static_cast<PamTopologyKind>(999);
    require(!journal.prepareMutation(invalid, id, error),
            "writer must reject an invalid PAM topology enum");
    require(journal.prepareMutation(pamRecord(), id, error), error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    const auto* payload = std::get_if<UndoDisablePamCapability>(
        &reloaded.records().front().undo.payload);
    require(payload && payload->activationIdentifiers.size() == 2 &&
                payload->targetStrategy == "preauth_required",
            "PAM undo must round-trip");
    auto document = nlohmann::json::parse(file.read());
    require(document["records"][0]["undo"]["previous_strategy"].is_null() &&
                document["records"][0]["undo"]["target_strategy"] ==
                    "preauth_required",
            "PAM optional strategies must serialize as null or string");
    const auto original = document;
    const auto rejects = [&](const nlohmann::json& broken,
                             const std::string& label) {
        file.write(broken.dump());
        MutationJournal rejected(file.path);
        std::string loadError;
        require(!rejected.load(loadError), label + " must fail closed");
    };
    document["records"][0]["undo"]["capability"] = "future_policy";
    rejects(document, "unknown PAM capability");
    document = original;
    document["records"][0]["undo"]["topology"] = "future_topology";
    rejects(document, "unknown PAM topology");
    document = original;
    document["records"][0]["undo"].erase("had_applied_provenance");
    rejects(document, "missing PAM reused provenance marker");
    document = original;
    document["records"][0]["undo"]["target_strategy"] = "invalid_strategy";
    rejects(document, "invalid persisted transition target");
    document = original;
    document["records"][0]["undo"].erase("previous_strategy");
    rejects(document, "missing transition provenance field");
    document = original;
    document["records"][0]["undo"]["had_applied_provenance"] = true;
    rejects(document, "reused transition without previous strategy");
    document = original;
    document["records"][0]["resource"] = "capability/other";
    rejects(document, "PAM resource mismatch");
    document = original;
    document["records"][0]["backend"] = "sudo";
    rejects(document, "PAM top-level backend mismatch");
    document = original;
    document["records"][0]["undo"]["activation_identifiers"] =
        nlohmann::json::array({"fic-ok", "fic-ok"});
    rejects(document, "duplicate PAM identifiers");
    document = original;
    auto duplicate = document["records"][0];
    duplicate["id"] = 2;
    document["next_id"] = 3;
    document["records"].push_back(duplicate);
    rejects(document, "duplicate active PAM logical identity");
    file.write(original.dump());
    MutationJournal history(file.path);
    require(history.load(error), error);
    require(history.setStatus(id, MutationStatus::RolledBack, error), error);
    MutationId newId = 0;
    require(history.prepareMutation(pamRecord(), newId, error), error);
    require(newId != id, "resolved PAM history must allow one new active id");
    MutationJournal historyReloaded(file.path);
    require(historyReloaded.load(error), error);
    require(historyReloaded.records().size() == 2,
            "resolved history plus active PAM record must load");
}

// Structural comparison of in-memory records (MutationRecord has no
// operator==): enough to prove that a failed reload did not replace the
// previous in-memory state.
bool sameRecords(const std::vector<MutationRecord>& a,
                 const std::vector<MutationRecord>& b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t index = 0; index < a.size(); ++index) {
        if (a[index].id != b[index].id ||
            a[index].resource != b[index].resource ||
            a[index].status != b[index].status ||
            a[index].error != b[index].error ||
            a[index].createdAtEpoch != b[index].createdAtEpoch ||
            a[index].updatedAtEpoch != b[index].updatedAtEpoch) {
            return false;
        }
    }
    return true;
}

void testMissingFileIsEmptyJournal() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    require(journal.records().empty(), "missing journal must be empty");
    require(journal.loaded(), "bootstrap missing journal must be loaded");
    require(journal.health() == JournalHealth::Healthy,
            "bootstrap missing journal must be healthy");
    require(journal.usable(),
            "bootstrap missing journal must be operationally usable");
}

void testPrepareCommitAndReloadPersistence() {
    TempFile file;
    MutationId id = 0;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
                error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1, "record must survive reload");
    const MutationRecord& record = reloaded.records().front();
    require(record.id == id, "record id must be preserved");
    require(record.status == MutationStatus::Applied,
            "committed status must survive reload");
    require(record.policy == sysctlPolicy(), "policy must survive reload");
    require(record.isActive(), "applied record must be active");
}

void testPrepareIsIdempotentForSameTriple() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);

    MutationId firstId = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), firstId, error),
            error);
    MutationRecord repeated = preparedRecord(sysctlPolicy());
    repeated.undo = sysctlUndo("42");
    MutationId secondId = 0;
    require(journal.prepareMutation(std::move(repeated), secondId, error), error);
    require(firstId == secondId,
            "repeated prepare for the same (policy, backend, resource) triple "
            "must refresh the existing record instead of duplicating it");
    require(journal.records().size() == 1,
            "idempotent prepare must not duplicate records");
    const MutationRecord& record = journal.records().front();
    require(record.status == MutationStatus::Prepared,
            "refreshed record must be back in Prepared state");
    const auto* payload =
        std::get_if<UndoRemoveManagedSetting>(&record.undo.payload);
    require(payload != nullptr && payload->appliedValue == "42",
            "refreshed record must carry the new undo payload");
}

void testDiscardRemovesRecord() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.discard(id, error), error);
    require(journal.records().empty(), "discarded record must be removed");

    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().empty(),
            "discard must be persisted to disk");
}

// Makes every later persist() fail while keeping the previous journal file
// intact: the parent directory becomes read-only, so the atomic writer
// cannot create its temp file next to the target.
void breakPersist(const TempFile& file) {
    std::error_code ec;
    std::filesystem::permissions(
        file.directory,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec,
        ec);
    require(!ec, "breakPersist: could not restrict the journal directory");
}

void restorePersist(const TempFile& file) {
    std::error_code ec;
    std::filesystem::permissions(file.directory,
                                 std::filesystem::perms::owner_all, ec);
    require(!ec, "restorePersist: could not restore the journal directory");
}

void testSetStatusPersistFailureRestoresRecord() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);

    breakPersist(file);
    require(!journal.setStatus(id, MutationStatus::RolledBack, error),
            "persist failure must be reported to the caller");
    require(!error.empty(), "persist failure must produce an error message");

    // Strong in-memory consistency: the record is still logically Applied,
    // so a repeated operation still sees the original active mutation.
    require(journal.records().size() == 1,
            "failed persist must not add or remove records");
    require(journal.records().front().status == MutationStatus::Applied,
            "failed persist must not change the in-memory status");
    require(journal.activeRecords(sysctlPolicy()).size() == 1,
            "repeated operation after failed persist must still see the "
            "original active mutation");

    restorePersist(file);
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1 &&
                reloaded.records().front().status == MutationStatus::Applied,
            "disk state must stay unchanged after failed persist");
}

void testPrepareExistingPersistFailureRestoresRecord() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);

    breakPersist(file);
    MutationRecord updated = preparedRecord(sysctlPolicy());
    updated.undo = sysctlUndo("77");
    MutationId refreshedId = 0;
    require(!journal.prepareMutation(std::move(updated), refreshedId, error),
            "refreshing an existing record must fail when persist fails");
    require(refreshedId == id, "refresh must report the existing record id");

    require(journal.records().size() == 1,
            "failed refresh must not add or remove records");
    const MutationRecord& record = journal.records().front();
    require(record.status == MutationStatus::Applied,
            "failed refresh must restore the previous status");
    const auto* payload =
        std::get_if<UndoRemoveManagedSetting>(&record.undo.payload);
    require(payload != nullptr && payload->appliedValue == "10",
            "failed refresh must restore the previous undo payload");
    require(journal.activeRecords(sysctlPolicy()).size() == 1,
            "repeated operation after failed refresh must still see the "
            "original active mutation");

    restorePersist(file);
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1 &&
                reloaded.records().front().status == MutationStatus::Applied,
            "disk state must stay unchanged after failed refresh");
}
void testActiveRecordsFiltering() {

    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);

    const PolicyRef other{"FIREWALL", "HostFiltering", "block_rdp"};
    MutationId sysctlId = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), sysctlId, error),
            error);
    MutationRecord firewallRecord;
    firewallRecord.policy = other;
    firewallRecord.resource = "block_rdp";
    firewallRecord.undo = UndoAction{MutationBackend::Firewall,
                                     UndoRemoveFirewallPolicy{"fic_block_rdp"}};
    MutationId firewallId = 0;
    require(journal.prepareMutation(std::move(firewallRecord), firewallId, error),
            error);
    require(journal.setStatus(sysctlId, MutationStatus::RolledBack, error), error);

    const std::vector<MutationRecord> active = journal.activeRecords(sysctlPolicy());
    require(active.empty(),
            "rolled back records must not be returned as active");
    const std::vector<MutationRecord> firewallActive = journal.activeRecords(other);
    require(firewallActive.size() == 1 && firewallActive.front().id == firewallId,
            "active records of other policies must be returned");
}

void testDiscardPersistFailureRestoresStateAndOrder() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId firstId = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), firstId, error),
            error);
    MutationRecord second = preparedRecord(sysctlPolicy());
    second.policy = PolicyRef{"SYSCTL", "Global", "other_policy"};
    second.resource = "kernel.kptr_restrict";
    second.undo = UndoAction{MutationBackend::Sysctl,
                             UndoRemoveManagedSetting{"kernel.kptr_restrict", "2"}};
    MutationId secondId = 0;
    require(journal.prepareMutation(std::move(second), secondId, error), error);

    breakPersist(file);
    require(!journal.discard(firstId, error),
            "discard must fail when persist fails");

    // Exact logical restoration including the original record ordering.
    require(journal.records().size() == 2,
            "failed discard must keep both records");
    require(journal.records()[0].id == firstId &&
                journal.records()[1].id == secondId,
            "failed discard must restore the record at its original position");
    require(journal.activeRecords(sysctlPolicy()).size() == 1,
            "repeated operation after failed discard must still see the "
            "original active mutation");

    restorePersist(file);
    MutationId thirdId = 0;
    MutationRecord third = preparedRecord(sysctlPolicy());
    third.policy = PolicyRef{"SYSCTL", "Global", "third_policy"};
    third.resource = "kernel.randomize_va_space";
    third.undo = UndoAction{MutationBackend::Sysctl,
                            UndoRemoveManagedSetting{"kernel.randomize_va_space", "2"}};
    require(journal.prepareMutation(std::move(third), thirdId, error), error);
    require(thirdId == secondId + 1,
            "failed operations must not consume mutation ids");

    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 3 &&
                reloaded.records()[0].id == firstId &&
                reloaded.records()[1].id == secondId &&
                reloaded.records()[2].id == thirdId,
            "restored state must persist identically");
}

void testPreparedRecordRemainsActiveAfterFailedCommit() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);

    // Backend invariant: the system mutation succeeded, but the
    // Prepared -> Applied commit failed. The Prepared provenance must stay
    // active so a later disable can still resolve the state safely.
    breakPersist(file);
    require(!journal.setStatus(id, MutationStatus::Applied, error),
            "commit failure must be reported");
    require(journal.activeRecords(sysctlPolicy()).size() == 1 &&
                journal.records().front().status == MutationStatus::Prepared,
            "failed commit must leave the Prepared provenance active");
}

void testUnreadableJournalFailsClosed() {
    TempFile file;
    // An existing path that cannot be read as a journal (here: a directory
    // occupying the journal path) must fail closed, not be silently treated
    // as an absent journal.
    std::error_code ec;
    std::filesystem::create_directory(file.path, ec);
    require(!ec, "could not occupy the journal path with a directory");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error), "unreadable existing journal must fail closed");
    require(!error.empty(), "unreadable journal must produce an error message");
}

void testZeroByteJournalFailsClosed() {
    TempFile file;
    file.write("");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error), "existing zero-byte journal must fail closed");
    require(!error.empty(), "zero-byte journal must produce an error message");
}

void testMalformedFileFailsClosed() {
    TempFile file;
    file.write("this is not json at all");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error), "malformed journal must fail closed");
    require(!error.empty(), "malformed journal must produce an error message");
    // Fresh-object failure contract: loaded stays false, but the journal is
    // poisoned (Indeterminate) so that a later disappearance of the broken
    // file cannot silently bootstrap an empty Healthy journal.
    require(!journal.loaded(), "a failed fresh load must stay unloaded");
    require(journal.health() == JournalHealth::Indeterminate,
            "a failed fresh load must poison the journal");
    require(!journal.usable(), "a failed fresh load must not be usable");
}

void testUnknownSchemaVersionFailsClosed() {
    TempFile file;
    file.write(R"({"schema_version": 999, "next_id": 1, "records": []})");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "unknown schema_version must be rejected (fail closed)");
}

void testBrokenDocumentStructureFailsClosed() {
    TempFile file;
    file.write(R"({"schema_version": 2, "records": []})");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "journal without next_id must be rejected (fail closed)");
}

void testUnknownEnumValueFailsClosed() {
    TempFile file;
    file.write(
        R"({"schema_version": 2, "next_id": 2, "records": [{"id": 1, )"
        R"("policy": {"module": "SYSCTL", "submodule": "Global", )"
        R"("policy": "p"}, "resource": "vm.swappiness", )"
        R"("undo": {"action": "remove_managed_setting", "backend": "sysctl", )"
        R"("key": "vm.swappiness", "applied_value": "10"}, )"
        R"("status": "bogus_status", "created_at_epoch": 1, )"
        R"("updated_at_epoch": 1, "error": ""}]})");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "unknown status enum must be rejected (fail closed)");
}

void testDuplicateIdFailsClosed() {
    TempFile file;
    const std::string recordJson =
        R"({"id": 1, "policy": {"module": "SYSCTL", "submodule": "Global", )"
        R"("policy": "p"}, "resource": "vm.swappiness", )"
        R"("undo": {"action": "remove_managed_setting", "backend": "sysctl", )"
        R"("key": "vm.swappiness", "applied_value": "10"}, "status": "applied", )"
        R"("created_at_epoch": 1, "updated_at_epoch": 1, "error": ""})";
    file.write(R"({"schema_version": 2, "next_id": 2, "records": [)" +
               recordJson + "," + recordJson + R"(]})");
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error), "duplicate ids must be rejected (fail closed)");
}

void testStatusAndBackendStringRoundTrip() {
    for (const MutationStatus status : {MutationStatus::Prepared,
                                        MutationStatus::Applied,
                                        MutationStatus::RolledBack,
                                        MutationStatus::RollbackFailed,
                                        MutationStatus::Detached}) {
        MutationStatus parsed = MutationStatus::Detached;
        require(mutationStatusFromString(mutationStatusToString(status), parsed),
                "status must round trip");
        require(parsed == status, "status round trip must preserve value");
    }
    for (const MutationBackend backend : {MutationBackend::Sysctl,
                                          MutationBackend::Sudo,
                                          MutationBackend::Firewall,
                                          MutationBackend::UserCreation}) {
        MutationBackend parsed = MutationBackend::Sysctl;
        require(mutationBackendFromString(mutationBackendToString(backend), parsed),
                "backend must round trip");
        require(parsed == backend, "backend round trip must preserve value");
    }
}

void testUserCreationUndoRoundTrip() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationRecord previous;
    previous.policy = {"IDENTITY_ACCESS", "USER_CREATION",
                       "user_default_supplementary_groups"};
    previous.resource = "/etc/default/useradd";
    previous.undo = {MutationBackend::UserCreation,
        UndoRemoveUserCreationManagedPolicy{
            "user_default_supplementary_groups",
            UserCreationConfigKind::UseraddDefaults,
            "/etc/default/useradd", {{"GROUPS", "GROUPS=audio,video"}}, {}}};
    MutationId id = 0;
    require(journal.prepareMutation(previous, id, error), error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    MutationRecord record = previous;
    record.undo = {MutationBackend::UserCreation,
        UndoRemoveUserCreationManagedPolicy{
            "user_default_supplementary_groups",
            UserCreationConfigKind::UseraddDefaults,
            "/etc/default/useradd", {{"GROUPS", "GROUPS="}},
            {{"GROUPS", "GROUPS=audio,video"}}}};
    require(journal.prepareMutation(record, id, error), error);
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    const auto* payload = std::get_if<UndoRemoveUserCreationManagedPolicy>(
        &reloaded.records().front().undo.payload);
    require(payload != nullptr && payload->appliedAssignments.size() == 1 &&
                payload->appliedAssignments.front().appliedLine == "GROUPS=" &&
                payload->previousAppliedAssignments.front().appliedLine ==
                    "GROUPS=audio,video",
            "USER_CREATION ownership payload did not round-trip");
}

MutationRecord userCreationRecord(
    const std::string& target,
    const std::optional<std::string>& previous = std::nullopt) {
    MutationRecord record;
    record.policy = {"IDENTITY_ACCESS", "USER_CREATION",
                     "user_home_base_directory"};
    record.resource = "/etc/default/useradd";
    UndoRemoveUserCreationManagedPolicy undo{
        record.policy.policyName, UserCreationConfigKind::UseraddDefaults,
        record.resource, {{"HOME", "HOME=" + target}}, {}};
    if (previous.has_value())
        undo.previousAppliedAssignments.push_back(
            {"HOME", "HOME=" + *previous});
    record.undo = {MutationBackend::UserCreation, std::move(undo)};
    return record;
}

void testUserCreationTransitionGuards() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;

    require(!journal.prepareMutation(
                userCreationRecord("/target", "/invented"), id, error),
            "fresh USER_CREATION record claimed previous provenance");
    require(journal.prepareMutation(userCreationRecord("/a"), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);

    require(!journal.prepareMutation(
                userCreationRecord("/b", "/wrong"), id, error),
            "refresh lost the currently owned Applied side");
    require(journal.prepareMutation(
                userCreationRecord("/b", "/a"), id, error), error);
    require(journal.prepareMutation(
                userCreationRecord("/b", "/a"), id, error),
            "exact idempotent Prepared re-prepare was rejected");
    require(!journal.prepareMutation(
                userCreationRecord("/c", "/b"), id, error),
            "unresolved Prepared transition was replaced");

    require(journal.normalizeUserCreationPreparedToProvenState(
                id, {{"HOME", "HOME=/a"}}, error), error);
    const auto* normalized = std::get_if<
        UndoRemoveUserCreationManagedPolicy>(
        &journal.records().front().undo.payload);
    require(normalized != nullptr &&
                normalized->appliedAssignments ==
                    std::vector<UserCreationManagedAssignment>{
                        {"HOME", "HOME=/a"}} &&
                normalized->previousAppliedAssignments.empty(),
            "Prepared previous-side normalization is not unambiguous");
    require(journal.setStatus(id, MutationStatus::RollbackFailed, error),
            error);
    require(!journal.prepareMutation(
                userCreationRecord("/b", "/a"), id, error),
            "ordinary apply refreshed RollbackFailed USER_CREATION provenance");
}

void testDaemonJournalOverrideAndHelpers() {
    TempFile file;
    DaemonMutationJournal::instance().setOverridePath(file.path);

    const PolicyRef policy = sysctlPolicy();
    MutationId id = 0;
    std::string error;
    require(recordPreparedMutation(policy, "vm.swappiness", sysctlUndo(), id, error),
            error);

    // Idempotency through the helper layer as well.
    MutationId repeatedId = 0;
    require(recordPreparedMutation(policy, "vm.swappiness", sysctlUndo(),
                                   repeatedId, error),
            error);
    require(id == repeatedId, "helper prepare must be idempotent per triple");

    require(commitMutation(id, error), error);

    // Reopen the override: the applied record must be refreshed, not duplicated.
    DaemonMutationJournal::instance().resetOverride();
    DaemonMutationJournal::instance().setOverridePath(file.path);
    MutationId probe = 0;
    require(recordPreparedMutation(policy, "vm.swappiness", sysctlUndo("77"),
                                   probe, error),
            error);
    require(probe == id,
            "applied record for the same triple must be refreshed, not duplicated");

    std::string discardError;
    require(discardMutation(probe, discardError), discardError);

    DaemonMutationJournal::instance().resetOverride();
}

void testDaemonJournalFailsClosedOnBrokenFile() {
    TempFile file;
    file.write("{ broken json");
    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string error;
    MutationId id = 0;
    require(!recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                    sysctlUndo(), id, error),
            "recording against a broken journal must fail closed");
    require(!error.empty(), "broken journal must produce an error message");
    DaemonMutationJournal::instance().resetOverride();
}

// ------------------------------------------------------------------ ssh -----

UndoAction sshUndo() {
    UndoRemoveSshManagedPolicy undo;
    undo.policyName = "ssh_port";
    undo.directive = "Port";
    undo.appliedValue = "2222";
    undo.disabledMutationIds = {"fic-ssh-disable-000001"};
    return UndoAction{MutationBackend::Ssh, std::move(undo)};
}

MutationRecord preparedSshRecord() {
    MutationRecord record;
    record.policy = PolicyRef{"NET", "SshEdit", "ssh_port"};
    record.resource = "ssh:/etc/ssh/sshd_config:Port";
    record.undo = sshUndo();
    return record;
}

void testSshUndoPayloadRoundTrip() {
    TempFile file;
    MutationId id = 0;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        require(journal.prepareMutation(preparedSshRecord(), id, error), error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1,
            "ssh record must survive reload");
    const MutationRecord& record = reloaded.records().front();
    require(record.undo.backend == MutationBackend::Ssh,
            "ssh backend must survive reload");
    const auto* undo =
        std::get_if<UndoRemoveSshManagedPolicy>(&record.undo.payload);
    require(undo != nullptr, "ssh undo payload must survive reload");
    require(undo->policyName == "ssh_port" && undo->directive == "Port" &&
                undo->appliedValue == "2222",
            "ssh policy, directive and applied value must survive reload");
    require(undo->disabledMutationIds.size() == 1 &&
                undo->disabledMutationIds[0] == "fic-ssh-disable-000001",
            "the disabled mutation ids must survive reload");
}

void requireBrokenSshJournalFailsClosed(const std::string& content,
                                        const std::string& description) {
    TempFile file;
    file.write(content);
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "malformed ssh journal must fail closed: " + description);
    require(!error.empty(), "ssh journal failure must report an error");
}

std::string sshJournalHead() {
    return "{\"schema_version\":2,\"next_id\":2,\"records\":[{\"id\":1,"
           "\"policy\":{\"module\":\"NET\",\"submodule\":\"SshEdit\","
           "\"policy\":\"ssh_port\"},\"resource\":\"ssh:/etc/ssh/sshd_config:Port\","
           "\"backend\":\"ssh\",\"status\":\"applied\",\"created_at_epoch\":1,"
           "\"updated_at_epoch\":1,\"error\":\"\",\"undo\":{";
}

void testSshUndoMalformedPayloadsFailClosed() {
    const std::string head = sshJournalHead();
    const std::string tail = "}}]}";

    requireBrokenSshJournalFailsClosed(
        head + "\"action\":\"remove_ssh_managed_policy\",\"backend\":\"ssh\"}" +
            tail,
        "missing payload fields");
    // The abandoned reverse-mutation format (restore_ssh_directive) is not
    // migrated: such records must fail closed as unknown actions.
    requireBrokenSshJournalFailsClosed(
        head + "\"action\":\"restore_ssh_directive\",\"backend\":\"ssh\","
               "\"parameter\":\"Port\",\"applied_value\":\"2222\","
               "\"occurrences\":[]}" + tail,
        "legacy payload format");
    requireBrokenSshJournalFailsClosed(
        head + "\"action\":\"remove_ssh_managed_policy\",\"backend\":\"ssh\","
               "\"policy\":\"ssh_port\",\"directive\":\"Port\","
               "\"applied_value\":\"2222\",\"disabled_mutation_ids\":\"x\"}" +
            tail,
        "disabled mutation ids must be an array");
    requireBrokenSshJournalFailsClosed(
        head + "\"action\":\"remove_ssh_managed_policy\",\"backend\":\"ssh\","
               "\"policy\":\"ssh_port\",\"directive\":\"Port\","
               "\"applied_value\":\"2222\",\"disabled_mutation_ids\":[\"\"]}" +
            tail,
        "disabled mutation ids must be non-empty strings");
    requireBrokenSshJournalFailsClosed(
        head + "\"action\":\"remove_managed_setting\",\"backend\":\"ssh\","
               "\"key\":\"Port\",\"applied_value\":\"2222\"}" + tail,
        "inconsistent action and backend");
    requireBrokenSshJournalFailsClosed(
        head + "\"action\":\"remove_ssh_managed_policy\",\"backend\":\"sudo\","
               "\"policy\":\"ssh_port\",\"directive\":\"Port\","
               "\"applied_value\":\"2222\"}" + tail,
        "inconsistent backend");
}

void testGrubUndoPayloadRoundTrip() {
    TempFile file;
    MutationId id = 0;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        MutationRecord record;
        record.policy = PolicyRef{"OSS", "Grub", "grub_test_policy"};
        record.resource = "GRUB_TIMEOUT";
        record.undo = UndoAction{
            MutationBackend::Grub,
            UndoRemoveGrubManagedSetting{"GRUB_TIMEOUT", "expected"}};
        require(journal.prepareMutation(record, id, error), error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1,
            "grub record must survive reload");
    const MutationRecord& record = reloaded.records().front();
    require(record.undo.backend == MutationBackend::Grub,
            "grub backend must survive reload");
    const auto* undo =
        std::get_if<UndoRemoveGrubManagedSetting>(&record.undo.payload);
    require(undo != nullptr, "grub undo payload must survive reload");
    require(undo->key == "GRUB_TIMEOUT" && undo->appliedValue == "expected",
            "grub key and applied value must survive reload");
}

// An empty applied value is a legitimate durable state (an applied policy
// value of "" e.g. produces grub_cmdline_linux="") and must round-trip:
// persist -> reload. The loader must not treat it as malformed.
void testGrubEmptyAppliedValueRoundTrip() {
    TempFile file;
    MutationId id = 0;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        MutationRecord record;
        record.policy = PolicyRef{"OSS", "Grub", "grub_test_policy"};
        record.resource = "GRUB_CMDLINE_LINUX";
        record.undo = UndoAction{
            MutationBackend::Grub,
            UndoRemoveGrubManagedSetting{"GRUB_CMDLINE_LINUX", ""}};
        require(journal.prepareMutation(record, id, error), error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1,
            "grub record with empty applied value must survive reload");
    const MutationRecord& record = reloaded.records().front();
    require(record.status == MutationStatus::Applied,
            "reloaded record must keep the Applied status");
    require(record.resource == "GRUB_CMDLINE_LINUX",
            "reloaded resource must survive reload");
    const auto* undo =
        std::get_if<UndoRemoveGrubManagedSetting>(&record.undo.payload);
    require(undo != nullptr, "grub undo payload must survive reload");
    require(undo->key == "GRUB_CMDLINE_LINUX" && undo->appliedValue.empty(),
            "grub key with EMPTY applied value must survive reload");
}

void requireBrokenGrubJournalFailsClosed(const std::string& content,
                                         const std::string& description) {
    TempFile file;
    file.write(content);
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "malformed grub journal must fail closed: " + description);
    require(!error.empty(), "grub journal failure must report an error");
}

std::string grubJournalHead() {
    return "{\"schema_version\":2,\"next_id\":2,\"records\":[{\"id\":1,"
           "\"policy\":{\"module\":\"OSS\",\"submodule\":\"Grub\","
           "\"policy\":\"grub_test_policy\"},\"resource\":\"GRUB_TIMEOUT\","
           "\"backend\":\"grub\",\"status\":\"applied\",\"created_at_epoch\":1,"
           "\"updated_at_epoch\":1,\"error\":\"\",\"undo\":{";
}

void testGrubUndoMalformedPayloadsFailClosed() {
    const std::string head = grubJournalHead();
    const std::string tail = "}}]}";

    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"grub\"}" +
            tail,
        "missing payload fields");
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"grub\","
               "\"key\":\"GRUB_TEST_VALUE\",\"applied_value\":\"expected\"}" +
            tail,
        "unknown managed key");
    // STRUCTURAL parsing: applied_value must be PRESENT (missing field is
    // malformed provenance, NOT equivalent to an empty value) ...
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"grub\","
               "\"key\":\"GRUB_TIMEOUT\"}" +
            tail,
        "missing applied value");
    // ... and must be a JSON STRING (a non-string must fail closed with a
    // diagnostic, never as an uncaught JSON type error).
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"grub\","
               "\"key\":\"GRUB_TIMEOUT\",\"applied_value\":5}" +
            tail,
        "non-string applied value");
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"grub\","
               "\"key\":\"GRUB_TIMEOUT\",\"applied_value\":null}" +
            tail,
        "null applied value");
    // NOTE: an empty applied value is VALID (grub_cmdline_linux="" is a
    // legitimate applied state) and is covered by the round-trip test.
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"grub\","
               "\"key\":\"GRUB_TIMEOUT\",\"applied_value\":\"ex\\npected\"}" +
            tail,
        "applied value with newline");
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_managed_setting\",\"backend\":\"grub\","
               "\"key\":\"GRUB_TIMEOUT\",\"applied_value\":\"expected\"}" + tail,
        "inconsistent action and backend");
    requireBrokenGrubJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\",\"backend\":\"sudo\","
               "\"key\":\"GRUB_TIMEOUT\",\"applied_value\":\"expected\"}" + tail,
        "inconsistent backend");
}

// Journal record/document builders for cross-field consistency tests.
std::string grubJournalRecord(std::uint64_t id, const std::string& resource,
                              const std::string& key,
                              const std::string& appliedValue,
                              const std::string& status) {
    return "{\"id\":" + std::to_string(id) +
           ",\"policy\":{\"module\":\"OSS\",\"submodule\":\"Grub\","
           "\"policy\":\"grub_test_policy\"},\"resource\":\"" + resource +
           "\",\"backend\":\"grub\",\"status\":\"" + status +
           "\",\"created_at_epoch\":1,\"updated_at_epoch\":1,\"error\":\"\","
           "\"undo\":{\"action\":\"remove_grub_managed_setting\","
           "\"backend\":\"grub\",\"key\":\"" + key +
           "\",\"applied_value\":\"" + appliedValue + "\"}}";
}

std::string grubJournalDocument(const std::vector<std::string>& records,
                                std::uint64_t nextId) {
    std::string result = "{\"schema_version\":2,\"next_id\":" +
        std::to_string(nextId) + ",\"records\":[";
    for (std::size_t index = 0; index < records.size(); ++index) {
        if (index != 0) {
            result += ",";
        }
        result += records[index];
    }
    result += "]}";
    return result;
}

// Cross-field consistency: for GRUB the logical mutation identity carries
// the managed key, so record.resource MUST equal the undo payload key. A
// disagreement is malformed provenance and must fail closed at LOAD — it
// must never survive to apply-time repair reuse (T1/T2).
void testGrubResourcePayloadMismatchFailsClosed() {
    // T1: identity says GRUB_TIMEOUT, payload claims GRUB_DISABLE_RECOVERY.
    requireBrokenGrubJournalFailsClosed(
        grubJournalDocument(
            {grubJournalRecord(1, "GRUB_TIMEOUT", "GRUB_DISABLE_RECOVERY",
                               "true", "applied")},
            2),
        "resource GRUB_TIMEOUT with undo key GRUB_DISABLE_RECOVERY");
    // T2: the reverse mismatch.
    requireBrokenGrubJournalFailsClosed(
        grubJournalDocument(
            {grubJournalRecord(1, "GRUB_DISABLE_RECOVERY", "GRUB_TIMEOUT",
                               "0", "applied")},
            2),
        "resource GRUB_DISABLE_RECOVERY with undo key GRUB_TIMEOUT");
}

// Structural distinction regression: a PRESENT empty applied_value is a
// valid durable state and must LOAD, while a MISSING or non-string
// applied_value is malformed provenance and must fail closed.
void testGrubEmptyAppliedValueLoadsDirectly() {
    // applied_value: "" (present, empty) -> load succeeds.
    TempFile file;
    file.write(grubJournalDocument(
        {grubJournalRecord(1, "GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX", "",
                           "applied")},
        2));
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    require(journal.records().size() == 1,
            "journal with EMPTY applied_value must load");
    const auto* undo = std::get_if<UndoRemoveGrubManagedSetting>(
        &journal.records().front().undo.payload);
    require(undo != nullptr && undo->appliedValue.empty(),
            "loaded payload must keep the EMPTY applied value");
}

// Duplicate ACTIVE logical records: at most one active record may exist
// for one (policy, backend, resource). Two simultaneously active records
// are ambiguous provenance — load must fail closed.
void testDuplicateActiveLogicalIdentityFailsClosed() {
    requireBrokenGrubJournalFailsClosed(
        grubJournalDocument(
            {grubJournalRecord(10, "GRUB_TIMEOUT", "GRUB_TIMEOUT", "0",
                               "applied"),
             grubJournalRecord(11, "GRUB_TIMEOUT", "GRUB_TIMEOUT", "0",
                               "prepared")},
            12),
        "two simultaneously active records for one logical identity");
}

// Positive counterpart: historical RESOLVED records (RolledBack) never
// conflict with an active record of the same logical identity — mutation
// history must be preserved on load.
void testResolvedHistoryWithActiveRecordLoads() {
    TempFile file;
    file.write(grubJournalDocument(
        {grubJournalRecord(10, "GRUB_TIMEOUT", "GRUB_TIMEOUT", "expected",
                           "rolled_back"),
         grubJournalRecord(11, "GRUB_TIMEOUT", "GRUB_TIMEOUT", "0",
                           "applied")},
        12));
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    require(journal.records().size() == 2,
            "mutation history must be preserved on load");
    require(journal.records()[0].status == MutationStatus::RolledBack &&
                journal.records()[1].status == MutationStatus::Applied,
            "the active record must remain resolvable after load");
}

void testDesktopArtifactJournalContract() {
    TempFile file;
    MutationJournal journal(file.path); std::string error;
    require(journal.initializeOrLoad(error), error);
    MutationRecord record;
    record.policy = {"OSS", "DesktopEnvironment", "screenlock_timeout"};
    record.resource = "GNOME/artifact/source-directory";
    record.undo = {MutationBackend::Desktop, UndoOwnDesktopArtifact{"source-directory"}};
    MutationId id = 0;
    auto bad = record; bad.resource = "../../etc";
    require(!journal.prepareMutation(bad, id, error), "artifact path traversal accepted");
    bad = record; bad.undo.backend = MutationBackend::Sysctl;
    require(!journal.prepareMutation(bad, id, error), "artifact payload/backend mismatch accepted");
    bad = record; std::get<UndoOwnDesktopArtifact>(bad.undo.payload).kind = "future-directory";
    require(!journal.prepareMutation(bad, id, error), "unknown artifact creation contract accepted");
    bad = record; std::get<UndoOwnDesktopArtifact>(bad.undo.payload).hadApplied = true;
    require(!journal.prepareMutation(bad, id, error), "fresh artifact invented prior creation ownership");
    require(journal.prepareMutation(record, id, error), error);
    auto& artifact = std::get<UndoOwnDesktopArtifact>(record.undo.payload);
    artifact.device = 123; artifact.inode = 456;
    require(journal.prepareMutation(record, id, error), error);
    artifact.hadApplied = true;
    require(journal.prepareMutation(record, id, error) && journal.setStatus(id, MutationStatus::Applied, error), error);
    bad = record; std::get<UndoOwnDesktopArtifact>(bad.undo.payload).inode = 999;
    require(!journal.prepareMutation(bad, id, error), "Applied directory creation proof adopted another inode");
    bad = record; std::get<UndoOwnDesktopArtifact>(bad.undo.payload).hadApplied = false;
    require(!journal.prepareMutation(bad, id, error), "artifact refresh erased prior ownership");
    artifact.phase = "release";
    require(journal.prepareMutation(record, id, error), error);
    require(!journal.setStatus(id, MutationStatus::Applied, error), "release artifact became Applied");
    bad = record; std::get<UndoOwnDesktopArtifact>(bad.undo.payload).phase = "ensure";
    require(!journal.prepareMutation(bad, id, error), "pending artifact release was reconstructed");
    MutationJournal restarted(file.path); require(restarted.initializeOrLoad(error), error);
    const auto& restored = std::get<UndoOwnDesktopArtifact>(restarted.records().front().undo.payload);
    require(restored.phase == "release" && restored.hadApplied && restored.inode == 456 && restored.device == 123,
            "artifact identity/lifecycle lost on restart");
    auto doc = nlohmann::json::parse(file.read());
    doc["records"][0]["undo"]["kind"] = "untrusted-directory";
    file.write(doc.dump());
    MutationJournal corrupt(file.path); require(!corrupt.initializeOrLoad(error), "unknown artifact trusted on load");
}

void testScopeCheckpointLifecycle() {
    TempFile temp;
    MutationJournal journal(temp.path);
    std::string error;
    require(journal.initializeOrLoad(error), error);
    ScopeTransition transaction(journal);
    int writes = 0;
    std::vector<std::string> physical;
    const ScopeTransition::Operation ok = [](std::string&) { return true; };
    const auto ensure = [&](std::string&) { ++writes; physical = {"GNOME", "KDE"}; return true; };
    const auto release = [&](std::string&) { physical = {"KDE"}; return true; };
    const auto blocked = [](std::string& e) { e = "ownership conflict"; return false; };
    require(transaction.reconcile({"GNOME", "KDE"}, ok, ensure, ok, ok, error), error);
    require(transaction.requireCommitted({"GNOME", "KDE"}, error), error);
    require(!transaction.requireCommitted({"KDE"}, error), "new intent accepted as committed");
    require(!transaction.reconcile({"KDE"}, blocked, ensure, ok, ok, error), "preflight accepted");
    require(writes == 1 && physical.size() == 2, "preflight physically mutated");
    MutationJournal restarted(temp.path);
    require(restarted.initializeOrLoad(error), error);
    ScopeTransition recovered(restarted);
    ScopeTransitionState state;
    require(recovered.state(state, error) && state.committed.size() == 2 &&
            state.target == std::vector<std::string>{"KDE"} && state.phase == "failed",
            "restart lost configured/committed distinction");
    require(!recovered.reconcile({"KDE"}, ok, ok, release, blocked, error), "verify failure accepted");
    require(recovered.state(state, error) && state.phase == "partial" && state.committed.size() == 2,
            "partial transition lost previous checkpoint");
    require(physical == std::vector<std::string>{"KDE"}, "released ownership reconstructed");
    require(recovered.reconcile({"KDE"}, ok, ok, release, ok, error), error);
    require(recovered.requireCommitted({"KDE"}, error), error);
    require(!recovered.reconcile({}, ok, ensure, release, ok, error), "empty scope committed");
    require(writes == 1, "UNCONFIGURED scope physically mutated");
    require(recovered.state(state, error) && state.committed == physical && state.target.empty(),
            "empty scope erased committed checkpoint");
}

void testScopeCrashAndMalformedProvenance() {
    TempFile temp;
    std::string error;
    MutationJournal journal(temp.path);
    require(journal.initializeOrLoad(error), error);
    ScopeTransition transition(journal);
    const ScopeTransition::Operation ok = [](std::string&) { return true; };
    bool released = false;
    const auto crash = [&](std::string&) -> bool {
        released = true; throw std::runtime_error("crash after release");
    };
    try { transition.reconcile({"KDE"}, ok, ok, crash, ok, error); }
    catch (const std::runtime_error&) {}
    require(released, "crash did not reach physical release");
    MutationJournal afterCrash(temp.path);
    require(afterCrash.initializeOrLoad(error), error);
    ScopeTransition recovery(afterCrash);
    require(!recovery.requireCommitted({"KDE"}, error), "Prepared accepted as Applied");
    require(recovery.reconcile({"KDE"}, ok, ok, ok, ok, error), error);
    require(recovery.requireCommitted({"KDE"}, error), error);
    MutationRecord record;
    record.policy = {"OSS", "DesktopEnvironment", "controlled_desktop_environments"};
    record.resource = "../../etc/fstab";
    record.undo = {MutationBackend::Scope, ScopeTransitionCheckpoint{{}, {"KDE"}, "pending"}};
    MutationId id;
    require(!afterCrash.prepareMutation(record, id, error), "untrusted checkpoint resource accepted");
    record.resource = "scope/de";
    record.undo.backend = MutationBackend::Sysctl;
    require(!afterCrash.prepareMutation(record, id, error),
            "scope payload accepted under unrelated backend");
    record.undo.backend = MutationBackend::Scope;
    require(afterCrash.prepareMutation(record, id, error), error);
    require(!afterCrash.setStatus(id, MutationStatus::Applied, error),
            "pending checkpoint promoted to Applied without verified commit");
    require(afterCrash.records().front().id == id &&
            afterCrash.records().front().status == MutationStatus::Prepared,
            "rejected status update changed checkpoint in memory");
    auto invalidStatus = nlohmann::json::parse(temp.read());
    invalidStatus["records"][0]["status"] = "applied";
    const std::string validDocument = temp.read();
    temp.write(invalidStatus.dump());
    MutationJournal invalidCheckpoint(temp.path);
    require(!invalidCheckpoint.initializeOrLoad(error),
            "pending checkpoint with Applied status trusted on reload");
    temp.write(validDocument);
    std::get<ScopeTransitionCheckpoint>(record.undo.payload).targetScope = {"KDE", "KDE"};
    require(!afterCrash.prepareMutation(record, id, error), "duplicate scope accepted");
    auto corrupt = nlohmann::json::parse(temp.read());
    corrupt["records"][0]["resource"] = "foreign";
    temp.write(corrupt.dump());
    MutationJournal broken(temp.path);
    require(!broken.initializeOrLoad(error), "corrupt checkpoint trusted on reload");
}

void testScopePrepareFailurePhase() {
    TempFile temp; MutationJournal journal(temp.path); std::string error;
    require(journal.initializeOrLoad(error),error);
    ScopeTransition transition(journal);ScopeTransition::FailurePhase phase;
    const ScopeTransition::Operation ok=[](std::string&){return true;};
    int physical=0;
    AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string& path){return path!=temp.path.string();});
    const bool result=transition.reconcile({"KDE"},ok,[&](std::string&){++physical;return true;},ok,ok,error,&phase);
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    require(!result&&phase==ScopeTransition::FailurePhase::CheckpointPrepare&&physical==0,"prepared persistence failure misclassified or physical write attempted");
}

void testScopeCommitDurabilityFailure() {
    TempFile temp;
    MutationJournal journal(temp.path);
    std::string error;
    require(journal.initializeOrLoad(error), error);
    ScopeTransition transition(journal);
    const ScopeTransition::Operation ok = [](std::string&) { return true; };
    require(transition.reconcile({"GNOME", "KDE"}, ok, ok, ok, ok, error), error);
    bool released = false;
    const auto release = [&](std::string&) { released = true; return true; };
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;
    const auto verify = [&](std::string&) {
        // Release has completed; fail every durability completion attempt for
        // the commit checkpoint after its rename. No rollback/reconstruction
        // of the released physical resource is authorized by this failure.
        const std::string journalPath = temp.path.string();
        AtomicFileWriter::setDirectoryFsyncHookForTests(
            [journalPath](const std::string& target) { return target != journalPath; });
        return true;
    };
    ScopeTransition::FailurePhase failurePhase;
    require(!transition.reconcile({"KDE"}, ok, ok, release, verify, error, &failurePhase),
            "commit durability failure reported success");
    require(released, "durability fault occurred before resource release");
    require(failurePhase == ScopeTransition::FailurePhase::CheckpointCommit, "commit durability fault misclassified as backend verify");
    require(!journal.usable(), "indeterminate journal remained operational");
    require(!transition.requireCommitted({"KDE"}, error),
            "indeterminate commit authorized dependent policy");
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    MutationJournal restarted(temp.path);
    require(restarted.initializeOrLoad(error), error);
    ScopeTransition recovery(restarted);
    ScopeTransitionState state;
    require(recovery.state(state, error) && state.phase == "pending" &&
            state.committed == std::vector<std::string>({"GNOME", "KDE"}),
            "unconfirmed commit replaced the previous committed checkpoint");
    require(!recovery.requireCommitted({"KDE"}, error),
            "renamed Prepared checkpoint trusted as committed after restart");
    int verifications = 0;
    require(recovery.reconcile({"KDE"}, ok, ok, ok,
        [&](std::string&) { ++verifications; return true; }, error), error);
    require(verifications == 1 && released &&
            recovery.requireCommitted({"KDE"}, error),
            "retry did not reverify the target before committing");
}

void testPamSuppressionJournal() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationRecord record;
    record.policy = {"IDENTITY_ACCESS", "PAM", "disable_nopasswdlogin"};
    record.resource = "lightdm";
    record.undo.backend = MutationBackend::PamSuppression;
    record.undo.payload = UndoRestorePamSuppression{
        "lightdm", "auth sufficient pam_succeed_if.so user ingroup nopasswdlogin\n",
        "auth requisite pam_nologin.so", "auth include common-auth", false};
    MutationId id = 0;
    require(journal.prepareMutation(record, id, error), error);
    require(id != 0, "suppression id must be allocated");
    MutationJournal restored(file.path);
    require(restored.load(error), error);
    require(restored.records().size() == 1, "prepared suppression must survive restart");
    const auto& payload = std::get<UndoRestorePamSuppression>(restored.records()[0].undo.payload);
    require(payload.original == std::get<UndoRestorePamSuppression>(record.undo.payload).original,
            "original bytes must survive journal serialization");
    require(restored.setStatus(id, MutationStatus::Applied, error), error);
    auto changed = record;
    std::get<UndoRestorePamSuppression>(changed.undo.payload).original += "# foreign";
    MutationId unused = 0;
    require(!restored.prepareMutation(changed, unused, error),
            "refresh must not overwrite original proof");
    std::get<UndoRestorePamSuppression>(record.undo.payload).releasing = true;
    require(restored.prepareMutation(record, unused, error) && unused == id, error);
    require(!restored.setStatus(id, MutationStatus::Applied, error),
            "release cannot become Applied");
    require(restored.setStatus(id, MutationStatus::RolledBack, error), error);
    require(!restored.prepareMutation(record, unused, error),
            "fresh releasing record must be rejected");
    auto invalid = record;
    std::get<UndoRestorePamSuppression>(invalid.undo.payload).releasing = false;
    invalid.resource = "../lightdm";
    require(!restored.prepareMutation(invalid, unused, error), "arbitrary resource must fail");
    invalid = record;
    invalid.undo.backend = MutationBackend::Pam;
    require(!restored.prepareMutation(invalid, unused, error), "wrong backend must fail");
    invalid = record;
    invalid.undo.backend = MutationBackend::Sysctl;
    invalid.undo.payload = UndoRemoveManagedSetting{};
    require(!restored.prepareMutation(invalid, unused, error), "suppression policy cannot change backend/payload kind");
    invalid = record;
    invalid.policy.policyName = "enable_authentication_lockout";
    require(!restored.prepareMutation(invalid, unused, error), "wrong policy must fail");
    auto doc = nlohmann::json::parse(file.read());
    doc["records"][0]["resource"] = "../lightdm";
    file.write(doc.dump());
    MutationJournal tampered(file.path);
    require(!tampered.load(error), "tampered resource must fail load");
}

} // namespace

// Arms a deterministic directory fsync hook for the journal path: the first
// `failures` fsync attempts of the journal file fail, later ones succeed.
class JournalFsyncFailure {
public:
    JournalFsyncFailure(const TempFile& file, int failures) {
        const std::string journalPath = file.path.string();
        auto remaining = std::make_shared<int>(failures);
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
    }

    ~JournalFsyncFailure() {
        AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    }
};

void testSetStatusPostRenameDurabilityFailureCompletesDurability() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);

    // The journal rename succeeds and only the first post-rename directory
    // fsync fails; persist() must transparently finish the durability
    // instead of reporting memory=old / disk=new ambiguity.
    JournalFsyncFailure failure(file, 1);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    require(journal.health() == JournalHealth::Healthy,
            "a completed durability barrier must keep the journal healthy");

    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1 &&
                reloaded.records().front().status == MutationStatus::Applied,
            "the disk journal must carry the committed status");
}

void testSetStatusDurabilityRetryFailurePoisonsJournal() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);

    {
        JournalFsyncFailure failure(file, 1000);
    require(!journal.setStatus(id, MutationStatus::Applied, error),
            "an unconfirmable journal durability must fail the operation");
    require(journal.health() == JournalHealth::Indeterminate,
            "the journal must become indeterminate after an unconfirmable "
            "post-rename durability failure");

    // The in-memory state stays identical to the installed document (never
    // rolled back to the previous state): the rename already published the
    // new Applied status on disk.
    require(journal.records().size() == 1 &&
                journal.records().front().status == MutationStatus::Applied,
            "the in-memory record must match the installed document");
    // Every mutating operation refuses until an explicit reload.
    require(!journal.setStatus(id, MutationStatus::RolledBack, error),
            "a poisoned journal must refuse mutations");
    require(!journal.discard(id, error), "a poisoned journal must refuse discard");
    require(!journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            "a poisoned journal must refuse new mutations");
    require(!journal.usable(),
            "a poisoned journal must not be usable for operational decisions");
    }
    // The disk document carries the installed new content (rename happened).
    // The load must prove durability of the exact parsed snapshot before it
    // may publish anything.
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.health() == JournalHealth::Healthy,
            "a durability-proven load must restore a healthy journal");
    require(reloaded.records().size() == 1 &&
                reloaded.records().front().status == MutationStatus::Applied,
            "the installed document must survive on disk");
}

void testReloadRestoresHealthyJournalAfterIndeterminate() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);

    {
        JournalFsyncFailure failure(file, 1000);
        require(!journal.setStatus(id, MutationStatus::Applied, error), error);
        require(journal.health() == JournalHealth::Indeterminate, error);

        // Healthy is a durability property, not a readability property: the
        // disk document is readable and parses, but while the directory fsync
        // barrier is impossible the load must fail closed and the journal
        // must stay Indeterminate (visible != proven durable).
        require(!journal.load(error),
                "a load without the durability barrier must not succeed");
        require(journal.health() == JournalHealth::Indeterminate,
                "a failed load barrier must keep the journal indeterminate");
        require(!journal.usable(),
                "an indeterminate journal must not be usable for operational "
                "decisions");
    }
    // A load() that CAN complete the durability barrier re-parses the
    // current disk document and resets the indeterminate state to Healthy.
    require(journal.load(error), error);
    require(journal.health() == JournalHealth::Healthy,
            "a durability-proven reload must restore the healthy journal");
    require(journal.records().front().status == MutationStatus::Applied,
            "the reloaded journal must reflect the installed document");
    // Outside the failure scope the journal is fully usable again.
    require(journal.setStatus(id, MutationStatus::RolledBack, error), error);
    require(journal.records().front().status == MutationStatus::RolledBack,
            error);
}

void testPreparePostRenameDurabilityFailurePoisonsJournal() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);

    MutationId id = 0;
    {
        JournalFsyncFailure failure(file, 1000);
        require(!journal.prepareMutation(preparedRecord(sysctlPolicy()), id,
                                         error),
                "an unconfirmable prepare must fail");
        require(journal.health() == JournalHealth::Indeterminate, error);
        // The Prepared record stays in memory: it matches the installed
        // document, so restoring "no record" would contradict the disk.
        require(journal.records().size() == 1 &&
                    journal.records().front().status ==
                        MutationStatus::Prepared,
                "the prepared record must stay consistent with the installed "
                "document");
    }
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1 &&
                reloaded.records().front().status == MutationStatus::Prepared,
            "the installed Prepared record must survive on disk");
}

void testDiscardPostRenameDurabilityFailurePoisonsJournal() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);

    {
        JournalFsyncFailure failure(file, 1000);
        require(!journal.discard(id, error),
                "an unconfirmable discard must fail");
        require(journal.health() == JournalHealth::Indeterminate, error);
        // The removal stays in memory: it matches the installed document.
        require(journal.records().empty(),
                "the removal must stay consistent with the installed document");
    }
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.records().empty(),
            "the installed document without the record must survive on disk");
}

void testLoadDurabilityBarrierFailureAndRetry() {
    TempFile file;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        MutationId id = 0;
        require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
                error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    {
        // The journal document on disk is readable and parses correctly, but
        // its directory entry durability cannot be confirmed (the visible
        // file may be the result of a rename whose parent fsync failed): a
        // successful read must never imply durability.
        JournalFsyncFailure failure(file, 1000);
        MutationJournal reloaded(file.path);
        std::string error;
        require(!reloaded.load(error),
                "a readable journal must not become healthy without the "
                "durability barrier");
        require(reloaded.health() == JournalHealth::Indeterminate, error);
        require(!reloaded.usable(),
                "an unproven journal must not drive operational decisions");
        require(reloaded.records().empty(),
                "a failed load must not replace the in-memory state");
    }
    // Retry after the durability becomes confirmable.
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.health() == JournalHealth::Healthy, error);
    require(reloaded.records().size() == 1 &&
                reloaded.records().front().status == MutationStatus::Applied,
            "the reloaded records must match the disk document");
}

void testLoadRaceBetweenCaptureAndBarrier() {
    TempFile file;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        MutationId id = 0;
        require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
                error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    // Deterministic race: an external actor replaces the journal exactly
    // between the load capture and the re-proof/durability barrier. The load
    // must never parse one document and durability-confirm another.
    const std::string replacement =
        "{\"schema_version\":2,\"next_id\":2,\"records\":[]}";
    MutationJournal::setLoadAfterCaptureHookForTests(
        [&file, &replacement]() { file.write(replacement); });
    struct HookReset {
        ~HookReset() {
            MutationJournal::setLoadAfterCaptureHookForTests(nullptr);
        }
    } hookReset;

    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "a journal replaced between capture and barrier must fail closed");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);

    // After the external writer is gone, the load publishes exactly the
    // document that occupies the path.
    MutationJournal reloaded(file.path);
    require(reloaded.load(error), error);
    require(reloaded.health() == JournalHealth::Healthy, error);
    require(reloaded.records().empty(),
            "the replacement document must be what load publishes");
}

void testDaemonJournalTryGetBlocksIndeterminateAndRecovers() {
    TempFile file;
    DaemonMutationJournal::instance().setOverridePath(file.path);
    struct OverrideReset {
        ~OverrideReset() { DaemonMutationJournal::instance().resetOverride(); }
    } overrideReset;

    std::string error;
    MutationId id = 0;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->health() == JournalHealth::Healthy,
            "a fresh daemon journal must be healthy");
    require(recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                   sysctlUndo(), id, error),
            error);

    {
        // A post-rename durability failure poisons the open singleton journal.
        JournalFsyncFailure failure(file, 1000);
        require(!journal->setStatus(id, MutationStatus::Applied, error), error);
        require(journal->health() == JournalHealth::Indeterminate, error);

        // Operational access is blocked: tryGet() must not hand out an
        // indeterminate journal for ANY decision (apply, rollback, disable
        // ownership resolution), and the lazy recovery load() cannot succeed
        // while the directory fsync is impossible.
        std::string gateError;
        require(DaemonMutationJournal::instance().tryGet(gateError) == nullptr,
                "an indeterminate journal must fail operational access closed");
        require(gateError.find("Indeterminate") != std::string::npos,
                "the gate must explain that a reload or restart is required: " +
                    gateError);
    }

    // Retry once the durability barrier becomes confirmable: the lazy
    // recovery load() succeeds and the journal is handed out again.
    MutationJournal* recovered = DaemonMutationJournal::instance().tryGet(error);
    require(recovered != nullptr, error);
    require(recovered->health() == JournalHealth::Healthy, error);
    require(recovered->records().size() == 1 &&
                recovered->records().front().status == MutationStatus::Applied,
            "the recovered journal must match the disk document");
}

void testHealthyReloadMissingJournalFailsClosed() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    const std::vector<MutationRecord> before = journal.records();

    // The journal was loaded and Healthy, but the file disappeared before
    // the reload: the disappearance of previously known provenance is not
    // equivalent to an empty journal (fail closed).
    std::error_code ec;
    require(std::filesystem::remove(file.path, ec), ec.message());
    require(!journal.load(error),
            "a previously loaded journal must not heal into an empty "
            "journal after its file disappeared");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);
    require(journal.loaded(),
            "a failed reload must keep the loaded_ flag for diagnostics");
    require(sameRecords(journal.records(), before),
            "a failed reload must not touch the in-memory records");
    require(error.find("disappeared") != std::string::npos,
            "the error must explain the disappearance semantics: " + error);
}

void testIndeterminateReloadMissingJournalFailsClosed() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);

    {
        // Applied -> RolledBack: rename succeeds, durability cannot be
        // confirmed, the journal becomes Indeterminate with the in-memory
        // state identical to the installed (RolledBack) document.
        JournalFsyncFailure failure(file, 1000);
        require(!journal.setStatus(id, MutationStatus::RolledBack, error),
                error);
        require(journal.health() == JournalHealth::Indeterminate, error);
        require(journal.records().size() == 1 &&
                    journal.records().front().status ==
                        MutationStatus::RolledBack,
                "the in-memory record must match the installed document");
    }

    // The journal file disappears externally. A reload must NOT turn the
    // ambiguous provenance into an empty Healthy journal (otherwise the
    // inactive in-memory record would be lost and disable/ownership logic
    // could wrongly answer NothingToDo).
    std::error_code ec;
    require(std::filesystem::remove(file.path, ec), ec.message());
    require(!journal.load(error),
            "an Indeterminate journal must fail closed when its file "
            "disappears during reload");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);
    require(journal.records().size() == 1 &&
                journal.records().front().status == MutationStatus::RolledBack,
            "the old in-memory records must be preserved for diagnostics");
    // Mutating operations stay refused.
    require(!journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            "a poisoned journal must refuse new mutations");
    require(!journal.setStatus(id, MutationStatus::Applied, error),
            "a poisoned journal must refuse status updates");
    require(!journal.discard(id, error),
            "a poisoned journal must refuse discard");
}

void testHealthyMalformedReloadPoisonsJournal() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    const std::vector<MutationRecord> before = journal.records();
    require(journal.usable(), error);
    const std::string validDocument = file.read();

    // An external actor corrupts the persistent journal after it was loaded.
    file.write("{ broken json");
    require(!journal.load(error), "a malformed reload must fail closed");
    require(journal.health() == JournalHealth::Indeterminate,
            "a failed reload of a previously Healthy journal must poison it");
    require(!journal.usable(),
            "a poisoned journal must not be operationally usable");
    require(sameRecords(journal.records(), before),
            "a failed reload must not replace the old in-memory records");

    // All mutating operations must refuse after the failed reload.
    require(!journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            "a poisoned journal must refuse new mutations");
    require(!journal.setStatus(id, MutationStatus::RolledBack, error),
            "a poisoned journal must refuse status updates");
    require(!journal.discard(id, error),
            "a poisoned journal must refuse discard");

    // Recovery: after the persistent journal is fixed, a successful
    // durability-proven load restores Healthy.
    file.write(validDocument);
    require(journal.load(error), error);
    require(journal.health() == JournalHealth::Healthy, error);
    require(journal.usable(), error);
    require(sameRecords(journal.records(), before),
            "the recovered journal must match the restored document");
}

void testDaemonJournalTryGetMissingAfterIndeterminate() {
    TempFile file;
    DaemonMutationJournal::instance().setOverridePath(file.path);
    struct OverrideReset {
        ~OverrideReset() { DaemonMutationJournal::instance().resetOverride(); }
    } overrideReset;

    std::string error;
    MutationId id = 0;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                   sysctlUndo(), id, error),
            error);

    {
        // Poison the open singleton: post-rename durability unconfirmable.
        JournalFsyncFailure failure(file, 1000);
        require(!journal->setStatus(id, MutationStatus::RolledBack, error),
                error);
        require(journal->health() == JournalHealth::Indeterminate, error);
    }

    // The journal file disappears externally: the lazy recovery must not
    // heal the Indeterminate singleton into an empty Healthy journal.
    std::error_code ec;
    require(std::filesystem::remove(file.path, ec), ec.message());
    std::string gateError;
    require(DaemonMutationJournal::instance().tryGet(gateError) == nullptr,
            "a missing journal during Indeterminate recovery must fail "
            "operational access closed");
    require(gateError.find("Indeterminate") != std::string::npos,
            "the gate must explain that a reload or restart is required: " +
                gateError);
    require(gateError.find("missing") != std::string::npos ||
                gateError.find("disappeared") != std::string::npos,
            "the gate must surface the disappearance error: " + gateError);
    require(journal->health() == JournalHealth::Indeterminate, gateError);
    require(!journal->usable(), gateError);
    require(journal->records().size() == 1,
            "the in-memory provenance must be preserved for diagnostics");
}

void testFreshBootstrapCreatesJournalAndWitness() {
    TempFile file;
    DaemonMutationJournal::instance().setOverridePath(file.path);
    struct OverrideReset {
        ~OverrideReset() { DaemonMutationJournal::instance().resetOverride(); }
    } overrideReset;

    std::string error;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->health() == JournalHealth::Healthy, error);
    require(journal->usable(), error);
    require(journal->records().empty(), "a fresh bootstrap must be empty");
    // Both persistent objects must exist after the bootstrap.
    require(std::filesystem::exists(file.path),
            "the bootstrap must create the journal file");
    const std::filesystem::path witnessPath = file.path.string() + ".initialized";
    require(std::filesystem::exists(witnessPath),
            "the bootstrap must create the initialization witness");
    // The witness must be a real versioned document.
    std::ifstream witnessStream(witnessPath, std::ios::binary);
    const std::string witnessContent(
        (std::istreambuf_iterator<char>(witnessStream)),
        std::istreambuf_iterator<char>());
    require(witnessContent.find("schema_version") != std::string::npos &&
                witnessContent.find("initialized") != std::string::npos,
            "the witness must carry the versioned document: " + witnessContent);
}

void testRestartAfterBootstrapKeepsProvenance() {
    TempFile file;
    std::string error;
    {
        DaemonMutationJournal::instance().setOverridePath(file.path);
        MutationId id = 0;
        require(recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                       sysctlUndo(), id, error),
                error);
        require(commitMutation(id, error), error);
    }
    // Simulate a daemon restart: destroy the singleton state and reopen.
    DaemonMutationJournal::instance().setOverridePath(file.path);
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    require(journal->records().size() == 1 &&
                journal->records().front().status == MutationStatus::Applied,
            "the restarted daemon must reload the provenance");
    DaemonMutationJournal::instance().resetOverride();
}

void testJournalDeletionSurvivesRestart() {
    TempFile file;
    std::string error;
    {
        DaemonMutationJournal::instance().setOverridePath(file.path);
        MutationId id = 0;
        require(recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                       sysctlUndo(), id, error),
                error);
        require(commitMutation(id, error), error);
    }
    // Delete ONLY the journal; the witness remains.
    std::error_code ec;
    require(std::filesystem::remove(file.path, ec), ec.message());
    // Simulate a daemon restart: the old journal object is destroyed.
    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string gateError;
    require(DaemonMutationJournal::instance().tryGet(gateError) == nullptr,
            "a missing journal with a valid witness must fail closed after "
            "a restart");
    require(gateError.find("provenance may have been lost") !=
                std::string::npos,
            "the error must explain the provenance loss: " + gateError);
    require(gateError.find("manual provenance recovery is required") !=
                std::string::npos,
            "a restart is not a recovery mechanism: " + gateError);
    // The witness must not be deleted or recreated.
    require(std::filesystem::exists(file.path.string() + ".initialized"),
            "the witness must survive");
    DaemonMutationJournal::instance().resetOverride();
}

void testApplyRefusedAfterProvenanceLossRestart() {
    TempFile file;
    std::string error;
    {
        DaemonMutationJournal::instance().setOverridePath(file.path);
        MutationId id = 0;
        require(recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                       sysctlUndo(), id, error),
                error);
        require(commitMutation(id, error), error);
    }
    std::error_code ec;
    require(std::filesystem::remove(file.path, ec), ec.message());
    DaemonMutationJournal::instance().setOverridePath(file.path);
    MutationId newId = 0;
    require(!recordPreparedMutation(sysctlPolicy(), "vm.other", sysctlUndo(),
                                    newId, error),
            "a new baseline must not be recorded when the journal is "
            "missing but the witness exists");
    require(error.find("provenance may have been lost") != std::string::npos,
            error);
    DaemonMutationJournal::instance().resetOverride();
}

// Prepares a pre-witness journal on disk (raw load + mutations) WITHOUT a
// witness: models an old FIC installation or a crash between the journal
// creation and the witness creation.
void preparePreWitnessJournal(const std::filesystem::path& path) {
    MutationJournal journal(path);
    std::string error;
    require(journal.load(error), error);
    MutationId id = 0;
    require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    require(std::filesystem::exists(path), "journal must exist on disk");
    require(!std::filesystem::exists(path.string() + ".initialized"),
            "witness must not exist yet");
}

void testInterruptedBootstrapRecovers() {
    TempFile file;
    // J exists as a valid empty journal, W missing: crash between the two
    // bootstrap phases.
    file.write(R"({"schema_version": 2, "next_id": 1, "records": []})");
    DaemonMutationJournal::instance().setOverridePath(file.path);
    struct OverrideReset {
        ~OverrideReset() { DaemonMutationJournal::instance().resetOverride(); }
    } overrideReset;

    std::string error;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    require(journal->records().empty(), error);
    require(std::filesystem::exists(file.path.string() + ".initialized"),
            "the interrupted bootstrap must create the witness");
}

void testMigrationFromPreWitnessJournal() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    DaemonMutationJournal::instance().setOverridePath(file.path);
    struct OverrideReset {
        ~OverrideReset() { DaemonMutationJournal::instance().resetOverride(); }
    } overrideReset;

    std::string error;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    require(journal->records().size() == 1 &&
                journal->records().front().status == MutationStatus::Applied,
            "migration must preserve the records exactly");
    require(std::filesystem::exists(file.path.string() + ".initialized"),
            "migration must create the witness");
}

void testWitnessCreationFailureFailsClosed() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    const std::string witnessPath = file.path.string() + ".initialized";
    // Force the directory fsync of the witness creation to fail permanently.
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&witnessPath](const std::string& targetPath) {
            return targetPath != witnessPath;
        });
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;

    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string error;
    require(DaemonMutationJournal::instance().tryGet(error) == nullptr,
            "a journal without a provable witness must not become operational");
    require(std::filesystem::exists(file.path),
            "the journal must stay unchanged");
    // Retry after the filesystem recovers: migration completes.
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    require(journal->records().size() == 1, error);
    DaemonMutationJournal::instance().resetOverride();
}

void testWitnessRenameDurabilityFinish() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    const std::string witnessPath = file.path.string() + ".initialized";
    // The witness rename succeeds and exactly the first directory fsync
    // fails: the transparent durability finish must complete the migration.
    auto remaining = std::make_shared<int>(1);
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&witnessPath, remaining](const std::string& targetPath) {
            if (targetPath != witnessPath) {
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

    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string error;
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    require(journal->records().size() == 1, error);
    DaemonMutationJournal::instance().resetOverride();
}

void testWitnessRenameDurabilityFailureFailsClosed() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    const std::string witnessPath = file.path.string() + ".initialized";
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&witnessPath](const std::string& targetPath) {
            return targetPath != witnessPath;
        });
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;

    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string error;
    require(DaemonMutationJournal::instance().tryGet(error) == nullptr,
            "an unconfirmable witness durability must deny operational access");
    require(std::filesystem::exists(witnessPath),
            "the installed witness may remain on disk (installed != durable)");
    // The next startup takes the migration path again.
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    DaemonMutationJournal::instance().resetOverride();
}

void testMalformedWitnessFailsClosed() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    // Malformed witness: a persistent-state anomaly, never auto-repaired.
    // (TempFile::write targets the journal path, so the witness is written
    // through its own stream.)
    const std::filesystem::path witnessPath =
        file.path.string() + ".initialized";
    {
        std::ofstream witnessStream(witnessPath, std::ios::binary | std::ios::trunc);
        require(witnessStream.is_open(), "could not write the witness");
        witnessStream << "garbage witness";
    }
    const std::string witnessDocument = [&witnessPath] {
        std::ifstream stream(witnessPath, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(stream),
                           std::istreambuf_iterator<char>());
    }();

    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string error;
    require(DaemonMutationJournal::instance().tryGet(error) == nullptr,
            "a malformed witness must fail closed");
    require(error.find("anomaly") != std::string::npos ||
                error.find("некорректен") != std::string::npos,
            error);
    std::ifstream witnessStream(witnessPath, std::ios::binary);
    const std::string witnessAfter(
        (std::istreambuf_iterator<char>(witnessStream)),
        std::istreambuf_iterator<char>());
    require(witnessAfter == witnessDocument,
            "the witness must stay unchanged (no auto-repair)");
    // Zero-byte witness is the same anomaly.
    std::error_code ec;
    require(std::filesystem::remove(witnessPath, ec), ec.message());
    {
        std::ofstream zeroStream(witnessPath, std::ios::binary | std::ios::trunc);
        require(zeroStream.is_open(), "could not write the zero-byte witness");
    }
    require(DaemonMutationJournal::instance().tryGet(error) == nullptr,
            "a zero-byte witness must fail closed");
    require(std::filesystem::file_size(witnessPath, ec) == 0 && !ec,
            "the zero-byte witness must stay unchanged");
    DaemonMutationJournal::instance().resetOverride();
}

void testSymlinkWitnessFailsClosed() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    const std::string targetPath = file.path.string() + ".witness-target";
    std::error_code ec;
    std::filesystem::create_symlink(file.path, targetPath, ec);
    require(!ec, ec.message());
    std::filesystem::create_symlink(targetPath,
                                    file.path.string() + ".initialized", ec);
    require(!ec, ec.message());

    DaemonMutationJournal::instance().setOverridePath(file.path);
    std::string error;
    require(DaemonMutationJournal::instance().tryGet(error) == nullptr,
            "a symlink witness must fail closed without following it");
    DaemonMutationJournal::instance().resetOverride();
}

void testEmptyRecordsKeepWitness() {
    TempFile file;
    std::string error;
    {
        DaemonMutationJournal::instance().setOverridePath(file.path);
        MutationId id = 0;
        require(recordPreparedMutation(sysctlPolicy(), "vm.swappiness",
                                       sysctlUndo(), id, error),
                error);
        require(discardMutation(id, error), error);
    }
    // The witness means "journal lifecycle initialized", not "records exist".
    require(std::filesystem::exists(file.path.string() + ".initialized"),
            "the witness must survive emptying the journal");
    // After a restart the journal stays a normal initialized lifecycle state.
    DaemonMutationJournal::instance().setOverridePath(file.path);
    MutationJournal* journal = DaemonMutationJournal::instance().tryGet(error);
    require(journal != nullptr, error);
    require(journal->usable(), error);
    require(journal->records().empty(), error);
    DaemonMutationJournal::instance().resetOverride();
}

// Read-only persistent-state validation (package-side pre-attach proof):
// the initialized state (journal + witness) is accepted and the records
// become inspectable, while both persistent files stay byte-for-byte intact.
void testReadOnlyValidationAcceptsInitializedState() {
    TempFile file;
    std::string error;
    {
        MutationJournal journal(file.path);
        require(journal.initializeOrLoad(error), error);
        MutationId id = 0;
        require(journal.prepareMutation(preparedRecord(sysctlPolicy()), id,
                                        error),
                error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    const std::string journalContent = file.read();
    std::ifstream witnessStream(file.path.string() + ".initialized",
                                std::ios::binary);
    require(witnessStream.is_open(), "witness must exist after bootstrap");
    const std::string witnessContent(
        (std::istreambuf_iterator<char>(witnessStream)),
        std::istreambuf_iterator<char>());

    MutationJournal probe(file.path);
    require(probe.validatePersistentStateReadOnly(error), error);
    require(probe.usable(), error);
    require(probe.lifecycleInitialized(), error);
    require(probe.records().size() == 1 &&
                probe.records().front().status == MutationStatus::Applied,
            error);
    require(file.read() == journalContent,
            "read-only validation rewrote the journal");
    std::ifstream witnessAfter(file.path.string() + ".initialized",
                               std::ios::binary);
    const std::string witnessAfterContent(
        (std::istreambuf_iterator<char>(witnessAfter)),
        std::istreambuf_iterator<char>());
    require(witnessAfterContent == witnessContent,
            "read-only validation rewrote the witness");
}

// Read-only persistent-state validation: virgin state (no journal, no
// witness) fails closed and creates no persistent state.
void testReadOnlyValidationVirginStateFailsWithoutCreatingFiles() {
    TempFile file;
    MutationJournal probe(file.path);
    std::string error;
    require(!probe.validatePersistentStateReadOnly(error),
            "virgin state must fail closed for read-only validation");
    require(probe.health() == JournalHealth::Indeterminate, error);
    require(!probe.usable(), error);
    require(!std::filesystem::exists(file.path),
            "read-only validation must not bootstrap the journal");
    require(!std::filesystem::exists(file.path.string() + ".initialized"),
            "read-only validation must not create the witness");
}

// Read-only persistent-state validation: existing journal without witness
// (pending migration) fails closed and does NOT create the witness — the
// migration write belongs to the runtime lifecycle, never to the validator.
void testReadOnlyValidationPendingMigrationFailsClosed() {
    TempFile file;
    std::string error;
    {
        MutationJournal journal(file.path);
        require(journal.initializeOrLoad(error), error);
    }
    std::error_code ec;
    require(std::filesystem::remove(file.path.string() + ".initialized", ec) &&
                ec == std::error_code(),
            ec.message());
    MutationJournal probe(file.path);
    require(!probe.validatePersistentStateReadOnly(error),
            "pending migration must fail closed for read-only validation");
    require(error.find("migration") != std::string::npos, error);
    require(!std::filesystem::exists(file.path.string() + ".initialized"),
            "read-only validation must not create the witness");
}

// Read-only persistent-state validation: corrupted witness fails closed and
// the malformed witness is left untouched (no repair).
void testReadOnlyValidationMalformedWitnessFailsClosed() {
    TempFile file;
    std::string error;
    {
        MutationJournal journal(file.path);
        require(journal.initializeOrLoad(error), error);
    }
    {
        std::ofstream stream(file.path.string() + ".initialized",
                             std::ios::binary | std::ios::trunc);
        require(stream.is_open(), "witness must exist after bootstrap");
        stream << "not json\n";
    }
    MutationJournal probe(file.path);
    require(!probe.validatePersistentStateReadOnly(error),
            "a malformed witness must fail closed for read-only validation");
    std::ifstream witnessAfter(file.path.string() + ".initialized",
                               std::ios::binary);
    const std::string witnessAfterContent(
        (std::istreambuf_iterator<char>(witnessAfter)),
        std::istreambuf_iterator<char>());
    require(witnessAfterContent == "not json\n",
            "read-only validation must not repair the witness");
}

// Read-only persistent-state validation: missing journal with a valid
// witness (provenance loss) fails closed and recreates nothing.
void testReadOnlyValidationMissingJournalFailsClosed() {
    TempFile file;
    std::string error;
    {
        MutationJournal journal(file.path);
        require(journal.initializeOrLoad(error), error);
    }
    std::error_code ec;
    require(std::filesystem::remove(file.path, ec) &&
                ec == std::error_code(),
            ec.message());
    MutationJournal probe(file.path);
    require(!probe.validatePersistentStateReadOnly(error),
            "provenance loss must fail closed for read-only validation");
    require(!std::filesystem::exists(file.path),
            "read-only validation must not recreate the journal");
}

// Models a concurrent FIC instance performing a full legitimate
// witness-aware bootstrap with one Applied record.
void concurrentFullBootstrapWithRecord(const std::filesystem::path& path) {
    MutationJournal other(path);
    std::string error;
    require(other.initializeOrLoad(error), error);
    MutationId id = 0;
    require(other.prepareMutation(preparedRecord(sysctlPolicy()), id, error),
            error);
    require(other.setStatus(id, MutationStatus::Applied, error), error);
    require(other.lifecycleInitialized(),
            "the concurrent instance must complete its lifecycle");
    require(other.records().size() == 1, error);
}

// Mandatory test A/B: instance A probed J missing / W missing, then a second
// instance performed a FULL bootstrap (journal with an Applied record + a
// valid witness). A's exclusive install must conflict, the state table must
// be re-evaluated, and A must join the created lifecycle WITHOUT replacing
// the journal.
void testVirginBootstrapDoesNotOverwriteConcurrentFullBootstrap() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    MutationJournal::setBeforeVirginJournalInstallHookForTests([&file]() {
        // Clear the hook first: the concurrent instance performs its own
        // full bootstrap and must not recurse into this seam.
        MutationJournal::setBeforeVirginJournalInstallHookForTests(nullptr);
        concurrentFullBootstrapWithRecord(file.path);
    });
    struct HookReset {
        ~HookReset() {
            MutationJournal::setBeforeVirginJournalInstallHookForTests(
                nullptr);
        }
    } hookReset;

    require(journal.initializeOrLoad(error), error);
    require(journal.lifecycleInitialized(), error);
    require(journal.usable(), error);
    require(journal.records().size() == 1 &&
                journal.records().front().status == MutationStatus::Applied,
            "instance A must load the concurrent instance's record, never "
            "replace it with the empty bootstrap document");
    // The on-disk journal must be the concurrent instance's document.
    MutationJournal verify(file.path);
    require(verify.initializeOrLoad(error), error);
    require(verify.records().size() == 1 &&
                verify.records().front().status == MutationStatus::Applied,
            "the persisted journal must still carry the concurrent record");
}

// Mandatory test A/C: a concurrent instance created a durable journal (with
// an Applied record) but the witness is still missing (interrupted
// bootstrap). A must NOT replace the journal and must take the migration
// flow, preserving the records.
void testVirginBootstrapDoesNotOverwriteConcurrentJournalOnly() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    std::string journalContentBefore;
    MutationJournal::setBeforeVirginJournalInstallHookForTests(
        [&file, &error, &journalContentBefore]() {
            // Clear the hook first: the concurrent instance performs its own
            // full bootstrap and must not recurse into this seam.
            MutationJournal::setBeforeVirginJournalInstallHookForTests(
                nullptr);
            {
                MutationJournal other(file.path);
                require(other.initializeOrLoad(error), error);
                MutationId id = 0;
                require(other.prepareMutation(preparedRecord(sysctlPolicy()),
                                              id, error),
                        error);
                require(other.setStatus(id, MutationStatus::Applied, error),
                        error);
            }
            // Simulate the concurrent instance crashing before the witness.
            std::error_code ec;
            std::filesystem::remove(file.path.string() + ".initialized", ec);
            require(!ec, ec.message());
            std::ifstream stream(file.path, std::ios::binary);
            journalContentBefore.assign(
                std::istreambuf_iterator<char>(stream),
                std::istreambuf_iterator<char>());
        });
    struct HookReset {
        ~HookReset() {
            MutationJournal::setBeforeVirginJournalInstallHookForTests(
                nullptr);
        }
    } hookReset;

    require(journal.initializeOrLoad(error), error);
    require(journal.lifecycleInitialized(), error);
    require(journal.usable(), error);
    require(journal.records().size() == 1 &&
                journal.records().front().status == MutationStatus::Applied,
            "migration must preserve the concurrent instance's records");
    require(std::filesystem::exists(file.path.string() + ".initialized"),
            "instance A must complete the interrupted bootstrap by proving "
            "the witness");
    std::ifstream stream(file.path, std::ios::binary);
    const std::string journalContentAfter(
        (std::istreambuf_iterator<char>(stream)),
        std::istreambuf_iterator<char>());
    require(journalContentAfter == journalContentBefore,
            "the journal content must not be rewritten by the migration");
}

// Mandatory test D: the journal disappears AFTER the witness was created
// during virgin bootstrap. The final strict proof must fail closed —
// critically NOT into an empty Healthy journal.
void testVirginBootstrapJournalDisappearsAfterWitnessFailsClosed() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    MutationJournal::setBeforeFinalJournalProofHookForTests(
        [&file]() {
            std::error_code ec;
            std::filesystem::remove(file.path, ec);
            require(!ec, ec.message());
        });
    struct HookReset {
        ~HookReset() {
            MutationJournal::setBeforeFinalJournalProofHookForTests(nullptr);
        }
    } hookReset;

    require(!journal.initializeOrLoad(error),
            "a missing journal after witness creation must fail closed");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);
    require(!journal.lifecycleInitialized(), error);
    require(std::filesystem::exists(file.path.string() + ".initialized"),
            "the witness must remain on disk");
    // Next restart: J missing + W valid → provenance loss, fail closed.
    MutationJournal restarted(file.path);
    std::string restartError;
    require(!restarted.initializeOrLoad(restartError),
            "the next startup must detect the provenance loss");
    require(restartError.find("provenance") != std::string::npos,
            "the restart must report provenance loss: " + restartError);
}

// Mandatory test E: the journal disappears between the first proof and the
// final proof of the migration flow. Fail closed; the next restart sees
// J missing + W valid → provenance loss, fail closed.
void testMigrationJournalDisappearsBeforeFinalProofFailsClosed() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    MutationJournal journal(file.path);
    std::string error;
    MutationJournal::setBeforeFinalJournalProofHookForTests(
        [&file]() {
            std::error_code ec;
            std::filesystem::remove(file.path, ec);
            require(!ec, ec.message());
        });
    struct HookReset {
        ~HookReset() {
            MutationJournal::setBeforeFinalJournalProofHookForTests(nullptr);
        }
    } hookReset;

    require(!journal.initializeOrLoad(error),
            "the migration must fail closed when the journal disappears "
            "before the final proof");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);
    require(!journal.lifecycleInitialized(), error);
    // Next restart: J missing + W valid → provenance loss, fail closed.
    MutationJournal restarted(file.path);
    std::string restartError;
    require(!restarted.initializeOrLoad(restartError),
            "the next startup must detect the provenance loss");
    require(restartError.find("provenance") != std::string::npos,
            "the restart must report provenance loss: " + restartError);
}

// Mandatory test F: after a failed witness creation the SAME object must
// retry the witness-aware migration on the next initializeOrLoad() — the
// raw journal load must not bypass the witness.
void testSameObjectRetriesWitnessAwareMigrationAfterWitnessFailure() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    const std::string witnessPath = file.path.string() + ".initialized";
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [&witnessPath](const std::string& targetPath) {
            return targetPath != witnessPath;
        });
    struct HookReset {
        ~HookReset() {
            AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
        }
    } hookReset;

    MutationJournal journal(file.path);
    std::string error;
    require(!journal.initializeOrLoad(error),
            "witness creation failure must fail closed");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);
    require(!journal.lifecycleInitialized(),
            "the witness-aware lifecycle must NOT be considered initialized");
    // NOTE: the witness file may already be installed on disk at this point
    // (rename-ok + fsync-fail leaves it installed but NOT proven durable);
    // the next initialization must still re-prove/accept it.

    // Filesystem recovers; retry on the SAME object.
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    require(journal.initializeOrLoad(error), error);
    require(journal.lifecycleInitialized(),
            "the retry must complete the witness-aware migration");
    require(journal.usable(), error);
    require(journal.health() == JournalHealth::Healthy, error);
    require(std::filesystem::exists(witnessPath), error);
    require(journal.records().size() == 1 &&
                journal.records().front().status == MutationStatus::Applied,
            "the retry must preserve the migrated records");
}

// Mandatory test G: a malformed witness must fail closed on EVERY
// initializeOrLoad() on the same object — a raw journal reload must never
// bypass the persistent-state anomaly.
void testSameObjectMalformedWitnessNeverBypassed() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    const std::string witnessPath = file.path.string() + ".initialized";
    {
        std::ofstream stream(witnessPath, std::ios::binary | std::ios::trunc);
        stream << "{\"schema_version\":999,\"initialized\":true}\n";
    }
    MutationJournal journal(file.path);
    std::string firstError;
    require(!journal.initializeOrLoad(firstError),
            "a malformed witness must fail closed");
    require(journal.health() == JournalHealth::Indeterminate, firstError);
    require(!journal.usable(), firstError);
    require(!journal.lifecycleInitialized(), firstError);

    std::string secondError;
    require(!journal.initializeOrLoad(secondError),
            "the same-object retry must re-run the witness-aware state "
            "table, not a raw reload");
    require(!journal.usable(), secondError);
    require(!journal.lifecycleInitialized(), secondError);
}

// Mandatory test H: after a successful lifecycle, initializeOrLoad() on the
// same object must fail closed when the journal disappears (follow-up 6/7
// semantics preserved).
void testSuccessfulLifecycleThenJournalDeletionFailsClosed() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.initializeOrLoad(error), error);
    require(journal.lifecycleInitialized(), error);
    require(journal.usable(), error);

    std::error_code ec;
    require(std::filesystem::remove(file.path, ec), ec.message());
    require(!journal.initializeOrLoad(error),
            "the disappeared journal must never become an empty Healthy "
            "journal");
    require(journal.health() == JournalHealth::Indeterminate, error);
    require(!journal.usable(), error);
}

// Mandatory test I: the migration must not rewrite the journal — the file
// identity (device/inode) and content must be preserved across witness
// creation.
void testMigrationDoesNotRewriteJournalFile() {
    TempFile file;
    preparePreWitnessJournal(file.path);
    AtomicTargetState before;
    std::string error;
    require(AtomicFileWriter::captureTargetState(file.path.string(), before,
                                                 &error),
            error);
    std::ifstream stream(file.path, std::ios::binary);
    const std::string contentBefore((std::istreambuf_iterator<char>(stream)),
                                    std::istreambuf_iterator<char>());

    MutationJournal journal(file.path);
    require(journal.initializeOrLoad(error), error);
    require(journal.lifecycleInitialized(), error);

    AtomicTargetState after;
    require(AtomicFileWriter::captureTargetState(file.path.string(), after,
                                                 &error),
            error);
    require(before.identity.device == after.identity.device &&
                before.identity.inode == after.identity.inode,
            "the migration must keep the same journal file (no rewrite)");
    std::ifstream afterStream(file.path, std::ios::binary);
    const std::string contentAfter(
        (std::istreambuf_iterator<char>(afterStream)),
        std::istreambuf_iterator<char>());
    require(contentAfter == contentBefore,
            "the migration must keep the journal content unchanged");
}
// ------------------------------------------------------------ sssd/kerberos -

void testSssdUndoPayloadRoundTrip() {
    TempFile file;
    MutationId id = 0;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        MutationRecord record;
        record.policy =
            PolicyRef{"IDENTITY_ACCESS", "SSSD",
                      "sssd_offline_credentials_expiration"};
        record.resource = "pam/offline_credentials_expiration";
        record.undo = UndoAction{
            MutationBackend::Sssd,
            UndoRemoveSssdManagedSetting{
                "pam", "offline_credentials_expiration", "30"}};
        require(journal.prepareMutation(record, id, error), error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1,
            "sssd record must survive reload");
    const MutationRecord& record = reloaded.records().front();
    require(record.undo.backend == MutationBackend::Sssd,
            "sssd backend must survive reload");
    require(record.resource == "pam/offline_credentials_expiration",
            "sssd resource must survive reload");
    const auto* undo =
        std::get_if<UndoRemoveSssdManagedSetting>(&record.undo.payload);
    require(undo != nullptr, "sssd undo payload must survive reload");
    require(undo->section == "pam" &&
                undo->option == "offline_credentials_expiration" &&
                undo->appliedValue == "30",
            "sssd section/option/appliedValue must survive reload");
}

void testKerberosUndoPayloadRoundTrip() {
    TempFile file;
    MutationId id = 0;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);
        MutationRecord record;
        record.policy =
            PolicyRef{"IDENTITY_ACCESS", "KERBEROS",
                      "kerberos_ticket_lifetime"};
        record.resource = "libdefaults/ticket_lifetime";
        record.undo = UndoAction{
            MutationBackend::Kerberos,
            UndoRestoreKerberosScalar{
                "libdefaults",
                "ticket_lifetime",
                "36000s",
                KerberosBeforeKind::Present,
                "    ticket_lifetime = 8h",
                true}};
        require(journal.prepareMutation(record, id, error), error);
        require(journal.setStatus(id, MutationStatus::Applied, error), error);
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().size() == 1,
            "kerberos record must survive reload");
    const MutationRecord& record = reloaded.records().front();
    require(record.undo.backend == MutationBackend::Kerberos,
            "kerberos backend must survive reload");
    require(record.resource == "libdefaults/ticket_lifetime",
            "kerberos resource must survive reload");
    const auto* undo =
        std::get_if<UndoRestoreKerberosScalar>(&record.undo.payload);
    require(undo != nullptr, "kerberos undo payload must survive reload");
    require(undo->section == "libdefaults" &&
                undo->relation == "ticket_lifetime" &&
                undo->appliedValue == "36000s" &&
                undo->beforeKind == KerberosBeforeKind::Present &&
                undo->beforeRawLine == "    ticket_lifetime = 8h" &&
                undo->sectionExistedBefore,
            "kerberos before-state must survive reload exactly");

    // Missing-kind payload round trip.
    TempFile missingFile;
    {
        MutationJournal journal(missingFile.path);
        std::string error2;
        require(journal.load(error2), error2);
        MutationRecord record2;
        record2.policy =
            PolicyRef{"IDENTITY_ACCESS", "KERBEROS",
                      "kerberos_ticket_lifetime"};
        record2.resource = "libdefaults/ticket_lifetime";
        record2.undo = UndoAction{
            MutationBackend::Kerberos,
            UndoRestoreKerberosScalar{
                "libdefaults",
                "ticket_lifetime",
                "36000s",
                KerberosBeforeKind::Missing,
                {},
                false}};
        MutationId id2 = 0;
        require(journal.prepareMutation(record2, id2, error2), error2);
    }
    MutationJournal reloadedMissing(missingFile.path);
    std::string error3;
    require(reloadedMissing.load(error3), error3);
    const auto* undo2 = std::get_if<UndoRestoreKerberosScalar>(
        &reloadedMissing.records().front().undo.payload);
    require(undo2 != nullptr && undo2->beforeKind ==
                    KerberosBeforeKind::Missing &&
                undo2->beforeRawLine.empty() && !undo2->sectionExistedBefore,
            "kerberos missing before-kind must survive reload");
}

std::string sssdJournalHead(const std::string& resource =
                                "pam/offline_credentials_expiration") {
    return "{\"schema_version\":2,\"next_id\":2,\"records\":[{\"id\":1,"
           "\"policy\":{\"module\":\"IDENTITY_ACCESS\",\"submodule\":\"SSSD\","
           "\"policy\":\"sssd_offline_credentials_expiration\"},\"resource\":\"" +
        resource +
        "\",\"backend\":\"sssd\",\"status\":\"applied\",\"created_at_epoch\":1,"
        "\"updated_at_epoch\":1,\"error\":\"\",\"undo\":{";
}

std::string kerberosJournalHead(const std::string& resource =
                                    "libdefaults/ticket_lifetime") {
    return "{\"schema_version\":2,\"next_id\":2,\"records\":[{\"id\":1,"
           "\"policy\":{\"module\":\"IDENTITY_ACCESS\","
           "\"submodule\":\"KERBEROS\","
           "\"policy\":\"kerberos_ticket_lifetime\"},\"resource\":\"" +
        resource +
        "\",\"backend\":\"kerberos\",\"status\":\"applied\","
        "\"created_at_epoch\":1,"
        "\"updated_at_epoch\":1,\"error\":\"\",\"undo\":{";
}

void requireBrokenIdentityJournalFailsClosed(const std::string& content,
                                             const std::string& description) {
    TempFile file;
    file.write(content);
    MutationJournal journal(file.path);
    std::string error;
    require(!journal.load(error),
            "malformed journal must fail closed: " + description);
    require(!error.empty(), "journal failure must report an error");
}

void testSssdUndoMalformedPayloadsFailClosed() {
    const std::string head = sssdJournalHead();
    const std::string tail = "}}]}";
    const std::string action =
        "\"action\":\"remove_sssd_managed_setting\",\"backend\":\"sssd\",";
    const std::string option =
        "\"section\":\"pam\",\"option\":\"offline_credentials_expiration\",";

    // Backend/payload mismatch: the SSSD action under another backend is
    // rejected; an SSSD backend with a foreign action is rejected too.
    requireBrokenIdentityJournalFailsClosed(
        head + "\"action\":\"remove_sssd_managed_setting\","
               "\"backend\":\"grub\"," + option +
            "\"applied_value\":\"30\"}" + tail,
        "sssd action with wrong backend");
    requireBrokenIdentityJournalFailsClosed(
        head + "\"action\":\"remove_grub_managed_setting\","
               "\"backend\":\"sssd\","
               "\"key\":\"GRUB_TIMEOUT\",\"applied_value\":\"0\"}" + tail,
        "foreign action with sssd backend");
    requireBrokenIdentityJournalFailsClosed(
        head + "\"action\":\"remove_sssd_managed_setting\","
               "\"backend\":\"sssd\"}" + tail,
        "missing payload fields");
    // STRUCTURAL: applied_value must be present and a JSON string.
    requireBrokenIdentityJournalFailsClosed(
        head + action + option + "}" + tail, "missing applied value");
    requireBrokenIdentityJournalFailsClosed(
        head + action + option + "\"applied_value\":5}" + tail,
        "non-string applied value");
    requireBrokenIdentityJournalFailsClosed(
        head + action + option + "\"applied_value\":null}" + tail,
        "null applied value");
    // STRUCTURAL: section/option must be JSON strings (a non-string must
    // fail closed with a loader error, never an uncaught JSON type error).
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":5,\"option\":\"offline_credentials_expiration\","
            "\"applied_value\":\"30\"}" + tail,
        "non-string section");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":null,\"option\":\"offline_credentials_expiration\","
            "\"applied_value\":\"30\"}" + tail,
        "null section");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":\"pam\",\"option\":[],"
            "\"applied_value\":\"30\"}" + tail,
        "non-string option");
    // Invalid section/option syntax.
    requireBrokenIdentityJournalFailsClosed(
        head + action + "\"section\":\"[pam\",\"option\":\"offline_"
                        "credentials_expiration\",\"applied_value\":\"30\"}" +
            tail,
        "invalid section");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":\"pam\",\"option\":\"off line\","
            "\"applied_value\":\"30\"}" + tail,
        "invalid option name");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":\"pam\",\"option\":\"\",\"applied_value\":\"30\"}" +
            tail,
        "empty option name");
    // CR/LF in the applied value.
    requireBrokenIdentityJournalFailsClosed(
        head + action + option + "\"applied_value\":\"3\\n0\"}" + tail,
        "applied value with newline");
    // Resource/payload identity mismatch.
    requireBrokenIdentityJournalFailsClosed(
        sssdJournalHead("pam/other_option") + action + option +
            "\"applied_value\":\"30\"}" + tail,
        "resource/option mismatch");
}

void testKerberosUndoMalformedPayloadsFailClosed() {
    const std::string head = kerberosJournalHead();
    const std::string tail = "}}]}";
    const std::string action =
        "\"action\":\"restore_kerberos_scalar\",\"backend\":\"kerberos\",";
    const std::string section =
        "\"section\":\"libdefaults\",\"relation\":\"ticket_lifetime\",";

    // Backend/payload mismatch.
    requireBrokenIdentityJournalFailsClosed(
        head + "\"action\":\"restore_kerberos_scalar\",\"backend\":\"sssd\"," +
            section + "\"applied_value\":\"36000s\",\"before_kind\":"
                      "\"missing\",\"before_raw_line\":\"\","
                      "\"section_existed_before\":false}" + tail,
        "kerberos action with wrong backend");
    requireBrokenIdentityJournalFailsClosed(
        head + action + "\"section\":\"libdefaults\"}" + tail,
        "missing payload fields");
    // Wrong JSON types.
    requireBrokenIdentityJournalFailsClosed(
        head + action + section + "\"applied_value\":5,"
                                  "\"before_kind\":\"missing\","
                                  "\"before_raw_line\":\"\","
                                  "\"section_existed_before\":false}" + tail,
        "non-string applied value");
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"before_kind\":\"missing\",\"before_raw_line\":5,"
            "\"section_existed_before\":false}" + tail,
        "non-string before_raw_line");
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"before_kind\":5,\"before_raw_line\":\"\","
            "\"section_existed_before\":false}" + tail,
        "non-string before_kind");
    // STRUCTURAL: section/relation must be JSON strings (a non-string must
    // fail closed with a loader error, never an uncaught JSON type error).
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":5,\"relation\":\"ticket_lifetime\","
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "non-string section");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":null,\"relation\":\"ticket_lifetime\","
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "null section");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":\"libdefaults\",\"relation\":{},"
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "non-string relation");
    // Missing required fields.
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"before_kind\":\"missing\",\"before_raw_line\":\"\"}" + tail,
        "missing section_existed_before");
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36000s\",\"before_raw_line\":\"\","
            "\"section_existed_before\":false}" + tail,
        "missing before_kind");
    requireBrokenIdentityJournalFailsClosed(
        head + action + "\"section\":\"libdefaults\"}" + tail,
        "missing payload fields entirely");
    // Invalid section/option.
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":\"\",\"relation\":\"ticket_lifetime\","
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "empty section");
    requireBrokenIdentityJournalFailsClosed(
        head + action +
            "\"section\":\"libdefaults\",\"relation\":\"tick et\","
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "invalid relation name");
    // Invalid before_kind value.
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36000s\",\"before_kind\":\"bogus\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "unknown before_kind");
    // beforeRawLine/sectionExistedBefore consistency rules.
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"ticket_lifetime = 8h\","
            "\"section_existed_before\":false}" + tail,
        "raw line with missing before-kind");
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36000s\",\"before_kind\":\"present\","
            "\"before_raw_line\":\"\",\"section_existed_before\":true}" + tail,
        "empty raw line with present before-kind");
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36000s\",\"before_kind\":\"present\","
            "\"before_raw_line\":\"ticket_lifetime = 8h\","
            "\"section_existed_before\":false}" + tail,
        "present before-kind without section flag");
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36000s\",\"before_kind\":\"present\","
            "\"before_raw_line\":\"ticket_lifetime\\r = 8h\","
            "\"section_existed_before\":true}" + tail,
        "CR in raw before line");
    // CR in the applied value.
    requireBrokenIdentityJournalFailsClosed(
        head + action + section +
            "\"applied_value\":\"36\\n000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "applied value with newline");
    // Resource/payload identity mismatch.
    requireBrokenIdentityJournalFailsClosed(
        kerberosJournalHead("libdefaults/other") + action + section +
            "\"applied_value\":\"36000s\",\"before_kind\":\"missing\","
            "\"before_raw_line\":\"\",\"section_existed_before\":false}" + tail,
        "resource/relation mismatch");
}

void testSssdKerberosWriterLoaderParity() {
    // The writer must reject everything the loader rejects, and none of the
    // rejected records may ever be persisted.
    TempFile file;
    {
        MutationJournal journal(file.path);
        std::string error;
        require(journal.load(error), error);

        MutationRecord record;
        record.policy =
            PolicyRef{"IDENTITY_ACCESS", "SSSD",
                      "sssd_offline_credentials_expiration"};
        record.resource = "pam/offline_credentials_expiration";
        // CR in the applied value.
        record.undo = UndoAction{
            MutationBackend::Sssd,
            UndoRemoveSssdManagedSetting{
                "pam", "offline_credentials_expiration", "3\n0"}};
        require(!journal.prepareMutation(record, record.id, error),
                "writer must reject CR in sssd applied value");
        // Resource/payload mismatch.
        record.resource = "pam/other";
        record.undo = UndoAction{
            MutationBackend::Sssd,
            UndoRemoveSssdManagedSetting{
                "pam", "offline_credentials_expiration", "30"}};
        require(!journal.prepareMutation(record, record.id, error),
                "writer must reject sssd resource/payload mismatch");
        // Backend/payload type mismatch.
        record.resource = "pam/offline_credentials_expiration";
        record.undo = UndoAction{
            MutationBackend::Sssd,
            UndoRemoveGrubManagedSetting{
                "pam/offline_credentials_expiration", "30"}};
        require(!journal.prepareMutation(record, record.id, error),
                "writer must reject sssd backend/payload type mismatch");

        MutationRecord kerberosRecord;
        kerberosRecord.policy =
            PolicyRef{"IDENTITY_ACCESS", "KERBEROS",
                      "kerberos_ticket_lifetime"};
        kerberosRecord.resource = "libdefaults/ticket_lifetime";
        // Empty applied value.
        kerberosRecord.undo = UndoAction{
            MutationBackend::Kerberos,
            UndoRestoreKerberosScalar{
                "libdefaults", "ticket_lifetime", "",
                KerberosBeforeKind::Missing, {}, false}};
        require(!journal.prepareMutation(kerberosRecord, kerberosRecord.id,
                                         error),
                "writer must reject empty kerberos applied value");
        // Raw line with a missing before-kind.
        kerberosRecord.undo = UndoAction{
            MutationBackend::Kerberos,
            UndoRestoreKerberosScalar{
                "libdefaults", "ticket_lifetime", "36000s",
                KerberosBeforeKind::Missing, "ticket_lifetime = 8h", false}};
        require(!journal.prepareMutation(kerberosRecord, kerberosRecord.id,
                                         error),
                "writer must reject raw line with missing before-kind");
        // Present before-kind without the section flag.
        kerberosRecord.undo = UndoAction{
            MutationBackend::Kerberos,
            UndoRestoreKerberosScalar{
                "libdefaults", "ticket_lifetime", "36000s",
                KerberosBeforeKind::Present, "ticket_lifetime = 8h", false}};
        require(!journal.prepareMutation(kerberosRecord, kerberosRecord.id,
                                         error),
                "writer must reject present before-kind without section flag");
        // Kerberos resource/payload mismatch.
        kerberosRecord.resource = "libdefaults/other";
        kerberosRecord.undo = UndoAction{
            MutationBackend::Kerberos,
            UndoRestoreKerberosScalar{
                "libdefaults", "ticket_lifetime", "36000s",
                KerberosBeforeKind::Missing, {}, false}};
        require(!journal.prepareMutation(kerberosRecord, kerberosRecord.id,
                                         error),
                "writer must reject kerberos resource/payload mismatch");
    }
    MutationJournal reloaded(file.path);
    std::string error;
    require(reloaded.load(error), error);
    require(reloaded.records().empty(),
            "rejected records must never be persisted");
}

void testSudoGlobalJournalContract() {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.load(error), error);
    MutationRecord record;
    record.policy = {"DAC", "SudoEdit", "sudo_passwd_tries"};
    record.resource = "passwd_tries";
    record.undo = {MutationBackend::Sudo, UndoReleaseSudoGlobalDefault{
        "passwd_tries", "Defaults passwd_tries=3", "",
        fic::sudoers::generateSudoWrapperMutationId(0), false, ""}};
    MutationId id = 0;
    for (const std::string field : {"route", "backend", "line", "separator", "container"}) {
        auto invalid = record;
        auto& payload = std::get<UndoReleaseSudoGlobalDefault>(invalid.undo.payload);
        if (field == "route") invalid.policy.policyName = "sudo_timeout";
        if (field == "backend") invalid.undo.backend = MutationBackend::Sysctl;
        if (field == "line") payload.appliedLine += "\nDefaults !authenticate";
        if (field == "separator") payload.addedSeparator = true;
        if (field == "container") payload.containerId = "guessed";
        require(!journal.prepareMutation(invalid, id, error), "invalid SUDO ownership admitted: " + field);
    }
    require(journal.prepareMutation(record, id, error), error);
    require(journal.setStatus(id, MutationStatus::Applied, error), error);
    MutationJournal restarted(file.path);
    require(restarted.load(error), error);
    const auto active = restarted.activeRecords(record.policy);
    require(active.size() == 1 && active.front().id == id, "SUDO global roundtrip lost identity");
    const auto original = nlohmann::json::parse(file.read());
    for (const std::string field : {"key", "applied_line", "previous_line", "container_id",
                                    "separator_prefix_digest", "added_separator"}) {
        auto malformed = original;
        malformed["records"][0]["undo"].erase(field);
        file.write(malformed.dump());
        MutationJournal rejected(file.path);
        require(!rejected.load(error), "SUDO loader accepted missing ownership field: " + field);
    }
}

void testSshMultiFilePublicationContract() {
    TempFile file;MutationJournal journal(file.path);std::string error;
    require(journal.initializeOrLoad(error),error);
    auto record=preparedSshRecord();auto& old=std::get<UndoRemoveSshManagedPolicy>(record.undo.payload);
    old.disabledMutationIds.clear();MutationId id=0;
    require(journal.prepareMutation(record,id,error)&&journal.setStatus(id,MutationStatus::Applied,error),error);
    auto target=old;target.ownershipVersion=1;target.appliedValue="2323";
    target.includedWrappers["/etc/ssh/sshd_config.d/10.conf"]["created-id"]=std::string(64,'c');
    const auto main=record.resource.substr(4,record.resource.rfind(':')-4);
    AtomicTargetState mainState,fragment;mainState.identity={1,2};mainState.mode=0644;mainState.content="main target";
    fragment=mainState;fragment.identity.inode=3;fragment.content="fragment target";
    SshPlannedFilePublication m,f;m.before={1,1,0644,0,0,std::string(64,'a'),true};m.targetSha256=fic::core::ContentDigest::sha256Hex(mainState.content);m.replacement=true;
    f=m;f.before.inode=4;f.targetSha256=fic::core::ContentDigest::sha256Hex(fragment.content);
    {
        TempFile fresh;MutationJournal first(fresh.path);MutationId initial=0;
        require(first.initializeOrLoad(error)&&first.prepareSshPortInitial(record.policy,main,target,
            {{main,m},{"/etc/ssh/sshd_config.d/10.conf",f}},initial,error),error);
        MutationJournal restored(fresh.path);require(restored.initializeOrLoad(error),error);
        const auto& p=std::get<UndoRemoveSshManagedPolicy>(restored.records()[0].undo.payload);
        require(p.transition&&p.transition->initial&&p.transition->previous.value.empty()&&
            p.transition->target.includedWrappers==target.includedWrappers,"initial plan invents previous ownership");
        require(!restored.setStatus(initial,MutationStatus::Applied,error)&&!restored.abortSshTransitionNoEffect(initial,error)&&!restored.discard(initial,error),"initial Prepared escaped typed proof");
        require(restored.noteSshFileAttempt(initial,main,error),error);
        require(!restored.abortSshPortNoEffect(initial,{},error),"unknown writer effect was inferred absent");
        require(restored.abortSshPortNoEffect(initial,{main},error)&&restored.records().empty(),"inline NotInstalled proof did not discard initial intent");
    }
    auto attempted=m;attempted.attempted=true;const auto beforeAttempt=file.read();
    require(!journal.beginSshPortChange(id,target,{{main,attempted},{"/etc/ssh/sshd_config.d/10.conf",f}},false,error)&&file.read()==beforeAttempt,
        "new operation adopted observed/historical publication state");
    require(journal.beginSshPortChange(id,target,{{main,m},{"/etc/ssh/sshd_config.d/10.conf",f}},false,error),error);
    require(journal.noteSshFileAttempt(id,main,error),error);
    require(!journal.abortSshTransitionNoEffect(id,error)&&!journal.abortSshPortNoEffect(id,{},error),"attempted multi-file operation was discarded");
    require(journal.abortSshPortNoEffect(id,{main},error)&&journal.records()[0].status==MutationStatus::Applied&&
        std::get<UndoRemoveSshManagedPolicy>(journal.records()[0].undo.payload).includedWrappers.empty(),"inline no-effect abort lost predecessor ownership");
    require(journal.beginSshPortChange(id,target,{{main,m},{"/etc/ssh/sshd_config.d/10.conf",f}},false,error)&&journal.noteSshFileAttempt(id,main,error),error);
    MutationJournal restarted(file.path);require(restarted.initializeOrLoad(error),error);
    auto p=std::get<UndoRemoveSshManagedPolicy>(restarted.records()[0].undo.payload);
    require(p.transition&&p.transition->version==3&&p.transition->files.size()==2&&p.transition->files.at(main).attempted,
        "restart lost complete plan/unknown publication");
    require(journal.noteSshFilePublication(id,main,mainState,true,error),error);
    require(!journal.noteSshPublication(id,mainState,true,error),"partial publication advanced common phase");
    require(journal.noteSshFileAttempt(id,"/etc/ssh/sshd_config.d/10.conf",error)&&
        journal.noteSshFilePublication(id,"/etc/ssh/sshd_config.d/10.conf",fragment,true,error)&&
        journal.noteSshPublication(id,mainState,true,error),error);
    const std::map<std::string,std::string> facts{{"inputs","Proven"},{"semantics","Proven"},{"persistent","Proven"},
        {"readiness","true"},{"unit","ssh.service"},{"InvocationID","fixture-invocation"},{"MainPID","42"}};
    require(journal.noteSshRuntime(id,true,facts,error)&&journal.commitSshRefresh(id,error),error);
    MutationJournal final(file.path);require(final.initializeOrLoad(error),error);
    const auto& complete=std::get<UndoRemoveSshManagedPolicy>(final.records()[0].undo.payload);
    require(complete.includedWrappers==target.includedWrappers&&complete.transition->files.size()==2,"per-file creation authority lost");
    const auto good=nlohmann::json::parse(file.read());
    for(const auto& change:{std::string("version"),std::string("fingerprint"),std::string("duplicate-id")}) {
        auto broken=good;auto& undo=broken["records"][0]["undo"];
        if(change=="version")undo["included_wrappers"]["version"]=2u;
        if(change=="fingerprint")undo["included_wrappers"]["files"]["/etc/ssh/sshd_config.d/10.conf"]["created-id"]="bad";
        if(change=="duplicate-id")undo["included_wrappers"]["files"]["/etc/ssh/sshd_config.d/20.conf"]["created-id"]=std::string(64,'c');
        file.write(broken.dump());MutationJournal rejected(file.path);require(!rejected.load(error),"malformed multi-file authority accepted: "+change);
    }
}

void testSshTypedRefreshPreviousTargetAndAbort() {
    TempFile file;MutationJournal journal(file.path);std::string error;
    require(journal.initializeOrLoad(error),error);
    auto record=preparedSshRecord();auto& old=std::get<UndoRemoveSshManagedPolicy>(record.undo.payload);
    old.disabledMutationIds.clear();MutationId id=0;
    require(journal.prepareMutation(record,id,error)&&journal.setStatus(id,MutationStatus::Applied,error),error);
    auto target=old;target.appliedValue="2323";target.ownershipVersion=1;
    require(journal.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),error),error);
    const auto& p=std::get<UndoRemoveSshManagedPolicy>(journal.records().front().undo.payload);
    require(journal.records().front().status==MutationStatus::Prepared&&p.appliedValue==old.appliedValue&&
        p.transition&&p.transition->previous.value==old.appliedValue&&p.transition->target.value=="2323","prepared refresh replaced old permission");
    const auto bytes=file.read();
    require(!journal.setStatus(id,MutationStatus::Applied,error)&&!journal.discard(id,error)&&
        !journal.commitSshRefresh(id,error)&&!journal.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),error),"unresolved transition escaped typed gate");
    require(file.read()==bytes,"rejected transition operation changed journal");
    MutationJournal reloaded(file.path);require(reloaded.initializeOrLoad(error),error);
    require(reloaded.records().front().status==MutationStatus::Prepared,"restart automatically resolved Prepared");
    require(journal.abortSshTransitionNoEffect(id,error),error);
    const auto& restored=std::get<UndoRemoveSshManagedPolicy>(journal.records().front().undo.payload);
    require(journal.records().front().id==id&&journal.records().size()==1&&journal.records().front().status==MutationStatus::Applied&&
        restored.appliedValue==old.appliedValue&&!restored.transition&&restored.ownershipVersion==0,"no-effect abort lost/adopted old ownership");
}
void testSshTypedRefreshPublicationRuntimeCommit() {
    TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);
    auto r=preparedSshRecord();auto& p=std::get<UndoRemoveSshManagedPolicy>(r.undo.payload);p.disabledMutationIds.clear();
    MutationId id=0;require(j.prepareMutation(r,id,e)&&j.setStatus(id,MutationStatus::Applied,e),e);
    auto target=p;target.appliedValue="2323";target.ownershipVersion=1;
    AtomicTargetState installed;installed.content="owned target\n";installed.identity={1,2};installed.mode=0644;
    require(j.beginSshRefresh(id,target,std::string(64,'a'),fic::core::ContentDigest::sha256Hex(installed.content),e),e);
    require(j.noteSshPublication(id,installed,false,e),e);
    require(!j.abortSshTransitionNoEffect(id,e)&&!j.commitSshRefresh(id,e),"published transition was discarded or committed");
    const auto checkRestartGate=[&] {
        MutationJournal restarted(file.path);require(restarted.initializeOrLoad(e),e);
        const auto& saved=std::get<UndoRemoveSshManagedPolicy>(restarted.records()[0].undo.payload);
        require(restarted.records()[0].status==MutationStatus::Prepared&&saved.appliedValue==p.appliedValue&&
            saved.transition&&saved.transition->publication&&
            !restarted.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),e)&&
            !restarted.setStatus(id,MutationStatus::RolledBack,e)&&!restarted.discard(id,e),
            "restart or generic writer resolved uncertain publication");
    };
    checkRestartGate();
    require(j.noteSshPublication(id,installed,true,e),e);
    checkRestartGate();
    require(!j.noteSshRuntime(id,true,{},e),"missing runtime facts accepted");
    const std::map<std::string,std::string> facts{{"inputs","Proven"},{"semantics","Proven"},{"persistent","Proven"},
        {"readiness","true"},{"unit","ssh.service"},{"InvocationID","fixture-invocation"},{"MainPID","42"}};
    require(j.noteSshRuntime(id,true,facts,e),e);
    require(std::get<UndoRemoveSshManagedPolicy>(j.records()[0].undo.payload).appliedValue==p.appliedValue,"runtime checkpoint prematurely replaced old ownership");
    const auto verifiedBytes=file.read();
    breakPersist(file);
    require(!j.commitSshRefresh(id,e),"failed final journal write reported success");
    restorePersist(file);
    require(file.read()==verifiedBytes&&j.records()[0].status==MutationStatus::Prepared&&
        std::get<UndoRemoveSshManagedPolicy>(j.records()[0].undo.payload).appliedValue==p.appliedValue,
        "failed finalization replaced old authority");
    MutationJournal crashed(file.path);require(crashed.initializeOrLoad(e),e);
    require(crashed.records()[0].status==MutationStatus::Prepared&&
        !crashed.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),e),
        "restart automatically completed runtime-verified but uncommitted transition");
    require(j.commitSshRefresh(id,e),e);
    MutationJournal again(file.path);require(again.initializeOrLoad(e),e);
    const auto& now=std::get<UndoRemoveSshManagedPolicy>(again.records()[0].undo.payload);
    require(again.records()[0].id==id&&again.records()[0].status==MutationStatus::Applied&&now.appliedValue=="2323"&&
        now.transition->phase==SshTransitionPhase::Completed&&now.transition->previous.value==p.appliedValue&&now.ownershipVersion==1,"atomic refresh finalization lost previous/target facts");
    auto document=nlohmann::json::parse(file.read());const auto valid=document;
    for(const auto* field:{"phase","intent","version"}) {
        document=valid;document["records"][0]["undo"]["transition"][field]="unknown";
        file.write(document.dump());MutationJournal bad(file.path);require(!bad.load(e),"malformed operation contract loaded");
    }
    for(const auto* corruption:{"identity","target-value","old-permission","publication-sha","durability","readiness","runtime-identity"}) {
        document=valid;auto& record=document["records"][0];auto& undo=record["undo"];auto& t=undo["transition"];
        const std::string kind=corruption;
        if(kind=="identity")record["policy"]["policy"]="ssh_other";
        if(kind=="target-value")t["target"]["value"]="24";
        if(kind=="old-permission")undo["applied_value"]=p.appliedValue;
        if(kind=="publication-sha")t["publication"]["sha256"]=std::string(64,'c');
        if(kind=="durability")t["publication"]["durable"]=false;
        if(kind=="readiness")t["runtime_facts"]["readiness"]="false";
        if(kind=="runtime-identity")t["runtime_facts"].erase("InvocationID");
        file.write(document.dump());MutationJournal bad(file.path);require(!bad.load(e),"inconsistent SSH transition loaded: "+kind);
    }
    document=valid;document["schema_version"]=2;file.write(document.dump());MutationJournal disguised(file.path);
    require(!disguised.load(e),"schema2 accepted schema3 ownership extension");
    document=valid;document["schema_version"]=4294967299ULL;file.write(document.dump());MutationJournal truncatedVersion(file.path);
    require(!truncatedVersion.load(e),"unknown 64-bit schema version truncated into schema3");
}
void testSshTypedRefreshLegacyAndFailureBoundaries() {
    TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);MutationId id=0;
    auto r=preparedSshRecord();require(j.prepareMutation(r,id,e)&&j.setStatus(id,MutationStatus::Applied,e),e);
    auto target=std::get<UndoRemoveSshManagedPolicy>(r.undo.payload);target.appliedValue="2323";target.ownershipVersion=1;
    target.wrapperFingerprints[target.disabledMutationIds[0]]=std::string(64,'a');
    const auto before=file.read();
    require(!j.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),e)&&file.read()==before,"legacy bodies were silently fingerprint-enrolled");
    auto legacy=nlohmann::json::parse(before);legacy["schema_version"]=2;file.write(legacy.dump());
    MutationJournal old(file.path);const auto oldBytes=file.read();require(old.initializeOrLoad(e),e);
    require(file.read()==oldBytes&&std::get<UndoRemoveSshManagedPolicy>(old.records()[0].undo.payload).wrapperFingerprints.empty(),"legacy read rewrote/enrolled proof");
}
void testSshTypedRefreshPersistFailure() {
    TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);
    auto r=preparedSshRecord();auto& p=std::get<UndoRemoveSshManagedPolicy>(r.undo.payload);p.disabledMutationIds.clear();
    MutationId id=0;require(j.prepareMutation(r,id,e)&&j.setStatus(id,MutationStatus::Applied,e),e);
    auto target=p;target.appliedValue="2323";target.ownershipVersion=1;const auto bytes=file.read();
    breakPersist(file);
    require(!j.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),e),"begin must report failed persist");
    restorePersist(file);
    require(file.read()==bytes&&j.records()[0].status==MutationStatus::Applied,"failed begin changed old permission");
    AtomicFileWriter::setDirectoryFsyncHookForTests([&](const std::string& path){return path!=file.path.string();});
    const bool result=j.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),e);
    AtomicFileWriter::setDirectoryFsyncHookForTests({});
    require(!result&&!j.usable(),"post-rename uncertainty must poison journal");
    require(j.initializeOrLoad(e),e);
    require(j.records()[0].status==MutationStatus::Prepared&&!j.beginSshRefresh(id,target,std::string(64,'a'),std::string(64,'b'),e),"restart bypassed unresolved transition");
}

void testSshReleaseRequiresDisableAcknowledgement() {
    TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);
    auto r=preparedSshRecord();const auto old=std::get<UndoRemoveSshManagedPolicy>(r.undo.payload);
    MutationId id=0;require(j.prepareMutation(r,id,e)&&j.setStatus(id,MutationStatus::Applied,e),e);
    AtomicTargetState target;target.content="foreign configuration after release\n";target.identity={1,2};target.mode=0644;
    require(j.beginSshRelease(id,std::string(64,'a'),fic::core::ContentDigest::sha256Hex(target.content),true,e),e);
    require(!j.commitSshRelease(id,e)&&!j.setStatus(id,MutationStatus::RolledBack,e),"unverified release resolved");
    require(j.noteSshPublication(id,target,true,e),e);
    const std::map<std::string,std::string> facts{{"inputs","Proven"},{"semantics","Proven"},{"persistent","Proven"},
        {"readiness","true"},{"status","Success"},{"unit","ssh.service"},{"InvocationID",std::string(32,'a')},{"MainPID","42"},{"offline","false"}};
    require(j.noteSshRuntime(id,true,facts,e)&&j.finishSshReleaseVerification(id,e),e);
    require(!j.commitSshRefresh(id,e)&&!j.discard(id,e)&&!j.setStatus(id,MutationStatus::RolledBack,e),"awaiting DISABLE bypassed typed gate");
    MutationJournal restarted(file.path);require(restarted.initializeOrLoad(e),e);
    const auto& awaiting=std::get<UndoRemoveSshManagedPolicy>(restarted.records()[0].undo.payload);
    require(sshReleaseAwaitingDisable(awaiting)&&restarted.records()[0].status==MutationStatus::Prepared&&awaiting.appliedValue==old.appliedValue&&
        awaiting.ownershipVersion==0&&awaiting.wrapperFingerprints.empty(),"restart/adoption changed legacy release intent");
    const auto bytes=file.read();breakPersist(file);require(!j.commitSshRelease(id,e),"failed acknowledgement write accepted");restorePersist(file);
    require(file.read()==bytes&&sshReleaseAwaitingDisable(std::get<UndoRemoveSshManagedPolicy>(j.records()[0].undo.payload)),"failed ack lost pending intent");
    require(j.commitSshRelease(id,e),e);MutationJournal final(file.path);require(final.initializeOrLoad(e),e);
    require(final.records()[0].status==MutationStatus::RolledBack&&!sshTransitionPending(std::get<UndoRemoveSshManagedPolicy>(final.records()[0].undo.payload)),"verified+acknowledged release not finalized");
    auto doc=nlohmann::json::parse(file.read());doc["records"][0]["undo"]["transition"]["target"]=nlohmann::json::object();
    file.write(doc.dump());MutationJournal malformed(file.path);require(!malformed.load(e),"release accepted non-null ownership target");
}

void testSystemOnlyFaillockCompatibility() {
    using fic::identity::pam::checkMfaFaillockCompatibility;
    using fic::platform::PamFaillockStrategy;
    TempFile file; MutationJournal journal(file.path); std::string error;
    require(journal.initializeOrLoad(error),error);
    MutationRecord record;
    record.policy={"IDENTITY_ACCESS","PAM","mfa_required"};
    record.resource="capability/mfa_required";
    record.undo.backend=MutationBackend::Pam;
    UndoDisablePamCapability undo;
    undo.capability="mfa_required";
    undo.activationIdentifiers={"fic-mfa-before","fic-mfa-empty-password-guard","fic-mfa-after"};
    record.undo.payload=undo;
    MutationId id=0; require(journal.prepareMutation(record,id,error),error);
    unsigned proofs=0;
    const fic::identity::pam::SystemMfaFaillockProof proof=[&](const auto&,auto requested,auto&) {
        ++proofs; return requested==PamFaillockStrategy::PreauthRequired;
    };
    require(!checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error,proof)&&proofs==0,
            "Prepared System-only owner admitted faillock reapply");
    require(journal.setStatus(id,MutationStatus::Applied,error),error);
    require(!checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error),
            "System-only owner accepted absent topology proof");
    const auto before=file.read();
    require(checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error,proof),
            "proven System-only unchanged reapply refused");
    for (auto requested:{std::optional<PamFaillockStrategy>{},
                        std::optional{PamFaillockStrategy::PreauthRequisite},
                        std::optional{PamFaillockStrategy::Authsucc}})
        require(!checkMfaFaillockCompatibility(journal,requested,error,proof),
                "System-only owner admitted presence/strategy change");
    const fic::identity::pam::SystemMfaFaillockProof noFaillock=[](const auto&,auto requested,auto&) {
        return !requested;
    };
    require(checkMfaFaillockCompatibility(journal,std::nullopt,error,noFaillock) &&
            !checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error,noFaillock),
            "System-only owner without faillock admitted a presence change");
    require(file.read()==before,"read-only compatibility proof changed journal");
    const fic::identity::pam::SystemMfaFaillockProof unproven=[](const auto&,auto,auto&){return false;};
    require(!checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error,unproven),
            "unproven System topology admitted reapply");
    require(journal.setStatus(id,MutationStatus::RollbackFailed,error),error);
    require(!checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error,proof),
            "unfinished System release admitted reapply");
    require(journal.setStatus(id,MutationStatus::RolledBack,error),error);
    require(checkMfaFaillockCompatibility(journal,PamFaillockStrategy::Authsucc,error),
            "released MFA continued pinning faillock");
}

// Only the target record's update timestamp is mutable audit metadata. Keep
// every other record/document field in the semantic equality assertion.
nlohmann::json withoutRecordUpdate(const std::string& document, MutationId id) {
    auto parsed = nlohmann::json::parse(document);
    bool found = false;
    for (auto& record : parsed["records"]) {
        if (record.at("id").get<MutationId>() == id) {
            require(record.erase("updated_at_epoch") == 1, "missing update timestamp");
            found = true;
        }
    }
    require(found, "timestamp comparison target is missing");
    return parsed;
}

void testSshMfaPublicationAndReleaseOrder() {
    for (const bool uninstall : {false,true}) {
    TempFile file;
    MutationJournal journal(file.path);
    std::string error;
    require(journal.initializeOrLoad(error), error);
    const auto sha = fic::core::ContentDigest::sha256Hex;
    AtomicTargetState slot{{1, 11}, "staged auth", 0644, 0, 0};
    AtomicTargetState service{{1, 12}, "staged service", 0644, 0, 0};
    AtomicTargetState installed{{1, 13}, "SSH with MFA", 0644, 0, 0};
    AtomicTargetState released{{1, 14}, "SSH without MFA", 0644, 0, 0};
    UndoReleaseSshMfa intent;
    intent.faillock="preauth_required";
    intent.service.targetSha256 = sha(service.content);
    intent.authSlot.targetSha256 = sha(slot.content);
    intent.beforeSshSha256 = sha(released.content);
    intent.targetSshSha256 = sha(installed.content);
    MutationId id = 0;
    for (const auto* strategy : {"","preauth_required","preauth_requisite"}) {
        intent.faillock=strategy;
        require(journal.prepareSshMfa(intent,id,error),error);
        MutationJournal roundtrip(file.path);
        require(roundtrip.initializeOrLoad(error) &&
            std::get<UndoReleaseSshMfa>(roundtrip.records().front().undo.payload).faillock==strategy,
            "SSH faillock strategy changed across journal restart");
        require(journal.abortSshMfaNoEffect(id,error),error);
    }
    intent.faillock="authsucc";
    const auto unsupportedBefore=file.read();
    require(!journal.prepareSshMfa(intent,id,error) && file.read()==unsupportedBefore && journal.records().empty(),
            "unsupported authsucc mutated SSH journal");
    intent.faillock="preauth_required";
    if (!uninstall) {
        TempFile mixedFile;
        MutationJournal mixedJournal(mixedFile.path);
        require(mixedJournal.initializeOrLoad(error),error);
        auto mixedIntent = intent;
        mixedIntent.sssd = true;
        mixedIntent.experimentalGeneration = 42;
        MutationId mixedId{};
        require(mixedJournal.prepareSshMfa(mixedIntent,mixedId,error),error);
        require(mixedJournal.noteSshMfaPamReceipt(mixedId,false,slot,false,error) &&
                mixedJournal.noteSshMfaPamReceipt(mixedId,false,slot,true,error) &&
                mixedJournal.noteSshMfaPamReceipt(mixedId,true,service,false,error) &&
                mixedJournal.noteSshMfaPamReceipt(mixedId,true,service,true,error) &&
                mixedJournal.noteSshMfaPublication(mixedId,installed,true,error),error);
        std::map<std::string,std::string> mixedFacts{{"inputs","Proven"},{"semantics","Proven"},
            {"persistent","Proven"},{"status","Success"},{"readiness","true"},{"unit","ssh.service"},
            {"InvocationID",std::string(32,'a')},{"MainPID","42"},{"mfa_reference",std::string(64,'b')}};
        const auto prepared = mixedFile.read();
        require(!mixedJournal.commitSshMfaEnable(mixedId,mixedFacts,error) && mixedFile.read() == prepared,
                "mixed SSH owner accepted publication without a scope proof");
        mixedFacts["mixed_identity_profile"] = std::string(64,'c');
        require(mixedJournal.commitSshMfaEnable(mixedId,mixedFacts,error),error);
        MutationJournal mixedReload(mixedFile.path);
        require(mixedReload.validatePersistentStateReadOnly(error) && mixedReload.records().size() == 1,error);
        const auto& mixed = std::get<UndoReleaseSshMfa>(mixedReload.records().front().undo.payload);
        require(mixed.sssd && mixed.experimentalGeneration == 42 && mixed.runtimeFacts == mixedFacts,
                "experimental mixed SSH proof lost scope or generation on reload");
        mixedFacts["mfa_reference"] = std::string(64,'d');
        require(mixedReload.refreshExperimentalSshMfa(mixedId,42,mixedFacts,error),error);
        const auto applied = mixedFile.read();
        mixedFacts["mixed_identity_profile"] = std::string(64,'e');
        require(!mixedReload.refreshExperimentalSshMfa(mixedId,42,mixedFacts,error) && mixedFile.read() == applied,
                "SSH refresh adopted a different mixed identity profile");
    }
    require(journal.prepareSshMfa(intent, id, error), error);
    using fic::identity::pam::checkMfaFaillockCompatibility;
    using fic::platform::PamFaillockStrategy;
    require(!checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error) &&
            error.find("RecoveryRequired")!=std::string::npos,"partial enable accepted faillock mutation");
    require(!journal.noteSshMfaPublication(id, installed, true, error), "SSH published before PAM");
    require(!journal.noteSshMfaPamReceipt(id, true, service, false, error), "service prepared before slot");
    require(journal.noteSshMfaPamReceipt(id, false, slot, false, error), error);
    require(!journal.abortSshMfaNoEffect(id, error) && !journal.discard(id, error),
            "prepared inode authority lost");
    MutationJournal afterCrash(file.path);
    require(afterCrash.initializeOrLoad(error), error);
    const auto& recovered = std::get<UndoReleaseSshMfa>(afterCrash.records().front().undo.payload);
    require(recovered.authSlot.receipt && recovered.authSlot.receipt->inode == slot.identity.inode &&
            !recovered.authSlot.receipt->durable, "prepared inode receipt changed across restart");
    auto foreign = slot;
    ++foreign.identity.inode;
    require(!journal.noteSshMfaPamReceipt(id, false, foreign, true, error), "foreign PAM inode adopted");
    require(journal.noteSshMfaPamReceipt(id, false, slot, true, error), error);
    require(journal.noteSshMfaPamReceipt(id, true, service, false, error), error);
    require(journal.noteSshMfaPamReceipt(id, true, service, true, error), error);
    MutationJournal afterPam(file.path);
    require(afterPam.initializeOrLoad(error) && !afterPam.prepareSshMfa(intent, id, error),
            "repeat enable adopted partially published PAM ownership");
    std::map<std::string, std::string> facts{{"inputs", "Proven"}, {"semantics", "Proven"},
        {"persistent", "Proven"}, {"readiness", "true"}, {"status", "Success"}, {"unit", "ssh.service"},
        {"InvocationID", std::string(32, 'a')}, {"MainPID", "42"}, {"mfa_reference", std::string(64, 'b')}};
    require(!journal.commitSshMfaEnable(id, facts, error) && !journal.setStatus(id, MutationStatus::Applied, error),
            "enabled ownership without SSH publication");
    require(journal.noteSshMfaPublication(id, installed, true, error), error);
    const auto pending = file.read();
    breakPersist(file);
    require(!journal.commitSshMfaEnable(id, facts, error), "failed finalization accepted");
    restorePersist(file);
    require(file.read() == pending &&
            std::get<UndoReleaseSshMfa>(journal.records().front().undo.payload).phase == SshMfaPhase::PreparingEnable,
            "journal finalization failure lost durable work");
    require(!journal.commitSshMfaEnable(id, {}, error) && journal.commitSshMfaEnable(id, facts, error), error);
    require(journal.proveCurrentSshMfaAuthority(error), error);
    require(checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error),
            "unchanged strategy blocked under active private ownership");
    require(!checkMfaFaillockCompatibility(journal,std::nullopt,error) &&
            !checkMfaFaillockCompatibility(journal,PamFaillockStrategy::Authsucc,error) &&
            !checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequisite,error),
            "active private SSH owner did not pin faillock contract");
    // Control timestamps through the persisted fixture and reload, without
    // sleeps, wall-clock changes or a production clock seam.
    auto timestamped = nlohmann::json::parse(file.read());
    timestamped["records"][0]["created_at_epoch"] = 1;
    timestamped["records"][0]["updated_at_epoch"] = 1;
    file.write(timestamped.dump());
    require(journal.initializeOrLoad(error), error);
    const auto applied = file.read();
    auto modified = nlohmann::json::parse(applied);
    modified["records"] = nlohmann::json::array();
    file.write(modified.dump());
    require(!journal.proveCurrentSshMfaAuthority(error), "running daemon accepted substituted ownership journal");
    file.write("corrupt journal");
    require(!journal.proveCurrentSshMfaAuthority(error), "running daemon accepted corrupt ownership journal");
    file.write(applied);
    const auto predecessor = journal.records().front();
    require(!journal.abortSshMfaReleaseNoEffect(predecessor, error) && file.read() == applied,
            "Applied ownership cannot abort without a pending release");
    for (const std::int64_t updated : {1, 2}) {
        require(journal.beginSshMfaRelease(id, sha(installed.content), sha(released.content), error), error);
        auto pendingDocument = nlohmann::json::parse(file.read());
        pendingDocument["records"][0]["updated_at_epoch"] = updated;
        file.write(pendingDocument.dump());
        require(journal.initializeOrLoad(error), error);
        const auto pendingRelease = file.read();
        require(journal.records().front().updatedAtEpoch == updated, "controlled release timestamp lost");

        for (const auto* difference : {"id", "module", "submodule", "policy", "resource", "backend",
                                      "auth-slot-inode", "service-inode", "faillock", "created-at",
                                      "status", "phase", "error"}) {
            auto foreign = predecessor;
            auto& payload = std::get<UndoReleaseSshMfa>(foreign.undo.payload);
            const std::string field = difference;
            if (field == "id") ++foreign.id;
            else if (field == "module") foreign.policy.moduleName = "OTHER";
            else if (field == "submodule") foreign.policy.submoduleName = "Other";
            else if (field == "policy") foreign.policy.policyName = "other";
            else if (field == "resource") foreign.resource += "/other";
            else if (field == "backend") foreign.undo.backend = MutationBackend::Sysctl;
            else if (field == "auth-slot-inode") ++payload.authSlot.receipt->inode;
            else if (field == "service-inode") ++payload.service.receipt->inode;
            else if (field == "faillock") payload.faillock = "preauth_requisite";
            else if (field == "created-at") ++foreign.createdAtEpoch;
            else if (field == "status") foreign.status = MutationStatus::Prepared;
            else if (field == "phase") payload.phase = SshMfaPhase::PreparingRelease;
            else foreign.error = "unproven effect";
            require(!journal.abortSshMfaReleaseNoEffect(foreign, error) && file.read() == pendingRelease,
                    "foreign predecessor changed ownership: " + field);
        }
        if (updated == 2) {
            breakPersist(file);
            require(!journal.abortSshMfaReleaseNoEffect(predecessor, error),
                    "abort reported success despite pre-install persist failure");
            restorePersist(file);
            require(file.read() == pendingRelease && journal.usable() &&
                    std::get<UndoReleaseSshMfa>(journal.records().front().undo.payload).phase == SshMfaPhase::PreparingRelease,
                    "pre-install failure lost the pending ownership");
        }
        require(journal.abortSshMfaReleaseNoEffect(predecessor, error),
                "no-effect abort with controlled updated_at_epoch=" + std::to_string(updated) + ": " + error);
        require(withoutRecordUpdate(file.read(), id) == withoutRecordUpdate(applied, id),
                "abort changed fields other than the update timestamp");
        MutationJournal restored(file.path);
        require(restored.initializeOrLoad(error) && restored.proveCurrentSshMfaAuthority(error), error);
        require(restored.records().front().isActive() &&
                std::get<UndoReleaseSshMfa>(restored.records().front().undo.payload).phase == SshMfaPhase::Applied,
                "reloaded abort must retain Applied ownership");
        require(withoutRecordUpdate(file.read(), id) == withoutRecordUpdate(applied, id),
                "reload changed the restored ownership");
    }
    // A post-rename failure keeps the installed Applied record, but poisons
    // operational authority until an explicit durability-proven reload.
    require(journal.beginSshMfaRelease(id, sha(installed.content), sha(released.content), error), error);
    {
        JournalFsyncFailure failure(file, 1000);
        require(!journal.abortSshMfaReleaseNoEffect(predecessor, error) && !journal.usable(),
                "unproven abort durability must poison the journal");
        require(withoutRecordUpdate(file.read(), id) == withoutRecordUpdate(applied, id),
                "post-rename failure lost installed Applied ownership");
        require(!journal.beginSshMfaRelease(id, sha(installed.content), sha(released.content), error),
                "indeterminate journal admitted a new release");
    }
    require(journal.initializeOrLoad(error) && journal.proveCurrentSshMfaAuthority(error), error);
    // The original normal release/uninstall flow must still work after abort.
    require(journal.beginSshMfaRelease(id, sha(installed.content), sha(released.content), error), error);
    require(!journal.finishSshMfaRelease(id, error) && !journal.acknowledgeSshMfaDisable(id, error) &&
            !journal.commitSshMfaUninstallRelease(id, error), "PAM released before SSH detachment");
    require(journal.noteSshMfaPublication(id, released, true, error), error);
    const auto publishedRelease = file.read();
    require(!journal.abortSshMfaReleaseNoEffect(predecessor, error) && file.read() == publishedRelease,
            "published release ownership was changed or discarded");
    require(!journal.noteSshMfaRuntimeReleased(id, facts, error), "accepted MFA runtime as released");
    facts.erase("mfa_reference");
    require(journal.noteSshMfaRuntimeReleased(id, facts, error), error);
    require(!checkMfaFaillockCompatibility(journal,PamFaillockStrategy::PreauthRequired,error),
            "SshReleased allowed faillock mutation before ACK");
    const auto sshReleased = file.read();
    if (!uninstall) {
        MutationJournal resumed(file.path);
        require(resumed.initializeOrLoad(error) && resumed.finishSshMfaRelease(id,error),error);
        MutationJournal awaiting(file.path);
        require(awaiting.initializeOrLoad(error) &&
            std::get<UndoReleaseSshMfa>(awaiting.records().front().undo.payload).phase==SshMfaPhase::AwaitingDisable,
            "AwaitingDisable was lost on process restart");
        require(!checkMfaFaillockCompatibility(awaiting,PamFaillockStrategy::PreauthRequired,error),
                "pending ACK permitted a faillock transition");
        const auto pendingAck=file.read();
        breakPersist(file);
        require(!awaiting.acknowledgeSshMfaDisable(id,error),"failed ACK publication reported success");
        restorePersist(file);
        require(file.read()==pendingAck && awaiting.records().front().isActive(),"failed ACK lost ownership");
        require(awaiting.acknowledgeSshMfaDisable(id,error),error);
        MutationJournal done(file.path);
        require(done.initializeOrLoad(error) && !done.records().front().isActive() &&
            checkMfaFaillockCompatibility(done,std::nullopt,error),"terminal release still pins faillock");
        continue;
    }
    breakPersist(file);
    require(!journal.commitSshMfaUninstallRelease(id, error), "failed uninstall commit was reported successful");
    restorePersist(file);
    require(file.read() == sshReleased &&
            std::get<UndoReleaseSshMfa>(journal.records().front().undo.payload).phase == SshMfaPhase::SshReleased,
            "failed uninstall commit lost release provenance");
    require(!journal.acknowledgeSshMfaDisable(id, error), "uninstall was acknowledged by administrative API");
    require(journal.commitSshMfaUninstallRelease(id, error), error);
    MutationJournal finished(file.path);
    require(finished.initializeOrLoad(error) && finished.records().front().status == MutationStatus::RolledBack,
            "verified release did not persist");
    }
}

void testSshReleaseOfflineAndNoEffectAbort() {
    TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);
    auto r=preparedSshRecord();MutationId id=0;require(j.prepareMutation(r,id,e)&&j.setStatusWithMessage(id,MutationStatus::RollbackFailed,"older failure",e),e);
    const auto digest=std::string(64,'a');require(j.beginSshRelease(id,digest,digest,false,e),e);
    require(j.abortSshTransitionNoEffect(id,e),e);
    require(j.records()[0].status==MutationStatus::RollbackFailed&&j.records()[0].error=="older failure","no-effect release abort changed predecessor status/error");
    AtomicTargetState target;target.content="already absent owned artifacts\n";target.identity={1,2};target.mode=0644;
    const auto sha=fic::core::ContentDigest::sha256Hex(target.content);
    require(j.beginSshRelease(id,sha,sha,false,e)&&j.noteSshPublication(id,target,true,e),e);
    const std::map<std::string,std::string> facts{{"inputs","Proven"},{"semantics","Proven"},{"persistent","Proven"},
        {"readiness","false"},{"status","Success"},{"unit","ssh.service"},{"MainPID","0"},{"offline","true"}};
    require(j.noteSshRuntime(id,true,facts,e),e);
    require(std::get<UndoRemoveSshManagedPolicy>(j.records()[0].undo.payload).transition->phase==SshTransitionPhase::OfflineVerified,"offline proof conflated with runtime readiness");
    require(!j.abortSshTransitionNoEffect(id,e)&&!j.commitSshRefresh(id,e),"offline release bypassed typed lifecycle");
    require(j.finishSshReleaseVerification(id,e)&&j.commitSshRelease(id,e),e);
    MutationJournal restarted(file.path);require(restarted.initializeOrLoad(e),e);
    auto doc=nlohmann::json::parse(file.read());doc["records"][0]["undo"]["transition"]["runtime_facts"]["readiness"]="true";
    file.write(doc.dump());MutationJournal inconsistent(file.path);require(!inconsistent.load(e),"offline record claims runtime readiness");
}
void testSshReleaseUncertainEffectStaysPending() {
    TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);
    auto r=preparedSshRecord();MutationId id=0;require(j.prepareMutation(r,id,e)&&j.setStatus(id,MutationStatus::Applied,e),e);
    AtomicTargetState target;target.content="released target\n";target.identity={1,2};target.mode=0644;
    const auto digest=fic::core::ContentDigest::sha256Hex(target.content);
    require(j.beginSshRelease(id,std::string(64,'a'),digest,true,e)&&j.noteSshPublication(id,target,true,e),e);
    require(j.noteSshRuntime(id,false,{{"status","CleanupFailed"},{"readiness","true"}},e)&&j.failSshTransition(id,"unconfirmed cleanup",e),e);
    MutationJournal restarted(file.path);require(restarted.initializeOrLoad(e),e);
    require(restarted.records()[0].status==MutationStatus::Prepared&&
        !restarted.beginSshRelease(id,std::string(64,'a'),digest,true,e)&&!restarted.finishSshReleaseVerification(id,e)&&
        !restarted.commitSshRelease(id,e)&&!restarted.setStatus(id,MutationStatus::RolledBack,e)&&!restarted.abortSshTransitionNoEffect(id,e),
        "uncertain release recovered automatically or discarded old permission");
}


void testFailedSshTransitionCannotBePromoted() {
    for(const bool release:{false,true}) {
        TempFile file;MutationJournal j(file.path);std::string e;require(j.initializeOrLoad(e),e);
        auto r=preparedSshRecord();auto& original=std::get<UndoRemoveSshManagedPolicy>(r.undo.payload);original.disabledMutationIds.clear();
        MutationId id=0;require(j.prepareMutation(r,id,e)&&j.setStatus(id,MutationStatus::Applied,e),e);
        AtomicTargetState installed;installed.content="next image\n";installed.identity={1,2};installed.mode=0644;
        const auto digest=fic::core::ContentDigest::sha256Hex(installed.content);
        auto target=original;target.ownershipVersion=1;target.appliedValue="2323";
        require(release?j.beginSshRelease(id,std::string(64,'a'),digest,true,e):j.beginSshRefresh(id,target,std::string(64,'a'),digest,e),e);
        require(j.noteSshPublication(id,installed,true,e),e);
        const std::map<std::string,std::string> facts{{"inputs","Proven"},{"semantics","Proven"},{"persistent","Proven"},
            {"readiness","true"},{"status","Success"},{"unit","ssh.service"},{"InvocationID",std::string(32,'a')},{"MainPID","42"},{"offline","false"}};
        if(release)require(j.noteSshRuntime(id,true,facts,e)&&j.finishSshReleaseVerification(id,e),e);
        require(j.failSshTransition(id,"unproven subsequent effect",e),e);
        const auto bytes=file.read();
        require(!j.noteSshRuntime(id,true,facts,e)&&!j.commitSshRefresh(id,e)&&!j.commitSshRelease(id,e)&&file.read()==bytes,
            "verified checkpoint cleared failure/recovered unknown Prepared");
        MutationJournal restarted(file.path);require(restarted.initializeOrLoad(e),e);
        const auto& p=std::get<UndoRemoveSshManagedPolicy>(restarted.records()[0].undo.payload);
        require(restarted.records()[0].status==MutationStatus::Prepared&&!sshReleaseAwaitingDisable(p),"failed recheck retained retryable completed-release permission");
    }
}

int main() {
    const struct {
        const char* name;
        void (*test)();
    } tests[] = {
        {"System-only MFA faillock compatibility", testSystemOnlyFaillockCompatibility},
        {"SSH MFA journal publication and release ordering", testSshMfaPublicationAndReleaseOrder},
        {"SSH multi-file journal publication",testSshMultiFilePublicationContract},
        {"failed SSH transition cannot promote",testFailedSshTransitionCannotBePromoted},
        {"SSH release waits for DISABLE",testSshReleaseRequiresDisableAcknowledgement},
        {"SSH offline release/no-effect abort",testSshReleaseOfflineAndNoEffectAbort},
        {"SSH uncertain release stays pending",testSshReleaseUncertainEffectStaysPending},
        {"SSH typed previous target/no-effect abort",testSshTypedRefreshPreviousTargetAndAbort},
        {"SSH typed publication runtime commit",testSshTypedRefreshPublicationRuntimeCommit},
        {"SSH legacy/failure boundary",testSshTypedRefreshLegacyAndFailureBoundaries},
        {"SSH typed persist failure",testSshTypedRefreshPersistFailure},
        {"SUDO global journal contract", testSudoGlobalJournalContract},
        {"scope checkpoint lifecycle", testScopeCheckpointLifecycle},
        {"DE artifact creation contract", testDesktopArtifactJournalContract},
        {"scope crash and malformed provenance", testScopeCrashAndMalformedProvenance},
        {"scope commit durability failure", testScopeCommitDurabilityFailure},
        {"scope prepared persistence phase",testScopePrepareFailurePhase},
        {"PAM journal contract", testPamJournalContract},
        {"missing file is empty journal", testMissingFileIsEmptyJournal},
        {"prepare commit reload persistence", testPrepareCommitAndReloadPersistence},
        {"prepare idempotency", testPrepareIsIdempotentForSameTriple},
        {"discard removes record", testDiscardRemovesRecord},
        {"set status persist failure restores record",
         testSetStatusPersistFailureRestoresRecord},
        {"set status post-rename durability completes",
         testSetStatusPostRenameDurabilityFailureCompletesDurability},
        {"set status durability retry failure poisons journal",
         testSetStatusDurabilityRetryFailurePoisonsJournal},
        {"reload restores healthy journal after indeterminate",
         testReloadRestoresHealthyJournalAfterIndeterminate},
        {"prepare post-rename durability failure poisons journal",
         testPreparePostRenameDurabilityFailurePoisonsJournal},
        {"discard post-rename durability failure poisons journal",
         testDiscardPostRenameDurabilityFailurePoisonsJournal},
        {"prepare existing persist failure restores record",
         testPrepareExistingPersistFailureRestoresRecord},
        {"discard persist failure restores state and order",
         testDiscardPersistFailureRestoresStateAndOrder},
        {"prepared record remains active after failed commit",
         testPreparedRecordRemainsActiveAfterFailedCommit},
        {"unreadable existing journal fails closed",
         testUnreadableJournalFailsClosed},
        {"zero byte journal fails closed", testZeroByteJournalFailsClosed},
        {"active records filtering", testActiveRecordsFiltering},
        {"malformed file fails closed", testMalformedFileFailsClosed},
        {"unknown schema version fails closed", testUnknownSchemaVersionFailsClosed},
        {"broken document structure fails closed", testBrokenDocumentStructureFailsClosed},
        {"unknown enum value fails closed", testUnknownEnumValueFailsClosed},
        {"duplicate id fails closed", testDuplicateIdFailsClosed},
        {"status and backend string round trip", testStatusAndBackendStringRoundTrip},
        {"user creation undo round trip", testUserCreationUndoRoundTrip},
        {"user creation transition guards", testUserCreationTransitionGuards},
        {"ssh undo payload round trip", testSshUndoPayloadRoundTrip},
        {"ssh undo malformed payloads fail closed", testSshUndoMalformedPayloadsFailClosed},
        {"grub undo payload round trip", testGrubUndoPayloadRoundTrip},
        {"grub empty applied value round trip", testGrubEmptyAppliedValueRoundTrip},
        {"grub empty applied value loads directly", testGrubEmptyAppliedValueLoadsDirectly},
        {"grub undo malformed payloads fail closed", testGrubUndoMalformedPayloadsFailClosed},
        {"grub resource/payload mismatch fails closed",
         testGrubResourcePayloadMismatchFailsClosed},
        {"duplicate active logical identity fails closed",
         testDuplicateActiveLogicalIdentityFailsClosed},
        {"sssd undo payload round trip", testSssdUndoPayloadRoundTrip},
        {"kerberos undo payload round trip", testKerberosUndoPayloadRoundTrip},
        {"sssd undo malformed payloads fail closed",
         testSssdUndoMalformedPayloadsFailClosed},
        {"kerberos undo malformed payloads fail closed",
         testKerberosUndoMalformedPayloadsFailClosed},
        {"sssd/kerberos writer loader parity",
         testSssdKerberosWriterLoaderParity},
        {"resolved history with active record loads",
         testResolvedHistoryWithActiveRecordLoads},
        {"daemon journal override and helpers", testDaemonJournalOverrideAndHelpers},
        {"daemon journal fails closed on broken file", testDaemonJournalFailsClosedOnBrokenFile},
        {"load durability barrier failure and retry", testLoadDurabilityBarrierFailureAndRetry},
        {"load race between capture and barrier", testLoadRaceBetweenCaptureAndBarrier},
        {"daemon journal tryGet blocks indeterminate and recovers",
         testDaemonJournalTryGetBlocksIndeterminateAndRecovers},
        {"healthy reload missing journal fails closed",
         testHealthyReloadMissingJournalFailsClosed},
        {"indeterminate reload missing journal fails closed",
         testIndeterminateReloadMissingJournalFailsClosed},
        {"healthy malformed reload poisons journal",
         testHealthyMalformedReloadPoisonsJournal},
        {"daemon journal tryGet missing after indeterminate",
         testDaemonJournalTryGetMissingAfterIndeterminate},
        {"fresh bootstrap creates journal and witness",
         testFreshBootstrapCreatesJournalAndWitness},
        {"restart after bootstrap keeps provenance",
         testRestartAfterBootstrapKeepsProvenance},
        {"journal deletion survives restart",
         testJournalDeletionSurvivesRestart},
        {"apply refused after provenance loss restart",
         testApplyRefusedAfterProvenanceLossRestart},
        {"interrupted bootstrap recovers", testInterruptedBootstrapRecovers},
        {"migration from pre-witness journal",
         testMigrationFromPreWitnessJournal},
        {"witness creation failure fails closed",
         testWitnessCreationFailureFailsClosed},
        {"witness rename durability finish", testWitnessRenameDurabilityFinish},
        {"witness rename durability failure fails closed",
         testWitnessRenameDurabilityFailureFailsClosed},
        {"malformed witness fails closed", testMalformedWitnessFailsClosed},
        {"symlink witness fails closed", testSymlinkWitnessFailsClosed},
        {"concurrent full bootstrap journal preserved",
         testVirginBootstrapDoesNotOverwriteConcurrentFullBootstrap},
        {"concurrent journal-only bootstrap migrates",
         testVirginBootstrapDoesNotOverwriteConcurrentJournalOnly},
        {"virgin bootstrap journal disappears after witness fails closed",
         testVirginBootstrapJournalDisappearsAfterWitnessFailsClosed},
        {"migration journal disappears before final proof fails closed",
         testMigrationJournalDisappearsBeforeFinalProofFailsClosed},
        {"same-object retry after witness creation failure",
         testSameObjectRetriesWitnessAwareMigrationAfterWitnessFailure},
        {"same-object malformed witness never bypassed",
         testSameObjectMalformedWitnessNeverBypassed},
        {"successful lifecycle then journal deletion fails closed",
         testSuccessfulLifecycleThenJournalDeletionFailsClosed},
        {"migration does not rewrite journal file",
         testMigrationDoesNotRewriteJournalFile},
        {"empty records keep witness", testEmptyRecordsKeepWitness},
        {"read-only validation accepts initialized state",
         testReadOnlyValidationAcceptsInitializedState},
        {"read-only validation virgin state creates no files",
         testReadOnlyValidationVirginStateFailsWithoutCreatingFiles},
        {"read-only validation pending migration fails closed",
         testReadOnlyValidationPendingMigrationFailsClosed},
        {"read-only validation malformed witness fails closed",
         testReadOnlyValidationMalformedWitnessFailsClosed},
        {"read-only validation missing journal fails closed",
         testReadOnlyValidationMissingJournalFailsClosed}
    };

    try {
        testPamSuppressionJournal();
        std::cout << "PASS: PAM suppression journal\n";
    } catch (const std::exception& exception) {
        std::cerr << "FAIL: PAM suppression journal: " << exception.what() << '\n';
        return 1;
    }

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
