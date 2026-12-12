#include <fic/core/config/ConfigFileHandler.h>
#include <fic/core/config/MultilineConfigFileHandler.h>
#include <fic/core/config/SectionConfigFileHandler.h>
#include <fic/core/config/SingleLineFileHandler.h>
#include <fic/core/fs/AtomicFileWriter.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

namespace {

class TempTree {
public:
    TempTree() {
        std::string pattern = "/tmp/fic-file-handler-test-XXXXXX";
        char* directory = ::mkdtemp(pattern.data());
        if (directory == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        root = directory;
    }

    ~TempTree() {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
    }

    std::filesystem::path root;
};

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void writeFile(const std::filesystem::path& path, const std::string& content) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << content;
    if (!stream) {
        throw std::runtime_error("failed to write " + path.string());
    }
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    return std::string(
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>());
}

mode_t fileMode(const std::filesystem::path& path) {
    struct stat info {};
    if (::stat(path.c_str(), &info) != 0) {
        throw std::runtime_error("stat failed for " + path.string());
    }
    return info.st_mode & 07777;
}

FileHandlerOptions enforcingOptions(mode_t mode) {
    FileHandlerOptions options;
    options.writeOptions.createIfMissing = true;
    options.writeOptions.rejectSymlink = true;
    options.writeOptions.metadataPolicy = FileMetadataPolicy::EnforceProvided;
    options.writeOptions.fileMode = mode;
    options.writeOptions.fileOwner = ::geteuid();
    options.writeOptions.fileGroup = ::getegid();
    return options;
}

void testReadFailurePreservesPreviousLoad() {
    TempTree tree;
    const auto path = tree.root / "settings.conf";
    const std::string content = "[section]\nkey=old";
    writeFile(path, content);
    ConfigFileHandler config(path.string());
    MultilineConfigFileHandler multiline(path.string(), "=");
    SectionConfigFileHandler sections(path.string());
    SingleLineFileHandler single(path.string());
    FileHandler* handlers[] = {&config, &multiline, &sections, &single};
    for (auto* handler : handlers) {
        require(handler->loadConfig(), "last line without newline must load");
        require(handler->pendingContent() == content + "\n", "lost final line");
    }

    // Linux permits opening a directory for reading, but read fails with EISDIR.
    std::filesystem::remove(path);
    std::filesystem::create_directory(path);
    std::ifstream directory(path);
    require(directory.is_open(), "fixture must fail on read, not open");
    for (auto* handler : handlers) {
        require(!handler->loadConfig(), "read error reported as successful load");
        require(handler->pendingContent() == content + "\n", "read error replaced original lines");
    }
    require(config.getValue("key") == "old" && multiline.getValue("key") == "old" &&
            sections.getValue("section", "key") == "old" && single.getValue() == "[section]",
            "failed reload invalidated parsed values");

    std::filesystem::remove(path);
    writeFile(path, "");
    require(config.loadConfig() && config.entries().empty() && config.pendingContent().empty(),
            "empty file must replace the previous configuration");
    writeFile(path, "key=new\n");
    require(config.loadConfig() && config.getValue("key") == "new" &&
            config.pendingContent() == "key=new\n", "retry after read error failed");
}

void testMissingFileIsNotCreatedByDefault() {
    TempTree tree;
    const auto path = tree.root / "missing.conf";
    ConfigFileHandler config(path.string());

    require(!config.loadConfig(), "missing file must fail to load by default");
    require(!std::filesystem::exists(path), "load unexpectedly created missing file");
    require(config.setValue("key", "value"), "failed to stage a value");
    require(!config.saveFile(), "save unexpectedly created missing file");
    require(!std::filesystem::exists(path), "save unexpectedly created missing file");
}

void testExplicitCreationAndMetadataEnforcement() {
    TempTree tree;
    const auto path = tree.root / "managed.conf";
    ConfigFileHandler config(path.string(), "=", enforcingOptions(0640));

    require(config.loadConfig(), "explicitly managed file was not created");
    require(fileMode(path) == 0640, "new file mode was not enforced");
    struct stat createdInfo {};
    require(::stat(path.c_str(), &createdInfo) == 0, "stat of managed file failed");
    require(createdInfo.st_uid == ::geteuid(), "new file owner was not enforced");
    require(createdInfo.st_gid == ::getegid(), "new file group was not enforced");
    require(config.setValue("key", "value"), "failed to set managed value");
    require(config.saveFile(), "failed to save managed file");

    require(::chmod(path.c_str(), 0666) == 0, "chmod fixture failed");
    require(config.saveFile(), "failed to re-save managed file");
    require(fileMode(path) == 0640, "existing file mode was not corrected");
}

void testExistingMetadataCanBePreserved() {
    TempTree tree;
    const auto path = tree.root / "preserved.conf";
    writeFile(path, "key=old\n");
    require(::chmod(path.c_str(), 0644) == 0, "chmod fixture failed");

    FileHandlerOptions options;
    options.writeOptions.fileMode = 0600;
    options.writeOptions.metadataPolicy = FileMetadataPolicy::PreserveExisting;
    ConfigFileHandler config(path.string(), "=", options);
    require(config.loadConfig(), "failed to load existing file");
    require(config.setValue("key", "new"), "failed to update existing file");
    require(config.saveFile(), "failed to save existing file");
    require(fileMode(path) == 0644, "preserved file mode was unexpectedly changed");
}

void testSymlinkIsRejected() {
    TempTree tree;
    const auto target = tree.root / "target.conf";
    const auto link = tree.root / "link.conf";
    writeFile(target, "key=old\n");
    std::filesystem::create_symlink(target, link);

    FileHandlerOptions options;
    options.writeOptions.rejectSymlink = true;
    ConfigFileHandler config(link.string(), "=", options);
    require(!config.loadConfig(), "symlink must be rejected during load");
    require(config.setValue("key", "new"), "failed to stage symlink value");
    require(!config.saveFile(), "symlink must be rejected during save");
}

void testDeletionBetweenLoadAndSaveDoesNotRecreateFile() {
    TempTree tree;
    const auto path = tree.root / "raced.conf";
    writeFile(path, "key=old\n");

    ConfigFileHandler config(path.string());
    require(config.loadConfig(), "failed to load race fixture");
    require(config.setValue("key", "new"), "failed to stage race value");
    require(std::filesystem::remove(path), "failed to remove race fixture");
    require(!config.saveFile(), "deleted file was unexpectedly recreated");
    require(!std::filesystem::exists(path), "deleted file exists after failed save");
}

void testValueRemovalPreservesUnrelatedContent() {
    TempTree tree;
    const auto path = tree.root / "removal.conf";
    writeFile(path, "first=remove\n#first=comment\nsecond=preserve\n");

    ConfigFileHandler config(path.string());
    require(config.loadConfig(), "failed to load removal fixture");
    require(config.removeValue("first"), "failed to remove value");
    require(config.saveFile(), "failed to save value removal");

    const std::string content = readFile(path);
    require(content.find("first=remove") == std::string::npos,
            "active removed value is still present");
    require(content.find("#first=comment") != std::string::npos,
            "commented value was unexpectedly removed");
    require(content.find("second=preserve") != std::string::npos,
            "unrelated value was unexpectedly removed");
}

// Minimal FileHandler that captures an optimistic snapshot at load time and
// rewrites the whole content at save: enough to exercise the structured
// conditional-save outcome at the fic-core/FileHandler boundary.
class SnapshotFileHandlerUnderTest : public FileHandler {
public:
    explicit SnapshotFileHandlerUnderTest(const std::string& filepath)
        : FileHandler(filepath, " ") {}

    bool loadConfig() override {
        AtomicTargetState snapshot;
        std::string error;
        if (!AtomicFileWriter::captureTargetState(filepath_, snapshot, &error)) {
            return false;
        }
        original_lines_.clear();
        std::string line;
        std::istringstream stream(snapshot.content);
        while (std::getline(stream, line)) {
            original_lines_.push_back(line);
        }
        loadSnapshot_ = std::move(snapshot);
        return true;
    }

    std::string getValue(const std::string&) const override { return {}; }

    bool setValue(const std::string&, const std::string&) override {
        original_lines_.push_back("key=new");
        return true;
    }
};

void testAtomicPostRenameDurabilityFailureKeepsInstalledState() {
    TempTree tree;
    const auto path = tree.root / "durable.conf";
    writeFile(path, "old\n");

    AtomicWriteOptions options;
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [](const std::string&) { return false; });
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;

    std::string error;
    AtomicWriteResult result;
    require(!AtomicFileWriter::writeWithResult(
                path.string(), "new\n", options, &error, &result),
            "a simulated directory fsync failure must report failure");
    require(result.installed,
            "installed must stay true after a post-rename durability failure");
    require(!result.durabilityConfirmed,
            "a failed directory fsync must not claim confirmed durability");
    require(result.installedTargetState.has_value(),
            "the exact installed target state must survive the failure");
    require(result.installedTargetState->content == "new\n",
            "the installed target state must describe the new content");
    require(readFile(path) == "new\n",
            "the target must carry the new content after the failure");

    // The durability of the already installed state is completed by the
    // recovery barrier once the directory fsync becomes available again.
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);
    std::string barrierError;
    require(AtomicFileWriter::ensureTargetDurable(path.string(), &barrierError),
            "ensureTargetDurable must confirm the already installed state: " +
                barrierError);
}

void testAtomicFullSuccessConfirmsDurability() {
    TempTree tree;
    const auto path = tree.root / "full.conf";
    writeFile(path, "old\n");

    AtomicWriteOptions options;
    std::string error;
    AtomicWriteResult result;
    require(AtomicFileWriter::writeWithResult(
                path.string(), "new\n", options, &error, &result),
            "a fully successful write must report success: " + error);
    require(result.installed && result.durabilityConfirmed,
            "a successful rename + directory fsync must confirm durability");
}

void testAtomicPreRenameFailureIsNotInstalled() {
    TempTree tree;
    const auto path = tree.root / "pre.conf";
    writeFile(path, "old\n");

    // Refuse the write through the missing-target precondition: the failure
    // happens strictly before the rename.
    AtomicWriteOptions options;
    options.rejectSymlink = true;
    std::error_code ignored;
    std::filesystem::remove(path, ignored);

    std::string error;
    AtomicWriteResult result;
    require(!AtomicFileWriter::writeWithResult(
                path.string(), "new\n", options, &error, &result),
            "a missing target must fail without createIfMissing");
    require(!result.installed && !result.durabilityConfirmed,
            "a pre-rename failure must not be installed or durable");
    require(!result.preconditionFailed,
            "a missing target is a hard failure, not a precondition refusal");
}

void testEnsureTargetDurableFailureStaysFailClosed() {
    TempTree tree;
    const auto path = tree.root / "barrier.conf";
    writeFile(path, "content\n");

    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [](const std::string&) { return false; });
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;

    std::string error;
    require(!AtomicFileWriter::ensureTargetDurable(path.string(), &error),
            "a failed durability barrier must be reported to the caller");
}

void testSaveFileIfUnchangedPropagatesInstalledOutcome() {
    TempTree tree;
    const auto path = tree.root / "outcome.conf";
    writeFile(path, "key=old\n");

    SnapshotFileHandlerUnderTest handler(path.string());
    require(handler.loadConfig(), "the fixture must load");
    require(handler.setValue("key", "new"), "the value must be staged");

    // Simulate a post-rename durability failure: the replacement happens but
    // the write reports failure.
    AtomicFileWriter::setDirectoryFsyncHookForTests(
        [](const std::string&) { return false; });
    struct HookReset {
        ~HookReset() { AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr); }
    } hookReset;

    std::string error;
    const FileHandler::FileSaveOutcome outcome =
        handler.saveFileIfUnchanged(error);
    require(outcome.result == FileHandler::FileSaveResult::Failed,
            "a durability failure must be reported as Failed");
    require(outcome.installed,
            "the caller must observe that the replacement DID happen");
    require(!outcome.preconditionFailed,
            "a durability failure is not a precondition refusal");
    require(outcome.installedTargetState.has_value(),
            "the exact installed target state must be propagated to the caller");
    require(outcome.installedTargetState->content == "key=new\nkey=new\n" ||
                outcome.installedTargetState->content.find("key=new") !=
                    std::string::npos,
            "the installed target state must describe the staged content");
    require(readFile(path).find("key=new") != std::string::npos,
            "the file must carry the staged content after the failure");

    // Restore the real durability path for the success scenario.
    AtomicFileWriter::setDirectoryFsyncHookForTests(nullptr);

    // A successful save still reports Installed with the exact state.
    SnapshotFileHandlerUnderTest reloaded(path.string());
    require(reloaded.loadConfig(), "the mutated fixture must reload");
    require(reloaded.setValue("key", "second"), "the second value must stage");
    std::string secondError;
    const FileHandler::FileSaveOutcome success =
        reloaded.saveFileIfUnchanged(secondError);
    require(success.result == FileHandler::FileSaveResult::Installed,
            "a successful conditional save must report Installed");
    require(success.installed && success.installedTargetState.has_value(),
            "a successful save must expose the exact installed state");
}

void testAtomicExpectedTargetIdentity() {
    TempTree tree;
    const auto path = tree.root / "identity.conf";
    writeFile(path, "old\n");
    struct stat original {};
    require(::lstat(path.c_str(), &original) == 0,
            "failed to inspect identity fixture");

    AtomicWriteOptions options;
    options.expectedTargetIdentity =
        AtomicTargetIdentity{original.st_dev, original.st_ino};
    std::string error;
    require(AtomicFileWriter::write(path.string(), "first\n", options, &error),
            "matching expected identity was rejected: " + error);

    struct stat installed {};
    require(::lstat(path.c_str(), &installed) == 0,
            "failed to inspect installed fixture");
    options.expectedTargetIdentity =
        AtomicTargetIdentity{installed.st_dev, installed.st_ino};
    const auto replacement = tree.root / "replacement.conf";
    writeFile(replacement, "replacement\n");
    std::filesystem::rename(replacement, path);
    require(!AtomicFileWriter::write(
                path.string(), "stale-writer\n", options, &error),
            "stale expected identity overwrote a replacement inode");
    require(readFile(path) == "replacement\n",
            "replacement inode content was not preserved");
}

} // namespace

int main() {
    try {
        testReadFailurePreservesPreviousLoad();
        testMissingFileIsNotCreatedByDefault();
        testExplicitCreationAndMetadataEnforcement();
        testExistingMetadataCanBePreserved();
        testSymlinkIsRejected();
        testDeletionBetweenLoadAndSaveDoesNotRecreateFile();
        testValueRemovalPreservesUnrelatedContent();
        testAtomicPostRenameDurabilityFailureKeepsInstalledState();
        testAtomicFullSuccessConfirmsDurability();
        testAtomicPreRenameFailureIsNotInstalled();
        testEnsureTargetDurableFailureStaysFailClosed();
        testSaveFileIfUnchangedPropagatesInstalledOutcome();
        testAtomicExpectedTargetIdentity();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
