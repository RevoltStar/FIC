#include <fic/core/process/VerifiedProcessExecutor.h>
#include <fic/core/runtime/FicRuntimePaths.h>
#include "integrity/CommandHashStoreInternal.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace {
constexpr std::size_t InputSize = 2 * 1024 * 1024;

void writeBytes(int fd, const std::string& value) {
    std::size_t offset = 0;
    while (offset < value.size()) {
        const auto count = ::write(fd, value.data() + offset, value.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        assert(count > 0);
        offset += static_cast<std::size_t>(count);
    }
}

int fixture(const std::string& mode, const std::string& pidFile) {
    ::alarm(5); // Also bounds a broken executor that still relies on EOF.
    for (int fd : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
        assert((::fcntl(fd, F_GETFL) & O_NONBLOCK) == 0);
    }
    if (mode == "normal") {
        std::string input;
        char buffer[4096];
        for (;;) {
            const auto count = ::read(STDIN_FILENO, buffer, sizeof(buffer));
            if (count < 0 && errno == EINTR) continue;
            assert(count >= 0);
            if (!count) break;
            input.append(buffer, static_cast<std::size_t>(count));
        }
        assert(input == "normal stdin\n");
        writeBytes(STDOUT_FILENO, "normal stdout\n");
        writeBytes(STDERR_FILENO, "normal stderr\n");
        return 0;
    }

    int ready[2];
    assert(::pipe(ready) == 0);
    const pid_t leader = ::getpid();
    const pid_t descendant = ::fork();
    assert(descendant >= 0);
    if (descendant == 0) {
        ::alarm(5);
        assert(::setsid() == ::getpid()); // Guaranteed escape, before leader proceeds.
        ::signal(SIGPIPE, SIG_IGN); // Closing executor readers must not clean up the fixture for us.
        ::close(ready[0]);
        if (mode.find("stdout") != std::string::npos || mode == "flood-exit") {
            ::close(STDIN_FILENO);
            ::close(STDERR_FILENO);
        } else if (mode.find("stderr") != std::string::npos) {
            ::close(STDIN_FILENO);
            ::close(STDOUT_FILENO);
        } else if (mode == "stdin-exit") {
            assert(::fcntl(STDIN_FILENO, F_GETPIPE_SZ) < static_cast<int>(InputSize));
            ::close(STDOUT_FILENO);
            ::close(STDERR_FILENO);
        }
        const auto pending = pidFile + ".pending";
        std::ofstream publication(pending);
        publication << ::getpid() << '\n';
        publication.close();
        assert(publication && "write fixture PID");
        assert(::rename(pending.c_str(), pidFile.c_str()) == 0 && "publish fixture PID");
        writeBytes(ready[1], "R");
        ::close(ready[1]);
        if (mode == "flood-exit") {
            while (::getppid() == leader) ::usleep(1000);
            const std::string chunk(4096, 'x');
            for (;;) {
                const auto count = ::write(STDOUT_FILENO, chunk.data(), chunk.size());
                if (count < 0 && errno == EINTR) continue;
                if (count < 0 && errno == EPIPE) break;
                assert(count > 0);
                ::usleep(1000);
            }
        }
        for (;;) ::pause(); // Keep escaped descriptors open until test cleanup/watchdog.
    }
    ::close(ready[1]);
    char token;
    ssize_t count;
    do { count = ::read(ready[0], &token, 1); } while (count < 0 && errno == EINTR);
    assert(count == 1 && token == 'R' && "escaped fixture did not become ready");
    ::close(ready[0]);
    if (mode == "overflow") {
        writeBytes(STDOUT_FILENO, std::string(1025, 'x'));
    }
    if (mode == "overflow" || mode.find("timeout") != std::string::npos) {
        for (;;) ::pause();
    }
    return 0;
}

std::size_t entryCount(const char* directory) {
    std::size_t count = 0;
    for ([[maybe_unused]] const auto& entry : fs::directory_iterator(directory)) ++count;
    return count;
}

// Cleanup precedes assertions about the executor's return, including on a
// negative control. No escaped process is left alive after a successful test.
std::string cleanupEscaped(const fs::path& pidFile, bool expected) {
    // The executor has reaped its direct child. This isolated subreaper owns
    // any orphans, even if cancellation interrupted publication of their PID.
    std::ifstream children("/proc/thread-self/children");
    assert(children.is_open());
    std::vector<pid_t> adopted;
    for (pid_t child; children >> child;) adopted.push_back(child);
    std::ifstream publication(pidFile);
    pid_t published = -1;
    const bool valid = bool(publication >> published) && published > 0;
    std::string failure;
    if (expected && !valid) {
        failure = publication.is_open() ? "invalid PID file" :
            (fs::exists(pidFile.string() + ".pending") ? "PID publication interrupted" : "PID file missing");
    } else if (adopted.size() != (expected ? 1u : 0u)) {
        failure = "unexpected adopted child count: " + std::to_string(adopted.size());
    }
    for (const auto child : adopted) {
        int status = 0;
        pid_t waited;
        do { waited = ::waitpid(child, &status, WNOHANG); } while (waited < 0 && errno == EINTR);
        if (waited == 0) {
            if (child != published || ::getsid(child) != child || ::getpgid(child) != child) {
                if (failure.empty()) failure = "adopted child does not match the escaped fixture";
            }
            if (::kill(child, SIGKILL) < 0 && errno != ESRCH)
                return "cannot kill adopted child: errno=" + std::to_string(errno);
            do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        } else if (failure.empty()) {
            failure = "escaped fixture exited before cleanup";
        }
        if (waited != child) failure = "cannot reap adopted child: errno=" + std::to_string(errno);
    }
    int status;
    if (::waitpid(-1, &status, WNOHANG) != -1 || errno != ECHILD)
        failure = "unexpected child remains after cleanup";
    return failure;
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 4 && std::string(argv[1]) == "--fixture") return fixture(argv[2], argv[3]);
    ::alarm(60); // Independent whole-suite watchdog, in addition to CTest TIMEOUT.
    assert(::prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    char directory[] = "/tmp/fic-cancellation-XXXXXX";
    assert(::mkdtemp(directory));
    const fs::path root(directory);
    const auto executable = root / "fixture";
    fs::copy_file("/proc/self/exe", executable);
    auto paths = fic::core::FicProductPaths::production();
    paths.commandHashFile = root / "commandhash.txt";
    std::string hash, error;
    assert(fic::core::FicRuntimePaths::initialize(paths, error));
    assert(command_hash_store_detail::calculateValidatedExecutableSha256(executable.string(), hash, error));
    std::ofstream(paths.commandHashFile) << executable.string() << '=' << hash << '\n';
    const auto fdCount = entryCount("/proc/self/fd");
    const auto threadCount = entryCount("/proc/self/task");
    for (const bool verified : {false, true}) {
        for (int repeat = 0; repeat < 2; ++repeat) {
            for (const std::string mode : {"normal", "stdout-exit", "stderr-exit", "stdout-timeout",
                                           "stderr-timeout", "stdin-exit", "overflow", "flood-exit"}) {
                const bool overflow = mode == "overflow" || mode == "flood-exit";
                const auto pidFile = root / (std::string(verified ? "verified-" : "plain-") +
                    std::to_string(repeat) + "-" + mode + ".pid");
                ProcessOptions options;
                options.maxOutputBytes = 1024;
                // Timeout starts before exec, so it includes fixture startup.
                // Keep it below the independent 2s return assertion and 5s fixture watchdog.
                options.timeout = overflow ? std::chrono::seconds(10) : std::chrono::seconds(1);
                options.standardInput = mode == "normal" ? "normal stdin\n" : std::string(InputSize, 'i');
                const auto start = std::chrono::steady_clock::now();
                const std::vector<std::string> args = {"--fixture", mode, pidFile.string()};
                const auto result = verified
                    ? VerifiedProcessExecutor::execute(executable.string(), args, options)
                    : ProcessExecutor::execute(executable.string(), args, options);
                const auto elapsed = std::chrono::steady_clock::now() - start;
                const auto cleanupError = cleanupEscaped(pidFile, mode != "normal");
                const auto check = [&](bool ok, const char* message) {
                    if (ok) return;
                    std::cerr << (verified ? "verified" : "plain") << " mode=" << mode
                              << " iteration=" << repeat + 1 << " elapsed_ms="
                              << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
                              << " started=" << result.started << " timedOut=" << result.timedOut
                              << " outputLimitExceeded=" << result.outputLimitExceeded
                              << " exitCode=" << result.exitCode << " pidFile=" << pidFile
                              << " published=" << fs::exists(pidFile)
                              << " failure=" << message << " executorError=" << result.error
                              << " fixtureStderr=" << result.standardError << '\n';
                    fs::remove_all(root);
                    std::abort();
                };
                check(cleanupError.empty(), cleanupError.c_str());
                check(elapsed < std::chrono::seconds(2), "elapsed < std::chrono::seconds(2)");
                check(result.started, "result.started");
                check(result.standardOutput.size() + result.standardError.size() <= options.maxOutputBytes, "result.standardOutput.size() + result.standardError.size() <= options.maxOutputBytes");
                if (mode == "normal") {
                    check(result.success() && !result.timedOut && !result.outputLimitExceeded, "result.success() && !result.timedOut && !result.outputLimitExceeded");
                    check(result.standardOutput == "normal stdout\n" && result.standardError == "normal stderr\n", "wrong normal stdout or stderr");
                } else {
                    check(!result.success(), "!result.success()");
                    check(result.outputLimitExceeded == overflow && result.timedOut == !overflow, "result.outputLimitExceeded == overflow && result.timedOut == !overflow");
                    if (overflow) {
                        check(result.error.find("configured process output limit exceeded") != std::string::npos, "result.error.find(\"configured process output limit exceeded\") != std::string::npos");
                        check(result.standardOutput.size() == options.maxOutputBytes, "result.standardOutput.size() == options.maxOutputBytes");
                    }
                    if (mode.find("exit") != std::string::npos) check(result.exitCode == 0, "result.exitCode == 0");
                    else check(result.exitCode == 128 + SIGKILL, "result.exitCode == 128 + SIGKILL");
                }
                check(entryCount("/proc/self/fd") == fdCount, "file descriptor count changed");
                check(entryCount("/proc/self/task") == threadCount, "thread count changed");
            }
        }
    }
    fs::remove_all(root);
    ::alarm(0);
    return 0;
}
