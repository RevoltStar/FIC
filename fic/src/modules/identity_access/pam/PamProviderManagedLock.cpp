#include "modules/identity_access/pam/PamProviderManagedLock.h"

#include <fic/core/process/ExclusivePidLock.h>
#include <fic/core/runtime/FicRuntimePaths.h>

namespace fic::identity::pam {

namespace {

// ExclusivePidLock shares its file lease within a process. Serialize threads
// as well; recursive acquisition lets the MFA coordinator retain the existing
// interprocess lease across calls to the unchanged PAM transaction backend.
std::recursive_mutex processMutex;

std::mutex& overrideMutex() {
    static std::mutex mutex;
    return mutex;
}

std::filesystem::path& overridePath() {
    static std::filesystem::path path;
    return path;
}

std::string lockDebugLogPath() {
    if (!fic::core::FicRuntimePaths::isInitialized()) {
        return {};
    }
    return fic::core::FicRuntimePaths::get().lockDebugLogFile.string();
}

} // namespace

void PamProviderManagedLock::setLockFilePathForTests(
    const std::filesystem::path& path) {
    std::lock_guard<std::mutex> lock(overrideMutex());
    overridePath() = path;
}

void PamProviderManagedLock::resetLockFilePathForTests() {
    std::lock_guard<std::mutex> lock(overrideMutex());
    overridePath().clear();
}

std::filesystem::path PamProviderManagedLock::lockFilePath() {
    {
        std::lock_guard<std::mutex> lock(overrideMutex());
        if (!overridePath().empty()) {
            return overridePath();
        }
    }
    if (!fic::core::FicRuntimePaths::isInitialized()) {
        return {};
    }
    return fic::core::FicRuntimePaths::get().runtimeDir /
        "pam-provider-managed.lock";
}

PamProviderManagedLock::Handle::Handle(
    std::unique_ptr<class ExclusivePidLock> lock, std::unique_lock<std::recursive_mutex> local)
    : lock_(std::move(lock)), local_(std::move(local)) {}

PamProviderManagedLock::Handle::~Handle() {
    release();
}

PamProviderManagedLock::Handle::Handle(Handle&& other) noexcept
    : lock_(std::move(other.lock_)), local_(std::move(other.local_)) {}

PamProviderManagedLock::Handle& PamProviderManagedLock::Handle::operator=(
    Handle&& other) noexcept {
    if (this != &other) {
        release();
        lock_ = std::move(other.lock_);
        local_ = std::move(other.local_);
    }
    return *this;
}

void PamProviderManagedLock::Handle::release() {
    if (lock_ != nullptr) {
        lock_->release();
        lock_.reset();
    }
    if (local_.owns_lock()) local_.unlock();
}

bool PamProviderManagedLock::tryAcquire(Handle& handle, std::string& error) {
    handle = Handle();
    std::unique_lock<std::recursive_mutex> local(processMutex, std::defer_lock);
    if (!local.try_lock()) { error = "PAM mutation is busy in this process"; return false; }
    const std::filesystem::path path = lockFilePath();
    if (path.empty()) {
        // Hermetic tests omit the interprocess lease; local exclusion remains.
        // Production always has runtime paths.
        handle = Handle({}, std::move(local));
        return true;
    }
    std::unique_ptr<ExclusivePidLock> lock =
        std::make_unique<ExclusivePidLock>(
            path.string(), lockDebugLogPath(), /*enableDebug=*/true);
    if (!lock->tryAcquire()) {
        error = "managed provider mutation lock is held by another process: " +
            path.string();
        return false;
    }
    handle = Handle(std::move(lock), std::move(local));
    return true;
}

bool PamProviderManagedLock::acquire(Handle& handle, std::string& error) {
    handle = Handle();
    std::unique_lock<std::recursive_mutex> local(processMutex);
    const std::filesystem::path path = lockFilePath();
    if (path.empty()) {
        handle = Handle({}, std::move(local));
        return true;
    }
    std::unique_ptr<ExclusivePidLock> lock =
        std::make_unique<ExclusivePidLock>(
            path.string(), lockDebugLogPath(), /*enableDebug=*/true);
    if (!lock->acquire()) {
        error = "could not acquire the managed provider mutation lock: " +
            path.string();
        return false;
    }
    handle = Handle(std::move(lock), std::move(local));
    return true;
}

} // namespace fic::identity::pam