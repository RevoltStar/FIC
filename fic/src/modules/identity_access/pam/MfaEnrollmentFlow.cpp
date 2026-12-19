#include "MfaEnrollmentGrant.h"

#include <fic/core/fs/RootControlledDirectory.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
using R = EnrollmentResult;
using S = StoreStatus;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using namespace enrollment;
// flock is tied to the open file description. Serialize open/close with
// fork and close inherited copies before the child can run worker code.
class AttemptLock {
    inline static std::mutex mutex;
    inline static AttemptLock* head{};
    AttemptLock* next{};
    int fd = -1;
    std::filesystem::path path;
    static void child() {
        while (head) {
            close(head->fd);
            head->fd = -1;
            head = head->next;
        }
        mutex.unlock();
    }
public:
    ~AttemptLock() {
        std::lock_guard guard(mutex);
        if (fd < 0) return;
        auto** link = &head;
        while (*link != this) link = &(*link)->next;
        *link = next;
        close(fd);
    }

    bool valid() const {
        struct stat held{}, named{};
        return fd >= 0 && !fstat(fd, &held) && !lstat(path.c_str(), &named) &&
               held.st_dev == named.st_dev && held.st_ino == named.st_ino &&
               held.st_nlink == 1 && !held.st_uid && !held.st_gid &&
               (held.st_mode & 07777) == 0600;
    }

    R acquire(const StorePaths& paths, std::uint32_t uid) {
        static const int error = pthread_atfork([] { mutex.lock(); }, [] { mutex.unlock(); }, child);
        if (error) return R::Storage;
        const auto name = "attempt-" + std::to_string(uid) + ".lock";
        path = paths.runtime / name;
        std::lock_guard guard(mutex);
        std::string detail;
        const int dir = fic::core::openRootControlledDirectory(paths.runtime, detail);
        if (dir < 0) return R::Storage;
        struct stat s{}, named{};
        if (!fstat(dir, &s) && !s.st_uid && !s.st_gid && (s.st_mode & 07777) == 0700)
            fd = openat(dir, name.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        R result = R::Storage;
        if (fd >= 0) {
            next = head;
            head = this;
            if (!fstat(fd, &s) && S_ISREG(s.st_mode) && !s.st_uid && !s.st_gid &&
                (s.st_mode & 07777) == 0600 && s.st_nlink == 1) {
                if (flock(fd, LOCK_EX | LOCK_NB)) {
                    if (errno == EWOULDBLOCK) result = R::Busy;
                } else if (!fstatat(dir, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) &&
                           named.st_dev == s.st_dev && named.st_ino == s.st_ino && named.st_nlink == 1)
                    result = R::Ok;
            }
        }
        close(dir);
        return result;
    }
};
} // namespace

struct MfaEnrollmentFlow::Attempt {
    AttemptLock lock;
    bool admin{};
    Clock::time_point deadline;
    Snapshot expected;
    std::atomic_uint64_t epoch{};
    OtpEnrollment otp;
    std::unique_ptr<MfaFido> fido;
};

MfaEnrollmentFlow::MfaEnrollmentFlow(MfaSubjectStore store, Source source, std::string rp,
                                     MfaOtp::Clock clock)
    : store_(std::move(store)), source_(std::move(source)),
      rp_(std::move(rp)), clock_(clock) {
    std::shared_lock guard(source_.barrier, std::try_to_lock);
    if (guard && source_.read) initial_ = source_.read();
}

MfaEnrollmentFlow::~MfaEnrollmentFlow() = default;

bool MfaEnrollmentFlow::authorized(bool admin) const {
    if (!source_.read || !clock_) return false;
    std::shared_lock guard(source_.barrier, std::defer_lock);
    if (!publication_ && !guard.try_lock()) return false;
    const auto now = source_.read();
    if (now.subject.uid != initial_.subject.uid || now.subject.name != initial_.subject.name ||
        now.lifecycle != initial_.lifecycle || now.activation != initial_.activation ||
        classifyChange(initial_.profile, store_.profile_) != ProfileChange::Unchanged ||
        classifyChange(now.profile, store_.profile_) != ProfileChange::Unchanged) return false;
    if (admin) {
        const auto* a = std::get_if<Administrator>(&initial_.evidence);
        const auto* b = std::get_if<Administrator>(&now.evidence);
        return a && b && a->authorized && b->authorized &&
               (now.lifecycle == Lifecycle::Released ||
                (now.lifecycle == Lifecycle::Applied && now.activation));
    }
    const auto* a = std::get_if<Primary>(&initial_.evidence);
    const auto* b = std::get_if<Primary>(&now.evidence);
    return now.lifecycle == Lifecycle::Applied && now.activation && a && b &&
           a->authenticated && a->eligible && a->enrollmentAllowed &&
           b->authenticated && b->eligible && b->enrollmentAllowed && a->route == b->route &&
           (b->route == Route::LoginPassword || b->route == Route::SshPassword ||
            b->route == Route::SshPublicKey ||
            ((b->route == Route::LightDmPassword || b->route == Route::GdmPassword) &&
             capabilities(now.profile).localDevice));
}

EnrollmentResult MfaEnrollmentFlow::failure(S status) {
    storage_ = status;
    if (status == S::Busy) return R::Busy;
    if (status == S::Conflict || status == S::Incompatible) return R::Stale;
    return R::Storage;
}

// Taken non-blockingly inside StoreLock. Keep the read lease through
// installation and directory sync, never through an interactive operation.
bool MfaEnrollmentFlow::pin() {
    if (!publication_) publication_ = std::shared_lock(source_.barrier, std::try_to_lock);
    if (!publication_) return false;
    if (source_.lease && !lease_) lease_ = source_.lease();
    return !source_.lease || lease_ != nullptr;
}

bool MfaEnrollmentFlow::admit() {
    auto& p = *active_;
    if (!p.lock.valid() || !authorized(p.admin)) refusal_ = R::Unauthorized;
    else if (!p.admin) {
        const auto& g = std::get<Grant>(p.expected.record.data.state);
        const auto now = clock_();
        if (now < 0 || static_cast<std::uint64_t>(now) < g.issued) refusal_ = R::Clock;
        else if (static_cast<std::uint64_t>(now) >= g.expires) refusal_ = R::Expired;
    }
    if (refusal_ == R::Ok && Clock::now() >= p.deadline) refusal_ = R::Timeout;
    return refusal_ == R::Ok;
}

EnrollmentResult MfaEnrollmentFlow::begin(std::string_view token, Duration limit, std::size_t device) {
    return start(false, token, limit, device, {});
}

EnrollmentResult MfaEnrollmentFlow::administrative(Duration limit, std::size_t device, std::string id) {
    return start(true, {}, limit, device, std::move(id));
}

EnrollmentResult MfaEnrollmentFlow::start(bool admin, std::string_view token, Duration limit,
                                         std::size_t device, std::string replaceId) {
    if (!authorized(admin)) return R::Unauthorized;
    if (active_) {
        if (admit()) return R::Busy;
        return finish(refusal_);
    }
    if (limit <= 0ms) return R::Timeout;
    otpReason_ = OtpReason::None;
    fidoReason_ = FidoReason::None;
    storage_ = S::Unavailable;
    refusal_ = R::Ok;
    active_ = std::make_unique<Attempt>();
    auto& p = *active_;
    p.admin = admin;
    p.epoch = initial_.activation;
    p.deadline = Clock::now() + std::min(limit, Duration(300000));
    auto providerStore = store_;
    providerStore.enrollmentGate_ = [this] { return pin() && admit(); };
    if (capabilities(store_.profile_).localDevice) {
        p.fido = std::make_unique<MfaFido>(providerStore, initial_.subject, rp_, p.epoch, limit);
        fidoReason_ = p.fido->preflight(device);
        if (fidoReason_ != FidoReason::None) return finish(R::Fido);
        p.deadline = std::min(p.deadline, p.fido->deadline_);
    } else if (!replaceId.empty() || device) return finish(R::Invalid);

    if (auto lock = p.lock.acquire(store_.paths_, initial_.subject.uid); lock != R::Ok)
        return finish(lock);
    R result = R::Unauthorized;
    storage_ = store_.grantOperation(initial_.subject, false,
        [&](const Snapshot* prior, SubjectData& data) {
            if (!authorized(admin)) return false;
            if (Clock::now() >= p.deadline) { result = R::Timeout; return false; }
            auto* g = std::get_if<Grant>(&data.state);
            if (admin) {
                if (source_.expected && !source_.expected(prior)) {
                    result = R::Stale;
                    return false;
                }
                result = g ? R::Existing : R::Started;
                return !prior;
            }
            if (!g) {
                result = std::holds_alternative<Confirmed>(data.state) ? R::Registered : R::Missing;
                return false;
            }
            const auto time = clock_();
            const auto now = static_cast<std::uint64_t>(time);
            if (time < 0 || now < g->issued) { result = R::Clock; return false; }
            if (now >= g->expires) {
                result = R::Expired;
                data.state = Empty{};
                return true;
            }
            if (g->activation != initial_.activation) { result = R::Stale; return false; }
            if (!g->remaining) { result = R::Exhausted; return false; }
            result = charge(*g, now);
            if (result != R::Ok) return false;
            p.expected = *prior;
            p.deadline = std::min(p.deadline, Clock::now() + std::chrono::seconds(g->expires - now));
            const auto hash = verifier(initial_.subject, *g, token);
            if (hash.empty() || CRYPTO_memcmp(hash.data(), g->verifier.data(), hash.size())) {
                result = R::WrongToken;
                return true;
            }
            --g->remaining;
            result = R::Started;
            return true;
        }, [&] { return pin() && (result == R::Expired ? authorized(admin) : admit()); }, &p.expected);
    lease_.reset();
    publication_ = {};
    if (refusal_ != R::Ok) return finish(refusal_);
    if (storage_ != S::Updated && storage_ != S::Ready && storage_ != S::Created)
        return finish(failure(storage_));
    if (result != R::Started) return finish(result);
    if (!admin && storage_ != S::Updated) return finish(R::Storage);
    if (!admit()) return finish(refusal_);
    if (p.fido) {
        p.fido->bound_ = &p.expected;
        p.fido->deadline_ = p.deadline;
        if (!std::holds_alternative<Pending>(p.fido->begin(device, std::move(replaceId)))) {
            fidoReason_ = p.fido->reason();
            return finish(R::Fido);
        }
    } else if (!std::holds_alternative<Pending>(MfaOtp(providerStore, clock_).begin(p.expected, p.otp)))
        return finish(R::Otp);
    return admit() ? R::Started : finish(refusal_);
}

std::string_view MfaEnrollmentFlow::secret() {
    if (!active_) return {};
    if (!admit()) {
        if (refusal_ == R::Expired) finish(refusal_);
        return {};
    }
    return active_->otp.secret();
}

EnrollmentResult MfaEnrollmentFlow::confirm(std::string_view answer) {
    if (!active_) return R::Closed;
    if (!admit()) return finish(refusal_);
    R result;
    if (active_->fido) {
        if (!answer.empty()) return finish(R::Invalid);
        auto proof = active_->fido->confirm();
        storage_ = proof.storage;
        fidoReason_ = proof.reason;
        result = std::holds_alternative<Verified>(proof.completion) ? R::Verified : R::Fido;
    } else {
        auto providerStore = store_;
        providerStore.enrollmentGate_ = [this] { return pin() && admit(); };
        auto proof = MfaOtp(providerStore, clock_).confirm(active_->otp, answer);
        storage_ = proof.storage;
        otpReason_ = proof.reason;
        result = std::holds_alternative<Verified>(proof.completion) ? R::Verified : R::Otp;
    }
    if (refusal_ != R::Ok) return finish(refusal_);
    if (storage_ != S::Ready && storage_ != S::Updated) return finish(failure(storage_));
    return finish(result);
}

EnrollmentResult MfaEnrollmentFlow::finish(R result) {
    if (result == R::Expired && active_ && active_->lock.valid()) {
        // The receipt may already contain the rejected candidate's witness.
        // Match the exact old aggregate, never retire a newer issuance.
        const auto& old = active_->expected;
        if (std::holds_alternative<Grant>(old.record.data.state)) {
            storage_ = store_.grantOperation(initial_.subject, true,
                [&](const Snapshot* prior, SubjectData& data) {
                    if (!prior || prior->objectWitness != old.objectWitness) return false;
                    data.state = Empty{};
                    return true;
                }, [&] { return pin() && authorized(false); }, nullptr);
            if (storage_ != S::Updated && storage_ != S::Ready) result = failure(storage_);
        }
    }
    lease_.reset();
    publication_ = {};
    active_.reset();
    return result;
}

EnrollmentResult MfaEnrollmentFlow::cancel() {
    return finish(active_ ? R::Cancelled : R::Closed);
}

} // namespace fic::identity::pam::mfa_v2
