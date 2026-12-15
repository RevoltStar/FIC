#pragma once

#include "MfaFactorContract.h"
#include "MfaSubjectStore.h"

#include <string_view>

namespace fic::identity::pam::mfa_v2 {

enum class OtpReason {
    None, Format, Mismatch, Replay, Ambiguous, Limited, Clock, Overflow,
    Incompatible, NoRegistration, Backend, Storage
};

struct OtpResult {
    Completion completion;
    OtpReason reason;
    StoreStatus storage;
};

// Pure provider boundary. A candidate (including the charged history on
// denial) is private working state until the store confirms its publication.
[[nodiscard]] Verify::Result verifyCandidate(const MfaProfile&, SubjectData& candidate,
                                             std::int64_t now, std::string_view answer,
                                             OtpReason& reason);

class OtpEnrollment {
public:
    OtpEnrollment() = default;
    ~OtpEnrollment();
    OtpEnrollment(const OtpEnrollment&) = delete;
    OtpEnrollment& operator=(const OtpEnrollment&) = delete;
    std::string_view secret() const { return secret_; }

private:
    friend class MfaOtp;
    void clear();
    std::optional<Snapshot> expected_;
    MfaProfile profile_;
    std::string secret_;
};

// Factor completion only. The trusted caller owns eligibility, the current
// profile and the local clock. No callbacks for prompts or external I/O.
class MfaOtp {
public:
    using Clock = std::int64_t (*)();
    explicit MfaOtp(MfaSubjectStore store, Clock clock = systemSeconds);
    [[nodiscard]] Begin::Result begin(const Snapshot&, OtpEnrollment&) const;
    [[nodiscard]] Cancel::Result cancel(OtpEnrollment&) const;
    [[nodiscard]] OtpResult confirm(OtpEnrollment&, std::string_view answer) const;
    [[nodiscard]] OtpResult verify(const Subject&, std::string_view answer) const;
    [[nodiscard]] OtpResult verify(const Snapshot&, std::string_view answer,
                                   const PinVerification&) const;

private:
    friend class MfaEnrollmentFlow;
    static std::int64_t systemSeconds();
    OtpResult submit(const Subject&, std::string_view answer, const OtpEnrollment*,
                     const Snapshot* expected) const;
    MfaSubjectStore store_;
    Clock clock_;
};

} // namespace fic::identity::pam::mfa_v2
