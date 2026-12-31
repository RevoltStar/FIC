#pragma once

namespace fic::rollback { class MutationJournal; }
namespace fic::identity::pam::mfa_v2::admin { class Authority; }

namespace fic::identity::pam {

// C2 normally refuses to modify a graph pinned by MFA. The System authority
// may authorize its own synchronous C2 callback while it holds the exclusive
// lease, then reprove and publish the resulting graph before releasing it.
class PamPasswordMfaWriteScope {
public:
    static bool permits(const rollback::MutationJournal& journal) {
        return active_ == &journal;
    }

private:
    friend class mfa_v2::admin::Authority;
    explicit PamPasswordMfaWriteScope(const rollback::MutationJournal* journal)
        : previous_(active_) { active_ = journal; }
    ~PamPasswordMfaWriteScope() { active_ = previous_; }
    PamPasswordMfaWriteScope(const PamPasswordMfaWriteScope&) = delete;
    PamPasswordMfaWriteScope& operator=(const PamPasswordMfaWriteScope&) = delete;

    inline static thread_local const rollback::MutationJournal* active_ = nullptr;
    const rollback::MutationJournal* previous_;
};

} // namespace fic::identity::pam
