#ifndef FIC_DICK_DAEMON_STATIC_PROOF_WATCH_H
#define FIC_DICK_DAEMON_STATIC_PROOF_WATCH_H

#include <nlohmann/json.hpp>

#include <string>

namespace fic::device_control {

// Tracks which static-inventory publication was FULLY processed.
//
// A publication is marked processed only after every static check of that pass
// actually ran. A temporary database error therefore leaves the publication
// pending, so the daemon retries it instead of silently dropping it; the retry
// cadence is bounded by the caller's throttling.
//
// A delivery failure is NOT a processing failure: the established violation
// keeps its own incident retry obligation, and the publication itself was
// handled.
class StaticProofWatch {
public:
    bool pending(const std::string& key) const { return key != processedKey_; }

    void markProcessed(const std::string& key) { processedKey_ = key; }

    const std::string& processedKey() const { return processedKey_; }

    void reset() { processedKey_.clear(); }

private:
    std::string processedKey_;
};

// Decides whether ONE static-check pass actually ran, so its publication may be
// marked processed.
//
// The pass result is EXPLICIT ("scan_completed"), never inferred from the
// presence of a violation list: a successful pass that finds nothing carries no
// violation list at all.
//
//   completed, no violation      -> processed;
//   completed, violations found  -> processed (a delivery failure keeps its own
//                                   incident retry obligation);
//   not completed (database error or unproven inventory data) -> not processed,
//                                   the caller retries with a bounded interval.
inline bool device_static_check_pass_completed(
    const nlohmann::json& permanentCheck,
    const nlohmann::json& staticCheck) {
    return permanentCheck.value("scan_completed", false) &&
           staticCheck.value("scan_completed", false);
}

} // namespace fic::device_control

#endif // FIC_DICK_DAEMON_STATIC_PROOF_WATCH_H
