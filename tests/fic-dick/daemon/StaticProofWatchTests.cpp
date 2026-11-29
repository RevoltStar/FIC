// Regression tests for the static-inventory publication watch.
//
// A publication is processed ONCE, and only after every static check of that
// pass actually ran: a temporary database error must leave it pending so the
// daemon retries it, while a delivery failure is a separate retry obligation
// owned by the incident retry flags.
//
// The second half of the file pins the PRODUCTION decision function
// device_static_check_pass_completed(): a successful check that finds nothing
// carries no violation list at all, so "the pass ran" must be explicit and must
// never be inferred from the presence of a violation list.
#include "daemon/StaticProofWatch.h"

#include <cstdlib>
#include <iostream>
#include <string>

#include <nlohmann/json.hpp>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << "\n";
        std::exit(1);
    }
}

using json = nlohmann::json;

// The permanent check as it answers on a healthy full pass with no violation: it
// carries NO violation list at all.
json permanentCheckWithoutViolations() {
    return json{
        {"ok", true},
        {"message", "all permanent devices are connected"},
        {"scan_completed", true},
        {"static_inventory_proven", true}};
}

// The static check as it answers on a healthy pass with no violation.
json staticCheckWithoutViolations() {
    return json{
        {"ok", true},
        {"message", "no forbidden static device is present"},
        {"scan_completed", true},
        {"static_blocked", json::array()},
        {"static_inventory_proven", true},
        {"static_incident_delivered", true}};
}

} // namespace

int main() {
    using fic::device_control::StaticProofWatch;

    // The first publication is pending; after a successful pass it is not.
    {
        StaticProofWatch watch;
        const std::string key = "boot-a|111|1700000000000000000";
        require(watch.pending(key), "a new publication must be processed");
        watch.markProcessed(key);
        require(!watch.pending(key),
                "a processed publication must not be processed again");
        require(watch.processedKey() == key,
                "the watch must remember the processed publication");
    }

    // A temporary database error must NOT mark the publication processed: the
    // same publication stays pending for the bounded retry.
    {
        StaticProofWatch watch;
        const std::string key = "boot-a|111|1700000000000000000";
        // The pass failed: no markProcessed() call.
        require(watch.pending(key),
                "a failed pass must keep the publication pending");
        require(watch.pending(key),
                "the publication must still be pending on the next tick");
        // The retry succeeded this time.
        watch.markProcessed(key);
        require(!watch.pending(key), "the successful retry must close it");
    }

    // A REPEATED publication with identical subsystem flags of the same boot is
    // a new publication (different stamp) and is processed again.
    {
        StaticProofWatch watch;
        const std::string first = "boot-a|111|1700000000000000000";
        const std::string second = "boot-a|111|1700000000000001000";
        require(first != second,
                "the publication stamp must distinguish two publications");
        watch.markProcessed(first);
        require(watch.pending(second),
                "a re-publication with the same flags must be processed again");
        watch.markProcessed(second);
        require(!watch.pending(second), "the new publication is now processed");
    }

    // An unavailable proof is its own state and is re-examined when it appears.
    {
        StaticProofWatch watch;
        const std::string absent = "unproven";
        watch.markProcessed(absent);
        require(!watch.pending(absent), "an absent proof must not loop");
        require(watch.pending("boot-a|111|1700000000000000000"),
                "the proof appearing later must be processed");
    }

    // ---- The production pass-completion decision -------------------------
    using fic::device_control::device_static_check_pass_completed;

    // The defect scenario: a HEALTHY permanent pass with no violation carries no
    // `missing` list at all. The pass must still count as completed, otherwise
    // the publication is never marked processed and the checks repeat.
    require(!permanentCheckWithoutViolations().contains("missing"),
            "the fixture must model the real no-violation answer");
    require(device_static_check_pass_completed(
                permanentCheckWithoutViolations(),
                staticCheckWithoutViolations()),
            "a successful pass without violations must be completed");
    {
        StaticProofWatch watch;
        const std::string key = "boot-a|111|1700000000000000000";
        const bool completed = device_static_check_pass_completed(
            permanentCheckWithoutViolations(), staticCheckWithoutViolations());
        if (completed) watch.markProcessed(key);
        require(!watch.pending(key),
                "a completed pass must mark the publication processed");
    }

    // A completed pass that FOUND a violation is completed too, and a failed
    // delivery keeps its own incident retry obligation.
    {
        const json permanentWithViolation{
            {"ok", false},
            {"message", "missing permanent device; incident delivery failed"},
            {"scan_completed", true},
            {"missing", json::array({{{"device_id", 7}}})}};
        require(device_static_check_pass_completed(
                    permanentWithViolation, staticCheckWithoutViolations()),
                "a detected violation must count as a completed pass");

        const json staticWithFailedDelivery{
            {"ok", false},
            {"message", "forbidden static device present; incident delivery "
                        "failed"},
            {"scan_completed", true},
            {"static_blocked", json::array({{{"device_id", 9}}})},
            {"static_incident_delivered", false}};
        require(device_static_check_pass_completed(
                    permanentCheckWithoutViolations(), staticWithFailedDelivery),
                "a failed delivery must not look like an unprocessed pass");
    }

    // A pass that could not run (database error / unproven inventory) is NOT
    // completed: the publication stays pending for the bounded retry.
    {
        const json databaseError{
            {"ok", false},
            {"message", "permanent device inventory is unproven: database is "
                        "unavailable"},
            {"scan_completed", false},
            {"api_version", 1}};
        require(!device_static_check_pass_completed(
                    databaseError, staticCheckWithoutViolations()),
                "a failed permanent pass must not be completed");
        require(!device_static_check_pass_completed(
                    permanentCheckWithoutViolations(), databaseError),
                "a failed static pass must not be completed");
        // An older response without the explicit field is never assumed
        // completed either.
        const json legacy{
            {"ok", true}, {"message", "all permanent devices are connected"}};
        require(!device_static_check_pass_completed(
                    legacy, staticCheckWithoutViolations()),
                "a response without an explicit result must not be completed");
    }

    // A temporary database error keeps the publication pending, and the retry
    // after a successful pass closes it exactly once.
    {
        StaticProofWatch watch;
        const std::string key = "boot-a|111|1700000000000000000";
        const json databaseError{{"ok", false}, {"scan_completed", false}};
        bool completed = device_static_check_pass_completed(
            databaseError, staticCheckWithoutViolations());
        if (completed) watch.markProcessed(key);
        require(watch.pending(key),
                "a temporary database error must keep the publication pending");

        completed = device_static_check_pass_completed(
            permanentCheckWithoutViolations(), staticCheckWithoutViolations());
        if (completed) watch.markProcessed(key);
        require(!watch.pending(key),
                "the successful retry must close the publication");

        // A NEW publication is pending again even with identical flags.
        const std::string nextPublication = "boot-a|111|1700000000000001000";
        require(watch.pending(nextPublication),
                "a new publication must trigger a new pass");
    }


    std::cout << "Static inventory proof watch contract proven\n";
    return 0;
}
