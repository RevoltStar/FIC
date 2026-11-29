#ifndef FIC_DEVICE_STATIC_INVENTORY_RUN_H
#define FIC_DEVICE_STATIC_INVENTORY_RUN_H

#include "collectors/InfoCollector.h"

#include <fic/device-db/DB.h>

#include <string>

namespace fic::device_control {

// Outcome of one static subsystem inventory run.
struct StaticSubsystemInventory {
    // The presence markers of the previous run were cleared.
    bool presenceCleared = false;
    // The collector ran and reported success.
    bool collected = false;
    // The subsystem may be treated as PROVEN for this boot: the previous
    // presence was cleared, the collector succeeded and the identities it
    // produced are trustworthy.
    bool proven = false;
};

// Runs one static subsystem inventory in the order the proof requires:
//
//   1. clear the current-boot presence markers of the subsystem, so a record of
//      a previous run (including the placeholder of a failed run) can never be
//      read as a result of this one;
//   2. collect, which marks the devices actually found with the current boot id
//      through the existing collector path.
//
// A failed presence reset leaves the subsystem UNPROVEN and does not run the
// collector: writing new presence on top of records whose state could not be
// reset would make the published proof describe something this run never
// observed. The subsystems are independent, so one failing subsystem never
// blocks another.
StaticSubsystemInventory run_static_subsystem_inventory(
    DB& db, InfoCollector& collector, const std::string& subsystem);

} // namespace fic::device_control

#endif // FIC_DEVICE_STATIC_INVENTORY_RUN_H
