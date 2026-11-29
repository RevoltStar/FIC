#include "device/StaticInventoryRun.h"

namespace fic::device_control {

StaticSubsystemInventory run_static_subsystem_inventory(
    DB& db, InfoCollector& collector, const std::string& subsystem) {
    StaticSubsystemInventory result;
    result.presenceCleared = db.clearSubsystemPresence(subsystem);
    if (!result.presenceCleared) {
        // Nothing may be marked present: the previous records could not be
        // invalidated, so the subsystem stays unproven for this run.
        return result;
    }
    result.collected = collector.process_device_concrete();
    result.proven = result.collected && collector.inventory_proven();
    return result;
}

} // namespace fic::device_control
