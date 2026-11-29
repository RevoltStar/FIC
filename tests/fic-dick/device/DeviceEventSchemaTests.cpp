// Regression tests for the device event journal schema.
//
// The device daemon records detector facts as `event_type = "incident"`, so the
// journal schema must accept that type. The tests create a REAL database (a
// fresh file, no migration), write and read every allowed event type, and prove
// that an unknown type is still rejected: a TEXT column without the constraint
// would silently accept anything.
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/device-db/DB.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << "\n";
        std::exit(1);
    }
}

class TempTree {
public:
    TempTree() {
        root_ = fs::temp_directory_path() /
            ("fic-device-event-schema-" + std::to_string(::getpid()));
        std::error_code ignored;
        fs::remove_all(root_, ignored);
        fs::create_directories(root_ / "log");
        fs::create_directories(root_ / "data");
        paths_ = fic::core::FicProductPaths::production();
        paths_.privateBinDir = root_ / "bin";
        paths_.configDir = root_ / "config";
        paths_.languageDir = root_ / "lang";
        paths_.logDir = root_ / "log";
        paths_.notifyDir = root_ / "notify";
        paths_.dataDir = root_ / "data";
        paths_.shareDir = root_ / "share";
        paths_.imageDir = root_ / "image";
        paths_.runtimeDir = root_ / "run";
        paths_.lockStatusFile = root_ / "lockstatus";
        paths_.commandHashFile = root_ / "data/commandhash.txt";
        paths_.deviceDatabaseFile = root_ / "data/devices.db";
        paths_.deviceDatabaseLockFile = root_ / "log/devices.lock";
        paths_.lockDebugLogFile = root_ / "log/db-lock.log";
        std::string error;
        require(paths_.validate(error), error);
        require(fic::core::FicRuntimePaths::initialize(paths_, error), error);
    }

    ~TempTree() {
        std::error_code ignored;
        fs::remove_all(root_, ignored);
    }

    // A brand-new database file: the schema under test is the one this binary
    // creates, not a migrated one.
    std::unique_ptr<DB> makeFreshDb(const std::string& name) const {
        auto db = std::make_unique<DB>(DBOptions{
            root_ / "data" / (name + ".db"),
            root_ / "log" / (name + ".lock"),
            root_ / "log" / (name + ".link.log"),
            false
        });
        require(db->initializeDatabase(), "the fixture database must initialize");
        return db;
    }

    const fs::path& root() const { return root_; }

private:
    fs::path root_;
    fic::core::FicProductPaths paths_;
};

int addDeviceRow(DB& db, const std::string& hash) {
    const DeviceInfo root = db.getDeviceByPath("/devices");
    require(root.id > 0, "the devices root row must exist");
    DeviceInfo device;
    device.device_hash = hash;
    device.devpath = "/devices/" + hash;
    device.subsystem = "usb";
    device.device_type = "usb_device";
    device.parent_id = root.id;
    device.control_level = "allowed";
    device.control_explicit = false;
    device.ignore_hierarchy = false;
    device.boot_id = "";
    device.children_control = "inherit";
    const int id = db.addDevice(device);
    require(id > 0, "the fixture device must be stored");
    return id;
}


} // namespace

int main() {
    TempTree tree;
    const std::unique_ptr<DB> dbHolder = tree.makeFreshDb("fresh");
    DB& db = *dbHolder;
    const int deviceId = addDeviceRow(db, "event-schema-device");

    // ---- Every allowed event type is stored, including `incident` ---------
    const std::vector<std::string> allowedTypes = {
        "connect", "disconnect", "block", "allow", "lock", "unlock", "incident"};
    for (const std::string& type : allowedTypes) {
        const int eventId = db.addDeviceEvent(DeviceEvent{
            0, deviceId, type, "success", "schema test: " + type, ""});
        require(eventId > 0,
                "the journal must accept the event type: " + type);
    }

    // ---- The stored events are readable, with their real type and device ---
    {
        const std::vector<DeviceEvent> events = db.getDeviceEvents(deviceId, 100);
        require(events.size() == allowedTypes.size(),
                "every stored event must be readable: got " +
                    std::to_string(events.size()));
        for (const std::string& type : allowedTypes) {
            bool found = false;
            for (const DeviceEvent& event : events) {
                if (event.event_type == type && event.device_id == deviceId &&
                    event.event_result == "success") {
                    found = true;
                }
            }
            require(found, "the stored event must keep its type: " + type);
        }
    }

    // ---- The type filter returns the incident events only ------------------
    {
        const std::vector<DeviceEvent> incidents =
            db.getRecentEvents("incident", 100);
        require(incidents.size() == 1,
                "the incident filter must return exactly the incident event");
        require(incidents.front().event_type == "incident" &&
                    incidents.front().device_id == deviceId,
                "the filtered event must be the real incident event");
        require(incidents.front().event_details.find("incident") !=
                    std::string::npos,
                "the incident details must be readable");
    }

    // ---- An unknown event type is still rejected --------------------------
    require(db.addDeviceEvent(DeviceEvent{
                0, deviceId, "bogus_type", "success", "must not be stored", ""}) <= 0,
            "an unknown event type must be rejected by the schema");
    require(db.addDeviceEvent(DeviceEvent{
                0, deviceId, "incident", "bogus_result", "must not be stored", ""}) <= 0,
            "an unknown event result must be rejected by the schema");

    // ---- A journal row requires a real device row -------------------------
    // The device daemon never invents a device id: a fact established for a live
    // device without a database record is delivered by DEVPATH only.
    require(db.addDeviceEvent(DeviceEvent{
                0, 0, "incident", "success", "no device row", ""}) <= 0,
            "a journal row without a real device must not be stored");

    // ---- A second, freshly created database accepts incident events too ----
    {
        const std::unique_ptr<DB> other = tree.makeFreshDb("second");
        const int otherDevice = addDeviceRow(*other, "second-db-device");
        require(other->addDeviceEvent(DeviceEvent{
                    0, otherDevice, "incident", "error", "fresh schema", ""}) > 0,
                "a freshly created database must accept incident events");
        require(!other->getRecentEvents("incident", 10).empty(),
                "the fresh database must return the stored incident event");
    }

    // The previously stored events are untouched by the rejected writes.
    require(db.getDeviceEvents(deviceId, 100).size() == allowedTypes.size(),
            "rejected writes must not create journal rows");

    std::cout << "Device event journal schema contract proven\n";
    return 0;
}
