// Regression tests for a repeated static hardware inventory run.
//
// The defect these tests pin: the collector invalidates the previous proof, but a
// record written by the PREVIOUS run (including the placeholder of a failed run)
// used to keep the current boot_id. After a later successful run published a
// trustworthy proof, that stale record was read as "present" and could create a
// false incident for administrative rules the administrator had configured.
//
// The tests drive the REAL production path: DB::clearSubsystemPresence(), the
// real device insert/update path of InfoCollector::process_device() and the
// production run_static_subsystem_inventory() decision (presence reset ->
// collect -> proven), then publish and read back a real proof.
#include "device/StaticInventoryRun.h"
#include "device/StaticInventoryProof.h"
#include "device/DevicePaths.h"

#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/device-db/DB.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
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

using fic::device_control::StaticSubsystemInventory;

// A collector whose behaviour is fully controlled by the test, but which stores
// devices through the REAL InfoCollector path.
class FakeStaticCollector : public InfoCollector {
public:
    enum class Mode {
        Succeed,      // stores a usable identity (proven)
        Placeholder,  // stores a placeholder record, not proven
        Fail          // reports a failed collection, stores nothing
    };

    FakeStaticCollector(const std::string& subsystem,
                        Mode mode,
                        std::string identity)
        : InfoCollector({"Manufacturer", "Part Number", "Serial Number", "Size",
                         "Speed", "Type", "Locator"}),
          subsystem_(subsystem),
          mode_(mode),
          identity_(std::move(identity)) {}

    bool process_device_concrete() override {
        ++runs_;
        if (mode_ == Mode::Fail) {
            this->inventoryProven_ = false;
            return false;
        }
        for (auto& entry : this->deviceParam) {
            entry.second = "value-" + identity_;
        }
        if (mode_ == Mode::Placeholder) {
            // A placeholder keeps the record visible but proves nothing about the
            // concrete hardware.
            this->inventoryProven_ = false;
            this->deviceParam["Manufacturer"] = "[Неизвестное оборудование]";
        }
        return this->process_device(
            subsystem_,
            fic::device_control::DeviceRuntimePaths::get().databaseFile
                .parent_path() / (subsystem_ + "_list"));
    }

    int runs() const { return runs_; }

private:
    std::string subsystem_;
    Mode mode_;
    std::string identity_;
    int runs_ = 0;
};

class TempTree {
public:
    TempTree() {
        root_ = fs::temp_directory_path() /
            ("fic-static-inventory-run-" + std::to_string(::getpid()));
        std::error_code ignored;
        fs::remove_all(root_, ignored);
        fs::create_directories(root_ / "log");
        fs::create_directories(root_ / "data");
        fs::create_directories(root_ / "run");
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
        auto devicePaths =
            fic::device_control::DevicePaths::fromProductPaths(paths_);
        require(devicePaths.validate(error), error);
        require(fic::device_control::DeviceRuntimePaths::initialize(
                    devicePaths, error),
                error);
    }

    ~TempTree() {
        std::error_code ignored;
        fs::remove_all(root_, ignored);
    }

    std::unique_ptr<DB> makeDb() const {
        auto db = std::make_unique<DB>(DBOptions{
            paths_.deviceDatabaseFile,
            paths_.deviceDatabaseLockFile,
            paths_.lockDebugLogFile,
            false
        });
        require(db->initializeDatabase(),
                "the fixture database must initialize");
        return db;
    }

    const fs::path& root() const { return root_; }

private:
    fs::path root_;
    fic::core::FicProductPaths paths_;
};

std::string current_boot_id() {
    std::ifstream file("/proc/sys/kernel/random/boot_id");
    std::string bootId;
    std::getline(file, bootId);
    while (!bootId.empty() &&
           (bootId.back() == '\n' || bootId.back() == '\r')) {
        bootId.pop_back();
    }
    return bootId;
}

// The presence criterion the device daemon uses for static hardware: a device is
// present for this boot only while its boot_id equals the current boot.
bool present_for_this_boot(const DeviceInfo& device) {
    return !current_boot_id().empty() && device.boot_id == current_boot_id();
}

std::vector<DeviceInfo> present_of_subsystem(DB& db,
                                             const std::string& subsystem) {
    std::vector<DeviceInfo> present;
    for (const DeviceInfo& device : db.getDevicesByType(subsystem)) {
        if (present_for_this_boot(device)) {
            present.push_back(device);
        }
    }
    return present;
}

} // namespace


int main() {
    using namespace fic::device_control;

    TempTree tree;
    const std::unique_ptr<DB> dbHolder = tree.makeDb();
    DB& db = *dbHolder;
    const std::string bootId = current_boot_id();
    require(!bootId.empty(), "the current boot id must be readable");

    // ---- R1: a failed run leaves a placeholder, the next successful run must
    //          not read that placeholder as present hardware -----------------
    {
        FakeStaticCollector failedRun("cpu", FakeStaticCollector::Mode::Placeholder,
                                      "unknown-placeholder");
        const StaticSubsystemInventory first =
            run_static_subsystem_inventory(db, failedRun, "cpu");
        require(first.presenceCleared,
                "the previous presence markers must be cleared");
        require(first.collected,
                "the placeholder collection itself stores a record");
        require(!first.proven,
                "a placeholder collection must not prove the subsystem");

        DeviceInfo placeholderRow;
        for (const DeviceInfo& device : db.getDevicesByType("cpu")) {
            if (device.devpath.rfind("/cpu_list/", 0) == 0) {
                placeholderRow = device;
                break;
            }
        }
        require(placeholderRow.id > 0,
                "the placeholder record must be stored for display");
        require(placeholderRow.boot_id == bootId,
                "the placeholder of the failed run is present for the moment");

        // An administrator rule on the placeholder: it must never turn into an
        // incident through a later, unrelated run.
        require(db.updateDeviceControl(placeholderRow.id, "blocked", true, true,
                                       "inherit"),
                "the administrative rule must be stored");

        FakeStaticCollector realRun("cpu", FakeStaticCollector::Mode::Succeed,
                                    "real-cpu");
        const StaticSubsystemInventory second =
            run_static_subsystem_inventory(db, realRun, "cpu");
        require(second.presenceCleared && second.collected && second.proven,
                "a successful run must prove the CPU subsystem");

        const DeviceInfo stalePlaceholder = db.getDeviceById(placeholderRow.id);
        require(stalePlaceholder.id == placeholderRow.id,
                "the historical record must be preserved");
        require(stalePlaceholder.boot_id.empty(),
                "a record of the previous run must NOT be present for this run");
        require(!present_for_this_boot(stalePlaceholder),
                "the stale placeholder must not be a present forbidden device");
        require(stalePlaceholder.control_level == "blocked" &&
                    stalePlaceholder.control_explicit,
                "the administrative rule must survive the new inventory");

        const DeviceInfo realDevice =
            db.getDeviceByHashAndSubsystem(realRun.create_hash(), "cpu");
        require(realDevice.id > 0,
                "the device found by the successful run must be stored");
        require(present_for_this_boot(realDevice),
                "the device found by this run must be present");

        const std::vector<DeviceInfo> present = present_of_subsystem(db, "cpu");
        require(present.size() == 1 && present.front().id == realDevice.id,
                "only the hardware found by THIS run may be present");
    }


    // ---- R2: the same flow for the board and the memory subsystem ----------
    for (const std::string subsystem : {"board", "memory"}) {
        FakeStaticCollector failedRun(subsystem,
                                      FakeStaticCollector::Mode::Placeholder,
                                      "unknown-" + subsystem);
        const StaticSubsystemInventory first =
            run_static_subsystem_inventory(db, failedRun, subsystem);
        require(first.collected && !first.proven,
                subsystem + ": a placeholder run must not prove the subsystem");
        require(present_of_subsystem(db, subsystem).size() == 1,
                subsystem + ": the placeholder is present before the next run");

        FakeStaticCollector realRun(subsystem, FakeStaticCollector::Mode::Succeed,
                                    "real-" + subsystem);
        const StaticSubsystemInventory second =
            run_static_subsystem_inventory(db, realRun, subsystem);
        require(second.proven, subsystem + ": the successful run must be proven");
        const std::vector<DeviceInfo> present =
            present_of_subsystem(db, subsystem);
        require(present.size() == 1,
                subsystem + ": exactly one occurrence may be present");
        require(present.front().id ==
                    db.getDeviceByHashAndSubsystem(realRun.create_hash(),
                                                   subsystem).id,
                subsystem + ": the present device must be the one found now");
    }

    // ---- R3: a repeated successful run of unchanged hardware keeps identity
    //          and configuration, and stays proven --------------------------
    {
        FakeStaticCollector first("cpu", FakeStaticCollector::Mode::Succeed,
                                  "stable-cpu");
        require(run_static_subsystem_inventory(db, first, "cpu").proven,
                "the first successful run must be proven");
        const DeviceInfo stored =
            db.getDeviceByHashAndSubsystem(first.create_hash(), "cpu");
        require(stored.id > 0, "the found device must exist");
        require(db.updateDeviceControl(stored.id, "permanent", true, false,
                                       "deny"),
                "the administrative rule must be stored");

        FakeStaticCollector repeated("cpu", FakeStaticCollector::Mode::Succeed,
                                     "stable-cpu");
        const StaticSubsystemInventory again =
            run_static_subsystem_inventory(db, repeated, "cpu");
        require(again.proven, "an unchanged device must stay proven");
        const DeviceInfo after = db.getDeviceByHashAndSubsystem(
            repeated.create_hash(), "cpu");
        require(after.id == stored.id,
                "the same identity must keep the same device id");
        require(after.control_level == "permanent" && after.control_explicit &&
                    after.children_control == "deny",
                "the administrative rule must be preserved");
        require(present_for_this_boot(after),
                "the re-detected device must be present");
        require(present_of_subsystem(db, "cpu").size() == 1,
                "a repeated run must not duplicate the presence");
    }

    // ---- R4: a missing permanent device is detected after a PROVEN run ----
    {
        FakeStaticCollector found("cpu", FakeStaticCollector::Mode::Succeed,
                                  "cpu-present");
        require(run_static_subsystem_inventory(db, found, "cpu").proven,
                "the run must be proven");
        const DeviceInfo presentDevice =
            db.getDeviceByHashAndSubsystem(found.create_hash(), "cpu");

        // An obligation this run did not find: it must become absent, which is
        // exactly the daemon's "permanent device is missing".
        DeviceInfo permanent;
        permanent.device_hash = "cpu-that-disappeared";
        permanent.devpath = "/cpu_list/cpu-that-disappeared";
        permanent.subsystem = "cpu";
        permanent.device_type = "cpu";
        permanent.parent_id = db.getDeviceByPath("/cpu_list").id;
        permanent.control_level = "permanent";
        permanent.control_explicit = true;
        permanent.ignore_hierarchy = true;
        permanent.boot_id = bootId;
        permanent.children_control = "inherit";
        const int permanentId = db.addDevice(permanent);
        require(permanentId > 0, "the permanent fixture device must be stored");

        FakeStaticCollector next("cpu", FakeStaticCollector::Mode::Succeed,
                                 "cpu-present");
        require(run_static_subsystem_inventory(db, next, "cpu").proven,
                "the second run must be proven");
        require(!present_for_this_boot(db.getDeviceById(permanentId)),
                "a device not found by the proven run must be absent");
        require(present_for_this_boot(db.getDeviceById(presentDevice.id)),
                "the device found by the run must not be reported missing");
    }

    // ---- R5: a failed collection is never proof of ABSENCE -----------------
    {
        FakeStaticCollector fail("cpu", FakeStaticCollector::Mode::Fail,
                                 "unused");
        const StaticSubsystemInventory failed =
            run_static_subsystem_inventory(db, fail, "cpu");
        require(failed.presenceCleared,
                "the presence reset happens before the collection");
        require(!failed.collected && !failed.proven,
                "a failed collection must not prove the subsystem");
        require(present_of_subsystem(db, "cpu").empty(),
                "nothing may be present after a failed collection");
    }

    // ---- R6: a failed presence reset keeps the subsystem unproven and does
    //          not let the collector write anything --------------------------
    {
        FakeStaticCollector notRun("cpu", FakeStaticCollector::Mode::Succeed,
                                   "cpu-after-reset-failure");
        db.setInventoryFaultHookForTests(
            [](const char* stage) {
                return std::string(stage) == "presence_reset";
            });
        const StaticSubsystemInventory blocked =
            run_static_subsystem_inventory(db, notRun, "cpu");
        db.setInventoryFaultHookForTests(nullptr);

        require(!blocked.presenceCleared,
                "the presence reset must report its failure");
        require(!blocked.collected && notRun.runs() == 0,
                "the collector must not run after a failed presence reset");
        require(!blocked.proven,
                "a failed presence reset must leave the subsystem unproven");
        require(db.getDeviceByHashAndSubsystem(notRun.create_hash(), "cpu").id <= 0,
                "no new presence may be written by a blocked run");

        // The failure is temporary: the same subsystem recovers on the retry.
        FakeStaticCollector retry("cpu", FakeStaticCollector::Mode::Succeed,
                                  "cpu-after-reset-failure");
        require(run_static_subsystem_inventory(db, retry, "cpu").proven,
                "the retried run must be proven");
    }

    // ---- R7: static and dynamic inventory stay independent -----------------
    {
        DeviceInfo dynamicDevice;
        dynamicDevice.device_hash = "usb-dynamic";
        dynamicDevice.devpath = "/devices/pci0000:00/usb1/1-1";
        dynamicDevice.subsystem = "usb";
        dynamicDevice.device_type = "usb_device";
        dynamicDevice.parent_id = db.getDeviceByPath("/devices").id;
        dynamicDevice.control_level = "allowed";
        dynamicDevice.control_explicit = false;
        dynamicDevice.ignore_hierarchy = false;
        dynamicDevice.boot_id = bootId;
        dynamicDevice.children_control = "inherit";
        const int dynamicId = db.addDevice(dynamicDevice);
        require(dynamicId > 0, "the dynamic fixture device must be stored");

        require(db.clearSubsystemPresence("cpu"),
                "the CPU presence reset must succeed");
        require(db.getDeviceById(dynamicId).boot_id == bootId,
                "a static presence reset must not touch dynamic devices");
    }

    // ---- R8: the proof published from these runs is truthful --------------
    {
        FakeStaticCollector cpu("cpu", FakeStaticCollector::Mode::Succeed,
                                "proof-cpu");
        FakeStaticCollector board("board", FakeStaticCollector::Mode::Fail,
                                  "proof-board");
        FakeStaticCollector memory("memory", FakeStaticCollector::Mode::Placeholder,
                                   "proof-memory");
        const StaticSubsystemInventory cpuRun =
            run_static_subsystem_inventory(db, cpu, "cpu");
        const StaticSubsystemInventory boardRun =
            run_static_subsystem_inventory(db, board, "board");
        const StaticSubsystemInventory memoryRun =
            run_static_subsystem_inventory(db, memory, "memory");

        StaticInventoryProof proof;
        proof.bootId = bootId;
        proof.cpu = cpuRun.proven;
        proof.board = boardRun.proven;
        proof.memory = memoryRun.proven;
        std::string error;
        require(write_static_inventory_proof(proof, error), error);
        const auto published = read_static_inventory_proof(error);
        require(published.has_value(), error);
        require(published->proven("cpu", bootId),
                "the successful subsystem must be proven in the published proof");
        require(!published->proven("board", bootId),
                "a failed collection must not be published as proven");
        require(!published->proven("memory", bootId),
                "a placeholder collection must not be published as proven");
    }

    std::cout << "Static inventory run contract proven\n";
    return 0;
}
