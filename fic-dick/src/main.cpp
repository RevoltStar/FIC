// file name: main.cpp
#include <iostream>
#include <exception>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/runtime/PackageState.h>
#include <fic/core/runtime/SystemBootInfo.h>
#include <fic/core/config/ConfigSchemaManager.h>
#include <fic/device-db/DB.h>
#include <fic/version/BuildInfo.h>
#include <fic/version/ProductVersion.h>
#include "daemon/DeviceControlDaemon.h"
#include "enforcement/DeviceEnforcer.h"
#include "device/DevicePaths.h"
#include "device/StaticInventoryProof.h"
#include "device/StaticInventoryRun.h"
#include "collectors/UDEVInfoCollector.h"
#include "collectors/USBInfoCollector.h"
#include "collectors/PCIInfoCollector.h"
#include "collectors/BlockInfoCollector.h"
#include "collectors/BoardInfoCollector.h"
#include "collectors/CPUInfoCollector.h"
#include "collectors/MemoryInfoCollector.h"
#include "collectors/NetInfoCollector.h"

using namespace std;

// Фабрика для создания коллектора в зависимости от подсистемы
std::unique_ptr<UDEVInfoCollector> create_collector_for_subsystem(const std::string& subsystem) {
    if (subsystem == "usb") {
        return std::make_unique<USBInfoCollector>();
    } else if (subsystem == "block") {
        return std::make_unique<BlockInfoCollector>();
    } else if(subsystem == "pci"){
        return std::make_unique<PCIInfoCollector>();
    } else if (subsystem == "usbmisc") {
        return std::make_unique<UDEVInfoCollector>(
            std::vector<std::string>{"DEVNAME", "DEVPATH", "MAJOR", "MINOR"}
        );
    }/*else if(subsystem=="net"){
        return std::make_unique<NetInfoCollector>();
    }*/
    // Для других подсистем создаем базовый коллектор со стабильными udev-полями
    return std::make_unique<UDEVInfoCollector>(
        std::vector<std::string>{"DEVPATH", "SUBSYSTEM", "DEVTYPE", "MODALIAS"}
    );
}

bool log(std::string message, logLevel logLev){
    if(message.empty()){
       return true;
    }
    return Logger::log(message, logLev, "devices");
}

std::map<std::string, std::string> env_to_map(char* envp[]) {
    std::map<std::string, std::string> result;
    if (envp == nullptr) {
        return result;
    }

    for (char** env = envp; *env != nullptr; ++env) {
        std::string entry(*env);
        std::size_t separator = entry.find('=');
        if (separator == std::string::npos || separator == 0) {
            continue;
        }
        result[entry.substr(0, separator)] = entry.substr(separator + 1);
    }
    return result;
}

int main(int argc, char* argv[], char* envp[]) {
    if (argc > 1) {
        const std::string mode(argv[1]);
        if (mode == "--version") {
            std::cout << "fic-dick " << fic::version::PRODUCT_VERSION
                      << " ipc-api=" << fic::version::IPC_API_VERSION
                      << " db-schema=" << fic::version::DEVICE_DB_SCHEMA_VERSION
                      << std::endl;
            return 0;
        }
        if (mode == "--build-info") {
            fic::version::writeBuildInfo(std::cout, "fic-dick");
            return 0;
        }
    }

    std::string pathError;
    if (!fic::core::FicRuntimePaths::initializeProduction(pathError)) {
        std::cerr << "failed to initialize FIC runtime paths: " << pathError << std::endl;
        return 1;
    }
    if (!fic::device_control::DeviceRuntimePaths::initialize(
            fic::device_control::DevicePaths::fromProductPaths(
                fic::core::FicRuntimePaths::get()),
            pathError)) {
        std::cerr << "failed to initialize device paths: " << pathError << std::endl;
        return 1;
    }

    if (argc > 1) {
        std::string mode(argv[1]);

        if (mode == "--maintenance") {
            if (argc < 3) {
                std::cerr << "maintenance command is required" << std::endl;
                return 1;
            }
            const std::string command(argv[2]);
            if (command == "initialize-db" &&
                fic::core::readPackageState().state != fic::core::PackageState::Installing) {
                std::cerr << "device database initialization requires INSTALLING admission" << std::endl;
                return 1;
            }
            try {
                DB db(fic::device_control::DeviceRuntimePaths::get().databaseOptions());
                std::string error;
                if (command == "check-db") {
                    if (!db.verifyDatabaseSchema(error)) {
                        std::cerr << "device database check failed: " << error << std::endl;
                        return 1;
                    }
                    std::cout << "device database schema is current: "
                              << fic::version::DEVICE_DB_SCHEMA_VERSION << std::endl;
                    return 0;
                }
                if (command == "initialize-db") {
                    // DB holds the existing resource lock here. Repeat
                    // admission after waiting: install completion checks the
                    // same locked database before publishing INSTALLED.
                    if (fic::core::readPackageState().state != fic::core::PackageState::Installing) {
                        std::cerr << "device initialization admission changed while waiting for database lock" << std::endl;
                        return 1;
                    }
                    if (!db.initializeDatabase() ||
                        !db.verifyDatabaseSchema(error)) {
                        if (error.empty()) {
                            error = db.lastError();
                        }
                        std::cerr << "device database initialization failed: "
                                  << error << std::endl;
                        return 1;
                    }
                    std::cout << "device database schema is initialized: "
                              << fic::version::DEVICE_DB_SCHEMA_VERSION
                              << std::endl;
                    return 0;
                }
                std::cerr << "unknown maintenance command: " << command << std::endl;
                return 1;
            } catch (const std::exception& exception) {
                std::cerr << "device database maintenance failed: "
                          << exception.what() << std::endl;
                return 1;
            }
        }

        if (!fic::core::requireInstalledPackage(pathError)) {
            std::cerr << "refusing device writer admission: " << pathError << std::endl;
            return 1;
        }

        std::string configError;
        if (!fic::core::ConfigSchemaManager::verifyConfigs(
                fic::core::FicRuntimePaths::get().configDir,
                configError)) {
            std::cerr << "refusing to start with incompatible configuration: "
                      << configError << std::endl;
            return 1;
        }

        if (mode == "--daemon" || mode == "daemon") {
            std::string socketPath;
            for (int i = 2; i + 1 < argc; ++i) {
                if (std::string(argv[i]) == "--socket") {
                    socketPath = argv[i + 1];
                }
            }
            return fic::device_control::run_daemon(socketPath);
        }

        // Собираем устройства через UDEV
        if (mode == "udev") {
            return fic::device_control::
                forward_udev_event_to_daemon(
                env_to_map(envp));
        }
        else if (mode == "enforce") {
            return fic::device_control::enforce_udev_device();
        }
        else if (mode == "reconcile") {
            return fic::device_control::
            request_reconciliation();
        }
        else if (mode == "check-permanent") {
            return fic::device_control::
                request_permanent_check();
        }
        else if (mode == "wait-daemon") {
            int timeoutSeconds = 10;

            if (argc > 2) {
                try {
                    timeoutSeconds =
                        std::stoi(argv[2]);
                } catch (const std::exception&) {
                    std::cerr
                        << "Invalid wait-daemon timeout: "
                        << argv[2]
                        << std::endl;

                    return 1;
                }
            }

            return fic::device_control::
                wait_for_daemon(timeoutSeconds);
        }
        // Собираем информацию о ЦПУ, м/плате, ОЗУ
        else if (mode == "cpu_board_memory") {
            DB db(fic::device_control::DeviceRuntimePaths::get().databaseOptions());
            if (!db.initializeDatabase()) {
                log("Ошибка инициализации базы данных", logLevel::FATAL);
                return 1;
            }

            // Invalidate the PREVIOUS publication before collecting: a failed
            // or unproven run must never leave an old proof standing in for its
            // own result, and the device daemon suspends static checks while no
            // proof exists.
            std::string proofError;
            if (!fic::device_control::remove_static_inventory_proof(
                    proofError)) {
                log("Не удалось аннулировать предыдущий результат инвентаризации "
                    "статического оборудования: " + proofError,
                    logLevel::ERROR);
                return 1;
            }

            CPUInfoCollector cic;
            BoardInfoCollector bic;
            MemoryInfoCollector mic;

            // Each subsystem run first clears the presence markers of the
            // PREVIOUS run and then collects: a record of an earlier
            // inventory (including the placeholder of a failed run) must never
            // be read as a result of this one. The three collectors stay
            // independent, so a failure of one subsystem does not hide the
            // results of the other two.
            const fic::device_control::StaticSubsystemInventory cpuRun =
                fic::device_control::run_static_subsystem_inventory(
                    db, cic, "cpu");
            const fic::device_control::StaticSubsystemInventory boardRun =
                fic::device_control::run_static_subsystem_inventory(
                    db, bic, "board");
            const fic::device_control::StaticSubsystemInventory memoryRun =
                fic::device_control::run_static_subsystem_inventory(
                    db, mic, "memory");
            if (!cpuRun.presenceCleared || !boardRun.presenceCleared ||
                !memoryRun.presenceCleared) {
                log("Не удалось сбросить признак присутствия статического "
                    "оборудования предыдущей инвентаризации; соответствующая "
                    "подсистема остаётся недостоверной",
                    logLevel::ERROR);
            }

            // Publish the per-boot proof of which static subsystems are
            // trustworthy. The device daemon accepts only this proof before it
            // derives static presence/absence violations; a failed, incomplete
            // or placeholder-only collection stays unproven and can never cause
            // a false incident. A successful process exit alone is not proof.
            fic::device_control::StaticInventoryProof proof;
            proof.bootId = SystemBootInfo::get_boot_id();
            proof.cpu = cpuRun.proven;
            proof.board = boardRun.proven;
            proof.memory = memoryRun.proven;
            if (!fic::device_control::write_static_inventory_proof(
                    proof, proofError)) {
                log("Не удалось записать результат инвентаризации статического "
                    "оборудования: " + proofError,
                    logLevel::ERROR);
                // The result of this run could not be published: the unit must
                // fail instead of reporting a successful inventory whose result
                // the device daemon can never accept.
                return 1;
            }

            if (!cpuRun.collected || !boardRun.collected ||
                !memoryRun.collected) {
                log("Ошибка сбора информации о ЦПУ, ОЗУ и материнской плате", logLevel::FATAL);
                return 1;
            }
            // The device daemon observes the proof and runs the static checks
            // itself, so this collector never depends on the daemon being up.
            return 0;
        }
        else {
            std::cerr << "Unknown mode: " << mode << std::endl;
            return 1;
        }
    } else {
        std::cerr << "Неверный синтаксис. Используйте: " << argv[0] << " [--daemon|udev|check-permanent|wait-daemon|cpu_board_memory]" << std::endl;
        return 1;
    }

    return 0;
}
