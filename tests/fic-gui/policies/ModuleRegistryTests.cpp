#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/logging/Logger.h>

#include "policy/registry/PolicyRegistry.h"
#include "policy/registry/PolicyRegistryInitialization.h"
#include "policy/registry/PolicyRegistryJson.h"
#include "modules/audit/logging/policies/AUDIT_log_level.h"
#include "modules/global/system_settings/policies/GLOBAL_lang.h"

#include <nlohmann/json.hpp>

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace {
class ExplicitIntegerPolicy final : public Policy {
public:
    ExplicitIntegerPolicy() {
        moduleName="IDENTITY_ACCESS";submoduleName="SSSD";
        policyName="sssd_account_cache_expiration";
        policyTypeValue=std::make_unique<IntPolicyTypeValue>(0,3650);
        moduleConf=std::make_unique<ModuleConfigFileHandler>(moduleName);
        moduleConf->loadConfig();
    }
    bool apply() override { return false; }
};
class UnknownModulePolicy final : public Policy {
public:
    UnknownModulePolicy()
    {
        moduleName = "UNKNOWN";
        submoduleName = "test";
        policyName = "unknown_policy";
    }

    bool apply() override { return true; }
};

class DependencyPolicy final : public Policy {
public:
    DependencyPolicy(
        const std::string& name,
        const PolicyRef& dependency)
    {
        initializeModuleConfiguration("AUDIT");
        submoduleName = "dependency_test";
        policyName = name;
        addRequiredDependency(dependency);
    }

    bool apply() override { return true; }
};
}

int main()
{
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() /
        ("fic-module-registry-test-" + std::to_string(::getpid()));
    fs::remove_all(root);
    fs::create_directories(root / "config");
    fs::create_directories(root / "log");
    std::ofstream(root / "config/GLOBAL.conf")
        << "_schema_version=1\nlang.status=ENABLE\nlang.value=ru\n";
    std::ofstream(root / "config/AUDIT.conf")
        << "_schema_version=1\nlog_level.status=ENABLE\nlog_level.value=FATAL\n";

    auto paths = fic::core::FicProductPaths::production();
    paths.configDir = root / "config";
    paths.logDir = root / "log";
    std::string error;
    assert(fic::core::FicRuntimePaths::initialize(paths, error));

    // No-default integer must remain unset rather than acquiring native zero.
    std::ofstream(root / "config/IDENTITY_ACCESS.conf")
        << "_schema_version=1\nsssd_account_cache_expiration.status=DISABLE\n";
    ExplicitIntegerPolicy unset;
    assert(!unset.getPolicyTypeValue().hasDefaultValue()&&unset.getDefaultValue().empty());
    auto descriptor=policyToJson(unset.moduleName,unset.submoduleName,unset.policyName,unset);
    assert(descriptor["default_value"].is_null()&&!descriptor["set"].get<bool>()&&!descriptor["value_valid"].get<bool>()&&descriptor["value"]=="");
    ModuleConfigFileHandler config("IDENTITY_ACCESS");assert(config.loadConfig());
    assert(!unset.validateValueBeforeEnable(config,error));
    assert(config.getPolicyStatus(unset.policyName)=="DISABLE");
    for(const std::string value:{"0","60","3650"}) {
        assert(config.setPolicyValue(unset.policyName,value)&&config.saveConfig());
        ExplicitIntegerPolicy configured;
        assert(configured.validateValueBeforeEnable(config,error));
        assert(configured.getValue()==std::optional<std::string>(value));
        auto json=policyToJson(configured.moduleName,configured.submoduleName,configured.policyName,configured);
        assert(json["default_value"].is_null()&&json["value"]==value&&json["value_valid"].get<bool>());
    }
    for(const std::string value:{"","-1","3651","true","60days"}) {
        assert(config.setPolicyValue(unset.policyName,value));
        assert(!unset.validateValueBeforeEnable(config,error));
    }
    IntPolicyTypeValue existing(0,3650,30);
    assert(existing.hasDefaultValue()&&existing.getDefaultValue()=="30");

    PolicyRegistry registry;
    assert(rebuildPolicyRegistry([] {
        PolicyList policies;
        policies.push_back(std::make_unique<AUDIT_log_level>());
        policies.push_back(std::make_unique<GLOBAL_lang>());
        return policies;
    }, registry, error));
    for(const auto& ref:registry.policyRefs())assert(registry.findPolicy(ref)->ownerRegistry()==&registry);
    PolicyRegistry moved(std::move(registry));
    for(const auto& ref:moved.policyRefs())assert(moved.findPolicy(ref)->ownerRegistry()==&moved);
    registry=std::move(moved);
    for(const auto& ref:registry.policyRefs())assert(registry.findPolicy(ref)->ownerRegistry()==&registry);


    assert(registry.at("DC").view == ModuleView::Device);
    assert(registry.at("AUDIT").view == ModuleView::Audit);
    assert(registry.at("DAC").view == ModuleView::Standard);
    assert(registry.at("GLOBAL").view == ModuleView::Standard);
    assert(registry.at("AUDIT").submodules.at("logging").count("log_level") == 1);
    assert(registry.at("GLOBAL").submodules.at("system_settings").count("lang") == 1);
    assert(registry.at("GLOBAL").submodules.at("system_settings").count("log_level") == 0);
    assert(registry.at("DAC").submodules.empty());

    const nlohmann::json descriptors = moduleDescriptorsJson(registry);
    assert(descriptors == nlohmann::json::array({
    {
        {"name", "AUDIT"},
        {"view", "audit"},
        {"display_order", 80}
    },
    {
        {"name", "DAC"},
        {"view", "standard"},
        {"display_order", 10}
    },
    {
        {"name", "DC"},
        {"view", "device"},
        {"display_order", 70}
    },
    {
        {"name", "FIREWALL"},
        {"view", "standard"},
        {"display_order", 60}
    },
    {
        {"name", "GLOBAL"},
        {"view", "standard"},
        {"display_order", 90}
    },
    {
        {"name", "IDENTITY_ACCESS"},
        {"view", "standard"},
        {"display_order", 20}
    },
    {
        {"name", "NET"},
        {"view", "standard"},
        {"display_order", 50}
    },
    {
        {"name", "OSS"},
        {"view", "standard"},
        {"display_order", 40}
    },
    {
        {"name", "SYSCTL"},
        {"view", "standard"},
        {"display_order", 30}
    }
    }));
    for (const auto& descriptor : descriptors) {
        assert(descriptor.size() == 3);
        assert(descriptor.contains("name"));
        assert(descriptor.contains("view"));
        assert(descriptor.contains("display_order"));
    }

    Policy* const originalAuditPolicy =
        registry.at("AUDIT").submodules.at("logging").at("log_level").get();

    std::vector<std::unique_ptr<Policy>> unknownModulePolicies;
    unknownModulePolicies.push_back(std::make_unique<UnknownModulePolicy>());
    assert(!buildPolicyRegistry(
        std::move(unknownModulePolicies), registry, error));
    assert(error == "policy references unknown module: UNKNOWN");
    assert(moduleDescriptorsJson(registry) == descriptors);
    assert(registry.at("AUDIT").submodules.at("logging").at("log_level").get() ==
           originalAuditPolicy);
    assert(!registry.empty());

    std::vector<std::unique_ptr<Policy>> duplicatePolicies;
    duplicatePolicies.push_back(std::make_unique<AUDIT_log_level>());
    duplicatePolicies.push_back(std::make_unique<AUDIT_log_level>());
    assert(!buildPolicyRegistry(std::move(duplicatePolicies), registry, error));
    assert(error == "duplicate policy registration: AUDIT/logging/log_level");
    assert(moduleDescriptorsJson(registry) == descriptors);
    assert(registry.at("AUDIT").submodules.at("logging").at("log_level").get() ==
           originalAuditPolicy);

    std::vector<std::unique_ptr<Policy>> invalidDependencyPolicies;
    invalidDependencyPolicies.push_back(std::make_unique<DependencyPolicy>(
        "dependent",
        PolicyRef{"AUDIT", "dependency_test", "missing"}));
    assert(!buildPolicyRegistry(
        std::move(invalidDependencyPolicies), registry, error));
    assert(error.find("references unknown dependency") != std::string::npos);
    assert(moduleDescriptorsJson(registry) == descriptors);
    assert(registry.at("AUDIT").submodules.at("logging").at("log_level").get() ==
           originalAuditPolicy);

    assert(!rebuildPolicyRegistry([]() -> std::vector<std::unique_ptr<Policy>> {
        throw std::runtime_error("policy constructor failed");
    }, registry, error));
    assert(error == "PolicyRegistry policy creation failed: policy constructor failed");
    assert(moduleDescriptorsJson(registry) == descriptors);
    assert(registry.at("AUDIT").submodules.at("logging").at("log_level").get() ==
           originalAuditPolicy);

    PolicyRegistry metadataConflictRegistry;
    assert(metadataConflictRegistry.addModule(
        "DAC", ModuleView::Standard, 10, error));

    assert(!metadataConflictRegistry.addModule(
        "DAC", ModuleView::Audit, 10, error));
    assert(error == "conflicting view for module: DAC");

    assert(!metadataConflictRegistry.addModule(
        "DAC", ModuleView::Standard, 20, error));
    assert(error == "conflicting display order for module: DAC");

    Logger::ScopedCapture capture;
    assert(Logger::log("filtered", logLevel::ERROR, "daemon"));
    assert(Logger::log("accepted", logLevel::FATAL, "daemon"));
    const LogCaptureResult captured = capture.finish();
    assert(captured.records.size() == 1);
    assert(captured.records.front().message == "accepted");

    Policy* auditPolicy = registry.at("AUDIT").submodules.at("logging").at("log_level").get();
    assert(auditPolicy->moduleName == "AUDIT");
    assert(auditPolicy->submoduleName == "logging");
    assert(auditPolicy->policyName == "log_level");
    assert(auditPolicy->getValue() == std::optional<std::string>("FATAL"));

    std::ofstream(root / "config/AUDIT.conf", std::ios::trunc)
        << "_schema_version=1\nlog_level.status=ENABLE\nlog_level.value=NoLog\n";
    Logger::ScopedCapture noLogCapture;
    assert(Logger::log("suppressed by NoLog", logLevel::FATAL, "daemon"));
    assert(noLogCapture.finish().records.empty());

    // Check admission per instance, even when another instance of the same
    // module succeeded and the file is readable again before registration.
    const auto auditPath = root / "config/AUDIT.conf";
    const auto globalPath = root / "config/GLOBAL.conf";
    PolicyRegistry operational;
    PolicyList partial;
    partial.push_back(std::make_unique<DependencyPolicy>("dependent",
        PolicyRef{"AUDIT", "logging", "log_level"}));
    fs::remove(auditPath);
    partial.push_back(std::make_unique<AUDIT_log_level>());
    std::ofstream(auditPath).close();
    assert(!buildPolicyRegistry(std::move(partial), operational, error));
    assert(operational.empty() && operational.operational());
    assert(error.find("module=AUDIT") != std::string::npos);
    assert(error.find("policy=log_level") != std::string::npos);
    assert(error.find(auditPath.string()) != std::string::npos);

    const auto rebuild = [&] {
        PolicyList items;
        items.push_back(std::make_unique<AUDIT_log_level>());
        items.push_back(std::make_unique<GLOBAL_lang>());
        return buildPolicyRegistry(std::move(items), operational, error);
    };
    assert(rebuild()); // Successfully read an empty file.
    const PolicyRef lang{"GLOBAL", "system_settings", "lang"};
    const auto* previous = operational.findPolicy(lang);
    assert(previous && previous->isEnabled());
    fs::remove(globalPath);
    assert(!rebuild() && operational.findPolicy(lang) == previous);
    fs::create_directory(globalPath);
    assert(!rebuild() && operational.findPolicy(lang) == previous);
    assert(previous->ownerRegistry() == &operational && previous->isEnabled());
    fs::remove(globalPath);
    std::ofstream(globalPath) << "_schema_version=1\nlang.status=DISABLE\n";
    assert(rebuild() && !operational.findPolicy(lang)->isEnabled());
    std::ofstream(globalPath) << "_schema_version=1\nlang.status=ENABLE\nlang.value=ru\n";

    // A live transition keeps metadata, but the cached FATAL value is stale.
    registry.restrictToUninstall();
    assert(!registry.operational() && auditPolicy->ownerRegistry() == &registry);
    assert(!validateRestrictedPolicyRead(registry, "AUDIT", "log_level", error));
    assert(error.find("cannot verify current configuration") != std::string::npos);
    assert(!validateRestrictedPolicyRead(registry, "all", "", error));
    assert(validateRestrictedPolicyRead(registry, "GLOBAL", "lang", error));

    const auto policies = [] {
        PolicyList items;
        items.push_back(std::make_unique<AUDIT_log_level>());
        items.push_back(std::make_unique<GLOBAL_lang>());
        return items;
    };
    PolicyRegistry restart(PolicyRegistryPurpose::UninstallRollback);
    fs::remove(auditPath);
    assert(rebuildPolicyRegistry(policies, restart, error));
    assert(moduleDescriptorsJson(restart) == descriptors && restart.policyRefs().size() == 2);
    assert(!restart.operational());
    assert(!validateRestrictedPolicyRead(restart, "AUDIT", "", error));
    assert(error.find("cannot load module configuration") != std::string::npos);
    assert(validateRestrictedPolicyRead(restart, "GLOBAL", "", error));
    fs::create_directory(auditPath);
    assert(rebuildPolicyRegistry(policies, restart, error));
    assert(!validateRestrictedPolicyRead(restart, "AUDIT", "log_level", error));
    fs::remove(auditPath);
    std::ofstream(auditPath).close();
    // An empty but readable file cannot retroactively validate a failed read.
    assert(!validateRestrictedPolicyRead(restart, "all", "", error));
    assert(rebuildPolicyRegistry(policies, restart, error));
    assert(validateRestrictedPolicyRead(restart, "all", "", error));
    PolicyRegistry restricted(std::move(restart));
    PolicyRegistry destination;
    destination.swap(restricted);
    assert(!destination.operational() && restricted.operational());
    restart = std::move(destination);
    PolicyList invalid;
    invalid.push_back(std::make_unique<DependencyPolicy>("broken", PolicyRef{"AUDIT", "test", "absent"}));
    assert(!buildPolicyRegistry(std::move(invalid), restart, error));
    assert(error.find("references unknown dependency") != std::string::npos);
    assert(!restart.operational() && restart.policyRefs().size() == 2);

    fs::remove_all(root);
    return 0;
}
