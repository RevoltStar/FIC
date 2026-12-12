#ifndef POLICY_REGISTRY_H
#define POLICY_REGISTRY_H

#include <cstddef>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <fic/policy/Policy.h>

enum class ModuleView {
    Standard,
    Device,
    Audit
};

inline std::string_view moduleViewName(ModuleView view)
{
    switch (view) {
    case ModuleView::Standard:
        return "standard";
    case ModuleView::Device:
        return "device";
    case ModuleView::Audit:
        return "audit";
    }
    return {};
}

using PolicyEntryMap = std::map<std::string, std::unique_ptr<Policy>>;
using SubmoduleMap = std::map<std::string, PolicyEntryMap>;

struct PolicyModule {
    ModuleView view = ModuleView::Standard;
    int displayOrder = 0;
    SubmoduleMap submodules;
};

enum class PolicyRegistryPurpose { Operational, UninstallRollback };

class PolicyRegistry {
public:
    using ModuleMap = std::map<std::string, PolicyModule>;
    using iterator = ModuleMap::iterator;
    using const_iterator = ModuleMap::const_iterator;

    PolicyRegistry() = default;
    explicit PolicyRegistry(PolicyRegistryPurpose purpose) : purpose_(purpose) {}
    PolicyRegistryPurpose purpose() const { return purpose_; }
    bool operational() const { return purpose_ == PolicyRegistryPurpose::Operational; }
    void restrictToUninstall() { purpose_ = PolicyRegistryPurpose::UninstallRollback; }
    PolicyRegistry(const PolicyRegistry&) = delete;
    PolicyRegistry& operator=(const PolicyRegistry&) = delete;
    PolicyRegistry(PolicyRegistry&& other) noexcept { swap(other); }
    PolicyRegistry& operator=(PolicyRegistry&& other) noexcept {
        if(this!=&other){clear();swap(other);}return *this;
    }

    bool addModule(
        const std::string& name,
        ModuleView view,
        int displayOrder,
        std::string& error)
    {
        if (name.empty()) {
            error = "module name must not be empty";
            return false;
        }

        if (displayOrder < 0) {
            error = "module display order must not be negative: " + name;
            return false;
        }

        const auto existing = modules_.find(name);
        if (existing != modules_.end()) {
            if (existing->second.view != view) {
                error = "conflicting view for module: " + name;
                return false;
            }
            if (existing->second.displayOrder != displayOrder) {
                error = "conflicting display order for module: " + name;
                return false;
            }
            return true;
        }

        modules_.emplace(
            name,
            PolicyModule{view, displayOrder, {}});
        return true;
    }

    bool addPolicy(std::unique_ptr<Policy> policy, std::string& error)
    {
        if (policy == nullptr) {
            error = "policy must not be null";
            return false;
        }
        if (policy->moduleName.empty() || policy->submoduleName.empty() ||
            policy->policyName.empty()) {
            error = "policy module, submodule and name must not be empty";
            return false;
        }

        const auto module = modules_.find(policy->moduleName);
        if (module == modules_.end()) {
            error = "policy references unknown module: " + policy->moduleName;
            return false;
        }

        PolicyEntryMap& policies = module->second.submodules[policy->submoduleName];
        if (policies.find(policy->policyName) != policies.end()) {
            error = "duplicate policy registration: " + policy->moduleName + "/" +
                policy->submoduleName + "/" + policy->policyName;
            return false;
        }
        policy->freezeDependencies();
        policy->registry_ = this;
        for (const PolicyCapability capability : policy->capabilities()) {
            capabilityPolicies_[capability].push_back(policy.get());
        }
        policies.emplace(policy->policyName, std::move(policy));
        return true;
    }

    Policy* findPolicy(const PolicyRef& policy) {
        const auto module = modules_.find(policy.moduleName);
        if (module == modules_.end()) {
            return nullptr;
        }
        const auto submodule =
            module->second.submodules.find(policy.submoduleName);
        if (submodule == module->second.submodules.end()) {
            return nullptr;
        }
        const auto entry = submodule->second.find(policy.policyName);
        return entry == submodule->second.end() ? nullptr : entry->second.get();
    }

    const Policy* findPolicy(const PolicyRef& policy) const {
        const auto module = modules_.find(policy.moduleName);
        if (module == modules_.end()) {
            return nullptr;
        }
        const auto submodule =
            module->second.submodules.find(policy.submoduleName);
        if (submodule == module->second.submodules.end()) {
            return nullptr;
        }
        const auto entry = submodule->second.find(policy.policyName);
        return entry == submodule->second.end() ? nullptr : entry->second.get();
    }

    std::vector<PolicyRef> policyRefs() const {
        std::vector<PolicyRef> refs;
        for (const auto& [moduleName, module] : modules_) {
            for (const auto& [submoduleName, policies] : module.submodules) {
                for (const auto& [policyName, unused] : policies) {
                    (void)unused;
                    refs.push_back({moduleName, submoduleName, policyName});
                }
            }
        }
        return refs;
    }

    const std::vector<Policy*>& capabilityPolicies(
        PolicyCapability capability) const {
        const auto found = capabilityPolicies_.find(capability);
        return found == capabilityPolicies_.end()
            ? emptyCapabilityPolicies_
            : found->second;
    }

    iterator begin() { return modules_.begin(); }
    const_iterator begin() const { return modules_.begin(); }
    iterator end() { return modules_.end(); }
    const_iterator end() const { return modules_.end(); }
    iterator find(const std::string& name) { return modules_.find(name); }
    const_iterator find(const std::string& name) const { return modules_.find(name); }
    PolicyModule& at(const std::string& name) { return modules_.at(name); }
    const PolicyModule& at(const std::string& name) const { return modules_.at(name); }
    void swap(PolicyRegistry& other) noexcept {
        std::swap(purpose_, other.purpose_);
        modules_.swap(other.modules_);
        capabilityPolicies_.swap(other.capabilityPolicies_);
        rebindOwners();other.rebindOwners();
    }
    void clear() { modules_.clear(); capabilityPolicies_.clear(); }
    bool empty() const { return modules_.empty(); }
    std::size_t size() const { return modules_.size(); }

private:
    void rebindOwners() noexcept {
        for(auto& [name,module]:modules_)for(auto& [submodule,policies]:module.submodules)
            for(auto& [id,policy]:policies)if(policy)policy->registry_=this;
    }
    PolicyRegistryPurpose purpose_ = PolicyRegistryPurpose::Operational;
    ModuleMap modules_;
    std::map<PolicyCapability, std::vector<Policy*>> capabilityPolicies_;
    inline static const std::vector<Policy*> emptyCapabilityPolicies_{};
};

#endif // POLICY_REGISTRY_H
