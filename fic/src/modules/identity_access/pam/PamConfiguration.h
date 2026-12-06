#ifndef FIC_IDENTITY_ACCESS_PAM_CONFIGURATION_H
#define FIC_IDENTITY_ACCESS_PAM_CONFIGURATION_H

#include "platform/PlatformProfile.h"

#include <filesystem>
#include <sys/types.h>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace fic::identity::pam {

enum class PamManagementGroup {
    Auth,
    Account,
    Password,
    Session
};

enum class PamIncludeKind {
    None,
    Include,
    Substack,
    IncludeAll
};

struct PamRule {
    std::filesystem::path source;
    std::size_t line = 0;
    PamManagementGroup group = PamManagementGroup::Auth;
    std::string control;
    std::string module;
    std::vector<std::string> arguments;
    PamIncludeKind includeKind = PamIncludeKind::None;
    std::string includeTarget;
    // Last physical line of the parsed logical rule, including continuations.
    std::size_t endLine = 0;
};

// Structured effective stack used by the control-flow analyzer. Includes are
// expanded in place. A substack remains one parent entry and owns its expanded
// child stack, matching Linux-PAM jump and termination boundaries.
struct PamStackEntry {
    PamRule rule;
    std::vector<PamStackEntry> substack;

    bool isSubstack() const {
        return rule.includeKind == PamIncludeKind::Substack;
    }
};

struct PamEffectiveStack {
    std::string service;
    PamManagementGroup group = PamManagementGroup::Auth;
    std::vector<PamStackEntry> entries;
    std::set<std::filesystem::path> sourceFiles;
};

class PamConfiguration {
public:
    explicit PamConfiguration(fic::platform::PamPlatformConfig platformConfig);

    // Parse a proposed file in the primary PAM directory without publishing it.
    // Sources without a proposal still go through the usual filesystem checks.
    bool projectService(const std::string& service, const std::string& content,
                        std::string& error);

    bool serviceExists(const std::string& service) const;
    bool existingServices(const std::vector<std::string>& services,
                          std::vector<std::string>& existing,
                          std::string& error) const;

    // Select Linux-PAM's root-service fallback without changing include resolution.
    // An empty result means neither the requested service nor "other" exists.
    bool existingServiceOrOther(const std::string& service, std::string& selected,
                                std::string& error) const;

    bool collectRules(const std::string& service,
                      PamManagementGroup group,
                      std::vector<PamRule>& rules,
                      std::string& error,
                      std::set<std::filesystem::path>* sourceFiles = nullptr);

    bool buildEffectiveStack(const std::string& service,
                             PamManagementGroup group,
                             PamEffectiveStack& stack,
                             std::string& error);

    // Read-only reference inventory, not mutation/attach authority. The five
    // pam-auth-update backups are not roots, but become active when included or
    // aliased by a root. Every object is still read and metadata-checked.
    // On failure partial rules are positive-reference diagnostics only.
    static bool readReferenceInventory(const std::vector<std::filesystem::path>& directories,
                                       uid_t owner, std::vector<PamRule>& rules,
                                       std::string& error);

    // Parses one physical PAM service without resolving include directives.
    // Topology editors use this same parser before constructing a new graph.
    static bool parseRulesContent(const std::filesystem::path& source,
                                  const std::string& content,
                                  std::vector<PamRule>& rules,
                                  std::string& error);

private:
    struct ResolvedServicePath {
        bool exists = false;
        std::filesystem::path path;
        std::uintmax_t device = 0;
        std::uintmax_t inode = 0;
        bool identityRequired = false;
    };

    struct ParsedService {
        std::filesystem::path path;
        std::vector<PamRule> rules;
        bool projected = false;
    };

    fic::platform::PamPlatformConfig platformConfig_;
    std::map<std::string, ParsedService> cache_;

    bool resolveServicePath(const std::string& service,
                            ResolvedServicePath& resolved,
                            std::string& error) const;
    bool parseService(const std::string& service,
                      const ParsedService*& parsed,
                      std::string& error);
    bool buildEffectiveStackRecursive(
        const std::string& service,
        PamManagementGroup group,
        std::vector<PamStackEntry>& entries,
        std::set<std::string>& recursionStack,
        std::size_t depth,
        std::size_t& entryCount,
        std::set<std::filesystem::path>& sourceFiles,
        std::string& error);
};

std::string pamManagementGroupName(PamManagementGroup group);

} // namespace fic::identity::pam

#endif // FIC_IDENTITY_ACCESS_PAM_CONFIGURATION_H
