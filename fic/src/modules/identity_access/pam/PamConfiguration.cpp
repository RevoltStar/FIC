#include "modules/identity_access/pam/PamConfiguration.h"
#include "modules/identity_access/pam/PamReferenceAlias.h"
#include <memory>

#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <functional>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits.h>
#include <sstream>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fic::identity::pam {
namespace {

constexpr std::size_t kMaximumIncludeDepth = 32;
constexpr std::size_t kMaximumCollectedRules = 4096;

bool readTrustedPamSource(const std::filesystem::path& path,
                          std::uintmax_t expectedDevice,
                          std::uintmax_t expectedInode,
                          bool identityRequired,
                          std::string& content,
                          std::string& error) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = errno == ELOOP
            ? "PAM service is a symbolic link: " + path.string()
            : "could not open PAM service " + path.string() + ": " +
                std::strerror(errno);
        return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        error = "PAM service is not a regular file: " + path.string();
        ::close(fd);
        return false;
    }
    if (identityRequired &&
        (static_cast<std::uintmax_t>(info.st_dev) != expectedDevice ||
         static_cast<std::uintmax_t>(info.st_ino) != expectedInode)) {
        error = "trusted PAM alias target changed before read: " +
            path.string();
        ::close(fd);
        return false;
    }
    if (identityRequired &&
        (info.st_uid != ::geteuid() || (info.st_mode & 0022) != 0)) {
        error = "trusted PAM alias target has unsafe ownership or mode: " +
            path.string();
        ::close(fd);
        return false;
    }
    content.clear();
    char buffer[8192];
    for (;;) {
        const ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            content.append(buffer, static_cast<std::size_t>(count));
        } else if (count == 0) {
            break;
        } else if (errno != EINTR) {
            error = "could not read PAM service " + path.string() + ": " +
                std::strerror(errno);
            ::close(fd);
            return false;
        }
    }
    if (::close(fd) != 0) {
        error = "could not close PAM service " + path.string() + ": " +
            std::strerror(errno);
        return false;
    }
    error.clear();
    return true;
}

bool validServiceName(const std::string& service) {
    if (service.empty() || service.size() > 255) {
        return false;
    }
    return std::all_of(service.begin(), service.end(), [](unsigned char c) {
        return std::isalnum(c) != 0 || c == '_' || c == '-' || c == '.';
    });
}

std::string trimCopy(std::string value) {
    const auto first = std::find_if_not(value.begin(), value.end(), [](unsigned char c) {
        return std::isspace(c) != 0;
    });
    if (first == value.end()) {
        return {};
    }
    const auto last = std::find_if_not(value.rbegin(), value.rend(), [](unsigned char c) {
        return std::isspace(c) != 0;
    }).base();
    return std::string(first, last);
}

bool hasUnescapedContinuation(const std::string& line) {
    std::size_t backslashes = 0;
    for (auto it = line.rbegin(); it != line.rend() && *it == '\\'; ++it) {
        ++backslashes;
    }
    return backslashes % 2 == 1;
}

std::string stripComment(const std::string& line) {
    bool quoted = false;
    bool escaped = false;
    int bracketDepth = 0;
    for (std::size_t index = 0; index < line.size(); ++index) {
        const char c = line[index];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (c == '\\') {
            escaped = true;
            continue;
        }
        if (c == '"') {
            quoted = !quoted;
            continue;
        }
        if (!quoted) {
            if (c == '[') {
                ++bracketDepth;
            } else if (c == ']' && bracketDepth > 0) {
                --bracketDepth;
            } else if (c == '#' && bracketDepth == 0) {
                return line.substr(0, index);
            }
        }
    }
    return line;
}

bool tokenize(const std::string& line,
              std::vector<std::string>& tokens,
              std::string& error) {
    tokens.clear();
    std::string token;
    bool quoted = false;
    bool escaped = false;
    int bracketDepth = 0;

    for (const char c : line) {
        if (escaped) {
            token.push_back(c);
            escaped = false;
            continue;
        }
        if (c == '\\') {
            token.push_back(c);
            escaped = true;
            continue;
        }
        if (c == '"') {
            quoted = !quoted;
            token.push_back(c);
            continue;
        }
        if (!quoted) {
            if (c == '[') {
                ++bracketDepth;
            } else if (c == ']') {
                if (bracketDepth == 0) {
                    error = "unexpected closing bracket";
                    return false;
                }
                --bracketDepth;
            }
        }
        if (std::isspace(static_cast<unsigned char>(c)) != 0 &&
            !quoted && bracketDepth == 0) {
            if (!token.empty()) {
                tokens.push_back(std::move(token));
                token.clear();
            }
            continue;
        }
        token.push_back(c);
    }

    if (escaped || quoted || bracketDepth != 0) {
        error = "unterminated escape, quote or bracket expression";
        return false;
    }
    if (!token.empty()) {
        tokens.push_back(std::move(token));
    }
    return true;
}

std::optional<PamManagementGroup> parseManagementGroup(std::string token) {
    if (!token.empty() && token.front() == '-') {
        token.erase(token.begin());
    }
    if (token == "auth") {
        return PamManagementGroup::Auth;
    }
    if (token == "account") {
        return PamManagementGroup::Account;
    }
    if (token == "password") {
        return PamManagementGroup::Password;
    }
    if (token == "session") {
        return PamManagementGroup::Session;
    }
    return std::nullopt;
}

bool sameGroup(const PamRule& rule, PamManagementGroup group) {
    return rule.group == group;
}

void flattenStack(const std::vector<PamStackEntry>& entries,
                  std::vector<PamRule>& rules) {
    for (const auto& entry : entries) {
        if (entry.isSubstack()) {
            flattenStack(entry.substack, rules);
        } else {
            rules.push_back(entry.rule);
        }
    }
}

} // namespace

PamConfiguration::PamConfiguration(
    fic::platform::PamPlatformConfig platformConfig)
    : platformConfig_(std::move(platformConfig)) {
}

bool PamConfiguration::parseRulesContent(
    const std::filesystem::path& source,
    const std::string& content,
    std::vector<PamRule>& rules,
    std::string& error) {
    rules.clear();
    std::istringstream input(content);
    std::string physicalLine;
    std::string logicalLine;
    std::size_t physicalLineNumber = 0;
    std::size_t logicalLineNumber = 0;

    auto parseLogicalLine = [&](const std::string& raw,
                                std::size_t lineNumber) -> bool {
        const std::string line = trimCopy(stripComment(raw));
        if (line.empty()) {
            return true;
        }
        std::vector<std::string> tokens;
        std::string tokenError;
        if (!tokenize(line, tokens, tokenError)) {
            error = source.string() + ":" + std::to_string(lineNumber) +
                ": " + tokenError;
            return false;
        }
        if (tokens.empty()) {
            return true;
        }

        if (tokens.front() == "@include") {
            if (tokens.size() != 2 || !validServiceName(tokens[1])) {
                error = source.string() + ":" + std::to_string(lineNumber) +
                    ": invalid @include directive";
                return false;
            }
            PamRule rule;
            rule.source = source;
            rule.line = lineNumber;
            rule.endLine = physicalLineNumber;
            rule.includeKind = PamIncludeKind::IncludeAll;
            rule.includeTarget = tokens[1];
            rules.push_back(std::move(rule));
            return true;
        }

        const auto group = parseManagementGroup(tokens.front());
        if (!group.has_value() || tokens.size() < 3) {
            error = source.string() + ":" + std::to_string(lineNumber) +
                ": unsupported or malformed PAM rule";
            return false;
        }

        PamRule rule;
        rule.source = source;
        rule.line = lineNumber;
        rule.endLine = physicalLineNumber;
        rule.group = *group;
        rule.control = tokens[1];
        if (rule.control == "include" || rule.control == "substack") {
            if (!validServiceName(tokens[2])) {
                error = source.string() + ":" + std::to_string(lineNumber) +
                    ": invalid PAM include target";
                return false;
            }
            rule.includeKind = rule.control == "include"
                ? PamIncludeKind::Include
                : PamIncludeKind::Substack;
            rule.includeTarget = tokens[2];
        } else {
            rule.module = tokens[2];
            rule.arguments.assign(tokens.begin() + 3, tokens.end());
        }
        rules.push_back(std::move(rule));
        return true;
    };

    while (std::getline(input, physicalLine)) {
        ++physicalLineNumber;
        if (logicalLine.empty()) {
            logicalLineNumber = physicalLineNumber;
        }
        logicalLine += physicalLine;
        if (hasUnescapedContinuation(logicalLine)) {
            logicalLine.pop_back();
            logicalLine.push_back(' ');
            continue;
        }
        if (!parseLogicalLine(logicalLine, logicalLineNumber)) {
            rules.clear();
            return false;
        }
        logicalLine.clear();
    }
    if (!input.eof()) {
        error = "could not read PAM service content: " + source.string();
        rules.clear();
        return false;
    }
    if (!logicalLine.empty() &&
        !parseLogicalLine(logicalLine, logicalLineNumber)) {
        rules.clear();
        return false;
    }
    error.clear();
    return true;
}

bool PamConfiguration::readReferenceInventory(
    const std::vector<std::filesystem::path>& directories, uid_t owner,
    std::vector<PamRule>& result, std::string& error) {
    result.clear();
    struct Source { std::vector<PamRule> rules; std::filesystem::path target; bool backup=false; };
    std::map<std::filesystem::path,Source> sources;
    std::size_t bytes=0;
    std::vector<std::unique_ptr<PamReferenceAlias>> aliases;
    const auto fail=[&](const std::string& why){error=why;return false;};
    const auto trustedDirectory=[&](const std::filesystem::path& directory) {
        struct stat st{};
        return ::lstat(directory.c_str(),&st)==0&&S_ISDIR(st.st_mode)&&st.st_uid==owner&&!(st.st_mode&0022);
    };
    for(std::size_t index=0;index<directories.size();++index) {
        const auto& directory=directories[index];struct stat st{};
        if(::lstat(directory.c_str(),&st)&&errno==ENOENT&&index>0)continue;
        if(!trustedDirectory(directory))return fail("untrusted PAM inventory directory: "+directory.string());
        std::error_code ec;std::filesystem::directory_iterator it(directory,ec),end;
        if(ec)return fail("cannot enumerate PAM inventory");
        for(;it!=end;it.increment(ec)) {
            if(ec||sources.size()>=4096)return fail("PAM inventory incomplete/oversized");
            const auto path=it->path();auto physical=path;Source source;
            const auto name=path.filename().string();
            for(const char* type:{"auth","account","password","session","session-noninteractive"})
                source.backup|=name==std::string("common-")+type+".pam-old";
            if(::lstat(path.c_str(),&st))return fail("PAM inventory changed");
            if(S_ISLNK(st.st_mode)) {
                auto alias=std::make_unique<PamReferenceAlias>(owner);
                if(!alias->open(path,error))return false;
                physical=alias->physical;source.target=physical;
                aliases.push_back(std::move(alias));
            }
            if(!trustedDirectory(physical.parent_path()))return false;
            ::fic::core::SecureStateFileExpectation expected;
            expected.owner=owner;expected.parentOwner=owner;expected.forbiddenMode=0022;
            expected.requireSingleLink=true;
            const auto read=::fic::core::readSecureFileBounded(physical,expected,1024*1024);
            if(read.status!=::fic::core::SecureStateReadStatus::Proven)
                return fail("unproven PAM inventory source: "+physical.string()+": "+read.detail);
            if(!source.target.empty()) {
                struct stat pinned{};
                if(::fstat(aliases.back()->descriptor(),&pinned)||
                   read.targetState.identity.device!=pinned.st_dev||read.targetState.identity.inode!=pinned.st_ino)
                    return fail("PAM alias target changed before trusted read");
            }
            if((bytes+=read.content.size())>16*1024*1024)return fail("PAM inventory byte budget exceeded");
            if(!parseRulesContent(path,read.content,source.rules,error))return false;
            sources.emplace(path,std::move(source));
        }
        if(ec)return fail("PAM inventory enumeration failed");
    }
    if(directories.empty())return fail("PAM inventory directories missing");
    for(auto& [path,source]:sources)if(source.backup) {
        auto base=path.string();base.resize(base.size()-std::string(".pam-old").size());
        // A standalone service merely resembling a backup is still a root.
        if(!sources.count(base))source.backup=false;
    }
    // Positive references already parsed from trusted roots remain diagnostic
    // evidence even if a later include cannot be resolved. They NEVER prove
    // absence on a false return.
    for(const auto& [path,source]:sources)if(!source.backup)
        result.insert(result.end(),source.rules.begin(),source.rules.end());
    std::set<std::filesystem::path> active,visiting;
    std::function<bool(const std::filesystem::path&,unsigned)> visit;
    visit=[&](const auto& path,unsigned depth) {
        if(active.count(path))return true;
        const auto it=sources.find(path);
        if(it==sources.end())return fail("unresolved PAM inventory include: "+path.string());
        if(depth>32||!visiting.insert(path).second)return fail("cyclic/deep PAM inventory include");
        if(!it->second.target.empty()&&!visit(it->second.target,depth+1))return false;
        for(const auto& rule:it->second.rules)if(rule.includeKind!=PamIncludeKind::None) {
            std::filesystem::path target(rule.includeTarget);
            if(!target.is_absolute()) {
                bool found=false;
                for(const auto& directory:directories)if(sources.count(directory/target)) {
                    target=directory/target;found=true;break;
                }
                if(!found)return fail("missing PAM inventory include: "+rule.includeTarget);
            }
            if(!visit(target,depth+1))return false;
        }
        visiting.erase(path);active.insert(path);return true;
    };
    for(const auto& [path,source]:sources)if(!source.backup&&!visit(path,0))return false;
    result.clear();
    for(const auto& path:active)result.insert(result.end(),sources.at(path).rules.begin(),sources.at(path).rules.end());
    for(const auto& alias:aliases)if(!alias->recheck(error))return false;
    error.clear();return true;
}

bool PamConfiguration::resolveServicePath(
    const std::string& service,
    ResolvedServicePath& resolved,
    std::string& error) const {
    resolved = ResolvedServicePath{};
    if (!validServiceName(service)) {
        error = "invalid PAM service name: " + service;
        return false;
    }
    const auto cached = cache_.find(service);
    if (cached != cache_.end() && cached->second.projected) {
        resolved.exists = true;
        resolved.path = cached->second.path;
        return true;
    }
    for (const auto& directory : platformConfig_.configDirectories) {
        const std::filesystem::path candidate = directory / service;
        struct stat info {};
        if (::lstat(candidate.c_str(), &info) != 0) {
            if (errno == ENOENT) {
                continue;
            }
            error = "could not inspect PAM service " + candidate.string() +
                ": " + std::strerror(errno);
            return false;
        }
        if (S_ISLNK(info.st_mode)) {
            const auto alias = std::find_if(
                platformConfig_.trustedServiceAliases.begin(),
                platformConfig_.trustedServiceAliases.end(),
                [&candidate](const auto& allowed) {
                    return allowed.aliasPath == candidate;
                });
            if (alias == platformConfig_.trustedServiceAliases.end()) {
                error = "PAM service is a symbolic link: " + candidate.string();
                return false;
            }
            if (info.st_uid != ::geteuid()) {
                error = "trusted PAM service alias has an unsafe owner: " +
                    candidate.string();
                return false;
            }
            const int directoryFd = ::open(
                candidate.parent_path().c_str(),
                O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
            if (directoryFd < 0) {
                error = "could not open trusted PAM alias directory " +
                    candidate.parent_path().string() + ": " +
                    std::strerror(errno);
                return false;
            }
            std::array<char, PATH_MAX + 1> targetBuffer{};
            const ssize_t targetLength = ::readlinkat(
                directoryFd, candidate.filename().c_str(),
                targetBuffer.data(), PATH_MAX);
            if (targetLength <= 0 || targetLength >= PATH_MAX) {
                error = "could not read trusted PAM service alias " +
                    candidate.string() + ": " +
                    (targetLength < 0 ? std::strerror(errno) :
                                      "empty or overlong target");
                ::close(directoryFd);
                return false;
            }
            const std::filesystem::path targetName(
                std::string(targetBuffer.data(),
                            static_cast<std::size_t>(targetLength)));
            if (targetName.is_absolute() || targetName.empty() ||
                targetName != targetName.filename() ||
                targetName == "." || targetName == "..") {
                error = "trusted PAM service alias target escapes its "
                    "configuration directory: " + candidate.string();
                ::close(directoryFd);
                return false;
            }
            const std::filesystem::path target =
                (candidate.parent_path() / targetName).lexically_normal();
            if (std::find(alias->allowedTargets.begin(),
                          alias->allowedTargets.end(), target) ==
                alias->allowedTargets.end()) {
                error = "trusted PAM service alias has an unapproved target: " +
                    candidate.string() + " -> " + targetName.string();
                ::close(directoryFd);
                return false;
            }
            const int targetFd = ::openat(
                directoryFd, targetName.c_str(),
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (targetFd < 0) {
                error = "could not open trusted PAM service alias target " +
                    target.string() + ": " + std::strerror(errno);
                ::close(directoryFd);
                return false;
            }
            struct stat targetInfo {};
            const bool targetSafe =
                ::fstat(targetFd, &targetInfo) == 0 &&
                S_ISREG(targetInfo.st_mode) &&
                targetInfo.st_uid == ::geteuid() &&
                (targetInfo.st_mode & 0022) == 0;
            if (!targetSafe) {
                error = "trusted PAM service alias target is not a safe "
                    "regular file: " + target.string();
                ::close(targetFd);
                ::close(directoryFd);
                return false;
            }
            resolved.exists = true;
            resolved.path = target;
            resolved.device = static_cast<std::uintmax_t>(targetInfo.st_dev);
            resolved.inode = static_cast<std::uintmax_t>(targetInfo.st_ino);
            resolved.identityRequired = true;
            ::close(targetFd);
            ::close(directoryFd);
            error.clear();
            return true;
        }
        if (!S_ISREG(info.st_mode)) {
            error = "PAM service is not a regular file: " +
                candidate.string();
            return false;
        }
        resolved.exists = true;
        resolved.path = candidate;
        error.clear();
        return true;
    }
    error.clear();
    return true;
}

bool PamConfiguration::projectService(const std::string& service, const std::string& content,
                                      std::string& error) {
    if (!validServiceName(service) || platformConfig_.configDirectories.empty()) {
        error = "invalid projected PAM service: " + service;
        return false;
    }
    ParsedService projected;
    projected.path = platformConfig_.configDirectories.front() / service;
    projected.projected = true;
    if (!parseRulesContent(projected.path, content, projected.rules, error)) return false;
    cache_.insert_or_assign(service, std::move(projected));
    return true;
}

bool PamConfiguration::serviceExists(const std::string& service) const {
    ResolvedServicePath resolved;
    std::string error;
    return resolveServicePath(service, resolved, error) && resolved.exists;
}

bool PamConfiguration::existingServices(
    const std::vector<std::string>& services,
    std::vector<std::string>& existing,
    std::string& error) const {
    existing.clear();
    for (const auto& service : services) {
        ResolvedServicePath resolved;
        if (!resolveServicePath(service, resolved, error)) {
            return false;
        }
        if (resolved.exists) {
            existing.push_back(service);
        }
    }
    return true;
}

bool PamConfiguration::existingServiceOrOther(
    const std::string& service, std::string& selected, std::string& error) const {
    selected.clear();
    std::vector<std::string> existing;
    if (!existingServices({service}, existing, error)) return false;
    if (existing.empty() && service != "other" &&
        !existingServices({"other"}, existing, error)) return false;
    if (!existing.empty()) selected = existing.front();
    return true;
}

bool PamConfiguration::parseService(const std::string& service,
                                    const ParsedService*& parsed,
                                    std::string& error) {
    const auto cached = cache_.find(service);
    if (cached != cache_.end()) {
        parsed = &cached->second;
        return true;
    }

    ResolvedServicePath resolved;
    if (!resolveServicePath(service, resolved, error)) {
        return false;
    }
    if (!resolved.exists) {
        error = "PAM service was not found: " + service;
        return false;
    }

    std::string content;
    if (!readTrustedPamSource(
            resolved.path, resolved.device, resolved.inode,
            resolved.identityRequired, content, error)) {
        return false;
    }
    if (resolved.identityRequired) {
        ResolvedServicePath confirmed;
        if (!resolveServicePath(service, confirmed, error)) {
            return false;
        }
        if (!confirmed.exists || !confirmed.identityRequired ||
            confirmed.path != resolved.path ||
            confirmed.device != resolved.device ||
            confirmed.inode != resolved.inode) {
            error = "trusted PAM service alias changed during read: " +
                service;
            return false;
        }
    }
    ParsedService candidate;
    candidate.path = resolved.path;
    if (!parseRulesContent(
            resolved.path, content, candidate.rules, error)) {
        return false;
    }

    const auto [inserted, unused] =
        cache_.emplace(service, std::move(candidate));
    parsed = &inserted->second;
    return true;
}

bool PamConfiguration::collectRules(
    const std::string& service,
    PamManagementGroup group,
    std::vector<PamRule>& rules,
    std::string& error,
    std::set<std::filesystem::path>* sourceFiles) {
    PamEffectiveStack stack;
    if (!buildEffectiveStack(service, group, stack, error)) {
        rules.clear();
        return false;
    }
    rules.clear();
    flattenStack(stack.entries, rules);
    if (sourceFiles != nullptr) {
        sourceFiles->insert(stack.sourceFiles.begin(), stack.sourceFiles.end());
    }
    return true;
}

bool PamConfiguration::buildEffectiveStack(
    const std::string& service,
    PamManagementGroup group,
    PamEffectiveStack& stack,
    std::string& error) {
    error.clear();
    stack = PamEffectiveStack{};
    stack.service = service;
    stack.group = group;
    std::set<std::string> recursionStack;
    std::size_t entryCount = 0;
    return buildEffectiveStackRecursive(
        service,
        group,
        stack.entries,
        recursionStack,
        0,
        entryCount,
        stack.sourceFiles,
        error);
}

bool PamConfiguration::buildEffectiveStackRecursive(
    const std::string& service,
    PamManagementGroup group,
    std::vector<PamStackEntry>& entries,
    std::set<std::string>& recursionStack,
    std::size_t depth,
    std::size_t& entryCount,
    std::set<std::filesystem::path>& sourceFiles,
    std::string& error) {
    if (depth > kMaximumIncludeDepth) {
        error = "PAM include depth limit exceeded at service: " + service;
        return false;
    }
    const std::string recursionKey =
        service + ":" + pamManagementGroupName(group);
    if (!recursionStack.insert(recursionKey).second) {
        error = "PAM include cycle detected at service: " + service;
        return false;
    }

    const ParsedService* parsed = nullptr;
    if (!parseService(service, parsed, error)) {
        recursionStack.erase(recursionKey);
        return false;
    }
    sourceFiles.insert(parsed->path);

    for (const auto& rule : parsed->rules) {
        if (rule.includeKind == PamIncludeKind::IncludeAll) {
            if (!buildEffectiveStackRecursive(
                    rule.includeTarget,
                    group,
                    entries,
                    recursionStack,
                    depth + 1,
                    entryCount,
                    sourceFiles,
                    error)) {
                recursionStack.erase(recursionKey);
                return false;
            }
        } else if (rule.includeKind == PamIncludeKind::Include) {
            if (sameGroup(rule, group) &&
                !buildEffectiveStackRecursive(
                    rule.includeTarget,
                    group,
                    entries,
                    recursionStack,
                    depth + 1,
                    entryCount,
                    sourceFiles,
                    error)) {
                recursionStack.erase(recursionKey);
                return false;
            }
        } else if (rule.includeKind == PamIncludeKind::Substack) {
            if (!sameGroup(rule, group)) {
                continue;
            }
            PamStackEntry entry;
            entry.rule = rule;
            ++entryCount;
            if (entryCount > kMaximumCollectedRules ||
                !buildEffectiveStackRecursive(
                    rule.includeTarget,
                    group,
                    entry.substack,
                    recursionStack,
                    depth + 1,
                    entryCount,
                    sourceFiles,
                    error)) {
                if (error.empty()) {
                    error = "PAM rule count limit exceeded at service: " +
                        service;
                }
                recursionStack.erase(recursionKey);
                return false;
            }
            entries.push_back(std::move(entry));
        } else if (sameGroup(rule, group)) {
            entries.push_back(PamStackEntry{rule, {}});
            ++entryCount;
            if (entryCount > kMaximumCollectedRules) {
                error = "PAM rule count limit exceeded at service: " + service;
                recursionStack.erase(recursionKey);
                return false;
            }
        }
    }

    recursionStack.erase(recursionKey);
    return true;
}

std::string pamManagementGroupName(PamManagementGroup group) {
    switch (group) {
    case PamManagementGroup::Auth:
        return "auth";
    case PamManagementGroup::Account:
        return "account";
    case PamManagementGroup::Password:
        return "password";
    case PamManagementGroup::Session:
        return "session";
    }
    return "unknown";
}

} // namespace fic::identity::pam
