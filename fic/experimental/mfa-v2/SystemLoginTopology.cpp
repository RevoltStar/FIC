#include "modules/identity_access/pam/MfaIdentitySources.h"
#include "SystemLoginTopology.h"

#include "modules/identity_access/pam/PamControlFlowAnalyzer.h"
#include "modules/identity_access/pam/PamEmptyPasswordLogin.h"
#include "modules/identity_access/pam/PamManagedFaillockOwnership.h"
#include "modules/identity_access/pam/PamManagedFaillockSlots.h"
#include "modules/identity_access/pam/PamPasswordTopologyState.h"
#include <fic/core/fs/RootControlledDirectory.h>
#include <fic/core/fs/SecureStateFile.h>
#include <fic/core/integrity/ContentDigest.h>
#include <fic/core/runtime/FicRuntimePaths.h>

#include <algorithm>
#include <map>
#include <sstream>
#include <unistd.h>

namespace fic::identity::pam::mfa_v2 {
namespace {
using Path = std::filesystem::path;
using Strategy = fic::platform::PamFaillockStrategy;
using Rules = std::vector<std::pair<const char*, std::string>>;
constexpr char unixStock[] = "auth [success=1 default=ignore] pam_unix.so nullok\n";
constexpr char authfail[] = "auth [default=die] pam_faillock.so authfail local_users_only\n";
constexpr char authsucc[] = "auth required pam_faillock.so authsucc local_users_only\n";
constexpr char accountReset[] = "account required pam_faillock.so local_users_only\n";
constexpr char authEnd[] = "auth requisite pam_deny.so\nauth required pam_permit.so\n";

std::optional<std::string> trustedBytes(const Path& path, std::uintmax_t limit) {
    std::string detail;
    const int fd = fic::core::openRootControlledDirectory(path.parent_path(), detail);
    if (fd < 0) return {};
    close(fd);
    fic::core::SecureStateFileExpectation expect;
    expect.owner = expect.group = 0;
    expect.forbiddenMode = 07022;
    expect.requireSingleLink = true;
    auto read = fic::core::readSecureFileBounded(path, expect, limit);
    if (read.status != fic::core::SecureStateReadStatus::Proven) return {};
    return std::move(read.content);
}

bool match(const PamEffectiveStack& stack, const Path& directory,
           const Rules& definitions) {
    std::vector<PamRule> expected;
    std::string detail;
    for (const auto& [file, rules] : definitions) {
        std::vector<PamRule> parsed;
        if (!PamConfiguration::parseRulesContent(directory / file, rules, parsed, detail)) return false;
        expected.insert(expected.end(), parsed.begin(), parsed.end());
    }
    if (expected.size() != stack.entries.size()) return false;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto& actual = stack.entries[i].rule;
        const auto& wanted = expected[i];
        if (actual.source != wanted.source || actual.control != wanted.control ||
            actual.module != wanted.module || actual.arguments != wanted.arguments ||
            actual.includeKind != PamIncludeKind::None) return false;
    }
    return true;
}

bool sameService(const Path& path, const std::string& candidate, const std::string& expected) {
    std::vector<PamRule> actual, wanted;
    std::string error;
    if (!PamConfiguration::parseRulesContent(path, candidate, actual, error) ||
        !PamConfiguration::parseRulesContent(path, expected, wanted, error) ||
        actual.size() != wanted.size()) return false;
    return std::equal(actual.begin(), actual.end(), wanted.begin(), [](const PamRule& a, const PamRule& b) {
        return a.group == b.group && a.control == b.control && a.module == b.module &&
            a.arguments == b.arguments && a.includeKind == b.includeKind && a.includeTarget == b.includeTarget;
    });
}

struct LoginBaseline {
    std::optional<Strategy> strategy;
    bool sssd = false;
    bool guard = false;
    bool capability = false;

    bool resetsInAccount() const {
        return strategy && strategy != Strategy::Authsucc;
    }
};

struct ManagedFaillock {
    bool attached = false;
    std::optional<Strategy> strategy;
    std::map<Path, std::string> slots;
};

std::optional<ManagedFaillock> projectFaillock(
    PamConfiguration& config, const fic::platform::PlatformProfile& platform,
    const std::string& auth, const std::string& account, std::string& error) {
    using namespace faillock;
    const auto& directory = platform.pam.configDirectories.front();
    std::vector<PamRule> rules;
    std::vector<PamRule> accountRules;
    if (!PamConfiguration::parseRulesContent(directory/"common-auth",auth,rules,error) ||
        !PamConfiguration::parseRulesContent(directory/"common-account",account,accountRules,error)) return {};
    rules.insert(rules.end(),accountRules.begin(),accountRules.end());
    ManagedFaillock result;
    std::optional<std::uint64_t> owner;
    std::array<ManagedSlotInspection,kManagedFaillockSlots.size()> inspections;
    for (const auto& rule : rules) {
        if (rule.includeTarget.rfind("fic-faillock-",0) == 0) result.attached = true;
    }
    if (!result.attached) return result;
    for (std::size_t i = 0; i < kManagedFaillockSlots.size(); ++i) {
        const auto& spec = kManagedFaillockSlots[i];
        const std::string name = std::string("fic-faillock-") + spec.name;
        const auto path = directory/name;
        const auto bytes = trustedBytes(path,4096);
        auto& slot = inspections[i];
        if (!bytes || !inspectManagedSlot(spec,*bytes,slot,error) ||
            !config.projectService(name,*bytes,error)) return {};
        if (slot.state == ManagedSlotState::Active) {
            if (owner && (*owner != slot.mutationId || result.strategy != slot.strategy))
                return {};
            owner = slot.mutationId;
            result.strategy = slot.strategy;
        }
        result.slots.emplace(path,*bytes);
    }
    if (!owner) return result;
    for (std::size_t i = 0; i < inspections.size(); ++i) {
        if ((inspections[i].state == ManagedSlotState::Active) !=
            strategyUsesSlot(kManagedFaillockSlots[i].role,*result.strategy)) return {};
    }
    const auto* capability = capabilityConfig(platform.pam,fic::platform::PamCapability::AuthenticationLockout);
    if (!capability || !proveManagedFaillockJournalOwnership(*owner,result.strategy,*capability,
            fic::core::FicProductPaths::production().mutationJournalFile,error,true)) return {};
    return result;
}

std::optional<std::string> projectGuard(PamConfiguration& config, const Path& directory,
                                       const std::string& auth, std::string& error) {
    std::vector<PamRule> rules;
    if (!PamConfiguration::parseRulesContent(directory / "common-auth", auth, rules, error)) return {};
    if (std::none_of(rules.begin(), rules.end(), [](const PamRule& rule) {
        return rule.includeTarget == emptyPasswordSlot;
    })) return std::string{};
    const auto guard = trustedBytes(directory / emptyPasswordSlot, 65536);
    if (!guard) return {};
    const std::string_view text(*guard);
    const auto newline = text.find('\n');
    const auto header = text.substr(0, newline);
    constexpr std::string_view prefix = emptyPasswordActivePrefix;
    if (*guard != emptyPasswordNeutral) {
        if (newline == text.npos || header.substr(0, prefix.size()) != prefix ||
            text.substr(newline + 1) != emptyPasswordGuardRules) return {};
        const auto id = header.substr(prefix.size());
        if (id.empty() || id.front() == '0' || id.find_first_not_of("0123456789") != id.npos)
            return {};
    }
    if (!config.projectService(emptyPasswordSlot, *guard, error)) return {};
    return guard;
}

std::optional<LoginBaseline> baseline(PamEffectiveStack shared, const Path& directory,
                                      const std::string& guardBytes,
                                      const ManagedFaillock& managed, bool ubuntuLocal) {
    if (ubuntuLocal && !guardBytes.empty()) return {};
    constexpr char capability[] = "auth optional pam_cap.so\n";
    const bool guard = !guardBytes.empty() && guardBytes != emptyPasswordNeutral;
    if (!guardBytes.empty()) {
        if (shared.entries.empty() || shared.sourceFiles.erase(directory/emptyPasswordSlot) != 1) return {};
        const auto& entry = shared.entries.back();
        if (!entry.isSubstack() || entry.rule.source != directory/"common-auth" ||
            entry.rule.includeTarget != emptyPasswordSlot) return {};
        shared.entries.pop_back();
    }
    if (managed.attached) {
        using namespace faillock;
        std::set<Path> sources{directory/"common-auth"};
        for (const auto& [path, bytes] : managed.slots)
            if (path.filename() != "fic-faillock-account") sources.insert(path);
        if (shared.sourceFiles != sources) return {};
        const auto body = [&](const char* name) -> const std::string& {
            return managed.slots.at(directory/name);
        };
        for (const bool mixed : {false,true}) {
            const auto unixRule = mixed ? "auth [success=3 default=ignore] pam_unix.so nullok try_first_pass\n"
                                        : "auth [success=2 default=ignore] pam_unix.so nullok try_first_pass\n";
            Rules expected{
                {"fic-faillock-preauth",body("fic-faillock-preauth")},
                {"common-auth",std::string(unixRule) + (mixed
                    ? "auth [success=2 default=ignore] pam_sss.so use_first_pass\n" : "")},
                {"fic-faillock-authfail",body("fic-faillock-authfail")},
                {"common-auth",authEnd},
                {"fic-faillock-authsucc",body("fic-faillock-authsucc")}};
            if (match(shared,directory,expected))
                return LoginBaseline{managed.strategy,mixed,guard};
            if (ubuntuLocal) {
                expected.insert(expected.end() - 1,{"common-auth",capability});
                if (match(shared,directory,expected))
                    return LoginBaseline{managed.strategy,mixed,false,true};
            }
        }
        return {};
    }
    if (shared.sourceFiles != std::set<Path>{directory/"common-auth"}) return {};
    if (match(shared, directory, {{"common-auth", std::string(unixStock) + authEnd}}))
        return LoginBaseline{std::nullopt, false, guard};
    if (ubuntuLocal) {
        if (match(shared,directory,{{"common-auth", std::string(unixStock) + authEnd + capability}}))
            return LoginBaseline{std::nullopt,false,false,true};
    }
    const std::string mixedStock = "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth [success=1 default=ignore] pam_sss.so use_first_pass\n" + std::string(authEnd);
    if (match(shared, directory, {{"common-auth", mixedStock}}))
        return LoginBaseline{std::nullopt, true, guard};
    if (ubuntuLocal) {
        if (match(shared,directory,{{"common-auth", mixedStock + capability}}))
            return LoginBaseline{std::nullopt,true,false,true};
        return {};
    }
    for (const auto strategy : {Strategy::PreauthRequired, Strategy::PreauthRequisite, Strategy::Authsucc}) {
        const auto prefix = strategy == Strategy::PreauthRequired
            ? "auth required pam_faillock.so preauth local_users_only\n"
            : strategy == Strategy::PreauthRequisite
            ? "auth requisite pam_faillock.so preauth local_users_only\n"
            : "";
        // A preceding Primary profile selects the non-initial Unix branch
        // of Debian's profile, which adds try_first_pass.
        const auto unixRule = strategy == Strategy::Authsucc
            ? "auth [success=2 default=ignore] pam_unix.so nullok\n"
            : "auth [success=2 default=ignore] pam_unix.so nullok try_first_pass\n";
        const auto suffix = strategy == Strategy::Authsucc ? authsucc : "";
        if (match(shared, directory, {{"common-auth",
                    std::string(prefix) + unixRule + authfail + authEnd + suffix}}))
            return LoginBaseline{strategy, false, guard};
        const auto mixedUnix = strategy == Strategy::Authsucc
            ? "auth [success=3 default=ignore] pam_unix.so nullok\n"
            : "auth [success=3 default=ignore] pam_unix.so nullok try_first_pass\n";
        if (match(shared, directory, {{"common-auth", std::string(prefix) + mixedUnix +
                    "auth [success=2 default=ignore] pam_sss.so use_first_pass\n" +
                    authfail + authEnd + suffix}}))
            return LoginBaseline{strategy, true, guard};
    }
    return {};
}

std::string factorRules(const LoginBaseline& input, bool combinedInput = false) {
    if (!input.strategy && !input.sssd && !input.guard && !combinedInput) {
        std::string rules = loginFactorRules();
        if (input.capability) rules += "auth optional pam_cap.so\n";
        return rules;
    }
    // Even the required baseline needs a strict preauth gate before
    // prompting or accepting a Grant. An account-phase reset is too late
    // to enforce eligibility and must remain after successful auth.
    std::string local;
    if (input.strategy) local += "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n";
    if (combinedInput) local += "auth [success=ok default=die] pam_fic_factor.so collect-combined\n";
    const std::string unixOptions = combinedInput ? " use_first_pass\n" : "\n";
    if (input.strategy) {
        local += "auth [success=2 auth_err=ignore default=die] pam_unix.so" + unixOptions;
        local += authfail;
        local += "auth requisite pam_deny.so\n";
    } else {
        local += "auth [success=ok default=die] pam_unix.so" + unixOptions;
    }
    if (input.guard) local += emptyPasswordGuardRules;
    local += "auth [success=ok default=die] pam_fic_factor.so\n";
    if (input.capability && !input.sssd) local += "auth optional pam_cap.so\n";
    if (input.strategy == Strategy::Authsucc) local += authsucc;
    if (!input.sssd) return "auth [success=ignore default=die] pam_localuser.so\n" + local;
    const auto skip = std::count(local.begin(), local.end(), '\n') + 1;
    return "auth [success=ignore perm_denied=" + std::to_string(skip) +
           " default=die] pam_localuser.so\n" + local +
           "auth [success=1 default=die] pam_permit.so\n"
           "auth [success=ok default=die] pam_sss.so forward_pass\n" +
           (input.capability ? "auth optional pam_cap.so\n" : "");
}

bool matchAccount(const PamEffectiveStack& account, const Path& directory,
                  const LoginBaseline& stock, const ManagedFaillock& managed) {
    Rules expected;
#ifdef FIC_MFA_V2_BACKEND
    expected.emplace_back("common-account","account required pam_fic_access.so\n");
#endif
    if (managed.attached)
        expected.emplace_back("fic-faillock-account",managed.slots.at(directory/"fic-faillock-account"));
    const auto unixAccount = "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
                             "account requisite pam_deny.so\n"
                             "account required pam_permit.so\n";
    expected.emplace_back("common-account",std::string(!managed.attached && stock.resetsInAccount() ? accountReset : "") +
        unixAccount + (stock.sssd ? "account sufficient pam_localuser.so\n"
                                   "account [default=bad success=ok user_unknown=ignore] pam_sss.so\n" : ""));
    return match(account,directory,expected);
}

std::optional<PamPasswordTopologyClass> projectPasswordPolicies(
    PamConfiguration& config, const Path& directory,
    std::map<Path,std::string>& inputs, std::string& error) {
    std::vector<PamRule> rules;
    const auto common = directory/"common-password";
    if (!PamConfiguration::parseRulesContent(common,inputs.at(common),rules,error)) return {};
    const auto& slots = PamManagedPasswordSlots::slots();
    const bool composed = std::any_of(rules.begin(),rules.end(),[&](const PamRule& rule) {
        return rule.module == "pam_pwquality.so" || std::any_of(slots.begin(),slots.end(),[&](const auto& slot) {
            return rule.includeTarget == slot.fileName;
        });
    });
    if (!composed) {
        for (const auto& slot : slots) {
            const auto path = directory/slot.fileName;
            std::error_code ec;
            const auto file = std::filesystem::symlink_status(path,ec);
            if (file.type() == std::filesystem::file_type::not_found) continue;
            if (ec) return {};
            const auto bytes = trustedBytes(path,65536);
            if (!bytes || *bytes != PamManagedPasswordSlots::renderNeutral(slot)) return {};
            inputs.emplace(path,*bytes);
        }
        return PamPasswordTopologyClass::None;
    }
    for (const auto& slot : slots) {
        const auto path = directory/slot.fileName;
        const auto bytes = trustedBytes(path,65536);
        if (!bytes || !config.projectService(slot.fileName,*bytes,error)) return {};
        inputs.emplace(path,*bytes);
    }
    fic::rollback::MutationJournal journal(fic::core::FicProductPaths::production().mutationJournalFile);
    PamPasswordStateInspectionOptions options;
    options.configDirectory = directory;
    PamPasswordTopologySnapshot snapshot;
    if (!journal.validatePersistentStateReadOnly(error) ||
        !inspectPamPasswordTopology(options,journal,snapshot,error) ||
        !provePamPasswordTopologySemantics(snapshot,error)) return {};
    const auto state = snapshot.classification.topologyClass;
    for (const auto* name : {"pwquality.conf","pwhistory.conf"}) {
        if (name == std::string_view("pwhistory.conf") &&
            (state == PamPasswordTopologyClass::FicQuality ||
             state == PamPasswordTopologyClass::ForeignQuality)) continue;
        const auto path = directory.parent_path()/"security"/name;
        const auto bytes = trustedBytes(path,65536);
        if (!bytes) return {};
        inputs.emplace(path,*bytes);
    }
    const auto stateFile = Path("/var/lib/pam/password");
    const auto selection = trustedBytes(stateFile,65536);
    if (!selection) return {};
    inputs.emplace(stateFile,*selection);
    return state;
}

bool matchPassword(const PamEffectiveStack& stack, const Path& directory,
                   const fic::platform::PamPlatformConfig& platform,
                   PamPasswordTopologyClass state, bool sssd,
                   const std::map<Path,std::string>& inputs, std::string& error) {
    using State = PamPasswordTopologyClass;
    Rules expected;
    const auto includeSlot = [&](const ManagedPasswordSlotSpec& slot) {
        expected.emplace_back(slot.fileName,inputs.at(directory/slot.fileName));
    };
    const bool initial = state == State::FicHistoryInitial;
    const bool history = initial || state == State::FicQualityPlusFicHistory ||
        state == State::ForeignQualityPlusFicHistory;
    const bool quality = state != State::None;
    constexpr char gate[] = "password [success=ignore perm_denied=1 default=die] pam_localuser.so\n";
    switch (state) {
    case State::None: break;
    case State::FicQuality:
    case State::FicQualityPlusFicHistory:
        includeSlot(PamManagedPasswordSlots::qualitySlot());
        break;
    case State::ForeignQuality:
    case State::ForeignQualityPlusFicHistory:
        expected.emplace_back("common-password","password requisite pam_pwquality.so retry=3\n");
        break;
    case State::FicHistoryInitial: break;
    default: return false;
    }
    if (history) {
        expected.emplace_back("common-password",gate);
        includeSlot(initial ? PamManagedPasswordSlots::historyInitialSlot() :
                             PamManagedPasswordSlots::historyNormalSlot());
    }
    if (initial)
        expected.emplace_back("common-password",
            "password [success=1 perm_denied=ignore default=die] pam_localuser.so\n"
            "password requisite pam_pwquality.so retry=3 local_users_only\n");
    const auto appendPrimary = [&](bool useAuthtok) {
        // Debian's Password-Final hook follows the complete primary stack.
        // The exact match still checks the source, control and arguments.
        const bool keyring = !stack.entries.empty() &&
            stack.entries.back().rule.module == "pam_gnome_keyring.so";
        expected.emplace_back("common-password",
            std::string(sssd ? "password [success=2 default=ignore] pam_unix.so obscure" :
                               "password [success=1 default=ignore] pam_unix.so obscure") +
            (useAuthtok ? " use_authtok try_first_pass yescrypt\n" : " yescrypt\n") +
            (sssd ? "password sufficient pam_sss.so use_authtok\n" : "") +
            "password requisite pam_deny.so\npassword required pam_permit.so\n" +
            std::string(keyring ? "password optional pam_gnome_keyring.so\n" : ""));
    };
    appendPrimary(quality);
    if (!match(stack,directory,expected)) {
        if (state != State::FicQuality) return false;
        expected.pop_back();
        appendPrimary(false);
        if (!match(stack,directory,expected)) return false;
    }
    if (!quality) return true;
    PamPasswordFlowAnalysis analysis;
    return analyzePasswordFlow(stack,platform,{!initial,history,history,initial},analysis,error) &&
        analysis.violations.empty();
}
std::optional<LoginBaseline> readLoginBaseline(const fic::platform::PlatformProfile& platform) {
    if (platform.pam.configDirectories.empty()) return {};
    const auto& directory = platform.pam.configDirectories.front();
    const auto source = directory / "common-auth";
    const auto bytes = trustedBytes(source, 65536);
    const auto account = trustedBytes(directory/"common-account",65536);
    if (!bytes || !account) return {};
    PamConfiguration config(platform.pam);
    PamEffectiveStack shared;
    std::string error;
    const auto guard = projectGuard(config,directory,*bytes,error);
    const auto managed = projectFaillock(config,platform,*bytes,*account,error);
    if (!guard || !managed) return {};
    if (!config.projectService("common-auth", *bytes, error) ||
        !config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error)) return {};
    return baseline(std::move(shared), directory, *guard, *managed, platform.pam.experimentalSystemMfaLocal);
}
} // namespace

const char* loginFactorRules() {
    return "auth [success=ignore default=die] pam_localuser.so\n"
           "auth [success=ok default=die] pam_unix.so\n"
           "auth [success=ok default=die] pam_fic_factor.so\n";
}

std::optional<std::string> projectSystemLoginAuth(const fic::platform::PlatformProfile& platform,
                                                 bool combinedInput) {
    const auto stock = readLoginBaseline(platform);
    return stock ? std::optional(factorRules(*stock,combinedInput)) : std::nullopt;
}

std::optional<LockerPrimaryRules> projectLockerPrimary(const fic::platform::PlatformProfile& platform) {
    const auto stock = readLoginBaseline(platform);
    if (!stock || stock->strategy == Strategy::Authsucc) return {};
    LockerPrimaryRules rules;
    rules.local = "auth [success=ignore default=die] pam_localuser.so\n";
    if (stock->strategy) {
        rules.local += "auth [success=ok default=die] pam_faillock.so preauth local_users_only\n"
                       "auth [success=2 auth_err=ignore default=die] pam_unix.so\n";
        rules.local += authfail;
        rules.local += authEnd;
    } else {
        rules.local += "auth [success=ok default=die] pam_unix.so\n";
    }
    if (stock->sssd) {
        rules.domain = "auth [perm_denied=ignore default=die] pam_localuser.so\n"
                       "auth [success=ok default=die] pam_sss.so forward_pass\n";
    }
    return rules;
}

std::string proveSystemPrivilegeAuth(const fic::platform::PlatformProfile& platform,
                                     const std::string& service, const std::string& candidate,
                                     std::string& error) {
    error = "unsupported System PAM service";
    if (platform.pam.configDirectories.empty() || platform.pam.moduleDirectories.size() != 1) return {};
    const bool su = service == "su";
    const bool polkit = service == "polkit-1";
    const bool ubuntu = platform.pam.experimentalSystemMfaLocal;
    const bool lightdm = service == "lightdm";
    const bool sddm = service == "sddm";
#ifdef FIC_MFA_V2_DM
    const bool xrdp = service == "xrdp-sesman";
    const bool gdm = service == "gdm-password";
#else
    constexpr bool xrdp = false;
    constexpr bool gdm = false;
#endif
    if (!su && !polkit && !lightdm && !sddm && !gdm && !xrdp && service != "sudo" && service != "sudo-i") return {};
    const auto& directory = platform.pam.configDirectories.front();
    const auto path = directory / service;
    PamConfiguration config(platform.pam);
    std::string material;
    const auto project = [&](const std::string& name) {
        const auto bytes = trustedBytes(directory / name, 65536);
        if (!bytes) {
            error = "untrusted shared PAM input";
            return false;
        }
        if (!config.projectService(name, *bytes, error)) return false;
        material += fic::core::ContentDigest::sha256Hex(*bytes);
        return true;
    };
    if (!project("common-auth") || !project("common-account")) return {};
    const auto commonAuth = trustedBytes(directory/"common-auth",65536);
    const auto commonAccount = trustedBytes(directory/"common-account",65536);
    if (!commonAuth || !commonAccount) return {};
    const auto guard = projectGuard(config,directory,*commonAuth,error);
    const auto managed = projectFaillock(config,platform,*commonAuth,*commonAccount,error);
    if (!guard || !managed) return {};
    if (!guard->empty()) material += fic::core::ContentDigest::sha256Hex(*guard);
    for (const auto& [path, bytes] : managed->slots)
        material += fic::core::ContentDigest::sha256Hex(bytes);
    PamEffectiveStack shared;
    if (!config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error)) return {};
    const auto stock = baseline(std::move(shared), directory, *guard, *managed, ubuntu);
    if (!stock) {
        error = "unproven privilege auth baseline";
        return {};
    }

    const std::string session = (service == "sudo" || polkit)
        ? "common-session-noninteractive" : "common-session";
    const std::string leading = su ?
        "auth sufficient pam_rootok.so\n"
        "session required pam_env.so readenv=1\n"
        "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
        "session optional pam_mail.so nopen\n" : "";
    const bool combined = sddm || xrdp;
    const std::string rules = factorRules(*stock,combined);
    constexpr char nologinRule[] = "auth requisite pam_nologin.so\n";
    constexpr char rootRule[] = "auth requisite pam_succeed_if.so user != root quiet_success\n";
    constexpr char keyringRule[] = "-auth optional pam_gnome_keyring.so\n";
    constexpr char xrdpEnvironment[] =
        "auth requisite pam_env.so readenv=1\n"
        "auth requisite pam_env.so readenv=1 envfile=/etc/default/locale\n";
    const std::string auth = sddm ?
        std::string(nologinRule) + rootRule + rules + keyringRule + "-auth optional pam_kwallet5.so\n" :
        gdm ? std::string(nologinRule) + rootRule + rules + "auth optional pam_gnome_keyring.so\n" :
        lightdm ?
        "auth requisite pam_nologin.so\n" + rules + "-auth optional pam_gnome_keyring.so\n" :
        xrdp ? xrdpEnvironment + rules + keyringRule + "-auth optional pam_kwallet5.so\n" :
        std::string(su ? "auth sufficient pam_rootok.so\n" : "") + rules;
    std::string expected = sddm ?
        auth + "@include common-account\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
        "session optional pam_keyinit.so force revoke\n"
        "session required pam_limits.so\n"
        "session required pam_loginuid.so\n"
        "@include common-session\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
        "-session optional pam_gnome_keyring.so auto_start\n"
        "-session optional pam_kwallet5.so auto_start\n"
        "@include common-password\n"
        "session required pam_env.so\n"
        "session required pam_env.so envfile=/etc/default/locale user_readenv=1\n" :
        gdm ?
        auth + "@include common-account\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
        "session required pam_loginuid.so\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
        "session optional pam_keyinit.so force revoke\n"
        "session required pam_limits.so\n"
        "session required pam_env.so readenv=1\n"
        "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
        "@include common-session\n"
        "session optional pam_gnome_keyring.so auto_start\n"
        "@include common-password\n" :
        lightdm ?
        "auth requisite pam_nologin.so\n"
        "session required pam_env.so readenv=1\n"
        "session required pam_env.so readenv=1 envfile=/etc/default/locale\n" +
        rules + "-auth optional pam_gnome_keyring.so\n"
        "@include common-account\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
        "session required pam_limits.so\n"
        "session required pam_loginuid.so\n"
        "@include common-session\n"
        "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
        "-session optional pam_gnome_keyring.so auto_start\n"
        "@include common-password\n" :
        xrdp ?
        auth + "@include common-account\n@include common-password\n@include common-session\n"
        "-session optional pam_gnome_keyring.so auto_start\n"
        "-session optional pam_kwallet5.so auto_start\n" :
        polkit ?
        rules + "@include common-account\n@include common-password\n"
                "session required pam_env.so readenv=1 user_readenv=0\n" +
                (ubuntu ? "" : "session required pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n") +
                "@include common-session-noninteractive\n" :
        leading + "session required pam_limits.so\n" +
        (ubuntu && (service == "sudo" || service == "sudo-i") ?
            "session required pam_env.so readenv=1 user_readenv=0\n"
            "session required pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n" : "") + rules +
        "@include common-account\n@include " + session + "\n";
#ifdef FIC_MFA_V2_UNLOCK
    if (lightdm || sddm || gdm) expected += "session optional pam_fic_factor.so unlock-session\n";
#endif
    if (!sameService(path, candidate, expected)) {
        error = "unsupported System PAM service template";
        return {};
    }
    if (!project(session) ||
        ((polkit || lightdm || sddm || gdm || xrdp) && !project("common-password")) ||
        !config.projectService(service, candidate, error)) return {};
    if (su) {
        error = "unproven su-l service or pam_rootok module";
        const auto alias = trustedBytes(directory / "su-l", 65536);
        if (!alias || !sameService(directory / "su-l", *alias,
              "auth include su\naccount include su\npassword include su\n"
              "session optional pam_keyinit.so force revoke\nsession include su\n") ||
            !config.projectService("su-l", *alias, error)) return {};
        material += fic::core::ContentDigest::sha256Hex(*alias);
        std::error_code ec;
        const auto moduleDirectory = std::filesystem::canonical(platform.pam.moduleDirectories.front(), ec);
        if (ec) return {};
        const auto rootok = trustedBytes(moduleDirectory / "pam_rootok.so", 16 * 1024 * 1024);
        if (!rootok) {
            error = "untrusted pam_rootok module";
            return {};
        }
        material += fic::core::ContentDigest::sha256Hex(*rootok);
    }
    for (const auto& client : su ? std::vector<std::string>{"su", "su-l"} :
                                  std::vector<std::string>{service}) {
        PamEffectiveStack effectiveAuth, account;
        if (!config.buildEffectiveStack(client, PamManagementGroup::Auth, effectiveAuth, error) ||
            !config.buildEffectiveStack(client, PamManagementGroup::Account, account, error)) return {};
        if (!match(effectiveAuth, directory, {{service.c_str(), auth}})) {
            error = "unsupported effective System PAM auth stack";
            return {};
        }
        if (!matchAccount(account,directory,*stock,*managed) ||
            !proveSystemMfaV2AuthenticationPaths(effectiveAuth, platform.pam, path, stock->sssd, error, stock->strategy, combined) ||
            (stock->resetsInAccount() && !proveAccountLockoutReachability(account, platform.pam, error))) return {};
    }
    if (lightdm || sddm || gdm || xrdp) {
        std::error_code ec;
        const auto modules = std::filesystem::canonical(platform.pam.moduleDirectories.front(), ec);
        if (ec) return {};
        for (const auto* name : {"pam_nologin.so","pam_succeed_if.so","pam_gnome_keyring.so","pam_kwallet5.so","pam_env.so"}) {
            const std::string_view module(name);
            if ((!sddm && !gdm && module == "pam_succeed_if.so") ||
                (!combined && module == "pam_kwallet5.so") ||
                (!gdm && !xrdp && module == "pam_env.so") || (xrdp && module == "pam_nologin.so")) continue;
            const auto path = modules/name;
            const bool optional = module == "pam_gnome_keyring.so" || module == "pam_kwallet5.so";
            if (optional && std::filesystem::symlink_status(path,ec).type() == std::filesystem::file_type::not_found)
                continue;
            const auto bytes = trustedBytes(path,16 * 1024 * 1024);
            if (!bytes) return {};
            material += fic::core::ContentDigest::sha256Hex(*bytes);
        }
    }
    return fic::core::ContentDigest::sha256Hex(service + candidate + material);
}

std::optional<SystemLoginTopology> verifySystemLoginTopology(
    const fic::platform::PlatformProfile& platform, const Path& nsswitch, std::string& error,
    const std::string* projectedLogin, const std::string* earlierFaillockConfig) {
    const auto fail = [&](const char* reason) -> std::optional<SystemLoginTopology> {
        error = reason;
        return {};
    };
    const bool ubuntu = platform.pam.experimentalSystemMfaLocal;
    if (geteuid() != 0 || (platform.id != "debian-13" && !ubuntu) ||
        platform.pam.configDirectories.empty() || platform.pam.moduleDirectories.size() != 1)
        return fail("unsupported System login platform");
    const auto& directory = platform.pam.configDirectories.front();
    const auto nss = trustedBytes(nsswitch, 65536);
    if (!nss) return fail("untrusted NSS configuration");

    PamConfiguration config(platform.pam);
    std::map<Path, std::string> inputs{{nsswitch, *nss}};
    const auto capture = [&](const Path& path, std::uintmax_t size) {
        auto bytes = trustedBytes(path, size);
        if (!bytes) return false;
        auto [it, inserted] = inputs.try_emplace(path, *bytes);
        return inserted || it->second == *bytes;
    };
    // Resolve the effective graph from the exact bytes included in the proof.
    // Additional source files do not belong to this closed login topology.
    std::set<Path> sources;
    for (const auto* name : {"login", "common-auth", "common-account", "common-session", "common-password"}) {
        const auto path = directory / name;
        if (!capture(path, 65536)) return fail("untrusted PAM source");
        if (projectedLogin && path == directory / "login") inputs.at(path) = *projectedLogin;
        if (!config.projectService(name, inputs.at(path), error)) return {};
        sources.insert(path);
    }
    const auto guard = projectGuard(config,directory,inputs.at(directory/"common-auth"),error);
    if (!guard) return fail("unproven independent empty-password guard");
    const auto managed = projectFaillock(config,platform,inputs.at(directory/"common-auth"),
                                        inputs.at(directory/"common-account"),error);
    if (!managed) return fail("unproven managed faillock slots");
    if (!guard->empty()) inputs.emplace(directory/emptyPasswordSlot,*guard);
    inputs.insert(managed->slots.begin(),managed->slots.end());
    const auto passwordPolicies = projectPasswordPolicies(config,directory,inputs,error);
    if (!passwordPolicies)
        return fail("unproven managed password policies");
    PamEffectiveStack auth, account, session, password;
    if (!config.buildEffectiveStack("login", PamManagementGroup::Auth, auth, error) ||
        !config.buildEffectiveStack("login", PamManagementGroup::Account, account, error) ||
        !config.buildEffectiveStack("login", PamManagementGroup::Session, session, error) ||
        !config.buildEffectiveStack("login", PamManagementGroup::Password, password, error)) return {};
    const bool inlineFactor = !auth.sourceFiles.count(directory / "common-auth");
    if (ubuntu && !inlineFactor) return fail("unsupported shared MFA publication");
    if (inlineFactor) sources.erase(directory / "common-auth");
    auto accountSources = sources;
    if (managed->attached) accountSources.insert(directory/"fic-faillock-account");
    auto passwordSources = sources;
    using PasswordState = PamPasswordTopologyClass;
    if (*passwordPolicies == PasswordState::FicQuality || *passwordPolicies == PasswordState::FicQualityPlusFicHistory)
        passwordSources.insert(directory/PamManagedPasswordSlots::qualitySlot().fileName);
    if (*passwordPolicies == PasswordState::FicHistoryInitial)
        passwordSources.insert(directory/PamManagedPasswordSlots::historyInitialSlot().fileName);
    if (*passwordPolicies == PasswordState::FicQualityPlusFicHistory ||
        *passwordPolicies == PasswordState::ForeignQualityPlusFicHistory)
        passwordSources.insert(directory/PamManagedPasswordSlots::historyNormalSlot().fileName);
    if (auth.sourceFiles != sources || account.sourceFiles != accountSources ||
        session.sourceFiles != sources || password.sourceFiles != passwordSources)
        return fail("unsupported login include domain");
    const auto* factorSource = inlineFactor ? "login" : "common-auth";
    LoginBaseline stock;
    if (inlineFactor) {
        PamEffectiveStack shared;
        if (!config.buildEffectiveStack("common-auth", PamManagementGroup::Auth, shared, error))
            return fail("unproven shared auth source");
        const auto checked = baseline(std::move(shared), directory, *guard, *managed, ubuntu);
        if (!checked) return fail("unsupported shared auth baseline");
        stock = *checked;
    }
    const auto identitySources = mfaIdentitySources(*nss, error, !ubuntu);
    if (!identitySources) return {};
    std::error_code sshError;
    if (ubuntu && identitySources->mixed && (!platform.ssh.sshMfaRequiredSupported ||
            !std::filesystem::exists("/usr/sbin/sshd", sshError)))
        return fail("mixed System login requires SSH MFA support");
    if (identitySources->mixed != stock.sssd) return fail("unsupported NSS passwd route for MFA");
    if (!match(auth, directory, {
            {"login", "auth optional pam_faildelay.so delay=3000000\n"
                      "auth requisite pam_nologin.so\n"},
            {factorSource, factorRules(stock)},
            {"login", "auth optional pam_group.so\n"}}))
        return fail("unsupported effective login auth stack");
    if (stock.strategy) {
        const auto path = nsswitch.parent_path()/"security/faillock.conf";
        if (!capture(path,65536)) return fail("untrusted faillock configuration");
        if (earlierFaillockConfig) inputs.at(path) = *earlierFaillockConfig;
    }
    if (!matchAccount(account,directory,stock,*managed))
        return fail("unsupported effective login account stack");
    Rules loginSession{
            {"login", "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close\n"
                      "session required pam_loginuid.so\n"
                      "session optional pam_motd.so motd=/run/motd.dynamic\n"
                      "session optional pam_motd.so noupdate\n"
                      "session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open\n"
                      "session required pam_env.so readenv=1\n"
                      "session required pam_env.so readenv=1 envfile=/etc/default/locale\n"
                      "session required pam_limits.so\n"
                      "session optional pam_mail.so standard\n"
                      "session optional pam_keyinit.so force revoke\n"},
            {"common-session", "session [default=1] pam_permit.so\n"
                               "session requisite pam_deny.so\n"
                               "session required pam_permit.so\n"
                               "session optional pam_umask.so\n"
                               "session required pam_unix.so\n" +
                               std::string(stock.sssd ? "session optional pam_sss.so\n" : "")}};
    // Both stock interactive additions have priority 0 in pam-auth-update,
    // which sorts tied profile names in descending order.
    constexpr char systemd[] = "session optional pam_systemd.so\n";
    const std::string wtmpdb = ubuntu ? "session optional pam_wtmpdb.so\n"
                                    : "session optional pam_wtmpdb.so skip_if=sshd\n";
    const auto baseSession = loginSession.back().second;
    const std::string suffixes[]{"", systemd, wtmpdb, std::string(wtmpdb) + systemd};
    const bool sessionMatches = std::any_of(std::begin(suffixes), std::end(suffixes),
        [&](const std::string& suffix) {
            loginSession.back().second = baseSession + suffix;
            return match(session, directory, loginSession);
        });
    if (!sessionMatches)
        return fail("unsupported effective login session stack");
    if (!matchPassword(password,directory,platform.pam,*passwordPolicies,stock.sssd,inputs,error))
        return fail("unsupported effective login password stack");
    if (stock.resetsInAccount() && !proveAccountLockoutReachability(account, platform.pam, error))
        return {};
    if (!proveSystemMfaV2AuthenticationPaths(auth, platform.pam, directory / factorSource, stock.sssd, error,
                                            stock.strategy))
        return {};

    std::error_code ec;
    const auto moduleDirectory = std::filesystem::canonical(platform.pam.moduleDirectories.front(), ec);
    if (ec) return fail("unprovable PAM module directory");
    for (const auto* stack : {&auth, &account, &session, &password}) {
        for (const auto& entry : stack->entries) {
            const auto module = moduleDirectory / entry.rule.module;
            if (!inputs.count(module) && !capture(module, 16 * 1024 * 1024))
                return fail("untrusted PAM module");
        }
    }
    std::string material = ubuntu ? "FIC Ubuntu 26.04 System login v2\n" : "FIC Debian 13 System login v2\n";
    for (const auto& [path, bytes] : inputs) {
        const auto name = path.string();
        const auto hash = fic::core::ContentDigest::sha256Hex(bytes);
        if (hash.empty()) return fail("cannot fingerprint PAM input");
        material += std::to_string(name.size()) + ":" + name + hash;
    }
    auto digest = fic::core::ContentDigest::sha256Hex(material);
    if (digest.empty()) return fail("cannot fingerprint login graph");
    error.clear();
    return SystemLoginTopology{std::move(digest), inlineFactor, stock.strategy};
}

} // namespace fic::identity::pam::mfa_v2
