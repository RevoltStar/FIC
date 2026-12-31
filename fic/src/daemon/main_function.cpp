#include "main_function.h"
#include "modules/identity_access/alt_groups/AltGroupPolicies.h"
#include "modules/identity_access/pam/policies/PamDenyEmptyPasswordLoginPolicy.h"
#include "modules/identity_access/pam/policies/PamMfaRequiredPolicy.h"
#include "rollback/DaemonMutationJournal.h"

#include "daemon/PolicyDisableFlow.h"
#include "policy/execution/PolicyDependencyGraph.h"

#include "modules/dac/sudo/Sudo.h"
#include "modules/dac/sudo/policies/DAC_sudo_disable_scoped_defaults.h"
#include "modules/dac/sudo/policies/DAC_sudo_exempt_group_disable.h"
#include "modules/identity_access/kerberos/policies/KerberosTicketLifetimePolicy.h"
#include "modules/identity_access/pam/PamTopologyManagerFactory.h"
#include "modules/identity_access/pam/PamPasswordTopologyCoordinator.h"
#include "modules/identity_access/pam/PamSystemMfaTopology.h"
#include "modules/identity_access/pam/PamSystemMfaTransaction.h"
#include "modules/identity_access/sssd/policies/SssdOfflineCredentialsExpirationPolicy.h"
#include "modules/identity_access/sssd/policies/SssdCacheCredentialsPolicy.h"
#include "modules/identity_access/sssd/policies/SssdAccountCacheExpirationPolicy.h"
#include "daemon/MfaV2Backend.h"
#include "modules/net/ssh/Ssh.h"
#include "modules/sysctl/Sysctl.h"
#include "policy/registry/PolicyRegistryInitialization.h"
#include "policy/registry/PolicyRegistryMutation.h"
#include "rollback/RollbackExecutor.h"
#include "modules/oss/display_manager/policies/OSS_absence_of_uncontrolled_display_managers.h"
#include "modules/oss/desktop_environment/backends/GnomeSystemBackend.h"
#include "modules/oss/desktop_environment/backends/FlySystemBackend.h"

#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/process/VerifiedProcessExecutor.h>
#include <fic/ipc/FicIpcClient.h>
#include <nlohmann/json.hpp>
#include <set>

#include <algorithm>

/*Функции вывода справки*/
void print_program_info(){
    std::cout << "  FREE INTEGRITY CONTROL (FIC) - программа настройки СЗИ для ОС на базе ядра Linux" << std::endl;
}
void print_help_apply(){
    std::cout << "  policy apply <модуль> <политика>         Применяет политику. Укажите all вместо <модуль>, если требуется применить все политики. Укажите all вместо <политика>, если требуется применить все политики в модуле" << std::endl;
}
void print_help_enable(){
    std::cout << "  policy enable <модуль> <политика>        Включает политику." << std::endl;
}
void print_help_set(){
    std::cout << "  policy set <модуль> <политика> <значение> Задать значение политики." << std::endl;
}
void print_help_disable(){
    std::cout << "  policy disable <модуль> <политика>       Отключает политику." << std::endl;
}

void print_help_modulelist(){
    std::cout << "  module list Показывает список всех модулей программы" << std::endl;
}
void print_help_policylist(){
    std::cout << "  policy list <модуль> Показывает список всех политик модуля" << std::endl;
}
void print_help_policyrestrictioninfo(){
    std::cout << "  policy info restriction <модуль> <политика> Показывает ограничения на значения данной политики" << std::endl;
}
void print_help_help(){
    std::cout << "  help                                     Выводит эту справку." << std::endl;
}



void print_help_hash(){
    std::cout << "  hash calc <путь_к_исполняемому_файлу>    Вычислить (пересчитать хэш-сумму файла)" << std::endl;
}

void print_help_policy_action(){
    print_help_enable();
    print_help_disable();
    print_help_apply();
    print_help_set();
    print_help_policyrestrictioninfo();
    print_help_policylist();
}

// Функция для вывода справки
void print_help() {
    print_program_info();
    std::cout << "Синтаксис команд:" << std::endl;
    print_help_enable();
    print_help_disable();
    print_help_apply();
    print_help_set();

    print_help_help();
    print_help_policyrestrictioninfo();
    print_help_policylist();
    print_help_modulelist();

    print_help_hash();
}
/*Функции вывода справки*/

/*Собственно, функции FIC*/
// lock()/unlock()/lockstatus() were removed together with the permissive
// SingleLineFileHandler lockstatus protocol: the incident controller owns the
// authoritative state and its fail-closed parser replaced the old 0/1 tokens.

//Получить значение параметра
std::string getArgvValue(int argc, char* argv[], int ind){
    if(ind >= argc){
        return "";
    }
    return argv[ind];
}

PolicyModule* getModule(
        PolicyRegistry& policyRegistry,
        const std::string& module){
        // Проверяем внешний ключ
        auto outerIt = policyRegistry.find(module);
        if (outerIt != policyRegistry.end()) {
            return &outerIt->second;
        }
        //Возвращаем пустой массив (нет политик)
        return nullptr;
}
//Дать класс политики
Policy* getPolicyClass(
    PolicyRegistry& policyRegistry,
    const std::string& module,
    const std::string& policy
) {
    // Проверяем внешний ключ (ищем модуль)
    auto moduleIt = policyRegistry.find(module);
    if (moduleIt == policyRegistry.end()) {
        return nullptr;  // Модуль не найден
    }

    // Ищем политику во всех подмодулях этого модуля
    for (const auto& submodulePair : moduleIt->second.submodules) {
        const auto& submodulePolicies = submodulePair.second;
        auto policyIt = submodulePolicies.find(policy);
        if (policyIt != submodulePolicies.end()) {
            return policyIt->second.get();  // Нашли политику
        }
    }

    return nullptr;  // Политика не найдена ни в одном подмодуле
}

//Дать информацию об ограничении
bool policy_info_restriction(PolicyRegistry& policyRegistry, std::string module, std::string policy){
    Policy* concretePolicy = getPolicyClass(policyRegistry, module, policy);
    if(concretePolicy != nullptr){
        std::cout << concretePolicy->getPolicyRestriction();
        return true;
    }else{
        std::cerr << "Политика '" + policy + "' не существует" << std::endl;
    }
    return false;
}
//Дать список модулей
bool module_list(PolicyRegistry& policyRegistry){
    std::string moduleList;
       bool first = true;
       for (const auto& [moduleConcrete, module] : policyRegistry){
           if (!first) moduleList += " ";
           moduleList += moduleConcrete;
           first = false;
       }
       std::cout << moduleList;
       return true;
}

bool policy_list(PolicyRegistry& policyRegistry, std::string module){
    if(module == "all"){
        for(const auto& [moduleName, policyModule] : policyRegistry){
            policy_list(policyRegistry, moduleName);
            std::cout << " ";
        }
        return true;
    }
    auto outerIt = policyRegistry.find(module);
       if (outerIt == policyRegistry.end()) {
           return false;
       }
       std::string policyList;
       bool first = true;
       for(const auto& [submoduleName, submoduleMap]: outerIt->second.submodules){
           for(const auto& [policyName, policyClass] : submoduleMap){
            if (!first) policyList += " ";
            policyList += policyName;
            first = false;
           }
       }
       std::cout << policyList;
       return true;
}

static void printPolicyApplyResult(const PolicyApplyResult& result) {
    const std::string policyInfo = result.moduleName + " " + result.policyName;
    if (result.status == PolicyApplyStatus::Applied) {
        std::cout << "Политика " << policyInfo << " успешно применена" << '\n';
        return;
    }
    if (result.status == PolicyApplyStatus::Disabled) {
        std::cout << "Политика " << policyInfo << " отключена. Применение не будет выполнено." << '\n';
        return;
    }
    if (result.status == PolicyApplyStatus::NotFound) {
        std::cout << result.message << ": " << policyInfo << '\n';
        return;
    }
    std::cout << "Не удалось применить политику " << policyInfo << '\n';
}

static void printPolicyApplySummary(const PolicyApplySummary& summary, std::string module, std::string policy) {
    for (const PolicyApplyResult& result : summary.getResults()) {
        printPolicyApplyResult(result);
    }

    if (isPolicyApplySuccessful(summary, module, policy)) {
        std::cout << "Итог применения: успешно"
                  << " (применено: " << summary.appliedCount()
                  << ", отключено: " << summary.disabledCount()
                  << ")" << '\n';
    } else {
        std::cout << "Итог применения: есть проблемы"
                  << " (применено: " << summary.appliedCount()
                  << ", ошибок: " << summary.failedCount()
                  << ", отключено: " << summary.disabledCount()
                  << ", не найдено: " << summary.notFoundCount()
                  << ")" << '\n';
    }
}

bool apply(PolicyRegistry& policyRegistry, std::string module, std::string policy) {
    PolicyApplySummary summary;
    if (module == "all") {
        summary = applyAllPolicies(policyRegistry);
    } else if (policy == "all") {
        summary = applyModulePolicies(policyRegistry, module);
    } else {
        summary = applyPolicy(policyRegistry, module, policy);
    }

    printPolicyApplySummary(summary, module, policy);
    return isPolicyApplySuccessful(summary, module, policy);
}

//Отключить политику
fic::daemon::PolicyMutationResult disable (PolicyRegistry& policyRegistry,
              const fic::platform::PlatformProfile& platform,
              const fic::platform::PlatformExecutableResolver& executables,
              std::string module, std::string policy){
    Policy* concretePolicy = getPolicyClass(policyRegistry, module, policy);
    if(concretePolicy!=nullptr){
        std::cout << "Производим отключение политики: '" + policy + "' в модуле '" + module + "'"<<std::endl;

        // Rollback pre-step: revert the OS changes that FIC backends made
        // while the policy was enabled. The policy status is flipped only
        // when the rollback completes (or has nothing to do).
        const PolicyRef policyRef{
            concretePolicy->moduleName, concretePolicy->submoduleName,
            concretePolicy->policyName};
        if (platform.id=="debian-13" &&
            (policy=="disable_autologin" || policy=="disable_nopasswdlogin")) {
            std::string detail;
            auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
            if (!journal || !journal->usable() ||
                !journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_required"}).empty() ||
                (journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_v2_system_login"}).empty() &&
                 !journal->activeRecords({"NET","SshEdit","ssh_mfa_required"}).empty()))
                return fic::daemon::PolicyMutationResult::failure(
                    "Complete MFA DISABLE before releasing login restrictions. " + detail);
        }
        if (policy=="mfa_unlock_grace_period")
            return fic::daemon::PolicyMutationResult::failure("Grace is a value-only MFA parameter");
#ifdef FIC_MFA_V2_BACKEND
        const bool experimentalPasswordRelease = platform.pam.experimentalSystemMfaLocal &&
            (policy == "enable_password_history" || policy == "enable_password_quality" ||
             policy.rfind("password_history_",0) == 0);
        if (policyRef.submoduleName == "PAM" &&
            !experimentalPasswordRelease &&
            (policy.rfind("enable_authentication_lockout",0) == 0 ||
             policy.rfind("failed_authentication_",0) == 0 ||
             policy.rfind("password_history_",0) == 0 ||
             policy == "deny_empty_password_login" ||
             policy == "enable_password_history" || policy == "enable_password_quality")) {
            std::string detail;
            auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
            if (!journal || (!journal->activeRecords(policyRef).empty() &&
                !journal->activeRecords({"IDENTITY_ACCESS","PAM","mfa_v2_system_login"}).empty()))
                return fic::daemon::PolicyMutationResult::failure(
                    "Complete MFA v2 DISABLE before releasing managed PAM resources. " + detail);
        }
#endif
        std::string resourceHint;
        if (const Sysctl* sysctlPolicy = dynamic_cast<const Sysctl*>(concretePolicy)) {
            resourceHint = sysctlPolicy->managedResource();
        } else if (const Sudo* sudoPolicy = dynamic_cast<const Sudo*>(concretePolicy)) {
            resourceHint = sudoPolicy->managedResource();
        } else if (const Ssh* sshPolicy = dynamic_cast<const Ssh*>(concretePolicy)) {
            resourceHint = sshPolicy->managedResource();
        } else if (dynamic_cast<const SssdOfflineCredentialsExpirationPolicy*>(
                       concretePolicy) != nullptr) {
            resourceHint = "pam/offline_credentials_expiration";
        } else if (dynamic_cast<const KerberosTicketLifetimePolicy*>(
                       concretePolicy) != nullptr) {
            resourceHint = "libdefaults/ticket_lifetime";
        }

        fic::rollback::RollbackExecutorDeps rollbackDeps =
            fic::rollback::productionRollbackDeps(platform, executables, &policyRegistry);
        rollbackDeps.releaseDisplayManagers = [&platform,&executables](fic::rollback::MutationJournal& journal, std::string& error, bool preview) {
            return DisplayManagerConfigTransaction(executables,platform.displayManager).releaseAll(journal,error,preview);
        };
        rollbackDeps.releaseDesktopOwner = [&executables](const PolicyRef& owner,
            fic::rollback::MutationJournal& journal, std::string& error, bool preview) {
            DesktopGlobalConfigReconciler coordinator({std::make_shared<GnomeSystemBackend>(executables),
                std::make_shared<FlySystemBackend>()}, &journal);
            return coordinator.releasePolicy(owner, journal, error, preview);
        };
        rollbackDeps.pamManagerFactory =
            [&platform, &executables](
                const fic::platform::PamCapabilityConfig& capability,
                const std::vector<std::string>& services,
                std::string& error) {
                return fic::identity::pam::createPamTopologyManager(
                    platform.pam, capability, services, executables, error);
            };

        // Reverse-dependency guard: a required dependency of an ENABLED
        // policy must not be disabled first. Disabling it would let the
        // dependent keep claiming an invariant its dependency no longer
        // guarantees (e.g. re-enabling scoped Defaults while sudo_securepath
        // stays enabled). The caller must disable the dependents first; FIC
        // never cascade-disables them silently.
        const std::vector<PolicyRef> dependents =
            enabledRequiredDependents(policyRegistry, policyRef);
        if (!dependents.empty()) {
            std::string list;
            for (const PolicyRef& dependent : dependents) {
                if (!list.empty()) {
                    list += ", ";
                }
                list += formatPolicyRef(dependent);
            }
            std::cout << "Отключение отменено: политика " <<
                formatPolicyRef(policyRef) << " является обязательной "
                "зависимостью включённых политик: " << list << '\n';
            std::cout << "Сначала отключите зависимые политики." << '\n';
            return fic::daemon::PolicyMutationResult::failure(
                "required dependency of enabled policies: " + list);
        }

        const auto release = [&] {
            return fic::daemon::disablePolicyAfterLookup(policyRef, resourceHint, rollbackDeps);
        };
#ifdef FIC_MFA_V2_BACKEND
        using namespace fic::identity::pam::mfa_v2::admin;
        std::optional<Authority::RelatedPolicy> related;
        if (dynamic_cast<const Ssh*>(concretePolicy)) related = Authority::RelatedPolicy::Ssh;
        else if (policy == "disable_autologin") related = Authority::RelatedPolicy::DisplayManager;
        else if (policyRef.submoduleName == "PAM" &&
                 (experimentalPasswordRelease || (policy.rfind("password_",0) == 0 &&
                  policy.rfind("password_history_",0) != 0))) related = Authority::RelatedPolicy::PasswordOption;
        if (related) {
            std::string detail;
            auto* journal = fic::rollback::DaemonMutationJournal::instance().tryGet(detail);
            if (!journal) return fic::daemon::PolicyMutationResult::failure(detail);
            if (!journal->activeRecords(policyRef).empty()) {
                fic::daemon::PolicyMutationResult result;
                try {
                    fic::daemon::mfaV2Authority().applyRelatedPolicy(*related,*journal,[&] {
                        result = release();
                        return result.ok;
                    });
                } catch (const Failure& failure) {
                    return {false,failure.reason,result.ok,false};
                }
                return result;
            }
        }
#endif
        return release();
    }
    return fic::daemon::PolicyMutationResult::failure(
        "policy was not found");
}

bool set(PolicyRegistry& policyRegistry, std::string module, std::string policy, std::string value){
    std::cout << "Производим попытку смены значения политики " + policy +
        " в модуле " + module + "..." << std::endl;
    std::string error;
    if (!setPolicyValue(policyRegistry, module, policy, value, error)) {
        std::cerr << "Не удалось задать значение политики: " << error << '\n';
        return false;
    }
    std::cout << "Параметру " + policy +
        " было присвоено переданное значение. Если статус не был задан ранее, "
        "политика остается выключенной." << '\n';
    std::cout << "Конфигурационный файл был обновлен" << '\n';
    return true;
}

/*Ининциализируем массив классов*/
bool initPolicyRegistry(
    const fic::platform::PlatformProfile& platform,
    const fic::platform::PlatformExecutableResolver& executables,
    PolicyRegistry& registry,
    std::string& error)
{
    return rebuildPolicyRegistry([&]() {
        PolicyList cafArr;

    //Дискреционное разграничение доступа (DAC)
    cafArr.push_back(
        std::make_unique<DAC_mode_and_owner_profiles>(platform.dac));
    cafArr.push_back(std::make_unique<DAC_sudo_env_reset>(
        platform.sudo, executables));
    cafArr.push_back(std::make_unique<DAC_sudo_passwd_tries>(
        platform.sudo, executables));
    cafArr.push_back(std::make_unique<DAC_sudo_securepath>(
        platform.sudo, executables));
    cafArr.push_back(std::make_unique<DAC_sudo_timeout>(
        platform.sudo, executables));
    cafArr.push_back(std::make_unique<DAC_sudo_require_authentication>(
        platform.sudo, executables));
    // Contextual/scoped Defaults blocker. Registered BEFORE the scalar sudo
    // policies declare it as a required dependency; registration order itself
    // is irrelevant because the dependency graph is validated after all
    // policies are added.
    cafArr.push_back(std::make_unique<DAC_sudo_disable_scoped_defaults>(
        platform.sudo, executables));
    cafArr.push_back(std::make_unique<DAC_sudo_exempt_group_disable>(
        platform.sudo, executables));

    // Identity and access: PAM
    std::set<fic::platform::PamCapability> registeredPamCapabilities;
    const auto registerPamPolicy = [&](fic::platform::PamPolicyFeature feature,
                                       std::unique_ptr<Policy> policy) {
        if (fic::identity::pam::pamPolicySupport(platform.pam, feature) !=
            fic::platform::PamPolicySupport::Unsupported) {
            registeredPamCapabilities.insert(fic::identity::pam::pamPolicyCapability(feature));
            cafArr.push_back(std::move(policy));
        }
    };
    PamCapabilityActivationPolicyOptions activationOptions;
    activationOptions.managerFactory =
        [&](const fic::platform::PamCapabilityConfig& capability,
            const std::vector<std::string>& services,
            std::string& managerError) {
            return fic::identity::pam::createPamTopologyManager(
                platform.pam, capability, services, executables,
                managerError);
        };
    // Joint C2 password topology wiring: password quality and history form
    // ONE joint runtime topology domain driven by the IDENTITY_ACCESS
    // configuration intent through the C2 transition executor (validated
    // platforms only — the support lift is evidence-based).
    activationOptions.passwordCoordinatorFactory = [&executables, &platform]() {
        std::string coordinatorError;
        return fic::identity::pam::PamPasswordTopologyCoordinator::
            makeProduction(executables, platform, coordinatorError);
    };
    // System MFA compatibility guard. Only a composition that declares a
    // private System MFA owner supplies these proofs; the generic activation
    // policy consumes them and never inspects the platform identity itself.
    // The profile reference is the registry's own long-lived profile, exactly
    // like the coordinator factory above.
    if (platform.pam.systemMfaFaillockCompatibilityGuard) {
        activationOptions.systemMfaProofs = PamSystemMfaCompatibilityProofs{
            [&platform](const auto& record, auto requested, auto& proofError) {
                return fic::identity::pam::proveSystemMfaFaillockCompatibility(
                    platform, record, requested, proofError);
            },
            [&platform](const auto& scope, auto& proofError) {
                return fic::identity::pam::verifySystemMfaLockoutScope(
                    platform, scope, proofError);
            }};
    }
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordMinLength,
        std::make_unique<PamPasswordMinLengthPolicy>(platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordMinClasses,
        std::make_unique<PamPasswordMinClassesPolicy>(platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordCheckUsername,
        std::make_unique<PamPasswordCheckUsernamePolicy>(platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordCheckGecos,
        std::make_unique<PamPasswordCheckGecosPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswordQualityEnforceForRoot,
        std::make_unique<PamPasswordQualityEnforceForRootPolicy>(
            platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswordMinChangedCharacters,
        std::make_unique<PamPasswordMinChangedCharactersPolicy>(
            platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordMinLowercase,
        std::make_unique<PamPasswordMinLowercasePolicy>(platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordMinUppercase,
        std::make_unique<PamPasswordMinUppercasePolicy>(platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordMinDigits,
        std::make_unique<PamPasswordMinDigitsPolicy>(platform.pam));
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordMinOther,
        std::make_unique<PamPasswordMinOtherPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswdqcStrengthThresholds,
        std::make_unique<PamPasswdqcStrengthThresholdsPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswdqcPassphraseWords,
        std::make_unique<PamPasswdqcPassphraseWordsPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswdqcMatchLength,
        std::make_unique<PamPasswdqcMatchLengthPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswdqcSimilarPassword,
        std::make_unique<PamPasswdqcSimilarPasswordPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswdqcRetryCount,
        std::make_unique<PamPasswdqcRetryCountPolicy>(platform.pam));
    // Step 6 wiring: the managed pwhistory option policies route through
    // the SAME production joint coordinator on module-arguments platforms
    // (the coordinator is the only writer of the managed history slot
    // options); provider-config-file platforms keep the classic
    // PamOptionPolicy path.
    const auto passwordOptionCoordinatorFactory =
        [&executables, &platform]()
        -> std::unique_ptr<fic::identity::pam::PamPasswordTopologyCoordinator> {
        std::string coordinatorError;
        return fic::identity::pam::PamPasswordTopologyCoordinator::
            makeProduction(executables, platform, coordinatorError);
    };
    registerPamPolicy(fic::platform::PamPolicyFeature::PasswordHistoryDepth,
        std::make_unique<PamPasswordHistoryDepthPolicy>(
            platform.pam, passwordOptionCoordinatorFactory));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::PasswordHistoryEnforceForRoot,
        std::make_unique<PamPasswordHistoryEnforceForRootPolicy>(
            platform.pam, passwordOptionCoordinatorFactory));
    if (!platform.pam.emptyPasswordAuthSelection.empty()) {
        cafArr.push_back(std::make_unique<PamDenyEmptyPasswordLoginPolicy>(platform.pam));
    }
    const bool debianMfa = platform.id=="debian-13" && platform.ssh.sshMfaRequiredSupported;
    if (debianMfa || platform.pam.experimentalSystemMfaLocal) {
        cafArr.push_back(std::make_unique<PamMfaRequiredPolicy>(platform, executables));
    }
    if (debianMfa) {
        cafArr.push_back(std::make_unique<PamMfaGracePolicy>(platform));
    }
    if (!platform.pam.passwordlessLoginTargets.empty()) {
        cafArr.push_back(std::make_unique<PamDisableNopasswdloginPolicy>(
            platform.pam));
    }
    if (std::any_of(
            platform.pam.trustedAuthenticationExclusions.begin(),
            platform.pam.trustedAuthenticationExclusions.end(),
            [](const auto& rule) {
                return rule.service == "sddm" &&
                    rule.excludedUser == "root" &&
                    rule.reason == fic::platform::
                        PamTrustedAuthenticationExclusionReason::
                            ExplicitSubjectExclusion;
            })) {
        cafArr.push_back(std::make_unique<PamDisableRootSddmLoginPolicy>(
            platform.pam));
    }
    registerPamPolicy(
        fic::platform::PamPolicyFeature::FailedAuthenticationAttempts,
        std::make_unique<PamFailedAuthenticationAttemptsPolicy>(platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::FailedAuthenticationCountingPeriod,
        std::make_unique<PamFailedAuthenticationCountingPeriodPolicy>(
            platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::FailedAuthenticationEnforceForRoot,
        std::make_unique<PamFailedAuthenticationEnforceForRootPolicy>(
            platform.pam));
    registerPamPolicy(
        fic::platform::PamPolicyFeature::FailedAuthenticationUnlockTime,
        std::make_unique<PamFailedAuthenticationUnlockTimePolicy>(
            platform.pam));
    // Every registered option (including Supported/ReadOnly) needs an
    // activation ref. Registry validation runs after the complete list is built;
    // construction order does not impose runtime dependencies between Q/H/A.
    for (const auto capability : registeredPamCapabilities) {
        cafArr.push_back(std::make_unique<PamCapabilityActivationPolicy>(
            platform.pam, capability, activationOptions));
    }
    // Identity and access: SSSD, Kerberos and NSS
    cafArr.push_back(
        std::make_unique<SssdOfflineCredentialsExpirationPolicy>(executables));
    cafArr.push_back(std::make_unique<SssdCacheCredentialsPolicy>());
    cafArr.push_back(std::make_unique<SssdAccountCacheExpirationPolicy>());
    cafArr.push_back(std::make_unique<KerberosTicketLifetimePolicy>());

    // Identity and access: login.defs and local password aging
    cafArr.push_back(std::make_unique<PasswordMinAgeDaysPolicy>(
        platform.passwordAging));
    cafArr.push_back(std::make_unique<PasswordMaxAgeDaysPolicy>(
        platform.passwordAging));
    cafArr.push_back(std::make_unique<PasswordExpirationWarningDaysPolicy>(
        platform.passwordAging));
    cafArr.push_back(std::make_unique<RegularUserUidMinPolicy>(
        platform.passwordAging));
    cafArr.push_back(std::make_unique<RegularUserUidMaxPolicy>(
        platform.passwordAging));
    cafArr.push_back(
        std::make_unique<PasswordAgingApplyToExistingAccountsPolicy>(
            platform.passwordAging, executables));
    cafArr.push_back(std::make_unique<PasswordAgingEnforceForRootPolicy>(
        platform.passwordAging, executables));

    // Identity and access: defaults for future shadow-utils useradd accounts
    cafArr.push_back(std::make_unique<UserHomeBaseDirectoryPolicy>(
        platform.userCreation));
    cafArr.push_back(std::make_unique<UserCreateHomePolicy>(
        platform.userCreation));
    cafArr.push_back(std::make_unique<UserSkeletonDirectoryPolicy>(
        platform.userCreation));
    cafArr.push_back(std::make_unique<UserDefaultShellPolicy>(
        platform.userCreation));
    cafArr.push_back(std::make_unique<UserCreatePrivateGroupPolicy>(
        platform.userCreation));
    cafArr.push_back(std::make_unique<UserDefaultPrimaryGroupPolicy>(
        platform.userCreation));
    cafArr.push_back(std::make_unique<UserDefaultSupplementaryGroupsPolicy>(
        platform.userCreation));
    if (platform.userCreation.altGroupPolicies) {
        cafArr.push_back(std::make_unique<fic::identity::alt_groups::AltLdapUsersDefaultGroupsPolicy>());
        cafArr.push_back(std::make_unique<fic::identity::alt_groups::AltRoleGroupsPolicy>());
    }

    //Настройки ядра (SYSCTL)
    cafArr.push_back(std::make_unique<SYSCTL_dmesg_restrict>());
    cafArr.push_back(std::make_unique<SYSCTL_fd_limits>());
    cafArr.push_back(std::make_unique<SYSCTL_fs_protection>());
    cafArr.push_back(std::make_unique<SYSCTL_ipv4_default_accept_redirects_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_ipv4_default_rp_filter_enable>());
    cafArr.push_back(std::make_unique<SYSCTL_ipv4_default_send_redirects_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_ipv6_all_accept_redirects_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_ipv6_default_accept_redirects_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_ipv6_packet_forwarding_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_kernel_code_execution_restrict>());
    cafArr.push_back(std::make_unique<SYSCTL_nr_open_limit>());
    cafArr.push_back(std::make_unique<SYSCTL_packet_forwarding_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_perf_event_paranoid>());
    cafArr.push_back(std::make_unique<SYSCTL_protected_symlinks>());
    cafArr.push_back(std::make_unique<SYSCTL_process_limits>());
    cafArr.push_back(std::make_unique<SYSCTL_ptrace_restrict>());
    cafArr.push_back(std::make_unique<SYSCTL_randomize_va_space>());
    cafArr.push_back(std::make_unique<SYSCTL_redirects_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_rp_filter_enable>());
    cafArr.push_back(std::make_unique<SYSCTL_send_redirects_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_suid_dump_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_sysrq_disable>());
    cafArr.push_back(std::make_unique<SYSCTL_syn_flood_protection>());
    cafArr.push_back(std::make_unique<SYSCTL_tcp_keepalive_time>());
    cafArr.push_back(std::make_unique<SYSCTL_tcp_max_syn_backlog>());
    cafArr.push_back(std::make_unique<SYSCTL_tcp_synack_retries>());
    cafArr.push_back(std::make_unique<SYSCTL_tcp_fin_timeout>());
    cafArr.push_back(std::make_unique<SYSCTL_threads_max_limit>());
    cafArr.push_back(std::make_unique<SYSCTL_user_ns_restrict>());

    //Настройки операционной системы (OSS)
    cafArr.push_back(std::make_unique<OSS_grub_timeout>(
        platform.grub, executables));
    cafArr.push_back(std::make_unique<OSS_grub_cmdline_linux>(
        platform.grub, executables));
    cafArr.push_back(std::make_unique<OSS_grub_disable_recovery>(
        platform.grub, executables));
    auto controlledDesktops =
        std::make_unique<OSS_controlled_desktop_environments>();
    auto* controlledDesktopsScope = controlledDesktops.get();
    auto graphicalSessions =
        std::make_shared<SystemGraphicalSessionInventory>(executables);
    cafArr.push_back(std::move(controlledDesktops));
    cafArr.push_back(std::make_unique<OSS_screenlock_timeout>(
        *controlledDesktopsScope, graphicalSessions, [&registry, &executables] {
            DesktopGlobalConfigReconciler coordinator({
                std::make_shared<GnomeSystemBackend>(executables),
                std::make_shared<FlySystemBackend>()});
            return coordinator.reconcile(registry);
        }));
    auto dmInventory = std::make_shared<SystemDisplayManagerInventory>(executables, platform.displayManager);
    auto dmBackend = std::make_shared<DisplayManagerConfigTransaction>(executables, platform.displayManager);
    auto controlledDm = std::make_unique<OSS_controlled_display_managers>(dmInventory, dmBackend);
    auto* dmScope = controlledDm.get();
    cafArr.push_back(std::move(controlledDm));
    cafArr.push_back(std::make_unique<OSS_disable_autologin>(*dmScope, dmInventory, dmBackend));
    cafArr.push_back(std::make_unique<OSS_absence_of_uncontrolled_display_managers>(*dmScope, dmInventory));
    cafArr.push_back(
        std::make_unique<OSS_disable_kde_lock_screen_media_controls>(
            *controlledDesktopsScope, graphicalSessions));
    cafArr.push_back(
        std::make_unique<OSS_absence_of_uncontrolled_desktop_environments>(
            *controlledDesktopsScope, graphicalSessions));
    cafArr.push_back(std::make_unique<OSS_lock_on_tty_switch>());
    cafArr.push_back(std::make_unique<OSS_fstab_tmp_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_var_tmp_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_dev_shm_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_home_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_removable_media_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_var_log_secure_options>());
    cafArr.push_back(std::make_unique<OSS_fstab_var_log_audit_secure_options>());
    cafArr.push_back(std::make_unique<OSS_fstab_boot_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_boot_efi_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_srv_profile>());
    cafArr.push_back(std::make_unique<OSS_fstab_opt_profile>());

    //Сетевые настройки
    // SSH MFA remains private to the unified IDENTITY_ACCESS owner.
    cafArr.push_back(std::make_unique<NET_ssh_port>(
        platform.ssh, executables));
    cafArr.push_back(std::make_unique<NET_ssh_max_auth_tries>(
        platform.ssh, executables));
    cafArr.push_back(std::make_unique<NET_ssh_root_login>(
        platform.ssh, executables));
    cafArr.push_back(std::make_unique<NET_ssh_pubkey_auth>(
        platform.ssh, executables));
    cafArr.push_back(std::make_unique<NET_ssh_use_pam>(
        platform.ssh, executables));

    // Межсетевой экран nftables
    cafArr.push_back(std::make_unique<fic::firewall::BlockRdpPolicy>(executables));
    cafArr.push_back(std::make_unique<fic::firewall::BlockFtpPolicy>(executables));
    cafArr.push_back(std::make_unique<fic::firewall::CustomRulesPolicy>(executables));
    cafArr.push_back(std::make_unique<fic::firewall::IncidentQuarantinePolicy>(executables));
    cafArr.push_back(
        std::make_unique<fic::firewall::ExclusiveFirewallControlPolicy>(executables));

    //Общие настройки контроля устройств
    cafArr.push_back(std::make_unique<DC_block_usb_storage>());
    cafArr.push_back(std::make_unique<DC_block_printers_scanners>());
    cafArr.push_back(std::make_unique<DC_block_optical_drives>());
    cafArr.push_back(std::make_unique<DC_permanent_device_missing_severity>());
    cafArr.push_back(std::make_unique<DC_static_device_present_severity>());
    cafArr.push_back(std::make_unique<DC_device_block_failed_severity>());

    //Глобальные настройки программы
    cafArr.push_back(std::make_unique<AUDIT_log_level>());
    cafArr.push_back(std::make_unique<GLOBAL_lang>());
    cafArr.push_back(std::make_unique<GLOBAL_check_interval>());
    cafArr.push_back(std::make_unique<GLOBAL_periodic_apply_min_pause>());
    cafArr.push_back(std::make_unique<GLOBAL_incident_response_mode>());
    cafArr.push_back(std::make_unique<GLOBAL_lock_exempt_fic_members>());
    //Для удобства отсортируем в массив вида "модуль->подмодуль->политика->класс,представляющий политику для данного модуля"
    for (auto& policyClass : cafArr) {
        if (auto* sysctlPolicy = dynamic_cast<Sysctl*>(policyClass.get())) {
            sysctlPolicy->setPlatformConfig(platform.sysctl);
        }
    }
        return cafArr;
    }, registry, error);
}
