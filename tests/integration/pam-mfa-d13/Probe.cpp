#include "modules/identity_access/pam/PamMfaTopology.h"

#include <iostream>
#include <string>

using namespace fic::identity::pam;

namespace {

bool proveRenderedGraph(PamMfaForm form, bool sssd, const std::string& body, bool faillock = false,
                        SshPamFactor factor = SshPamFactor::GoogleTotp) {
    PamEffectiveStack stack;
    stack.service = mfaSshService;
    std::vector<PamRule> rules;
    std::string error;
    if (!PamConfiguration::parseRulesContent("slot", body, rules, error)) return false;
    for (auto& rule : rules) stack.entries.push_back({std::move(rule), {}});
    return proveMfaAuthenticationPaths(stack, {}, "slot", "slot", sssd, error, form, faillock, factor);
}

bool replaceOnce(std::string& body, const std::string& from, const std::string& to) {
    const auto found = body.find(from);
    if (found == std::string::npos) return false;
    body.replace(found, from.size(), to);
    return true;
}

bool selfTest() {
    PamMfaTopology original, rendered;
    std::string error;
    if (!buildDebian13MfaTopology({PamMfaFactor::GoogleTotp}, original, error) ||
        !buildDebian13MfaTopology(PamMfaForm::InteractiveTwoPrompt, false, rendered, error) ||
        original.requiredSlot != rendered.requiredSlot || original.profile != rendered.profile ||
        rendered.attachment != "auth substack fic-mfa\n" ||
        rendered.requiredSlot.find("ignore=ignore") == std::string::npos) return false;

    for (const auto form : {PamMfaForm::SingleInputForwardPass, PamMfaForm::SshStagedAuthentication}) {
        for (const bool sssd : {false, true}) {
            if (!buildDebian13MfaTopology(form, sssd, rendered, error) ||
                !proveRenderedGraph(form, sssd, rendered.requiredSlot)) return false;
            const auto rejects = [&](const std::string& from, const std::string& to) {
                auto changed = rendered.requiredSlot;
                return replaceOnce(changed, from, to) && !proveRenderedGraph(form, sssd, changed);
            };
            if (!rejects("pam_unix.so", "pam_unix.so nullok") ||
                !rejects("auth requisite pam_deny.so", "auth sufficient pam_permit.so") ||
                !rejects("auth required pam_permit.so", "auth [success=reset default=ignore] pam_permit.so"))
                return false;
            if (form == PamMfaForm::SingleInputForwardPass) {
                if (!rejects(" forward_pass", "") || !rejects(" use_first_pass", "") ||
                    !rejects("success=ok default=die", "success=ok ignore=ignore default=die"))
                    return false;
            } else {
                const std::string selector = sssd ? "success=4 auth_err=ignore" : "success=2 auth_err=ignore";
                if (!rejects(selector, "success=1 auth_err=ignore") ||
                    !rejects("ignore=ignore default=die] pam_fic_ssh_stage.so",
                             "ignore=ignore default=ignore] pam_fic_ssh_stage.so"))
                    return false;
                if (sssd ? !rejects("success=ignore perm_denied=1 default=die",
                                    "success=1 perm_denied=1 default=die")
                         : !rejects("success=done default=die", "success=ignore default=die"))
                    return false;
            }
        }
    }
    for (const bool sssd : {false, true}) {
        constexpr auto form = PamMfaForm::SshStagedAuthentication;
        if (!buildDebian13MfaTopology(form, sssd, rendered, error, true)) return false;
        auto graph = rendered.requiredSlot;
        if (!replaceOnce(graph, "auth include fic-faillock-authfail\n",
                         "auth [default=die] pam_faillock.so authfail local_users_only\n") ||
            !proveRenderedGraph(form, sssd, graph, true)) return false;
        if (sssd) {
            auto outage=graph;
            if (!replaceOnce(outage,"auth_err=ignore user_unknown=ignore default=die] pam_sss.so","default=ignore] pam_sss.so") ||
                proveRenderedGraph(form,sssd,outage,true)) return false;
        }
        const std::string preauth = "[success=ok default=die] pam_faillock.so preauth local_users_only";
        for (const auto* replacement : {"required pam_permit.so", "required pam_faillock.so preauth local_users_only",
                                       "[success=ok default=bad ignore=ignore] pam_faillock.so preauth local_users_only"}) {
            auto otp = graph;
            auto password = graph;
            const auto pos = password.rfind(preauth);
            if (pos == std::string::npos) return false;
            password.replace(pos, preauth.size(), replacement);
            if (!replaceOnce(otp, preauth, replacement) ||
                proveRenderedGraph(form, sssd, otp, true) ||
                proveRenderedGraph(form, sssd, password, true)) return false;
        }
        auto fallthrough = graph;
        if (!replaceOnce(fallthrough, preauth, "required pam_faillock.so preauth local_users_only") ||
            !replaceOnce(fallthrough, "auth requisite pam_deny.so", "auth optional pam_deny.so") ||
            proveRenderedGraph(form, sssd, fallthrough, true)) return false;
    }
    constexpr auto staged = PamMfaForm::SshStagedAuthentication;
    constexpr auto experimental = SshPamFactor::ExperimentalV2;
    if (buildDebian13MfaTopology(PamMfaForm::SingleInputForwardPass, false, rendered, error, false, experimental))
        return false;
    for (bool lockout : {false, true}) {
        if (!buildDebian13MfaTopology(staged, false, rendered, error, lockout, experimental)) return false;
        auto graph = rendered.requiredSlot;
        if (lockout && !replaceOnce(graph, "auth include fic-faillock-authfail\n",
                                    "auth [default=die] pam_faillock.so authfail local_users_only\n"))
            return false;
        if (graph.find("pam_google_authenticator") != std::string::npos ||
            !proveRenderedGraph(staged, false, graph, lockout, experimental) ||
            proveRenderedGraph(staged, false, graph, lockout)) return false;
        for (const auto& [expected, mutated] : std::vector<std::pair<std::string,std::string>>{
                 {"pam_fic_factor.so ssh", "pam_permit.so"},
                 {"pam_fic_factor.so ssh-primary", "pam_permit.so"},
                 {"pam_fic_factor.so ssh", "pam_fic_factor.so"},
                 {"pam_fic_ssh_stage_v2.so", "pam_fic_ssh_stage.so"}}) {
            auto changed = graph;
            if (!replaceOnce(changed, expected, mutated) ||
                proveRenderedGraph(staged, false, changed, lockout, experimental)) return false;
        }
    }
    for (bool lockout : {false, true}) {
        if (!buildDebian13MfaTopology(staged, true, rendered, error, lockout, experimental)) return false;
        auto graph = rendered.requiredSlot;
        if (lockout && !replaceOnce(graph, "auth include fic-faillock-authfail\n",
                                    "auth [default=die] pam_faillock.so authfail local_users_only\n"))
            return false;
        if (!proveRenderedGraph(staged, true, graph, lockout, experimental)) return false;
        for (const auto& [expected, mutated] : std::vector<std::pair<std::string,std::string>>{
                 {"pam_fic_factor.so ssh-domain", "pam_permit.so"},
                 {"[success=done default=die] pam_sss.so", "[success=done default=ignore] pam_unix.so"},
                 {lockout ? "[success=ok ignore=4 default=die]" : "[success=ok ignore=1 default=die]",
                  "[success=ok ignore=ok default=die]"}}) {
            auto changed = graph;
            if (!replaceOnce(changed, expected, mutated) ||
                proveRenderedGraph(staged, true, changed, lockout, experimental)) return false;
        }
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 5) return 2;
    std::string error;
    const std::string mode(argv[1]);
    if (argc == 2 && mode == "self-test") {
        if (selfTest()) return 0;
        std::cerr << "MFA topology self-test failed\n";
        return 1;
    }

    PamMfaForm form = PamMfaForm::InteractiveTwoPrompt;
    bool sssd = false;
    std::optional<fic::platform::PamFaillockStrategy> faillock;
    if (argc >= 4) {
        const std::string family(argv[2]);
        if (family == "ssh") form = PamMfaForm::SshStagedAuthentication;
        else if (family == "ssh-preauth-required" || family == "ssh-preauth-requisite") {
            form = PamMfaForm::SshStagedAuthentication;
            faillock = family == "ssh-preauth-required" ? fic::platform::PamFaillockStrategy::PreauthRequired
                                                        : fic::platform::PamFaillockStrategy::PreauthRequisite;
        }
        else if (family == "forward") form = PamMfaForm::SingleInputForwardPass;
        else return 2;
        const std::string primary(argv[3]);
        if (primary != "local" && primary != "sssd") return 2;
        sssd = primary == "sssd";
    }
    if (argc == 2 || argc == 4) {
        PamMfaTopology topology;
        if (!buildDebian13MfaTopology(form, sssd, topology, error, faillock.has_value())) return 1;
        if (mode == "profile") std::cout << topology.profile;
        else if (mode == "neutral") std::cout << topology.neutralSlot;
        else if (mode == "required") std::cout << topology.requiredSlot;
        else if (mode == "attachment") std::cout << topology.attachment;
        else if (mode == "slot-name") std::cout << topology.slotName << '\n';
        else return 2;
        return 0;
    }

    if (mode != "candidate" && mode != "installed") return 2;
    const auto target = mode == "candidate" ? PamMfaProofTarget::Candidate : PamMfaProofTarget::Installed;
    if (!verifyDebian13Mfa(fic::platform::makeBuildPlatformProfile(),
                         argv[argc - 1], target, form, sssd, error, faillock)) {
        std::cerr << error << '\n';
        return 1;
    }
    std::cout << "StructuralEffective\n";
}
