#pragma once

#include "platform/PlatformProfile.h"

#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>

namespace fic::identity::pam::faillock {

// The canonical physical slot language, shared by the writer and runtime proofs.
enum class ManagedFaillockSlotRole {
    Preauth,
    Authfail,
    Authsucc,
    Account
};

struct ManagedFaillockSlotSpec {
    ManagedFaillockSlotRole role;
    const char* name;
};

inline constexpr std::array<ManagedFaillockSlotSpec, 4> kManagedFaillockSlots{{
    {ManagedFaillockSlotRole::Preauth, "preauth"},
    {ManagedFaillockSlotRole::Authfail, "authfail"},
    {ManagedFaillockSlotRole::Authsucc, "authsucc"},
    {ManagedFaillockSlotRole::Account, "account"}
}};

inline constexpr std::array<const char*, 4> kManagedFaillockHookIds{{
    "fic-faillock-hook-preauth",
    "fic-faillock-hook-authfail",
    "fic-faillock-hook-authsucc",
    "fic-faillock-hook-account"
}};

enum class ManagedSlotState {
    Neutral,
    Active,
    Broken
};

struct ManagedSlotInspection {
    ManagedSlotState state = ManagedSlotState::Broken;
    std::uint64_t mutationId = 0;
    std::optional<fic::platform::PamFaillockStrategy> strategy;
};

inline std::string neutralManagedSlot(const ManagedFaillockSlotSpec& slot) {
    const bool account = slot.role == ManagedFaillockSlotRole::Account;
    return "#@FIC_PAM_SLOT_NEUTRAL version=1 "
           "capability=enable_authentication_lockout slot=" +
        std::string(slot.name) + "\n" +
        // Keep one stack element so pam-auth-update numeric jumps retain the
        // shape proven by the Docker diagnostic, but make the degenerate
        // "hook is the only module" case fail closed instead of authorizing.
        (account ? "account" : "auth") + " optional pam_deny.so\n";
}

inline bool strategyUsesSlot(
    ManagedFaillockSlotRole role,
    fic::platform::PamFaillockStrategy strategy) {
    switch (role) {
    case ManagedFaillockSlotRole::Preauth:
    case ManagedFaillockSlotRole::Account:
        return strategy != fic::platform::PamFaillockStrategy::Authsucc;
    case ManagedFaillockSlotRole::Authfail:
        return true;
    case ManagedFaillockSlotRole::Authsucc:
        return strategy == fic::platform::PamFaillockStrategy::Authsucc;
    }
    return false;
}

inline std::string managedSlotRule(
    ManagedFaillockSlotRole role,
    fic::platform::PamFaillockStrategy strategy) {
    switch (role) {
    case ManagedFaillockSlotRole::Preauth:
        return std::string("auth ") +
            (strategy == fic::platform::PamFaillockStrategy::PreauthRequisite
                ? "requisite" : "required") +
            " pam_faillock.so preauth local_users_only";
    case ManagedFaillockSlotRole::Authfail:
        return "auth [default=die] pam_faillock.so authfail local_users_only";
    case ManagedFaillockSlotRole::Authsucc:
        return "auth required pam_faillock.so authsucc local_users_only";
    case ManagedFaillockSlotRole::Account:
        return "account required pam_faillock.so local_users_only";
    }
    return {};
}

inline std::string activeManagedSlot(
    const ManagedFaillockSlotSpec& slot,
    fic::platform::PamFaillockStrategy strategy,
    std::uint64_t mutationId) {
    const std::string strategyName =
        fic::platform::pamFaillockStrategyName(strategy);
    return "#@FIC_PAM_SLOT_BEGIN version=1 "
           "capability=enable_authentication_lockout mutation=" +
        std::to_string(mutationId) + " slot=" + slot.name +
        " strategy=" + strategyName + "\n" +
        managedSlotRule(slot.role, strategy) + "\n" +
        "#@FIC_PAM_SLOT_END capability=enable_authentication_lockout mutation=" +
        std::to_string(mutationId) + " slot=" + slot.name + "\n";
}

inline bool parseMutationId(const std::string& text, std::uint64_t& value) {
    if (text.empty()) return false;
    const char* first = text.data();
    const char* last = first + text.size();
    const auto result = std::from_chars(first, last, value);
    return result.ec == std::errc{} && result.ptr == last && value != 0;
}

inline bool inspectManagedSlot(
    const ManagedFaillockSlotSpec& slot,
    const std::string& content,
    ManagedSlotInspection& inspection,
    std::string& error) {
    inspection = ManagedSlotInspection{};
    if (content == neutralManagedSlot(slot)) {
        inspection.state = ManagedSlotState::Neutral;
        error.clear();
        return true;
    }

    const std::string prefix =
        "#@FIC_PAM_SLOT_BEGIN version=1 "
        "capability=enable_authentication_lockout mutation=";
    const std::size_t firstNewline = content.find('\n');
    if (firstNewline == std::string::npos ||
        content.compare(0, prefix.size(), prefix) != 0) {
        error = "malformed FIC PAM managed slot " + std::string(slot.name);
        return false;
    }
    const std::string firstLine = content.substr(0, firstNewline);
    const std::size_t slotPos = firstLine.find(" slot=", prefix.size());
    const std::size_t strategyPos =
        slotPos == std::string::npos
            ? std::string::npos
            : firstLine.find(" strategy=", slotPos + 6);
    if (slotPos == std::string::npos ||
        strategyPos == std::string::npos) {
        error = "malformed FIC PAM managed slot marker " +
            std::string(slot.name);
        return false;
    }
    std::uint64_t mutationId = 0;
    if (!parseMutationId(
            firstLine.substr(prefix.size(), slotPos - prefix.size()),
            mutationId)) {
        error = "invalid FIC PAM managed slot mutation id";
        return false;
    }
    const std::string markerSlot = firstLine.substr(
        slotPos + 6, strategyPos - (slotPos + 6));
    if (markerSlot != slot.name) {
        error = "FIC PAM managed slot marker names another slot";
        return false;
    }
    const auto strategy = fic::platform::parsePamFaillockStrategy(
        firstLine.substr(strategyPos + 10));
    if (!strategy.has_value() ||
        !strategyUsesSlot(slot.role, *strategy)) {
        error = "FIC PAM managed slot declares an incompatible strategy";
        return false;
    }
    const std::string expected =
        activeManagedSlot(slot, *strategy, mutationId);
    if (content != expected) {
        error = "modified FIC PAM managed slot body: " +
            std::string(slot.name);
        return false;
    }
    inspection.state = ManagedSlotState::Active;
    inspection.mutationId = mutationId;
    inspection.strategy = strategy;
    error.clear();
    return true;
}

} // namespace fic::identity::pam::faillock
