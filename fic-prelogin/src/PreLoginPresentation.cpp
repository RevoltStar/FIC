#include "PreLoginPresentation.h"
#include <fic/core/i18n/LocalizationManager.h>
#include <fic/core/runtime/FicRuntimePaths.h>

namespace fic::prelogin {
PreLoginTexts loadPreLoginTexts() {
    try {
        std::string error;
        if (core::FicRuntimePaths::isInitialized() || core::FicRuntimePaths::initializeProduction(error))
            return PreLoginTexts(LocalizationManager::getTranslations());
    } catch (const std::exception&) {
        // A broken local catalog must not prevent manual handoff.
    }
    return PreLoginTexts();
}

std::string consoleText(const PreLoginController& controller, const PreLoginTexts& texts) {
    const auto token = uiStateToken(controller.state());
    std::string text = std::string("FIC SECURITY — ") + token + "\n" + texts.state(token) + "\n";
    const auto& observation = controller.observation();
    if (observation.verified) {
        const auto& s = *observation.verified;
        text += s.access.state + " / " + s.access.mode + " / " + s.access.severity + "\n" + s.diagnostic;
    } else text += observation.systemd.text + "\n" + observation.error;
    if (const auto seconds = controller.countdownSeconds())
        text += "\n" + texts.format("[prelogin:status][countdown]", std::to_string(*seconds));
    return text + "\n" + texts.get("[prelogin:console][handoff]") + "\n" +
           texts.get("[prelogin:console][power]") + "\n";
}
}
