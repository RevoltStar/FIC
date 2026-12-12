#include "PreLoginPresentation.h"
#include <fic/core/runtime/FicRuntimePaths.h>
#include <fic/core/i18n/LocalizationManager.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace fic::prelogin;

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
struct Provider : StatusProvider {
    Observation value;
    Observation read() override { return value; }
};
struct Gui : GuiLifecycle { bool cleanup(std::string&) override { return true; } };
struct Power : PowerController { bool execute(Action, std::string&) override { return false; } };
}

int main() {
    char dir[] = "/tmp/fic-prelogin-texts-XXXXXX";
    require(::mkdtemp(dir), "mkdtemp");
    auto paths = fic::core::FicProductPaths::production();
    paths.configDir = paths.languageDir = dir;
    std::string error;
    require(fic::core::FicRuntimePaths::initialize(paths, error), "runtime paths");
    const auto config = paths.configDir / "GLOBAL.conf";
    const auto language = [&](const char* status, const char* value) {
        std::ofstream(config) << "_schema_version=1\nlang.status=" << status << "\nlang.value=" << value << "\n";
        return loadPreLoginTexts();
    };
    const auto key = "[prelogin:ui][handoff]";
    const auto ru = "Перейти к системному DM";
    require(language("ENABLE","en").get(key)==ru, "missing catalogs");
    fs::copy_file(fs::path(FIC_LANG_DIR)/"ru.lang", paths.languageDir/"ru.lang");

    std::ofstream(paths.languageDir/"ru.lang",std::ios::app) << "\n[prelogin:ui][probe]=never_forward\n";
    const auto russian = language("ENABLE","en");
    require(russian.get(key)==ru && russian.frontendEnvironment().find("never_forward")==std::string::npos,
            "missing English or leaked non-allowlisted text");
    fs::create_directory(paths.languageDir/"en.lang");
    require(language("ENABLE","en").get(key)==ru && LocalizationManager::getCurrentLanguage()=="ru",
            "English read error must select the Russian catalog");
    fs::remove(paths.languageDir/"en.lang");
    fs::copy_file(fs::path(FIC_LANG_DIR)/"en.lang", paths.languageDir/"en.lang");
    const auto english = language("ENABLE","en");
    require(english.get(key)=="Continue to the system DM", "enabled English");
    require(language("DISABLE","en").get(key)==ru, "disabled language");
    require(language("ENABLE","ru").get(key)==ru, "enabled Russian");
    fs::remove(config);
    require(loadPreLoginTexts().get(key)==ru, "missing GLOBAL");
    fs::remove_all(dir);

    for (const std::string bad : {"", "  ", "[prelogin:ui][handoff]", "\xff", "\x1b[2J"}) {
        const PreLoginTexts partial(PreLoginTexts::Dictionary{{key,bad},{"[prelogin:ui][title]","Test"}});
        require(partial.get(key)==ru && partial.get("[prelogin:ui][title]")=="Test" &&
                partial.get("[prelogin:ui][poweroff]")=="Выключить", "per-key recovery");
    }
    require(PreLoginTexts::fromEnvironment("{").get(key)==ru, "broken snapshot");
    const auto env = english.frontendEnvironment();
    require(env.find("FIC_PRELOGIN_TEXTS=")==0 && env.find("[module:")==std::string::npos &&
            env.find("[prelogin:console]")==std::string::npos && env.find("[prelogin:status]")==std::string::npos,
            "non-view translations forwarded");
    require(PreLoginTexts::fromEnvironment(env.c_str()+env.find('=')+1).get(key)==english.get(key),
            "frontend snapshot");
    Provider provider;
    Gui gui;
    Power power;
    const std::string boot = "11111111-1111-4111-8111-111111111111";
    PreLoginController controller(provider,gui,power,boot);
    provider.value.systemd = {true,0,"inactive","dead",""};
    controller.poll();
    const auto waiting = consoleText(controller,english);
    require(waiting.find("Waiting for the FIC daemon")!=std::string::npos &&
            waiting.find("Enter or handoff")!=std::string::npos &&
            waiting.find("Restart: reboot; shut down: poweroff")!=std::string::npos &&
            !controller.countdownSeconds(), "console without daemon");
    auto& s = provider.value.verified.emplace();
    s.bootId=boot;
    s.daemonPid=::getpid();
    s.started=s.completed=s.applyOk=s.lifecycleCompleted=true;
    s.access={"READY","ACTIVE","UNLOCKED",true,true,"PROVEN",true};
    controller.poll();
    require(consoleText(controller,english).find("Continuing to the system DM in 5 s…")!=std::string::npos &&
            consoleText(controller,PreLoginTexts()).find("Переход к системному DM через 5 с…")!=std::string::npos,
            "localized countdown");
}
