// Regression test: the device-tree boot tooltip must be stored as a real
// multiline value and must be decoded by the existing language loader.
#include <fic/core/config/MultilineConfigFileHandler.h>

#include <iostream>
#include <string>
#include <vector>

#ifndef FIC_LANG_DIR
#error "FIC_LANG_DIR must point to the language directory"
#endif

namespace {
const char* kKey = "[devices:ui][tooltip_previous_boot]";

int fail(const std::string& message)
{
    std::cerr << message << std::endl;
    return 1;
}

int check(const std::string& language,
          const std::vector<std::string>& expectedLines)
{
    const std::string path = std::string(FIC_LANG_DIR) + "/" + language + ".lang";
    MultilineConfigFileHandler handler(path, "=");
    if (!handler.loadConfig()) {
        return fail("cannot load " + path);
    }
    if (!handler.isParameterExists(kKey)) {
        return fail("missing key in " + path);
    }
    const std::string value = handler.getValue(kKey);
    if (value.find("\\n") != std::string::npos) {
        return fail("literal backslash-n in " + path);
    }
    if (value.find("%1") == std::string::npos ||
        value.find("%2") == std::string::npos) {
        return fail("missing positional parameters in " + path);
    }
    const std::vector<std::string> lines = handler.getMultilineValue(kKey);
    if (lines != expectedLines) {
        return fail("unexpected multiline value in " + path);
    }
    return 0;
}
}

int main()
{
    const int ru = check("ru", {
        "Устройство зарегистрировано при предыдущем запуске ОС",
        "boot_id устройства: %1",
        "Текущий boot_id ОС: %2"});
    if (ru != 0) {
        return ru;
    }
    return check("en", {
        "The device was registered during a previous OS boot",
        "Device boot_id: %1",
        "Current OS boot_id: %2"});
}
