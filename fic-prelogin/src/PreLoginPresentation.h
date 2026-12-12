#pragma once
#include "PreLoginTexts.h"
#include "PreLoginController.h"

namespace fic::prelogin {
PreLoginTexts loadPreLoginTexts();
std::string consoleText(const PreLoginController& controller, const PreLoginTexts& texts);
}
