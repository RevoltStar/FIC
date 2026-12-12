#include "PreLoginTexts.h"
#include <nlohmann/json.hpp>
#include <string_view>

namespace fic::prelogin {
namespace {
// This list is also the allowlist. Never forward unrelated FIC entries.
constexpr struct { const char* key; const char* fallback; } entries[] = {
    {"[prelogin:state][WAITING_FOR_DAEMON]", "Ожидание демона FIC"},
    {"[prelogin:state][DAEMON_STARTING]", "Демон FIC запускается"},
    {"[prelogin:state][STARTUP_APPLYING]", "Первичное применение политик"},
    {"[prelogin:state][STARTUP_SUCCEEDED]", "Первичное применение завершено успешно"},
    {"[prelogin:state][DAEMON_SERVICE_FAILED]", "Отказ службы fic.service подтверждён systemd"},
    {"[prelogin:state][STARTUP_FAILED]", "Ошибка первичного применения политик"},
    {"[prelogin:state][DAEMON_DEGRADED]", "Защита не подтверждена (DEGRADED)"},
    {"[prelogin:state][DAEMON_UNAVAILABLE]", "Не удалось получить состояние демона FIC"},
    {"[prelogin:state][HANDOFF]", "Передача управления системному DM"},
    {"[prelogin:state][POWER_ACTION]", "Завершение работы"},
    {"[prelogin:confirmation][reboot_title]", "Перезагрузка компьютера"},
    {"[prelogin:confirmation][poweroff_title]", "Выключение компьютера"},
    {"[prelogin:confirmation][reboot_question]", "Вы действительно хотите перезагрузить компьютер?"},
    {"[prelogin:confirmation][poweroff_question]", "Вы действительно хотите выключить компьютер?"},
    {"[prelogin:confirmation][cancel]", "Отмена"},
    {"[prelogin:ui][reboot]", "Перезагрузить"},
    {"[prelogin:ui][poweroff]", "Выключить"},
    {"[prelogin:ui][title]", "Инициализация системы безопасности"},
    {"[prelogin:ui][subtitle]", "Пожалуйста, подождите. Выполняется запуск и применение политик FIC."},
    {"[prelogin:ui][handoff]", "Перейти к системному DM"},
    {"[prelogin:ui][note]", "Переход не даёт доступ. Вход проверяет PAM. Восстановление: Ctrl+Alt+F1."},
    {"[prelogin:banner][service_failed]", "systemd подтвердил отказ fic.service. Результат первичного применения политик не подтверждён. Консоль восстановления: Ctrl+Alt+F1."},
    {"[prelogin:banner][startup_failed]", "Обнаружена ошибка первичного применения политик. Подробности — в диагностике ниже."},
    {"[prelogin:banner][degraded]", "Состояние защиты не подтверждено. Рекомендуется проверить состояние системы (консоль восстановления: Ctrl+Alt+F1)."},
    {"[prelogin:banner][unavailable]", "Не удалось получить текущее состояние демона FIC. Успешность запуска и применения политик не подтверждена. Консоль восстановления: Ctrl+Alt+F1."},
    {"[prelogin:banner][power]", "Выполняется завершение работы…"},
    {"[prelogin:ui][mode]", "Режим: %1    Критичность инцидента: %2"},
    {"[prelogin:step][daemon_description]", "Установка связи с демоном FIC…"},
    {"[prelogin:step][policies_description]", "Проверка и применение настроек безопасности…"},
    {"[prelogin:step][handoff_description]", "Передача управления системному DM…"},
    {"[prelogin:step][daemon_title]", "Запуск демона FIC"},
    {"[prelogin:step][policies_title]", "Первичное применение политик"},
    {"[prelogin:step][handoff_title]", "Передача управления системному DM"},
    {"[prelogin:status][unknown_mode]", "не подтверждён"},
    {"[prelogin:status][unknown_severity]", "не подтверждена"},
    {"[prelogin:status][mode_unconfirmed]", "%1 (не подтверждён)"},
    {"[prelogin:status][severity_unconfirmed]", "%1 (не подтверждена)"},
    {"[prelogin:status][unknown]", "Результат первого применения не подтверждён"},
    {"[prelogin:status][success]", "Первое применение: успешно"},
    {"[prelogin:status][failure]", "Первое применение: ошибка"},
    {"[prelogin:status][applying]", "Первое применение: выполняется"},
    {"[prelogin:status][pending]", "Первое применение: ещё не началось"},
    {"[prelogin:status][countdown]", "Переход к системному DM через %1 с…"},
    {"[prelogin:console][handoff]", "Перейти к системному DM: Enter или handoff"},
    {"[prelogin:console][power]", "Перезагрузить: reboot; выключить: poweroff"},
};

constexpr size_t maxBundle = 32768;

bool usable(const std::string& value, std::string_view fallback) {
    if (value.size() > 512 || value.find_first_not_of(' ') == std::string::npos ||
        value.find("[prelogin:") != std::string::npos ||
        value.find_first_of("\x7f") != std::string::npos) return false;
    for (unsigned char c : value) if (c < 32) return false;
    for (const auto marker : {"%1", "%2"}) {
        if ((value.find(marker) == std::string::npos) !=
            (fallback.find(marker) == std::string_view::npos)) return false;
    }
    try {
        return nlohmann::json(value).dump().size() <= 512; // Also validates UTF-8.
    } catch (const nlohmann::json::exception&) {
        return false;
    }
}
}

PreLoginTexts::PreLoginTexts(const Dictionary& dictionary) {
    for (const auto& entry : entries) {
        const auto it = dictionary.find(entry.key);
        texts_.emplace(entry.key, it != dictionary.end() && usable(it->second, entry.fallback)
                                   ? it->second : entry.fallback);
    }
}

const std::string& PreLoginTexts::get(const std::string& key) const {
    return texts_.at(key);
}

const std::string& PreLoginTexts::state(const std::string& token) const {
    static const std::string unknown;
    const auto it = texts_.find("[prelogin:state][" + token + "]");
    return it == texts_.end() ? unknown : it->second;
}

std::string PreLoginTexts::format(const std::string& key, const std::string& argument) const {
    auto result = get(key);
    result.replace(result.find("%1"), 2, argument);
    return result;
}

std::string PreLoginTexts::frontendEnvironment() const {
    nlohmann::json bundle = nlohmann::json::object();
    for (const auto& [key, value] : texts_) {
        if (key.find("[prelogin:status]") != 0 && key.find("[prelogin:console]") != 0)
            bundle[key] = value;
    }
    const auto payload = bundle.dump();
    return std::string(environmentName) + "=" + (payload.size() <= maxBundle ? payload : "");
}

PreLoginTexts PreLoginTexts::fromEnvironment(const char* value) {
    if (!value || std::string_view(value).size() > maxBundle) return PreLoginTexts();
    const auto bundle = nlohmann::json::parse(value, nullptr, false);
    Dictionary dictionary;
    if (bundle.is_object()) {
        for (const auto& item : bundle.items())
            if (item.value().is_string()) dictionary.emplace(item.key(), item.value().get<std::string>());
    }
    return PreLoginTexts(dictionary);
}
}
