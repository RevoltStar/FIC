#include "MfaCommands.h"
#include "AdminClient.h"
#include <charconv>
#include <csignal>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

namespace {
using namespace fic::mfa;
using namespace std::chrono;
Json lang = Json::object();
std::string text(const std::string& key) {
    const auto translation = lang.find("[mfa2:" + key + "]");
    return translation != lang.end() && translation->is_string() ? translation->get<std::string>() : key;
}
volatile sig_atomic_t stopped;
void interrupt(int) { stopped = 1; }

class Terminal {
    int fd = -1;
    termios saved{};
    bool rendering = false;

  public:
    Terminal() {
        struct sigaction action{};
        action.sa_handler = interrupt;
        sigemptyset(&action.sa_mask);
        for (auto sig : {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP})
            sigaction(sig, &action, nullptr);
        fd = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
        if (fd < 0) throw Error{"TTY"};
        if (tcgetpgrp(fd) != getpgrp() || tcgetattr(fd, &saved)) {
            close(fd);
            throw Error{"TTY"};
        }
        auto hidden = saved;
        hidden.c_lflag &= ~(ECHO | ECHONL);
        hidden.c_lflag |= ICANON;
        if (tcsetattr(fd, TCSAFLUSH, &hidden)) {
            close(fd);
            throw Error{"TTY"};
        }
    }
    ~Terminal() {
        if (rendering) {
            const auto ignored = write(fd, "\033[0m", 4);
            (void)ignored;
        }
        while (tcsetattr(fd, TCSAFLUSH, &saved) && errno == EINTR) {
        }
        close(fd);
    }
    void show(const std::string& value) {
        size_t pos = 0;
        while (pos < value.size()) {
            auto n = write(fd, value.data() + pos, value.size() - pos);
            if (n <= 0) throw Error{"TTY"};
            pos += n;
        }
    }
    std::string answer(steady_clock::time_point deadline) {
        pollfd input{fd, POLLIN, 0};
        while (!stopped) {
            if (steady_clock::now() >= deadline) throw Error{"Expired"};
            const auto result = poll(&input, 1, 100);
            if (!result) continue;
            if (result < 0) break;
            char line[16];
            const auto n = read(fd, line, sizeof line);
            show("\n");
            if (n <= 1 || line[n - 1] != '\n') break;
            return {line, static_cast<size_t>(n - 1)};
        }
        throw Error{"Cancelled"};
    }
    void render(const Matrix& qr) {
        winsize size{};
        const auto lines = ioctl(fd, TIOCGWINSZ, &size) == 0
            ? terminalQrRows(qr, size.ws_col, size.ws_row) : std::nullopt;
        if (!lines) {
            show(text("narrow") + "\n");
            return;
        }
        rendering = true;
        for (const auto& line : *lines) show(line + "\n");
        rendering = false;
    }
};

void enroll(const std::string& op, Json fields) {
    Terminal tty;
    if (call("status").at("profile").at("provider") == "FIDO") tty.show(text("device") + "\n");
    auto deadline = steady_clock::now() + seconds(60);
    auto begin = call(op, fields);
    Json ticket{{"ticket", begin.at("ticket")}};
    bool finalizing = false;
    try {
        if (begin.at("state") == "Pending") {
            auto otp = provisioningFromBegin(begin);
            const auto& p = begin.at("profile");
            tty.show(text("scan") + "\n" + begin.at("issuer").get<std::string>() + " · " +
                     begin.at("user").get<std::string>() + "\n");
            try {
                tty.render(Matrix(otp.uri));
            } catch (const std::runtime_error&) {
                tty.show(text("QR") + "\n");
            }
            tty.show(text("manual") + ": " + otp.key + "\n" + p.at("provider").get<std::string>() + " " +
                     p.at("algorithm").get<std::string>() + " " + text("digits") + " " +
                     p.at("digits").dump() + " " +
                     (p.contains("period") ? text("period") + " " + p.at("period").dump() : text("counter")) +
                     "\n" + text("answer") + ": ");
            auto confirm = ticket;
            confirm["answer"] = tty.answer(deadline);
            call("confirm", confirm);
        } else {
            tty.show(text("touch") + "\n");
            while (true) {
                if (stopped) throw Error{"Cancelled"};
                if (steady_clock::now() >= deadline) throw Error{"Expired"};
                usleep(150000);
                auto state = call("poll", ticket).at("state");
                if (state == "Working") continue;
                if (finalizing && state == "Confirmed") break;
                if (finalizing || state != "Pending") throw Error{"Protocol"};
                tty.show(text("prove") + "\n");
                finalizing = true;
                call("confirm", ticket);
            }
        }
        std::cout << text("Confirmed") << "\n";
    } catch (const Error& e) {
        if (begin.at("state") == "Pending") std::cerr << text("discard") << "\n";
        if (!finalizing) {
            try {
                call("cancel", ticket);
            } catch (...) {
                if (e.code == "Cancelled") throw;
            }
        } else if (e.code == "Cancelled")
            throw Error{"Finalizing"};
        throw;
    }
}

uint64_t number(const std::string& v) {
    uint64_t n;
    auto end = v.data() + v.size();
    auto r = std::from_chars(v.data(), end, n);
    if (r.ec != std::errc{} || r.ptr != end) throw Error{"InvalidRequest"};
    return n;
}
void print(const Json& row) {
    for (auto k : {"user", "uid", "desired", "lifecycle", "available", "editable", "system", "ssh",
                   "generation", "state", "binding", "revision", "grant", "expires", "remaining"}) {
        if (!row.contains(k)) continue;
        const auto& v = row.at(k);
        std::cout << text(k) << "=";
        if (v.is_string())
            std::cout << (std::string(k) == "user" ? v.get<std::string>() : text(v));
        else
            std::cout << v;
        std::cout << " ";
    }
    if (row.contains("keys"))
        for (auto& k : row.at("keys"))
            std::cout << "KEY=" << k.get<std::string>() << " ";
    if (row.contains("profile")) {
        for (auto item : row.at("profile").items())
            std::cout << text(item.key()) << "=" << item.value() << " ";
        if (row.at("profile").at("provider") == "FIDO") std::cout << text("remote");
    }
    std::cout << "\n";
    if (row.value("kde_fingerprint_restricted",false))
        std::cout << text("KdeFingerprintRestricted") << "\n";
}
void run(std::vector<std::string> a) {
    if (a.empty() || a[0] != "mfa") throw Error{"help"};
    if (a.size() == 1 || a[1] == "help" || a[1] == "--help") {
        std::cout << text("help") << "\n";
        return;
    }
    auto op = a[1];
    if (op == "token" && a.size() >= 4) {
        op += "-" + a[2];
        a.erase(a.begin() + 2);
    } else if (op.find("token-") == 0)
        throw Error{"help"};
    if ((op == "status" || op == "profile") && a.size() == 2) return print(call("status"));
#ifdef FIC_MFA_V2_CLIENT
    if (op == "grace" && a.size() == 3) {
        int minutes = 0;
        const auto end = a[2].data() + a[2].size();
        const auto result = std::from_chars(a[2].data(), end, minutes);
        if (result.ec != std::errc{} || result.ptr != end || minutes < -1 || minutes > 60)
            throw Error{"InvalidRequest"};
        call("unlock-grace-period", {{"minutes", minutes}});
        std::cout << text("done") << "\n";
        return;
    }
#endif
    if (op == "list" && a.size() <= 3) {
        auto list = call(op);
        bool found = false;
        for (auto& row : list.at("entries"))
            if (a.size() == 2 || row.value("user", "") == a[2]) {
                print(row);
                found = true;
            }
        if (!found && a.size() == 3) {
            auto missing = call("resolve", {{"user", a[2]}});
            missing["state"] = "Missing";
            print(missing);
        }
        return;
    }
    if ((op == "enable" || op == "disable") && a.size() == 2) {
        call(op);
        try {
            const auto state = call("status");
            print(state);
            if (op == "enable") {
                if (!confirmedActivation(state)) throw Error{"ActivationUnconfirmed"};
                std::cout << text("ActivationNotice") << "\n";
            }
        } catch (const Error& error) {
            if (op == "enable") throw;
            std::cout << text("done") << "\n";
            std::cerr << text("StatusAfterChange") << " " << text(error.code) << "\n";
        }
        return;
    }
    if (a.size() < 3) throw Error{"help"};
    Json args = Json::object();
    if (op == "profile" || op == "token-issue") {
        for (size_t i = 3; i < a.size(); i += 2) {
            if (i + 1 == a.size() || a[i].find("--") != 0) throw Error{"help"};
            auto k = a[i].substr(2);
            if (args.contains(k) ||
                (op == "token-issue" ? k != "ttl" && k != "uses"
                                     : k != "digits" && k != "algorithm" && k != "period" && k != "window" &&
                                           k != "lookahead" && k != "limit" && k != "interval"))
                throw Error{"help"};
            args[k] = k == "algorithm" ? Json(a[i + 1]) : Json(number(a[i + 1]));
        }
        if (op == "profile") {
            args["provider"] = a[2];
            std::cout << text("changes") << "\n";
            const auto preview = call(op, {{"profile", args},{"preview",true}});
            const auto affected = preview.at("affected").get<std::uint64_t>();
            const auto grants = preview.at("grants").get<std::uint64_t>();
            if (affected || grants) {
                Terminal tty;
                tty.show(text("RetirementConfirm") + "\n" + text("RetirementCount") + " " +
                         std::to_string(affected) + "\n" + text("RetirementGrants") + " " +
                         std::to_string(grants) + " [y/N] ");
                if (tty.answer(steady_clock::now() + minutes(2)) != "y")
                    throw Error{"ProfileCancelled"};
            }
            call(op, {{"profile", args},{"confirmation",preview.at("confirmation")}});
            return print(call("status"));
        }
    } else if (op == "replace" ? a.size() > 4
                               : a.size() != ((op == "token-revoke" || op == "remove-key") ? 4u : 3u))
        throw Error{"help"};
    Json row;
    if (op == "retire-orphan" || op == "replace" || op == "remove-key" || op == "add-key" || op == "revoke") {
        auto list = call("list");
        for (auto& r : list.at("entries"))
            if (r.value("user", "") == a[2] && (r.at("binding") == "Orphan") == (op == "retire-orphan")) {
                if (!row.is_null()) throw Error{"TargetOrOwnership"};
                row = r;
            }
        if (row.is_null() || !row.contains("revision")) throw Error{"Missing"};
    } else if (op == "create" || op == "token-status" || op == "token-issue" || op == "token-revoke")
        row = call("resolve", {{"user", a[2]}});
    else
        throw Error{"help"};
    auto j = target(op, row, a.size() == 4 && op != "token-revoke" ? a[3] : "");
    if (op == "token-issue") {
        Terminal tty;
        j.update(args);
        auto result = call(op, j);
        print(result);
        tty.show(a[2] + " " + text("once") + "\n" + result.at("token").get<std::string>() + "\n");
    } else if (op == "token-status")
        print(call(op, j));
    else if (op == "create" || op == "replace" || op == "add-key")
        enroll(op, j);
    else {
        if (op == "token-revoke") j["grant"] = number(a[3]);
        call(op, j);
        std::cout << text("done") << "\n";
    }
}
} // namespace
int mfaCommands(int argc, char** argv) try {
    const char* locale = getenv("LC_ALL");
    if (!locale || !*locale) locale = getenv("LANG");
    lang = translations(locale && std::string_view(locale).substr(0, 2) == "ru");
    run({argv + 1, argv + argc});
    return 0;
} catch (const Error& e) {
    std::cerr << text(e.code) << " " << e.uid << "\n";
    if (!e.cause.empty()) std::cerr << text(e.cause) << "\n";
    if (e.retired) std::cerr << text("RetiredCount") << " " << e.retired << "\n";
    if (e.code == "RetirementRequired" || e.code == "Unknown" || e.code == "Stale" ||
        e.code == "Disconnected" || e.code == "DurabilityUnknown" || e.code == "Finalizing" ||
        e.code == "Protocol" || e.code == "SavedNotApplied") {
        std::cerr << text("refresh") << "\n";
        try {
            run({"mfa", "status"});
            run({"mfa", "list"});
        } catch (...) {
        }
    }
    return e.code == "help" || e.code == "InvalidRequest" ? 2 : 1;
} catch (...) {
    std::cerr << text("Protocol") << "\n";
    return 1;
}
