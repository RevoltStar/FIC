#include "AdminClient.h"
#include "features/policies/widgets/PolicyEditorWidget.h"
#include <QtWidgets>
#include <QTest>
#include <iostream>

using namespace fic::mfa;
using namespace std::chrono_literals;
namespace {
void require(bool b, int line) {
    if (!b) {
        std::cerr << "client check failed at line " << line << "\n";
        std::exit(1);
    }
}
#define CHECK(x) require(bool(x), __LINE__)
template <class F> void reject(F f) {
    try {
        f();
    } catch (const Error&) {
        return;
    }
    CHECK(false);
}
void contracts() {
    Json state{{"desired","ENABLE"},{"lifecycle","Applied"},{"system",true},{"ssh",false},
               {"available",true},{"generation",1u}};
    CHECK(confirmedActivation(state));
    for (auto key : {"ActivationNotice", "ActivationUnconfirmed"})
        for (bool ru : {false,true}) CHECK(translations(ru).contains(std::string("[mfa2:") + key + "]"));
    CHECK(translations(true).at("[mfa2:ActivationNotice]").get<std::string>().find(
              "начатые до применения MFA попытки аутентификации") != std::string::npos);
    CHECK(translations(false).at("[mfa2:ActivationNotice]").get<std::string>().find(
              "authentication attempts started before MFA was applied") != std::string::npos);
    for (auto name : {"Partial","Released","RecoveryRequired","Unavailable","Releasing"}) {
        state["lifecycle"] = name;
        CHECK(!confirmedActivation(state));
    }
    state["lifecycle"] = "Applied";
    for (auto key : {"system", "available"}) {
        state[key] = false;
        CHECK(!confirmedActivation(state));
        state[key] = true;
    }
    state["generation"] = 0u;
    CHECK(!confirmedActivation(state));
    const auto expectError = [](const char* expected, Json reply) {
        try {
            parse("enable", Json::object(), std::move(reply));
        } catch (const Error& error) {
            CHECK(error.code == expected);
            return;
        }
        CHECK(false);
    };
    expectError("IncompatibleBackend",
                {{"api_version", 1}, {"ok", false}, {"message", "unknown command: mfa_v2"}});
    expectError("SavedNotApplied",
                {{"api_version", 1}, {"ok", false}, {"message", "apply failed"},
                 {"saved", true}, {"applied", false}});
    for (const std::string cause : {"MfaPasswd", "MfaShadow", "MfaSshSessions",
                                    "Partial", "Journal", "UnknownSecret"}) {
        const Json diagnostic{{"message", "[mfa2:" + cause + "] untrusted suffix"}};
        const Json result{{"module", "IDENTITY_ACCESS"}, {"policy", "mfa_required"},
                          {"diagnostics", Json::array({diagnostic})}};
        try {
            parse("enable", Json::object(), {{"api_version", 1}, {"ok", false}, {"message", "failed"},
                  {"saved", true}, {"applied", false}, {"results", Json::array({result})}});
            CHECK(false);
        } catch (const Error& e) {
            CHECK(e.code == "SavedNotApplied" && e.uid.empty());
            CHECK(e.cause == (cause == "UnknownSecret" ? "" : cause));
            if (!e.cause.empty())
                for (bool ru : {false, true}) CHECK(translations(ru).contains("[mfa2:" + cause + "]"));
        }
    }
    for (const std::string suffix : {"", " untrusted"}) {
        try {
            parse("disable", Json::object(), {{"api_version", 1}, {"ok", false},
                  {"message", "failed to disable mfa_required: MfaSshSessions" + suffix},
                  {"saved", true}, {"applied", false}});
            CHECK(false);
        } catch (const Error& e) {
            CHECK(e.code == "SavedNotApplied" && e.cause == (suffix.empty() ? "MfaSshSessions" : ""));
        }
    }
    expectError("DurabilityUnknown",
                {{"api_version", 1}, {"ok", false}, {"message", "DurabilityUnknown"},
                 {"saved", true}, {"applied", false}});
    Json j = {{"api_version", 1},
              {"ok", true},
              {"message", ""},
              {"ticket", std::string(64, 'a')},
              {"user", "test user $% Ж"},
              {"uid", 1001u},
              {"issuer", "Demo %"},
              {"seed_hex", "3132333435363738393031323334353637383930"},
              {"profile",
               {{"provider", "HOTP"},
                {"digits", 6u},
                {"algorithm", "SHA1"},
                {"lookahead", 3u},
                {"interval", 60u},
                {"limit", 3u},
                {"disallow_reuse", true}}},
              {"counter", 0u}};
    CHECK(provisioningFromBegin(j).uri ==
          "otpauth://hotp/Demo%20%25:test%20user%20%24%25%20%D0%96?"
          "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Demo%20%25&algorithm=SHA1&digits=6&counter=0");
    auto& p = j.at("profile");
    auto bad = [&](Json k) { reject([&] { provisioningFromBegin(k); }); };
    j["counter"] = 1u;
    bad(j);
    j.erase("counter");
    p.erase("lookahead");
    p.update({{"provider", "TOTP"}, {"period", 30u}, {"window", 1u}});
    j["user"] = std::string(128, 'z');
    for (auto alg : {"SHA1", "SHA256", "SHA512"})
        for (auto digits : {6u, 8u})
            for (auto period : {30u, 60u}) {
                p.update({{"algorithm", alg}, {"digits", digits}, {"period", period}});
                j["seed_hex"] = std::string(p["algorithm"] == "SHA1"     ? 40
                                            : p["algorithm"] == "SHA256" ? 64
                                                                         : 128,
                                            '0');
                auto data = provisioningFromBegin(j);
                CHECK(data.key.find_first_not_of('A') == std::string::npos);
                CHECK(data.key.size() == (j["seed_hex"].get<std::string>().size() * 4 + 4) / 5);
                Matrix qr(data.uri);
                CHECK(qr.width > 28);
                for (int i = 0; i < qr.width; ++i)
                    for (int n = 0; n < 4; ++n)
                        CHECK(!qr.dark(i, n) && !qr.dark(qr.width - 1 - n, i));
            }
    j["user"] = "bad:label";
    bad(j);
    j["user"] = "alice";
    j["seed_hex"] = "0";
    bad(j);
    j["seed_hex"] = std::string(128, 'x');
    bad(j);
    p["period"] = 45u;
    bad(j);
    try {
        Matrix huge(std::string(4000, 'x'));
        CHECK(false);
    } catch (const std::runtime_error&) {
    }
    const Matrix matrix(Provisioning(std::string(20, 'x'), "Demo", "alice",
                                     OtpAlgorithm::Sha1, 6, 30).uri);
    const auto columns = static_cast<unsigned>(matrix.width);
    const auto lines = terminalQrRows(matrix, columns + 1, 100, 512);
    CHECK(lines && lines->size() == (columns + 1) / 2);
    for (const auto& line : *lines) CHECK(line.substr(line.size() - 4) == "\033[0m");
    CHECK(!terminalQrRows(matrix, columns, 100));
    CHECK(!terminalQrRows(matrix, columns + 1, 5));
    CHECK(!terminalQrRows(matrix, columns + 1, 100, 16));
    Json ok = {{"api_version", 1}, {"ok", true}, {"message", ""}};
    reject([&] { parse("status", {}, ok); });
    reject([&] { parse("poll", {}, ok); });
    ok["state"] = "Bogus";
    reject([&] { parse("poll", {}, ok); });
    ok["entries"] = Json::array({{{"user", "alice"},
                                  {"uid", 1001u},
                                  {"binding", "Local"},
                                  {"state", "Empty"},
                                  {"instance", std::string(32, '0')},
                                  {"revision", 0u}}});
    reject([&] { parse("list", {}, ok); });
    ok["api_version"] = 2;
    reject([&] { parse("enable", {}, ok); });
    ok["api_version"] = 1;
    ok["ok"] = "true";
    reject([&] { parse("enable", {}, ok); });
    ok["ok"] = false;
    ok["message"] = "sensitive";
    try {
        parse("enable", {}, ok);
        CHECK(false);
    } catch (Error& e) {
        CHECK(e.code == "Unknown");
    }
    auto ru = translations(true), en = translations(false);
    CHECK(ru.size() > 90 && ru.size() == en.size());
    for (auto& k : ru.items())
        CHECK(en.contains(k.key()));
}

void waitAt(int line, std::function<bool()> done) { require(QTest::qWaitFor(done, 15000), line); }
#define wait(f) waitAt(__LINE__, f)
template <class T> T* find(QWidget* w, QString k = {}) {
    auto x = w->findChild<T*>(k.isEmpty() ? QString() : k);
    CHECK(x);
    return x;
}
void gui(QString mode, QString dir) {
    PolicyEditorWidget w("IDENTITY_ACCESS", {});
    w.show();
    int ticks = 0;
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &w, [&] {
        ++ticks;
        if (auto box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget()))
            box->button(QMessageBox::Yes)->click();
        else if (auto d = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
            if (auto issue = d->findChild<QPushButton*>("token-issue")) {
                if (!dir.isEmpty()) d->grab().save(dir + "/issue.png");
                issue->click();
            } else if (auto close = d->findChild<QPushButton*>("close")) {
                CHECK(find<QLabel>(d, "token")->text().size() == 32);
                CHECK(QApplication::clipboard()->text().isEmpty());
                close->click();
            }
        }
    });
    timer.start(20);
    auto b = [&](QString k) { return find<QPushButton>(&w, k); };
    auto ready = [&] { return b("reload")->isEnabled(); };
    auto click = [&](QString k) {
        wait([&] { return b(k)->isEnabled(); });
        b(k)->click();
    };
    auto shot = [&](QString id, QWidget* widget = nullptr) {
        if (dir.isEmpty()) return;
        QTest::qWait(100);
        auto root = widget ? widget : &w;
        for (auto item : root->findChildren<QPushButton*>())
            if (item->isVisible()) CHECK(item->width() >= item->sizeHint().width());
        CHECK(root->grab().save(dir + "/" + id + ".png"));
    };
    wait(ready);
    auto tabs = find<QTabWidget>(&w);
    auto table = find<QTableWidget>(&w);
    auto provider = find<QComboBox>(&w, "provider");
    if (mode == "profiles") {
        CHECK(provider->isEnabled());
        for (auto k : {"TOTP", "HOTP", "FIDO"}) {
            provider->setCurrentText(k);
            CHECK(find<QSpinBox>(&w, "lookahead")->isVisible() == (QString(k) == "HOTP"));
            CHECK(find<QComboBox>(&w, "period")->isVisible() == (QString(k) == "TOTP"));
            CHECK(find<QComboBox>(&w, "digits")->isVisible() == (QString(k) != "FIDO"));
            shot(k);
        }
        w.resize(620, 460);
        shot("compact");
        return;
    }
    if (mode == "partial") {
        CHECK(!provider->isEnabled() && b("disable")->isEnabled());
        shot(mode);
        return;
    }
    if (mode == "set") {
        provider->setCurrentText("HOTP");
        click("profile");
        wait(ready);
        CHECK(provider->currentText() == "HOTP");
        return;
    }
    tabs->setCurrentIndex(1);
    shot("table");
    auto lookup = [&](QString user) {
        find<QLineEdit>(&w, "user")->setText(user);
        click("resolve");
        wait(ready);
    };
    if (mode == "issue") {
        CHECK(!provider->isEnabled());
        lookup("bob");
        click("token-issue");
        wait(ready);
        lookup("bob");
        CHECK(!b("token-issue")->isEnabled());
        click("token-status");
        wait(ready);
        lookup("bob");
        click("token-revoke");
        wait(ready);
        return;
    }
    if (mode == "table") {
        CHECK(table->rowCount() == 100);
        return;
    }
    if (mode == "stale") {
        lookup("alice");
        click("revoke");
        wait(ready);
        CHECK(find<QLabel>(&w, "message")->text().contains("Stale"));
        return;
    }
    lookup(mode == "demo" ? qEnvironmentVariable("DEMO_ACCOUNT") : "alice");
    auto registration = [&](QString op) {
        int before = ticks;
        click(op);
        wait([&] { return w.findChild<QPushButton*>("confirm") != nullptr; });
        auto dialog = find<QPushButton>(&w, "confirm")->window();
        if (auto answer = dialog->findChild<QLineEdit*>("answer")) {
            if (!dir.isEmpty()) {
                auto demo = find<QLabel>(dialog, "manual")->text().section('\n', -1).remove(' ');
                CHECK(!demo.isEmpty() && demo == QString(demo.size(), 'A'));
                shot("otp", dialog);
            }
            if (mode == "cancel" || mode == "demo") {
                find<QPushButton>(dialog, "cancel")->click();
                wait(ready);
                return;
            }
            // Private pipes to the test authenticator. Never print the key to test output.
            auto key = find<QLabel>(dialog, "manual")->text().section('\n', -1).remove(' ').toLatin1();
            QFile out;
            CHECK(out.open(qEnvironmentVariableIntValue("TEST_WRITE"), QIODevice::WriteOnly));
            out.write(key + "\n");
            out.flush();
            QFile in;
            CHECK(in.open(qEnvironmentVariableIntValue("TEST_READ"), QIODevice::ReadOnly));
            answer->setText(QString::fromLatin1(in.readLine().trimmed()));
        } else {
            shot("touch", dialog);
            if (mode == "finalizing" || mode == "lost") {
                wait([&] { return find<QPushButton>(dialog, "confirm")->isEnabled(); });
                CHECK(ticks >= before + 5);
                find<QPushButton>(dialog, "confirm")->click();
                if (mode == "finalizing") {
                    QTest::qWait(50);
                    find<QPushButton>(dialog, "cancel")->click();
                }
                wait([&] { return !w.findChild<QPushButton*>("confirm") && ready(); });
                CHECK(find<QLabel>(&w, "message")
                          ->text()
                          .contains(mode == "lost" ? "Connection lost" : "Finalizing"));
                return;
            }
        }
        wait([&] { return find<QPushButton>(dialog, "confirm")->isEnabled(); });
        find<QPushButton>(dialog, "confirm")->click();
        wait([&] { return !w.findChild<QPushButton*>("confirm") && ready(); });
        CHECK(ticks > before);
        CHECK(table->rowCount() > 0);
        CHECK(table->item(0, 2)->text() == "Registration confirmed");
    };
    registration("create");
    if (mode == "fido") {
        lookup("alice");
        registration("add-key");
        lookup("alice");
        CHECK(!b("add-key")->isEnabled());
        shot("two");
        registration("replace");
        lookup("alice");
        click("remove-key");
        wait(ready);
        lookup("alice");
        CHECK(!b("remove-key")->isEnabled() && b("add-key")->isEnabled());
        click("revoke");
        wait(ready);
    }
}
} // namespace
int main(int argc, char** argv) {
    QApplication app(argc, argv);
    if (argc == 1)
        contracts();
    else
        gui(argv[1], argc > 2 ? argv[2] : "");
}
