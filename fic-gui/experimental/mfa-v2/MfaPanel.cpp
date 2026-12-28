#include "MfaPanel.h"
#include "AdminClient.h"
#include "shared/i18n/QLocalizationManager.h"
#include <QtWidgets>
#include <QtConcurrentRun>

namespace {
using namespace fic::mfa;
using String = std::string;
QString q(const String& s) { return QString::fromStdString(s); }
QString trKey(const String& k) { return QLocalizationManager::getLang("[mfa2:" + q(k) + "]"); }
QString value(const Json& j, const String& k) {
    if (!j.contains(k)) return "—";
    const auto& v = j.at(k);
    if (v.is_boolean()) return trKey(v == true ? "yes" : "no");
    if (k == "expires") return QDateTime::fromSecsSinceEpoch(v.get<qint64>()).toString(Qt::ISODate);
    if (!v.is_string()) return q(v.dump());
    if (k == "user" || k == "provider" || k == "algorithm") return q(v);
    return trKey(v);
}
QString describe(const Json& j, std::initializer_list<const char*> keys) {
    QStringList list;
    for (auto k : keys)
        if (j.contains(k)) list << trKey(k) + "  " + value(j, k);
    return list.join("   ·   ");
}
QLabel* label(const QString& s = {}) {
    auto l = new QLabel(s);
    l->setWordWrap(true);
    l->setTextFormat(Qt::PlainText);
    l->setTextInteractionFlags(Qt::NoTextInteraction);
    return l;
}
QPushButton* button(const String& k) {
    auto b = new QPushButton(trKey(k));
    b->setObjectName(q(k));
    b->setMinimumWidth(b->sizeHint().width());
    return b;
}
struct Reply {
    Json data;
    Error error;
};
using Callback = std::function<void(Reply)>;
// One bounded IPC exchange per worker. No QObject or widget crosses threads.
void send(QObject* owner, String op, Json args, Callback done) {
    auto watcher = new QFutureWatcher<Reply>(owner);
    QObject::connect(watcher, &QFutureWatcher<Reply>::finished, owner, [watcher, done] {
        watcher->deleteLater();
        done(watcher->result());
    });
    watcher->setFuture(QtConcurrent::run([op, args] {
        try {
            return Reply{call(op, args), {}};
        } catch (Error& e) {
            return Reply{{}, e};
        } catch (...) {
            return Reply{{}, {"Protocol"}};
        }
    }));
}
QPixmap picture(const Matrix& m, qreal ratio) {
    const int scale = std::max(2, int(300 * ratio / m.width));
    QPixmap image(m.width * scale, m.width * scale);
    image.fill(Qt::white);
    QPainter painter(&image);
    for (int y = 0; y < m.width; ++y)
        for (int x = 0; x < m.width; ++x)
            if (m.dark(x, y)) painter.fillRect(x * scale, y * scale, scale, scale, Qt::black);
    painter.end();
    image.setDevicePixelRatio(ratio);
    return image;
}
class Profile : public QWidget {
    QFormLayout* form = new QFormLayout(this);
    QComboBox* provider = new QComboBox;
    std::map<String, QComboBox*> choices;
    std::map<String, QSpinBox*> ranges;

  public:
    Profile() {
        auto choice = [&](String k, QStringList values, QComboBox* c) {
            c->setObjectName(q(k));
            c->addItems(values);
            choices[k] = c;
            form->addRow(trKey(k), c);
        };
        auto range = [&](String k, int min, int max, int val) {
            auto s = new QSpinBox;
            s->setObjectName(q(k));
            s->setRange(min, max);
            s->setValue(val);
            ranges[k] = s;
            form->addRow(trKey(k), s);
        };
        choice("provider", {"TOTP", "HOTP", "FIDO"}, provider);
        choice("digits", {"6", "8"}, new QComboBox);
        choice("algorithm", {"SHA1", "SHA256", "SHA512"}, new QComboBox);
        choice("period", {"30", "60"}, new QComboBox);
        range("window", 0, 1, 1);
        range("lookahead", 0, 10, 3);
        range("limit", 1, 10, 3);
        range("interval", 30, 300, 60);
        form->addRow(label(trKey("disallow_reuse")));
        auto change = [this](QString p) {
            for (int i = 1; i < form->rowCount(); ++i)
                form->setRowVisible(i, p != "FIDO");
            form->setRowVisible(choices.at("period"), p == "TOTP");
            form->setRowVisible(ranges.at("window"), p == "TOTP");
            form->setRowVisible(ranges.at("lookahead"), p == "HOTP");
            choices.at("algorithm")->setEnabled(p == "TOTP");
            if (p == "HOTP") choices.at("algorithm")->setCurrentIndex(0);
        };
        connect(provider, &QComboBox::currentTextChanged, this, change);
        change("TOTP");
    }
    void load(const Json& p) {
        provider->setCurrentText(value(p, "provider"));
        for (auto& [k, c] : choices)
            if (p.contains(k)) c->setCurrentText(value(p, k));
        for (auto& [k, s] : ranges)
            if (p.contains(k)) s->setValue(p.at(k).get<int>());
    }
    Json read() {
        auto name = provider->currentText().toStdString();
        Json p{{"provider", name}};
        if (name == "FIDO") return p;
        p["digits"] = choices.at("digits")->currentText().toUInt();
        p["algorithm"] = choices.at("algorithm")->currentText().toStdString();
        p["disallow_reuse"] = true;
        if (name == "TOTP") p["period"] = choices.at("period")->currentText().toUInt();
        for (auto& [k, s] : ranges)
            if (!s->isHidden()) p[k] = s->value();
        return p;
    }
};

class Panel : public QWidget {
    QLabel *summary = label(), *message = label();
    Profile* profile = new Profile;
    QTableWidget* table = new QTableWidget;
    QComboBox* key = new QComboBox;
    QLineEdit* name = new QLineEdit;
    std::map<String, QPushButton*> buttons;
    Json state = Json::object(), rows = Json::array(), selected = Json::object();
    const std::vector<String> columns{"user", "uid",     "state",     "binding", "provider",
                                      "keys", "expires", "remaining", "grant"};
    bool busy = false;
    QPointer<QDialog> pending;
    Json ticket;
    bool finalizing = false;
    int serial = 0;
    void actions() {
        for (auto& [k, b] : buttons) {
            bool enabled = allowed(k, state, selected);
            if (k == "profile") enabled = state.value("editable", false);
            if (k == "disable" || k == "reload") enabled = true;
            if (k == "enable") {
                enabled = state.value("editable", false) || state.value("lifecycle", "") == "Partial";
#ifdef FIC_MFA_V2_CLIENT
                const auto lifecycle = state.value("lifecycle", "");
                const bool requested = state.value("desired", "") == "ENABLE";
                enabled = enabled || (requested && state.value("available", false) &&
                                      (lifecycle == "Released" || lifecycle == "Applied"));
                b->setText(trKey(requested ? "reapply" : "enable"));
#endif
            }
            if (k == "resolve") enabled = state.value("available", false);
            if (pending && k != "disable" && k != "reload" && k != "token-status") enabled = false;
            b->setEnabled(!busy && enabled);
            b->setToolTip(enabled ? QString{} : trKey("blocked"));
        }
        profile->setEnabled(buttons.at("profile")->isEnabled());
        key->setEnabled(!busy && key->count() > 0);
        name->setEnabled(!busy && !pending);
        table->setEnabled(!busy);
    }
    void select(Json row) {
        selected = std::move(row);
        name->setText(selected.contains("user") ? value(selected, "user") : QString{});
        key->clear();
        if (selected.contains("keys"))
            for (auto& k : selected.at("keys"))
                key->addItem(q(k));
        actions();
    }
    void populate() {
        QSignalBlocker block(table);
        table->clearSelection();
        table->setRowCount(0);
        selected = Json::object();
        key->clear();
        for (auto& row : rows) {
            int i = table->rowCount();
            table->insertRow(i);
            for (size_t col = 0; col < columns.size(); ++col) {
                auto k = columns[col];
                QString v = k == "keys"       ? QString::number(row.contains(k) ? row.at(k).size() : 0)
                            : k == "provider" ? value(state.at("profile"), k)
                                              : value(row, k);
                table->setItem(i, col, new QTableWidgetItem(v));
            }
        }
        table->resizeColumnsToContents();
        busy = false;
        actions();
    }
    void report(const Error& e) {
        message->setText(trKey(e.code) + " " + q(e.uid) +
                         (e.cause.empty() ? QString{} : trKey(e.cause) + " ") +
                         (e.retired ? trKey("RetiredCount") + " " + QString::number(e.retired) + " " :
                                      QString{}) + trKey("refresh"));
    }
    void refresh(bool afterEnable = false) {
        busy = true;
        state = Json::object();
        rows = Json::array();
        summary->setText(trKey("Unavailable"));
        actions();
        send(this, "status", {}, [this, afterEnable](Reply r) {
            if (!r.error.code.empty()) {
                report(r.error);
                populate();
                return;
            }
            state = r.data;
            if (afterEnable)
                message->setText(trKey(confirmedActivation(state) ? "ActivationNotice" : "ActivationUnconfirmed"));
            auto p = state.at("profile");
            const auto notice = state.value("kde_fingerprint_restricted",false)
                ? "\n" + trKey("KdeFingerprintRestricted") : QString{};
            summary->setText(describe(state, {"desired", "lifecycle", "system", "ssh", "generation",
                                              "available", "editable"}) +
                             "\n" +
                             describe(p, {"provider", "algorithm", "digits", "period", "window", "lookahead",
                                          "limit", "interval"}) + notice);
            profile->load(p);
            send(this, "list", {}, [this](Reply list) {
                if (!list.error.code.empty())
                    report(list.error);
                else
                    rows = list.data.at("entries");
                populate();
            });
        });
    }
    void finish(QString result) {
        message->setText(result);
        if (!busy) refresh();
    }
    void endTicket() {
        ++serial;
        ticket = nullptr;
        if (pending) pending->accept();
        pending = nullptr;
    }
    void exchange(String op, Json args) {
        int id = serial;
        send(this, op, args, [this, id](Reply r) {
            if (serial != id) return;
            if (!r.error.code.empty()) {
                bool otp = pending && pending->findChild<QLineEdit*>("answer");
                endTicket();
                finish(trKey(r.error.code) + " " + trKey("refresh") +
                       (otp ? " " + trKey("discard") : QString{}));
                return;
            }
            auto phase = r.data.at("state");
            if (phase == "Working") {
                QTimer::singleShot(200, this, [this, id] {
                    if (id == serial) exchange("poll", ticket);
                });
            } else if (phase == "Pending" && !finalizing) {
                pending->findChild<QLabel*>("step")->setText(trKey("prove"));
                pending->findChild<QPushButton*>("confirm")->setEnabled(true);
            } else {
                endTicket();
                finish(trKey(finalizing && phase == "Confirmed" ? "Confirmed" : "Protocol"));
            }
        });
    }
    void enrollment(const Json& j, const QString& user) {
        ticket = {{"ticket", j.at("ticket")}};
        finalizing = false;
        auto d = new QDialog(this);
        pending = d;
        d->setAttribute(Qt::WA_DeleteOnClose);
        d->setWindowTitle("MFA · " + user);
        auto layout = new QVBoxLayout(d);
        bool otp = j.at("state") == "Pending";
        auto step = label(trKey(otp ? "scan" : "touch"));
        step->setObjectName("step");
        layout->addWidget(step);
        auto confirm = button("confirm");
        QLineEdit* answer = nullptr;
        if (otp) {
            auto data = provisioningFromBegin(j);
            auto qr = new QLabel;
            qr->setObjectName("qr");
            try {
                qr->setPixmap(picture(Matrix(data.uri), devicePixelRatioF()));
            } catch (const std::runtime_error&) {
                qr->setText(trKey("QR"));
            }
            layout->addWidget(qr, 0, Qt::AlignCenter);
            auto manual = label(q(j.at("issuer")) + " · " + user + "\n" + trKey("manual") + "\n" +
                                q(data.key).replace(QRegularExpression("(.{8})"), "\\1 "));
            manual->setObjectName("manual");
            layout->addWidget(manual);
            layout->addWidget(label(describe(j.at("profile"), {"provider", "algorithm", "digits", "period"}) +
                                    (j.contains("counter") ? " " + trKey("counter") : QString{})));
            answer = new QLineEdit;
            answer->setObjectName("answer");
            answer->setEchoMode(QLineEdit::Password);
            answer->setMaxLength(j.at("profile").at("digits").get<int>());
            answer->setPlaceholderText(trKey("code"));
            layout->addWidget(answer);
            confirm->setEnabled(false);
            connect(answer, &QLineEdit::textChanged, d, [answer, confirm] {
                confirm->setEnabled(answer->text().size() == answer->maxLength() &&
                                    !answer->text().contains(QRegularExpression("[^0-9]")));
            });
        } else {
            confirm->setEnabled(false);
            exchange("poll", ticket);
        }
        layout->addWidget(confirm);
        auto cancel = button("cancel");
        layout->addWidget(cancel);
        connect(cancel, &QPushButton::clicked, d, &QDialog::reject);
        connect(confirm, &QPushButton::clicked, d, [this, confirm, answer, step] {
            confirm->setEnabled(false);
            finalizing = true;
            auto args = ticket;
            if (answer) {
                args["answer"] = answer->text().toStdString();
                answer->clear();
                pending->findChild<QLabel*>("manual")->clear();
                pending->findChild<QLabel*>("qr")->clear();
                answer->setEnabled(false);
            }
            step->setText(trKey("Finalizing"));
            exchange("confirm", args);
        });
        connect(d, &QDialog::rejected, this, [this, otp, d] {
            const bool expired = d->property("expired").toBool();
            ++serial;
            pending = nullptr;
            busy = true;
            actions();
            send(this, "cancel", ticket, [this, otp, expired](Reply r) {
                busy = false;
                finish((expired                ? trKey("Expired") + " " + trKey("refresh")
                        : r.error.code.empty() ? trKey("Cancelled")
                                               : trKey(r.error.code) + " " + trKey("refresh")) +
                       (otp && r.error.code.empty() ? " " + trKey("discard") : QString{}));
            });
            ticket = nullptr;
        });
        QTimer::singleShot(60000, d, [this, d] {
            if (pending == d) {
                d->setProperty("expired", true);
                d->reject();
            }
        });
        if (otp) {
            auto watch = new QTimer(d);
            watch->setSingleShot(true);
            connect(watch, &QTimer::timeout, d, [this, watch, d, accepted = j.at("profile")] {
                if (pending != d || finalizing) return;
                send(d, "status", {}, [this, watch, d, accepted](Reply r) {
                    if (pending != d || finalizing) return;
                    if (!r.error.code.empty() || !r.data.value("available", false) ||
                        r.data.at("profile") != accepted)
                        d->reject();
                    else
                        watch->start(2000);
                });
            });
            watch->start(2000);
        }
        d->resize(450, d->sizeHint().height());
        d->show();
        actions();
    }
    bool issue(Json& j) {
        QDialog dialog(this);
        dialog.setWindowTitle(trKey("token-issue"));
        QFormLayout form(&dialog);
        QSpinBox ttl, uses;
        ttl.setRange(300, 86400);
        ttl.setValue(3600);
        uses.setRange(1, 5);
        uses.setValue(3);
        form.addRow(label(value(selected, "user") + " · " + trKey("once")));
        form.addRow(trKey("ttl"), &ttl);
        form.addRow(trKey("uses"), &uses);
        auto ok = button("token-issue");
        form.addRow(ok);
        connect(ok, &QPushButton::clicked, &dialog, &QDialog::accept);
        if (dialog.exec() != QDialog::Accepted) return false;
        j["ttl"] = ttl.value();
        j["uses"] = uses.value();
        return true;
    }
    void changeProfile() {
        busy = true;
        actions();
        auto proposed = profile->read();
        send(this, "profile", {{"profile",proposed},{"preview",true}},
             [this, proposed](Reply reply) {
            if (!reply.error.code.empty()) {
                report(reply.error);
                refresh();
                return;
            }
            const auto affected = reply.data.at("affected").get<std::uint64_t>();
            const auto grants = reply.data.at("grants").get<std::uint64_t>();
            if (affected || grants) {
                QMessageBox box(QMessageBox::Question, "MFA",
                    trKey("RetirementConfirm") + "\n" + trKey("RetirementCount") + " " +
                    QString::number(affected) + "\n" + trKey("RetirementGrants") + " " + QString::number(grants),
                    QMessageBox::Yes | QMessageBox::No, this);
                box.button(QMessageBox::Yes)->setText(trKey("yes"));
                box.button(QMessageBox::No)->setText(trKey("no"));
                box.setDefaultButton(QMessageBox::No);
                if (box.exec() != QMessageBox::Yes) {
                    busy = false;
                    finish(trKey("ProfileCancelled"));
                    return;
                }
            }
            send(this, "profile", {{"profile",proposed},{"confirmation",reply.data.at("confirmation")}},
                 [this](Reply applied) {
                if (!applied.error.code.empty()) report(applied.error);
                else message->setText(trKey("done"));
                refresh();
            });
        });
    }

    void act(String op) {
        if (op == "reload") {
            refresh();
            return;
        }
        Json args = Json::object();
        auto user = value(selected, "user");
        if (op == "resolve")
            args["user"] = name->text().toStdString();
        else if (op == "profile") {
            changeProfile();
            return;
        }
        else if (op != "disable" && op != "enable") {
            args = target(op, selected,
                          (op == "replace" || op == "remove-key") ? key->currentText().toStdString() : "");
            if (op == "token-revoke") args["grant"] = selected.at("grant");
            if (op == "token-issue" && !issue(args)) return;
        }
        if (op != "token-status" && op != "resolve" && op != "token-issue") {
            QString prompt = trKey(op) + " · " + (args.contains("user") ? user : "MFA");
            if (args.contains("key")) prompt += "\n" + key->currentText();
            if (args.contains("grant")) prompt += "\n" + value(selected, "grant");
            if ((op == "create" || op == "replace" || op == "add-key") &&
                state.at("profile").at("provider") == "FIDO")
                prompt += "\n" + trKey("device");
            QMessageBox box(QMessageBox::Question, "MFA", prompt, QMessageBox::Yes | QMessageBox::No, this);
            box.button(QMessageBox::Yes)->setText(trKey("yes"));
            box.button(QMessageBox::No)->setText(trKey("no"));
            box.setDefaultButton(QMessageBox::No);
            if (box.exec() != QMessageBox::Yes) return;
        }
        busy = true;
        actions();
        message->clear();
        send(this, op, args, [this, op, user](Reply r) {
            busy = false;
            if (!r.error.code.empty()) {
                report(r.error);
                refresh();
                return;
            }
            auto& j = r.data;
            if (op == "resolve") {
                Json row{{"user", j.at("user")}, {"uid", j.at("uid")}, {"state", "Missing"}};
                for (auto& existing : rows)
                    if (existing.at("uid") == j.at("uid")) row = existing;
                table->clearSelection();
                select(row);
                message->setText(describe(row, {"user", "uid", "state", "binding"}));
                return;
            }
            if (j.contains("ticket")) {
                enrollment(j, user);
                return;
            }
            if (op == "token-issue") {
                QDialog d(this);
                d.setWindowTitle(trKey("once"));
                QVBoxLayout layout(&d);
                layout.addWidget(label(user + " · " + describe(j, {"grant", "expires", "remaining"})));
                auto secret = label(q(j.at("token")));
                secret->setWordWrap(false);
                secret->setObjectName("token");
                layout.addWidget(secret);
                auto close = button("close");
                layout.addWidget(close);
                connect(close, &QPushButton::clicked, &d, &QDialog::accept);
                d.exec();
            }
            if (op == "enable") {
                refresh(true);
                return;
            }
            if (op == "disable" && pending) endTicket();
            finish(op == "token-status"
                       ? user + " · " + describe(j, {"state", "grant", "expires", "remaining"})
                       : trKey("done"));
        });
    }

  public:
    Panel() {
        auto layout = new QVBoxLayout(this);
        layout->addWidget(summary);
        summary->setObjectName("summary");
        auto add = [this](String k) {
            auto b = button(k);
            buttons[k] = b;
            connect(b, &QPushButton::clicked, this, [this, k] {
                try {
                    act(k);
                } catch (...) {
                    report({"Protocol"});
                }
            });
            return b;
        };
        auto top = new QHBoxLayout;
        for (auto k : {"reload", "enable", "disable"})
            top->addWidget(add(k));
        layout->addLayout(top);
        message->setObjectName("message");
        message->setMinimumHeight(fontMetrics().height());
        layout->addWidget(message);
        auto tabs = new QTabWidget;
        layout->addWidget(tabs);
        auto editor = new QWidget;
        auto settings = new QVBoxLayout(editor);
        settings->addWidget(profile);
        settings->addWidget(label(trKey("changes")));
        settings->addWidget(label(trKey("remote")));
        settings->addWidget(add("profile"));
        settings->addStretch();
        tabs->addTab(editor, trKey("provider"));
        auto users = new QWidget;
        tabs->addTab(users, trKey("list"));
        auto list = new QVBoxLayout(users);
        auto lookup = new QHBoxLayout;
        name->setObjectName("user");
        name->setPlaceholderText(trKey("user"));
        connect(name, &QLineEdit::textEdited, this, [this] {
            selected = Json::object();
            key->clear();
            table->clearSelection();
            actions();
        });
        lookup->addWidget(name);
        lookup->addWidget(add("resolve"));
        list->addLayout(lookup);
        table->setColumnCount(columns.size());
        QStringList headers;
        for (auto& k : columns)
            headers << trKey(k);
        table->setHorizontalHeaderLabels(headers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] {
            if (!table->selectedItems().empty()) select(rows.at(table->currentRow()));
        });
        list->addWidget(table);
        list->addWidget(key);
        auto grid = new QGridLayout;
        int i = 0;
        for (auto k : {"create", "replace", "revoke", "add-key", "remove-key", "retire-orphan", "token-issue",
                       "token-status", "token-revoke"}) {
            grid->addWidget(add(k), i / 3, i % 3);
            ++i;
        }
        list->addLayout(grid);
        refresh();
    }
    ~Panel() override {
        if (!ticket.is_null()) {
            auto args = ticket;
            auto task = QtConcurrent::run([args] {
                try {
                    call("cancel", args);
                } catch (...) {
                }
            });
            Q_UNUSED(task);
        }
    }
};
} // namespace
void installMfaPanel(QWidget* owner) {
    owner->setWindowTitle("FIC · MFA v2");
    auto layout = new QVBoxLayout(owner);
    try {
#ifdef FIC_MFA_EXPERIMENT
        bool ru = QLocale::system().language() == QLocale::Russian;
        Json bundle{{"api_version", 1},
                    {"ok", true},
                    {"message", ""},
                    {"language", ru ? "ru" : "en"},
                    {"translations", translations(ru)}};
        if (!QLocalizationManager::installBundle(QByteArray::fromStdString(bundle.dump())))
            throw Error{"Protocol"};
#endif
        auto scroll = new QScrollArea;
        scroll->setWidgetResizable(true);
        scroll->setWidget(new Panel);
        layout->addWidget(scroll);
        owner->resize(860, 650);
    } catch (...) {
        layout->addWidget(label("MFA · Unavailable"));
    }
}
