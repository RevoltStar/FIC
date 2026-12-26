#ifdef FIC_MFA_EXPERIMENT
#include "features/policies/widgets/PolicyEditorWidget.h"
#include "MfaPanel.h"

PolicyEditorWidget::PolicyEditorWidget(const std::string& module,
    const std::vector<PolicyDescriptor>&, QWidget* parent) : QWidget(parent) {
    if (module == "IDENTITY_ACCESS") installMfaPanel(this);
}
#else
#ifdef FIC_MFA_V2_CLIENT
#include "MfaPanel.h"
#include <QDialog>
#endif
#include <QIntValidator>
#include <QInputDialog>
#include <QDialogButtonBox>
#include <algorithm>
#include "features/policies/widgets/PolicyEditorWidget.h"

#include <map>
#include <memory>
#include <stdexcept>

#include <QCheckBox>
#include <QComboBox>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPalette>
#include <QPushButton>
#include <QScrollArea>
#include <QSizePolicy>
#include <QSpinBox>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <nlohmann/json.hpp>

#include "features/policies/services/PolicyService.h"
#include "shared/i18n/QLocalizationManager.h"

namespace {
#ifndef FIC_MFA_V2_CLIENT
QString mfaText(const QString& name) {
    return QLocalizationManager::getLang("[module:IDENTITY_ACCESS][mfa:"+name+"]");
}

void manageTotp(QWidget* parent) {
    using json=nlohmann::json;
    fic::ipc::Client client;
    const auto call=[&](json request) {
        request["command"]="mfa_registration";
        auto response=client.request(request);
        if (!response.value("ok",false))
            QMessageBox::warning(parent,"TOTP",QString::fromStdString(response.value("message","IPC error")));
        return response;
    };
    auto list=call({{"operation","list"}});
    if (!list.value("ok",false)) return;
    QDialog dialog(parent);
    dialog.setWindowTitle(mfaText("manage"));
    auto* layout=new QVBoxLayout(&dialog);
    auto* users=new QComboBox;
    for (const auto& row:list.at("users")) {
        const auto status=QString::fromStdString(row.at("status").get<std::string>());
        const auto name=QString::fromStdString(row.at("user").get<std::string>());
        users->addItem(name+" — "+mfaText(status)+(row.value("local",false)?"":" ("+mfaText("orphan")+")"));
    }
    layout->addWidget(users);
    auto* enroll=new QPushButton;
    auto* remove=new QPushButton(mfaText("remove"));
    layout->addWidget(enroll);
    layout->addWidget(remove);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close);
    layout->addWidget(close);
    QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    const auto select=[&](int i) {
        if(i<0) { enroll->setEnabled(false); remove->setEnabled(false); return; }
        const auto& row=list.at("users").at(i);
        const bool present=row.at("status")!="absent";
        enroll->setText(mfaText(present?"replace":"create"));
        enroll->setEnabled(row.value("local",false));
        remove->setEnabled(present);
    };
    QObject::connect(users,qOverload<int>(&QComboBox::currentIndexChanged),&dialog,select);
    select(users->currentIndex());
    QObject::connect(remove,&QPushButton::clicked,&dialog,[&] {
        const auto& row=list.at("users").at(users->currentIndex());
        if (QMessageBox::question(&dialog,"TOTP",mfaText("confirm_remove")+" "+users->currentText()+"?")!=QMessageBox::Yes) return;
        if (call({{"operation","remove"},{"user",row.at("user")}}).value("ok",false)) dialog.accept();
    });
    QObject::connect(enroll,&QPushButton::clicked,&dialog,[&] {
        const auto& row=list.at("users").at(users->currentIndex());
        const auto& user=row.at("user");
        auto setup=call({{"operation",row.at("status")=="absent"?"create":"replace"},{"user",user}});
        if (!setup.value("ok",false)) return;
        bool accepted=false;
        auto code=QInputDialog::getText(&dialog,"TOTP",mfaText("manual")+"\n"+
            QString::fromStdString(setup.at("manual_key").get<std::string>())+"\n"+mfaText("code"),
            QLineEdit::Password,{},&accepted);
        if (!accepted) { call({{"operation","cancel"}}); return; }
        if (call({{"operation","confirm"},{"ticket",setup.at("ticket")},{"user",user},
                  {"code",code.toStdString()}}).value("ok",false)) dialog.accept();
    });
    if (dialog.exec()==QDialog::Accepted)
        QMessageBox::information(parent,"TOTP",mfaText("updated"));
}

#endif

class NoWheelSpinBox final : public QSpinBox
{
public:
    using QSpinBox::QSpinBox;

protected:
    void wheelEvent(QWheelEvent* event) override { event->ignore(); }
};

QFrame* createTableCell(
    QWidget* child,
    QWidget* parent,
    Qt::Alignment alignment = {})
{
    auto* cell = new QFrame(parent);
    cell->setObjectName("policyTableCell");
    cell->setFrameShape(QFrame::StyledPanel);
    cell->setFrameShadow(QFrame::Plain);
    cell->setLineWidth(1);

    auto* layout = new QVBoxLayout(cell);
    layout->setContentsMargins(8, 6, 8, 6);
    layout->setSpacing(0);
    layout->addWidget(child, 0, alignment);
    return cell;
}

QFrame* createHeaderCell(const QString& text, QWidget* parent)
{
    auto* label = new QLabel(text);
    label->setAlignment(Qt::AlignCenter);
    label->setWordWrap(true);
    QFont font = label->font();
    font.setBold(true);
    label->setFont(font);

    QFrame* cell = createTableCell(label, parent, Qt::AlignCenter);
    cell->setObjectName("policyTableHeaderCell");
    cell->setBackgroundRole(QPalette::Midlight);
    cell->setAutoFillBackground(true);
    return cell;
}

QFrame* createSubmoduleHeader(const QString& text, QWidget* parent)
{
    auto* label = new QLabel(text);
    label->setAlignment(Qt::AlignCenter);
    QFont font = label->font();
    font.setBold(true);
    label->setFont(font);

    QFrame* cell = createTableCell(label, parent, Qt::AlignCenter);
    cell->setObjectName("policySubmoduleHeaderCell");
    cell->setBackgroundRole(QPalette::Mid);
    cell->setAutoFillBackground(true);
    return cell;
}

QString applySummary(const nlohmann::json& response)
{
    if (!response.contains("summary") || !response["summary"].is_object()) {
        return {};
    }
    const auto& summary = response["summary"];
    return QLocalizationManager::getLang("[module:all][ui:apply_summary]")
        .arg(summary.value("total", 0))
        .arg(summary.value("applied", 0))
        .arg(summary.value("failed", 0))
        .arg(summary.value("disabled", 0))
        .arg(summary.value("not_found", 0));
}

QString applyDetails(const nlohmann::json& response)
{
    QStringList lines;
    const nlohmann::json results = response.value(
        "results", nlohmann::json::array());
    for (const auto& item : results) {
        QString reference = QString::fromStdString(item.value("module", ""));
        const QString submodule = QString::fromStdString(item.value("submodule", ""));
        if (!submodule.isEmpty()) reference += ":" + submodule;
        reference += ":" + QString::fromStdString(item.value("policy", ""));
        lines << reference + " " + QString::fromStdString(item.value("status", "unknown")) +
            " - " + QString::fromStdString(item.value("message", ""));
        if (item.contains("diagnostics") && item["diagnostics"].is_array()) {
            for (const auto& diagnostic : item["diagnostics"]) {
                QString line = QString("  [%1] [%2]")
                    .arg(QString::fromStdString(diagnostic.value("timestamp", "")),
                         QString::fromStdString(diagnostic.value("level", "UNKNOWN")));
                const QString category = QString::fromStdString(
                    diagnostic.value("category", ""));
                if (!category.isEmpty()) line += " [" + category + "]";
                lines << line + " " + QString::fromStdString(
                    diagnostic.value("message", ""));
            }
        }
        if (item.value("diagnostics_truncated", false)) {
            lines << "  " + QLocalizationManager::getLang("[module:all][ui:diagnostics_truncated]");
        }
    }
    if (response.value("diagnostics_truncated", false)) {
        lines << QLocalizationManager::getLang("[module:all][ui:response_diagnostics_truncated]");
    }
    return lines.join("\n");
}
}

PolicyEditorWidget::PolicyEditorWidget(
    const std::string& moduleName,
    const std::vector<PolicyDescriptor>& policies,
    QWidget* parent)
    : QWidget(parent)
{
    auto* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);

    if (moduleName=="IDENTITY_ACCESS" && std::any_of(policies.begin(),policies.end(),
            [](const auto& policy){return policy.policyName=="mfa_required";})) {
#ifdef FIC_MFA_V2_CLIENT
        auto* manage = new QPushButton(QLocalizationManager::getLang("[mfa2:manage]"), this);
        QStringList recommended;
        for (const auto& policy : policies) {
            if (policy.policyName != "mfa_required") continue;
            for (const auto& dep : policy.dependencies)
                if (dep.strength == "recommended" && dep.active)
                    recommended << QString::fromStdString(dep.moduleName + ":" + dep.policyName);
        }
        if (!recommended.empty()) {
            auto* note = new QLabel(QLocalizationManager::getLang("[mfa2:Recommended]") +
                                    " " + recommended.join(", "), this);
            note->setWordWrap(true);
            mainLayout->addWidget(note);
        }
        mainLayout->addWidget(manage);
        connect(manage, &QPushButton::clicked, this, [this] {
            QDialog dialog(this);
            installMfaPanel(&dialog);
            dialog.exec();
        });
#else
        auto* warning=new QLabel(mfaText("warning"),this);
        warning->setWordWrap(true);
        mainLayout->addWidget(warning);
        auto* manage=new QPushButton(mfaText("manage"),this);
        mainLayout->addWidget(manage);
        connect(manage,&QPushButton::clicked,this,[this]{ manageTotp(this); });
        auto* status=new QPushButton(mfaText("status"),this);
        mainLayout->addWidget(status);
        connect(status,&QPushButton::clicked,this,[this] {
            auto result=fic::ipc::Client{}.request({{"command","mfa_status"}});
            QMessageBox::information(this,"MFA",QString::fromStdString(result.value("message","IPC error")));
        });
        auto* retry=new QPushButton(mfaText("retry"),this);
        mainLayout->addWidget(retry);
        connect(retry,&QPushButton::clicked,this,[this] {
            const auto state=fic::ipc::Client{}.request({{"command","mfa_status"}});
            if (!state.value("ok",false) || state.value("enabled",true)) {
                QMessageBox::information(this,"MFA",QString::fromStdString(state.value("message","IPC error")));
                return;
            }
            auto result=fic::ipc::Client{}.request({{"command","disable_policy"},{"module","IDENTITY_ACCESS"},{"policy","mfa_required"}});
            QMessageBox::information(this,"MFA",QString::fromStdString(result.value("message","IPC error")));
        });
#endif
    }
    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);
    auto* content = new QFrame(scrollArea);
    content->setObjectName("policyTable");
    content->setFrameShape(QFrame::StyledPanel);
    content->setFrameShadow(QFrame::Plain);
    content->setLineWidth(1);
    auto* grid = new QGridLayout(content);
    grid->setContentsMargins(8, 8, 8, 8);
    grid->setHorizontalSpacing(4);
    grid->setVerticalSpacing(4);

    const QStringList headers = {
        QLocalizationManager::getLang("[module:all][col:is_policy_active]"),
        QLocalizationManager::getLang("[module:all][col:policy_name]"),
        QLocalizationManager::getLang("[module:all][col:policy_value]"),
        QLocalizationManager::getLang("[module:all][col:violation_severity]"),
        QLocalizationManager::getLang("[module:all][col:policy_descr]")
    };
    for (int column = 0; column < headers.size(); ++column) {
        grid->addWidget(createHeaderCell(headers[column], content), 0, column);
    }

    struct Row {
        PolicyDescriptor policy;
        QCheckBox* enabled = nullptr;
        QWidget* value = nullptr;
        QComboBox* severityCombo = nullptr;
        EditorType type = EditorType::Unknown;
        bool originalEnabled = false;
        std::string originalValue;
        std::string originalViolationSeverity;
    };
    auto controls = std::make_shared<std::vector<Row>>();
    std::map<std::string, std::vector<PolicyDescriptor>> bySubmodule;
    for (const PolicyDescriptor& policy : policies) {
#ifdef FIC_MFA_V2_CLIENT
        if (moduleName == "IDENTITY_ACCESS" && policy.policyName == "mfa_required") continue;
#endif
        bySubmodule[policy.submoduleName].push_back(policy);
    }

    int rowNumber = 1;
    for (const auto& [submodule, submodulePolicies] : bySubmodule) {
        grid->addWidget(
            createSubmoduleHeader(
                QLocalizationManager::getLang(QString::fromStdString(
                    "[module:" + moduleName + "][submodule:" + submodule + "]")),
                content),
            rowNumber++, 0, 1, 5);

        for (const PolicyDescriptor& policy : submodulePolicies) {
            auto* enabled = new QCheckBox;
            enabled->setChecked(policy.enabled && policy.valueValid);
            if (policy.policyName=="mfa_unlock_grace_period") enabled->hide();

            const std::string key = "[module:" + moduleName + "][policy:" + policy.policyName + "]";
            auto* name = new QLabel(
                QLocalizationManager::getLang(QString::fromStdString(key)));
            name->setWordWrap(true);

            const EditorType type = !policy.hasDefault && policy.editor == "spinbox"
                ? EditorType::LineEdit : editorType(policy.editor);
            const std::string initialValue = policy.valueValid ? policy.value : policy.defaultValue;
            QWidget* valueWidget = nullptr;
            switch (type) {
            case EditorType::Label: {
                auto* label = new QLabel(
                    QLocalizationManager::getLang("[utils:policytypevalue][type:fixedpolicytypevalue]"));
                label->setWordWrap(true);
                label->setTextInteractionFlags(Qt::TextSelectableByMouse);
                valueWidget = label;
                break;
            }
            case EditorType::SpinBox: {
                auto* spin = new NoWheelSpinBox;
                spin->setRange(policy.min, policy.max);
                try { spin->setValue(std::stoi(initialValue)); }
                catch (const std::exception&) { spin->setValue(policy.min); }
                spin->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
                valueWidget = spin;
                break;
            }
            case EditorType::LineEdit: {
                auto* edit = new QLineEdit(QString::fromStdString(initialValue));
                if (!policy.hasDefault && policy.editor == "spinbox") {
                    edit->setValidator(new QIntValidator(policy.min, policy.max, edit));
                    edit->setPlaceholderText(QString::fromStdString(policy.restriction));
                }
                edit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
                valueWidget = edit;
                break;
            }
            case EditorType::TextEdit: {
                auto* edit = new QTextEdit;
                QString text = QString::fromStdString(initialValue);
                const QString delimiter = QString::fromStdString(policy.textDelimiter);
                if (!delimiter.isEmpty() && delimiter != "\n") text.replace(delimiter, "\n");
                edit->setPlainText(text);
                edit->setMinimumHeight(96);
                edit->setMaximumHeight(120);
                edit->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
                valueWidget = edit;
                break;
            }
            case EditorType::ComboBox: {
                auto* combo = new QComboBox;
                for (const auto& value : policy.possibleValues) {
                    combo->addItem(QString::fromStdString(value));
                }
                const int index = combo->findText(QString::fromStdString(initialValue));
                if (index >= 0) combo->setCurrentIndex(index);
                combo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
                valueWidget = combo;
                break;
            }
            case EditorType::Unknown:
                valueWidget = new QLabel(
                    "Unsupported policy editor: " + QString::fromStdString(policy.editor));
                enabled->setEnabled(false);
                break;
            }

            // Violation severity combo box: independent of the policy value
            // and enabled/disabled state.
            auto* severityCombo = new QComboBox;
            for (const auto& sev : policy.violationSeverityValues) {
                severityCombo->addItem(QString::fromStdString(sev));
            }
            const int sevIndex =
                severityCombo->findText(
                    QString::fromStdString(policy.violationSeverity));
            if (sevIndex >= 0) {
                severityCombo->setCurrentIndex(sevIndex);
            }
            severityCombo->setSizePolicy(QSizePolicy::Expanding,
                                         QSizePolicy::Fixed);
            severityCombo->setToolTip(
                QLocalizationManager::getLang(
                    "[module:all][col:violation_severity]")
                + "\n" + QString::fromStdString(policy.defaultViolationSeverity));

            QString description = QLocalizationManager::getLang(
                QString::fromStdString(key + "[description]"));
            description += "\n--------------------------------\n" +
                QString::fromStdString(policy.restriction);
            if (!policy.valueValid) {
                description += policy.hasDefault
                    ? "\n--------------------------------\n" + QLocalizationManager::getLang("[module:all][ui:invalid_config_value]")
                    : "\n--------------------------------\n" + QLocalizationManager::getLang("[module:all][ui:no_valid_value]");
            }
            auto* descriptionWidget = new QTextEdit;
            descriptionWidget->setPlainText(description);
            descriptionWidget->setReadOnly(true);
            descriptionWidget->setMinimumHeight(84);
            descriptionWidget->setMaximumHeight(100);
            descriptionWidget->setSizePolicy(
                QSizePolicy::Expanding, QSizePolicy::Preferred);

            grid->addWidget(
                createTableCell(enabled, content, Qt::AlignCenter), rowNumber, 0);
            grid->addWidget(createTableCell(name, content), rowNumber, 1);
            grid->addWidget(createTableCell(valueWidget, content), rowNumber, 2);
            grid->addWidget(
                createTableCell(severityCombo, content), rowNumber, 3);
            grid->addWidget(
                createTableCell(descriptionWidget, content), rowNumber, 4);

            controls->push_back({policy, enabled, valueWidget, severityCombo,
                                 type, enabled->isChecked(), initialValue,
                                 policy.violationSeverity});
            ++rowNumber;
        }
    }
    grid->setColumnMinimumWidth(0, 80);
    grid->setColumnMinimumWidth(1, 200);
    grid->setColumnMinimumWidth(2, 220);
    grid->setColumnMinimumWidth(3, 120);
    grid->setColumnStretch(0, 0);
    grid->setColumnStretch(1, 1);
    grid->setColumnStretch(2, 1);
    grid->setColumnStretch(3, 0);
    grid->setColumnStretch(4, 2);
    grid->setRowStretch(rowNumber, 1);
    scrollArea->setWidget(content);
    mainLayout->addWidget(scrollArea);

    auto* saveButton = new QPushButton(
        QLocalizationManager::getLang("[save_button]"), this);
    saveButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    saveButton->setMinimumHeight(40);
    auto* saveApplyButton = new QPushButton(
        QLocalizationManager::getLang("[save_apply_button]"), this);
    saveApplyButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    saveApplyButton->setMinimumHeight(40);
    auto* buttonLayout = new QHBoxLayout;
    buttonLayout->setContentsMargins(10, 10, 10, 10);
    buttonLayout->addWidget(saveButton);
    buttonLayout->addWidget(saveApplyButton);
    mainLayout->addLayout(buttonLayout);

    const auto collectChanges = [controls](
        std::vector<PolicyChange>& changes,
        QStringList& validationErrors) {
        for (const Row& row : *controls) {
            std::string value;
            switch (row.type) {
            case EditorType::Label:
                value = row.policy.valueValid ? row.policy.value : row.policy.defaultValue;
                break;
            case EditorType::SpinBox:
                value = std::to_string(qobject_cast<QSpinBox*>(row.value)->value());
                break;
            case EditorType::LineEdit:
                value = qobject_cast<QLineEdit*>(row.value)->text().toStdString();
                break;
            case EditorType::TextEdit: {
                QString text = qobject_cast<QTextEdit*>(row.value)->toPlainText();
                const QString delimiter = QString::fromStdString(row.policy.textDelimiter);
                if (!delimiter.isEmpty() && delimiter != "\n") {
                    text.replace("\r\n", "\n");
                    text.replace("\n", delimiter);
                }
                value = text.toStdString();
                break;
            }
            case EditorType::ComboBox:
                value = qobject_cast<QComboBox*>(row.value)->currentText().toStdString();
                break;
            case EditorType::Unknown:
                continue;
            }
            const bool enabledChanged =
                row.enabled->isChecked() != row.originalEnabled;
            const bool valueChanged =
                row.type != EditorType::Label && value != row.originalValue;
            const bool severityChanged =
                row.severityCombo != nullptr &&
                row.severityCombo->currentText().toStdString() !=
                    row.originalViolationSeverity;
            if (!enabledChanged && !valueChanged && !severityChanged) {
                continue;
            }
            if (valueChanged ||
                (row.enabled->isChecked() && !row.policy.hasDefault &&
                 (!row.policy.isSet || !row.policy.valueValid))) {
                std::string validationError;
                if (!validatePolicyDescriptorValue(
                        row.policy, value, validationError)) {
                    validationErrors << QString::fromStdString(validationError);
                    continue;
                }
            }
            changes.push_back({row.policy.policyName, value,
                               row.severityCombo != nullptr
                                   ? row.severityCombo->currentText()
                                         .toStdString()
                                   : row.policy.violationSeverity,
                               row.enabled->isChecked(),
                               row.type != EditorType::Label,
                               enabledChanged, valueChanged, severityChanged});
        }
    };
    const auto acceptCurrentState = [controls]() {
        for (Row& row : *controls) {
            row.originalEnabled = row.enabled->isChecked();
            switch (row.type) {
            case EditorType::Label:
                row.originalValue = row.policy.valueValid
                    ? row.policy.value : row.policy.defaultValue;
                break;
            case EditorType::SpinBox:
                row.originalValue = std::to_string(
                    qobject_cast<QSpinBox*>(row.value)->value());
                break;
            case EditorType::LineEdit:
                row.originalValue = qobject_cast<QLineEdit*>(row.value)
                    ->text().toStdString();
                break;
            case EditorType::TextEdit: {
                QString text = qobject_cast<QTextEdit*>(row.value)->toPlainText();
                const QString delimiter =
                    QString::fromStdString(row.policy.textDelimiter);
                if (!delimiter.isEmpty() && delimiter != "\n") {
                    text.replace("\r\n", "\n");
                    text.replace("\n", delimiter);
                }
                row.originalValue = text.toStdString();
                break;
            }
            case EditorType::ComboBox:
                row.originalValue = qobject_cast<QComboBox*>(row.value)
                    ->currentText().toStdString();
                break;
            case EditorType::Unknown:
                break;
            }
            if (row.severityCombo != nullptr) {
                row.originalViolationSeverity =
                    row.severityCombo->currentText().toStdString();
            }
        }
    };
    const auto validateAndCollect = [this, collectChanges](
        std::vector<PolicyChange>& changes) {
        QStringList validationErrors;
        collectChanges(changes, validationErrors);
        if (!validationErrors.isEmpty()) {
            QMessageBox::warning(this, QLocalizationManager::getLang("[module:all][ui:validation_errors]"), validationErrors.join("\n"));
            return false;
        }
        return true;
    };

    connect(saveButton, &QPushButton::clicked, this,
            [this, moduleName, validateAndCollect, acceptCurrentState]() {
        std::vector<PolicyChange> changes;
        if (!validateAndCollect(changes)) {
            return;
        }

        QString error;
        if (!PolicyService().saveChanges(moduleName, changes, error)) {
            QMessageBox::warning(this, QLocalizationManager::getLang("[module:all][ui:save_errors]"), error);
            return;
        }
        acceptCurrentState();
        QMessageBox::information(
            this,
            QLocalizationManager::getLang("[save_button]"),
            QLocalizationManager::getLang("[configuration_saved]"));
    });

    connect(saveApplyButton, &QPushButton::clicked, this,
            [this, moduleName, validateAndCollect, acceptCurrentState]() {
        std::vector<PolicyChange> changes;
        if (!validateAndCollect(changes)) {
            return;
        }

        const PolicyService::ApplyResult result =
            PolicyService().saveAndApplyChanges(moduleName, changes);
        if (result.status == PolicyService::ApplyStatus::SaveFailed) {
            QMessageBox::warning(this, QLocalizationManager::getLang("[module:all][ui:save_errors]"), result.error);
            return;
        }
        if (result.status == PolicyService::ApplyStatus::ApplyFailed) {
            QMessageBox::warning(this, QLocalizationManager::getLang("[module:all][ui:apply_errors]"), result.error);
            return;
        }
        acceptCurrentState();
        const nlohmann::json& response = result.response;
        QMessageBox box(this);
        const bool ok = response.value("ok", false);
        box.setIcon(ok ? QMessageBox::Information : QMessageBox::Warning);
        box.setWindowTitle(ok ? QLocalizationManager::getLang("[module:all][ui:applied_title]") : QLocalizationManager::getLang("[module:all][ui:apply_failed_title]"));
        QString boxText = QString::fromStdString(response.value("message", ""));
        if (boxText.isEmpty())
            boxText = ok ? QLocalizationManager::getLang("[module:all][ui:ok]") : QLocalizationManager::getLang("[module:all][ui:error]");
        box.setText(boxText);
        box.setInformativeText(applySummary(response));
        const QString details = applyDetails(response);
        if (!details.isEmpty()) box.setDetailedText(details);
        box.exec();
    });
}

PolicyEditorWidget::EditorType PolicyEditorWidget::editorType(const std::string& editor)
{
    if (editor == "label") return EditorType::Label;
    if (editor == "spinbox") return EditorType::SpinBox;
    if (editor == "lineedit") return EditorType::LineEdit;
    if (editor == "textedit") return EditorType::TextEdit;
    if (editor == "combobox") return EditorType::ComboBox;
    return EditorType::Unknown;
}

#endif
