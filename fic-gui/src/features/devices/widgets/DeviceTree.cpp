#include "features/devices/widgets/DeviceTree.h"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDebug>
#include <QDir>
#include <QIcon>
#include <QFileInfo>
#include <QHeaderView>
#include <QMenu>
#include <QMessageBox>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QStyle>
#include <fic/ipc/FicIpcClient.h>
#include "shared/i18n/QLocalizationManager.h"
#include <algorithm>
#include <cctype>
#include <exception>
#include <iomanip>
#include <sstream>
#include <sys/utsname.h> // Для получения времени старта ОС

namespace {
constexpr int RoleSubsystem = Qt::UserRole + 1;
constexpr int RoleDevpath = Qt::UserRole + 2;
constexpr int RoleEffectiveControl = Qt::UserRole + 3;
constexpr int RoleConnected = Qt::UserRole + 4;
constexpr int RoleBootValid = Qt::UserRole + 5;

std::string upperCopy(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::toupper(ch));
    });
    return value;
}

std::string normalizePciClassKey(std::string value)
{
    value.erase(std::remove_if(value.begin(), value.end(), [](unsigned char ch) {
        return std::isxdigit(ch) == 0;
    }), value.end());

    while (value.length() < 6) {
        value = "0" + value;
    }
    if (value.length() > 6) {
        value = value.substr(value.length() - 6);
    }

    value = upperCopy(value);
    return value.substr(0, 2) + "|" + value.substr(2, 2) + "|" + value.substr(4, 2);
}

std::string normalizeUsbTypePart(std::string value)
{
    if (value.empty()) {
        return "00";
    }

    const bool containsHexLetter = std::any_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalpha(ch) != 0;
    });

    try {
        const unsigned long number = std::stoul(value, nullptr, containsHexLetter ? 16 : 10);
        std::stringstream ss;
        ss << std::uppercase << std::hex << std::setw(2) << std::setfill('0') << (number & 0xFF);
        return ss.str();
    } catch (const std::exception&) {
        value.erase(std::remove_if(value.begin(), value.end(), [](unsigned char ch) {
            return std::isxdigit(ch) == 0;
        }), value.end());
        while (value.length() < 2) {
            value = "0" + value;
        }
        if (value.length() > 2) {
            value = value.substr(value.length() - 2);
        }
        return upperCopy(value);
    }
}

std::string normalizeUsbTypeKey(const std::string& type)
{
    std::vector<std::string> parts;
    std::stringstream ss(type);
    std::string token;

    while (std::getline(ss, token, '/')) {
        parts.push_back(normalizeUsbTypePart(token));
    }

    if (parts.empty()) {
        return "";
    }
    while (parts.size() < 3) {
        parts.push_back("00");
    }
    if (parts.size() > 3) {
        parts.resize(3);
    }

    return parts[0] + "|" + parts[1] + "|" + parts[2];
}

std::string usbFunctionLabel(const std::string& function)
{
    if (function == "printer") {
        return QLocalizationManager::getLang("[devices:ui][usb_function_printer]").toStdString();
    }
    if (function == "scanner") {
        return QLocalizationManager::getLang("[devices:ui][usb_function_scanner]").toStdString();
    }
    if (function == "storage") {
        return QLocalizationManager::getLang("[devices:ui][usb_function_storage]").toStdString();
    }
    if (function == "hid") {
        return "HID";
    }
    if (function == "vendor-specific") {
        return QLocalizationManager::getLang("[devices:ui][usb_function_vendor]").toStdString();
    }
    return "";
}

std::string usbFunctionFromInterface(const std::string& interface)
{
    if (interface.rfind("7/", 0) == 0) {
        return "printer";
    }
    if (interface.rfind("6/", 0) == 0) {
        return "scanner";
    }
    if (interface.rfind("8/", 0) == 0) {
        return "storage";
    }
    if (interface.rfind("3/", 0) == 0) {
        return "hid";
    }
    if (interface.rfind("255/", 0) == 0 ||
        interface.rfind("ff/", 0) == 0 ||
        interface.rfind("FF/", 0) == 0) {
        return "vendor-specific";
    }
    return "";
}

std::string firstNonEmpty(std::initializer_list<std::string> values)
{
    for (const std::string& value : values) {
        if (!value.empty()) {
            return value;
        }
    }
    return "";
}

std::string joinBracketParts(const std::vector<std::string>& parts)
{
    std::string result;
    for (const std::string& part : parts) {
        if (part.empty()) {
            continue;
        }
        result += " [" + part + "]";
    }
    return result;
}

std::string lastPathComponent(const std::string& path)
{
    const std::size_t end = path.find_last_not_of('/');
    if (end == std::string::npos) {
        return {};
    }

    const std::size_t begin = path.find_last_of('/', end);
    if (begin == std::string::npos) {
        return path.substr(0, end + 1);
    }

    return path.substr(begin + 1, end - begin);
}

std::string compactDevpathLabel(const std::string& devpath)
{
    const std::string leaf = lastPathComponent(devpath);
    if (!leaf.empty()) {
        return leaf;
    }

    return devpath.empty() ? "unknown" : devpath;
}

std::string localizeDeviceClass(const std::string& subsystem, const std::string& classKey)
{
    if (classKey.empty()) {
        return "";
    }

    const std::string key = "[devices:class][subsystem:" + subsystem + "][class:" + classKey + "]";
    const QString localized = QLocalizationManager::getLang(QString::fromStdString(key));
    return localized.toStdString() == key ? "" : localized.toStdString();
}

fic::ipc::Client deviceClient()
{
    return fic::ipc::Client(fic::ipc::Endpoint::DeviceDaemon);
}

void fillDeviceFromJson(DeviceInfo& device, const nlohmann::json& item)
{
    device.id = item.value("id", -1);
    device.device_hash = item.value("device_hash", "");
    device.devpath = item.value("devpath", "");
    device.subsystem = item.value("subsystem", "");
    device.device_type = item.value("device_type", "");
    device.parent_id = item.value("parent_id", 0);
    device.control_level = item.value("control_level", "");
    device.control_explicit = item.value("control_explicit", true);
    device.ignore_hierarchy = item.value("ignore_hierarchy", false);
    device.children_control = item.value("children_control", "inherit");
    device.effective_control_level = item.value("effective_control_level", device.control_level);
    device.effective_source = item.value("effective_source", "");
    device.effective_source_device_id = item.value("effective_source_device_id", -1);
    device.effective_reason = item.value("effective_reason", "");
    device.connected = item.value("connected", false);
    device.boot_id = item.value("boot_id", "");
    device.created_at = item.value("created_at", "");
    device.last_event_at = item.value("last_event_at", "");
    device.notes = item.value("notes", "");
}

std::string deviceAttribute(const DeviceAttributes& attributes,
                            const std::string& name,
                            const std::string& defaultValue = "")
{
    const auto it = attributes.find(name);
    return it == attributes.end() ? defaultValue : it->second;
}
} // namespace

DeviceTree::DeviceTree(QWidget *parent)
    : QWidget(parent)
{
    setupUI();
    setupRefreshTimer();
}

DeviceTree::~DeviceTree()
{
}

void DeviceTree::setupUI()
{
    QVBoxLayout *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(0, 0, 0, 0);

    QHBoxLayout *filterLayout = new QHBoxLayout();
    searchEdit = new QLineEdit(this);
    searchEdit->setPlaceholderText(
        QLocalizationManager::getLang("[devices:ui][tree_search_placeholder]"));
    quickFilterCombo = new QComboBox(this);
    quickFilterCombo->addItem(QLocalizationManager::getLang("[devices:ui][tree_filter_all]"), "all");
    quickFilterCombo->addItem(QLocalizationManager::getLang("[devices:ui][tree_filter_blocked]"), "blocked");
    quickFilterCombo->addItem(QLocalizationManager::getLang("[devices:ui][tree_filter_permanent]"), "permanent");
    quickFilterCombo->addItem("USB", "usb");
    quickFilterCombo->addItem(QLocalizationManager::getLang("[devices:ui][tree_filter_disks]"), "block");
    quickFilterCombo->addItem(QLocalizationManager::getLang("[devices:ui][tree_filter_history]"), "history");
    btnClearFilter = new QPushButton(QLocalizationManager::getLang("[devices:ui][reset]"), this);
    filterStatsLabel = new QLabel(this);
    filterStatsLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    filterStatsLabel->setMinimumWidth(
        filterStatsLabel->fontMetrics().horizontalAdvance("9999/9999"));

    filterLayout->addWidget(searchEdit, 1);
    filterLayout->addWidget(quickFilterCombo);
    filterLayout->addWidget(btnClearFilter);
    filterLayout->addWidget(filterStatsLabel);

    QHBoxLayout *buttonLayout = new QHBoxLayout();
    btnExpandAll = new QPushButton(QLocalizationManager::getLang("[devices:ui][tree_expand_all]"), this);
    btnCollapseAll = new QPushButton(QLocalizationManager::getLang("[devices:ui][tree_collapse_all]"), this);
    chkShowHistory = new QCheckBox(QLocalizationManager::getLang("[devices:ui][tree_filter_history]"), this);
    chkShowHistory->setToolTip(
        QLocalizationManager::getLang("[devices:ui][tree_show_history_tooltip]"));

    buttonLayout->addWidget(btnExpandAll);
    buttonLayout->addWidget(btnCollapseAll);
    buttonLayout->addWidget(chkShowHistory);
    buttonLayout->addStretch();

    // Дерево устройств
    treeWidget = new QTreeWidget(this);
    treeWidget->setColumnCount(2);
    treeWidget->setHeaderLabels({QLocalizationManager::getLang("[devices:ui][tree_col_device]"),
                                  QLocalizationManager::getLang("[devices:ui][tree_col_status]")});
    treeWidget->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    treeWidget->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    treeWidget->setTextElideMode(Qt::ElideNone);
    treeWidget->setWordWrap(false);
    treeWidget->setIndentation(14);
    treeWidget->setContextMenuPolicy(Qt::CustomContextMenu);
    treeWidget->setMinimumWidth(0);
    setMinimumWidth(420);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    treeWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    treeWidget->header()->setStretchLastSection(false);
    treeWidget->header()->setSectionResizeMode(0, QHeaderView::Interactive);
    treeWidget->header()->setSectionResizeMode(1, QHeaderView::Fixed);
    treeWidget->setColumnWidth(0, 520);
    treeWidget->setColumnWidth(1, 96);

    filterTimer = new QTimer(this);
    filterTimer->setSingleShot(true);
    filterTimer->setInterval(250);

    connect(treeWidget, &QTreeWidget::itemExpanded,
            this, &DeviceTree::onItemExpanded);
    connect(btnExpandAll, &QPushButton::clicked,
            this, &DeviceTree::expandAllNodes);
    connect(btnCollapseAll, &QPushButton::clicked,
            this, &DeviceTree::collapseAllNodes);
    connect(searchEdit, &QLineEdit::textChanged,
            this, &DeviceTree::scheduleFilterUpdate);
    connect(quickFilterCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) {
                scheduleFilterUpdate();
            });
    connect(btnClearFilter, &QPushButton::clicked,
            this, [this]() {
                searchEdit->clear();
                quickFilterCombo->setCurrentIndex(0);
                scheduleFilterUpdate();
            });
    connect(filterTimer, &QTimer::timeout,
            this, &DeviceTree::applyDeviceFilter);
    connect(chkShowHistory, &QCheckBox::toggled,
            this, [this](bool) {
                refreshPreservingState();
            });
    connect(treeWidget, &QTreeWidget::itemClicked,
            this, &DeviceTree::onItemClicked);
    connect(treeWidget, &QTreeWidget::currentItemChanged,
            this, [this](QTreeWidgetItem *current, QTreeWidgetItem *previous) {
                Q_UNUSED(previous);
                onItemClicked(current, 0);
            });
    connect(treeWidget, &QWidget::customContextMenuRequested,
            this, &DeviceTree::showControlLevelContextMenu);

    mainLayout->addLayout(filterLayout);
    mainLayout->addLayout(buttonLayout);
    mainLayout->addWidget(treeWidget);

    // Устанавливаем макет для виджета
    setLayout(mainLayout);
}

int DeviceTree::currentDeviceId() const
{
    QTreeWidgetItem *item = treeWidget == nullptr ? nullptr : treeWidget->currentItem();
    if (item == nullptr || !item->data(0, Qt::UserRole).isValid())
    {
        return -1;
    }

    return item->data(0, Qt::UserRole).toInt();
}

void DeviceTree::applyControlLevelToCurrentDevice(const QString &controlLevel)
{
    const int deviceId = currentDeviceId();
    if (deviceId <= 0)
    {
        return;
    }

    setDeviceControlLevel(deviceId, controlLevel.toStdString());
}

void DeviceTree::applyIgnoreHierarchyToCurrentDevice(bool ignoreHierarchy)
{
    const int deviceId = currentDeviceId();
    if (deviceId <= 0)
    {
        return;
    }

    setDeviceIgnoreHierarchy(deviceId, ignoreHierarchy);
}

void DeviceTree::applyChildrenControlToCurrentDevice(const QString &childrenControl)
{
    const int deviceId = currentDeviceId();
    if (deviceId > 0) {
        setDeviceChildrenControl(deviceId, childrenControl.toStdString());
    }
}

void DeviceTree::resetCurrentDeviceControl()
{
    const int deviceId = currentDeviceId();
    if (deviceId <= 0)
    {
        return;
    }

    resetDeviceControl(deviceId);
}


DeviceInfo DeviceTree::fetchDeviceById(int deviceId) const
{
    DeviceInfo device{};
    device.id = -1;

    auto response = deviceClient().request({{"command", "device_get"}, {"device_id", deviceId}});
    if (!response.value("ok", false) || !response.contains("device") || !response["device"].is_object()) {
        qDebug() << "Failed to load device:" << QString::fromStdString(response.value("message", "unknown daemon error"));
        return device;
    }

    fillDeviceFromJson(device, response["device"]);
    return device;
}

std::optional<std::int64_t> DeviceTree::fetchTreeRevision() const
{
    const auto response = deviceClient().request({{"command", "device_tree_revision"}});
    if (!response.value("ok", false) ||
        !response.contains("revision") ||
        !response["revision"].is_number_integer())
    {
        qDebug() << "Failed to load device tree revision:"
                 << QString::fromStdString(response.value("message", "unknown daemon error"));
        return std::nullopt;
    }

    const std::int64_t revision = response["revision"].get<std::int64_t>();
    if (revision < 0)
    {
        qDebug() << "Device tree revision is invalid:" << revision;
        return std::nullopt;
    }
    return revision;
}

std::optional<DeviceTreeSnapshotData> DeviceTree::fetchDeviceTreeSnapshot(
    bool includeDisconnected) const
{
    const auto response = deviceClient().request({
        {"command", "device_tree_snapshot"},
        {"include_disconnected", includeDisconnected}
    });
    try {
        if (!response.value("ok", false) ||
            !response.contains("revision") || !response["revision"].is_number_integer() ||
            !response.contains("boot_id") || !response["boot_id"].is_string() ||
            !response.contains("devices") || !response["devices"].is_array()) {
            qDebug() << "Failed to load device tree snapshot:"
                     << QString::fromStdString(response.value(
                            "message", "malformed daemon response"));
            return std::nullopt;
        }

        DeviceTreeSnapshotData snapshot;
        snapshot.revision = response["revision"].get<std::int64_t>();
        snapshot.bootId = response["boot_id"].get<std::string>();
        if (snapshot.revision < 0) {
            qDebug() << "Device tree snapshot has invalid revision";
            return std::nullopt;
        }

        QSet<int> ids;
        for (const auto& value : response["devices"]) {
            if (!value.is_object() || !value.contains("id") ||
                !value["id"].is_number_integer() ||
                !value.contains("attributes") || !value["attributes"].is_object()) {
                qDebug() << "Device tree snapshot contains malformed device";
                return std::nullopt;
            }
            DeviceTreeSnapshotEntry entry;
            fillDeviceFromJson(entry.device, value);
            if (entry.device.id <= 0 || ids.contains(entry.device.id)) {
                qDebug() << "Device tree snapshot contains invalid or duplicate id";
                return std::nullopt;
            }
            ids.insert(entry.device.id);
            for (auto it = value["attributes"].begin();
                 it != value["attributes"].end(); ++it) {
                if (!it.value().is_string()) {
                    qDebug() << "Device tree snapshot contains malformed attribute";
                    return std::nullopt;
                }
                entry.attributes.emplace(it.key(), it.value().get<std::string>());
            }
            snapshot.entries.push_back(std::move(entry));
        }
        if (snapshot.entries.empty()) {
            qDebug() << "Device tree snapshot is empty";
            return std::nullopt;
        }
        return snapshot;
    } catch (const nlohmann::json::exception& exception) {
        qDebug() << "Malformed device tree snapshot:"
                 << QString::fromStdString(exception.what());
        return std::nullopt;
    }
}

std::vector<DeviceInfo> DeviceTree::fetchChildDevices(int parentId, bool includeDisconnected) const
{
    std::vector<DeviceInfo> children;
    auto response = deviceClient().request({
        {"command", "device_children"},
        {"parent_id", parentId},
        {"include_disconnected", includeDisconnected}
    });
    if (!response.value("ok", false) || !response.contains("children") || !response["children"].is_array()) {
        qDebug() << "Failed to load device children:" << QString::fromStdString(response.value("message", "unknown daemon error"));
        return children;
    }

    for (const auto& childJson : response["children"]) {
        if (!childJson.is_object()) {
            continue;
        }
        DeviceInfo child{};
        fillDeviceFromJson(child, childJson);
        if (child.id != -1) {
            children.push_back(child);
        }
    }

    return children;
}

std::map<std::string, std::string> DeviceTree::fetchDeviceAttributes(int deviceId) const
{
    std::map<std::string, std::string> attributes;
    auto response = deviceClient().request({{"command", "device_attributes"}, {"device_id", deviceId}});
    if (!response.value("ok", false) || !response.contains("attributes") || !response["attributes"].is_object()) {
        qDebug() << "Failed to load device attributes:" << QString::fromStdString(response.value("message", "unknown daemon error"));
        return attributes;
    }

    for (auto it = response["attributes"].begin(); it != response["attributes"].end(); ++it) {
        if (it.value().is_string()) {
            attributes[it.key()] = it.value().get<std::string>();
        }
    }
    return attributes;
}

namespace {
QString connectedDevicesSummary(const nlohmann::json& blockers)
{
    QString summary;
    int shown = 0;
    for (const auto& blocker : blockers) {
        if (!blocker.is_object()) {
            continue;
        }
        summary += "\n- id=" + QString::number(blocker.value("device_id", 0)) +
                   " " + QString::fromStdString(blocker.value("devpath", ""));
        ++shown;
        if (shown >= 5) {
            summary += "\n- ...";
            break;
        }
    }
    return summary;
}

// A rule change that would restrict a CONNECTED dynamic device is rejected by
// the daemon before anything is stored. The refusal must tell the
// administrator that the affected devices have to be detached first.
QString ruleChangeRejectionMessage(const nlohmann::json& response,
                                   const QString& fallback)
{
    QString message = QString::fromStdString(response.value("message", ""));
    if (message.isEmpty()) {
        message = fallback;
    }
    if (response.contains("blocking_connected_devices") &&
        response["blocking_connected_devices"].is_array() &&
        !response["blocking_connected_devices"].empty()) {
        message += "\n\n" +
                   QLocalizationManager::getLang("[devices:ui][rule_blocking_devices]") +
                   connectedDevicesSummary(response["blocking_connected_devices"]);
    }
    return message;
}

// The rule was persisted. Report the consequences the administrator must know:
// present static hardware may trigger an incident immediately, and a device
// that was deactivated needs a reconnect or reboot to come back.
QString ruleChangeNotice(const nlohmann::json& response,
                         bool reactivatedDevice)
{
    QString notice;
    if (response.contains("static_device_incident") &&
        response["static_device_incident"].is_object()) {
        const auto& incident = response["static_device_incident"];
        if (!incident.value("reported", true)) {
            notice += QLocalizationManager::getLang(
                "[devices:ui][notice_static_unverified]");
        } else {
            notice += QLocalizationManager::getLang(
                "[devices:ui][notice_static_incident]");
            if (!incident.value("ok", true)) {
                notice += "\n" + QLocalizationManager::getLang(
                    "[devices:ui][notice_incident_delivery_unconfirmed]");
            }
        }
    }
    if (reactivatedDevice) {
        if (!notice.isEmpty()) {
            notice += "\n\n";
        }
        notice += QLocalizationManager::getLang("[devices:ui][notice_reactivated]");
    }
    return notice;
}

bool deviceWasEffectivelyBlocked(const DeviceInfo& device)
{
    return device.effective_control_level == "blocked";
}
}

bool DeviceTree::updateDeviceControlLevelRemote(int deviceId, const std::string& controlLevel, QString *errorMessage, QString *warningMessage, bool reactivatedDevice) const
{
    auto response = deviceClient().request({
        {"command", "device_update_control_level"},
        {"device_id", deviceId},
        {"control_level", controlLevel}
    });
    if (!response.value("ok", false)) {
        const QString message = ruleChangeRejectionMessage(
            response, QLocalizationManager::getLang("[devices:ui][error_update_control_level]"));
        if (errorMessage != nullptr) {
            *errorMessage = message;
        }
        qDebug() << "Failed to update device control level:" << message;
        return false;
    }
    if (warningMessage != nullptr) {
        *warningMessage = ruleChangeNotice(response, reactivatedDevice);
    }
    return true;
}

bool DeviceTree::updateDeviceIgnoreHierarchyRemote(int deviceId, bool ignoreHierarchy, QString *errorMessage, QString *warningMessage) const
{
    auto response = deviceClient().request({
        {"command", "device_update_ignore_hierarchy"},
        {"device_id", deviceId},
        {"ignore_hierarchy", ignoreHierarchy}
    });
    if (!response.value("ok", false)) {
        const QString message = ruleChangeRejectionMessage(
            response, QLocalizationManager::getLang("[devices:ui][error_update_rule_scope]"));
        if (errorMessage != nullptr) {
            *errorMessage = message;
        }
        qDebug() << "Failed to update ignore_hierarchy:" << message;
        return false;
    }
    if (warningMessage != nullptr) {
        *warningMessage = ruleChangeNotice(response, false);
    }
    return true;
}

bool DeviceTree::updateDeviceChildrenControlRemote(int deviceId,
                                                   const std::string& childrenControl,
                                                   QString *errorMessage,
                                                   QString *warningMessage) const
{
    auto response = deviceClient().request({
        {"command", "device_update_children_control"},
        {"device_id", deviceId},
        {"children_control", childrenControl}
    });
    if (!response.value("ok", false)) {
        const QString message = ruleChangeRejectionMessage(
            response, QLocalizationManager::getLang("[devices:ui][error_update_children_policy]"));
        if (errorMessage != nullptr) {
            *errorMessage = message;
        }
        return false;
    }
    if (warningMessage != nullptr) {
        *warningMessage = ruleChangeNotice(response, false);
    }
    return true;
}

bool DeviceTree::resetDeviceControlRemote(int deviceId, QString *errorMessage, QString *warningMessage, bool reactivatedDevice) const
{
    auto response = deviceClient().request({
        {"command", "device_reset_control"},
        {"device_id", deviceId}
    });
    if (!response.value("ok", false)) {
        const QString message = ruleChangeRejectionMessage(
            response, QLocalizationManager::getLang("[devices:ui][error_reset_rule]"));
        if (errorMessage != nullptr) {
            *errorMessage = message;
        }
        qDebug() << "Failed to reset device control:" << message;
        return false;
    }
    if (warningMessage != nullptr) {
        *warningMessage = ruleChangeNotice(response, reactivatedDevice);
    }
    return true;
}

bool DeviceTree::deleteDeviceRemote(int deviceId, QString *errorMessage) const
{
    auto response = deviceClient().request({{"command", "device_delete"}, {"device_id", deviceId}});
    if (!response.value("ok", false)) {
        const QString message = QString::fromStdString(response.value("message", "unknown daemon error"));
        if (errorMessage != nullptr) {
            *errorMessage = message;
        }
        qDebug() << "Failed to delete device:" << message;
        return false;
    }
    return true;
}

void DeviceTree::setupRefreshTimer()
{
    refreshTimer = new QTimer(this);
    refreshTimer->setInterval(5000);

    connect(refreshTimer, &QTimer::timeout,
            this, &DeviceTree::refreshIfTreeChanged);
    refreshTimer->start();
}

void DeviceTree::refreshIfTreeChanged()
{
    const std::optional<std::int64_t> revision = fetchTreeRevision();
    if (!revision.has_value())
    {
        return;
    }
    if (lastTreeRevision.has_value() && revision.value() == lastTreeRevision.value())
    {
        return;
    }

    refreshPreservingState();
}

void DeviceTree::scheduleDeviceTreeRefresh()
{
    refreshPreservingState();
}

void DeviceTree::scheduleFilterUpdate()
{
    if (filterTimer != nullptr)
    {
        filterTimer->start();
    }
}

void DeviceTree::onItemClicked(QTreeWidgetItem *item, int column)
{
    Q_UNUSED(column);

    // Получаем ID устройства из данных элемента
    if (item == nullptr)
    {
        return;
    }

    int deviceId = item->data(0, Qt::UserRole).toInt();

    // Получаем информацию об устройстве из базы данных
    DeviceInfo device = fetchDeviceById(deviceId);

    if (device.id != -1)
    {
        // Отправляем сигнал с данными устройства
        emit deviceClicked(device);
    }
}

void DeviceTree::showControlLevelContextMenu(const QPoint &position)
{
    QTreeWidgetItem *item = treeWidget->itemAt(position);
    if (item == nullptr || !item->data(0, Qt::UserRole).isValid())
    {
        return;
    }

    treeWidget->setCurrentItem(item);

    int deviceId = item->data(0, Qt::UserRole).toInt();
    const std::string currentBootId = getSystemBootId();
    bool canDelete = false;
    DeviceInfo device = fetchDeviceById(deviceId);
    if (device.id != -1)
    {
        canDelete = canDeleteDeviceSubtree(deviceId, currentBootId);
    }

    if (device.id == -1)
    {
        return;
    }

    QMenu menu(this);
    QMenu *controlMenu = menu.addMenu(QLocalizationManager::getLang("[devices:ui][menu_control_level]"));

    auto addControlAction = [&](const QString &title, const std::string &controlLevel)
    {
        QAction *action = controlMenu->addAction(title);
        action->setCheckable(true);
        action->setChecked(device.control_explicit && device.control_level == controlLevel);
        connect(action, &QAction::triggered, this, [this, deviceId, controlLevel]() {
            setDeviceControlLevel(deviceId, controlLevel);
        });
    };

    addControlAction(QLocalizationManager::getLang("[devices:ui][blocked]"), "blocked");
    addControlAction(QLocalizationManager::getLang("[devices:ui][allowed]"), "allowed");
    addControlAction(QLocalizationManager::getLang("[devices:ui][permanent]"), "permanent");
    addControlAction(QLocalizationManager::getLang("[devices:ui][ignored]"), "ignored");

    menu.addSeparator();
    QAction *ignoreHierarchyAction = menu.addAction(QLocalizationManager::getLang("[devices:ui][menu_system_wide]"));
    ignoreHierarchyAction->setCheckable(true);
    ignoreHierarchyAction->setChecked(device.ignore_hierarchy);
    connect(ignoreHierarchyAction, &QAction::triggered, this, [this, deviceId](bool checked) {
        setDeviceIgnoreHierarchy(deviceId, checked);
    });

    QMenu *childrenMenu = menu.addMenu(QLocalizationManager::getLang("[devices:ui][menu_children_policy]"));
    auto addChildrenAction = [&](const QString& title, const std::string& level) {
        QAction *action = childrenMenu->addAction(title);
        action->setCheckable(true);
        action->setChecked(device.children_control == level);
        connect(action, &QAction::triggered, this, [this, deviceId, level]() {
            setDeviceChildrenControl(deviceId, level);
        });
    };
    addChildrenAction(QLocalizationManager::getLang("[devices:ui][allow]"), "allow");
    addChildrenAction(QLocalizationManager::getLang("[devices:ui][deny]"), "deny");
    addChildrenAction(QLocalizationManager::getLang("[devices:ui][inherit]"), "inherit");

    QAction *resetControlAction = menu.addAction(QLocalizationManager::getLang("[devices:ui][menu_reset_to_inherit]"));
    resetControlAction->setEnabled(device.control_explicit);
    connect(resetControlAction, &QAction::triggered, this, [this, deviceId]() {
        resetDeviceControl(deviceId);
    });

    menu.addSeparator();
    QAction *copyDevpathAction = menu.addAction(QLocalizationManager::getLang("[devices:ui][menu_copy_devpath]"));
    copyDevpathAction->setEnabled(!device.devpath.empty());
    connect(copyDevpathAction, &QAction::triggered, this, [device]() {
        QApplication::clipboard()->setText(QString::fromStdString(device.devpath));
    });

    menu.addSeparator();
    QAction *deleteAction = menu.addAction(QLocalizationManager::getLang("[devices:ui][menu_delete]"));
    deleteAction->setEnabled(canDelete);
    const QString deviceName = item->text(0);
    connect(deleteAction, &QAction::triggered, this, [this, deviceId, deviceName]() {
        deleteDeviceFromDatabase(deviceId, deviceName);
    });

    menu.exec(treeWidget->viewport()->mapToGlobal(position));
}

void DeviceTree::setDeviceControlLevel(int deviceId, const std::string &controlLevel)
{
    if (deviceId <= 0)
    {
        return;
    }
    DeviceInfo device = fetchDeviceById(deviceId);
    if (device.id == -1)
    {
        return;
    }

    QString errorMessage;
    QString warningMessage;
    // A device that was effectively blocked is reactivated by this change: the
    // kernel-level deactivation is not reverted by a rule edit.
    const bool reactivated = deviceWasEffectivelyBlocked(device) && controlLevel != "blocked";
    bool updated = updateDeviceControlLevelRemote(deviceId, controlLevel, &errorMessage, &warningMessage, reactivated);
    if (updated)
    {
        device.control_level = controlLevel;
        device.control_explicit = true;
    }

    if (!updated)
    {
        QMessageBox::warning(this,
                             QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"),
                             errorMessage.isEmpty() ? QLocalizationManager::getLang("[devices:ui][error_update_control_level]") : errorMessage);
        qDebug() << "Failed to update control_level for device" << deviceId;
        return;
    }

    refreshPreservingState();
    if (!warningMessage.isEmpty())
    {
        QMessageBox::information(this, QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"), warningMessage);
    }
    emit deviceClicked(fetchDeviceById(deviceId));
}

void DeviceTree::setDeviceIgnoreHierarchy(int deviceId, bool ignoreHierarchy)
{
    if (deviceId <= 0)
    {
        return;
    }

    QString errorMessage;
    QString warningMessage;
    if (!updateDeviceIgnoreHierarchyRemote(deviceId, ignoreHierarchy, &errorMessage, &warningMessage))
    {
        QMessageBox::warning(this,
                             QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"),
                             errorMessage.isEmpty() ? QLocalizationManager::getLang("[devices:ui][error_update_rule_scope]") : errorMessage);
        return;
    }

    refreshPreservingState();
    if (!warningMessage.isEmpty())
    {
        QMessageBox::information(this, QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"), warningMessage);
    }
    emit deviceClicked(fetchDeviceById(deviceId));
}

void DeviceTree::setDeviceChildrenControl(int deviceId, const std::string &childrenControl)
{
    if (deviceId <= 0) {
        return;
    }
    QString errorMessage;
    QString warningMessage;
    if (!updateDeviceChildrenControlRemote(
            deviceId, childrenControl, &errorMessage, &warningMessage)) {
        QMessageBox::warning(
            this,
            QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"),
            errorMessage.isEmpty()
                ? QLocalizationManager::getLang("[devices:ui][error_update_children_policy]")
                : errorMessage);
        return;
    }
    refreshPreservingState();
    if (!warningMessage.isEmpty()) {
        QMessageBox::information(this, QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"), warningMessage);
    }
    emit deviceClicked(fetchDeviceById(deviceId));
}

void DeviceTree::resetDeviceControl(int deviceId)
{
    if (deviceId <= 0)
    {
        return;
    }

    QString errorMessage;
    QString warningMessage;
    const DeviceInfo device = fetchDeviceById(deviceId);
    const bool reactivated = device.id != -1 && deviceWasEffectivelyBlocked(device);
    if (!resetDeviceControlRemote(deviceId, &errorMessage, &warningMessage, reactivated))
    {
        QMessageBox::warning(this,
                             QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"),
                             errorMessage.isEmpty() ? QLocalizationManager::getLang("[devices:ui][error_reset_rule]") : errorMessage);
        return;
    }

    refreshPreservingState();
    if (!warningMessage.isEmpty())
    {
        QMessageBox::information(this, QLocalizationManager::getLang("[devices:ui][dialog_device_control_title]"), warningMessage);
    }
    emit deviceClicked(fetchDeviceById(deviceId));
}

bool DeviceTree::canDeleteDevice(const DeviceInfo& device)
{
    if (device.id <= 0 || device.id == 1 || device.parent_id <= 0)
    {
        return false;
    }

    if (device.boot_id == "-1")
    {
        return false;
    }

    const std::string currentBootId = getSystemBootId();
    if (currentBootId.empty())
    {
        return false;
    }

    return device.boot_id != currentBootId;
}

bool DeviceTree::canDeleteDeviceSubtree(int deviceId, const std::string &currentBootId)
{
    if (currentBootId.empty())
    {
        return false;
    }

    DeviceInfo device = fetchDeviceById(deviceId);
    if (device.id <= 0 || device.id == 1 || device.parent_id <= 0 ||
        device.boot_id == "-1" || device.boot_id == currentBootId)
    {
        return false;
    }

    const std::vector<DeviceInfo> children = fetchChildDevices(deviceId, true);
    for (const DeviceInfo &child : children)
    {
        if (!canDeleteDeviceSubtree(child.id, currentBootId))
        {
            return false;
        }
    }

    return true;
}

void DeviceTree::deleteDeviceFromDatabase(int deviceId, const QString &deviceName)
{
    DeviceInfo device = fetchDeviceById(deviceId);

    if (device.id == -1)
    {
        refreshPreservingState();
        return;
    }

    if (!canDeleteDevice(device))
    {
        QMessageBox::warning(this,
                             QLocalizationManager::getLang("[devices:ui][dialog_delete_device_title]"),
                             QLocalizationManager::getLang("[devices:ui][delete_forbidden]"));
        return;
    }

    const QMessageBox::StandardButton answer =
        QMessageBox::question(this,
                              QLocalizationManager::getLang("[devices:ui][dialog_delete_device_title]"),
                              QLocalizationManager::getLang("[devices:ui][delete_confirm]").arg(deviceName),
                              QMessageBox::Yes | QMessageBox::No,
                              QMessageBox::No);

    if (answer != QMessageBox::Yes)
    {
        return;
    }

    const std::string currentBootId = getSystemBootId();
    device = fetchDeviceById(deviceId);
    bool deleted = false;
    QString errorMessage;
    if (device.id != -1 && canDeleteDeviceSubtree(deviceId, currentBootId))
    {
        deleted = deleteDeviceRemote(deviceId, &errorMessage);
    }

    if (!deleted)
    {
        QMessageBox::warning(this,
                             QLocalizationManager::getLang("[devices:ui][dialog_delete_device_title]"),
                             errorMessage.isEmpty()
                                 ? QLocalizationManager::getLang("[devices:ui][delete_failed]")
                                 : errorMessage);
        refreshPreservingState();
        return;
    }

    refreshPreservingState();
}
// Функция для получения времени старта ОС
std::string DeviceTree::getSystemBootId()
{
    const auto response = deviceClient().request({{"command", "boot_id"}});
    if (!response.value("ok", false)) {
        qDebug() << "Failed to load boot_id:" << QString::fromStdString(response.value("message", "unknown daemon error"));
        return "";
    }
    return response.value("boot_id", "");
}

// Проверка, совпадает ли время старта устройства с временем старта ОС
bool DeviceTree::isDeviceBootIdValid(const DeviceInfo &device,
                                     const std::string &currentBootId)
{
    static std::string systemBootId;
    if (!currentBootId.empty()) {
        return device.boot_id == currentBootId || device.boot_id == "-1";
    }
    if (systemBootId.empty()) {
        systemBootId = getSystemBootId();
    }

    // Сравниваем boot_id с временем старта системы
    // Или на равенство -1 (для предустановленных устройств)
    return device.boot_id == systemBootId || device.boot_id == "-1";
}

bool DeviceTree::filterActive() const
{
    const QString mode = quickFilterCombo == nullptr
        ? QStringLiteral("all")
        : quickFilterCombo->currentData().toString();
    return !searchEdit->text().trimmed().isEmpty() || mode != "all";
}

bool DeviceTree::itemMatchesFilter(QTreeWidgetItem *item) const
{
    if (item == nullptr || !item->data(0, Qt::UserRole).isValid())
    {
        return false;
    }

    const QString query = searchEdit == nullptr ? QString() : searchEdit->text().trimmed();
    if (!query.isEmpty())
    {
        const QString haystack =
            item->text(0) + "\n" +
            item->text(1) + "\n" +
            item->data(0, RoleSubsystem).toString() + "\n" +
            item->data(0, RoleDevpath).toString() + "\n" +
            item->toolTip(0);
        if (!haystack.contains(query, Qt::CaseInsensitive))
        {
            return false;
        }
    }

    const QString mode = quickFilterCombo == nullptr
        ? QStringLiteral("all")
        : quickFilterCombo->currentData().toString();
    if (mode == "all")
    {
        return true;
    }

    const QString subsystem = item->data(0, RoleSubsystem).toString();
    const QString effectiveControl = item->data(0, RoleEffectiveControl).toString();
    if (mode == "blocked")
    {
        return effectiveControl == "blocked";
    }
    if (mode == "permanent")
    {
        return effectiveControl == "permanent";
    }
    if (mode == "usb")
    {
        return subsystem == "usb" || subsystem == "usbmisc";
    }
    if (mode == "block")
    {
        return subsystem == "block";
    }
    if (mode == "history")
    {
        return !item->data(0, RoleBootValid).toBool();
    }

    return true;
}

bool DeviceTree::applyFilterToItem(QTreeWidgetItem *item, int &totalCount, int &visibleCount)
{
    if (item == nullptr)
    {
        return false;
    }

    const bool hasDevice = item->data(0, Qt::UserRole).isValid();
    if (hasDevice)
    {
        ++totalCount;
    }

    const bool selfMatches = !filterActive() || itemMatchesFilter(item);
    bool childMatches = false;
    for (int i = 0; i < item->childCount(); ++i)
    {
        childMatches = applyFilterToItem(item->child(i), totalCount, visibleCount) || childMatches;
    }

    const bool showItem = !filterActive() || selfMatches || childMatches;
    item->setHidden(!showItem);
    if (showItem && hasDevice)
    {
        ++visibleCount;
    }
    if (filterActive() && childMatches)
    {
        item->setExpanded(true);
    }

    return showItem && hasDevice;
}

void DeviceTree::applyDeviceFilter()
{
    if (treeWidget == nullptr)
    {
        return;
    }

    const bool active = filterActive();
    const bool historyFilter = quickFilterCombo != nullptr &&
        quickFilterCombo->currentData().toString() == "history";
    const bool includeDisconnected = historyFilter ||
        (chkShowHistory != nullptr && chkShowHistory->isChecked());
    if ((active && !fullSnapshotLoaded) ||
        (fullSnapshotLoaded && snapshotIncludesDisconnected != includeDisconnected)) {
        refreshPreservingState(active);
        return;
    }

    int totalCount = 0;
    int visibleCount = 0;
    treeWidget->setUpdatesEnabled(false);
    for (int i = 0; i < treeWidget->topLevelItemCount(); ++i)
    {
        applyFilterToItem(treeWidget->topLevelItem(i), totalCount, visibleCount);
    }
    treeWidget->setUpdatesEnabled(true);

    if (filterStatsLabel != nullptr)
    {
        filterStatsLabel->setText(QString("%1/%2").arg(visibleCount).arg(totalCount));
        filterStatsLabel->setToolTip(active
            ? QLocalizationManager::getLang("[devices:ui][filter_stats_filtered]")
            : QLocalizationManager::getLang("[devices:ui][filter_stats_total]"));
    }
}

QIcon DeviceTree::deviceIcon(const DeviceInfo &device,
                             const DeviceAttributes &attributes) const
{
    auto themeIcon = [](std::initializer_list<const char *> names) -> QIcon
    {
        for (const char *name : names)
        {
            if (QIcon::hasThemeIcon(QString::fromLatin1(name)))
            {
                return QIcon::fromTheme(QString::fromLatin1(name));
            }
        }

        return QIcon();
    };

    auto attributeIsTrue = [&attributes](const std::string &name) -> bool
    {
        const std::string value = deviceAttribute(attributes, name, "");

        return value == "1" ||
               value == "true" ||
               value == "yes";
    };

    /*
     * Специальные виртуальные узлы FIC.
     */

    if (device.subsystem == "__computer__")
    {
        QIcon icon = themeIcon({
            "computer",
            "computer-desktop",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_ComputerIcon)
            : icon;
    }

    if (device.subsystem == "__cpu__" || device.subsystem == "cpu")
    {
        QIcon icon = themeIcon({
            "cpu",
            "processor",
            "computer",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DesktopIcon)
            : icon;
    }

    if (device.subsystem == "__board__" || device.subsystem == "board")
    {
        QIcon icon = themeIcon({
            "computer",
            "computer-desktop",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_ComputerIcon)
            : icon;
    }

    if (device.subsystem == "__memory__" || device.subsystem == "memory")
    {
        QIcon icon = themeIcon({
            "memory",
            "computer",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DriveFDIcon)
            : icon;
    }

    if (device.subsystem == "__udev__")
    {
        QIcon icon = themeIcon({
            "folder",
            "applications-system",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DirIcon)
            : icon;
    }

    if (device.subsystem == "__virtual__")
    {
        QIcon icon = themeIcon({
            "computer-symbolic",
            "computer",
            "folder-remote"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DirLinkIcon)
            : icon;
    }

    if (device.subsystem == "__pci__")
    {
        QIcon icon = themeIcon({
            "computer",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_ComputerIcon)
            : icon;
    }

    /*
     * Input.
     *
     * Для input-устройств имя subsystem само по себе недостаточно:
     * мышь, клавиатура, touchpad и gamepad все будут subsystem=input.
     *
     * Поэтому используем свойства udev.
     */

    if (device.subsystem == "input")
    {
        if (attributeIsTrue("ID_INPUT_MOUSE"))
        {
            QIcon icon = themeIcon({
                "input-mouse",
                "preferences-desktop-mouse",
                "mouse"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (attributeIsTrue("ID_INPUT_TOUCHPAD"))
        {
            QIcon icon = themeIcon({
                "input-touchpad",
                "preferences-desktop-touchpad",
                "input-mouse"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (attributeIsTrue("ID_INPUT_KEYBOARD"))
        {
            QIcon icon = themeIcon({
                "input-keyboard",
                "preferences-desktop-keyboard",
                "keyboard"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (attributeIsTrue("ID_INPUT_JOYSTICK"))
        {
            QIcon icon = themeIcon({
                "input-gaming",
                "applications-games",
                "gamepad"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (attributeIsTrue("ID_INPUT_TABLET"))
        {
            QIcon icon = themeIcon({
                "input-tablet",
                "preferences-desktop-tablet"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (attributeIsTrue("ID_INPUT_TOUCHSCREEN"))
        {
            QIcon icon = themeIcon({
                "input-touchscreen",
                "input-tablet",
                "input-mouse"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        QIcon icon = themeIcon({
            "input-mouse",
            "input-keyboard",
            "preferences-desktop-peripherals"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_FileIcon)
            : icon;
    }

    /*
     * Block devices.
     */

    if (device.subsystem == "block")
    {
        const std::string devtype =
            deviceAttribute(attributes, "DEVTYPE", "");

        const std::string bus =
            deviceAttribute(attributes, "ID_BUS", "");

        const std::string driveFlash =
            deviceAttribute(attributes, "ID_DRIVE_FLASH", "");

        const std::string driveThumb =
            deviceAttribute(attributes, "ID_DRIVE_THUMB", "");

        const std::string cdrom =
            deviceAttribute(attributes, "ID_CDROM", "");

        if (cdrom == "1")
        {
            QIcon icon = themeIcon({
                "drive-optical",
                "media-optical",
                "media-optical-dvd"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (bus == "usb" ||
            driveFlash == "1" ||
            driveThumb == "1")
        {
            QIcon icon = themeIcon({
                "drive-removable-media-usb",
                "drive-removable-media",
                "media-flash"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (devtype == "partition")
        {
            QIcon icon = themeIcon({
                "drive-harddisk",
                "media-flash"
            });

            return icon.isNull()
                ? style()->standardIcon(QStyle::SP_DriveHDIcon)
                : icon;
        }

        QIcon icon = themeIcon({
            "drive-harddisk",
            "drive-harddisk-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DriveHDIcon)
            : icon;
    }

    /*
     * USB.
     */

    if (device.subsystem == "usb" ||
        device.subsystem == "usbmisc")
    {
        /*
         * У тебя generateNodeName() уже использует USB class/interface
         * для определения printer/scanner/storage/HID.
         */

        const std::string devtype =
            deviceAttribute(attributes, "DEVTYPE", "");

        const std::string interfaceClass =
            deviceAttribute(attributes, "ID_USB_INTERFACE_NUM", "");

        const std::string usbInterfaces =
            deviceAttribute(attributes, "ID_USB_INTERFACES", "");

        const std::string devname =
            deviceAttribute(attributes, "DEVNAME", "");

        /*
         * USB printer.
         *
         * usbmisc /dev/usb/lp* у тебя уже отдельно распознаётся
         * при генерации названия.
         */
        if (devname.rfind("/dev/usb/lp", 0) == 0)
        {
            QIcon icon = themeIcon({
                "printer",
                "printer-network"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        /*
         * ID_USB_INTERFACES имеет вид наподобие:
         *
         * :030101:
         * :080650:
         *
         * 03 = HID
         * 07 = printer
         * 08 = storage
         */

        if (usbInterfaces.find(":07") != std::string::npos)
        {
            QIcon icon = themeIcon({
                "printer",
                "printer-network"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (usbInterfaces.find(":08") != std::string::npos)
        {
            QIcon icon = themeIcon({
                "drive-removable-media-usb",
                "drive-removable-media"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (usbInterfaces.find(":03") != std::string::npos)
        {
            QIcon icon = themeIcon({
                "input-mouse",
                "input-keyboard",
                "preferences-desktop-peripherals"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        Q_UNUSED(devtype);
        Q_UNUSED(interfaceClass);

        QIcon icon = themeIcon({
            "drive-removable-media-usb",
            "usb",
            "media-removable"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DriveNetIcon)
            : icon;
    }

    /*
     * Network.
     */

    if (device.subsystem == "net")
    {
        const std::string type =
            deviceAttribute(attributes, "ID_NET_DRIVER", "");

        const std::string wlan =
            deviceAttribute(attributes, "DEVTYPE", "");

        if (wlan == "wlan" ||
            type.find("wifi") != std::string::npos ||
            type.find("wlan") != std::string::npos)
        {
            QIcon icon = themeIcon({
                "network-wireless",
                "network-wireless-signal-excellent",
                "network-transmit-receive"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        QIcon icon = themeIcon({
            "network-wired",
            "network-transmit-receive",
            "network-workgroup"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DriveNetIcon)
            : icon;
    }

    /*
     * Sound.
     */

    if (device.subsystem == "sound")
    {
        QIcon icon = themeIcon({
            "audio-card",
            "audio-speakers",
            "multimedia-volume-control"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_FileIcon)
            : icon;
    }

    /*
     * Camera / video.
     */

    if (device.subsystem == "video4linux")
    {
        QIcon icon = themeIcon({
            "camera-web",
            "camera-video",
            "camera-photo"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_FileIcon)
            : icon;
    }

    /*
     * Bluetooth.
     */

    if (device.subsystem == "bluetooth")
    {
        QIcon icon = themeIcon({
            "bluetooth",
            "preferences-system-bluetooth"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_FileIcon)
            : icon;
    }

    /*
     * HID raw.
     */

    if (device.subsystem == "hidraw" ||
        device.subsystem == "hid")
    {
        QIcon icon = themeIcon({
            "input-mouse",
            "input-keyboard",
            "preferences-desktop-peripherals"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_FileIcon)
            : icon;
    }

    /*
     * PCI.
     */

    if (device.subsystem == "pci")
    {
        const std::string pciClass =
            deviceAttribute(attributes, "PCI_CLASS", "");

        /*
         * PCI class:
         * 01xxxx = mass storage
         * 02xxxx = network
         * 03xxxx = display
         * 04xxxx = multimedia
         * 0C03xx = USB controller
         */

        std::string normalized = pciClass;

        if (normalized.rfind("0x", 0) == 0 ||
            normalized.rfind("0X", 0) == 0)
        {
            normalized.erase(0, 2);
        }

        if (normalized.rfind("01", 0) == 0)
        {
            QIcon icon = themeIcon({
                "drive-harddisk",
                "drive-harddisk-system"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (normalized.rfind("02", 0) == 0)
        {
            QIcon icon = themeIcon({
                "network-wired",
                "network-workgroup"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (normalized.rfind("03", 0) == 0)
        {
            QIcon icon = themeIcon({
                "video-display",
                "computer"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (normalized.rfind("04", 0) == 0)
        {
            QIcon icon = themeIcon({
                "audio-card",
                "multimedia-volume-control"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        if (normalized.rfind("0C03", 0) == 0 ||
            normalized.rfind("0c03", 0) == 0)
        {
            QIcon icon = themeIcon({
                "drive-removable-media-usb",
                "usb"
            });

            if (!icon.isNull())
            {
                return icon;
            }
        }

        QIcon icon = themeIcon({
            "computer",
            "preferences-system"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_ComputerIcon)
            : icon;
    }

    /*
     * Остальные распространённые subsystem.
     */

    if (device.subsystem == "tty")
    {
        QIcon icon = themeIcon({
            "utilities-terminal",
            "computer"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_FileIcon)
            : icon;
    }

    if (device.subsystem == "scsi")
    {
        QIcon icon = themeIcon({
            "drive-harddisk",
            "drive-removable-media"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_DriveHDIcon)
            : icon;
    }

    if (device.subsystem == "drm")
    {
        QIcon icon = themeIcon({
            "video-display",
            "computer"
        });

        return icon.isNull()
            ? style()->standardIcon(QStyle::SP_ComputerIcon)
            : icon;
    }

    /*
     * Универсальный fallback.
     */

    QIcon icon = themeIcon({
        "device-notifier",
        "preferences-desktop-peripherals",
        "computer"
    });

    return icon.isNull()
        ? style()->standardIcon(QStyle::SP_FileIcon)
        : icon;
}

void DeviceTree::setupTreeItemMetadata(
    QTreeWidgetItem *item,
    const DeviceInfo &device,
    const DeviceAttributes &attributes,
    const std::string &currentBootId)
{
    if (item == nullptr)
    {
        return;
    }

    const std::string effectiveLevel =
        device.effective_control_level.empty()
            ? device.control_level
            : device.effective_control_level;

    item->setData(
        0,
        RoleSubsystem,
        QString::fromStdString(device.subsystem));

    item->setData(
        0,
        RoleDevpath,
        QString::fromStdString(device.devpath));

    item->setData(
        0,
        RoleEffectiveControl,
        QString::fromStdString(effectiveLevel));

    item->setData(
        0,
        RoleConnected,
        device.connected);

    item->setData(
        0,
        RoleBootValid,
        isDeviceBootIdValid(device, currentBootId));

    item->setIcon(0, deviceIcon(device, attributes));
}

std::string DeviceTree::generateNodeName(const DeviceInfo &device,
                                         const DeviceAttributes &attributes)
{
    std::string device_name = "[" + device.subsystem + "] [" + compactDevpathLabel(device.devpath) + "]";
    if (device.subsystem == "__computer__")
    {
        char hostname[256];
        if (gethostname(hostname, sizeof(hostname)) == 0)
        {
            device_name = QLocalizationManager::getLang("[devices:ui][node_computer_hostname]").arg(QString::fromStdString(hostname)).toStdString();
        }
        else
        {
            device_name = QLocalizationManager::getLang("[devices:ui][node_computer]").toStdString();
        }
        return device_name;
    }
    if (device.subsystem == "__cpu__")
    {
        device_name = QLocalizationManager::getLang("[devices:ui][node_processors]").toStdString();
        return device_name;
    }
    if (device.subsystem == "__board__")
    {
        device_name = QLocalizationManager::getLang("[devices:ui][node_boards]").toStdString();
        return device_name;
    }
    if (device.subsystem == "__memory__")
    {
        device_name = QLocalizationManager::getLang("[devices:ui][node_memory]").toStdString();
        return device_name;
    }
    if (device.subsystem == "__virtual__")
    {
        device_name = QLocalizationManager::getLang("[devices:ui][node_virtual]").arg(QString::fromStdString(compactDevpathLabel(device.devpath))).toStdString();
        return device_name;
    }
    if (device.subsystem == "cpu")
    {
        std::string model_name = deviceAttribute(attributes, "Model name", QLocalizationManager::getLang("[devices:ui][device_unknown_model]").toStdString());
        device_name = QLocalizationManager::getLang("[devices:ui][node_processor]").arg(QString::fromStdString(model_name)).toStdString();
        return device_name;
    }
    if (device.subsystem == "board")
    {
        std::string manufacturer = deviceAttribute(attributes, "Manufacturer", QLocalizationManager::getLang("[devices:ui][device_unknown_manufacturer]").toStdString());
        std::string product_name = deviceAttribute(attributes, "Product Name", QLocalizationManager::getLang("[devices:ui][device_unknown_product]").toStdString());
        device_name = QLocalizationManager::getLang("[devices:ui][node_board]").arg(QString::fromStdString(manufacturer), QString::fromStdString(product_name)).toStdString();
        return device_name;
    }
    if (device.subsystem == "memory")
    {
        std::string manufacturer = deviceAttribute(attributes, "Manufacturer", QLocalizationManager::getLang("[devices:ui][device_unknown_manufacturer]").toStdString());
        std::string size = deviceAttribute(attributes, "Size", QLocalizationManager::getLang("[devices:ui][device_unknown_size]").toStdString());
        std::string locator = deviceAttribute(attributes, "Locator", QLocalizationManager::getLang("[devices:ui][device_unknown_locator]").toStdString());
        std::string serial_number = deviceAttribute(attributes, "Serial Number", QLocalizationManager::getLang("[devices:ui][device_unknown_serial]").toStdString());
        device_name = QLocalizationManager::getLang("[devices:ui][node_memory_module]").arg(QString::fromStdString(manufacturer), QString::fromStdString(serial_number), QString::fromStdString(size), QString::fromStdString(locator)).toStdString();
        return device_name;
    }
    if (device.subsystem == "__udev__")
    {
        device_name = QLocalizationManager::getLang("[devices:ui][node_kernel_devices]").toStdString();
        return device_name;
    }
    if (device.subsystem == "__pci__")
    {
        device_name = QLocalizationManager::getLang("[devices:ui][node_pci_bridge]").toStdString();
        return device_name;
    }
    /*pci*/
    if (device.subsystem == "pci")
    {
        std::string pci_class = deviceAttribute(attributes, "PCI_CLASS", "");
        std::string pci_id = deviceAttribute(attributes, "PCI_ID", "");
        std::string pci_class_prepared = normalizePciClassKey(pci_class);
        std::string pci_device_info = localizeDeviceClass("pci", pci_class_prepared);
        device_name = pci_device_info.empty() ? "[PCI] class " + pci_class_prepared : pci_device_info;
        if (!pci_id.empty())
        {
            device_name += " [" + pci_id + "]";
        }
        return device_name;
    }
    if (device.subsystem == "usb")
    {
        const std::string devtype = deviceAttribute(attributes, "DEVTYPE", "");
        const std::string vendor = firstNonEmpty({
            deviceAttribute(attributes, "ID_VENDOR", ""),
            deviceAttribute(attributes, "ID_USB_VENDOR", ""),
            deviceAttribute(attributes, "ID_VENDOR_FROM_DATABASE", "")
        });
        const std::string model = firstNonEmpty({
            deviceAttribute(attributes, "ID_MODEL", ""),
            deviceAttribute(attributes, "ID_USB_MODEL", ""),
            deviceAttribute(attributes, "ID_MODEL_FROM_DATABASE", "")
        });
        const std::string serial = firstNonEmpty({
            deviceAttribute(attributes, "ID_SERIAL_SHORT", ""),
            deviceAttribute(attributes, "ID_USB_SERIAL_SHORT", "")
        });
        const std::string interface = deviceAttribute(attributes, "INTERFACE", "");
        const std::string function = usbFunctionLabel(firstNonEmpty({
            deviceAttribute(attributes, "FIC_USB_FUNCTION", ""),
            usbFunctionFromInterface(interface)
        }));
        std::string type = devtype == "usb_interface"
            ? interface
            : deviceAttribute(attributes, "TYPE", "");
        if (type.empty()) {
            type = interface;
        }
        std::string usb_class_prepared = normalizeUsbTypeKey(type);
        std::string usb_class_info = localizeDeviceClass("usb", usb_class_prepared);

        if (devtype == "usb_device") {
            std::string name = QLocalizationManager::getLang("[devices:ui][node_usb_device]").toStdString();
            name += joinBracketParts({firstNonEmpty({vendor + (vendor.empty() || model.empty() ? "" : " ") + model,
                                                     vendor,
                                                     model,
                                                     usb_class_info}),
                                      serial,
                                      compactDevpathLabel(device.devpath)});
            return name;
        }

        if (devtype == "usb_interface") {
            std::string name = QLocalizationManager::getLang("[devices:ui][node_usb_interface]").toStdString();
            name += joinBracketParts({firstNonEmpty({function, usb_class_info}),
                                      firstNonEmpty({model, vendor}),
                                      interface,
                                      compactDevpathLabel(device.devpath)});
            return name;
        }

        std::string name = "USB";
        name += joinBracketParts({firstNonEmpty({function, usb_class_info, usb_class_prepared}),
                                  firstNonEmpty({model, vendor}),
                                  compactDevpathLabel(device.devpath)});
        return name;
    }
    if (device.subsystem == "usbmisc")
    {
        const std::string devname = deviceAttribute(attributes, "DEVNAME", "");
        std::string name = QLocalizationManager::getLang("[devices:ui][node_usb_device]").toStdString();
        if (devname.rfind("/dev/usb/lp", 0) == 0) {
            name = QLocalizationManager::getLang("[devices:ui][node_usb_printer]").toStdString();
        }
        name += joinBracketParts({firstNonEmpty({devname, compactDevpathLabel(device.devpath)})});
        return name;
    }
    if (device.subsystem == "block")
    {
        std::string major_digit = deviceAttribute(attributes, "MAJOR", "");
        std::string minor_digit = deviceAttribute(attributes, "MINOR", "");

        if (major_digit.empty() || minor_digit.empty())
        {
            device_name = QLocalizationManager::getLang("[devices:ui][node_block_missing_ids]").toStdString();
            return device_name;
        }

        int major_num = 0;
        int minor_num = 0;

        try
        {
            major_num = std::stoi(major_digit);
            minor_num = std::stoi(minor_digit);
        }
        catch (const std::exception &)
        {
            device_name = QLocalizationManager::getLang("[devices:ui][node_block_invalid_ids]").arg(QString::fromStdString(major_digit), QString::fromStdString(minor_digit)).toStdString();
            return device_name;
        }

        std::string major;
        std::string minor;

        auto alphaSuffix = [](int index)
        {
            // 0 -> a
            // 1 -> b
            // ...
            // 25 -> z
            // 26 -> aa
            // 27 -> ab
            std::string result;
            index++;

            while (index > 0)
            {
                index--;
                result.insert(result.begin(), char('a' + (index % 26)));
                index /= 26;
            }

            return result;
        };

        auto makeSdName = [&](int disk_index, int partition_num)
        {
            std::string name = "sd" + alphaSuffix(disk_index);

            if (partition_num == 0)
            {
                return QLocalizationManager::getLang("[devices:ui][node_disk]").arg(QString::fromStdString(name)).toStdString();
            }

            return QLocalizationManager::getLang("[devices:ui][node_partition]").arg(QString::fromStdString(name), QString::number(partition_num)).toStdString();
        };

        auto makeHdName = [&](int disk_index, int partition_num)
        {
            std::string name = "hd" + alphaSuffix(disk_index);

            if (partition_num == 0)
            {
                return QLocalizationManager::getLang("[devices:ui][node_disk]").arg(QString::fromStdString(name)).toStdString();
            }

            return QLocalizationManager::getLang("[devices:ui][node_partition]").arg(QString::fromStdString(name), QString::number(partition_num)).toStdString();
        };

        auto makeMmcName = [&](int minor_num)
        {
            // Для MMC обычно:
            // minor = device * 8 + partition
            // 0 -> mmcblk0
            // 1 -> mmcblk0p1
            // 8 -> mmcblk1
            int disk_num = minor_num / 8;
            int partition_num = minor_num % 8;

            std::string name = "mmcblk" + std::to_string(disk_num);

            if (partition_num == 0)
            {
                return QLocalizationManager::getLang("[devices:ui][node_disk]").arg(QString::fromStdString(name)).toStdString();
            }

            return QLocalizationManager::getLang("[devices:ui][node_partition]").arg(QString::fromStdString(name), "p" + QString::number(partition_num)).toStdString();
        };

        auto makeIdeName = [&](int first_disk_index)
        {
            // Для IDE major обычно содержит два диска.
            // minor 0..63   -> первый диск
            // minor 64..127 -> второй диск
            int disk_offset = minor_num / 64;
            int partition_num = minor_num % 64;
            int disk_index = first_disk_index + disk_offset;

            return makeHdName(disk_index, partition_num);
        };

        auto isScsiDiskMajor = [](int major_num)
        {
            return major_num == 8 ||
                   (major_num >= 65 && major_num <= 71) ||
                   (major_num >= 128 && major_num <= 135);
        };

        auto scsiDiskBaseIndex = [](int major_num)
        {
            if (major_num == 8)
            {
                return 0;
            }

            if (major_num >= 65 && major_num <= 71)
            {
                return 16 + (major_num - 65) * 16;
            }

            if (major_num >= 128 && major_num <= 135)
            {
                return 128 + (major_num - 128) * 16;
            }

            return 0;
        };

        if (isScsiDiskMajor(major_num))
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_scsi]").toStdString();

            // Для sd-дисков:
            // minor = disk * 16 + partition
            int disk_index = scsiDiskBaseIndex(major_num) + minor_num / 16;
            int partition_num = minor_num % 16;

            minor = makeSdName(disk_index, partition_num);
        }
        else if (major_num == 1)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ram]").toStdString();
            minor = "/dev/ram" + std::to_string(minor_num);
        }
        else if (major_num == 2)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_floppy]").toStdString();
            minor = "/dev/fd" + std::to_string(minor_num);
        }
        else if (major_num == 3)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(0); // hda, hdb
        }
        else if (major_num == 7)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_loop]").toStdString();
            minor = "/dev/loop" + std::to_string(minor_num);
        }
        else if (major_num == 9)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_md]").toStdString();
            minor = "/dev/md" + std::to_string(minor_num);
        }
        else if (major_num == 11)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_cdrom]").toStdString();
            minor = "/dev/sr" + std::to_string(minor_num);
        }
        else if (major_num == 22)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(2); // hdc, hdd
        }
        else if (major_num == 33)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(4); // hde, hdf
        }
        else if (major_num == 34)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(6); // hdg, hdh
        }
        else if (major_num == 43)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_nbd]").toStdString();
            minor = "/dev/nbd" + std::to_string(minor_num);
        }
        else if (major_num == 56)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(8); // hdi, hdj
        }
        else if (major_num == 57)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(10); // hdk, hdl
        }
        else if (major_num == 88)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(12); // hdm, hdn
        }
        else if (major_num == 89)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(14); // hdo, hdp
        }
        else if (major_num == 90)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(16); // hdq, hdr
        }
        else if (major_num == 91)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_ide]").toStdString();
            minor = makeIdeName(18); // hds, hdt
        }
        else if (major_num == 179)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_mmc]").toStdString();
            minor = makeMmcName(minor_num);
        }
        else if (major_num == 202)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_xen]").toStdString();
            minor = QLocalizationManager::getLang("[devices:ui][node_minor_xen]").arg(minor_num).toStdString();
        }
        else if (major_num == 253)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_dm]").toStdString();
            minor = "/dev/dm-" + std::to_string(minor_num);
        }
        else if (major_num == 259)
        {
            major = QLocalizationManager::getLang("[devices:ui][node_major_extended]").toStdString();
            minor = QLocalizationManager::getLang("[devices:ui][node_block_unknown_name]").arg(QString::fromStdString(major_digit), QString::fromStdString(minor_digit)).toStdString();
        }
        else
        {
            major = QLocalizationManager::getLang("[devices:ui][node_block_unknown_major]").arg(QString::fromStdString(major_digit)).toStdString();
            minor = "minor " + minor_digit;
        }

        device_name = "[" + major + "] [" + minor + "]";
        return device_name;
    }
    // Заглушка: используем только devpath
    // В будущем можно добавить дополнительную информацию
    return device_name;
}

void DeviceTree::setupControlLevelColumn(QTreeWidgetItem *item, const DeviceInfo &device)
{
    if (item == nullptr)
    {
        return;
    }

    QString text;
    QString tooltip;
    QColor color;
    QStyle::StandardPixmap icon = QStyle::SP_MessageBoxInformation;
    bool emphasize = false;

    const std::string effectiveLevel = device.effective_control_level.empty()
        ? device.control_level
        : device.effective_control_level;

    if (effectiveLevel == "blocked")
    {
        text = QLocalizationManager::getLang("[devices:ui][status_blocked]");
        tooltip = QLocalizationManager::getLang("[devices:ui][tooltip_blocked]");
        color = QColor(180, 44, 44);
        icon = QStyle::SP_DialogCancelButton;
        emphasize = true;
    }
    else if (effectiveLevel == "allowed")
    {
        text = QLocalizationManager::getLang("[devices:ui][status_allowed]");
        tooltip = QLocalizationManager::getLang("[devices:ui][tooltip_allowed]");
        color = QColor(38, 128, 72);
        icon = QStyle::SP_DialogApplyButton;
    }
    else if (effectiveLevel == "permanent")
    {
        text = QLocalizationManager::getLang("[devices:ui][status_permanent]");
        tooltip = QLocalizationManager::getLang("[devices:ui][tooltip_permanent]");
        color = QColor(36, 94, 166);
        icon = QStyle::SP_DialogSaveButton;
        emphasize = true;
    }
    else if (effectiveLevel == "ignored")
    {
        text = QLocalizationManager::getLang("[devices:ui][status_ignored]");
        tooltip = QLocalizationManager::getLang("[devices:ui][ignored]");
        color = QColor(120, 120, 120);
        icon = QStyle::SP_DialogDiscardButton;
    }
    else
    {
        text = QString::fromStdString(effectiveLevel.empty() ? "unknown" : effectiveLevel);
        tooltip = QLocalizationManager::getLang("[devices:ui][status_unknown]");
        color = QColor(120, 120, 120);
    }

    if (!device.control_explicit)
    {
        text += " ↴";
        tooltip += "\n" + QLocalizationManager::getLang("[devices:ui][rule_inherited]");
    }
    else
    {
        tooltip += "\n" + QLocalizationManager::getLang("[devices:ui][rule_explicit]");
    }

    if (device.ignore_hierarchy)
    {
        tooltip += "\n" + QLocalizationManager::getLang("[devices:ui][rule_system_wide_identity]");
    }

    item->setText(1, text);
    item->setIcon(1, style()->standardIcon(icon));
    item->setForeground(1, QBrush(color));
    item->setBackground(1, QBrush(color.lighter(185)));
    item->setTextAlignment(1, Qt::AlignCenter);
    item->setToolTip(1,
                     tooltip +
                     "\n" + QLocalizationManager::getLang("[devices:ui][tooltip_assigned_level]")
                         .arg(QString::fromStdString(device.control_level)) +
                     "\n" + QLocalizationManager::getLang("[devices:ui][tooltip_effective_level]")
                         .arg(QString::fromStdString(effectiveLevel)) +
                     "\n" + QLocalizationManager::getLang("[devices:ui][tooltip_effective_source]")
                         .arg(QString::fromStdString(device.effective_source)));

    QFont font = item->font(1);
    font.setBold(emphasize);
    item->setFont(1, font);
}

// Функция для установки стиля элемента дерева
void DeviceTree::setupTreeItemStyle(QTreeWidgetItem *item,
                                    const DeviceInfo &device,
                                    const std::string &currentBootId)
{
    setupControlLevelColumn(item, device);

    // Проверяем, совпадает ли время старта устройства с временем старта ОС
    bool isValid = isDeviceBootIdValid(device, currentBootId);

    if (!isValid)
    {
        // Устанавливаем стиль с зачеркиванием текста
        item->setForeground(0, QBrush(QColor(128, 128, 128))); // Серый цвет

        // Создаем QFont с зачеркиванием
        QFont font = item->font(0);
        font.setStrikeOut(true);
        item->setFont(0, font);

        QString tooltip = item->text(0);
        if (!device.devpath.empty())
        {
            tooltip += "\n" + QString::fromStdString(device.devpath);
        }
        tooltip += "\n\n" + QLocalizationManager::getLang("[devices:ui][tooltip_previous_boot]")
            .arg(QString::fromStdString(device.boot_id),
                 QString::fromStdString(currentBootId.empty() ? getSystemBootId() : currentBootId));
        item->setToolTip(0, tooltip);
    }
    else
    {
        // Сбрасываем стиль для валидных устройств
        item->setForeground(0, QBrush()); // Сбрасываем цвет
        QFont font = item->font(0);
        font.setStrikeOut(false);
        item->setFont(0, font);
        QString tooltip = item->text(0);
        if (!device.devpath.empty())
        {
            tooltip += "\n" + QString::fromStdString(device.devpath);
        }
        item->setToolTip(0, tooltip);
    }
}

void DeviceTree::collectExpandedDeviceIds(QTreeWidgetItem *item, QSet<int> &expandedIds) const
{
    if (item == nullptr)
    {
        return;
    }

    if (item->data(0, Qt::UserRole).isValid() && item->isExpanded())
    {
        expandedIds.insert(item->data(0, Qt::UserRole).toInt());
    }

    for (int i = 0; i < item->childCount(); ++i)
    {
        collectExpandedDeviceIds(item->child(i), expandedIds);
    }
}

bool DeviceTree::restoreExpandedDeviceIds(QTreeWidgetItem *item, const QSet<int> &expandedIds, int selectedId)
{
    if (item == nullptr || !item->data(0, Qt::UserRole).isValid())
    {
        return false;
    }

    const int deviceId = item->data(0, Qt::UserRole).toInt();
    const bool mustExpand = expandedIds.contains(deviceId);
    bool containsSelection = deviceId == selectedId;

    if (mustExpand)
    {
        ensureChildrenLoaded(item);

        for (int i = 0; i < item->childCount(); ++i)
        {
            containsSelection |= restoreExpandedDeviceIds(item->child(i), expandedIds, selectedId);
        }

        item->setExpanded(true);
    }

    return containsSelection;
}

QTreeWidgetItem* DeviceTree::findItemByDeviceId(QTreeWidgetItem *item, int deviceId) const
{
    if (item == nullptr || deviceId <= 0)
    {
        return nullptr;
    }

    if (item->data(0, Qt::UserRole).isValid() &&
        item->data(0, Qt::UserRole).toInt() == deviceId)
    {
        return item;
    }

    for (int i = 0; i < item->childCount(); ++i)
    {
        QTreeWidgetItem *found = findItemByDeviceId(item->child(i), deviceId);
        if (found != nullptr)
        {
            return found;
        }
    }

    return nullptr;
}

bool DeviceTree::refreshPreservingState(bool forceSnapshot)
{
    QSet<int> expandedIds;
    for (int i = 0; i < treeWidget->topLevelItemCount(); ++i)
    {
        collectExpandedDeviceIds(treeWidget->topLevelItem(i), expandedIds);
    }

    int selectedId = -1;
    if (treeWidget->currentItem() != nullptr &&
        treeWidget->currentItem()->data(0, Qt::UserRole).isValid())
    {
        selectedId = treeWidget->currentItem()->data(0, Qt::UserRole).toInt();
    }

    const int scrollValue = treeWidget->verticalScrollBar()->value();

    QTreeWidgetItem *selectedItem = nullptr;
    {
        QSignalBlocker blocker(treeWidget);
        Q_UNUSED(blocker);

        const bool historyFilter = quickFilterCombo != nullptr &&
            quickFilterCombo->currentData().toString() == "history";
        const bool includeDisconnected = historyFilter ||
            (chkShowHistory != nullptr && chkShowHistory->isChecked());
        const bool useSnapshot = forceSnapshot || fullSnapshotLoaded ||
            filterActive() || includeDisconnected;
        if (useSnapshot) {
            if (!loadDeviceTreeSnapshot(includeDisconnected)) {
                return false;
            }
        } else {
            loadDeviceTree();
        }

        for (int i = 0; i < treeWidget->topLevelItemCount(); ++i)
        {
            restoreExpandedDeviceIds(treeWidget->topLevelItem(i), expandedIds, selectedId);
        }

        for (int i = 0; i < treeWidget->topLevelItemCount(); ++i)
        {
            selectedItem = findItemByDeviceId(treeWidget->topLevelItem(i), selectedId);
            if (selectedItem != nullptr)
            {
                treeWidget->setCurrentItem(selectedItem);
                break;
            }
        }

        treeWidget->verticalScrollBar()->setValue(scrollValue);
    }

    applyDeviceFilter();

    if (selectedItem != nullptr)
    {
        onItemClicked(selectedItem, 0);
    }
    return true;
}

bool DeviceTree::loadDeviceTreeSnapshot(bool includeDisconnected)
{
    const auto loaded = fetchDeviceTreeSnapshot(includeDisconnected);
    if (!loaded.has_value()) {
        return false;
    }
    const DeviceTreeSnapshotData& snapshot = loaded.value();

    std::map<int, const DeviceTreeSnapshotEntry*> entriesById;
    int rootId = -1;
    for (const auto& entry : snapshot.entries) {
        entriesById.emplace(entry.device.id, &entry);
        if (entry.device.subsystem == "__computer__") {
            if (rootId > 0) {
                qDebug() << "Device tree snapshot contains multiple roots";
                return false;
            }
            rootId = entry.device.id;
        }
    }
    if (rootId <= 0) {
        qDebug() << "Device tree snapshot has no computer root";
        return false;
    }
    for (const auto& entry : snapshot.entries) {
        if (entry.device.id != rootId &&
            entriesById.find(entry.device.parent_id) == entriesById.end()) {
            qDebug() << "Device tree snapshot contains a missing parent";
            return false;
        }
        QSet<int> visited;
        int current = entry.device.id;
        while (current > 0 && current != rootId) {
            if (visited.contains(current)) {
                qDebug() << "Device tree snapshot contains a cycle";
                return false;
            }
            visited.insert(current);
            const auto node = entriesById.find(current);
            if (node == entriesById.end()) {
                qDebug() << "Device tree snapshot contains a broken hierarchy";
                return false;
            }
            current = node->second->device.parent_id;
        }
        if (current != rootId) {
            qDebug() << "Device tree snapshot contains an unreachable device";
            return false;
        }
    }

    QSignalBlocker blocker(treeWidget);
    Q_UNUSED(blocker);
    treeWidget->clear();
    std::map<int, QTreeWidgetItem*> itemsById;
    for (const auto& entry : snapshot.entries) {
        auto* item = new QTreeWidgetItem();
        item->setText(0, QString::fromStdString(
            generateNodeName(entry.device, entry.attributes)));
        item->setData(0, Qt::UserRole, entry.device.id);
        setupTreeItemMetadata(item, entry.device, entry.attributes, snapshot.bootId);
        setupTreeItemStyle(item, entry.device, snapshot.bootId);
        itemsById.emplace(entry.device.id, item);
    }
    for (const auto& entry : snapshot.entries) {
        QTreeWidgetItem* item = itemsById.at(entry.device.id);
        if (entry.device.id == rootId) {
            treeWidget->addTopLevelItem(item);
        } else {
            itemsById.at(entry.device.parent_id)->addChild(item);
        }
    }
    treeWidget->resizeColumnToContents(0);
    if (treeWidget->columnWidth(0) < 520) {
        treeWidget->setColumnWidth(0, 520);
    }
    lastTreeRevision = snapshot.revision;
    fullSnapshotLoaded = true;
    snapshotIncludesDisconnected = includeDisconnected;
    return true;
}

void DeviceTree::loadDeviceTree()
{
    const std::optional<std::int64_t> revisionBeforeLoad = fetchTreeRevision();

    treeWidget->clear();
    fullSnapshotLoaded = false;
    snapshotIncludesDisconnected = false;
    DeviceInfo rootDevice{};
    rootDevice.id = -1;
    auto response = deviceClient().request({{"command", "device_root"}});
    if (response.value("ok", false) && response.contains("device") && response["device"].is_object())
    {
        fillDeviceFromJson(rootDevice, response["device"]);
    }

    if (rootDevice.id == -1)
    {
        qDebug() << "Root device not found!";
        return;
    }

    // Создаем корневой элемент
    QTreeWidgetItem *rootItem = new QTreeWidgetItem(treeWidget);
    const DeviceAttributes rootAttributes = fetchDeviceAttributes(rootDevice.id);
    rootItem->setText(0, QString::fromStdString(
        generateNodeName(rootDevice, rootAttributes)));
    rootItem->setData(0, Qt::UserRole, rootDevice.id);
    setupTreeItemMetadata(rootItem, rootDevice, rootAttributes);

    // Устанавливаем стиль для корневого элемента
    setupTreeItemStyle(rootItem, rootDevice);

    // Добавляем пустой дочерний элемент для отображения "+"
    QTreeWidgetItem *dummyItem = new QTreeWidgetItem(rootItem);
    dummyItem->setText(0, QLocalizationManager::getLang("[devices:ui][loading]"));
    treeWidget->addTopLevelItem(rootItem);
    treeWidget->resizeColumnToContents(0);
    if (treeWidget->columnWidth(0) < 520)
    {
        treeWidget->setColumnWidth(0, 520);
    }
    applyDeviceFilter();

    if (revisionBeforeLoad.has_value())
    {
        lastTreeRevision = revisionBeforeLoad;
    }
}

void DeviceTree::onItemExpanded(QTreeWidgetItem *item)
{
    // The lazy-load placeholder is identified by the item role, never by the
    // displayed (localized) text. Reuse the single existing implementation.
    ensureChildrenLoaded(item);
}

void DeviceTree::loadChildDevices(QTreeWidgetItem *parentItem, int parentId)
{
    const bool includeDisconnected = chkShowHistory != nullptr && chkShowHistory->isChecked();
    std::vector<DeviceInfo> allChildren = fetchChildDevices(parentId, includeDisconnected);

    for (const auto &child : allChildren)
    {
        const DeviceAttributes attributes = fetchDeviceAttributes(child.id);
        QTreeWidgetItem *childItem = new QTreeWidgetItem(parentItem);
        childItem->setText(0, QString::fromStdString(generateNodeName(child, attributes)));
        childItem->setData(0, Qt::UserRole, child.id);
        setupTreeItemMetadata(childItem, child, attributes);

        // Устанавливаем стиль в зависимости от времени старта устройства
        setupTreeItemStyle(childItem, child);

        // Добавляем заглушку для ленивой загрузки
        QTreeWidgetItem *dummy = new QTreeWidgetItem(childItem);
        dummy->setText(0, QLocalizationManager::getLang("[devices:ui][loading]"));
    }

    treeWidget->resizeColumnToContents(0);
    if (treeWidget->columnWidth(0) < 520)
    {
        treeWidget->setColumnWidth(0, 520);
    }
    scheduleFilterUpdate();
}

void DeviceTree::ensureChildrenLoaded(QTreeWidgetItem *item)
{
    if (item == nullptr)
    {
        return;
    }

    if (item->childCount() != 1 || item->child(0)->data(0, Qt::UserRole).isValid())
    {
        return;
    }

    delete item->child(0);

    int deviceId = item->data(0, Qt::UserRole).toInt();
    loadChildDevices(item, deviceId);
}

void DeviceTree::expandAllNodes()
{
    if (refreshPreservingState(true) && fullSnapshotLoaded) {
        treeWidget->expandAll();
    }
}

void DeviceTree::collapseAllNodes()
{
    treeWidget->collapseAll();
}
