#include "QtPreLoginView.h"
#include "AnimatedButton.h"
#include "PreLoginStepsWidget.h"
#include <QLabel>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QShortcut>
#include <QScrollArea>
#include <QFrame>
#include <QPainter>
#include <QPainterPath>
#include <QResizeEvent>
#include <QMoveEvent>
#include <QKeyEvent>

#include <iostream>
#include <cstdlib>
#include <string>
namespace fic::prelogin {
namespace {

constexpr int kCardShadowLayers = 12;
constexpr qreal kCardShadowPad = 1.7;
constexpr qreal kCardShadowDrop = 2.2;

// Синий щит FIC, отрисованный векторно (без внешних файлов и сети).
class ShieldWidget final : public QWidget {
public:
    explicit ShieldWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setFixedSize(104, 100);
    }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        const QRectF area = QRectF(rect()).adjusted(6, 4, -6, -4);
        QPainterPath shield;
        shield.moveTo(area.left(), area.top());
        shield.cubicTo(area.left() + area.width() * 0.30, area.top() - 6,
                       area.right() - area.width() * 0.30, area.top() - 6,
                       area.right(), area.top());
        shield.lineTo(area.right(), area.top() + area.height() * 0.52);
        shield.cubicTo(area.right(), area.top() + area.height() * 0.78,
                       area.center().x() + area.width() * 0.30, area.bottom() - 4,
                       area.center().x(), area.bottom());
        shield.cubicTo(area.center().x() - area.width() * 0.30, area.bottom() - 4,
                       area.left(), area.top() + area.height() * 0.78,
                       area.left(), area.top() + area.height() * 0.52);
        shield.closeSubpath();
        QLinearGradient body(QPointF(0, area.top()), QPointF(0, area.bottom()));
        body.setColorAt(0, QColor("#2b7cd3"));
        body.setColorAt(1, QColor("#1256a8"));
        painter.setPen(Qt::NoPen);
        painter.setBrush(body);
        painter.drawPath(shield);
        painter.setPen(Qt::white);
        QFont font = this->font();
        font.setPixelSize(26);
        font.setBold(true);
        painter.setFont(font);
        painter.drawText(area.adjusted(0, 0, 0, -8),
                         Qt::AlignHCenter | Qt::AlignVCenter,
                         QStringLiteral("FIC"));
    }
};

// Центральная белая панель со скруглёнными углами и тонкой границей.
// Мягкую тень рисует родитель (QtPreLoginView), панель прозрачна по краям.
class CardWidget final : public QWidget {
public:
    explicit CardWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setObjectName(QStringLiteral("card"));
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);
    }
protected:
    static QRect shadowBounds(const QRect& card) {
        // The outermost layer extends beyond the card in parent coordinates.
        const qreal pad = kCardShadowLayers * kCardShadowPad;
        return QRectF(card).adjusted(-pad, -pad * 0.55,
                                     pad, kCardShadowLayers * kCardShadowDrop).toAlignedRect()
            .adjusted(-2, -2, 2, 2); // Antialiasing fringe.
    }
    void invalidateShadow(const QRect& oldCard) {
        if (auto* parent = parentWidget()) {
            parent->update(QRegion(shadowBounds(oldCard)) |
                           QRegion(shadowBounds(geometry())));
        }
    }
    void moveEvent(QMoveEvent* event) override {
        QWidget::moveEvent(event);
        invalidateShadow(QRect(event->oldPos(), size()));
    }
    void resizeEvent(QResizeEvent* event) override {
        QWidget::resizeEvent(event);
        if (event->oldSize().isValid())
            invalidateShadow(QRect(pos(), event->oldSize()));
        else if (auto* parent = parentWidget())
            parent->update(shadowBounds(geometry()));
    }
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        const QRect r = rect().adjusted(1, 1, -1, -1);
        painter.setPen(QPen(QColor("#cfe0f0"), 1));
        painter.setBrush(QColor("#fdfeff"));
        painter.drawRoundedRect(r, 16, 16);
        painter.setPen(Qt::NoPen);
    }
};

class ConfirmationIcon final : public QWidget {
public:
    ConfirmationIcon(AnimatedButton::Symbol symbol, const QColor& foreground,
                     const QColor& background, QWidget* parent)
        : QWidget(parent), symbol_(symbol), foreground_(foreground), background_(background) {
        setFixedSize(72, 72);
    }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setPen(Qt::NoPen);
        painter.setBrush(background_);
        painter.drawEllipse(rect());
        AnimatedButton::drawSymbol(painter, QRectF(20, 20, 32, 32), foreground_, symbol_);
    }
private:
    AnimatedButton::Symbol symbol_;
    QColor foreground_, background_;
};

class ConfirmationCard final : public QWidget {
public:
    explicit ConfirmationCard(QWidget* parent) : QWidget(parent) {
        setObjectName(QStringLiteral("confirmationCard"));
    }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setPen(QPen(QColor("#c4d5e6"), 1));
        painter.setBrush(Qt::white);
        painter.drawRoundedRect(rect().adjusted(1, 1, -1, -1), 16, 16);
    }
};

class PowerConfirmationOverlay final : public QWidget {
public:
    explicit PowerConfirmationOverlay(char action, const PreLoginTexts& texts_, QWidget* parent) : QWidget(parent) {
        setObjectName(QStringLiteral("powerConfirmation"));
        const bool reboot = action == 'R';
        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(20, 20, 20, 20);
        root->addStretch();
        auto* row = new QHBoxLayout;
        row->addStretch();
        auto* card = new ConfirmationCard(this);
        card->setMaximumWidth(520);
        auto* content = new QVBoxLayout(card);
        content->setContentsMargins(32, 28, 32, 30);
        content->setSpacing(12);
        content->addWidget(new ConfirmationIcon(
            reboot ? AnimatedButton::Symbol::Restart : AnimatedButton::Symbol::Power,
            QColor(reboot ? "#2468b3" : "#be4147"),
            QColor(reboot ? "#e8f2fd" : "#fdecec"), card), 0, Qt::AlignHCenter);
        auto* title = new QLabel(reboot ? QString::fromStdString(texts_.get("[prelogin:confirmation][reboot_title]"))
                                        : QString::fromStdString(texts_.get("[prelogin:confirmation][poweroff_title]")), card);
        title->setTextFormat(Qt::PlainText);
        title->setObjectName(QStringLiteral("confirmationTitle"));
        title->setAlignment(Qt::AlignHCenter);
        title->setWordWrap(true);
        title->setStyleSheet(QStringLiteral("color:#16324f;font-size:24px;font-weight:bold;"));
        content->addWidget(title);
        auto* description = new QLabel(reboot
            ? QString::fromStdString(texts_.get("[prelogin:confirmation][reboot_question]"))
            : QString::fromStdString(texts_.get("[prelogin:confirmation][poweroff_question]")), card);
        description->setTextFormat(Qt::PlainText);
        description->setObjectName(QStringLiteral("confirmationDescription"));
        description->setAlignment(Qt::AlignHCenter);
        description->setWordWrap(true);
        description->setStyleSheet(QStringLiteral("color:#5d7893;font-size:17px;"));
        content->addWidget(description);
        auto* divider = new QFrame(card);
        divider->setFrameShape(QFrame::HLine);
        divider->setStyleSheet(QStringLiteral("color:#e3edf7;"));
        content->addWidget(divider);
        auto* actions = new QHBoxLayout;
        actions->setSpacing(12);
        cancel = new AnimatedButton(QString::fromStdString(texts_.get("[prelogin:confirmation][cancel]")), card);
        cancel->setObjectName(QStringLiteral("confirmationCancel"));
        confirm = new AnimatedButton(reboot ? QString::fromStdString(texts_.get("[prelogin:ui][reboot]"))
                                           : QString::fromStdString(texts_.get("[prelogin:ui][poweroff]")), card);
        confirm->setObjectName(QStringLiteral("confirmationAccept"));
        confirm->setAccentColor(QColor(reboot ? "#2468b3" : "#be4147"));
        for (auto* button : {cancel, confirm}) {
            button->setFixedHeight(52);
            actions->addWidget(button, 1);
        }
        content->addLayout(actions);
        row->addWidget(card, 1);
        row->addStretch();
        root->addLayout(row);
        root->addStretch();
        QWidget::setTabOrder(cancel, confirm);
        cancel->installEventFilter(this);
        confirm->installEventFilter(this);
        auto* escape = new QShortcut(QKeySequence(Qt::Key_Escape), this);
        escape->setContext(Qt::WidgetWithChildrenShortcut);
        connect(escape, &QShortcut::activated, cancel, &AnimatedButton::click);
        for (auto key : {Qt::Key_Return, Qt::Key_Enter}) {
            auto* shortcut = new QShortcut(QKeySequence(key), this);
            shortcut->setContext(Qt::WidgetWithChildrenShortcut);
            shortcut->setAutoRepeat(false);
            connect(shortcut, &QShortcut::activated, this, [this] {
                (confirm->hasFocus() ? confirm : cancel)->click();
            });
        }
        cancel->setFocus(Qt::OtherFocusReason);
    }
    AnimatedButton* cancel;
    AnimatedButton* confirm;
protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
        if (event->type() == QEvent::KeyPress && (watched == cancel || watched == confirm)) {
            const auto* key = static_cast<QKeyEvent*>(event);
            if (key->key() == Qt::Key_Tab || key->key() == Qt::Key_Backtab) {
                const bool backward = key->key() == Qt::Key_Backtab ||
                    key->modifiers().testFlag(Qt::ShiftModifier);
                (watched == cancel ? confirm : cancel)->setFocus(
                    backward ? Qt::BacktabFocusReason : Qt::TabFocusReason);
                return true;
            }
        }
        return QWidget::eventFilter(watched, event);
    }
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.fillRect(rect(), QColor(22, 50, 79, 75));
    }
};

} // namespace
// ============================== Основной вид ================================

QtPreLoginView::QtPreLoginView(const PreLoginTexts& texts, std::function<void(char)> action)
    : texts_(texts), action_(std::move(action)) {
    setWindowTitle(QStringLiteral("FIC SECURITY"));
    // Общие правила: сама вьюха рисует фон в paintEvent (кэшированный),
    // диагностические подписи оформлены статическим styleSheet.
    setStyleSheet(QStringLiteral(
        "QLabel{color:#22384c;font-size:16px}"
        "QLabel#title{font-size:29px;font-weight:bold;color:#16324f;}"
        "QLabel#subtitle{font-size:17px;color:#5d7893;}"
        "QLabel#diag{font-size:14px;color:#7d8fa1;}"
        "QLabel#banner{font-size:15px;font-weight:bold;border-radius:10px;padding:10px 14px;}"));

    auto* card = new CardWidget;
    card_ = card;
    // Адаптивные пропорции (приближены к эталону) выставляются в
    // resizeEvent(): ширина ~82% экрана с разумным потолком, высота —
    // не выше доступной. Здесь заданы стартовые значения до первого resize.
    card->setMaximumWidth(1260);
    card->setMaximumHeight(720);
    auto* cardLayout = new QVBoxLayout(card);
    // Do not impose desktop margins before the first resize. Qt applies
    // the initial layout minimum before delivering that event.
    cardLayout->setContentsMargins(0, 12, 0, 10);
    cardLayout->setSpacing(4);

    // Шапка: щит, заголовок, подзаголовок.
    auto* shield = new ShieldWidget;
    cardLayout->addWidget(shield, 0, Qt::AlignHCenter);

    title_ = new QLabel(QString::fromStdString(texts_.get("[prelogin:ui][title]")));
    title_->setTextFormat(Qt::PlainText);
    title_->setObjectName(QStringLiteral("title"));
    title_->setWordWrap(true);
    title_->setAlignment(Qt::AlignHCenter);
    cardLayout->addWidget(title_);
    auto* subtitle = new QLabel(QString::fromStdString(texts_.get("[prelogin:ui][subtitle]")));
    subtitle->setTextFormat(Qt::PlainText);
    subtitle->setObjectName(QStringLiteral("subtitle"));
    subtitle->setWordWrap(true);
    subtitle->setAlignment(Qt::AlignHCenter);
    cardLayout->addWidget(subtitle);

    auto* separator = new QFrame;
    separator->setFrameShape(QFrame::HLine);
    separator->setStyleSheet(QStringLiteral("color:#e3edf7;"));
    cardLayout->addWidget(separator);

    // Три этапа инициализации (существующие состояния контроллера).
    // Блок этапов прижат к левому краю контента, как на макете.
    steps_ = new PreLoginStepsWidget(texts_);
    steps_->setContentsMargins(56, 4, 0, 4);
    cardLayout->addWidget(steps_, 0, Qt::AlignLeft);

    // Заметное предупреждение/ошибка состояния (скрыто по умолчанию).
    // Зазор после этапов поглощает свободную высоту панели (как на макете).
    cardLayout->addStretch(1);
    banner_ = new QLabel;
    banner_->setObjectName(QStringLiteral("banner"));
    banner_->setWordWrap(true);
    banner_->setTextFormat(Qt::PlainText);
    banner_->hide();
    cardLayout->addWidget(banner_);

    // Компактная диагностическая секция (данные IPC — PlainText).
    auto* diagnosticsHost = new QWidget;
    auto* diagnosticsLayout = new QVBoxLayout(diagnosticsHost);
    diagnosticsLayout->setContentsMargins(0, 2, 0, 2);
    diagnosticsLayout->setSpacing(3);
    // Текущее состояние контроллера — первая строка диагностики (крупный
    // заголовок панели остаётся постоянным, как на макете).
    state_ = new QLabel(QString::fromStdString(texts_.get("[prelogin:state][WAITING_FOR_DAEMON]")));
    state_->setObjectName(QStringLiteral("state"));
    state_->setStyleSheet(QStringLiteral("font-weight:bold;color:#2c4258;"));
    startup_ = new QLabel;
    mode_ = new QLabel;
    detail_ = new QLabel; detail_->setObjectName(QStringLiteral("detail"));
    for (auto* label : {state_, startup_, mode_, detail_}) {
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        diagnosticsLayout->addWidget(label);
    }
    // Компактный блок: строки прижаты кверху, свободное место — снизу.
    diagnosticsLayout->addStretch();
    diagnostics_ = new QScrollArea;
    diagnostics_->setWidgetResizable(true);
    diagnostics_->setFrameShape(QFrame::NoFrame);
    diagnostics_->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    diagnostics_->setStyleSheet(QStringLiteral(
        "QScrollArea{background:transparent;}"
        "QScrollArea>QWidget>QWidget{background:transparent;}"
        "QScrollBar:vertical{background:transparent;width:8px;}"
        "QScrollBar::handle:vertical{background:#c4d5e6;border-radius:4px;}"
        "QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}"));
    diagnostics_->setWidget(diagnosticsHost);
    // Длинная диагностика прокручивается и не выталкивает кнопки за экран:
    // секция сжимается первой (stretch в карточке).
    diagnostics_->setMinimumHeight(56);
    cardLayout->addWidget(diagnostics_, 1);

    auto* separator2 = new QFrame;
    separator2->setFrameShape(QFrame::HLine);
    separator2->setStyleSheet(QStringLiteral("color:#e3edf7;"));
    cardLayout->addWidget(separator2);

    // Кнопки: handoff слева, reboot/poweroff справа (существующие действия).
    actions_ = new QHBoxLayout;
    actions_->setSpacing(12);
    handoff_ = new AnimatedButton(QString::fromStdString(texts_.get("[prelogin:ui][handoff]")));
    handoff_->setObjectName(QStringLiteral("handoff"));
    handoff_->setSymbol(AnimatedButton::Symbol::Monitor);
    handoff_->setFixedHeight(56);
    handoff_->setShortcut(QKeySequence(Qt::ALT | Qt::Key_D));
    connect(handoff_, &AnimatedButton::clicked, this, [this]{request('H');});
    actions_->addWidget(handoff_);
    actions_->addStretch();
    reboot_ = new AnimatedButton(QString::fromStdString(texts_.get("[prelogin:ui][reboot]")));
    reboot_->setObjectName(QStringLiteral("reboot"));
    reboot_->setSymbol(AnimatedButton::Symbol::Restart);
    reboot_->setFixedHeight(56);
    poweroff_ = new AnimatedButton(QString::fromStdString(texts_.get("[prelogin:ui][poweroff]")));
    poweroff_->setObjectName(QStringLiteral("poweroff"));
    poweroff_->setSymbol(AnimatedButton::Symbol::Power);
    poweroff_->setFixedHeight(56);
    actions_->addWidget(reboot_);
    actions_->addWidget(poweroff_);
    cardLayout->addLayout(actions_);
    connect(reboot_, &AnimatedButton::clicked, this, [this]{request('R');});
    connect(poweroff_, &AnimatedButton::clicked, this, [this]{request('P');});

    auto* note = new QLabel(QString::fromStdString(texts_.get("[prelogin:ui][note]")));
    note->setTextFormat(Qt::PlainText);
    note->setObjectName(QStringLiteral("diag"));
    note->setWordWrap(true);
    note->setAlignment(Qt::AlignHCenter);
    cardLayout->addWidget(note);

    handoffShortcut_ = new QShortcut(QKeySequence(Qt::Key_Return), this);
    handoffShortcut_->setAutoRepeat(false);
    connect(handoffShortcut_, &QShortcut::activated, handoff_, &AnimatedButton::click);

    // Центрирование панели: по горизонтали и по возможности по вертикали.
    // Stretch-факторы растягивают панель до адаптивного максимума из
    // resizeEvent(), оставляя поля по краям.
    auto* row = new QHBoxLayout;
    row->addStretch();
    row->addWidget(card, 1);
    row->addStretch();
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(20, 16, 20, 16);
    root->addStretch();
    root->addLayout(row, 1);
    root->addStretch();
    handoff_->setFocus();
}
bool QtPreLoginView::display(const nlohmann::json& value) {
    try {
        if (!value.is_object() || value.size()!=5) return false;
        for (const auto key : {"state","detail","mode","severity","startup"})
            if (!value.at(key).is_string() || value.at(key).get_ref<const std::string&>().size()>4096) return false;
        const auto state=value.at("state").get<std::string>();
        const auto& title = texts_.state(state);
        if (title.empty()) return false;
        // Крупный заголовок панели остаётся постоянным; текущее состояние
        // контроллера показывается первой строкой диагностической секции.
        state_->setText(QString::fromStdString(title));

        // Визуальная последовательность трёх этапов по существующим
        // состояниям контроллера. Индикатор отражает доставленные факты и
        // не является отдельным security attestation.
        using S = StepState;
        StepState steps[PreLoginStepsWidget::kStepCount] = {
            S::Waiting, S::Waiting, S::Waiting};
        QString bannerText;
        enum class Banner { None, Warning, Error, Info } bannerKind = Banner::None;

        if (state == "WAITING_FOR_DAEMON") {
            // Первый этап ожидает запуска, остальные неактивны.
        } else if (state == "DAEMON_STARTING") {
            steps[0] = S::Active;
        } else if (state == "STARTUP_APPLYING") {
            steps[0] = S::Done;
            steps[1] = S::Active;
        } else if (state == "STARTUP_SUCCEEDED") {
            steps[0] = S::Done;
            steps[1] = S::Done;
            // Третий этап ожидает передачи управления системному DM.
        } else if (state == "DAEMON_SERVICE_FAILED") {
            steps[0] = S::Failed;
            bannerText = QString::fromStdString(texts_.get("[prelogin:banner][service_failed]"));
            bannerKind = Banner::Error;
        } else if (state == "STARTUP_FAILED") {
            steps[0] = S::Done;
            steps[1] = S::Failed;
            bannerText = QString::fromStdString(texts_.get("[prelogin:banner][startup_failed]"));
            bannerKind = Banner::Error;
        } else if (state == "DAEMON_DEGRADED") {
            // Состояние защиты не подтверждено: недостоверные зелёные
            // галочки не показываются.
            steps[1] = S::Warning;
            bannerText = QString::fromStdString(texts_.get("[prelogin:banner][degraded]"));
            bannerKind = Banner::Warning;
        } else if (state == "DAEMON_UNAVAILABLE") {
            steps[0] = S::Warning;
            bannerText = QString::fromStdString(texts_.get("[prelogin:banner][unavailable]"));
            bannerKind = Banner::Warning;
        } else if (state == "HANDOFF") {
            steps[0] = S::Done;
            steps[1] = S::Done;
            // Передача управления в процессе; окончательное завершение
            // не помечается до фактического успешного handoff.
            steps[2] = S::Active;
        } else if (state == "POWER_ACTION") {
            // Завершение работы не выдаётся за успешную инициализацию:
            // этапы не помечаются выполненными.
            bannerText = QString::fromStdString(texts_.get("[prelogin:banner][power]"));
            bannerKind = Banner::Info;
        }
        steps_->setStates(steps);

        switch (bannerKind) {
            case Banner::Warning:
                banner_->setStyleSheet(QStringLiteral(
                    "QLabel#banner{background:#fff4dd;color:#7c5200;border:1px solid #f0d9a8;}"));
                banner_->show();
                break;
            case Banner::Error:
                banner_->setStyleSheet(QStringLiteral(
                    "QLabel#banner{background:#fdecec;color:#8f1f24;border:1px solid #f2c4c6;}"));
                banner_->show();
                break;
            case Banner::Info:
                banner_->setStyleSheet(QStringLiteral(
                    "QLabel#banner{background:#e8f2fd;color:#1c4a7c;border:1px solid #c6ddf3;}"));
                banner_->show();
                break;
            case Banner::None:
                banner_->hide();
                break;
        }
        banner_->setText(bannerText);

        auto string=[&](const char* key){return QString::fromStdString(value.at(key).get<std::string>());};
        detail_->setText(string("detail"));
        startup_->setText(string("startup"));
        // Keep the mode and the optional countdown above the scroll boundary.
        diagnostics_->setMinimumHeight(bannerKind != Banner::None ? 56 :
                                       (startup_->text().contains('\n') ? 100 : 76));
        mode_->setText(QString::fromStdString(texts_.get("[prelogin:ui][mode]")).arg(string("mode"),string("severity")));
        return true;
    } catch(const nlohmann::json::exception&) {return false;}
}

void QtPreLoginView::rebuildBackground() {
    // Кэшированный статичный фон: светлый голубой градиент и несколько
    // плавных волн. Перерисовывается только при изменении размера окна.
    const QSize current = size();
    if (current.isEmpty()) return;
    background_ = QPixmap(current);
    QPainter painter(&background_);
    painter.setRenderHint(QPainter::Antialiasing, true);
    QLinearGradient wash(QPoint(0, 0), QPoint(current.width(), current.height()));
    wash.setColorAt(0, QColor("#f2f8fd"));
    wash.setColorAt(1, QColor("#dbe9f7"));
    painter.fillRect(rect(), wash);

    const qreal w = current.width();
    const qreal h = current.height();
    auto wave = [&](qreal topRatio, qreal thickness, QColor color) {
        QPainterPath path;
        const qreal top = h * topRatio;
        path.moveTo(0, top + thickness);
        path.cubicTo(w * 0.28, top - thickness * 1.6,
                     w * 0.62, top + thickness * 2.2,
                     w, top - thickness * 0.4);
        path.lineTo(w, h + 40);
        path.lineTo(0, h + 40);
        path.closeSubpath();
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawPath(path);
    };
    wave(0.18, h * 0.10, QColor(255, 255, 255, 110));
    wave(0.38, h * 0.14, QColor(190, 216, 240, 90));
    wave(0.62, h * 0.18, QColor(167, 200, 231, 80));
    wave(0.84, h * 0.22, QColor(140, 181, 220, 70));
}

void QtPreLoginView::paintEvent(QPaintEvent* /*event*/) {
    // Фон закэширован в QPixmap: постоянной полной перерисовки волн нет.
    if (!background_.isNull()) {
        QPainter painter(this);
        painter.drawPixmap(0, 0, background_);
    }
    // Мягкая голубовато-серая тень вокруг панели: расширяющиеся
    // полупрозрачные контуры с растущей плотностью к панели и смещением
    // вниз (заметна по краям и снизу). Внутренняя часть скрывается
    // дочерней панелью, содержимое не перекрывается.
    if (auto* card = findChild<QWidget*>(QStringLiteral("card"))) {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        const QRectF base(card->geometry());
        for (int layer = kCardShadowLayers; layer >= 1; --layer) {
            const qreal pad = layer * kCardShadowPad;
            const qreal drop = layer * kCardShadowDrop;
            painter.setPen(Qt::NoPen);
            painter.setBrush(QColor(96, 130, 165, 15 - layer));
            painter.drawRoundedRect(
                QRectF(base).adjusted(-pad, -pad * 0.55, pad, drop),
                16 + pad, 16 + pad);
        }
    }
}

void QtPreLoginView::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    if (confirmation_) confirmation_->setGeometry(rect());
    if (card_) {
        // Пропорции центральной панели приближены к эталону: на 1536×1024
        // панель занимает ~82% ширины; на 1920×1080 остаётся широкой
        // центральной панелью (потолок), на малых разрешениях не опускается
        // ниже минимума, при котором кнопки остаются читаемыми, и никогда
        // не выходит за видимую область.
        const int width = event->size().width();
        const int height = event->size().height();
        // Preserve room for all three steps and the countdown at 800x600.
        const bool compact = height < 680;
        card_->layout()->setSpacing(compact ? 4 : 8);
        int desiredWidth = qMax(qRound(width * 0.82), 744);
        desiredWidth = qMin(desiredWidth, width - 40);
        desiredWidth = qMin(desiredWidth, 1400);
        // Preserve the full painted width of the action row on wide fonts.
        const int inset = qBound(0, (desiredWidth - actions_->minimumSize().width()) / 2, 34);
        card_->layout()->setContentsMargins(inset, compact ? 12 : 24, inset, compact ? 10 : 20);
        card_->setMaximumWidth(qMax(320, desiredWidth));
        card_->setMaximumHeight(qMin(780, qMax(560, height - 36)));
    }
    rebuildBackground();
}

int QtPreLoginView::stepState(int index) const {
    return static_cast<int>(steps_->state(index));
}

bool QtPreLoginView::warningBannerVisible() const {
    return banner_->isVisible();
}

QString QtPreLoginView::warningBannerText() const {
    return banner_->text();
}

void QtPreLoginView::request(char action) {
    if (pending_ || confirmation_) return;
    if (action == 'R' || action == 'P') {
        auto* overlay = new PowerConfirmationOverlay(action, texts_, this);
        confirmation_ = overlay;
        overlay->setGeometry(rect());
        for (auto* button : {handoff_, reboot_, poweroff_}) button->setEnabled(false);
        handoffShortcut_->setEnabled(false);
        connect(overlay->cancel, &AnimatedButton::clicked, this, [this, overlay] {
            confirmation_ = nullptr;
            overlay->hide();
            overlay->deleteLater();
            for (auto* button : {handoff_, reboot_, poweroff_}) button->setEnabled(true);
            handoffShortcut_->setEnabled(true);
            handoff_->setFocus();
        });
        connect(overlay->confirm, &AnimatedButton::clicked, this, [this, overlay, action] {
            confirmation_ = nullptr;
            overlay->hide();
            overlay->deleteLater();
            pending_ = true;
            action_(action);
        });
        overlay->show();
        overlay->raise();
        overlay->cancel->setFocus();
        return;
    }
    pending_=true;
    for(auto* button:{handoff_,reboot_,poweroff_}) button->setEnabled(false);
    action_(action);
}
}
