// Regression test: the lazy-load placeholder of the device tree must be
// recognised by the item role, never by the displayed (localized) text.
#include "features/devices/widgets/DeviceTree.h"

#include <QApplication>
#include <QTreeWidget>
#include <QTreeWidgetItem>

#include <iostream>

namespace {
int fail(const char* message)
{
    std::cerr << message << std::endl;
    return 1;
}
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);

    DeviceTree tree;
    auto* widget = tree.findChild<QTreeWidget*>();
    if (widget == nullptr) {
        return fail("device tree has no QTreeWidget");
    }

    // 1. A placeholder whose text differs from the current translation (for
    // example after a localization bundle update) must still be consumed.
    auto* pending = new QTreeWidgetItem();
    pending->setData(0, Qt::UserRole, 101);
    auto* placeholder = new QTreeWidgetItem(pending);
    placeholder->setText(0, "renamed loading placeholder");
    widget->addTopLevelItem(pending);
    pending->setExpanded(true);
    if (pending->childCount() != 0) {
        return fail("lazy-load placeholder was not consumed by role");
    }

    // 2. A node with already loaded children keeps them on expansion.
    auto* loaded = new QTreeWidgetItem();
    loaded->setData(0, Qt::UserRole, 102);
    auto* child = new QTreeWidgetItem(loaded);
    child->setData(0, Qt::UserRole, 103);
    widget->addTopLevelItem(loaded);
    loaded->setExpanded(true);
    if (loaded->childCount() != 1 || loaded->child(0) != child) {
        return fail("already loaded children were reloaded");
    }

    // 3. Repeated collapse/expand of an already loaded node is a no-op.
    pending->setExpanded(false);
    pending->setExpanded(true);
    if (pending->childCount() != 0) {
        return fail("repeated expansion changed the loaded children");
    }

    // 4. The restore path relies on the same role-based detection: expanding a
    // restored node must not drop its loaded children.
    loaded->setExpanded(false);
    loaded->setExpanded(true);
    if (loaded->childCount() != 1 || loaded->child(0) != child) {
        return fail("restored node lost its children");
    }

    return 0;
}
