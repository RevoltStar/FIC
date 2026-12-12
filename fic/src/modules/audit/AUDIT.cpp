#include "modules/audit/AUDIT.h"

Audit::Audit()
    : Policy()
{
    initializeModuleConfiguration("AUDIT");
}

bool Audit::apply()
{
    return true;
}
