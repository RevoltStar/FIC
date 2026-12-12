#include "modules/global/GLOBAL.h"

Global::Global()
    :Policy()
{
    initializeModuleConfiguration("GLOBAL");
}

bool Global::apply (){
    return true;
}
