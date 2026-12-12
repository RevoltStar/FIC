#include "modules/dac/DAC.h"

//Задаем путь к конфигурационному файлу Дискреционного разграничения доступа
DAC::DAC()
    :Policy()
{
    initializeModuleConfiguration("DAC");

}
