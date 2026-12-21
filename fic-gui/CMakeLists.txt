cmake_minimum_required(VERSION 3.5)

project(fic_gui LANGUAGES CXX)

include(GNUInstallDirs)
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicInstallLayout.cmake)

if(NOT TARGET fic-ipc)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/fic-ipc ${CMAKE_CURRENT_BINARY_DIR}/fic-ipc)
endif()
get_target_property(FIC_GUI_PRODUCT_VERSION_CORE fic-version FIC_PRODUCT_VERSION_CORE)
if(NOT FIC_GUI_PRODUCT_VERSION_CORE)
    message(FATAL_ERROR "fic-version does not expose FIC_PRODUCT_VERSION_CORE")
endif()

set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)
find_package(OpenSSL REQUIRED)

file(GLOB_RECURSE SRC_FILES
    "src/*.ui"
    "src/*.qrc"
    "src/*.cpp"
    "src/*/*.cpp"
    "src/*/*/*.cpp"
)

file(GLOB_RECURSE HDR_FILES
    "src/*.h"
    "src/*/*.h"
    "src/*/*/*.h"
)

list(FILTER SRC_FILES EXCLUDE REGEX "[/\\\\][^/\\\\]*[Tt]est[^/\\\\]*\\.cpp$")
if(${QT_VERSION_MAJOR} GREATER_EQUAL 6)
    qt_add_executable(fic-gui
        MANUAL_FINALIZATION
        ${SRC_FILES} ${HDR_FILES}
    )
else()
    if(ANDROID)
        add_library(fic-gui SHARED
            ${SRC_FILES} ${HDR_FILES}
        )
    else()
        add_executable(fic-gui
            ${SRC_FILES} ${HDR_FILES}
        )
    endif()
endif()

target_link_libraries(fic-gui PRIVATE
    Qt${QT_VERSION_MAJOR}::Widgets
    OpenSSL::SSL
    OpenSSL::Crypto
    ${CMAKE_DL_LIBS}
    fic-ipc
)

target_include_directories(fic-gui PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

set_target_properties(fic-gui PROPERTIES
    MACOSX_BUNDLE_GUI_IDENTIFIER my.example.com
    MACOSX_BUNDLE_BUNDLE_VERSION ${FIC_GUI_PRODUCT_VERSION_CORE}
    MACOSX_BUNDLE_SHORT_VERSION_STRING ${FIC_GUI_PRODUCT_VERSION_CORE}
    MACOSX_BUNDLE TRUE
    WIN32_EXECUTABLE TRUE
)

if(FIC_MFA_V2_BACKEND)
    find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Concurrent)
    target_sources(fic-gui PRIVATE experimental/mfa-v2/MfaPanel.cpp)
    target_include_directories(fic-gui PRIVATE experimental/mfa-v2)
    target_compile_definitions(fic-gui PRIVATE FIC_MFA_V2_CLIENT)
    target_link_libraries(fic-gui PRIVATE fic_mfa_admin_client Qt${QT_VERSION_MAJOR}::Concurrent)
    install(CODE "message(FATAL_ERROR \"MFA v2 client installation requires the completed package payload\")"
        COMPONENT fic-gui)
else()
    install(TARGETS fic-gui
        RUNTIME DESTINATION "${FIC_PRIVATE_BINDIR}" COMPONENT fic-gui
        BUNDLE DESTINATION "${FIC_PRIVATE_BINDIR}" COMPONENT fic-gui
        LIBRARY DESTINATION "${FIC_PRIVATE_BINDIR}"
        COMPONENT fic-gui)
endif()

if(QT_VERSION_MAJOR EQUAL 6)
    qt_finalize_executable(fic-gui)
endif()
