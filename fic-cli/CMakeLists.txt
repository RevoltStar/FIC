cmake_minimum_required(VERSION 3.5)

project(fic_cli LANGUAGES CXX)
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicInstallLayout.cmake)

if(NOT TARGET fic-ipc)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/fic-ipc ${CMAKE_CURRENT_BINARY_DIR}/fic-ipc)
endif()

if(DEFINED FIC_TARGET_PLATFORM AND NOT FIC_TARGET_PLATFORM STREQUAL "")
    include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/FicTargetPlatform.cmake)
else()
    set(FIC_MFA_V2_BACKEND OFF)
endif()
if(FIC_MFA_V2_BACKEND AND NOT TARGET fic_mfa_admin_client)
    if(NOT TARGET fic-core)
        add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/fic-core ${CMAKE_CURRENT_BINARY_DIR}/fic-core)
    endif()
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../fic-common/mfa-v2 ${CMAKE_CURRENT_BINARY_DIR}/mfa-v2)
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(fic-cli
    src/DeviceIdParser.cpp
    src/main.cpp
    src/PolicySetCommand.cpp
)

target_link_libraries(fic-cli PRIVATE fic-ipc)

if(FIC_MFA_V2_BACKEND)
    target_sources(fic-cli PRIVATE src/MfaCommands.cpp)
    target_compile_definitions(fic-cli PRIVATE FIC_MFA_V2_CLIENT)
    target_link_libraries(fic-cli PRIVATE fic_mfa_admin_client)
endif()
install(TARGETS fic-cli RUNTIME DESTINATION "${FIC_PRIVATE_BINDIR}" COMPONENT fic-cli)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../fic/src/resources/completion/fic"
        DESTINATION "${FIC_BASH_COMPLETION_DIR}"
        RENAME fic-cli COMPONENT fic-cli)
