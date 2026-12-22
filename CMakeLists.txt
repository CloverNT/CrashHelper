cmake_minimum_required(VERSION 4.0)

set(CLOVER_RUNTIME_MODE "desktop" CACHE STRING "CloverCore target runtime mode used during build (desktop or headless)")
set_property(CACHE CLOVER_RUNTIME_MODE PROPERTY STRINGS desktop headless)
if (NOT CLOVER_RUNTIME_MODE STREQUAL "desktop" AND NOT CLOVER_RUNTIME_MODE STREQUAL "headless")
    message(FATAL_ERROR "Invalid CLOVER_RUNTIME_MODE='${CLOVER_RUNTIME_MODE}' (expected 'desktop' or 'headless')")
endif ()

if (CLOVER_RUNTIME_MODE STREQUAL "headless" AND WIN32)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
endif ()

if (NOT DEFINED CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif ()

set(CLOVER_MANIFEST_IN "${CMAKE_CURRENT_SOURCE_DIR}/clover.json.in")
file(READ "${CLOVER_MANIFEST_IN}" CLOVER_MANIFEST)
string(JSON PLUGIN_NAME GET "${CLOVER_MANIFEST}" name)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CLOVER_MANIFEST_IN}")

project(${PLUGIN_NAME} LANGUAGES C CXX)

if (NOT CMAKE_CXX_COMPILER_ID MATCHES "^(Clang|AppleClang)$")
    message(FATAL_ERROR "This plugin must be compiled with Clang (clang-cl on Windows). Current compiler: ${CMAKE_CXX_COMPILER_ID}")
endif ()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(CRASHHELPER_BUILD_TESTS "Build standalone crash backend self-test executable" OFF)

include(FetchContent)
set(CLOVERNT_GENERATE_DTS OFF CACHE BOOL "" FORCE)
set(CLOVERNT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(CloverCore
        GIT_REPOSITORY https://github.com/CloverNT/CloverCore.git
        GIT_TAG main
        GIT_SHALLOW TRUE
        EXCLUDE_FROM_ALL
)
FetchContent_MakeAvailable(CloverCore)

set(CRASHHELPER_ENGINE_SOURCES
        src/Common/CrashFormatter.cpp
)

if (WIN32)
    list(APPEND CRASHHELPER_ENGINE_SOURCES
            src/Platform/Windows/WinCrashBackend.cpp
            src/Platform/Windows/WinDumpWriter.cpp
    )
elseif (APPLE)
    list(APPEND CRASHHELPER_ENGINE_SOURCES
            src/Platform/MacOS/MachVmMaps.cpp
            src/Platform/MacOS/MacDumpWriter.cpp
            src/Platform/MacOS/MacCrashBackend.cpp
    )
else ()
    list(APPEND CRASHHELPER_ENGINE_SOURCES
            src/Platform/Linux/ProcMaps.cpp
            src/Platform/Linux/LinuxDumpWriter.cpp
            src/Platform/Linux/LinuxCrashBackend.cpp
    )
endif ()

set(CRASHHELPER_PLUGIN_SOURCES
        src/Main.cpp
        src/Config/CrashConfig.cpp
        src/Guard/TakeoverGuard.cpp
        ${CRASHHELPER_ENGINE_SOURCES}
)

add_library(${PROJECT_NAME} SHARED ${CRASHHELPER_PLUGIN_SOURCES})
set_target_properties(${PROJECT_NAME} PROPERTIES
        PREFIX ""
        C_VISIBILITY_PRESET hidden
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        BUILD_WITH_INSTALL_RPATH ON
)

target_include_directories(${PROJECT_NAME} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        $<TARGET_PROPERTY:CloverNT::Core,INTERFACE_INCLUDE_DIRECTORIES>
)
if (CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    target_compile_options(${PROJECT_NAME} PRIVATE /W4)
else ()
    target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra)
endif ()

target_link_libraries(${PROJECT_NAME} PRIVATE
        CloverNT::CompileOptions
        nlohmann_json::nlohmann_json
)
if (WIN32)
    target_link_libraries(${PROJECT_NAME} PRIVATE CloverNT::Core)
elseif (APPLE)
    set_target_properties(${PROJECT_NAME} PROPERTIES
            BUILD_RPATH "@loader_path"
            INSTALL_RPATH "@loader_path"
    )
    target_link_options(${PROJECT_NAME} PRIVATE
            "LINKER:-undefined,dynamic_lookup"
            $<$<NOT:$<CONFIG:Debug>>:LINKER:-dead_strip>
    )
else ()
    target_link_options(${PROJECT_NAME} PRIVATE "LINKER:--exclude-libs,ALL")
endif ()

target_use_libcxx(${PROJECT_NAME})

if (CRASHHELPER_BUILD_TESTS)
    find_package(Threads REQUIRED)
    add_executable(CrashHelperSelfTest
            tests/SelfTestMain.cpp
            ${CRASHHELPER_ENGINE_SOURCES}
    )
    target_include_directories(CrashHelperSelfTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    if (CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
        target_compile_options(CrashHelperSelfTest PRIVATE /W4)
    else ()
        target_compile_options(CrashHelperSelfTest PRIVATE -Wall -Wextra)
    endif ()
    target_link_libraries(CrashHelperSelfTest PRIVATE
            CloverNT::CompileOptions
            Threads::Threads
    )
    target_use_libcxx(CrashHelperSelfTest)
endif ()

set(PLUGIN_ENTRY "${PROJECT_NAME}${CMAKE_SHARED_LIBRARY_SUFFIX}")
set(PLUGIN_DIST "${CMAKE_BINARY_DIR}/dist/${PROJECT_NAME}")
if (APPLE)
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
            COMMAND /usr/bin/codesign --force --sign - --timestamp=none "$<TARGET_FILE:${PROJECT_NAME}>"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${PLUGIN_DIST}"
            COMMAND ${CMAKE_COMMAND} -E rm -f "${PLUGIN_DIST}/${PLUGIN_ENTRY}"
            COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:${PROJECT_NAME}>" "${PLUGIN_DIST}/${PLUGIN_ENTRY}"
            COMMAND /usr/bin/codesign --force --sign - --timestamp=none "${PLUGIN_DIST}/${PLUGIN_ENTRY}"
            VERBATIM)
else ()
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "${PLUGIN_DIST}"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:${PROJECT_NAME}>" "${PLUGIN_DIST}/"
            VERBATIM)
endif ()

if (WIN32)
    set(PLUGIN_PLATFORM "windows")
elseif (APPLE)
    set(PLUGIN_PLATFORM "macos")
else ()
    set(PLUGIN_PLATFORM "linux")
endif ()
configure_file("${CLOVER_MANIFEST_IN}" "${PLUGIN_DIST}/clover.json" @ONLY)
