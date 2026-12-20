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

if (MSVC AND CMAKE_GENERATOR_PLATFORM)
    set(_crashhelper_arch_raw "${CMAKE_GENERATOR_PLATFORM}")
elseif (APPLE AND CMAKE_OSX_ARCHITECTURES)
    list(LENGTH CMAKE_OSX_ARCHITECTURES _crashhelper_osx_arch_count)
    if (_crashhelper_osx_arch_count GREATER 1)
        message(FATAL_ERROR
                "CrashHelper builds one architecture at a time; CMAKE_OSX_ARCHITECTURES='${CMAKE_OSX_ARCHITECTURES}'.")
    endif ()
    set(_crashhelper_arch_raw "${CMAKE_OSX_ARCHITECTURES}")
elseif (CMAKE_SYSTEM_PROCESSOR)
    set(_crashhelper_arch_raw "${CMAKE_SYSTEM_PROCESSOR}")
else ()
    set(_crashhelper_arch_raw "${CMAKE_HOST_SYSTEM_PROCESSOR}")
endif ()
string(TOLOWER "${_crashhelper_arch_raw}" _crashhelper_arch_lower)

if (_crashhelper_arch_lower MATCHES "^(arm64|aarch64)$")
    set(CRASHHELPER_ARCH_MACRO CloverNT_ARCH_ARM64)
elseif (_crashhelper_arch_lower MATCHES "^(x86_64|amd64|x64)$")
    set(CRASHHELPER_ARCH_MACRO CloverNT_ARCH_X64)
else ()
    message(FATAL_ERROR "Unsupported target architecture: ${_crashhelper_arch_raw} (expected x64 or ARM64)")
endif ()

if (WIN32)
    set(CRASHHELPER_SYSTEM_MACRO CloverNT_SYSTEM_WINDOWS)
elseif (APPLE)
    set(CRASHHELPER_SYSTEM_MACRO CloverNT_SYSTEM_MACOS)
elseif (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CRASHHELPER_SYSTEM_MACRO CloverNT_SYSTEM_LINUX)
else ()
    message(FATAL_ERROR "Unsupported operating system: ${CMAKE_SYSTEM_NAME}")
endif ()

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
        $<TARGET_PROPERTY:CloverCore,INTERFACE_INCLUDE_DIRECTORIES>
)
target_include_directories(${PROJECT_NAME} SYSTEM PRIVATE
        $<TARGET_PROPERTY:CloverNT::Runtime,INTERFACE_INCLUDE_DIRECTORIES>
)
if (EXISTS "${CMAKE_BINARY_DIR}/_libcxx_guard")
    target_include_directories(${PROJECT_NAME} SYSTEM PRIVATE "${CMAKE_BINARY_DIR}/_libcxx_guard")
endif ()
target_compile_definitions(${PROJECT_NAME} PRIVATE
        ${CRASHHELPER_SYSTEM_MACRO}
        ${CRASHHELPER_ARCH_MACRO}
        $<$<NOT:$<PLATFORM_ID:Windows>>:CloverNT_SYSTEM_POSIX>
        $<$<PLATFORM_ID:Windows>:WIN32_LEAN_AND_MEAN NOMINMAX>
)
if (CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    target_compile_options(${PROJECT_NAME} PRIVATE /EHsc /utf-8 /Zc:__cplusplus /W4)
else ()
    target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra)
endif ()

target_link_libraries(${PROJECT_NAME} PRIVATE nlohmann_json::nlohmann_json)
if (WIN32)
    target_link_libraries(${PROJECT_NAME} PRIVATE CloverCore)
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

set(LIBCXX_GITHUB_REPO "CloverNT/libcxx-build")
set(LIBCXX_ABI_NAMESPACE "__Cr")
include("${clovercore_SOURCE_DIR}/cmake/Libc++.cmake")
target_use_libcxx(${PROJECT_NAME})

if (CRASHHELPER_BUILD_TESTS)
    find_package(Threads REQUIRED)
    add_executable(CrashHelperSelfTest
            tests/SelfTestMain.cpp
            ${CRASHHELPER_ENGINE_SOURCES}
    )
    target_include_directories(CrashHelperSelfTest PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    if (EXISTS "${CMAKE_BINARY_DIR}/_libcxx_guard")
        target_include_directories(CrashHelperSelfTest SYSTEM PRIVATE "${CMAKE_BINARY_DIR}/_libcxx_guard")
    endif ()
    target_compile_definitions(CrashHelperSelfTest PRIVATE
            ${CRASHHELPER_SYSTEM_MACRO}
            ${CRASHHELPER_ARCH_MACRO}
            $<$<NOT:$<PLATFORM_ID:Windows>>:CloverNT_SYSTEM_POSIX>
            $<$<PLATFORM_ID:Windows>:WIN32_LEAN_AND_MEAN NOMINMAX>
    )
    if (CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
        target_compile_options(CrashHelperSelfTest PRIVATE /EHsc /utf-8 /Zc:__cplusplus /W4)
    else ()
        target_compile_options(CrashHelperSelfTest PRIVATE -Wall -Wextra)
    endif ()
    target_link_libraries(CrashHelperSelfTest PRIVATE Threads::Threads)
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
