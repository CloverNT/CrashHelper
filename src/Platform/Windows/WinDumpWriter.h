#pragma once

#include <windows.h>
// dbghelp.h requires windows.h to be included beforehand.
#include <dbghelp.h>

#include <cstdint>

namespace CrashHelper::Win {

using MiniDumpWriteDumpFn = BOOL(WINAPI*)(HANDLE,
                                          DWORD,
                                          HANDLE,
                                          MINIDUMP_TYPE,
                                          PMINIDUMP_EXCEPTION_INFORMATION,
                                          PMINIDUMP_USER_STREAM_INFORMATION,
                                          PMINIDUMP_CALLBACK_INFORMATION);

struct DbgHelpLibrary {
    HMODULE             Module    = nullptr;
    MiniDumpWriteDumpFn WriteDump = nullptr;

    [[nodiscard]] bool load() noexcept;
    void               unload() noexcept;
};

struct DumpJob {
    MiniDumpWriteDumpFn WriteDump         = nullptr;
    MINIDUMP_TYPE       DumpType          = MiniDumpNormal;
    DWORD               CrashThreadId     = 0;
    DWORD               WorkerThreadId    = 0;
    EXCEPTION_POINTERS* ExceptionPointers = nullptr;
    uint32_t            Reason            = 0;
    const char*         Message           = nullptr;
    bool                WriteCrashReport  = true;
    const wchar_t*      DumpDirWide       = nullptr;
    const char*         DumpDirUtf8       = nullptr;
    const char*         FilePrefixUtf8    = nullptr;
};

struct DumpWorkspace {
    static constexpr size_t PathCap     = MAX_PATH + 128;
    static constexpr size_t Utf8PathCap = PathCap * 3;
    static constexpr size_t ReportCap   = 64 * 1024;

    wchar_t DumpPathWide[PathCap]       = {};
    wchar_t ReportPathWide[PathCap]     = {};
    char    DumpPathUtf8[Utf8PathCap]   = {};
    char    ReportPathUtf8[Utf8PathCap] = {};
    char    SafeMessage[512]            = {};
    char    Comment[1024]               = {};
    char    ReportBuffer[ReportCap]     = {};
};

struct DumpOutcome {
    bool DumpSucceeded   = false;
    bool ReportSucceeded = false;
};

[[nodiscard]] constexpr DWORD defaultMinidumpType(bool FullMemory) noexcept {
    constexpr DWORD BaseFlags = MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithThreadInfo |
                                MiniDumpWithUnloadedModules | MiniDumpWithHandleData | MiniDumpWithProcessThreadData;
    return FullMemory ? BaseFlags | MiniDumpWithFullMemory : BaseFlags;
}

[[nodiscard]] DumpOutcome executeDumpJob(const DumpJob& Job, DumpWorkspace& Ws) noexcept;

} // namespace CrashHelper::Win
