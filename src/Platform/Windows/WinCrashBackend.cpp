#include "Platform/Windows/WinCrashBackend.h"
#include "Platform/Windows/WinDumpWriter.h"

#include <process.h>
#include <windows.h>

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <exception>
#include <iterator>

namespace CrashHelper::Backend {

namespace {

    constexpr DWORD    StatusHeapCorruption           = 0xC0000374UL;
    constexpr DWORD    StatusStackBufferOverrun       = 0xC0000409UL;
    constexpr DWORD    CrashpadSimulatedExceptionCode = 0x0517A7EDUL;
    constexpr uint32_t FailFastGenerateAddressFlag    = 0x1U;
    constexpr DWORD    WorkerJoinTimeoutMs            = 5000;

    struct WinBackendState {
        Win::DbgHelpLibrary DbgHelp;
        wchar_t             DumpDirWide[MAX_PATH]     = {};
        char                DumpDirUtf8[MAX_PATH * 3] = {};
        char                FilePrefixUtf8[64]        = "qqnt-crash";
        MINIDUMP_TYPE       DumpType                  = static_cast<MINIDUMP_TYPE>(Win::defaultMinidumpType(false));
        DWORD               DumpTimeoutMs             = 30000;
        DWORD               FatalExceptionCode        = 0xE0FA7A10UL;
        bool                WriteCrashReport          = true;
        AfterDumpFn         AfterDump                 = nullptr;

        HANDLE            RequestEvent   = nullptr;
        HANDLE            DoneEvent      = nullptr;
        HANDLE            WorkerThread   = nullptr;
        DWORD             WorkerThreadId = 0;
        std::atomic<bool> ShutdownRequested{false};

        PVOID                         CriticalFaultVeh = nullptr;
        std::atomic<TopLevelFilterFn> SavedExternalFilter{nullptr};
        bool                          FilterCaptured = false;
        std::atomic<bool>             FilterApiStubbed{false};

        bool                       CrtInstalled      = false;
        std::terminate_handler     SavedTerminate    = nullptr;
        _purecall_handler          SavedPurecall     = nullptr;
        _invalid_parameter_handler SavedInvalidParam = nullptr;
        void (*SavedSigabrt)(int)                    = nullptr;

        // Populated by the crashing thread prior to signaling RequestEvent.
        DWORD               CrashThreadId     = 0;
        EXCEPTION_POINTERS* ExceptionPointers = nullptr;
        uint32_t            Reason            = 0;
        const char*         Message           = nullptr;

        Win::DumpWorkspace Workspace;
    };

} // namespace

static WinBackendState    State;
static std::atomic        Installed{false};
static std::atomic<DWORD> HandlingThread{0};

static void* contextInstructionPointer(const CONTEXT& Ctx) noexcept {
#if defined(_M_X64) || defined(__x86_64__)
    return reinterpret_cast<void*>(Ctx.Rip);
#elif defined(_M_ARM64) || defined(__aarch64__)
    return reinterpret_cast<void*>(Ctx.Pc);
#else
    #error "Unsupported Windows architecture"
#endif
}

static bool copyUtf8ToWideTrimmed(
        const char* Utf8, wchar_t* WideOut, const size_t WideCap, char* Utf8Out, const size_t Utf8Cap) noexcept {
    if (Utf8 == nullptr || Utf8[0] == '\0')
        return false;
    if (MultiByteToWideChar(CP_UTF8, 0, Utf8, -1, WideOut, static_cast<int>(WideCap)) <= 0) {
        return false;
    }

    for (size_t Len = std::wcslen(WideOut); Len > 0 && (WideOut[Len - 1] == L'\\' || WideOut[Len - 1] == L'/'); --Len) {
        if (Len == 3 && WideOut[1] == L':')
            break;
        WideOut[Len - 1] = L'\0';
    }

    return WideCharToMultiByte(CP_UTF8, 0, WideOut, -1, Utf8Out, static_cast<int>(Utf8Cap), nullptr, nullptr) > 0;
}

static unsigned __stdcall dumpWorkerEntry(void*) noexcept {
    for (;;) {
        WaitForSingleObject(State.RequestEvent, INFINITE);
        if (State.ShutdownRequested.load(std::memory_order_acquire))
            return 0;

        const Win::DumpJob Job{.WriteDump         = State.DbgHelp.WriteDump,
                               .DumpType          = State.DumpType,
                               .CrashThreadId     = State.CrashThreadId,
                               .WorkerThreadId    = State.WorkerThreadId,
                               .ExceptionPointers = State.ExceptionPointers,
                               .Reason            = State.Reason,
                               .Message           = State.Message,
                               .WriteCrashReport  = State.WriteCrashReport,
                               .DumpDirWide       = State.DumpDirWide,
                               .DumpDirUtf8       = State.DumpDirUtf8,
                               .FilePrefixUtf8    = State.FilePrefixUtf8};


        const auto [DumpSucceeded, ReportSucceeded] = Win::executeDumpJob(Job, State.Workspace);
        if (State.AfterDump != nullptr) {
            State.AfterDump(State.Workspace.DumpPathUtf8,
                            State.Workspace.ReportPathUtf8,
                            DumpSucceeded,
                            ReportSucceeded);
        }

        SetEvent(State.DoneEvent);
        return 0;
    }
}

[[noreturn]] static void
handleCrashAndTerminate(EXCEPTION_POINTERS* Pointers,
                                                 const uint32_t Reason, const char* Message,
                                                 const DWORD ExitCode) noexcept {
    const DWORD SelfTid  = GetCurrentThreadId();
    if (DWORD Expected = 0; !HandlingThread.compare_exchange_strong(Expected, SelfTid, std::memory_order_acq_rel)) {
        if (Expected == SelfTid)
            TerminateProcess(GetCurrentProcess(), ExitCode);
        for (;;)
            Sleep(INFINITE);
    }

    if (Installed.load(std::memory_order_acquire)) {
        State.CrashThreadId     = SelfTid;
        State.ExceptionPointers = Pointers;
        State.Reason            = Reason;
        State.Message           = Message;
        SetEvent(State.RequestEvent);
        WaitForSingleObject(State.DoneEvent, State.DumpTimeoutMs);
    }

    TerminateProcess(GetCurrentProcess(), ExitCode);
    for (;;)
        Sleep(INFINITE);
}

static void sigabrtCallback(int) {
    fatalError(static_cast<uint32_t>(CrashReason::Abort), "abort()");
}

long handleUnhandledException(EXCEPTION_POINTERS* Pointers) noexcept {
    if (IsDebuggerPresent())
        return EXCEPTION_CONTINUE_SEARCH;

    const DWORD Code = (Pointers != nullptr && Pointers->ExceptionRecord != nullptr)
                               ? Pointers->ExceptionRecord->ExceptionCode
                               : State.FatalExceptionCode;

    if (Code == CrashpadSimulatedExceptionCode)
        return EXCEPTION_CONTINUE_SEARCH;

    handleCrashAndTerminate(Pointers, static_cast<uint32_t>(CrashReason::UnhandledException), nullptr, Code);
}

[[noreturn]] void handleFailFastException(EXCEPTION_RECORD* Record, CONTEXT* Context, uint32_t Flags) noexcept {
    CONTEXT CapturedCtx{};
    if (Context == nullptr) {
        RtlCaptureContext(&CapturedCtx);
        Context = &CapturedCtx;
    }

    EXCEPTION_RECORD SynthesizedRec{};
    if (Record == nullptr) {
        SynthesizedRec.ExceptionCode    = StatusStackBufferOverrun;
        SynthesizedRec.ExceptionFlags   = EXCEPTION_NONCONTINUABLE;
        SynthesizedRec.ExceptionAddress = contextInstructionPointer(*Context);
        Record                          = &SynthesizedRec;
    } else if ((Flags & FailFastGenerateAddressFlag) != 0 || Record->ExceptionAddress == nullptr) {
        SynthesizedRec                  = *Record;
        SynthesizedRec.ExceptionAddress = contextInstructionPointer(*Context);
        Record                          = &SynthesizedRec;
    }

    EXCEPTION_POINTERS Pointers{.ExceptionRecord = Record, .ContextRecord = Context};
    const DWORD        ExitCode = Record->ExceptionCode != 0 ? Record->ExceptionCode : StatusStackBufferOverrun;
    handleCrashAndTerminate(
            &Pointers, static_cast<uint32_t>(CrashReason::FailFast), "RaiseFailFastException", ExitCode);
}

static LONG WINAPI topLevelExceptionFilter(EXCEPTION_POINTERS* Pointers) {
    return handleUnhandledException(Pointers);
}

static LONG WINAPI criticalFaultVehHandler(EXCEPTION_POINTERS* Pointers) {
    if (Pointers == nullptr || Pointers->ExceptionRecord == nullptr || IsDebuggerPresent()) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const DWORD Code = Pointers->ExceptionRecord->ExceptionCode;
    if (Code == StatusHeapCorruption) {
        handleCrashAndTerminate(
                Pointers, static_cast<uint32_t>(CrashReason::HeapCorruption), nullptr, StatusHeapCorruption);
    }
    if (Code == EXCEPTION_STACK_OVERFLOW) {
        handleCrashAndTerminate(
                Pointers, static_cast<uint32_t>(CrashReason::UnhandledException), nullptr, EXCEPTION_STACK_OVERFLOW);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void closeSyncHandles() noexcept {
    if (State.WorkerThread != nullptr) {
        CloseHandle(State.WorkerThread);
        State.WorkerThread = nullptr;
    }
    if (State.RequestEvent != nullptr) {
        CloseHandle(State.RequestEvent);
        State.RequestEvent = nullptr;
    }
    if (State.DoneEvent != nullptr) {
        CloseHandle(State.DoneEvent);
        State.DoneEvent = nullptr;
    }
    State.WorkerThreadId = 0;
}

bool install(const BackendOptions& Opts) noexcept {
    if (Installed.load(std::memory_order_acquire))
        return true;
    if (Opts.DumpDir == nullptr || Opts.DumpDir[0] == '\0')
        return false;

    if (!copyUtf8ToWideTrimmed(Opts.DumpDir,
                               State.DumpDirWide,
                               std::size(State.DumpDirWide),
                               State.DumpDirUtf8,
                               sizeof(State.DumpDirUtf8))) {
        return false;
    }

    if (!CreateDirectoryW(State.DumpDirWide, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }

    const char* Prefix = (Opts.FilePrefix != nullptr && Opts.FilePrefix[0] != '\0') ? Opts.FilePrefix : "qqnt-crash";
    RuntimeSnapshotStore::copyTruncated(State.FilePrefixUtf8, sizeof(State.FilePrefixUtf8), Prefix);

    if (!State.DbgHelp.load())
        return false;

    if (Opts.WindowsDumpType != 0) {
        State.DumpType = static_cast<MINIDUMP_TYPE>(Opts.WindowsDumpType);
    } else {
        State.DumpType = static_cast<MINIDUMP_TYPE>(Win::defaultMinidumpType(Opts.WindowsFullMemory));
    }

    State.DumpTimeoutMs      = Opts.DumpTimeoutMs;
    State.FatalExceptionCode = Opts.WindowsFatalExceptionCode;
    State.WriteCrashReport   = Opts.WriteCrashReport;
    State.AfterDump          = Opts.AfterDump;
    State.ShutdownRequested.store(false, std::memory_order_relaxed);
    State.FilterCaptured = false;
    State.FilterApiStubbed.store(false, std::memory_order_relaxed);
    State.SavedExternalFilter.store(nullptr, std::memory_order_relaxed);

    State.RequestEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    State.DoneEvent    = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (State.RequestEvent == nullptr || State.DoneEvent == nullptr) {
        closeSyncHandles();
        State.DbgHelp.unload();
        return false;
    }

    unsigned        ThreadId  = 0;
    const uintptr_t RawThread = _beginthreadex(nullptr, 0, &dumpWorkerEntry, nullptr, 0, &ThreadId);
    if (RawThread == 0) {
        closeSyncHandles();
        State.DbgHelp.unload();
        return false;
    }

    State.WorkerThread   = reinterpret_cast<HANDLE>(RawThread);
    State.WorkerThreadId = ThreadId;
    Installed.store(true, std::memory_order_release);
    return true;
}

void uninstall() noexcept {
    if (!Installed.exchange(false, std::memory_order_acq_rel))
        return;
    if (HandlingThread.load(std::memory_order_acquire) != 0)
        return;

    if (State.CriticalFaultVeh != nullptr) {
        RemoveVectoredExceptionHandler(State.CriticalFaultVeh);
        State.CriticalFaultVeh = nullptr;
    }

    if (State.FilterCaptured && !State.FilterApiStubbed.load(std::memory_order_acquire)) {
        SetUnhandledExceptionFilter(State.SavedExternalFilter.load(std::memory_order_acquire));
    }
    State.FilterCaptured = false;

    if (State.CrtInstalled) {
        std::set_terminate(State.SavedTerminate);
        _set_purecall_handler(State.SavedPurecall);
        _set_invalid_parameter_handler(State.SavedInvalidParam);
        if (State.SavedSigabrt != SIG_ERR)
            std::signal(SIGABRT, State.SavedSigabrt);
        State.CrtInstalled = false;
    }

    if (State.WorkerThread != nullptr && State.RequestEvent != nullptr) {
        State.ShutdownRequested.store(true, std::memory_order_release);
        SetEvent(State.RequestEvent);
        WaitForSingleObject(State.WorkerThread, WorkerJoinTimeoutMs);
    }

    closeSyncHandles();
    State.DbgHelp.unload();
}

void installCrtHandlers() noexcept {
    if (State.CrtInstalled)
        return;

#if !defined(__MINGW32__) || defined(_UCRT)
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    State.SavedSigabrt = std::signal(SIGABRT, &sigabrtCallback);
    State.SavedTerminate =
            std::set_terminate([] { fatalError(static_cast<uint32_t>(CrashReason::Terminate), "std::terminate"); });
    State.SavedPurecall = _set_purecall_handler(
            [] { fatalError(static_cast<uint32_t>(CrashReason::PureVirtualCall), "pure virtual function call"); });
    State.SavedInvalidParam =
            _set_invalid_parameter_handler([](const wchar_t*, const wchar_t*, const wchar_t*, unsigned, uintptr_t) {
                fatalError(static_cast<uint32_t>(CrashReason::InvalidParameter), "CRT invalid parameter");
            });
    State.CrtInstalled = true;
}

bool takeOverUnhandledExceptions() noexcept {
    if (!Installed.load(std::memory_order_acquire))
        return false;

    if (State.CriticalFaultVeh == nullptr) {
        State.CriticalFaultVeh = AddVectoredExceptionHandler(1, &criticalFaultVehHandler);
    }

    const auto Previous = SetUnhandledExceptionFilter(&topLevelExceptionFilter);
    if (!State.FilterCaptured) {
        if (Previous != &topLevelExceptionFilter)
            State.SavedExternalFilter.store(Previous, std::memory_order_release);
        State.FilterCaptured = true;
    } else if (Previous != &topLevelExceptionFilter && Previous != nullptr) {
        State.SavedExternalFilter.store(Previous, std::memory_order_release);
    }

    const bool FilterTookEffect = SetUnhandledExceptionFilter(&topLevelExceptionFilter) == &topLevelExceptionFilter;
    State.FilterApiStubbed.store(!FilterTookEffect, std::memory_order_release);
    return State.CriticalFaultVeh != nullptr;
}

void refreshPriorityHandlers() noexcept {
    if (!Installed.load(std::memory_order_acquire))
        return;

    if (State.CriticalFaultVeh != nullptr) {
        RemoveVectoredExceptionHandler(State.CriticalFaultVeh);
        State.CriticalFaultVeh = nullptr;
    }
    State.CriticalFaultVeh = AddVectoredExceptionHandler(1, &criticalFaultVehHandler);

    if (const auto Previous = SetUnhandledExceptionFilter(&topLevelExceptionFilter);
        Previous != &topLevelExceptionFilter && Previous != nullptr)
        State.SavedExternalFilter.store(Previous, std::memory_order_release);

    const bool FilterTookEffect = SetUnhandledExceptionFilter(&topLevelExceptionFilter) == &topLevelExceptionFilter;
    State.FilterApiStubbed.store(!FilterTookEffect, std::memory_order_release);

    if (State.CrtInstalled) {
        void (*PrevSig)(int) = std::signal(SIGABRT, &sigabrtCallback);
        if (PrevSig != SIG_ERR && PrevSig != &sigabrtCallback)
            State.SavedSigabrt = PrevSig;
    }
}

bool installAltStackForCurrentThread() noexcept {
    return true;
}

[[noreturn]] void fatalError(const uint32_t Reason, const char* Message) noexcept {
    CONTEXT Ctx{};
    RtlCaptureContext(&Ctx);

    EXCEPTION_RECORD Record{};
    Record.ExceptionCode           = State.FatalExceptionCode;
    Record.ExceptionFlags          = EXCEPTION_NONCONTINUABLE;
    Record.ExceptionAddress        = contextInstructionPointer(Ctx);
    Record.NumberParameters        = 1;
    Record.ExceptionInformation[0] = Reason;

    EXCEPTION_POINTERS Pointers{&Record, &Ctx};
    handleCrashAndTerminate(&Pointers, Reason, Message, State.FatalExceptionCode);
}

bool isSetUnhandledFilterStubbed() noexcept {
    return State.FilterApiStubbed.load(std::memory_order_acquire);
}

} // namespace CrashHelper::Backend
