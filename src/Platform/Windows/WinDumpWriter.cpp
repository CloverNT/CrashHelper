#include "Platform/Windows/WinDumpWriter.h"

#include "Common/CrashFormatter.h"
#include "Common/CrashTypes.h"

#include <cstring>

namespace CrashHelper::Win {

namespace {

    struct ResolvedModule {
        uint64_t Base          = 0;
        char     BaseName[128] = {};
    };

    struct CallbackContext {
        DWORD ExcludedThreadId = 0;
    };

} // namespace

static constexpr DWORD StatusHeapCorruption     = 0xC0000374UL;
static constexpr DWORD StatusStackBufferOverrun = 0xC0000409UL;

bool DbgHelpLibrary::load() noexcept {
    if (Module != nullptr && WriteDump != nullptr)
        return true;

    Module = LoadLibraryExW(L"dbghelp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (Module == nullptr)
        return false;

    WriteDump =
            reinterpret_cast<MiniDumpWriteDumpFn>(reinterpret_cast<void*>(GetProcAddress(Module, "MiniDumpWriteDump")));
    if (WriteDump == nullptr) {
        FreeLibrary(Module);
        Module = nullptr;
        return false;
    }
    return true;
}

void DbgHelpLibrary::unload() noexcept {
    WriteDump = nullptr;
    if (Module != nullptr) {
        FreeLibrary(Module);
        Module = nullptr;
    }
}

static bool utf8ToWide(const char* Utf8, wchar_t* WideOut, const int WideCap) noexcept {
    if (Utf8 == nullptr || WideOut == nullptr || WideCap <= 0)
        return false;
    return MultiByteToWideChar(CP_UTF8, 0, Utf8, -1, WideOut, WideCap) > 0;
}

static void safeCopyMessage(const char* Src, char* Dst, const size_t DstCap) noexcept {
    if (DstCap == 0)
        return;
    Dst[0] = '\0';
    if (Src == nullptr)
        return;

    __try {
        size_t Idx = 0;
        for (; Idx + 1 < DstCap && Src[Idx] != '\0'; ++Idx)
            Dst[Idx] = Src[Idx];
        Dst[Idx] = '\0';
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Dst[DstCap - 1] = '\0';
    }
}

static uint64_t currentEpochSecondsUtc() noexcept {
    FILETIME Ft{};
    GetSystemTimeAsFileTime(&Ft);
    const ULARGE_INTEGER Ticks{.LowPart = Ft.dwLowDateTime, .HighPart = Ft.dwHighDateTime};

    constexpr uint64_t EpochDiff100Ns = 116444736000000000ULL;
    if (Ticks.QuadPart < EpochDiff100Ns)
        return 0;
    return (Ticks.QuadPart - EpochDiff100Ns) / 10000000ULL;
}

static uint64_t instructionPointerOf(const CONTEXT& Ctx) noexcept {
#if defined(_M_X64) || defined(__x86_64__)
    return Ctx.Rip;
#elif defined(_M_ARM64) || defined(__aarch64__)
    return static_cast<uint64_t>(Ctx.Pc);
#else
    #error "Unsupported Windows architecture"
#endif
}

static const char* exceptionCodeLabel(const DWORD Code) noexcept {
    switch (Code) {
    case EXCEPTION_ACCESS_VIOLATION:
        return "EXCEPTION_ACCESS_VIOLATION";
    case EXCEPTION_IN_PAGE_ERROR:
        return "EXCEPTION_IN_PAGE_ERROR";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
        return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED";
    case EXCEPTION_DATATYPE_MISALIGNMENT:
        return "EXCEPTION_DATATYPE_MISALIGNMENT";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO:
        return "EXCEPTION_FLT_DIVIDE_BY_ZERO";
    case EXCEPTION_FLT_INVALID_OPERATION:
        return "EXCEPTION_FLT_INVALID_OPERATION";
    case EXCEPTION_FLT_OVERFLOW:
        return "EXCEPTION_FLT_OVERFLOW";
    case EXCEPTION_ILLEGAL_INSTRUCTION:
        return "EXCEPTION_ILLEGAL_INSTRUCTION";
    case EXCEPTION_PRIV_INSTRUCTION:
        return "EXCEPTION_PRIV_INSTRUCTION";
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
        return "EXCEPTION_INT_DIVIDE_BY_ZERO";
    case EXCEPTION_INT_OVERFLOW:
        return "EXCEPTION_INT_OVERFLOW";
    case EXCEPTION_STACK_OVERFLOW:
        return "EXCEPTION_STACK_OVERFLOW";
    case EXCEPTION_BREAKPOINT:
        return "EXCEPTION_BREAKPOINT";
    case EXCEPTION_SINGLE_STEP:
        return "EXCEPTION_SINGLE_STEP";
    case StatusHeapCorruption:
        return "STATUS_HEAP_CORRUPTION";
    case StatusStackBufferOverrun:
        return "STATUS_STACK_BUFFER_OVERRUN";
    case 0xE06D7363UL:
        return "CPP_EH_EXCEPTION";
    default:
        return "SEH_EXCEPTION";
    }
}

static bool resolveModuleAtAddress(const uint64_t Address, ResolvedModule& Out) noexcept {
    Out = ResolvedModule{};
    if (Address == 0)
        return false;

    __try {
        PVOID BasePtr = nullptr;
        RtlPcToFileHeader(reinterpret_cast<PVOID>(Address), &BasePtr);
        if (BasePtr == nullptr) {
            MEMORY_BASIC_INFORMATION Mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(Address), &Mbi, sizeof(Mbi)) == sizeof(Mbi) &&
                Mbi.State == MEM_COMMIT && Mbi.Type == MEM_IMAGE) {
                BasePtr = Mbi.AllocationBase;
            }
        }
        if (BasePtr == nullptr)
            return false;

        wchar_t     FullWide[MAX_PATH] = {};
        const DWORD Len                = GetModuleFileNameW(static_cast<HMODULE>(BasePtr), FullWide, MAX_PATH - 1);
        if (Len == 0)
            return false;

        const wchar_t* BaseWide = FullWide;
        for (DWORD Idx = 0; Idx < Len; ++Idx) {
            if (FullWide[Idx] == L'\\' || FullWide[Idx] == L'/')
                BaseWide = &FullWide[Idx + 1];
        }

        if (WideCharToMultiByte(CP_UTF8, 0, BaseWide, -1, Out.BaseName, sizeof(Out.BaseName), nullptr, nullptr) <= 0) {
            return false;
        }

        Out.Base = reinterpret_cast<uint64_t>(BasePtr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Out = ResolvedModule{};
        return false;
    }
}

static void appendAddressWithModule(FixedBufferWriter& Writer, const uint64_t Address) noexcept {
    Writer.appendPtr(Address);
    ResolvedModule Mod{};
    if (resolveModuleAtAddress(Address, Mod) && Address >= Mod.Base) {
        Writer.appendStr(" (").appendStr(Mod.BaseName).appendChar('+').appendHex(Address - Mod.Base).appendChar(')');
    }
}

static bool unwindOneFrame(CONTEXT& Ctx, bool IsFirstFrame) noexcept {
    __try {
#if defined(_M_X64) || defined(__x86_64__)
        const DWORD64 ControlPc = Ctx.Rip;
        if (ControlPc == 0)
            return false;

        DWORD64 ImageBase = 0;
        if (const auto Fn = RtlLookupFunctionEntry(ControlPc, &ImageBase, nullptr); Fn != nullptr) {
            PVOID   HandlerData      = nullptr;
            DWORD64 EstablisherFrame = 0;
            RtlVirtualUnwind(
                    UNW_FLAG_NHANDLER, ImageBase, ControlPc, Fn, &Ctx, &HandlerData, &EstablisherFrame, nullptr);
        } else if (IsFirstFrame && Ctx.Rsp != 0) {
            Ctx.Rip = *reinterpret_cast<const DWORD64*>(Ctx.Rsp);
            Ctx.Rsp += 8;
        } else {
            return false;
        }
        return Ctx.Rip != 0;
#elif defined(_M_ARM64) || defined(__aarch64__)
        const DWORD64 ControlPc = Ctx.Pc;
        if (ControlPc == 0)
            return false;

        DWORD64           ImageBase = 0;
        PRUNTIME_FUNCTION Fn        = RtlLookupFunctionEntry(ControlPc, &ImageBase, nullptr);
        if (Fn != nullptr) {
            PVOID   HandlerData      = nullptr;
            DWORD64 EstablisherFrame = 0;
            RtlVirtualUnwind(
                    UNW_FLAG_NHANDLER, ImageBase, ControlPc, Fn, &Ctx, &HandlerData, &EstablisherFrame, nullptr);
        } else if (IsFirstFrame && Ctx.Lr != 0 && Ctx.Lr != ControlPc) {
            Ctx.Pc = Ctx.Lr;
        } else {
            return false;
        }
        return Ctx.Pc != 0;
#endif
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void appendRegisters(FixedBufferWriter& Writer, const CONTEXT& Ctx) noexcept {
#if defined(_M_X64) || defined(__x86_64__)
    Writer.appendStr("  RAX=").appendPtr(Ctx.Rax);
    Writer.appendStr("  RBX=").appendPtr(Ctx.Rbx);
    Writer.appendStr("  RCX=").appendPtr(Ctx.Rcx).appendNewline();

    Writer.appendStr("  RDX=").appendPtr(Ctx.Rdx);
    Writer.appendStr("  RSI=").appendPtr(Ctx.Rsi);
    Writer.appendStr("  RDI=").appendPtr(Ctx.Rdi).appendNewline();

    Writer.appendStr("  RBP=").appendPtr(Ctx.Rbp);
    Writer.appendStr("  RSP=").appendPtr(Ctx.Rsp);
    Writer.appendStr("  RIP=").appendPtr(Ctx.Rip).appendNewline();

    Writer.appendStr("  R8 =").appendPtr(Ctx.R8);
    Writer.appendStr("  R9 =").appendPtr(Ctx.R9);
    Writer.appendStr("  R10=").appendPtr(Ctx.R10).appendNewline();

    Writer.appendStr("  R11=").appendPtr(Ctx.R11);
    Writer.appendStr("  R12=").appendPtr(Ctx.R12);
    Writer.appendStr("  R13=").appendPtr(Ctx.R13).appendNewline();

    Writer.appendStr("  R14=").appendPtr(Ctx.R14);
    Writer.appendStr("  R15=").appendPtr(Ctx.R15);
    Writer.appendStr("  EFL=").appendHex(Ctx.EFlags, 8, true, true).appendNewline();
#elif defined(_M_ARM64) || defined(__aarch64__)
    for (unsigned Base = 0; Base < 28; Base += 4) {
        Writer.appendStr("  ");
        for (unsigned Off = 0; Off < 4 && (Base + Off) < 29; ++Off) {
            const unsigned RegIdx = Base + Off;
            Writer.appendChar('X');
            if (RegIdx < 10)
                Writer.appendChar('0');
            Writer.appendDec(RegIdx).appendChar('=').appendPtr(Ctx.X[RegIdx]);
            if (Off + 1 < 4 && (Base + Off + 1) < 29)
                Writer.appendStr("  ");
        }
        Writer.appendNewline();
    }
    Writer.appendStr("  FP =").appendPtr(Ctx.Fp);
    Writer.appendStr("  LR =").appendPtr(Ctx.Lr);
    Writer.appendStr("  SP =").appendPtr(Ctx.Sp).appendNewline();
    Writer.appendStr("  PC =").appendPtr(Ctx.Pc);
    Writer.appendStr("  CPSR=").appendHex(Ctx.Cpsr, 8, true, true).appendNewline();
#endif
}

static void appendStackWalk(FixedBufferWriter& Writer, const CONTEXT& InitialCtx) noexcept {
    CONTEXT            WalkCtx   = InitialCtx;
    constexpr unsigned MaxFrames = 48;
    for (unsigned FrameIdx = 0; FrameIdx < MaxFrames; ++FrameIdx) {
        const uint64_t Pc = instructionPointerOf(WalkCtx);
        if (Pc == 0)
            break;

        Writer.appendStr("  #").appendDec(FrameIdx, 2).appendChar(' ');
        appendAddressWithModule(Writer, Pc);
        Writer.appendNewline();

        const uint64_t PrevPc = Pc;
#if defined(_M_X64) || defined(__x86_64__)
        const uint64_t PrevSp = WalkCtx.Rsp;
#else
        const uint64_t PrevSp = WalkCtx.Sp;
#endif
        if (!unwindOneFrame(WalkCtx, FrameIdx == 0))
            break;

#if defined(_M_X64) || defined(__x86_64__)
        const uint64_t NextSp = WalkCtx.Rsp;
#else
        const uint64_t NextSp = WalkCtx.Sp;
#endif
        if (instructionPointerOf(WalkCtx) == PrevPc && NextSp == PrevSp)
            break;
    }
}

static BOOL CALLBACK minidumpCallback(PVOID Param, PMINIDUMP_CALLBACK_INPUT Input, PMINIDUMP_CALLBACK_OUTPUT Output) {
    const auto* Ctx = static_cast<const CallbackContext*>(Param);
    switch (Input->CallbackType) {
    case IncludeThreadCallback:
        return Input->IncludeThread.ThreadId != Ctx->ExcludedThreadId ? TRUE : FALSE;
    case IncludeModuleCallback:
    case ModuleCallback:
    case ThreadCallback:
    case ThreadExCallback:
        return TRUE;
    case ReadMemoryFailureCallback:
        Output->Status = S_OK;
        return TRUE;
    default:
        return FALSE;
    }
}

static void buildArtifactPaths(const DumpJob& Job, const UtcDateTime& UtcNow, DumpWorkspace& Ws) noexcept {
    const DWORD Pid = GetCurrentProcessId();
    const char* Prefix =
            (Job.FilePrefixUtf8 != nullptr && Job.FilePrefixUtf8[0] != '\0') ? Job.FilePrefixUtf8 : "qqnt-crash";

    FixedBufferWriter DmpUtf8(Ws.DumpPathUtf8, sizeof(Ws.DumpPathUtf8));
    DmpUtf8.appendStr(Job.DumpDirUtf8).appendChar('\\').appendStr(Prefix).appendChar('-');
    formatUtcCompact(UtcNow, DmpUtf8);
    DmpUtf8.appendChar('-').appendDec(Pid).appendStr(".dmp");

    FixedBufferWriter LogUtf8(Ws.ReportPathUtf8, sizeof(Ws.ReportPathUtf8));
    LogUtf8.appendStr(Job.DumpDirUtf8).appendChar('\\').appendStr(Prefix).appendChar('-');
    formatUtcCompact(UtcNow, LogUtf8);
    LogUtf8.appendChar('-').appendDec(Pid).appendStr(".log");

    utf8ToWide(Ws.DumpPathUtf8, Ws.DumpPathWide, DumpWorkspace::PathCap);
    utf8ToWide(Ws.ReportPathUtf8, Ws.ReportPathWide, DumpWorkspace::PathCap);
}

static void composeMinidumpComment(const DumpJob& Job, const RuntimeSnapshot& Snap, DumpWorkspace& Ws) noexcept {
    const EXCEPTION_RECORD* Rec  = Job.ExceptionPointers != nullptr ? Job.ExceptionPointers->ExceptionRecord : nullptr;
    const DWORD             Code = Rec != nullptr ? Rec->ExceptionCode : 0UL;
    const auto              Addr = Rec != nullptr ? reinterpret_cast<uint64_t>(Rec->ExceptionAddress) : uint64_t{0};

    FixedBufferWriter Writer(Ws.Comment, sizeof(Ws.Comment));
    Writer.appendStr("CrashHelper reason=")
            .appendStr(crashReasonName(Job.Reason))
            .appendChar('(')
            .appendDec(Job.Reason)
            .appendStr(") tid=")
            .appendDec(Job.CrashThreadId)
            .appendStr(" code=")
            .appendHex(Code, 8, true, true)
            .appendStr(" addr=")
            .appendPtr(Addr)
            .appendStr(" mode=")
            .appendStr(Snap.RuntimeMode)
            .appendStr(" qq=")
            .appendStr(Snap.QQVersion)
            .appendStr(" clover=")
            .appendStr(Snap.CloverVersion);
    if (Ws.SafeMessage[0] != '\0')
        Writer.appendStr(" msg=").appendStr(Ws.SafeMessage);
}

static bool writeMinidumpFile(const DumpJob& Job, DumpWorkspace& Ws) noexcept {
    if (Job.WriteDump == nullptr || Ws.DumpPathWide[0] == L'\0')
        return false;

    const auto FileHandle =
            CreateFileW(Ws.DumpPathWide, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (FileHandle == INVALID_HANDLE_VALUE)
        return false;

    MINIDUMP_EXCEPTION_INFORMATION ExInfo{
            .ThreadId = Job.CrashThreadId, .ExceptionPointers = Job.ExceptionPointers, .ClientPointers = FALSE};


    MINIDUMP_USER_STREAM CommentStream{.Type       = CommentStreamA,
                                       .BufferSize = static_cast<ULONG>(std::strlen(Ws.Comment) + 1),
                                       .Buffer     = Ws.Comment};

    MINIDUMP_USER_STREAM_INFORMATION UserStreams{.UserStreamCount = 1, .UserStreamArray = &CommentStream};

    CallbackContext               CbCtx{Job.WorkerThreadId};
    MINIDUMP_CALLBACK_INFORMATION CbInfo{.CallbackRoutine = &minidumpCallback, .CallbackParam = &CbCtx};


    const BOOL Ok = Job.WriteDump(GetCurrentProcess(),
                                  GetCurrentProcessId(),
                                  FileHandle,
                                  Job.DumpType,
                                  Job.ExceptionPointers != nullptr ? &ExInfo : nullptr,
                                  &UserStreams,
                                  &CbInfo);

    FlushFileBuffers(FileHandle);
    CloseHandle(FileHandle);
    return Ok != FALSE;
}

static bool writeReportFile(const DumpJob&         Job,
                            const UtcDateTime&     UtcNow,
                            const RuntimeSnapshot& Snap,
                            bool                   DumpOk,
                            DumpWorkspace&         Ws) noexcept {
    if (!Job.WriteCrashReport || Ws.ReportPathWide[0] == L'\0')
        return false;

    FixedBufferWriter Out(Ws.ReportBuffer, sizeof(Ws.ReportBuffer));
    Out.appendStr("=== CrashHelper Diagnostic Report ===").appendNewline();
    Out.appendStr("Timestamp     : ");
    formatUtcIso8601(UtcNow, Out);
    Out.appendNewline();

#if defined(_M_ARM64) || defined(__aarch64__)
    Out.appendStr("Platform      : Windows ARM64").appendNewline();
#else
    Out.appendStr("Platform      : Windows x64").appendNewline();
#endif
    Out.appendStr("Process ID    : ").appendDec(GetCurrentProcessId()).appendNewline();
    Out.appendStr("Crash Thread  : ").appendDec(Job.CrashThreadId).appendNewline();
    Out.appendStr("Runtime Mode  : ").appendStr(Snap.RuntimeMode).appendNewline();
    Out.appendStr("QQ Version    : ").appendStr(Snap.QQVersion).appendNewline();
    Out.appendStr("CloverNT      : ").appendStr(Snap.CloverVersion).appendNewline();
    Out.appendStr("CrashHelper   : ").appendStr(Snap.PluginVersion).appendNewline();
    if (Snap.StartTimeUtc[0] != '\0') {
        Out.appendStr("Started At    : ").appendStr(Snap.StartTimeUtc).appendNewline();
    }
    Out.appendStr("Minidump      : ")
            .appendStr(Ws.DumpPathUtf8)
            .appendStr(DumpOk ? " [OK]" : " [FAILED]")
            .appendNewline();
    Out.appendNewline();

    Out.appendStr("--- Crash Summary ---").appendNewline();
    Out.appendStr("Reason        : ")
            .appendStr(crashReasonName(Job.Reason))
            .appendStr(" (")
            .appendDec(Job.Reason)
            .appendChar(')')
            .appendNewline();

    const EXCEPTION_RECORD* Rec = Job.ExceptionPointers != nullptr ? Job.ExceptionPointers->ExceptionRecord : nullptr;
    const CONTEXT*          Ctx = Job.ExceptionPointers != nullptr ? Job.ExceptionPointers->ContextRecord : nullptr;

    if (Rec != nullptr) {
        Out.appendStr("Exception     : ")
                .appendHex(Rec->ExceptionCode, 8, true, true)
                .appendStr(" (")
                .appendStr(exceptionCodeLabel(Rec->ExceptionCode))
                .appendChar(')')
                .appendNewline();

        const auto FaultIp = reinterpret_cast<uint64_t>(Rec->ExceptionAddress);
        Out.appendStr("Faulting IP   : ");
        appendAddressWithModule(Out, FaultIp);
        Out.appendNewline();

        if ((Rec->ExceptionCode == EXCEPTION_ACCESS_VIOLATION || Rec->ExceptionCode == EXCEPTION_IN_PAGE_ERROR) &&
            Rec->NumberParameters >= 2) {
            const ULONG_PTR Op     = Rec->ExceptionInformation[0];
            const char*     OpName = Op == 0 ? "Read" : Op == 1 ? "Write" : Op == 8 ? "Execute" : "Access";
            Out.appendStr("Fault Access  : ")
                    .appendStr(OpName)
                    .appendStr(" at ")
                    .appendPtr(Rec->ExceptionInformation[1])
                    .appendNewline();
        }
    }

    if (Ws.SafeMessage[0] != '\0')
        Out.appendStr("Message       : ").appendStr(Ws.SafeMessage).appendNewline();

    if (Ctx != nullptr) {
        Out.appendNewline();
        Out.appendStr("--- Registers (Crashing Thread) ---").appendNewline();
        appendRegisters(Out, *Ctx);

        Out.appendNewline();
        Out.appendStr("--- Call Stack (Crashing Thread) ---").appendNewline();
        appendStackWalk(Out, *Ctx);
    }

    if (Snap.LoadedPlugins[0] != '\0') {
        Out.appendNewline();
        Out.appendStr("--- Loaded CloverNT Plugins ---").appendNewline();
        Out.appendStr(Snap.LoadedPlugins).appendNewline();
    }

    HANDLE FileHandle = CreateFileW(
            Ws.ReportPathWide, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (FileHandle == INVALID_HANDLE_VALUE)
        return false;

    const char* Data      = Out.c_str();
    auto        Remaining = static_cast<DWORD>(Out.size());
    bool        WriteOk   = true;
    while (Remaining > 0) {
        DWORD Written = 0;
        if (!WriteFile(FileHandle, Data, Remaining, &Written, nullptr) || Written == 0) {
            WriteOk = false;
            break;
        }
        Data += Written;
        Remaining -= Written;
    }

    FlushFileBuffers(FileHandle);
    CloseHandle(FileHandle);
    return WriteOk;
}

DumpOutcome executeDumpJob(const DumpJob& Job, DumpWorkspace& Ws) noexcept {
    safeCopyMessage(Job.Message, Ws.SafeMessage, sizeof(Ws.SafeMessage));

    const UtcDateTime      UtcNow = breakDownUtcSeconds(static_cast<int64_t>(currentEpochSecondsUtc()));
    const RuntimeSnapshot& Snap   = RuntimeSnapshotStore::instance().current();

    buildArtifactPaths(Job, UtcNow, Ws);
    composeMinidumpComment(Job, Snap, Ws);

    DumpOutcome Outcome;
    Outcome.DumpSucceeded   = writeMinidumpFile(Job, Ws);
    Outcome.ReportSucceeded = writeReportFile(Job, UtcNow, Snap, Outcome.DumpSucceeded, Ws);
    return Outcome;
}

} // namespace CrashHelper::Win
