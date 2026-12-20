#include "Common/CrashFormatter.h"
#include "Common/CrashTypes.h"
#include "Guard/CrashBackend.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <thread>

#if defined(_WIN32)
    #include <windows.h>
#else
    #include <sys/mman.h>
    #include <unistd.h>
    #if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
        #define MAP_ANONYMOUS MAP_ANON
    #endif
#endif

namespace {

volatile int* InvalidPagePtr = nullptr;

void prepareNoAccessPage() {
#if defined(_WIN32)
    InvalidPagePtr = static_cast<volatile int*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS));
#else
    InvalidPagePtr = static_cast<volatile int*>(mmap(nullptr, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
#endif
}

#if defined(__clang__) || defined(__GNUC__)
__attribute__((noinline))
#endif
void triggerInvalidWrite() {
    *InvalidPagePtr = 42;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Winfinite-recursion"
#if defined(__clang__) || defined(__GNUC__)
__attribute__((noinline))
#endif
int triggerStackOverflow(const int Depth) {
    volatile char FramePayload[4096];
    FramePayload[0] = static_cast<char>(Depth);
    return triggerStackOverflow(Depth + 1) + FramePayload[0];
}
#pragma clang diagnostic pop

void idleBackgroundThread() {
    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(1));
}

void onAfterDump(const char* DumpPath, const char* ReportPath, const bool DumpOk, const bool ReportOk) {
    char                           Buf[1024];
    CrashHelper::FixedBufferWriter Out(Buf, sizeof(Buf));
    Out.appendStr("[SelfTest] dump_ok=")
            .appendDec(DumpOk ? 1 : 0)
            .appendStr(" report_ok=")
            .appendDec(ReportOk ? 1 : 0)
            .appendStr(" dump=")
            .appendStr(DumpPath)
            .appendStr(" report=")
            .appendStr(ReportPath)
            .appendNewline();
#if defined(_WIN32)
    std::fwrite(Out.c_str(), 1, Out.size(), stderr);
    std::fflush(stderr);
#else
    const ssize_t Unused = write(STDERR_FILENO, Out.c_str(), Out.size());
    (void) Unused;
#endif
}

int runLifecycleCycleTest(const std::string& DumpDir) {
    CrashHelper::BackendOptions Opts{};
    Opts.DumpDir    = DumpDir.c_str();
    Opts.FilePrefix = "lifecycle";
    Opts.AfterDump  = &onAfterDump;

    for (int Iter = 0; Iter < 3; ++Iter) {
        if (!CrashHelper::Backend::install(Opts)) {
            std::fprintf(stderr, "install() failed on iteration %d\n", Iter);
            return 1;
        }
        CrashHelper::Backend::installCrtHandlers();
        if (!CrashHelper::Backend::takeOverUnhandledExceptions()) {
            std::fprintf(stderr, "takeOverUnhandledExceptions() failed on iter %d\n", Iter);
            return 1;
        }
        CrashHelper::Backend::refreshPriorityHandlers();
        CrashHelper::Backend::uninstall();
    }
    std::fprintf(stdout, "Lifecycle install/uninstall x3 passed.\n");
    return 0;
}

} // namespace

int main(const int Argc, char** Argv) {
    const char*                 Mode = Argc > 1 ? Argv[1] : "lifecycle";
    const std::filesystem::path OutDir =
            Argc > 2 ? std::filesystem::path(Argv[2]) : (std::filesystem::current_path() / "selftest_dumps");
    const std::string OutDirStr = OutDir.string();

    CrashHelper::RuntimeSnapshot Snap{};
    CrashHelper::RuntimeSnapshotStore::copyTruncated(Snap.RuntimeMode, sizeof(Snap.RuntimeMode), "selftest");
    CrashHelper::RuntimeSnapshotStore::copyTruncated(Snap.QQVersion, sizeof(Snap.QQVersion), "9.9.32-selftest");
    CrashHelper::RuntimeSnapshotStore::copyTruncated(Snap.CloverVersion, sizeof(Snap.CloverVersion), "2.0.0-selftest");
    CrashHelper::RuntimeSnapshotStore::copyTruncated(Snap.PluginVersion, sizeof(Snap.PluginVersion), "0.1.0");
    CrashHelper::RuntimeSnapshotStore::copyTruncated(
            Snap.StartTimeUtc, sizeof(Snap.StartTimeUtc), "2026-11-26 14:00:00 UTC");
    CrashHelper::RuntimeSnapshotStore::copyTruncated(Snap.LoadedPlugins,
                                                     sizeof(Snap.LoadedPlugins),
                                                     "  - clover:CrashHelper v0.1.0\n  - clover:ExamplePlugin v1.2.3");
    CrashHelper::RuntimeSnapshotStore::instance().publish(Snap);

    if (std::strcmp(Mode, "lifecycle") == 0)
        return runLifecycleCycleTest(OutDirStr);

#if !defined(_WIN32)
    if (std::strcmp(Mode, "wasm_trap") == 0) {
        prepareNoAccessPage();
        CrashHelper::BackendOptions WasmOpts{};
        WasmOpts.DumpDir    = OutDirStr.c_str();
        WasmOpts.FilePrefix = "wasm_trap";
        if (!CrashHelper::Backend::install(WasmOpts) || !CrashHelper::Backend::takeOverUnhandledExceptions()) {
            return 4;
        }
        CrashHelper::Backend::setFirstChanceSignalHandler([](int Signo, siginfo_t* Info, void*) -> bool {
            if ((Signo == SIGSEGV || Signo == SIGBUS) && Info != nullptr &&
                Info->si_addr == const_cast<int*>(InvalidPagePtr)) {
                mprotect(const_cast<int*>(InvalidPagePtr), 4096, PROT_READ | PROT_WRITE);
                return true;
            }
            return false;
        });
        triggerInvalidWrite();
        CrashHelper::Backend::uninstall();
        std::fprintf(stdout, "Wasm first-chance trap recovery passed (val=%d).\n", *InvalidPagePtr);
        return *InvalidPagePtr == 42 ? 0 : 5;
    }
#endif

    prepareNoAccessPage();

    CrashHelper::BackendOptions Opts{};
    Opts.DumpDir          = OutDirStr.c_str();
    Opts.FilePrefix       = Mode;
    Opts.WriteCrashReport = true;
    Opts.AfterDump        = &onAfterDump;

    if (!CrashHelper::Backend::install(Opts)) {
        std::fprintf(stderr, "Backend::install failed\n");
        return 2;
    }
    CrashHelper::Backend::installCrtHandlers();
    (void) CrashHelper::Backend::takeOverUnhandledExceptions();

    std::thread(&idleBackgroundThread).detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    if (std::strcmp(Mode, "fatal") == 0) {
        CrashHelper::Backend::fatalError(static_cast<uint32_t>(CrashHelper::CrashReason::FirstUserDefined) + 1U,
                                         "synthetic fatal error for verification");
    }
    if (std::strcmp(Mode, "av") == 0) {
        triggerInvalidWrite();
    } else if (std::strcmp(Mode, "thread_av") == 0) {
        std::thread(&triggerInvalidWrite).join();
    } else if (std::strcmp(Mode, "abort") == 0) {
        std::abort();
    } else if (std::strcmp(Mode, "throw") == 0) {
        throw std::runtime_error("uncaught self-test exception");
    } else if (std::strcmp(Mode, "stack_overflow") == 0) {
        return triggerStackOverflow(0);
#if defined(_WIN32)
    } else if (std::strcmp(Mode, "bugly_stack_veh") == 0) {
        AddVectoredExceptionHandler(0, [](EXCEPTION_POINTERS* Ep) -> LONG {
            if (Ep->ExceptionRecord->ExceptionCode == EXCEPTION_STACK_OVERFLOW)
                TerminateProcess(GetCurrentProcess(), 0xFFFF7001U);
            return EXCEPTION_CONTINUE_SEARCH;
        });
        return triggerStackOverflow(0);
#endif
    }

    std::fprintf(stderr, "Unknown mode: %s\n", Mode);
    CrashHelper::Backend::uninstall();
    return 3;
}
