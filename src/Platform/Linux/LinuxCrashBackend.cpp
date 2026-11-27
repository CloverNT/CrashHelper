#include "Platform/Linux/LinuxCrashBackend.h"

#include "Common/CrashFormatter.h"
#include "Platform/Linux/LinuxDumpWriter.h"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <exception>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#if !defined(__x86_64__) && !defined(__aarch64__)
    #error "LinuxCrashBackend supports only x86_64 and aarch64"
#endif

namespace CrashHelper::Backend {

namespace {

    constexpr int    ManagedSignals[]   = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT, SIGTRAP, SIGSYS};
    constexpr size_t ManagedSignalCount = sizeof(ManagedSignals) / sizeof(ManagedSignals[0]);
    constexpr size_t AltStackBytes      = 64 * 1024;
    constexpr size_t ChildStackBytes    = 256 * 1024;

    // Mangled symbol of `v8::TryHandleWebAssemblyTrapPosix(int, siginfo_t*, void*)`
    // exported by Electron / QQNT on Linux.
    constexpr const char* V8WasmTrapSymbol = "_ZN2v829TryHandleWebAssemblyTrapPosixEiP9siginfo_tPv";

    struct LinuxBackendConfig {
        char        DumpDir[PATH_MAX] = {};
        char        FilePrefix[64]    = "qqnt-crash";
        uint32_t    DumpTimeoutMs     = 30000;
        int         FatalExitStatus   = 250;
        uint32_t    MaxStackBytes     = 256 * 1024;
        bool        WriteCrashReport  = true;
        AfterDumpFn AfterDump         = nullptr;

        std::atomic<FirstChanceSignalFn> FirstChanceHandler{nullptr};
        bool                             ExplicitFirstChanceSet = false;

        bool             SignalsCaptured                          = false;
        struct sigaction SavedExternalActions[ManagedSignalCount] = {};

        bool                   CrtInstalled   = false;
        std::terminate_handler SavedTerminate = nullptr;

        void*   PrimaryAltStackMapping    = nullptr;
        size_t  PrimaryAltStackTotalBytes = 0;
        stack_t PreviousPrimaryAltStack{};
        bool    HasPrimaryAltStack = false;
    };

#if defined(__aarch64__)
    struct Aarch64CtxHeader {
        uint32_t Magic;
        uint32_t Size;
    };

    struct Aarch64FpSimdRecord {
        Aarch64CtxHeader Head;
        uint32_t         Fpsr;
        uint32_t         Fpcr;
        __uint128_t      Vregs[32];
    };

    constexpr uint32_t Arm64FpSimdMagic = 0x46508001U;
#endif

} // namespace

static LinuxBackendConfig       Config;
static Linux::LinuxCrashPayload CrashPayload;
static std::atomic<bool>        Installed{false};
static std::atomic<pid_t>       HandlingTid{0};
static thread_local bool        BypassSignalHooks = false;
alignas(16) static char ChildStackStorage[ChildStackBytes];

static pid_t currentTid() noexcept {
    return static_cast<pid_t>(syscall(SYS_gettid));
}

[[noreturn]] static void exitProcessGroup(int Status) noexcept {
    syscall(SYS_exit_group, Status);
    __builtin_unreachable();
}

static uint64_t monotonicMilliseconds() noexcept {
    timespec Ts{};
    clock_gettime(CLOCK_MONOTONIC, &Ts);
    return static_cast<uint64_t>(Ts.tv_sec) * 1000ULL + static_cast<uint64_t>(Ts.tv_nsec) / 1000000ULL;
}

static int findSignalSlot(int Signo) noexcept {
    for (size_t Idx = 0; Idx < ManagedSignalCount; ++Idx) {
        if (ManagedSignals[Idx] == Signo)
            return static_cast<int>(Idx);
    }
    return -1;
}

static int rawSigaction(int Signo, const struct sigaction* Act, struct sigaction* OldAct) noexcept {
    BypassSignalHooks = true;
    const int Ret     = ::sigaction(Signo, Act, OldAct);
    BypassSignalHooks = false;
    return Ret;
}

static void resolveHostV8TrapHandler() noexcept {
    if (Config.ExplicitFirstChanceSet)
        return;
    if (void* Sym = dlsym(RTLD_DEFAULT, V8WasmTrapSymbol)) {
        Config.FirstChanceHandler.store(reinterpret_cast<FirstChanceSignalFn>(Sym), std::memory_order_release);
    }
}

static void captureFloatingPointFromUcontext(const ucontext_t& Uc) noexcept {
    CrashPayload.HasFpState = false;
#if defined(__x86_64__)
    if (Uc.uc_mcontext.fpregs != nullptr) {
        std::memcpy(CrashPayload.FpState, Uc.uc_mcontext.fpregs, sizeof(user_fpregs_struct));
        CrashPayload.HasFpState = true;
    }
#elif defined(__aarch64__)
    const auto*      Base     = reinterpret_cast<const uint8_t*>(Uc.uc_mcontext.__reserved);
    constexpr size_t MaxBytes = sizeof(Uc.uc_mcontext.__reserved);
    size_t           Offset   = 0;
    while (Offset + sizeof(Aarch64CtxHeader) <= MaxBytes) {
        Aarch64CtxHeader Hdr{};
        std::memcpy(&Hdr, Base + Offset, sizeof(Hdr));
        if (Hdr.Magic == 0 || Hdr.Size < sizeof(Aarch64CtxHeader) || Offset + Hdr.Size > MaxBytes) {
            break;
        }
        if (Hdr.Magic == Arm64FpSimdMagic && Hdr.Size >= sizeof(Aarch64FpSimdRecord)) {
            Aarch64FpSimdRecord Rec{};
            std::memcpy(&Rec, Base + Offset, sizeof(Rec));
            user_fpsimd_struct Canonical{};
            std::memcpy(Canonical.vregs, Rec.Vregs, sizeof(Canonical.vregs));
            Canonical.fpsr = Rec.Fpsr;
            Canonical.fpcr = Rec.Fpcr;
            std::memcpy(CrashPayload.FpState, &Canonical, sizeof(Canonical));
            CrashPayload.HasFpState = true;
            break;
        }
        Offset += Hdr.Size;
    }
#endif
}

static void buildArtifactPaths() noexcept {
    timespec Now{};
    clock_gettime(CLOCK_REALTIME, &Now);
    CrashPayload.CrashUtc = breakDownUtcSeconds(Now.tv_sec);

    FixedBufferWriter Dmp(CrashPayload.DumpPath, sizeof(CrashPayload.DumpPath));
    Dmp.appendStr(Config.DumpDir).appendChar('/').appendStr(Config.FilePrefix).appendChar('-');
    formatUtcCompact(CrashPayload.CrashUtc, Dmp);
    Dmp.appendChar('-').appendDec(static_cast<uint64_t>(CrashPayload.Pid)).appendStr(".dmp");

    FixedBufferWriter Log(CrashPayload.ReportPath, sizeof(CrashPayload.ReportPath));
    Log.appendStr(Config.DumpDir).appendChar('/').appendStr(Config.FilePrefix).appendChar('-');
    formatUtcCompact(CrashPayload.CrashUtc, Log);
    Log.appendChar('-').appendDec(static_cast<uint64_t>(CrashPayload.Pid)).appendStr(".log");
}

static int childEntry(void*) noexcept {
    struct sigaction DefaultAct{};
    DefaultAct.sa_handler = SIG_DFL;
    sigset_t UnblockSet;
    sigemptyset(&UnblockSet);
    for (int Sig: ManagedSignals) {
        ::sigaction(Sig, &DefaultAct, nullptr);
        sigaddset(&UnblockSet, Sig);
    }
    sigprocmask(SIG_UNBLOCK, &UnblockSet, nullptr);

    if (CrashPayload.SyncWriteFd >= 0)
        close(CrashPayload.SyncWriteFd);
    if (CrashPayload.SyncReadFd >= 0) {
        char Token = 0;
        while (read(CrashPayload.SyncReadFd, &Token, 1) < 0 && errno == EINTR) {}
        close(CrashPayload.SyncReadFd);
    }

    const int Mask = Linux::writeLinuxCrashArtifacts(CrashPayload);
    exitProcessGroup(Mask);
}

static int waitForDumpChild(pid_t ChildPid, uint32_t TimeoutMs) noexcept {
    const uint64_t StartMs = monotonicMilliseconds();
    for (;;) {
        int         Status = 0;
        const pid_t Ret    = waitpid(ChildPid, &Status, __WALL | WNOHANG);
        if (Ret == ChildPid) {
            if (WIFEXITED(Status))
                return WEXITSTATUS(Status);
            return 0;
        }
        if (Ret < 0 && errno != EINTR)
            return 0;
        if (monotonicMilliseconds() - StartMs >= TimeoutMs) {
            kill(ChildPid, SIGKILL);
            while (waitpid(ChildPid, &Status, __WALL) < 0 && errno == EINTR) {}
            return 0;
        }
        timespec SleepSlice{0, 10 * 1000 * 1000};
        nanosleep(&SleepSlice, nullptr);
    }
}

static void handleCrashCommon(
        int Signo, const siginfo_t* Info, const ucontext_t* Uc, uint32_t Reason, const char* Message) noexcept {
    const pid_t SelfTid  = currentTid();
    pid_t       Expected = 0;
    if (!HandlingTid.compare_exchange_strong(Expected, SelfTid, std::memory_order_acq_rel)) {
        if (Expected == SelfTid)
            exitProcessGroup(128 + (Signo != 0 ? Signo : SIGABRT));
        for (;;) {
            timespec Forever{3600, 0};
            nanosleep(&Forever, nullptr);
        }
    }

    if (!Installed.load(std::memory_order_acquire) || Uc == nullptr)
        return;

    CrashPayload.Pid          = getpid();
    CrashPayload.CrashTid     = SelfTid;
    CrashPayload.SignalNumber = Signo;
    if (Info != nullptr)
        std::memcpy(&CrashPayload.SigInfo, Info, sizeof(siginfo_t));
    else
        std::memset(&CrashPayload.SigInfo, 0, sizeof(siginfo_t));

    std::memcpy(&CrashPayload.UContext, Uc, sizeof(ucontext_t));
    captureFloatingPointFromUcontext(*Uc);
    CrashPayload.Reason           = Reason;
    CrashPayload.Message          = Message;
    CrashPayload.MaxStackBytes    = Config.MaxStackBytes;
    CrashPayload.WriteCrashReport = Config.WriteCrashReport;
    buildArtifactPaths();

    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    int PipeFds[2] = {-1, -1};
    if (pipe2(PipeFds, O_CLOEXEC) != 0) {
        PipeFds[0] = PipeFds[1] = -1;
        prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    }
    CrashPayload.SyncReadFd  = PipeFds[0];
    CrashPayload.SyncWriteFd = PipeFds[1];

    const pid_t ChildPid =
            clone(&childEntry, ChildStackStorage + sizeof(ChildStackStorage), CLONE_FS | CLONE_UNTRACED, nullptr);
    int OutcomeMask = 0;
    if (ChildPid > 0) {
        prctl(PR_SET_PTRACER, ChildPid, 0, 0, 0);
        if (PipeFds[1] >= 0) {
            const char ReadyByte = 1;
            while (write(PipeFds[1], &ReadyByte, 1) < 0 && errno == EINTR) {}
        }
        OutcomeMask = waitForDumpChild(ChildPid, Config.DumpTimeoutMs);
    }

    if (PipeFds[0] >= 0)
        close(PipeFds[0]);
    if (PipeFds[1] >= 0)
        close(PipeFds[1]);

    if (Config.AfterDump != nullptr) {
        const bool DumpOk   = (OutcomeMask & Linux::ChildDumpOkBit) != 0;
        const bool ReportOk = (OutcomeMask & Linux::ChildReportOkBit) != 0;
        Config.AfterDump(CrashPayload.DumpPath, CrashPayload.ReportPath, DumpOk, ReportOk);
    }
}

static void crashSignalHandler(int Signo, siginfo_t* Info, void* RawContext) {
    // Give V8's WebAssembly bounds-check trap handler first chance on memory
    // faults, matching upstream Crashpad's FirstChanceHandler contract.
    if (Signo == SIGSEGV || Signo == SIGBUS) {
        const FirstChanceSignalFn FirstChance = Config.FirstChanceHandler.load(std::memory_order_acquire);
        if (FirstChance != nullptr && FirstChance(Signo, Info, RawContext))
            return;
    }

    handleCrashCommon(Signo,
                      Info,
                      static_cast<const ucontext_t*>(RawContext),
                      static_cast<uint32_t>(CrashReason::UnhandledException),
                      nullptr);

    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct sigaction DefaultAct{};
    DefaultAct.sa_handler = SIG_DFL;
    sigemptyset(&DefaultAct.sa_mask);
    rawSigaction(Signo, &DefaultAct, nullptr);
    syscall(SYS_tgkill, getpid(), currentTid(), Signo);
}

static bool installAltStackInternal(bool RecordAsPrimary) noexcept {
    stack_t Current{};
    if (sigaltstack(nullptr, &Current) == 0 && (Current.ss_flags & SS_DISABLE) == 0 &&
        Current.ss_size >= AltStackBytes) {
        return true;
    }

    const auto   PageSize   = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t TotalBytes = AltStackBytes + PageSize;
    void*        Region     = mmap(nullptr, TotalBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (Region == MAP_FAILED)
        return false;

    (void) mprotect(Region, PageSize, PROT_NONE);
    stack_t AltStack{};
    AltStack.ss_sp    = static_cast<char*>(Region) + PageSize;
    AltStack.ss_size  = AltStackBytes;
    AltStack.ss_flags = 0;

    stack_t Previous{};
    if (sigaltstack(&AltStack, &Previous) != 0) {
        munmap(Region, TotalBytes);
        return false;
    }

    if (RecordAsPrimary && !Config.HasPrimaryAltStack) {
        Config.PrimaryAltStackMapping    = Region;
        Config.PrimaryAltStackTotalBytes = TotalBytes;
        Config.PreviousPrimaryAltStack   = Previous;
        Config.HasPrimaryAltStack        = true;
    }
    return true;
}

bool install(const BackendOptions& Opts) noexcept {
    if (Installed.load(std::memory_order_acquire))
        return true;
    if (Opts.DumpDir == nullptr || Opts.DumpDir[0] == '\0')
        return false;

    FixedBufferWriter(Config.DumpDir, sizeof(Config.DumpDir)).appendStr(Opts.DumpDir);
    for (size_t Len = std::strlen(Config.DumpDir); Len > 1 && Config.DumpDir[Len - 1] == '/'; --Len) {
        Config.DumpDir[Len - 1] = '\0';
    }

    const char* Prefix = (Opts.FilePrefix != nullptr && Opts.FilePrefix[0] != '\0') ? Opts.FilePrefix : "qqnt-crash";
    FixedBufferWriter(Config.FilePrefix, sizeof(Config.FilePrefix)).appendStr(Prefix);

    if (mkdir(Config.DumpDir, 0700) != 0 && errno != EEXIST)
        return false;

    Config.DumpTimeoutMs    = Opts.DumpTimeoutMs;
    Config.FatalExitStatus  = Opts.LinuxFatalExitStatus;
    Config.MaxStackBytes    = Opts.LinuxMaxStackBytes;
    Config.WriteCrashReport = Opts.WriteCrashReport;
    Config.AfterDump        = Opts.AfterDump;
    Config.SignalsCaptured  = false;
    resolveHostV8TrapHandler();

    Installed.store(true, std::memory_order_release);
    return true;
}

void uninstall() noexcept {
    if (!Installed.exchange(false, std::memory_order_acq_rel))
        return;
    if (HandlingTid.load(std::memory_order_acquire) != 0)
        return;

    if (Config.SignalsCaptured) {
        for (size_t Idx = 0; Idx < ManagedSignalCount; ++Idx)
            (void) rawSigaction(ManagedSignals[Idx], &Config.SavedExternalActions[Idx], nullptr);
        Config.SignalsCaptured = false;
    }

    if (Config.CrtInstalled) {
        std::set_terminate(Config.SavedTerminate);
        Config.CrtInstalled = false;
    }

    if (!Config.ExplicitFirstChanceSet)
        Config.FirstChanceHandler.store(nullptr, std::memory_order_release);

    if (Config.HasPrimaryAltStack) {
        stack_t Active{};
        if (sigaltstack(nullptr, &Active) == 0 && (Active.ss_flags & SS_ONSTACK) == 0) {
            if (sigaltstack(&Config.PreviousPrimaryAltStack, nullptr) == 0 &&
                Config.PrimaryAltStackMapping != nullptr) {
                munmap(Config.PrimaryAltStackMapping, Config.PrimaryAltStackTotalBytes);
            }
            Config.PrimaryAltStackMapping    = nullptr;
            Config.PrimaryAltStackTotalBytes = 0;
            Config.HasPrimaryAltStack        = false;
        }
    }
}

void installCrtHandlers() noexcept {
    if (Config.CrtInstalled)
        return;
    Config.SavedTerminate =
            std::set_terminate([] { fatalError(static_cast<uint32_t>(CrashReason::Terminate), "std::terminate"); });
    Config.CrtInstalled = true;
}

bool installAltStackForCurrentThread() noexcept {
    return installAltStackInternal(/*RecordAsPrimary=*/false);
}

bool takeOverUnhandledExceptions() noexcept {
    if (!Installed.load(std::memory_order_acquire))
        return false;

    (void) installAltStackInternal(/*RecordAsPrimary=*/true);

    struct sigaction Action{};
    Action.sa_sigaction = &crashSignalHandler;
    sigemptyset(&Action.sa_mask);
    for (int Sig: ManagedSignals)
        sigaddset(&Action.sa_mask, Sig);
    Action.sa_flags = SA_SIGINFO | SA_ONSTACK;

    bool AllInstalled = true;
    for (size_t Idx = 0; Idx < ManagedSignalCount; ++Idx) {
        struct sigaction Previous{};
        if (rawSigaction(ManagedSignals[Idx], &Action, &Previous) != 0) {
            AllInstalled = false;
            continue;
        }
        if (!Config.SignalsCaptured || Previous.sa_sigaction != &crashSignalHandler) {
            Config.SavedExternalActions[Idx] = Previous;
        }

        struct sigaction Current{};
        if (rawSigaction(ManagedSignals[Idx], nullptr, &Current) != 0 || Current.sa_sigaction != &crashSignalHandler) {
            AllInstalled = false;
        }
    }
    Config.SignalsCaptured = true;
    return AllInstalled;
}

void refreshPriorityHandlers() noexcept {
    resolveHostV8TrapHandler();
    (void) takeOverUnhandledExceptions();
}

[[noreturn]] void fatalError(uint32_t Reason, const char* Message) noexcept {
    ucontext_t Ctx{};
    getcontext(&Ctx);
    handleCrashCommon(0, nullptr, &Ctx, Reason, Message);
    exitProcessGroup(Config.FatalExitStatus);
}

void setFirstChanceSignalHandler(FirstChanceSignalFn Handler) noexcept {
    Config.ExplicitFirstChanceSet = (Handler != nullptr);
    Config.FirstChanceHandler.store(Handler, std::memory_order_release);
}

bool isManagedCrashSignal(int Signo) noexcept {
    return findSignalSlot(Signo) >= 0;
}

void (*getSignalHandlerAddress() noexcept)(int, siginfo_t*, void*) {
    return &crashSignalHandler;
}

bool interceptExternalSigaction(int Signo, const struct sigaction* NewAct, struct sigaction* PreviousOut) noexcept {
    if (BypassSignalHooks || !Installed.load(std::memory_order_acquire))
        return false;

    const int Slot = findSignalSlot(Signo);
    if (Slot < 0)
        return false;

    if (NewAct == nullptr) {
        if (PreviousOut != nullptr)
            *PreviousOut = Config.SavedExternalActions[Slot];
        return true;
    }

    if ((NewAct->sa_flags & SA_SIGINFO) != 0 && NewAct->sa_sigaction == &crashSignalHandler) {
        return false;
    }

    if (PreviousOut != nullptr)
        *PreviousOut = Config.SavedExternalActions[Slot];
    Config.SavedExternalActions[Slot] = *NewAct;
    return true;
}

bool interceptExternalSignal(int Signo, void (*NewHandler)(int), void (**PreviousOut)(int)) noexcept {
    if (BypassSignalHooks || !Installed.load(std::memory_order_acquire))
        return false;

    const int Slot = findSignalSlot(Signo);
    if (Slot < 0 || NewHandler == SIG_ERR)
        return false;

    if (PreviousOut != nullptr) {
        const struct sigaction& Prev = Config.SavedExternalActions[Slot];
        *PreviousOut                 = (Prev.sa_flags & SA_SIGINFO) != 0 ? SIG_DFL : Prev.sa_handler;
    }

    struct sigaction Synthesized{};
    Synthesized.sa_handler = NewHandler;
    sigemptyset(&Synthesized.sa_mask);
    Synthesized.sa_flags              = SA_RESTART;
    Config.SavedExternalActions[Slot] = Synthesized;
    return true;
}

} // namespace CrashHelper::Backend
