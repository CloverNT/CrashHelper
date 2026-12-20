#include "Platform/MacOS/MacCrashBackend.h"

#include "Common/CrashFormatter.h"
#include "Platform/MacOS/MacDumpWriter.h"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <exception>
#include <limits.h>
#include <mach/mach.h>
#include <mach/semaphore.h>
#include <mach/task.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/ucontext.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__) && !defined(__aarch64__) && !defined(__arm64__)
    #error "MacCrashBackend supports only x86_64 and arm64"
#endif

namespace CrashHelper::Backend {

namespace {

    constexpr int    ManagedSignals[]   = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT, SIGTRAP, SIGSYS};
    constexpr size_t ManagedSignalCount = sizeof(ManagedSignals) / sizeof(ManagedSignals[0]);
    constexpr size_t AltStackBytes      = 128 * 1024;

    // Mangled symbol of `v8::TryHandleWebAssemblyTrapPosix(int, siginfo_t*, void*)`
    // on Darwin (`typedef struct __siginfo siginfo_t` -> `P9__siginfo`).
    constexpr const char* V8WasmTrapSymbolDarwin = "_ZN2v829TryHandleWebAssemblyTrapPosixEiP9__siginfoPv";

    struct MacBackendState {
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

        semaphore_t       RequestSem       = SEMAPHORE_NULL;
        semaphore_t       DoneSem          = SEMAPHORE_NULL;
        semaphore_t       ReadySem         = SEMAPHORE_NULL;
        pthread_t         WorkerThread     = nullptr;
        bool              HasWorkerThread  = false;
        mach_port_t       WorkerMachThread = MACH_PORT_NULL;
        std::atomic<bool> ShutdownRequested{false};
        std::atomic<int>  WorkerOutcomeMask{0};
    };

} // namespace

static MacBackendState       State;
static Mac::MacCrashPayload  CrashPayload;
static std::atomic<bool>     Installed{false};
static std::atomic<uint64_t> HandlingTid{0};
static thread_local bool     BypassSignalHooks = false;

static uint64_t currentThreadId() noexcept {
    uint64_t Tid = 0;
    if (pthread_threadid_np(nullptr, &Tid) == 0 && Tid != 0)
        return Tid;
    return static_cast<uint64_t>(pthread_mach_thread_np(pthread_self()));
}

static uint64_t monotonicMilliseconds() noexcept {
    timespec Ts{};
    clock_gettime(CLOCK_MONOTONIC, &Ts);
    return static_cast<uint64_t>(Ts.tv_sec) * 1000ULL + static_cast<uint64_t>(Ts.tv_nsec) / 1000000ULL;
}

static void waitMachSemaphoreUninterruptible(const semaphore_t Sem) noexcept {
    if (Sem == SEMAPHORE_NULL)
        return;
    while (semaphore_wait(Sem) == KERN_ABORTED) {}
}

static bool waitMachSemaphoreTimed(const semaphore_t Sem, const uint32_t TimeoutMs) noexcept {
    if (Sem == SEMAPHORE_NULL)
        return false;
    const uint64_t DeadlineMs = monotonicMilliseconds() + TimeoutMs;
    for (;;) {
        const uint64_t NowMs = monotonicMilliseconds();
        if (NowMs >= DeadlineMs)
            return false;
        const uint64_t        RemMs = DeadlineMs - NowMs;
        const mach_timespec_t Ts{.tv_sec  = static_cast<unsigned int>(RemMs / 1000ULL),
                                 .tv_nsec = static_cast<clock_res_t>((RemMs % 1000ULL) * 1000000ULL)};
        const kern_return_t   Kr = semaphore_timedwait(Sem, Ts);
        if (Kr == KERN_SUCCESS)
            return true;
        if (Kr != KERN_ABORTED)
            return false;
    }
}

static int findSignalSlot(const int Signo) noexcept {
    for (size_t Idx = 0; Idx < ManagedSignalCount; ++Idx) {
        if (ManagedSignals[Idx] == Signo)
            return static_cast<int>(Idx);
    }
    return -1;
}

static int rawSigaction(const int Signo, const struct sigaction* Act, struct sigaction* OldAct) noexcept {
    BypassSignalHooks = true;
    const int Ret     = ::sigaction(Signo, Act, OldAct);
    BypassSignalHooks = false;
    return Ret;
}

static void resolveHostV8TrapHandler() noexcept {
    if (State.ExplicitFirstChanceSet)
        return;
    if (void* Sym = dlsym(RTLD_DEFAULT, V8WasmTrapSymbolDarwin)) {
        State.FirstChanceHandler.store(reinterpret_cast<FirstChanceSignalFn>(Sym), std::memory_order_release);
    }
}

static void buildArtifactPaths() noexcept {
    timespec Now{};
    clock_gettime(CLOCK_REALTIME, &Now);
    CrashPayload.CrashUtc = breakDownUtcSeconds(Now.tv_sec);

    FixedBufferWriter Dmp(CrashPayload.DumpPath, sizeof(CrashPayload.DumpPath));
    Dmp.appendStr(State.DumpDir).appendChar('/').appendStr(State.FilePrefix).appendChar('-');
    formatUtcCompact(CrashPayload.CrashUtc, Dmp);
    Dmp.appendChar('-').appendDec(static_cast<uint64_t>(CrashPayload.Pid)).appendStr(".dmp");

    FixedBufferWriter Log(CrashPayload.ReportPath, sizeof(CrashPayload.ReportPath));
    Log.appendStr(State.DumpDir).appendChar('/').appendStr(State.FilePrefix).appendChar('-');
    formatUtcCompact(CrashPayload.CrashUtc, Log);
    Log.appendChar('-').appendDec(static_cast<uint64_t>(CrashPayload.Pid)).appendStr(".log");
}

static __attribute__((noinline)) void captureCurrentCpuContext(Mdmp::NativeCpuContext& Out) noexcept {
    Out = Mdmp::NativeCpuContext{};
#if defined(__x86_64__)
    Out.ContextFlags               = Mdmp::ContextAmd64Full;
    uint64_t            Gpr[18]    = {};
    alignas(16) uint8_t FxBuf[512] = {};
    asm volatile("movq %%rax, 0(%0)\n\t"
                 "movq %%rbx, 8(%0)\n\t"
                 "movq %%rcx, 16(%0)\n\t"
                 "movq %%rdx, 24(%0)\n\t"
                 "movq %%rdi, 32(%0)\n\t"
                 "movq %%rsi, 40(%0)\n\t"
                 "movq %%rbp, 48(%0)\n\t"
                 "movq %%rsp, 56(%0)\n\t"
                 "movq %%r8,  64(%0)\n\t"
                 "movq %%r9,  72(%0)\n\t"
                 "movq %%r10, 80(%0)\n\t"
                 "movq %%r11, 88(%0)\n\t"
                 "movq %%r12, 96(%0)\n\t"
                 "movq %%r13, 104(%0)\n\t"
                 "movq %%r14, 112(%0)\n\t"
                 "movq %%r15, 120(%0)\n\t"
                 "leaq (%%rip), %%rax\n\t"
                 "movq %%rax, 128(%0)\n\t"
                 "pushfq\n\t"
                 "popq %%rax\n\t"
                 "movq %%rax, 136(%0)\n\t"
                 :
                 : "r"(Gpr)
                 : "rax", "memory");
    asm volatile("fxsave64 (%0)" : : "r"(FxBuf) : "memory");
    Out.Rax    = Gpr[0];
    Out.Rbx    = Gpr[1];
    Out.Rcx    = Gpr[2];
    Out.Rdx    = Gpr[3];
    Out.Rdi    = Gpr[4];
    Out.Rsi    = Gpr[5];
    Out.Rbp    = Gpr[6];
    Out.Rsp    = Gpr[7];
    Out.R8     = Gpr[8];
    Out.R9     = Gpr[9];
    Out.R10    = Gpr[10];
    Out.R11    = Gpr[11];
    Out.R12    = Gpr[12];
    Out.R13    = Gpr[13];
    Out.R14    = Gpr[14];
    Out.R15    = Gpr[15];
    Out.Rip    = Gpr[16];
    Out.EFlags = static_cast<uint32_t>(Gpr[17]);
    std::memcpy(Out.FltSave, FxBuf, sizeof(Out.FltSave));
    std::memcpy(&Out.MxCsr, FxBuf + 24, sizeof(Out.MxCsr));
#else
    Out.ContextFlags = Mdmp::ContextArm64Full;
    uint64_t Gpr[33] = {};
    asm volatile("stp x0,  x1,  [%0, #0]\n\t"
                 "stp x2,  x3,  [%0, #16]\n\t"
                 "stp x4,  x5,  [%0, #32]\n\t"
                 "stp x6,  x7,  [%0, #48]\n\t"
                 "stp x8,  x9,  [%0, #64]\n\t"
                 "stp x10, x11, [%0, #80]\n\t"
                 "stp x12, x13, [%0, #96]\n\t"
                 "stp x14, x15, [%0, #112]\n\t"
                 "stp x16, x17, [%0, #128]\n\t"
                 "stp x18, x19, [%0, #144]\n\t"
                 "stp x20, x21, [%0, #160]\n\t"
                 "stp x22, x23, [%0, #176]\n\t"
                 "stp x24, x25, [%0, #192]\n\t"
                 "stp x26, x27, [%0, #208]\n\t"
                 "stp x28, x29, [%0, #224]\n\t"
                 "str x30,      [%0, #240]\n\t"
                 "mov x1,  sp\n\t"
                 "str x1,       [%0, #248]\n\t"
                 "adr x1,  .\n\t"
                 "str x1,       [%0, #256]\n\t"
                 :
                 : "r"(Gpr)
                 : "x1", "memory");
    std::memcpy(Out.Regs, Gpr, 31 * sizeof(uint64_t));
    Out.Sp = Gpr[31];
    Out.Pc = Gpr[32];
#endif
}

static void* dumpWorkerEntry(void*) noexcept {
    (void) pthread_setname_np("CrashHelper.DumpWorker");
    State.WorkerMachThread = pthread_mach_thread_np(pthread_self());
    (void) semaphore_signal(State.ReadySem);

    for (;;) {
        waitMachSemaphoreUninterruptible(State.RequestSem);
        if (State.ShutdownRequested.load(std::memory_order_acquire))
            return nullptr;

        const int Mask = Mac::writeMacCrashArtifacts(CrashPayload);
        State.WorkerOutcomeMask.store(Mask, std::memory_order_release);
        (void) semaphore_signal(State.DoneSem);
        return nullptr;
    }
}

static void destroySyncPrimitives() noexcept {
    const mach_port_t Task = mach_task_self();
    if (State.RequestSem != SEMAPHORE_NULL) {
        (void) semaphore_destroy(Task, State.RequestSem);
        State.RequestSem = SEMAPHORE_NULL;
    }
    if (State.DoneSem != SEMAPHORE_NULL) {
        (void) semaphore_destroy(Task, State.DoneSem);
        State.DoneSem = SEMAPHORE_NULL;
    }
    if (State.ReadySem != SEMAPHORE_NULL) {
        (void) semaphore_destroy(Task, State.ReadySem);
        State.ReadySem = SEMAPHORE_NULL;
    }
    State.HasWorkerThread  = false;
    State.WorkerMachThread = MACH_PORT_NULL;
}

static void handleCrashCommon(const int                     Signo,
                              const siginfo_t*              Info,
                              const Mdmp::NativeCpuContext& CapturedCtx,
                              const uint32_t                Reason,
                              const char*                   Message) noexcept {
    const uint64_t SelfTid  = currentThreadId();
    uint64_t       Expected = 0;
    if (!HandlingTid.compare_exchange_strong(Expected, SelfTid, std::memory_order_acq_rel)) {
        if (Expected == SelfTid)
            _exit(128 + (Signo != 0 ? Signo : SIGABRT));
        for (;;) {
            timespec Forever{3600, 0};
            nanosleep(&Forever, nullptr);
        }
    }

    if (!Installed.load(std::memory_order_acquire))
        return;

    CrashPayload.Pid              = getpid();
    CrashPayload.CrashMachThread  = pthread_mach_thread_np(pthread_self());
    CrashPayload.WorkerMachThread = State.WorkerMachThread;
    CrashPayload.CrashTid         = SelfTid;
    CrashPayload.SignalNumber     = Signo;
    if (Info != nullptr)
        std::memcpy(&CrashPayload.SigInfo, Info, sizeof(siginfo_t));
    else
        std::memset(&CrashPayload.SigInfo, 0, sizeof(siginfo_t));

    CrashPayload.CrashContext     = CapturedCtx;
    CrashPayload.Reason           = Reason;
    CrashPayload.Message          = Message;
    CrashPayload.MaxStackBytes    = State.MaxStackBytes;
    CrashPayload.WriteCrashReport = State.WriteCrashReport;
    buildArtifactPaths();

    State.WorkerOutcomeMask.store(0, std::memory_order_relaxed);
    (void) semaphore_signal(State.RequestSem);
    const bool Completed   = waitMachSemaphoreTimed(State.DoneSem, State.DumpTimeoutMs);
    const int  OutcomeMask = Completed ? State.WorkerOutcomeMask.load(std::memory_order_acquire) : 0;

    if (State.AfterDump != nullptr) {
        const bool DumpOk   = (OutcomeMask & Mac::MacDumpOkBit) != 0;
        const bool ReportOk = (OutcomeMask & Mac::MacReportOkBit) != 0;
        State.AfterDump(CrashPayload.DumpPath, CrashPayload.ReportPath, DumpOk, ReportOk);
    }
}

static void crashSignalHandler(const int Signo, siginfo_t* Info, void* RawContext) {
    // Give V8's WebAssembly bounds-check trap handler first chance on memory faults
    // (XNU delivers SIGBUS on PROT_NONE guard pages and SIGSEGV on unmapped addresses).
    if (Signo == SIGSEGV || Signo == SIGBUS) {
        const FirstChanceSignalFn FirstChance = State.FirstChanceHandler.load(std::memory_order_acquire);
        if (FirstChance != nullptr && FirstChance(Signo, Info, RawContext))
            return;
    }

    Mdmp::NativeCpuContext CapturedCtx{};
    if (RawContext != nullptr)
        Mac::fillContextFromDarwinUcontext(*static_cast<const ucontext_t*>(RawContext), CapturedCtx);
    else
        captureCurrentCpuContext(CapturedCtx);

    handleCrashCommon(Signo, Info, CapturedCtx, static_cast<uint32_t>(CrashReason::UnhandledException), nullptr);

    struct sigaction DefaultAct{};
    DefaultAct.sa_handler = SIG_DFL;
    sigemptyset(&DefaultAct.sa_mask);
    rawSigaction(Signo, &DefaultAct, nullptr);

    sigset_t Unblock{};
    sigemptyset(&Unblock);
    sigaddset(&Unblock, Signo);
    pthread_sigmask(SIG_UNBLOCK, &Unblock, nullptr);

    (void) pthread_kill(pthread_self(), Signo);
    _exit(128 + Signo);
}

static bool installAltStackInternal(const bool RecordAsPrimary) noexcept {
    stack_t Current{};
    if (sigaltstack(nullptr, &Current) == 0 && (Current.ss_flags & SS_DISABLE) == 0 &&
        Current.ss_size >= AltStackBytes) {
        return true;
    }

    const auto   PageSize   = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t TotalBytes = AltStackBytes + PageSize;
    void*        Region     = mmap(nullptr, TotalBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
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

    if (RecordAsPrimary && !State.HasPrimaryAltStack) {
        State.PrimaryAltStackMapping    = Region;
        State.PrimaryAltStackTotalBytes = TotalBytes;
        State.PreviousPrimaryAltStack   = Previous;
        State.HasPrimaryAltStack        = true;
    }
    return true;
}

bool install(const BackendOptions& Opts) noexcept {
    if (Installed.load(std::memory_order_acquire))
        return true;
    if (Opts.DumpDir == nullptr || Opts.DumpDir[0] == '\0')
        return false;

    FixedBufferWriter(State.DumpDir, sizeof(State.DumpDir)).appendStr(Opts.DumpDir);
    for (size_t Len = std::strlen(State.DumpDir); Len > 1 && State.DumpDir[Len - 1] == '/'; --Len)
        State.DumpDir[Len - 1] = '\0';

    const char* Prefix = (Opts.FilePrefix != nullptr && Opts.FilePrefix[0] != '\0') ? Opts.FilePrefix : "qqnt-crash";
    FixedBufferWriter(State.FilePrefix, sizeof(State.FilePrefix)).appendStr(Prefix);

    if (mkdir(State.DumpDir, 0700) != 0 && errno != EEXIST)
        return false;

    State.DumpTimeoutMs    = Opts.DumpTimeoutMs;
    State.FatalExitStatus  = Opts.MacosFatalExitStatus;
    State.MaxStackBytes    = Opts.MacosMaxStackBytes;
    State.WriteCrashReport = Opts.WriteCrashReport;
    State.AfterDump        = Opts.AfterDump;
    State.SignalsCaptured  = false;
    State.ShutdownRequested.store(false, std::memory_order_relaxed);
    State.WorkerOutcomeMask.store(0, std::memory_order_relaxed);
    resolveHostV8TrapHandler();

    const mach_port_t Task = mach_task_self();
    if (semaphore_create(Task, &State.RequestSem, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS ||
        semaphore_create(Task, &State.DoneSem, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS ||
        semaphore_create(Task, &State.ReadySem, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS) {
        destroySyncPrimitives();
        return false;
    }

    if (pthread_create(&State.WorkerThread, nullptr, &dumpWorkerEntry, nullptr) != 0) {
        destroySyncPrimitives();
        return false;
    }
    State.HasWorkerThread = true;
    waitMachSemaphoreUninterruptible(State.ReadySem);

    Installed.store(true, std::memory_order_release);
    return true;
}

void uninstall() noexcept {
    if (!Installed.exchange(false, std::memory_order_acq_rel))
        return;
    if (HandlingTid.load(std::memory_order_acquire) != 0)
        return;

    if (State.SignalsCaptured) {
        for (size_t Idx = 0; Idx < ManagedSignalCount; ++Idx)
            (void) rawSigaction(ManagedSignals[Idx], &State.SavedExternalActions[Idx], nullptr);
        State.SignalsCaptured = false;
    }

    if (State.CrtInstalled) {
        std::set_terminate(State.SavedTerminate);
        State.CrtInstalled = false;
    }

    if (!State.ExplicitFirstChanceSet)
        State.FirstChanceHandler.store(nullptr, std::memory_order_release);

    if (State.HasPrimaryAltStack) {
        stack_t Active{};
        if (sigaltstack(nullptr, &Active) == 0 && (Active.ss_flags & SS_ONSTACK) == 0) {
            if (sigaltstack(&State.PreviousPrimaryAltStack, nullptr) == 0 && State.PrimaryAltStackMapping != nullptr) {
                munmap(State.PrimaryAltStackMapping, State.PrimaryAltStackTotalBytes);
            }
            State.PrimaryAltStackMapping    = nullptr;
            State.PrimaryAltStackTotalBytes = 0;
            State.HasPrimaryAltStack        = false;
        }
    }

    if (State.HasWorkerThread && State.RequestSem != SEMAPHORE_NULL) {
        State.ShutdownRequested.store(true, std::memory_order_release);
        (void) semaphore_signal(State.RequestSem);
        (void) pthread_join(State.WorkerThread, nullptr);
    }
    destroySyncPrimitives();
}

void installCrtHandlers() noexcept {
    if (State.CrtInstalled)
        return;
    State.SavedTerminate =
            std::set_terminate([] { fatalError(static_cast<uint32_t>(CrashReason::Terminate), "std::terminate"); });
    State.CrtInstalled = true;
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
    for (const int Sig: ManagedSignals)
        sigaddset(&Action.sa_mask, Sig);
    Action.sa_flags = SA_SIGINFO | SA_ONSTACK;

    bool AllInstalled = true;
    for (size_t Idx = 0; Idx < ManagedSignalCount; ++Idx) {
        struct sigaction Previous{};
        if (rawSigaction(ManagedSignals[Idx], &Action, &Previous) != 0) {
            AllInstalled = false;
            continue;
        }
        if (!State.SignalsCaptured || Previous.sa_sigaction != &crashSignalHandler)
            State.SavedExternalActions[Idx] = Previous;

        struct sigaction Current{};
        if (rawSigaction(ManagedSignals[Idx], nullptr, &Current) != 0 || Current.sa_sigaction != &crashSignalHandler)
            AllInstalled = false;
    }
    State.SignalsCaptured = true;
    return AllInstalled;
}

void refreshPriorityHandlers() noexcept {
    resolveHostV8TrapHandler();
    (void) takeOverUnhandledExceptions();
}

[[noreturn]] void fatalError(const uint32_t Reason, const char* Message) noexcept {
    Mdmp::NativeCpuContext Ctx{};
    captureCurrentCpuContext(Ctx);
    handleCrashCommon(0, nullptr, Ctx, Reason, Message);
    _exit(State.FatalExitStatus);
}

void setFirstChanceSignalHandler(const FirstChanceSignalFn Handler) noexcept {
    State.ExplicitFirstChanceSet = (Handler != nullptr);
    State.FirstChanceHandler.store(Handler, std::memory_order_release);
}

bool isManagedCrashSignal(const int Signo) noexcept {
    return findSignalSlot(Signo) >= 0;
}

void (*getSignalHandlerAddress() noexcept)(int, siginfo_t*, void*) {
    return &crashSignalHandler;
}

bool interceptExternalSigaction(const int               Signo,
                                const struct sigaction* NewAct,
                                struct sigaction*       PreviousOut) noexcept {
    if (BypassSignalHooks || !Installed.load(std::memory_order_acquire))
        return false;

    const int Slot = findSignalSlot(Signo);
    if (Slot < 0)
        return false;

    if (NewAct == nullptr) {
        if (PreviousOut != nullptr)
            *PreviousOut = State.SavedExternalActions[Slot];
        return true;
    }

    if ((NewAct->sa_flags & SA_SIGINFO) != 0 && NewAct->sa_sigaction == &crashSignalHandler)
        return false;

    if (PreviousOut != nullptr)
        *PreviousOut = State.SavedExternalActions[Slot];
    State.SavedExternalActions[Slot] = *NewAct;
    return true;
}

bool interceptExternalSignal(const int Signo, void (*NewHandler)(int), void (**PreviousOut)(int)) noexcept {
    if (BypassSignalHooks || !Installed.load(std::memory_order_acquire))
        return false;

    const int Slot = findSignalSlot(Signo);
    if (Slot < 0 || NewHandler == SIG_ERR)
        return false;

    if (PreviousOut != nullptr) {
        const struct sigaction& Prev = State.SavedExternalActions[Slot];
        *PreviousOut                 = (Prev.sa_flags & SA_SIGINFO) != 0 ? SIG_DFL : Prev.sa_handler;
    }

    struct sigaction Synthesized{};
    Synthesized.sa_handler = NewHandler;
    sigemptyset(&Synthesized.sa_mask);
    Synthesized.sa_flags             = SA_RESTART;
    State.SavedExternalActions[Slot] = Synthesized;
    return true;
}

} // namespace CrashHelper::Backend
