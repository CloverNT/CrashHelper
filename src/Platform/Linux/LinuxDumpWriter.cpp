#include "Platform/Linux/LinuxDumpWriter.h"

#include "Common/CrashTypes.h"
#include "Platform/Linux/MinidumpSpec.h"
#include "Platform/Linux/ProcMaps.h"

#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
    #include <cpuid.h>
#elif !defined(__aarch64__)
    #error "LinuxDumpWriter supports only x86_64 and aarch64"
#endif

namespace CrashHelper::Linux {

namespace {

    constexpr size_t ArenaCapacity       = size_t{1} << 30;
    constexpr size_t MaxProcFileBytes    = size_t{64} << 20;
    constexpr size_t MaxThreads          = 16384;
    constexpr size_t CopyChunkBytes      = 64 * 1024;
    constexpr size_t ReportBufferBytes   = 64 * 1024;
    constexpr size_t MaxStreams          = 14;
    constexpr size_t MaxSafeMessageBytes = 512;

#if defined(__x86_64__)
    constexpr uint64_t StackRedZone = 128;
#else
    constexpr uint64_t StackRedZone = 0;
#endif

    class MinidumpFileWriter {
    public:
        explicit MinidumpFileWriter(const int Fd) noexcept : FileFd(Fd) {}

        [[nodiscard]] bool reserve(const size_t Size, uint32_t& OutRva) noexcept {
            const uint64_t Aligned = NextOffset + 7ULL & ~uint64_t{7ULL};
            if (Aligned + Size > UINT32_MAX) {
                Healthy = false;
                return false;
            }
            OutRva     = static_cast<uint32_t>(Aligned);
            NextOffset = Aligned + Size;
            return true;
        }

        [[nodiscard]] bool writeAt(uint64_t Offset, const void* Data, size_t Size) noexcept {
            const auto* Ptr = static_cast<const char*>(Data);
            while (Size > 0) {
                const ssize_t Written = pwrite(FileFd, Ptr, Size, static_cast<off_t>(Offset));
                if (Written < 0 && errno == EINTR)
                    continue;
                if (Written <= 0) {
                    Healthy = false;
                    return false;
                }
                Ptr += Written;
                Offset += static_cast<uint64_t>(Written);
                Size -= static_cast<size_t>(Written);
            }
            return true;
        }

        [[nodiscard]] bool append(const void* Data, const size_t Size, Mdmp::LocationDescriptor& OutLoc) noexcept {
            uint32_t Rva = 0;
            if (!reserve(Size, Rva))
                return false;
            OutLoc.Rva      = Rva;
            OutLoc.DataSize = static_cast<uint32_t>(Size);
            return writeAt(Rva, Data, Size);
        }

        [[nodiscard]] bool ok() const noexcept {
            return Healthy;
        }

    private:
        int      FileFd     = -1;
        uint64_t NextOffset = 0;
        bool     Healthy    = true;
    };

    struct ThreadSnapshot {
        pid_t                    Tid      = 0;
        bool                     Attached = false;
        Mdmp::NativeCpuContext   Context{};
        Mdmp::LocationDescriptor ContextLocation{};
        Mdmp::MemoryDescriptor   Stack{};
    };

    struct RawLinuxDirent64 {
        [[maybe_unused]] uint64_t       Inode;
        [[maybe_unused]] int64_t        Off;
        [[maybe_unused]] unsigned short Reclen;
        [[maybe_unused]] unsigned char  Type;
        [[maybe_unused]] char           Name[1];
    };

} // namespace

static uint64_t contextIp(const Mdmp::NativeCpuContext& Ctx) noexcept {
#if defined(__x86_64__)
    return Ctx.Rip;
#else
    return Ctx.Pc;
#endif
}

static uint64_t contextSp(const Mdmp::NativeCpuContext& Ctx) noexcept {
#if defined(__x86_64__)
    return Ctx.Rsp;
#else
    return Ctx.Sp;
#endif
}

static uint64_t contextFp(const Mdmp::NativeCpuContext& Ctx) noexcept {
#if defined(__x86_64__)
    return Ctx.Rbp;
#else
    return Ctx.Regs[29];
#endif
}

#if defined(__x86_64__)

static void fillContextFromPtraceRegs(const user_regs_struct&   Regs,
                                      const user_fpregs_struct* FpRegs,
                                      Mdmp::ContextAmd64&       Out) noexcept {
    Out              = Mdmp::ContextAmd64{};
    Out.ContextFlags = Mdmp::ContextAmd64Full;
    Out.Cs           = static_cast<uint16_t>(Regs.cs);
    Out.Ds           = static_cast<uint16_t>(Regs.ds);
    Out.Es           = static_cast<uint16_t>(Regs.es);
    Out.Fs           = static_cast<uint16_t>(Regs.fs);
    Out.Gs           = static_cast<uint16_t>(Regs.gs);
    Out.Ss           = static_cast<uint16_t>(Regs.ss);
    Out.EFlags       = static_cast<uint32_t>(Regs.eflags);
    Out.Rax          = Regs.rax;
    Out.Rcx          = Regs.rcx;
    Out.Rdx          = Regs.rdx;
    Out.Rbx          = Regs.rbx;
    Out.Rsp          = Regs.rsp;
    Out.Rbp          = Regs.rbp;
    Out.Rsi          = Regs.rsi;
    Out.Rdi          = Regs.rdi;
    Out.R8           = Regs.r8;
    Out.R9           = Regs.r9;
    Out.R10          = Regs.r10;
    Out.R11          = Regs.r11;
    Out.R12          = Regs.r12;
    Out.R13          = Regs.r13;
    Out.R14          = Regs.r14;
    Out.R15          = Regs.r15;
    Out.Rip          = Regs.rip;
    if (FpRegs != nullptr) {
        std::memcpy(Out.FltSave, FpRegs, sizeof(Out.FltSave));
        Out.MxCsr = FpRegs->mxcsr;
    }
}

static void fillContextFromUcontext(const ucontext_t&   Uc,
                                    const uint8_t*      FpState,
                                    const bool          HasFpState,
                                    Mdmp::ContextAmd64& Out) noexcept {
    Out                 = Mdmp::ContextAmd64{};
    const greg_t* Gregs = Uc.uc_mcontext.gregs;
    Out.ContextFlags    = Mdmp::ContextAmd64Full;
    const auto CsGsFs   = static_cast<uint64_t>(Gregs[REG_CSGSFS]);
    Out.Cs              = static_cast<uint16_t>(CsGsFs & 0xFFFFU);
    Out.Gs              = static_cast<uint16_t>((CsGsFs >> 16U) & 0xFFFFU);
    Out.Fs              = static_cast<uint16_t>((CsGsFs >> 32U) & 0xFFFFU);
    Out.EFlags          = static_cast<uint32_t>(Gregs[REG_EFL]);
    Out.Rax             = static_cast<uint64_t>(Gregs[REG_RAX]);
    Out.Rcx             = static_cast<uint64_t>(Gregs[REG_RCX]);
    Out.Rdx             = static_cast<uint64_t>(Gregs[REG_RDX]);
    Out.Rbx             = static_cast<uint64_t>(Gregs[REG_RBX]);
    Out.Rsp             = static_cast<uint64_t>(Gregs[REG_RSP]);
    Out.Rbp             = static_cast<uint64_t>(Gregs[REG_RBP]);
    Out.Rsi             = static_cast<uint64_t>(Gregs[REG_RSI]);
    Out.Rdi             = static_cast<uint64_t>(Gregs[REG_RDI]);
    Out.R8              = static_cast<uint64_t>(Gregs[REG_R8]);
    Out.R9              = static_cast<uint64_t>(Gregs[REG_R9]);
    Out.R10             = static_cast<uint64_t>(Gregs[REG_R10]);
    Out.R11             = static_cast<uint64_t>(Gregs[REG_R11]);
    Out.R12             = static_cast<uint64_t>(Gregs[REG_R12]);
    Out.R13             = static_cast<uint64_t>(Gregs[REG_R13]);
    Out.R14             = static_cast<uint64_t>(Gregs[REG_R14]);
    Out.R15             = static_cast<uint64_t>(Gregs[REG_R15]);
    Out.Rip             = static_cast<uint64_t>(Gregs[REG_RIP]);
    if (HasFpState && FpState != nullptr) {
        std::memcpy(Out.FltSave, FpState, sizeof(Out.FltSave));
        Out.MxCsr = reinterpret_cast<const user_fpregs_struct*>(FpState)->mxcsr;
    }
}

static bool readPtraceContext(const pid_t Tid, Mdmp::ContextAmd64& Out) noexcept {
    user_regs_struct Regs{};
    iovec            GpIov{.iov_base = &Regs, .iov_len = sizeof(Regs)};
    if (ptrace(PTRACE_GETREGSET, Tid, reinterpret_cast<void*>(NT_PRSTATUS), &GpIov) != 0 &&
        ptrace(PTRACE_GETREGS, Tid, nullptr, &Regs) != 0) {
        return false;
    }

    user_fpregs_struct FpRegs{};
    iovec              FpIov{.iov_base = &FpRegs, .iov_len = sizeof(FpRegs)};
    const bool         HasFp = ptrace(PTRACE_GETREGSET, Tid, reinterpret_cast<void*>(NT_PRFPREG), &FpIov) == 0 ||
                               ptrace(PTRACE_GETFPREGS, Tid, nullptr, &FpRegs) == 0;
    fillContextFromPtraceRegs(Regs, HasFp ? &FpRegs : nullptr, Out);
    return true;
}

#elif defined(__aarch64__)

static void fillContextFromPtraceRegs(const user_regs_struct&   Regs,
                                      const user_fpsimd_struct* FpSimd,
                                      Mdmp::ContextArm64&       Out) noexcept {
    Out              = Mdmp::ContextArm64{};
    Out.ContextFlags = Mdmp::ContextArm64Full;
    Out.Cpsr         = static_cast<uint32_t>(Regs.pstate);
    std::memcpy(Out.Regs, Regs.regs, sizeof(Out.Regs));
    Out.Sp = Regs.sp;
    Out.Pc = Regs.pc;
    if (FpSimd != nullptr) {
        std::memcpy(Out.NeonRegs, FpSimd->vregs, sizeof(Out.NeonRegs));
        Out.Fpsr = FpSimd->fpsr;
        Out.Fpcr = FpSimd->fpcr;
    }
}

static void fillContextFromUcontext(const ucontext_t&   Uc,
                                    const uint8_t*      FpState,
                                    bool                HasFpState,
                                    Mdmp::ContextArm64& Out) noexcept {
    Out              = Mdmp::ContextArm64{};
    Out.ContextFlags = Mdmp::ContextArm64Full;
    Out.Cpsr         = static_cast<uint32_t>(Uc.uc_mcontext.pstate);
    std::memcpy(Out.Regs, Uc.uc_mcontext.regs, sizeof(Out.Regs));
    Out.Sp = Uc.uc_mcontext.sp;
    Out.Pc = Uc.uc_mcontext.pc;
    if (HasFpState && FpState != nullptr) {
        const auto* FpSimd = reinterpret_cast<const user_fpsimd_struct*>(FpState);
        std::memcpy(Out.NeonRegs, FpSimd->vregs, sizeof(Out.NeonRegs));
        Out.Fpsr = FpSimd->fpsr;
        Out.Fpcr = FpSimd->fpcr;
    }
}

static bool readPtraceContext(pid_t Tid, Mdmp::ContextArm64& Out) noexcept {
    user_regs_struct Regs{};
    iovec            GpIov{&Regs, sizeof(Regs)};
    if (ptrace(PTRACE_GETREGSET, Tid, reinterpret_cast<void*>(NT_PRSTATUS), &GpIov) != 0) {
        return false;
    }

    user_fpsimd_struct FpSimd{};
    iovec              FpIov{&FpSimd, sizeof(FpSimd)};
    const bool         HasFp = ptrace(PTRACE_GETREGSET, Tid, reinterpret_cast<void*>(NT_PRFPREG), &FpIov) == 0;
    fillContextFromPtraceRegs(Regs, HasFp ? &FpSimd : nullptr, Out);
    return true;
}

#endif

static bool attachAndStopThread(const pid_t Tid) noexcept {
    if (ptrace(PTRACE_SEIZE, Tid, nullptr, nullptr) == 0) {
        if (ptrace(PTRACE_INTERRUPT, Tid, nullptr, nullptr) != 0) {
            ptrace(PTRACE_DETACH, Tid, nullptr, nullptr);
            return false;
        }
    } else if (ptrace(PTRACE_ATTACH, Tid, nullptr, nullptr) != 0) {
        return false;
    }

    int Status = 0;
    for (;;) {
        const pid_t Ret = waitpid(Tid, &Status, __WALL);
        if (Ret == Tid)
            break;
        if (Ret < 0 && errno == EINTR)
            continue;
        ptrace(PTRACE_DETACH, Tid, nullptr, nullptr);
        return false;
    }
    if (!WIFSTOPPED(Status))
        return false;
    return true;
}

static const char* signalName(const int Signo) noexcept {
    switch (Signo) {
    case SIGSEGV:
        return "SIGSEGV";
    case SIGBUS:
        return "SIGBUS";
    case SIGFPE:
        return "SIGFPE";
    case SIGILL:
        return "SIGILL";
    case SIGABRT:
        return "SIGABRT";
    case SIGTRAP:
        return "SIGTRAP";
    case SIGSYS:
        return "SIGSYS";
    default:
        return "SIGNAL";
    }
}

static std::string_view moduleBaseName(const ModuleEntry& Mod) noexcept {
    const std::string_view Full(Mod.Path, Mod.PathLen);
    if (const size_t Slash = Full.rfind('/'); Slash != std::string_view::npos && Slash + 1 < Full.size())
        return Full.substr(Slash + 1);
    return Full;
}

static void appendBuildIdHex(FixedBufferWriter& Out, const ModuleEntry& Mod) noexcept {
    if (Mod.BuildIdSize == 0)
        return;
    const uint32_t Limit = Mod.BuildIdSize < 20U ? Mod.BuildIdSize : 20U;
    for (uint32_t Idx = 0; Idx < Limit; ++Idx)
        Out.appendHex(Mod.BuildId[Idx], 2, false, false);
}

static void
appendAddressWithModule(FixedBufferWriter& Out, const uint64_t Address, const ProcMapsTable& Maps) noexcept {
    Out.appendPtr(Address);
    const ModuleEntry* Mod = Maps.findModuleAt(Address);
    if (Mod == nullptr || Address < Mod->Base)
        return;

    Out.appendStr(" (").appendView(moduleBaseName(*Mod)).appendChar('+').appendHex(Address - Mod->Base);
    if (Mod->BuildIdSize > 0) {
        Out.appendStr(" [");
        appendBuildIdHex(Out, *Mod);
        Out.appendChar(']');
    }
    Out.appendChar(')');
}

namespace {

    class ChildArtifactBuilder {
    public:
        explicit ChildArtifactBuilder(const LinuxCrashPayload& InPayload) noexcept : Payload(InPayload) {}

        [[nodiscard]] int run() noexcept;

    private:
        [[nodiscard]] char*  readFileIntoArena(const char* Path, size_t& OutSize) noexcept;
        [[nodiscard]] char*  readProcPidFile(const char* SubPath, size_t& OutSize) noexcept;
        [[nodiscard]] size_t enumerateThreadIds(pid_t* OutTids, size_t MaxCount) const noexcept;
        void                 collectThreads() noexcept;
        void                 detachThreads() noexcept;
        void                 readSafeCallerMessage() noexcept;

        void               addStream(Mdmp::StreamType Type, const Mdmp::LocationDescriptor& Loc) noexcept;
        [[nodiscard]] bool copyProcessMemory(uint64_t Address, size_t Size, uint32_t Rva) noexcept;
        [[nodiscard]] bool writeMinidumpString(const char* Utf8, size_t Len, uint32_t& OutRva) noexcept;
        [[nodiscard]] bool writeThreadListStream() noexcept;
        [[nodiscard]] bool writeMemoryListStream() noexcept;
        [[nodiscard]] bool writeModuleListStream() noexcept;
        [[nodiscard]] bool writeExceptionStream() noexcept;
        [[nodiscard]] bool writeSystemInfoStream() noexcept;
        [[nodiscard]] bool writeRawFileStream(Mdmp::StreamType Type, const char* Path) noexcept;
        [[nodiscard]] bool writeProcPidStream(Mdmp::StreamType Type, const char* SubPath) noexcept;
        [[nodiscard]] bool writeCommentStream() noexcept;

        [[nodiscard]] bool generateMinidump() noexcept;
        [[nodiscard]] bool generateDiagnosticReport(bool DumpOk) noexcept;
        void appendRegistersReport(FixedBufferWriter& Out, const Mdmp::NativeCpuContext& Ctx) const noexcept;
        void appendCallStackReport(FixedBufferWriter& Out, const Mdmp::NativeCpuContext& Ctx) const noexcept;

        const LinuxCrashPayload& Payload;
        BumpArena                Arena;
        ProcessMemoryReader      Memory;
        ProcMapsTable            MapsTable;
        MinidumpFileWriter*      Writer  = nullptr;
        uint8_t*                 Scratch = nullptr;

        ThreadSnapshot* Threads                          = nullptr;
        size_t          ThreadCount                      = 0;
        char*           MapsText                         = nullptr;
        size_t          MapsSize                         = 0;
        char            SafeMessage[MaxSafeMessageBytes] = {};

        Mdmp::Directory Directory[MaxStreams] = {};
        size_t          StreamCount           = 0;
    };

} // namespace

int ChildArtifactBuilder::run() noexcept {
    if (!Arena.init(ArenaCapacity))
        return 0;

    Scratch = static_cast<uint8_t*>(Arena.alloc(CopyChunkBytes, 16));
    if (Scratch == nullptr)
        return 0;

    collectThreads();
    if (Threads == nullptr || ThreadCount == 0)
        return 0;

    Memory.init(Payload.Pid, &Payload);
    readSafeCallerMessage();

    MapsText = readProcPidFile("maps", MapsSize);
    if (MapsText != nullptr) {
        MapsTable.parseMaps(MapsText, MapsSize, Arena);
        MapsTable.collectModules(Memory, Arena, Scratch, CopyChunkBytes);
    }

    const bool DumpOk   = generateMinidump();
    const bool ReportOk = generateDiagnosticReport(DumpOk);

    int ResultMask = 0;
    if (DumpOk)
        ResultMask |= ChildDumpOkBit;
    if (ReportOk)
        ResultMask |= ChildReportOkBit;
    return ResultMask;
}

char* ChildArtifactBuilder::readFileIntoArena(const char* Path, size_t& OutSize) noexcept {
    OutSize      = 0;
    const int Fd = open(Path, O_RDONLY | O_CLOEXEC);
    if (Fd < 0)
        return nullptr;

    auto* Buffer = static_cast<char*>(Arena.alloc(MaxProcFileBytes, 16));
    if (Buffer == nullptr) {
        close(Fd);
        return nullptr;
    }

    size_t Total = 0;
    while (Total + 1 < MaxProcFileBytes) {
        const ssize_t Got = read(Fd, Buffer + Total, MaxProcFileBytes - 1 - Total);
        if (Got < 0 && errno == EINTR)
            continue;
        if (Got <= 0)
            break;
        Total += static_cast<size_t>(Got);
    }
    close(Fd);

    Buffer[Total] = '\0';
    Arena.shrinkLast(Buffer, Total + 1);
    OutSize = Total;
    return Buffer;
}

char* ChildArtifactBuilder::readProcPidFile(const char* SubPath, size_t& OutSize) noexcept {
    char PathBuf[64];
    FixedBufferWriter(PathBuf, sizeof(PathBuf))
            .appendStr("/proc/")
            .appendDec(static_cast<uint64_t>(Payload.Pid))
            .appendChar('/')
            .appendStr(SubPath);
    return readFileIntoArena(PathBuf, OutSize);
}

size_t ChildArtifactBuilder::enumerateThreadIds(pid_t* OutTids, const size_t MaxCount) const noexcept {
    char TaskDir[64];
    FixedBufferWriter(TaskDir, sizeof(TaskDir))
            .appendStr("/proc/")
            .appendDec(static_cast<uint64_t>(Payload.Pid))
            .appendStr("/task");

    const int DirFd = open(TaskDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (DirFd < 0)
        return 0;

    size_t          Count = 0;
    alignas(8) char DentBuf[4096];
    for (;;) {
        const long Bytes = syscall(SYS_getdents64, DirFd, DentBuf, sizeof(DentBuf));
        if (Bytes <= 0)
            break;

        for (long Pos = 0; Pos < Bytes;) {
            const auto* Entry = reinterpret_cast<const RawLinuxDirent64*>(DentBuf + static_cast<size_t>(Pos));
            Pos += Entry->Reclen;
            const char* Name = Entry->Name;
            if (*Name < '0' || *Name > '9')
                continue;

            pid_t Tid = 0;
            for (const char* Cur = Name; *Cur >= '0' && *Cur <= '9'; ++Cur)
                Tid = Tid * 10 + (*Cur - '0');
            if (Tid > 0 && Count < MaxCount)
                OutTids[Count++] = Tid;
        }
    }
    close(DirFd);
    return Count;
}

void ChildArtifactBuilder::collectThreads() noexcept {
    auto*        Tids     = Arena.allocArray<pid_t>(MaxThreads);
    const size_t TidCount = Tids != nullptr ? enumerateThreadIds(Tids, MaxThreads) : 0;
    Threads               = Arena.allocArray<ThreadSnapshot>(TidCount + 1);
    if (Threads == nullptr)
        return;

    // Crashing thread always occupies slot 0 using its captured signal ucontext.
    ThreadSnapshot& Crashed = Threads[ThreadCount++];
    Crashed.Tid             = Payload.CrashTid;
    fillContextFromUcontext(Payload.UContext, Payload.FpState, Payload.HasFpState, Crashed.Context);

    for (size_t Idx = 0; Idx < TidCount; ++Idx) {
        if (Tids[Idx] == Payload.CrashTid)
            continue;

        ThreadSnapshot& Snap = Threads[ThreadCount];
        Snap.Tid             = Tids[Idx];
        if (!attachAndStopThread(Snap.Tid))
            continue;

        Snap.Attached = true;
        if (!readPtraceContext(Snap.Tid, Snap.Context)) {
            ptrace(PTRACE_DETACH, Snap.Tid, nullptr, nullptr);
            Snap = ThreadSnapshot{};
            continue;
        }
        ++ThreadCount;
    }
}

void ChildArtifactBuilder::detachThreads() noexcept {
    if (Threads == nullptr)
        return;
    for (size_t Idx = 0; Idx < ThreadCount; ++Idx) {
        if (Threads[Idx].Attached) {
            ptrace(PTRACE_DETACH, Threads[Idx].Tid, nullptr, nullptr);
            Threads[Idx].Attached = false;
        }
    }
}

void ChildArtifactBuilder::readSafeCallerMessage() noexcept {
    std::memset(SafeMessage, 0, sizeof(SafeMessage));
    if (Payload.Message == nullptr)
        return;

    const size_t ReadBytes =
            Memory.read(reinterpret_cast<uint64_t>(Payload.Message), SafeMessage, sizeof(SafeMessage) - 1);
    SafeMessage[ReadBytes] = '\0';
}

void ChildArtifactBuilder::addStream(Mdmp::StreamType Type, const Mdmp::LocationDescriptor& Loc) noexcept {
    if (StreamCount < MaxStreams)
        Directory[StreamCount++] = {.StreamTypeVal = static_cast<uint32_t>(Type), .Location = Loc};
}

bool ChildArtifactBuilder::copyProcessMemory(const uint64_t Address, const size_t Size, const uint32_t Rva) noexcept {
    size_t Done = 0;
    while (Done < Size) {
        const size_t Chunk = Size - Done < CopyChunkBytes ? Size - Done : CopyChunkBytes;
        if (const size_t Got = Memory.read(Address + Done, Scratch, Chunk); Got < Chunk)
            std::memset(Scratch + Got, 0, Chunk - Got);
        if (!Writer->writeAt(Rva + Done, Scratch, Chunk))
            return false;
        Done += Chunk;
    }
    return true;
}

bool ChildArtifactBuilder::writeMinidumpString(const char* Utf8, const size_t Len, uint32_t& OutRva) noexcept {
    const size_t MaxUnits = Len + 1;
    auto*        RawBuf   = Arena.allocArray<uint16_t>(MaxUnits + 3);
    if (RawBuf == nullptr)
        return false;

    const size_t WrittenUnits = convertUtf8ToUtf16Le(Utf8, Len, RawBuf + 2, MaxUnits);
    const auto   ByteLength   = static_cast<uint32_t>(WrittenUnits * 2);
    std::memcpy(RawBuf, &ByteLength, sizeof(ByteLength));
    RawBuf[WrittenUnits + 2] = 0;

    const size_t TotalBytes = sizeof(uint32_t) + ByteLength + sizeof(uint16_t);
    return Writer->reserve(TotalBytes, OutRva) && Writer->writeAt(OutRva, RawBuf, TotalBytes);
}

bool ChildArtifactBuilder::writeThreadListStream() noexcept {
    const size_t ListBytes = sizeof(uint32_t) + sizeof(Mdmp::Thread) * ThreadCount;
    uint32_t     ListRva   = 0;
    if (!Writer->reserve(ListBytes, ListRva))
        return false;

    const auto Count32 = static_cast<uint32_t>(ThreadCount);
    (void) Writer->writeAt(ListRva, &Count32, sizeof(Count32));

    for (size_t Idx = 0; Idx < ThreadCount; ++Idx) {
        ThreadSnapshot& Thr = Threads[Idx];
        (void) Writer->append(&Thr.Context, sizeof(Thr.Context), Thr.ContextLocation);

        const uint64_t Sp = contextSp(Thr.Context);
        if (const MemoryMapping* StackMap = MapsTable.findStackMapping(Sp)) {
            uint64_t Start = Sp > StackRedZone ? Sp - StackRedZone & ~uint64_t{15ULL} : 0;
            if (Start < StackMap->Start)
                Start = StackMap->Start;

            const uint64_t Base = Sp > StackMap->Start ? Sp : StackMap->Start;
            uint64_t       End  = StackMap->End;
            if (End - Base > Payload.MaxStackBytes)
                End = Base + Payload.MaxStackBytes;

            if (End > Start) {
                const auto StackBytes = End - Start;
                if (uint32_t StackRva = 0;
                    Writer->reserve(StackBytes, StackRva) && copyProcessMemory(Start, StackBytes, StackRva)) {
                    Thr.Stack.StartOfMemoryRange = Start;
                    Thr.Stack.Memory             = {.DataSize = static_cast<uint32_t>(StackBytes), .Rva = StackRva};
                }
            }
        }

        Mdmp::Thread RawThread{};
        RawThread.ThreadId      = static_cast<uint32_t>(Thr.Tid);
        RawThread.Stack         = Thr.Stack;
        RawThread.ThreadContext = Thr.ContextLocation;
        (void) Writer->writeAt(ListRva + sizeof(uint32_t) + sizeof(Mdmp::Thread) * Idx, &RawThread, sizeof(RawThread));
    }

    addStream(Mdmp::StreamType::ThreadList, {.DataSize = static_cast<uint32_t>(ListBytes), .Rva = ListRva});
    return Writer->ok();
}

bool ChildArtifactBuilder::writeMemoryListStream() noexcept {
    auto* Ranges = Arena.allocArray<Mdmp::MemoryDescriptor>(ThreadCount + 1);
    if (Ranges == nullptr)
        return false;

    uint32_t Count = 0;
    for (size_t Idx = 0; Idx < ThreadCount; ++Idx) {
        if (Threads[Idx].Stack.Memory.DataSize != 0)
            Ranges[Count++] = Threads[Idx].Stack;
    }

    const size_t StreamBytes = sizeof(uint32_t) + sizeof(Mdmp::MemoryDescriptor) * Count;
    uint32_t     Rva         = 0;
    if (!Writer->reserve(StreamBytes, Rva))
        return false;

    (void) Writer->writeAt(Rva, &Count, sizeof(Count));
    if (Count > 0) {
        (void) Writer->writeAt(Rva + sizeof(uint32_t), Ranges, sizeof(Mdmp::MemoryDescriptor) * Count);
    }
    addStream(Mdmp::StreamType::MemoryList, {.DataSize = static_cast<uint32_t>(StreamBytes), .Rva = Rva});
    return Writer->ok();
}

bool ChildArtifactBuilder::writeModuleListStream() noexcept {
    const size_t       ModCount  = MapsTable.moduleCount();
    const ModuleEntry* Mods      = MapsTable.modules();
    const size_t       ListBytes = sizeof(uint32_t) + sizeof(Mdmp::Module) * ModCount;
    uint32_t           ListRva   = 0;
    if (!Writer->reserve(ListBytes, ListRva))
        return false;

    const auto Count32 = static_cast<uint32_t>(ModCount);
    (void) Writer->writeAt(ListRva, &Count32, sizeof(Count32));

    for (size_t Idx = 0; Idx < ModCount; ++Idx) {
        const auto& [Base, End, Path, PathLen, BuildId, BuildIdSize] = Mods[Idx];
        Mdmp::Module RawMod{};
        RawMod.BaseOfImage       = Base;
        const uint64_t ImageSpan = End - Base;
        RawMod.SizeOfImage       = ImageSpan > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(ImageSpan);
        (void) writeMinidumpString(Path, PathLen, RawMod.ModuleNameRva);

        if (BuildIdSize != 0) {
            uint8_t CvBuf[sizeof(uint32_t) + MaxBuildIdBytes];
            std::memcpy(CvBuf, &Mdmp::CvSignatureElf, sizeof(uint32_t));
            std::memcpy(CvBuf + sizeof(uint32_t), BuildId, BuildIdSize);
            (void) Writer->append(CvBuf, sizeof(uint32_t) + BuildIdSize, RawMod.CvRecord);
        }

        (void) Writer->writeAt(ListRva + sizeof(uint32_t) + sizeof(Mdmp::Module) * Idx, &RawMod, sizeof(RawMod));
    }

    addStream(Mdmp::StreamType::ModuleList, {.DataSize = static_cast<uint32_t>(ListBytes), .Rva = ListRva});
    return Writer->ok();
}

bool ChildArtifactBuilder::writeExceptionStream() noexcept {
    Mdmp::ExceptionStream ExStream{};
    ExStream.ThreadId = static_cast<uint32_t>(Payload.CrashTid);
    const uint64_t Ip = contextIp(Threads[0].Context);

    if (Payload.SignalNumber != 0) {
        const int Sig                    = Payload.SignalNumber;
        ExStream.Record.ExceptionCode    = static_cast<uint32_t>(Sig);
        ExStream.Record.ExceptionFlags   = static_cast<uint32_t>(Payload.SigInfo.si_code);
        const bool HasFaultAddr          = Sig == SIGSEGV || Sig == SIGBUS || Sig == SIGFPE || Sig == SIGILL;
        ExStream.Record.ExceptionAddress = HasFaultAddr ? reinterpret_cast<uint64_t>(Payload.SigInfo.si_addr) : Ip;
    } else {
        ExStream.Record.ExceptionCode    = Mdmp::ExceptionCodeDumpRequested;
        ExStream.Record.ExceptionAddress = Ip;
    }

    ExStream.Record.NumberParameters        = 1;
    ExStream.Record.ExceptionInformation[0] = Payload.Reason;
    ExStream.ThreadContext                  = Threads[0].ContextLocation;

    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(&ExStream, sizeof(ExStream), Loc))
        return false;
    addStream(Mdmp::StreamType::Exception, Loc);
    return true;
}

bool ChildArtifactBuilder::writeSystemInfoStream() noexcept {
    Mdmp::SystemInfo SysInfo{};
#if defined(__x86_64__)
    SysInfo.ProcessorArchitecture = Mdmp::CpuArchAmd64;
    unsigned Eax = 0, Ebx = 0, Ecx = 0, Edx = 0;
    if (__get_cpuid(0, &Eax, &Ebx, &Ecx, &Edx)) {
        SysInfo.Cpu.X86.VendorId[0] = Ebx;
        SysInfo.Cpu.X86.VendorId[1] = Edx;
        SysInfo.Cpu.X86.VendorId[2] = Ecx;
    }
    if (__get_cpuid(1, &Eax, &Ebx, &Ecx, &Edx)) {
        SysInfo.Cpu.X86.VersionInformation = Eax;
        SysInfo.Cpu.X86.FeatureInformation = Edx;
        unsigned Family                    = (Eax >> 8U) & 0xFU;
        unsigned Model                     = (Eax >> 4U) & 0xFU;
        if (Family == 0xFU)
            Family += (Eax >> 20U) & 0xFFU;
        if (Family == 0x6U || Family >= 0xFU)
            Model += ((Eax >> 16U) & 0xFU) << 4U;
        SysInfo.ProcessorLevel    = static_cast<uint16_t>(Family);
        SysInfo.ProcessorRevision = static_cast<uint16_t>((Model << 8U) | (Eax & 0xFU));
    }
    if (__get_cpuid(0x80000001U, &Eax, &Ebx, &Ecx, &Edx))
        SysInfo.Cpu.X86.AmdExtendedCpuFeatures = Edx;
#else
    SysInfo.ProcessorArchitecture = Mdmp::CpuArchArm64;
#endif

    cpu_set_t CpuMask;
    CPU_ZERO(&CpuMask);
    if (sched_getaffinity(0, sizeof(CpuMask), &CpuMask) == 0) {
        const int Cores            = CPU_COUNT(&CpuMask);
        SysInfo.NumberOfProcessors = static_cast<uint8_t>(Cores > 255 ? 255 : Cores);
    }

    SysInfo.PlatformId = Mdmp::PlatformLinux;
    utsname Uts{};
    if (uname(&Uts) == 0) {
        uint32_t    Parts[3] = {};
        const char* Cur      = Uts.release;
        for (unsigned int& Part: Parts) {
            while (*Cur >= '0' && *Cur <= '9')
                Part = Part * 10 + static_cast<uint32_t>(*Cur++ - '0');
            if (*Cur != '.')
                break;
            ++Cur;
        }
        SysInfo.MajorVersion = Parts[0];
        SysInfo.MinorVersion = Parts[1];
        SysInfo.BuildNumber  = Parts[2];

        char DescBuf[sizeof(Uts.sysname) + sizeof(Uts.release) + sizeof(Uts.version) + sizeof(Uts.machine) + 8];
        FixedBufferWriter Desc(DescBuf, sizeof(DescBuf));
        Desc.appendStr(Uts.sysname)
                .appendChar(' ')
                .appendStr(Uts.release)
                .appendChar(' ')
                .appendStr(Uts.version)
                .appendChar(' ')
                .appendStr(Uts.machine);
        (void) writeMinidumpString(Desc.c_str(), Desc.size(), SysInfo.CsdVersionRva);
    }

    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(&SysInfo, sizeof(SysInfo), Loc))
        return false;
    addStream(Mdmp::StreamType::SystemInfo, Loc);
    return true;
}

bool ChildArtifactBuilder::writeRawFileStream(const Mdmp::StreamType Type, const char* Path) noexcept {
    size_t      Size    = 0;
    const char* Content = readFileIntoArena(Path, Size);
    if (Content == nullptr || Size == 0)
        return false;
    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(Content, Size, Loc))
        return false;
    addStream(Type, Loc);
    return true;
}

bool ChildArtifactBuilder::writeProcPidStream(const Mdmp::StreamType Type, const char* SubPath) noexcept {
    size_t      Size    = 0;
    const char* Content = readProcPidFile(SubPath, Size);
    if (Content == nullptr || Size == 0)
        return false;
    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(Content, Size, Loc))
        return false;
    addStream(Type, Loc);
    return true;
}

bool ChildArtifactBuilder::writeCommentStream() noexcept {
    const RuntimeSnapshot& Snap = RuntimeSnapshotStore::instance().current();
    char                   CommentBuf[1024];
    FixedBufferWriter      Out(CommentBuf, sizeof(CommentBuf));
    Out.appendStr("CrashHelper reason=")
            .appendStr(crashReasonName(Payload.Reason))
            .appendChar('(')
            .appendDec(Payload.Reason)
            .appendStr(") tid=")
            .appendDec(static_cast<uint64_t>(Payload.CrashTid))
            .appendStr(" signal=")
            .appendDec(static_cast<uint64_t>(Payload.SignalNumber))
            .appendStr(" ip=")
            .appendPtr(contextIp(Threads[0].Context));
    if (Payload.SignalNumber != 0) {
        Out.appendStr(" si_addr=").appendPtr(reinterpret_cast<uint64_t>(Payload.SigInfo.si_addr));
    }
    Out.appendStr(" mode=")
            .appendStr(Snap.RuntimeMode)
            .appendStr(" qq=")
            .appendStr(Snap.QQVersion)
            .appendStr(" clover=")
            .appendStr(Snap.CloverVersion);
    if (SafeMessage[0] != '\0')
        Out.appendStr(" msg=").appendStr(SafeMessage);

    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(Out.c_str(), Out.size() + 1, Loc))
        return false;
    addStream(Mdmp::StreamType::CommentA, Loc);
    return true;
}

bool ChildArtifactBuilder::generateMinidump() noexcept {
    const int DumpFd = open(Payload.DumpPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (DumpFd < 0) {
        detachThreads();
        return false;
    }

    MinidumpFileWriter FileWriter(DumpFd);
    Writer = &FileWriter;

    uint32_t HeaderRva    = 0;
    uint32_t DirectoryRva = 0;
    (void) FileWriter.reserve(sizeof(Mdmp::Header), HeaderRva);
    (void) FileWriter.reserve(sizeof(Mdmp::Directory) * MaxStreams, DirectoryRva);

    (void) writeThreadListStream();
    detachThreads(); // Stacks captured; release suspended threads promptly.
    (void) writeMemoryListStream();
    (void) writeModuleListStream();
    (void) writeExceptionStream();
    (void) writeSystemInfoStream();

    if (MapsText != nullptr && MapsSize > 0) {
        if (Mdmp::LocationDescriptor MapsLoc{}; FileWriter.append(MapsText, MapsSize, MapsLoc))
            addStream(Mdmp::StreamType::LinuxMaps, MapsLoc);
    }

    (void) writeRawFileStream(Mdmp::StreamType::LinuxCpuInfo, "/proc/cpuinfo");
    (void) writeProcPidStream(Mdmp::StreamType::LinuxProcStatus, "status");
    (void) writeProcPidStream(Mdmp::StreamType::LinuxCmdLine, "cmdline");
    (void) writeProcPidStream(Mdmp::StreamType::LinuxAuxv, "auxv");
    (void) writeCommentStream();

    Mdmp::Header Header{};
    Header.SignatureVal       = Mdmp::Signature;
    Header.VersionVal         = Mdmp::Version;
    Header.StreamCount        = static_cast<uint32_t>(StreamCount);
    Header.StreamDirectoryRva = DirectoryRva;
    Header.TimeDateStamp      = static_cast<uint32_t>(time(nullptr));

    (void) FileWriter.writeAt(DirectoryRva, Directory, sizeof(Mdmp::Directory) * StreamCount);
    (void) FileWriter.writeAt(HeaderRva, &Header, sizeof(Header));
    fsync(DumpFd);
    close(DumpFd);
    Writer = nullptr;
    return FileWriter.ok();
}

bool ChildArtifactBuilder::generateDiagnosticReport(const bool DumpOk) noexcept {
    if (!Payload.WriteCrashReport || Payload.ReportPath[0] == '\0')
        return false;

    auto* ReportBuf = static_cast<char*>(Arena.alloc(ReportBufferBytes, 16));
    if (ReportBuf == nullptr)
        return false;

    const RuntimeSnapshot& Snap = RuntimeSnapshotStore::instance().current();
    FixedBufferWriter      Out(ReportBuf, ReportBufferBytes);

    Out.appendStr("=== CrashHelper Diagnostic Report ===").appendNewline();
    Out.appendStr("Timestamp     : ");
    formatUtcIso8601(Payload.CrashUtc, Out);
    Out.appendNewline();

#if defined(__aarch64__)
    Out.appendStr("Platform      : Linux ARM64 (aarch64)");
#else
    Out.appendStr("Platform      : Linux x86_64");
#endif
    utsname Uts{};
    if (uname(&Uts) == 0)
        Out.appendStr(" (kernel ").appendStr(Uts.release).appendChar(')');
    Out.appendNewline();

    Out.appendStr("Process ID    : ").appendDec(static_cast<uint64_t>(Payload.Pid)).appendNewline();
    Out.appendStr("Crash Thread  : ")
            .appendDec(static_cast<uint64_t>(Payload.CrashTid))
            .appendStr(" (threads captured: ")
            .appendDec(ThreadCount)
            .appendChar(')')
            .appendNewline();
    Out.appendStr("Runtime Mode  : ").appendStr(Snap.RuntimeMode).appendNewline();
    Out.appendStr("QQ Version    : ").appendStr(Snap.QQVersion).appendNewline();
    Out.appendStr("CloverNT      : ").appendStr(Snap.CloverVersion).appendNewline();
    Out.appendStr("CrashHelper   : ").appendStr(Snap.PluginVersion).appendNewline();
    if (Snap.StartTimeUtc[0] != '\0') {
        Out.appendStr("Started At    : ").appendStr(Snap.StartTimeUtc).appendNewline();
    }
    Out.appendStr("Minidump      : ")
            .appendStr(Payload.DumpPath)
            .appendStr(DumpOk ? " [OK]" : " [FAILED]")
            .appendNewline();
    Out.appendNewline();

    Out.appendStr("--- Crash Summary ---").appendNewline();
    Out.appendStr("Reason        : ")
            .appendStr(crashReasonName(Payload.Reason))
            .appendStr(" (")
            .appendDec(Payload.Reason)
            .appendChar(')')
            .appendNewline();

    if (Payload.SignalNumber != 0) {
        Out.appendStr("Signal        : ")
                .appendStr(signalName(Payload.SignalNumber))
                .appendStr(" (")
                .appendDec(static_cast<uint64_t>(Payload.SignalNumber))
                .appendStr(", si_code=")
                .appendSignedDec(Payload.SigInfo.si_code)
                .appendChar(')')
                .appendNewline();
        Out.appendStr("Fault Address : ")
                .appendPtr(reinterpret_cast<uint64_t>(Payload.SigInfo.si_addr))
                .appendNewline();
    }

    Out.appendStr("Faulting IP   : ");
    appendAddressWithModule(Out, contextIp(Threads[0].Context), MapsTable);
    Out.appendNewline();

    if (SafeMessage[0] != '\0')
        Out.appendStr("Message       : ").appendStr(SafeMessage).appendNewline();

    Out.appendNewline();
    Out.appendStr("--- Registers (Crashing Thread) ---").appendNewline();
    appendRegistersReport(Out, Threads[0].Context);

    Out.appendNewline();
    Out.appendStr("--- Call Stack (Crashing Thread) ---").appendNewline();
    appendCallStackReport(Out, Threads[0].Context);

    if (Snap.LoadedPlugins[0] != '\0') {
        Out.appendNewline();
        Out.appendStr("--- Loaded CloverNT Plugins ---").appendNewline();
        Out.appendStr(Snap.LoadedPlugins).appendNewline();
    }

    const int LogFd = open(Payload.ReportPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (LogFd < 0)
        return false;

    const char* Data      = Out.c_str();
    size_t      Remaining = Out.size();
    bool        WriteOk   = true;
    while (Remaining > 0) {
        const ssize_t Written = write(LogFd, Data, Remaining);
        if (Written < 0 && errno == EINTR)
            continue;
        if (Written <= 0) {
            WriteOk = false;
            break;
        }
        Data += Written;
        Remaining -= static_cast<size_t>(Written);
    }
    fsync(LogFd);
    close(LogFd);
    return WriteOk;
}

void ChildArtifactBuilder::appendRegistersReport(FixedBufferWriter&            Out,
                                                 const Mdmp::NativeCpuContext& Ctx) const noexcept {
#if defined(__x86_64__)
    Out.appendStr("  RAX=").appendPtr(Ctx.Rax);
    Out.appendStr("  RBX=").appendPtr(Ctx.Rbx);
    Out.appendStr("  RCX=").appendPtr(Ctx.Rcx).appendNewline();

    Out.appendStr("  RDX=").appendPtr(Ctx.Rdx);
    Out.appendStr("  RSI=").appendPtr(Ctx.Rsi);
    Out.appendStr("  RDI=").appendPtr(Ctx.Rdi).appendNewline();

    Out.appendStr("  RBP=").appendPtr(Ctx.Rbp);
    Out.appendStr("  RSP=").appendPtr(Ctx.Rsp);
    Out.appendStr("  RIP=").appendPtr(Ctx.Rip).appendNewline();

    Out.appendStr("  R8 =").appendPtr(Ctx.R8);
    Out.appendStr("  R9 =").appendPtr(Ctx.R9);
    Out.appendStr("  R10=").appendPtr(Ctx.R10).appendNewline();

    Out.appendStr("  R11=").appendPtr(Ctx.R11);
    Out.appendStr("  R12=").appendPtr(Ctx.R12);
    Out.appendStr("  R13=").appendPtr(Ctx.R13).appendNewline();

    Out.appendStr("  R14=").appendPtr(Ctx.R14);
    Out.appendStr("  R15=").appendPtr(Ctx.R15);
    Out.appendStr("  EFL=").appendHex(Ctx.EFlags, 8, true, true).appendNewline();
#else
    for (unsigned Base = 0; Base < 28; Base += 4) {
        Out.appendStr("  ");
        for (unsigned Off = 0; Off < 4 && (Base + Off) < 29; ++Off) {
            const unsigned RegIdx = Base + Off;
            Out.appendChar('X');
            if (RegIdx < 10)
                Out.appendChar('0');
            Out.appendDec(RegIdx).appendChar('=').appendPtr(Ctx.Regs[RegIdx]);
            if (Off + 1 < 4 && (Base + Off + 1) < 29)
                Out.appendStr("  ");
        }
        Out.appendNewline();
    }
    Out.appendStr("  FP =").appendPtr(Ctx.Regs[29]);
    Out.appendStr("  LR =").appendPtr(Ctx.Regs[30]);
    Out.appendStr("  SP =").appendPtr(Ctx.Sp).appendNewline();
    Out.appendStr("  PC =").appendPtr(Ctx.Pc);
    Out.appendStr("  CPSR=").appendHex(Ctx.Cpsr, 8, true, true).appendNewline();
#endif
}

void ChildArtifactBuilder::appendCallStackReport(FixedBufferWriter&            Out,
                                                 const Mdmp::NativeCpuContext& Ctx) const noexcept {
    unsigned       Printed = 0;
    const uint64_t Ip      = contextIp(Ctx);
    const uint64_t Sp      = contextSp(Ctx);
    uint64_t       Fp      = contextFp(Ctx);

    if (Ip != 0) {
        Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
        appendAddressWithModule(Out, Ip, MapsTable);
        Out.appendNewline();
    }

#if defined(__aarch64__)
    if (Ctx.Regs[30] != 0 && Ctx.Regs[30] != Ip) {
        Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
        appendAddressWithModule(Out, Ctx.Regs[30], MapsTable);
        Out.appendStr(" [LR]").appendNewline();
    }
#endif

    // Walk frame-pointer chain first while addresses stay strictly monotonic.
    constexpr unsigned MaxFpFrames = 32;
    for (unsigned Step = 0; Step < MaxFpFrames && Fp != 0 && (Fp & 0x7ULL) == 0; ++Step) {
        uint64_t FramePair[2] = {};
        if (Memory.read(Fp, FramePair, sizeof(FramePair)) != sizeof(FramePair))
            break;
        const uint64_t NextFp  = FramePair[0];
        const uint64_t RetAddr = FramePair[1];
        if (RetAddr == 0)
            break;
        Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
        appendAddressWithModule(Out, RetAddr, MapsTable);
        Out.appendNewline();
        if (NextFp <= Fp || NextFp - Fp > uint64_t{1} << 20)
            break;
        Fp = NextFp;
    }

    if (Printed <= 2 && Sp != 0) {
        const uint64_t   AlignedSp = Sp & ~uint64_t{7ULL};
        constexpr size_t ScanWords = 256;
        uint64_t         Words[ScanWords];
        const size_t     GotBytes  = Memory.read(AlignedSp, Words, sizeof(Words));
        const size_t     WordCount = GotBytes / sizeof(uint64_t);
        for (size_t Idx = 0; Idx < WordCount && Printed < 24; ++Idx) {
            const uint64_t Candidate = Words[Idx];
            if (const MemoryMapping* Map = MapsTable.findMappingAt(Candidate); Map == nullptr || !Map->Executable)
                continue;
            Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
            appendAddressWithModule(Out, Candidate, MapsTable);
            Out.appendStr(" [scan]").appendNewline();
        }
    }
}

int writeLinuxCrashArtifacts(const LinuxCrashPayload& Payload) noexcept {
    ChildArtifactBuilder Builder(Payload);
    return Builder.run();
}

} // namespace CrashHelper::Linux
