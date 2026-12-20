#include "Platform/MacOS/MacDumpWriter.h"

#include "Common/CrashTypes.h"
#include "Platform/MacOS/MachVmMaps.h"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
    #include <cpuid.h>
    #include <mach/i386/thread_status.h>
#elif defined(__aarch64__) || defined(__arm64__)
    #include <mach/arm/thread_status.h>
#else
    #error "MacDumpWriter supports only x86_64 and arm64"
#endif

namespace CrashHelper::Mac {

namespace {

    constexpr size_t ArenaCapacity       = size_t{256} << 20;
    constexpr size_t CopyChunkBytes      = 256 * 1024;
    constexpr size_t ReportBufferBytes   = 64 * 1024;
    constexpr size_t MaxStreams          = 8;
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
            const uint64_t Aligned = (NextOffset + 7ULL) & ~uint64_t{7ULL};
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
        mach_port_t              Port       = MACH_PORT_NULL;
        uint64_t                 Tid64      = 0;
        uint32_t                 MinidumpId = 0;
        bool                     Suspended  = false;
        Mdmp::NativeCpuContext   Context{};
        Mdmp::LocationDescriptor ContextLocation{};
        Mdmp::MemoryDescriptor   Stack{};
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

static uint64_t stripInstructionPac(uint64_t Addr) noexcept {
#if defined(__aarch64__) || defined(__arm64__)
    asm("xpaci %0" : "+r"(Addr));
#endif
    return Addr;
}

#if defined(__x86_64__)

static_assert(sizeof(_STRUCT_X86_FLOAT_STATE64) - offsetof(_STRUCT_X86_FLOAT_STATE64, __fpu_fcw) >= 512);

static void fillContextFromDarwinRegs(const _STRUCT_X86_THREAD_STATE64& Gp,
                                      const _STRUCT_X86_FLOAT_STATE64*  Fp,
                                      Mdmp::ContextAmd64&               Out) noexcept {
    Out              = Mdmp::ContextAmd64{};
    Out.ContextFlags = Mdmp::ContextAmd64Full;
    Out.Cs           = static_cast<uint16_t>(Gp.__cs);
    Out.Fs           = static_cast<uint16_t>(Gp.__fs);
    Out.Gs           = static_cast<uint16_t>(Gp.__gs);
    Out.EFlags       = static_cast<uint32_t>(Gp.__rflags);
    Out.Rax          = Gp.__rax;
    Out.Rbx          = Gp.__rbx;
    Out.Rcx          = Gp.__rcx;
    Out.Rdx          = Gp.__rdx;
    Out.Rdi          = Gp.__rdi;
    Out.Rsi          = Gp.__rsi;
    Out.Rbp          = Gp.__rbp;
    Out.Rsp          = Gp.__rsp;
    Out.R8           = Gp.__r8;
    Out.R9           = Gp.__r9;
    Out.R10          = Gp.__r10;
    Out.R11          = Gp.__r11;
    Out.R12          = Gp.__r12;
    Out.R13          = Gp.__r13;
    Out.R14          = Gp.__r14;
    Out.R15          = Gp.__r15;
    Out.Rip          = Gp.__rip;
    if (Fp != nullptr) {
        std::memcpy(Out.FltSave, &Fp->__fpu_fcw, sizeof(Out.FltSave));
        Out.MxCsr = Fp->__fpu_mxcsr;
    }
}

void fillContextFromDarwinUcontext(const ucontext_t& Uc, Mdmp::NativeCpuContext& Out) noexcept {
    if (Uc.uc_mcontext == nullptr) {
        Out = Mdmp::ContextAmd64{};
        return;
    }
    fillContextFromDarwinRegs(Uc.uc_mcontext->__ss, &Uc.uc_mcontext->__fs, Out);
}

static bool readMachThreadContext(const mach_port_t ThreadPort, Mdmp::ContextAmd64& Out) noexcept {
    x86_thread_state64_t   Gp{};
    mach_msg_type_number_t GpCount = x86_THREAD_STATE64_COUNT;
    if (thread_get_state(ThreadPort, x86_THREAD_STATE64, reinterpret_cast<thread_state_t>(&Gp), &GpCount) !=
        KERN_SUCCESS) {
        return false;
    }

    x86_float_state64_t    Fp{};
    mach_msg_type_number_t FpCount = x86_FLOAT_STATE64_COUNT;
    const bool             HasFp =
            thread_get_state(ThreadPort, x86_FLOAT_STATE64, reinterpret_cast<thread_state_t>(&Fp), &FpCount) ==
            KERN_SUCCESS;
    fillContextFromDarwinRegs(Gp, HasFp ? &Fp : nullptr, Out);
    return true;
}

#else

static void fillContextFromDarwinRegs(const _STRUCT_ARM_THREAD_STATE64& Gp,
                                      const _STRUCT_ARM_NEON_STATE64*   Neon,
                                      Mdmp::ContextArm64&               Out) noexcept {
    Out              = Mdmp::ContextArm64{};
    Out.ContextFlags = Mdmp::ContextArm64Full;
    Out.Cpsr         = Gp.__cpsr;
    std::memcpy(Out.Regs, Gp.__x, 29 * sizeof(uint64_t));
    Out.Regs[29] = static_cast<uint64_t>(arm_thread_state64_get_fp(Gp));
    Out.Regs[30] = static_cast<uint64_t>(arm_thread_state64_get_lr(Gp));
    Out.Sp       = static_cast<uint64_t>(arm_thread_state64_get_sp(Gp));
    Out.Pc       = static_cast<uint64_t>(arm_thread_state64_get_pc(Gp));
    if (Neon != nullptr) {
        std::memcpy(Out.NeonRegs, Neon->__v, sizeof(Out.NeonRegs));
        Out.Fpsr = Neon->__fpsr;
        Out.Fpcr = Neon->__fpcr;
    }
}

void fillContextFromDarwinUcontext(const ucontext_t& Uc, Mdmp::NativeCpuContext& Out) noexcept {
    if (Uc.uc_mcontext == nullptr) {
        Out = Mdmp::ContextArm64{};
        return;
    }
    fillContextFromDarwinRegs(Uc.uc_mcontext->__ss, &Uc.uc_mcontext->__ns, Out);
}

static bool readMachThreadContext(const mach_port_t ThreadPort, Mdmp::ContextArm64& Out) noexcept {
    arm_thread_state64_t   Gp{};
    mach_msg_type_number_t GpCount = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(ThreadPort, ARM_THREAD_STATE64, reinterpret_cast<thread_state_t>(&Gp), &GpCount) !=
        KERN_SUCCESS) {
        return false;
    }

    arm_neon_state64_t     Neon{};
    mach_msg_type_number_t NeonCount = ARM_NEON_STATE64_COUNT;
    const bool             HasNeon =
            thread_get_state(ThreadPort, ARM_NEON_STATE64, reinterpret_cast<thread_state_t>(&Neon), &NeonCount) ==
            KERN_SUCCESS;
    fillContextFromDarwinRegs(Gp, HasNeon ? &Neon : nullptr, Out);
    return true;
}

#endif

static uint64_t queryMachThreadId(const mach_port_t ThreadPort) noexcept {
    thread_identifier_info_data_t IdInfo{};
    mach_msg_type_number_t        Count = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(ThreadPort, THREAD_IDENTIFIER_INFO, reinterpret_cast<thread_info_t>(&IdInfo), &Count) ==
                KERN_SUCCESS &&
        IdInfo.thread_id != 0) {
        return IdInfo.thread_id;
    }
    return static_cast<uint64_t>(ThreadPort);
}

static void machUuidToMinidumpGuid(const uint8_t MachUuid[MachUuidBytes], uint8_t OutGuid[MachUuidBytes]) noexcept {
    // Minidump CvRecordPdb70 stores GUID fields Data1 (u32), Data2 (u16), Data3 (u16)
    // in little-endian, which LLDB/Crashpad byte-swap back to RFC 4122 Mach-O LC_UUID order.
    OutGuid[0] = MachUuid[3];
    OutGuid[1] = MachUuid[2];
    OutGuid[2] = MachUuid[1];
    OutGuid[3] = MachUuid[0];
    OutGuid[4] = MachUuid[5];
    OutGuid[5] = MachUuid[4];
    OutGuid[6] = MachUuid[7];
    OutGuid[7] = MachUuid[6];
    std::memcpy(OutGuid + 8, MachUuid + 8, 8);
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

static void appendUuidFormatted(FixedBufferWriter& Out, const ModuleEntry& Mod) noexcept {
    if (!Mod.HasUuid)
        return;
    for (size_t Idx = 0; Idx < MachUuidBytes; ++Idx) {
        if (Idx == 4 || Idx == 6 || Idx == 8 || Idx == 10)
            Out.appendChar('-');
        Out.appendHex(Mod.Uuid[Idx], 2, false, true);
    }
}

static void
appendAddressWithModule(FixedBufferWriter& Out, const uint64_t Address, const MachProcessMap& Maps) noexcept {
    Out.appendPtr(Address);
    const ModuleEntry* Mod = Maps.findModuleAt(Address);
    if (Mod == nullptr || Address < Mod->Base)
        return;

    Out.appendStr(" (").appendView(moduleBaseName(*Mod)).appendChar('+').appendHex(Address - Mod->Base);
    if (Mod->HasUuid) {
        Out.appendStr(" [");
        appendUuidFormatted(Out, *Mod);
        Out.appendChar(']');
    }
    Out.appendChar(')');
}

static void parseVersionTriple(const char* Text, uint32_t (&OutParts)[3]) noexcept {
    OutParts[0] = OutParts[1] = OutParts[2] = 0;
    if (Text == nullptr)
        return;
    const char* Cur = Text;
    for (uint32_t& Part: OutParts) {
        while (*Cur >= '0' && *Cur <= '9')
            Part = Part * 10 + static_cast<uint32_t>(*Cur++ - '0');
        if (*Cur != '.')
            break;
        ++Cur;
    }
}

namespace {

    class MacArtifactBuilder {
    public:
        explicit MacArtifactBuilder(const MacCrashPayload& InPayload) noexcept : Payload(InPayload) {}
        ~MacArtifactBuilder() noexcept {
            releaseThreads();
        }

        [[nodiscard]] int run() noexcept;

    private:
        void collectThreads() noexcept;
        void releaseThreads() noexcept;
        void assignUniqueMinidumpThreadIds() noexcept;
        void readSafeCallerMessage() noexcept;

        void               addStream(Mdmp::StreamType Type, const Mdmp::LocationDescriptor& Loc) noexcept;
        [[nodiscard]] bool copyProcessMemory(uint64_t Address, size_t Size, uint32_t Rva) noexcept;
        [[nodiscard]] bool writeMinidumpString(const char* Utf8, size_t Len, uint32_t& OutRva) noexcept;
        [[nodiscard]] bool writeThreadListStream() noexcept;
        [[nodiscard]] bool writeMemoryListStream() noexcept;
        [[nodiscard]] bool writeModuleListStream() noexcept;
        [[nodiscard]] bool writeExceptionStream() noexcept;
        [[nodiscard]] bool writeSystemInfoStream() noexcept;
        [[nodiscard]] bool writeMiscInfoStream() noexcept;
        [[nodiscard]] bool writeCommentStream() noexcept;

        [[nodiscard]] bool generateMinidump() noexcept;
        [[nodiscard]] bool generateDiagnosticReport(bool DumpOk) noexcept;
        void appendRegistersReport(FixedBufferWriter& Out, const Mdmp::NativeCpuContext& Ctx) const noexcept;
        void appendCallStackReport(FixedBufferWriter& Out, const Mdmp::NativeCpuContext& Ctx) const noexcept;

        const MacCrashPayload& Payload;
        BumpArena              Arena;
        MachMemoryReader       Memory;
        MachProcessMap         MapsTable;
        MinidumpFileWriter*    Writer  = nullptr;
        uint8_t*               Scratch = nullptr;

        thread_act_array_t     RawMachThreads = nullptr;
        mach_msg_type_number_t RawMachCount   = 0;

        ThreadSnapshot* Threads                          = nullptr;
        size_t          ThreadCount                      = 0;
        char            SafeMessage[MaxSafeMessageBytes] = {};

        Mdmp::Directory Directory[MaxStreams] = {};
        size_t          StreamCount           = 0;
    };

} // namespace

int MacArtifactBuilder::run() noexcept {
    if (!Arena.init(ArenaCapacity))
        return 0;

    Scratch = static_cast<uint8_t*>(Arena.alloc(CopyChunkBytes, 16));
    if (Scratch == nullptr)
        return 0;

    collectThreads();
    if (Threads == nullptr || ThreadCount == 0)
        return 0;

    readSafeCallerMessage();
    MapsTable.collectVmMappings(Arena);
    MapsTable.collectModules(Memory, Arena, Scratch, CopyChunkBytes);

    const bool DumpOk   = generateMinidump();
    const bool ReportOk = generateDiagnosticReport(DumpOk);

    int ResultMask = 0;
    if (DumpOk)
        ResultMask |= MacDumpOkBit;
    if (ReportOk)
        ResultMask |= MacReportOkBit;
    return ResultMask;
}

void MacArtifactBuilder::collectThreads() noexcept {
    if (task_threads(mach_task_self(), &RawMachThreads, &RawMachCount) != KERN_SUCCESS) {
        RawMachThreads = nullptr;
        RawMachCount   = 0;
    }

    Threads = Arena.allocArray<ThreadSnapshot>(static_cast<size_t>(RawMachCount) + 1);
    if (Threads == nullptr)
        return;

    // Slot 0 is always the crashing thread with its exact fault-point register context.
    ThreadSnapshot& Crashed = Threads[ThreadCount++];
    Crashed.Port            = Payload.CrashMachThread;
    Crashed.Tid64           = Payload.CrashTid != 0 ? Payload.CrashTid : queryMachThreadId(Payload.CrashMachThread);
    Crashed.Context         = Payload.CrashContext;

    for (mach_msg_type_number_t Idx = 0; Idx < RawMachCount; ++Idx) {
        const mach_port_t Port = RawMachThreads[Idx];
        if (Port == MACH_PORT_NULL || Port == Payload.WorkerMachThread || Port == Payload.CrashMachThread)
            continue;

        const uint64_t Tid64 = queryMachThreadId(Port);
        if (Tid64 == Crashed.Tid64)
            continue;

        if (thread_suspend(Port) != KERN_SUCCESS)
            continue;

        ThreadSnapshot& Snap = Threads[ThreadCount];
        Snap.Port            = Port;
        Snap.Tid64           = Tid64;
        Snap.Suspended       = true;
        if (!readMachThreadContext(Port, Snap.Context)) {
            (void) thread_resume(Port);
            Snap = ThreadSnapshot{};
            continue;
        }
        ++ThreadCount;
    }

    assignUniqueMinidumpThreadIds();
}

void MacArtifactBuilder::assignUniqueMinidumpThreadIds() noexcept {
    for (size_t Idx = 0; Idx < ThreadCount; ++Idx) {
        uint32_t Candidate = static_cast<uint32_t>(Threads[Idx].Tid64);
        if (Candidate == 0)
            Candidate = static_cast<uint32_t>(Idx + 1);

        for (;;) {
            bool Collision = false;
            for (size_t Prev = 0; Prev < Idx; ++Prev) {
                if (Threads[Prev].MinidumpId == Candidate) {
                    Collision = true;
                    break;
                }
            }
            if (!Collision)
                break;
            ++Candidate;
            if (Candidate == 0)
                Candidate = 1;
        }
        Threads[Idx].MinidumpId = Candidate;
    }
}

void MacArtifactBuilder::releaseThreads() noexcept {
    if (Threads != nullptr) {
        for (size_t Idx = 0; Idx < ThreadCount; ++Idx) {
            if (Threads[Idx].Suspended && Threads[Idx].Port != MACH_PORT_NULL) {
                (void) thread_resume(Threads[Idx].Port);
                Threads[Idx].Suspended = false;
            }
        }
    }

    if (RawMachThreads != nullptr) {
        const mach_port_t Task = mach_task_self();
        for (mach_msg_type_number_t Idx = 0; Idx < RawMachCount; ++Idx) {
            if (RawMachThreads[Idx] != MACH_PORT_NULL)
                (void) mach_port_deallocate(Task, RawMachThreads[Idx]);
        }
        (void) vm_deallocate(Task, reinterpret_cast<vm_address_t>(RawMachThreads), RawMachCount * sizeof(thread_act_t));
        RawMachThreads = nullptr;
        RawMachCount   = 0;
    }
}

void MacArtifactBuilder::readSafeCallerMessage() noexcept {
    std::memset(SafeMessage, 0, sizeof(SafeMessage));
    if (Payload.Message == nullptr)
        return;

    const size_t Got = Memory.read(reinterpret_cast<uint64_t>(Payload.Message), SafeMessage, sizeof(SafeMessage) - 1);
    size_t       Len = 0;
    while (Len < Got && SafeMessage[Len] != '\0')
        ++Len;
    SafeMessage[Len] = '\0';
}

void MacArtifactBuilder::addStream(const Mdmp::StreamType Type, const Mdmp::LocationDescriptor& Loc) noexcept {
    if (StreamCount < MaxStreams)
        Directory[StreamCount++] = {.StreamTypeVal = static_cast<uint32_t>(Type), .Location = Loc};
}

bool MacArtifactBuilder::copyProcessMemory(const uint64_t Address, const size_t Size, const uint32_t Rva) noexcept {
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

bool MacArtifactBuilder::writeMinidumpString(const char* Utf8, const size_t Len, uint32_t& OutRva) noexcept {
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

bool MacArtifactBuilder::writeThreadListStream() noexcept {
    const size_t ListBytes = sizeof(uint32_t) + sizeof(Mdmp::Thread) * ThreadCount;
    uint32_t     ListRva   = 0;
    if (!Writer->reserve(ListBytes, ListRva))
        return false;

    const auto Count32 = static_cast<uint32_t>(ThreadCount);
    (void) Writer->writeAt(ListRva, &Count32, sizeof(Count32));

    for (size_t Idx = 0; Idx < ThreadCount; ++Idx) {
        ThreadSnapshot& Thr = Threads[Idx];
        (void) Writer->append(&Thr.Context, sizeof(Thr.Context), Thr.ContextLocation);

        uint64_t StackStart = 0;
        size_t   StackBytes = 0;
        if (MapsTable.findStackRange(
                    contextSp(Thr.Context), StackRedZone, Payload.MaxStackBytes, StackStart, StackBytes)) {
            uint32_t StackRva = 0;
            if (Writer->reserve(StackBytes, StackRva) && copyProcessMemory(StackStart, StackBytes, StackRva)) {
                Thr.Stack.StartOfMemoryRange = StackStart;
                Thr.Stack.Memory             = {.DataSize = static_cast<uint32_t>(StackBytes), .Rva = StackRva};
            }
        }

        Mdmp::Thread RawThread{};
        RawThread.ThreadId      = Thr.MinidumpId;
        RawThread.Stack         = Thr.Stack;
        RawThread.ThreadContext = Thr.ContextLocation;
        (void) Writer->writeAt(ListRva + sizeof(uint32_t) + sizeof(Mdmp::Thread) * Idx, &RawThread, sizeof(RawThread));
    }

    addStream(Mdmp::StreamType::ThreadList, {.DataSize = static_cast<uint32_t>(ListBytes), .Rva = ListRva});
    return Writer->ok();
}

bool MacArtifactBuilder::writeMemoryListStream() noexcept {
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
    if (Count > 0)
        (void) Writer->writeAt(Rva + sizeof(uint32_t), Ranges, sizeof(Mdmp::MemoryDescriptor) * Count);

    addStream(Mdmp::StreamType::MemoryList, {.DataSize = static_cast<uint32_t>(StreamBytes), .Rva = Rva});
    return Writer->ok();
}

bool MacArtifactBuilder::writeModuleListStream() noexcept {
    const size_t       ModCount  = MapsTable.moduleCount();
    const ModuleEntry* Mods      = MapsTable.modules();
    const size_t       ListBytes = sizeof(uint32_t) + sizeof(Mdmp::Module) * ModCount;
    uint32_t           ListRva   = 0;
    if (!Writer->reserve(ListBytes, ListRva))
        return false;

    const auto Count32 = static_cast<uint32_t>(ModCount);
    (void) Writer->writeAt(ListRva, &Count32, sizeof(Count32));

    for (size_t Idx = 0; Idx < ModCount; ++Idx) {
        const ModuleEntry& Mod = Mods[Idx];
        Mdmp::Module       RawMod{};
        RawMod.BaseOfImage       = Mod.Base;
        const uint64_t ImageSpan = Mod.End > Mod.Base ? (Mod.End - Mod.Base) : 0;
        RawMod.SizeOfImage       = ImageSpan > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(ImageSpan);
        (void) writeMinidumpString(Mod.Path, Mod.PathLen, RawMod.ModuleNameRva);

        if (Mod.HasUuid) {
            const std::string_view BaseName = moduleBaseName(Mod);
            const size_t           CvBytes  = sizeof(Mdmp::CvRecordPdb70Header) + BaseName.size() + 1;
            if (auto* CvBuf = static_cast<uint8_t*>(Arena.alloc(CvBytes, 4))) {
                Mdmp::CvRecordPdb70Header CvHdr{};
                CvHdr.SignatureVal = Mdmp::CvSignaturePdb70;
                machUuidToMinidumpGuid(Mod.Uuid, CvHdr.Uuid);
                CvHdr.Age = 0;
                std::memcpy(CvBuf, &CvHdr, sizeof(CvHdr));
                if (!BaseName.empty())
                    std::memcpy(CvBuf + sizeof(CvHdr), BaseName.data(), BaseName.size());
                CvBuf[sizeof(CvHdr) + BaseName.size()] = 0;
                (void) Writer->append(CvBuf, CvBytes, RawMod.CvRecord);
            }
        }

        (void) Writer->writeAt(ListRva + sizeof(uint32_t) + sizeof(Mdmp::Module) * Idx, &RawMod, sizeof(RawMod));
    }

    addStream(Mdmp::StreamType::ModuleList, {.DataSize = static_cast<uint32_t>(ListBytes), .Rva = ListRva});
    return Writer->ok();
}

bool MacArtifactBuilder::writeExceptionStream() noexcept {
    Mdmp::ExceptionStream ExStream{};
    ExStream.ThreadId = Threads[0].MinidumpId;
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

bool MacArtifactBuilder::writeSystemInfoStream() noexcept {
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

    int    LogicalCpus = 0;
    size_t CpuLen      = sizeof(LogicalCpus);
    if (sysctlbyname("hw.logicalcpu", &LogicalCpus, &CpuLen, nullptr, 0) == 0 && LogicalCpus > 0) {
        SysInfo.NumberOfProcessors = static_cast<uint8_t>(LogicalCpus > 255 ? 255 : LogicalCpus);
    }

    SysInfo.PlatformId = Mdmp::PlatformMacOsX;

    char   ProductVer[64] = {};
    size_t ProductVerLen  = sizeof(ProductVer) - 1;
    (void) sysctlbyname("kern.osproductversion", ProductVer, &ProductVerLen, nullptr, 0);

    char   BuildVer[64] = {};
    size_t BuildVerLen  = sizeof(BuildVer) - 1;
    (void) sysctlbyname("kern.osversion", BuildVer, &BuildVerLen, nullptr, 0);

    utsname    Uts{};
    const bool HasUname = (uname(&Uts) == 0);

    uint32_t VerParts[3] = {};
    if (ProductVer[0] != '\0')
        parseVersionTriple(ProductVer, VerParts);
    else if (HasUname)
        parseVersionTriple(Uts.release, VerParts);

    SysInfo.MajorVersion = VerParts[0];
    SysInfo.MinorVersion = VerParts[1];
    SysInfo.BuildNumber  = VerParts[2];

    char              DescBuf[256];
    FixedBufferWriter Desc(DescBuf, sizeof(DescBuf));
    if (ProductVer[0] != '\0') {
        Desc.appendStr("macOS ").appendStr(ProductVer);
        if (BuildVer[0] != '\0')
            Desc.appendStr(" (").appendStr(BuildVer).appendChar(')');
        if (HasUname)
            Desc.appendStr(" Darwin ").appendStr(Uts.release).appendChar(' ').appendStr(Uts.machine);
    } else if (HasUname) {
        Desc.appendStr(Uts.sysname)
                .appendChar(' ')
                .appendStr(Uts.release)
                .appendChar(' ')
                .appendStr(Uts.version)
                .appendChar(' ')
                .appendStr(Uts.machine);
    }
    if (Desc.size() > 0)
        (void) writeMinidumpString(Desc.c_str(), Desc.size(), SysInfo.CsdVersionRva);

    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(&SysInfo, sizeof(SysInfo), Loc))
        return false;
    addStream(Mdmp::StreamType::SystemInfo, Loc);
    return true;
}

bool MacArtifactBuilder::writeMiscInfoStream() noexcept {
    Mdmp::MiscInfo Info{};
    Info.SizeOfInfo = sizeof(Info);
    Info.Flags1     = Mdmp::Misc1ProcessId;
    Info.ProcessId  = static_cast<uint32_t>(Payload.Pid);

    Mdmp::LocationDescriptor Loc{};
    if (!Writer->append(&Info, sizeof(Info), Loc))
        return false;
    addStream(Mdmp::StreamType::MiscInfo, Loc);
    return true;
}

bool MacArtifactBuilder::writeCommentStream() noexcept {
    const RuntimeSnapshot& Snap = RuntimeSnapshotStore::instance().current();
    char                   CommentBuf[1024];
    FixedBufferWriter      Out(CommentBuf, sizeof(CommentBuf));
    Out.appendStr("CrashHelper reason=")
            .appendStr(crashReasonName(Payload.Reason))
            .appendChar('(')
            .appendDec(Payload.Reason)
            .appendStr(") tid=")
            .appendDec(Threads[0].Tid64)
            .appendStr(" signal=")
            .appendDec(static_cast<uint64_t>(Payload.SignalNumber))
            .appendStr(" ip=")
            .appendPtr(contextIp(Threads[0].Context));
    if (Payload.SignalNumber != 0)
        Out.appendStr(" si_addr=").appendPtr(reinterpret_cast<uint64_t>(Payload.SigInfo.si_addr));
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

bool MacArtifactBuilder::generateMinidump() noexcept {
    const int DumpFd = open(Payload.DumpPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (DumpFd < 0) {
        releaseThreads();
        return false;
    }

    MinidumpFileWriter FileWriter(DumpFd);
    Writer = &FileWriter;

    uint32_t HeaderRva    = 0;
    uint32_t DirectoryRva = 0;
    (void) FileWriter.reserve(sizeof(Mdmp::Header), HeaderRva);
    (void) FileWriter.reserve(sizeof(Mdmp::Directory) * MaxStreams, DirectoryRva);

    (void) writeThreadListStream();
    releaseThreads(); // Stacks captured; resume suspended threads promptly.
    (void) writeMemoryListStream();
    (void) writeModuleListStream();
    (void) writeExceptionStream();
    (void) writeSystemInfoStream();
    (void) writeMiscInfoStream();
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

bool MacArtifactBuilder::generateDiagnosticReport(const bool DumpOk) noexcept {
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

#if defined(__aarch64__) || defined(__arm64__)
    Out.appendStr("Platform      : macOS ARM64 (arm64)");
#else
    Out.appendStr("Platform      : macOS x86_64");
#endif
    char   ProductVer[64] = {};
    size_t ProductVerLen  = sizeof(ProductVer) - 1;
    (void) sysctlbyname("kern.osproductversion", ProductVer, &ProductVerLen, nullptr, 0);
    utsname Uts{};
    if (ProductVer[0] != '\0' && uname(&Uts) == 0) {
        Out.appendStr(" (macOS ").appendStr(ProductVer).appendStr(", Darwin ").appendStr(Uts.release).appendChar(')');
    } else if (uname(&Uts) == 0) {
        Out.appendStr(" (Darwin ").appendStr(Uts.release).appendChar(')');
    }
    Out.appendNewline();

    Out.appendStr("Process ID    : ").appendDec(static_cast<uint64_t>(Payload.Pid)).appendNewline();
    Out.appendStr("Crash Thread  : ")
            .appendDec(Threads[0].Tid64)
            .appendStr(" (threads captured: ")
            .appendDec(ThreadCount)
            .appendChar(')')
            .appendNewline();
    Out.appendStr("Runtime Mode  : ").appendStr(Snap.RuntimeMode).appendNewline();
    Out.appendStr("QQ Version    : ").appendStr(Snap.QQVersion).appendNewline();
    Out.appendStr("CloverNT      : ").appendStr(Snap.CloverVersion).appendNewline();
    Out.appendStr("CrashHelper   : ").appendStr(Snap.PluginVersion).appendNewline();
    if (Snap.StartTimeUtc[0] != '\0')
        Out.appendStr("Started At    : ").appendStr(Snap.StartTimeUtc).appendNewline();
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

void MacArtifactBuilder::appendRegistersReport(FixedBufferWriter&            Out,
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

void MacArtifactBuilder::appendCallStackReport(FixedBufferWriter&            Out,
                                               const Mdmp::NativeCpuContext& Ctx) const noexcept {
    unsigned       Printed = 0;
    const uint64_t Ip      = stripInstructionPac(contextIp(Ctx));
    const uint64_t Sp      = contextSp(Ctx);
    uint64_t       Fp      = contextFp(Ctx);

    if (Ip != 0) {
        Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
        appendAddressWithModule(Out, Ip, MapsTable);
        Out.appendNewline();
    }

#if defined(__aarch64__) || defined(__arm64__)
    const uint64_t Lr = stripInstructionPac(Ctx.Regs[30]);
    if (Lr != 0 && Lr != Ip) {
        Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
        appendAddressWithModule(Out, Lr, MapsTable);
        Out.appendStr(" [LR]").appendNewline();
    }
#endif

    constexpr unsigned MaxFpFrames = 48;
    for (unsigned Step = 0; Step < MaxFpFrames && Fp != 0 && (Fp & 0x7ULL) == 0; ++Step) {
        uint64_t FramePair[2] = {};
        if (Memory.read(Fp, FramePair, sizeof(FramePair)) != sizeof(FramePair))
            break;
        const uint64_t NextFp  = FramePair[0];
        const uint64_t RetAddr = stripInstructionPac(FramePair[1]);
        if (RetAddr == 0)
            break;
        Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
        appendAddressWithModule(Out, RetAddr, MapsTable);
        Out.appendNewline();
        if (NextFp <= Fp || NextFp - Fp > (uint64_t{1} << 20))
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
            const uint64_t Candidate = stripInstructionPac(Words[Idx]);
            if (const MemoryMapping* Map = MapsTable.findMappingAt(Candidate); Map == nullptr || !Map->Executable)
                continue;
            Out.appendStr("  #").appendDec(Printed++, 2).appendChar(' ');
            appendAddressWithModule(Out, Candidate, MapsTable);
            Out.appendStr(" [scan]").appendNewline();
        }
    }
}

int writeMacCrashArtifacts(const MacCrashPayload& Payload) noexcept {
    MacArtifactBuilder Builder(Payload);
    return Builder.run();
}

} // namespace CrashHelper::Mac
