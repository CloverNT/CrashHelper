#pragma once

#include <cstddef>
#include <cstdint>

namespace CrashHelper::Mdmp {

inline constexpr uint32_t Signature = 0x504D444DU; // "MDMP"
inline constexpr uint32_t Version   = 0x0000A793U;

enum class StreamType : uint32_t {
    ThreadList = 3,
    ModuleList = 4,
    MemoryList = 5,
    Exception  = 6,
    SystemInfo = 7,
    CommentA   = 10,
    MiscInfo   = 15,

    // Breakpad/Crashpad Linux extension streams.
    LinuxCpuInfo    = 0x47670003U,
    LinuxProcStatus = 0x47670004U,
    LinuxCmdLine    = 0x47670006U,
    LinuxAuxv       = 0x47670008U,
    LinuxMaps       = 0x47670009U,
};

inline constexpr uint16_t CpuArchAmd64   = 9;
inline constexpr uint16_t CpuArchArm64   = 12;
inline constexpr uint32_t PlatformMacOsX = 0x8101U;
inline constexpr uint32_t PlatformLinux  = 0x8201U;

// x86_64 CONTEXT flags (CONTROL | INTEGER | SEGMENTS | FLOATING_POINT).
inline constexpr uint32_t ContextAmd64Base = 0x00100000U;
inline constexpr uint32_t ContextAmd64Full = ContextAmd64Base | 0x1U | 0x2U | 0x4U | 0x8U;

// ARM64 CONTEXT flags (ARM64_NT_CONTEXT: CONTROL | INTEGER | FLOATING_POINT).
inline constexpr uint32_t ContextArm64Base = 0x00400000U;
inline constexpr uint32_t ContextArm64Full = ContextArm64Base | 0x1U | 0x2U | 0x4U;

// CodeView signature 'BpEL' followed by raw ELF GNU Build-ID bytes.
inline constexpr uint32_t CvSignatureElf = 0x4270454CU;

// CodeView signature 'RSDS' (PDB 7.0), also used by Crashpad/Breakpad/LLDB for Mach-O LC_UUID.
inline constexpr uint32_t CvSignaturePdb70 = 0x53445352U;

// Synthetic exception code for explicit FatalError dumps on POSIX platforms.
inline constexpr uint32_t ExceptionCodeDumpRequested = 0xFFFFFFFFU;

// MINIDUMP_MISC1_PROCESS_ID flag for MiscInfo::Flags1.
inline constexpr uint32_t Misc1ProcessId = 0x00000001U;

#pragma pack(push, 4)

struct LocationDescriptor {
    uint32_t DataSize = 0;
    uint32_t Rva      = 0;
};

struct MemoryDescriptor {
    uint64_t           StartOfMemoryRange = 0;
    LocationDescriptor Memory{};
};

struct Header {
    uint32_t SignatureVal       = 0;
    uint32_t VersionVal         = 0;
    uint32_t StreamCount        = 0;
    uint32_t StreamDirectoryRva = 0;
    uint32_t Checksum           = 0;
    uint32_t TimeDateStamp      = 0;
    uint64_t Flags              = 0;
};

struct Directory {
    uint32_t           StreamTypeVal = 0;
    LocationDescriptor Location{};
};

struct Thread {
    uint32_t           ThreadId      = 0;
    uint32_t           SuspendCount  = 0;
    uint32_t           PriorityClass = 0;
    uint32_t           Priority      = 0;
    uint64_t           Teb           = 0;
    MemoryDescriptor   Stack{};
    LocationDescriptor ThreadContext{};
};

struct FixedFileInfo {
    uint32_t SignatureVal     = 0;
    uint32_t StructVersion    = 0;
    uint32_t FileVersionHi    = 0;
    uint32_t FileVersionLo    = 0;
    uint32_t ProductVersionHi = 0;
    uint32_t ProductVersionLo = 0;
    uint32_t FileFlagsMask    = 0;
    uint32_t FileFlags        = 0;
    uint32_t FileOs           = 0;
    uint32_t FileType         = 0;
    uint32_t FileSubtype      = 0;
    uint32_t FileDateHi       = 0;
    uint32_t FileDateLo       = 0;
};

struct Module {
    uint64_t           BaseOfImage   = 0;
    uint32_t           SizeOfImage   = 0;
    uint32_t           Checksum      = 0;
    uint32_t           TimeDateStamp = 0;
    uint32_t           ModuleNameRva = 0;
    FixedFileInfo      VersionInfo{};
    LocationDescriptor CvRecord{};
    LocationDescriptor MiscRecord{};
    uint32_t           Reserved0[2] = {};
    uint32_t           Reserved1[2] = {};
};

struct CvRecordPdb70Header {
    uint32_t SignatureVal = CvSignaturePdb70;
    uint8_t  Uuid[16]     = {};
    uint32_t Age          = 0;
};

struct MiscInfo {
    uint32_t SizeOfInfo        = 24;
    uint32_t Flags1            = 0;
    uint32_t ProcessId         = 0;
    uint32_t ProcessCreateTime = 0;
    uint32_t ProcessUserTime   = 0;
    uint32_t ProcessKernelTime = 0;
};

struct ExceptionRecord {
    uint32_t ExceptionCode            = 0;
    uint32_t ExceptionFlags           = 0;
    uint64_t ExceptionRecordPtr       = 0;
    uint64_t ExceptionAddress         = 0;
    uint32_t NumberParameters         = 0;
    uint32_t UnusedAlignment          = 0;
    uint64_t ExceptionInformation[15] = {};
};

struct ExceptionStream {
    uint32_t           ThreadId  = 0;
    uint32_t           Alignment = 0;
    ExceptionRecord    Record{};
    LocationDescriptor ThreadContext{};
};

struct SystemInfo {
    uint16_t ProcessorArchitecture = 0;
    uint16_t ProcessorLevel        = 0;
    uint16_t ProcessorRevision     = 0;
    uint8_t  NumberOfProcessors    = 0;
    uint8_t  ProductType           = 0;
    uint32_t MajorVersion          = 0;
    uint32_t MinorVersion          = 0;
    uint32_t BuildNumber           = 0;
    uint32_t PlatformId            = 0;
    uint32_t CsdVersionRva         = 0;
    uint16_t SuiteMask             = 0;
    uint16_t Reserved2             = 0;
    union {
        struct {
            uint32_t VendorId[3];
            uint32_t VersionInformation;
            uint32_t FeatureInformation;
            uint32_t AmdExtendedCpuFeatures;
        } X86;
        uint64_t ProcessorFeatures[2];
    } Cpu{};
};

/// Matches Windows x64 CONTEXT layout (1232 bytes).
struct ContextAmd64 {
    uint64_t P1Home                  = 0;
    uint64_t P2Home                  = 0;
    uint64_t P3Home                  = 0;
    uint64_t P4Home                  = 0;
    uint64_t P5Home                  = 0;
    uint64_t P6Home                  = 0;
    uint32_t ContextFlags            = 0;
    uint32_t MxCsr                   = 0;
    uint16_t Cs                      = 0;
    uint16_t Ds                      = 0;
    uint16_t Es                      = 0;
    uint16_t Fs                      = 0;
    uint16_t Gs                      = 0;
    uint16_t Ss                      = 0;
    uint32_t EFlags                  = 0;
    uint64_t Dr0                     = 0;
    uint64_t Dr1                     = 0;
    uint64_t Dr2                     = 0;
    uint64_t Dr3                     = 0;
    uint64_t Dr6                     = 0;
    uint64_t Dr7                     = 0;
    uint64_t Rax                     = 0;
    uint64_t Rcx                     = 0;
    uint64_t Rdx                     = 0;
    uint64_t Rbx                     = 0;
    uint64_t Rsp                     = 0;
    uint64_t Rbp                     = 0;
    uint64_t Rsi                     = 0;
    uint64_t Rdi                     = 0;
    uint64_t R8                      = 0;
    uint64_t R9                      = 0;
    uint64_t R10                     = 0;
    uint64_t R11                     = 0;
    uint64_t R12                     = 0;
    uint64_t R13                     = 0;
    uint64_t R14                     = 0;
    uint64_t R15                     = 0;
    uint64_t Rip                     = 0;
    uint8_t  FltSave[512]            = {};
    uint8_t  VectorRegister[26 * 16] = {};
    uint64_t VectorControl           = 0;
    uint64_t DebugControl            = 0;
    uint64_t LastBranchToRip         = 0;
    uint64_t LastBranchFromRip       = 0;
    uint64_t LastExceptionToRip      = 0;
    uint64_t LastExceptionFromRip    = 0;
};

/// Matches Windows/Crashpad/LLDB ARM64_NT_CONTEXT layout (912 bytes).
struct ContextArm64 {
    uint32_t ContextFlags      = 0;
    uint32_t Cpsr              = 0;
    uint64_t Regs[31]          = {}; // X0..X28, FP (X29), LR (X30)
    uint64_t Sp                = 0;
    uint64_t Pc                = 0;
    uint8_t  NeonRegs[32 * 16] = {};
    uint32_t Fpcr              = 0;
    uint32_t Fpsr              = 0;
    uint32_t Bcr[8]            = {};
    uint64_t Bvr[8]            = {};
    uint32_t Wcr[2]            = {};
    uint64_t Wvr[2]            = {};
};

#pragma pack(pop)

static_assert(sizeof(Header) == 32);
static_assert(sizeof(Directory) == 12);
static_assert(sizeof(MemoryDescriptor) == 16);
static_assert(sizeof(Thread) == 48);
static_assert(sizeof(Module) == 108);
static_assert(sizeof(CvRecordPdb70Header) == 24);
static_assert(sizeof(MiscInfo) == 24);
static_assert(sizeof(ExceptionStream) == 168);
static_assert(sizeof(SystemInfo) == 56);

static_assert(sizeof(ContextAmd64) == 1232);
static_assert(offsetof(ContextAmd64, Rip) == 0xF8);
static_assert(offsetof(ContextAmd64, FltSave) == 0x100);

static_assert(sizeof(ContextArm64) == 912);
static_assert(offsetof(ContextArm64, Regs) == 0x008);
static_assert(offsetof(ContextArm64, Sp) == 0x100);
static_assert(offsetof(ContextArm64, Pc) == 0x108);
static_assert(offsetof(ContextArm64, NeonRegs) == 0x110);
static_assert(offsetof(ContextArm64, Bvr) == 0x338);
static_assert(offsetof(ContextArm64, Wvr) == 0x380);

#if defined(__aarch64__) || defined(__arm64__)
using NativeCpuContext = ContextArm64;
#else
using NativeCpuContext = ContextAmd64;
#endif

} // namespace CrashHelper::Mdmp
