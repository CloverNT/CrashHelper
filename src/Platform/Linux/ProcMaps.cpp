#include "Platform/Linux/ProcMaps.h"

#include <cerrno>
#include <cstring>
#include <elf.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

namespace CrashHelper::Linux {

static constexpr size_t   MaxElfPhdrs     = 128;
static constexpr uint64_t MaxMainStackGap = uint64_t{2} << 20;

BumpArena::~BumpArena() noexcept {
    if (Base != nullptr && Capacity != 0)
        munmap(Base, Capacity);
}

bool BumpArena::init(size_t CapacityBytes) noexcept {
    void* Mapped =
            mmap(nullptr, CapacityBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (Mapped == MAP_FAILED)
        return false;
    Base     = static_cast<uint8_t*>(Mapped);
    Capacity = CapacityBytes;
    Offset   = 0;
    return true;
}

void* BumpArena::alloc(size_t Bytes, size_t Alignment) noexcept {
    if (Base == nullptr || Alignment == 0)
        return nullptr;
    const size_t Aligned = (Offset + Alignment - 1) & ~(Alignment - 1);
    if (Aligned > Capacity || Bytes > Capacity - Aligned)
        return nullptr;
    Offset = Aligned + Bytes;
    return Base + Aligned;
}

void BumpArena::shrinkLast(void* Ptr, size_t UsedBytes) noexcept {
    if (Base == nullptr || Ptr == nullptr)
        return;
    const auto* Raw = static_cast<const uint8_t*>(Ptr);
    if (Raw < Base || Raw > Base + Capacity)
        return;
    const auto Start = static_cast<size_t>(Raw - Base);
    if (UsedBytes <= Capacity - Start)
        Offset = Start + UsedBytes;
}

void ProcessMemoryReader::init(pid_t TargetPid, const void* ProbeAddress) noexcept {
    Target         = TargetPid;
    uint64_t Probe = 0;
    CanReadTarget =
            readFromPid(Target, reinterpret_cast<uint64_t>(ProbeAddress), &Probe, sizeof(Probe)) == sizeof(Probe);
}

size_t ProcessMemoryReader::read(uint64_t Address, void* Out, size_t Size) const noexcept {
    return readFromPid(CanReadTarget ? Target : getpid(), Address, Out, Size);
}

size_t ProcessMemoryReader::readFromPid(pid_t Pid, uint64_t Address, void* Out, size_t Size) noexcept {
    size_t Completed = 0;
    while (Completed < Size) {
        iovec         Local{static_cast<char*>(Out) + Completed, Size - Completed};
        iovec         Remote{reinterpret_cast<void*>(Address + Completed), Size - Completed};
        const ssize_t Got = process_vm_readv(Pid, &Local, 1, &Remote, 1, 0);
        if (Got < 0 && errno == EINTR)
            continue;
        if (Got <= 0)
            break;
        Completed += static_cast<size_t>(Got);
    }
    return Completed;
}

static uint64_t parseHexDigits(const char*& Cursor, const char* End) noexcept {
    uint64_t Value = 0;
    for (; Cursor < End; ++Cursor) {
        const char Ch = *Cursor;
        if (Ch >= '0' && Ch <= '9') {
            Value = (Value << 4U) + static_cast<uint64_t>(Ch - '0');
        } else if (Ch >= 'a' && Ch <= 'f') {
            Value = (Value << 4U) + static_cast<uint64_t>(Ch - 'a' + 10);
        } else if (Ch >= 'A' && Ch <= 'F') {
            Value = (Value << 4U) + static_cast<uint64_t>(Ch - 'A' + 10);
        } else {
            break;
        }
    }
    return Value;
}

static void skipSpaces(const char*& Cursor, const char* End) noexcept {
    while (Cursor < End && *Cursor == ' ')
        ++Cursor;
}

static void skipField(const char*& Cursor, const char* End) noexcept {
    while (Cursor < End && *Cursor != ' ')
        ++Cursor;
    skipSpaces(Cursor, End);
}

static bool pathEquals(const MemoryMapping& Map, const char* Literal) noexcept {
    const size_t Len = std::strlen(Literal);
    return Map.PathLen == Len && std::memcmp(Map.Path, Literal, Len) == 0;
}

static bool sameMappingPath(const MemoryMapping& Lhs, const MemoryMapping& Rhs) noexcept {
    return Lhs.PathLen == Rhs.PathLen && std::memcmp(Lhs.Path, Rhs.Path, Lhs.PathLen) == 0;
}

void ProcMapsTable::parseMaps(const char* MapsText, size_t MapsSize, BumpArena& Arena) noexcept {
    if (MapsText == nullptr || MapsSize == 0)
        return;

    size_t MaxLines = 1;
    for (size_t Idx = 0; Idx < MapsSize; ++Idx) {
        if (MapsText[Idx] == '\n')
            ++MaxLines;
    }

    Mappings = Arena.allocArray<MemoryMapping>(MaxLines);
    if (Mappings == nullptr)
        return;

    const char*       LineStart = MapsText;
    const char* const TextEnd   = MapsText + MapsSize;
    while (LineStart < TextEnd) {
        const char* LineEnd = LineStart;
        while (LineEnd < TextEnd && *LineEnd != '\n')
            ++LineEnd;

        MemoryMapping Entry{};
        const char*   Cur = LineStart;
        Entry.Start       = parseHexDigits(Cur, LineEnd);
        if (Cur < LineEnd && *Cur == '-')
            ++Cur;
        Entry.End = parseHexDigits(Cur, LineEnd);
        skipSpaces(Cur, LineEnd);

        if (Cur + 3 <= LineEnd) {
            Entry.Readable   = Cur[0] == 'r';
            Entry.Executable = Cur[2] == 'x';
        }
        skipField(Cur, LineEnd); // permissions
        Entry.FileOffset = parseHexDigits(Cur, LineEnd);
        skipSpaces(Cur, LineEnd);
        skipField(Cur, LineEnd); // dev
        skipField(Cur, LineEnd); // inode

        Entry.Path    = Cur;
        Entry.PathLen = static_cast<size_t>(LineEnd - Cur);
        if (Entry.End > Entry.Start)
            Mappings[MappingCount++] = Entry;

        LineStart = LineEnd + 1;
    }
}

bool ProcMapsTable::readElfBuildId(const ProcessMemoryReader& Reader,
                                   uint8_t*                   Scratch,
                                   size_t                     ScratchCap,
                                   ModuleEntry&               Mod) const noexcept {
    Elf64_Ehdr Ehdr{};
    if (Reader.read(Mod.Base, &Ehdr, sizeof(Ehdr)) != sizeof(Ehdr))
        return false;

    if (Ehdr.e_ident[EI_CLASS] != ELFCLASS64 || Ehdr.e_phentsize != sizeof(Elf64_Phdr) || Ehdr.e_phnum == 0 ||
        Ehdr.e_phnum > MaxElfPhdrs) {
        return false;
    }

    Elf64_Phdr   Phdrs[MaxElfPhdrs];
    const size_t PhdrBytes = sizeof(Elf64_Phdr) * Ehdr.e_phnum;
    if (Reader.read(Mod.Base + Ehdr.e_phoff, Phdrs, PhdrBytes) != PhdrBytes)
        return false;

    uint64_t MinVaddr = UINT64_MAX;
    for (size_t Idx = 0; Idx < Ehdr.e_phnum; ++Idx) {
        if (Phdrs[Idx].p_type == PT_LOAD && Phdrs[Idx].p_vaddr < MinVaddr)
            MinVaddr = Phdrs[Idx].p_vaddr;
    }
    if (MinVaddr == UINT64_MAX)
        return false;

    const uint64_t LoadBias = Mod.Base - (MinVaddr & ~uint64_t{0xFFFU});

    for (size_t Idx = 0; Idx < Ehdr.e_phnum; ++Idx) {
        if (Phdrs[Idx].p_type != PT_NOTE)
            continue;

        size_t ToRead = Phdrs[Idx].p_memsz < ScratchCap ? Phdrs[Idx].p_memsz : ScratchCap;
        ToRead        = Reader.read(LoadBias + Phdrs[Idx].p_vaddr, Scratch, ToRead);

        size_t Pos = 0;
        while (Pos + sizeof(Elf64_Nhdr) <= ToRead) {
            Elf64_Nhdr Nhdr{};
            std::memcpy(&Nhdr, Scratch + Pos, sizeof(Nhdr));
            Pos += sizeof(Nhdr);

            const size_t NameAligned = (Nhdr.n_namesz + 3U) & ~size_t{3U};
            const size_t DescAligned = (Nhdr.n_descsz + 3U) & ~size_t{3U};
            if (Pos + NameAligned + Nhdr.n_descsz > ToRead)
                break;

            if (Nhdr.n_type == NT_GNU_BUILD_ID && Nhdr.n_namesz == 4 && std::memcmp(Scratch + Pos, "GNU", 4) == 0) {
                const size_t IdLen = Nhdr.n_descsz < MaxBuildIdBytes ? Nhdr.n_descsz : MaxBuildIdBytes;
                std::memcpy(Mod.BuildId, Scratch + Pos + NameAligned, IdLen);
                Mod.BuildIdSize = static_cast<uint32_t>(IdLen);
                return true;
            }
            Pos += NameAligned + DescAligned;
        }
    }
    return false;
}

void ProcMapsTable::collectModules(const ProcessMemoryReader& Reader,
                                   BumpArena&                 Arena,
                                   uint8_t*                   Scratch,
                                   size_t                     ScratchCap) noexcept {
    if (Mappings == nullptr || MappingCount == 0)
        return;

    Modules = Arena.allocArray<ModuleEntry>(MappingCount + 1);
    if (Modules == nullptr)
        return;

    for (size_t Idx = 0; Idx < MappingCount; ++Idx) {
        const MemoryMapping& Map    = Mappings[Idx];
        const bool           IsVdso = pathEquals(Map, "[vdso]");
        if (Map.PathLen == 0 || (Map.Path[0] != '/' && !IsVdso))
            continue;
        if (Map.FileOffset != 0 || !Map.Readable)
            continue;

        unsigned char Magic[SELFMAG];
        if (Reader.read(Map.Start, Magic, SELFMAG) != SELFMAG || std::memcmp(Magic, ELFMAG, SELFMAG) != 0) {
            continue;
        }

        ModuleEntry& Mod = Modules[ModuleCount++];
        Mod.Base         = Map.Start;
        Mod.End          = Map.End;
        Mod.Path         = IsVdso ? "linux-gate.so" : Map.Path;
        Mod.PathLen      = IsVdso ? std::strlen("linux-gate.so") : Map.PathLen;

        size_t Next = Idx + 1;
        while (Next < MappingCount && sameMappingPath(Mappings[Next], Map))
            Mod.End = Mappings[Next++].End;

        (void) readElfBuildId(Reader, Scratch, ScratchCap, Mod);
        Idx = Next - 1;
    }
}

const MemoryMapping* ProcMapsTable::findStackMapping(uint64_t Sp) const noexcept {
    size_t Lo = 0;
    size_t Hi = MappingCount;
    while (Lo < Hi) {
        const size_t Mid = Lo + (Hi - Lo) / 2;
        if (Mappings[Mid].End <= Sp)
            Lo = Mid + 1;
        else
            Hi = Mid;
    }
    if (Lo == MappingCount)
        return nullptr;

    const MemoryMapping* Candidate = &Mappings[Lo];
    if (Candidate->Start <= Sp) {
        if (Candidate->Readable)
            return Candidate;
        if (Lo + 1 < MappingCount && Mappings[Lo + 1].Start == Candidate->End && Mappings[Lo + 1].Readable) {
            return &Mappings[Lo + 1];
        }
        return nullptr;
    }
    return (Candidate->Readable && Candidate->Start - Sp <= MaxMainStackGap) ? Candidate : nullptr;
}

const MemoryMapping* ProcMapsTable::findMappingAt(uint64_t Address) const noexcept {
    size_t Lo = 0;
    size_t Hi = MappingCount;
    while (Lo < Hi) {
        const size_t Mid = Lo + (Hi - Lo) / 2;
        if (Mappings[Mid].End <= Address)
            Lo = Mid + 1;
        else
            Hi = Mid;
    }
    if (Lo < MappingCount && Mappings[Lo].Start <= Address)
        return &Mappings[Lo];
    return nullptr;
}

const ModuleEntry* ProcMapsTable::findModuleAt(uint64_t Address) const noexcept {
    for (size_t Idx = 0; Idx < ModuleCount; ++Idx) {
        if (Address >= Modules[Idx].Base && Address < Modules[Idx].End)
            return &Modules[Idx];
    }
    return nullptr;
}

} // namespace CrashHelper::Linux
