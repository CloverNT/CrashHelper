#include "Platform/MacOS/MachVmMaps.h"

#include <cstring>
#include <limits.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_page_size.h>
#include <sys/mman.h>
#include <unistd.h>

namespace CrashHelper::Mac {

namespace {

    constexpr size_t   MaxVmRegions        = 32768;
    constexpr size_t   MaxDyldImages       = 4096;
    constexpr size_t   MaxMachOLoadCmds    = 2048;
    constexpr uint32_t MachODylibInCache   = 0x80000000U;
    constexpr uint64_t MaxOverflowStackGap = uint64_t{2} << 20;

} // namespace

BumpArena::~BumpArena() noexcept {
    if (Base != nullptr && Capacity != 0)
        munmap(Base, Capacity);
}

bool BumpArena::init(const size_t CapacityBytes) noexcept {
    void* Mapped = mmap(nullptr, CapacityBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (Mapped == MAP_FAILED)
        return false;
    Base     = static_cast<uint8_t*>(Mapped);
    Capacity = CapacityBytes;
    Offset   = 0;
    return true;
}

void* BumpArena::alloc(const size_t Bytes, const size_t Alignment) noexcept {
    if (Base == nullptr || Alignment == 0)
        return nullptr;
    const size_t Aligned = (Offset + Alignment - 1) & ~(Alignment - 1);
    if (Aligned > Capacity || Bytes > Capacity - Aligned)
        return nullptr;
    Offset = Aligned + Bytes;
    return Base + Aligned;
}

void BumpArena::shrinkLast(void* Ptr, const size_t UsedBytes) noexcept {
    if (Base == nullptr || Ptr == nullptr)
        return;
    const auto* Raw = static_cast<const uint8_t*>(Ptr);
    if (Raw < Base || Raw > Base + Capacity)
        return;
    const auto Start = static_cast<size_t>(Raw - Base);
    if (UsedBytes <= Capacity - Start)
        Offset = Start + UsedBytes;
}

size_t MachMemoryReader::read(const uint64_t Address, void* Out, const size_t Size) const noexcept {
    if (Out == nullptr || Size == 0 || Address == 0)
        return 0;

    const mach_port_t Task   = mach_task_self();
    mach_vm_size_t    BulkSz = 0;
    if (mach_vm_read_overwrite(Task, Address, Size, reinterpret_cast<mach_vm_address_t>(Out), &BulkSz) ==
                KERN_SUCCESS &&
        BulkSz == Size) {
        return Size;
    }

    const size_t PageBytes = vm_page_size != 0 ? static_cast<size_t>(vm_page_size) : size_t{4096};
    auto*        Dst       = static_cast<uint8_t*>(Out);
    size_t       Completed = 0;
    while (Completed < Size) {
        const uint64_t CurAddr = Address + Completed;
        const size_t   PageRem = PageBytes - static_cast<size_t>(CurAddr & (PageBytes - 1));
        const size_t   Rem     = Size - Completed;
        const size_t   Chunk   = Rem < PageRem ? Rem : PageRem;

        mach_vm_size_t Got = 0;
        if (mach_vm_read_overwrite(Task, CurAddr, Chunk, reinterpret_cast<mach_vm_address_t>(Dst + Completed), &Got) !=
                    KERN_SUCCESS ||
            Got == 0) {
            break;
        }
        Completed += static_cast<size_t>(Got);
        if (Got < Chunk)
            break;
    }
    return Completed;
}

char* MachMemoryReader::readCString(const uint64_t Address,
                                    const size_t   MaxLen,
                                    BumpArena&     Arena,
                                    size_t&        OutLen) const noexcept {
    OutLen = 0;
    if (Address == 0 || MaxLen == 0)
        return nullptr;

    auto* Buf = static_cast<char*>(Arena.alloc(MaxLen + 1, 1));
    if (Buf == nullptr)
        return nullptr;

    const size_t Got = read(Address, Buf, MaxLen);
    if (Got == 0) {
        Arena.shrinkLast(Buf, 0);
        return nullptr;
    }

    size_t Len = 0;
    while (Len < Got && Buf[Len] != '\0')
        ++Len;
    Buf[Len] = '\0';
    Arena.shrinkLast(Buf, Len + 1);
    OutLen = Len;
    return Buf;
}

void MachProcessMap::collectVmMappings(BumpArena& Arena) noexcept {
    Mappings     = Arena.allocArray<MemoryMapping>(MaxVmRegions);
    MappingCount = 0;
    if (Mappings == nullptr)
        return;

    const mach_port_t Task    = mach_task_self();
    mach_vm_address_t Address = 0;
    natural_t         Depth   = 0;

    while (MappingCount < MaxVmRegions) {
        mach_vm_size_t                  Size  = 0;
        vm_region_submap_info_data_64_t Info  = {};
        mach_msg_type_number_t          Count = VM_REGION_SUBMAP_INFO_COUNT_64;

        const kern_return_t Kr = mach_vm_region_recurse(
                Task, &Address, &Size, &Depth, reinterpret_cast<vm_region_recurse_info_t>(&Info), &Count);
        if (Kr != KERN_SUCCESS)
            break;

        if (Info.is_submap) {
            ++Depth;
            continue;
        }

        if (Size == 0)
            break;

        const uint64_t Start      = Address;
        const uint64_t End        = Address + Size;
        const bool     Readable   = (Info.protection & VM_PROT_READ) != 0;
        const bool     Executable = (Info.protection & VM_PROT_EXECUTE) != 0;

        if (MappingCount > 0 && Mappings[MappingCount - 1].End == Start &&
            Mappings[MappingCount - 1].Readable == Readable && Mappings[MappingCount - 1].Executable == Executable) {
            Mappings[MappingCount - 1].End = End;
        } else {
            Mappings[MappingCount++] =
                    MemoryMapping{.Start = Start, .End = End, .Readable = Readable, .Executable = Executable};
        }

        if (End <= Address)
            break;
        Address = End;
    }

    Arena.shrinkLast(Mappings, sizeof(MemoryMapping) * MappingCount);
}

bool MachProcessMap::parseMachOImage(const MachMemoryReader& Reader,
                                     const uint64_t          HeaderAddr,
                                     const uint64_t          PathAddr,
                                     const char*             FallbackPath,
                                     BumpArena&              Arena,
                                     uint8_t*                Scratch,
                                     const size_t            ScratchCap,
                                     ModuleEntry&            OutMod) const noexcept {
    OutMod = ModuleEntry{};
    if (HeaderAddr == 0 || Scratch == nullptr || ScratchCap < sizeof(load_command))
        return false;

    mach_header_64 Mh{};
    if (Reader.read(HeaderAddr, &Mh, sizeof(Mh)) != sizeof(Mh))
        return false;
    if (Mh.magic != MH_MAGIC_64 || Mh.ncmds == 0 || Mh.ncmds > MaxMachOLoadCmds || Mh.sizeofcmds == 0 ||
        Mh.sizeofcmds > ScratchCap) {
        return false;
    }

    if (Reader.read(HeaderAddr + sizeof(Mh), Scratch, Mh.sizeofcmds) != Mh.sizeofcmds)
        return false;

    const bool InSharedCache = (Mh.flags & MachODylibInCache) != 0;
    bool       HasText       = false;
    uint64_t   Slide         = 0;
    uint64_t   EndAddr       = HeaderAddr;

    size_t CmdOff = 0;
    for (uint32_t CmdIdx = 0; CmdIdx < Mh.ncmds; ++CmdIdx) {
        if (CmdOff + sizeof(load_command) > Mh.sizeofcmds)
            break;
        load_command Lc{};
        std::memcpy(&Lc, Scratch + CmdOff, sizeof(Lc));
        if (Lc.cmdsize < sizeof(load_command) || CmdOff + Lc.cmdsize > Mh.sizeofcmds)
            break;

        if (Lc.cmd == LC_SEGMENT_64 && Lc.cmdsize >= sizeof(segment_command_64)) {
            segment_command_64 Seg{};
            std::memcpy(&Seg, Scratch + CmdOff, sizeof(Seg));
            if (std::strncmp(Seg.segname, "__PAGEZERO", 16) != 0 && Seg.vmsize > 0) {
                if (!HasText && (std::strncmp(Seg.segname, "__TEXT", 16) == 0 || Seg.fileoff == 0)) {
                    Slide   = HeaderAddr - Seg.vmaddr;
                    EndAddr = HeaderAddr + Seg.vmsize;
                    HasText = true;
                } else if (HasText && !InSharedCache) {
                    const uint64_t SegRuntimeStart = Seg.vmaddr + Slide;
                    if (SegRuntimeStart == EndAddr)
                        EndAddr = SegRuntimeStart + Seg.vmsize;
                }
            }
        } else if (Lc.cmd == LC_UUID && Lc.cmdsize >= sizeof(uuid_command)) {
            uuid_command UuidCmd{};
            std::memcpy(&UuidCmd, Scratch + CmdOff, sizeof(UuidCmd));
            std::memcpy(OutMod.Uuid, UuidCmd.uuid, MachUuidBytes);
            OutMod.HasUuid = true;
        }

        CmdOff += Lc.cmdsize;
    }

    if (!HasText || EndAddr <= HeaderAddr)
        return false;

    size_t      PathLen = 0;
    const char* PathStr = Reader.readCString(PathAddr, PATH_MAX, Arena, PathLen);
    if (PathStr == nullptr || PathLen == 0) {
        PathStr = FallbackPath != nullptr ? FallbackPath : "<unknown>";
        PathLen = std::strlen(PathStr);
    }

    OutMod.Base    = HeaderAddr;
    OutMod.End     = EndAddr;
    OutMod.Path    = PathStr;
    OutMod.PathLen = PathLen;
    return true;
}

static void sortAndClampModules(ModuleEntry* Mods, size_t& Count) noexcept {
    if (Mods == nullptr || Count <= 1)
        return;

    // Insertion sort over loaded modules (typically 100-400 entries).
    for (size_t Idx = 1; Idx < Count; ++Idx) {
        const ModuleEntry Key = Mods[Idx];
        size_t            Pos = Idx;
        while (Pos > 0 && Mods[Pos - 1].Base > Key.Base) {
            Mods[Pos] = Mods[Pos - 1];
            --Pos;
        }
        Mods[Pos] = Key;
    }

    // Deduplicate identical Base addresses and clamp spans so modules never overlap.
    size_t Unique = 0;
    for (size_t Idx = 0; Idx < Count; ++Idx) {
        if (Unique > 0 && Mods[Idx].Base == Mods[Unique - 1].Base)
            continue;
        Mods[Unique++] = Mods[Idx];
    }
    Count = Unique;

    for (size_t Idx = 0; Idx + 1 < Count; ++Idx) {
        if (Mods[Idx].End > Mods[Idx + 1].Base)
            Mods[Idx].End = Mods[Idx + 1].Base;
    }
}

void MachProcessMap::collectModules(const MachMemoryReader& Reader,
                                    BumpArena&              Arena,
                                    uint8_t*                Scratch,
                                    const size_t            ScratchCap) noexcept {
    ModuleCount = 0;

    task_dyld_info_data_t  DyldInfo{};
    mach_msg_type_number_t Count = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, reinterpret_cast<task_info_t>(&DyldInfo), &Count) != KERN_SUCCESS ||
        DyldInfo.all_image_info_addr == 0) {
        return;
    }

    dyld_all_image_infos AllInfos{};
    const size_t         ToRead = DyldInfo.all_image_info_size < sizeof(AllInfos) && DyldInfo.all_image_info_size >= 32
                                          ? static_cast<size_t>(DyldInfo.all_image_info_size)
                                          : sizeof(AllInfos);
    if (Reader.read(DyldInfo.all_image_info_addr, &AllInfos, ToRead) < 32)
        return;

    const size_t ImageCount = AllInfos.infoArrayCount < MaxDyldImages ? AllInfos.infoArrayCount : MaxDyldImages;
    auto*        RawInfos   = ImageCount > 0 ? Arena.allocArray<dyld_image_info>(ImageCount) : nullptr;
    size_t       ValidInfos = 0;
    if (RawInfos != nullptr && AllInfos.infoArray != nullptr) {
        const size_t Bytes = Reader.read(
                reinterpret_cast<uint64_t>(AllInfos.infoArray), RawInfos, sizeof(dyld_image_info) * ImageCount);
        ValidInfos = Bytes / sizeof(dyld_image_info);
    }

    Modules = Arena.allocArray<ModuleEntry>(ValidInfos + 2);
    if (Modules == nullptr)
        return;

    for (size_t Idx = 0; Idx < ValidInfos; ++Idx) {
        ModuleEntry Mod{};
        if (parseMachOImage(Reader,
                            reinterpret_cast<uint64_t>(RawInfos[Idx].imageLoadAddress),
                            reinterpret_cast<uint64_t>(RawInfos[Idx].imageFilePath),
                            "<mach-o>",
                            Arena,
                            Scratch,
                            ScratchCap,
                            Mod)) {
            Modules[ModuleCount++] = Mod;
        }
    }

    if (AllInfos.dyldImageLoadAddress != nullptr) {
        const uint64_t DyldPathAddr =
                AllInfos.version >= 15 ? reinterpret_cast<uint64_t>(AllInfos.dyldPath) : uint64_t{0};
        ModuleEntry DyldMod{};
        if (parseMachOImage(Reader,
                            reinterpret_cast<uint64_t>(AllInfos.dyldImageLoadAddress),
                            DyldPathAddr,
                            "/usr/lib/dyld",
                            Arena,
                            Scratch,
                            ScratchCap,
                            DyldMod)) {
            Modules[ModuleCount++] = DyldMod;
        }
    }

    sortAndClampModules(Modules, ModuleCount);
}

bool MachProcessMap::findStackRange(const uint64_t Sp,
                                    const uint64_t RedZone,
                                    const uint64_t MaxStackBytes,
                                    uint64_t&      OutStart,
                                    size_t&        OutSize) const noexcept {
    OutStart = 0;
    OutSize  = 0;
    if (Mappings == nullptr || MappingCount == 0 || Sp == 0)
        return false;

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
        return false;

    size_t FirstIdx = Lo;
    if (Mappings[FirstIdx].Start <= Sp) {
        if (!Mappings[FirstIdx].Readable) {
            // Stack overflow hit the PROT_NONE guard region directly below the stack.
            if (FirstIdx + 1 < MappingCount && Mappings[FirstIdx + 1].Readable &&
                Mappings[FirstIdx + 1].Start - Sp <= MaxOverflowStackGap) {
                ++FirstIdx;
            } else {
                return false;
            }
        }
    } else {
        if (!Mappings[FirstIdx].Readable || Mappings[FirstIdx].Start - Sp > MaxOverflowStackGap)
            return false;
    }

    const MemoryMapping& First = Mappings[FirstIdx];
    uint64_t             Start = Sp > RedZone ? ((Sp - RedZone) & ~uint64_t{15ULL}) : 0;
    if (Start < First.Start)
        Start = First.Start;

    const uint64_t Base = Sp > First.Start ? Sp : First.Start;
    uint64_t       End  = First.End;
    for (size_t Next = FirstIdx + 1; Next < MappingCount; ++Next) {
        if (!Mappings[Next].Readable || Mappings[Next].Start != End)
            break;
        End = Mappings[Next].End;
        if (End - Base >= MaxStackBytes)
            break;
    }

    if (End - Base > MaxStackBytes)
        End = Base + MaxStackBytes;
    if (End <= Start)
        return false;

    OutStart = Start;
    OutSize  = static_cast<size_t>(End - Start);
    return true;
}

const MemoryMapping* MachProcessMap::findMappingAt(const uint64_t Address) const noexcept {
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

const ModuleEntry* MachProcessMap::findModuleAt(const uint64_t Address) const noexcept {
    size_t Lo = 0;
    size_t Hi = ModuleCount;
    while (Lo < Hi) {
        const size_t Mid = Lo + (Hi - Lo) / 2;
        if (Modules[Mid].End <= Address)
            Lo = Mid + 1;
        else
            Hi = Mid;
    }
    if (Lo < ModuleCount && Modules[Lo].Base <= Address)
        return &Modules[Lo];
    return nullptr;
}

} // namespace CrashHelper::Mac
