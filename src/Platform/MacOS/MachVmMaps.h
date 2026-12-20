#pragma once

#include <cstddef>
#include <cstdint>

namespace CrashHelper::Mac {

inline constexpr size_t MachUuidBytes = 16;

/// Bump-pointer allocator backed by anonymous mmap memory so crash dump
/// generation never touches libsystem_malloc locks or potentially corrupted heaps.
class BumpArena {
public:
    BumpArena() = default;
    ~BumpArena() noexcept;

    BumpArena(const BumpArena&)            = delete;
    BumpArena& operator=(const BumpArena&) = delete;

    [[nodiscard]] bool  init(size_t CapacityBytes) noexcept;
    [[nodiscard]] void* alloc(size_t Bytes, size_t Alignment = 16) noexcept;

    template <typename T>
    [[nodiscard]] T* allocArray(size_t Count) noexcept {
        if (Count > (static_cast<size_t>(-1) / sizeof(T)))
            return nullptr;
        return static_cast<T*>(alloc(sizeof(T) * Count, alignof(T)));
    }

    void shrinkLast(void* Ptr, size_t UsedBytes) noexcept;

private:
    uint8_t* Base     = nullptr;
    size_t   Capacity = 0;
    size_t   Offset   = 0;
};

/// Reads process memory through the XNU kernel (mach_vm_read_overwrite) so
/// invalid, unmapped, or guard-paged addresses return cleanly without faulting.
class MachMemoryReader {
public:
    [[nodiscard]] size_t read(uint64_t Address, void* Out, size_t Size) const noexcept;
    [[nodiscard]] char*  readCString(uint64_t Address, size_t MaxLen, BumpArena& Arena, size_t& OutLen) const noexcept;
};

struct MemoryMapping {
    uint64_t Start      = 0;
    uint64_t End        = 0;
    bool     Readable   = false;
    bool     Executable = false;
};

struct ModuleEntry {
    uint64_t    Base                = 0;
    uint64_t    End                 = 0;
    const char* Path                = "";
    size_t      PathLen             = 0;
    uint8_t     Uuid[MachUuidBytes] = {};
    bool        HasUuid             = false;
};

/// Lock-free snapshot of Mach VM regions and loaded dyld Mach-O images.
class MachProcessMap {
public:
    void collectVmMappings(BumpArena& Arena) noexcept;
    void collectModules(const MachMemoryReader& Reader, BumpArena& Arena, uint8_t* Scratch, size_t ScratchCap) noexcept;

    /// Locates the readable stack range starting near `Sp`, handling guard pages
    /// below overflowed thread stacks and coalescing contiguous stack sub-regions.
    [[nodiscard]] bool findStackRange(
            uint64_t Sp, uint64_t RedZone, uint64_t MaxStackBytes, uint64_t& OutStart, size_t& OutSize) const noexcept;

    [[nodiscard]] const MemoryMapping* findMappingAt(uint64_t Address) const noexcept;
    [[nodiscard]] const ModuleEntry*   findModuleAt(uint64_t Address) const noexcept;

    [[nodiscard]] const ModuleEntry* modules() const noexcept {
        return Modules;
    }
    [[nodiscard]] size_t moduleCount() const noexcept {
        return ModuleCount;
    }

private:
    [[nodiscard]] bool parseMachOImage(const MachMemoryReader& Reader,
                                       uint64_t                HeaderAddr,
                                       uint64_t                PathAddr,
                                       const char*             FallbackPath,
                                       BumpArena&              Arena,
                                       uint8_t*                Scratch,
                                       size_t                  ScratchCap,
                                       ModuleEntry&            OutMod) const noexcept;

    MemoryMapping* Mappings     = nullptr;
    size_t         MappingCount = 0;
    ModuleEntry*   Modules      = nullptr;
    size_t         ModuleCount  = 0;
};

} // namespace CrashHelper::Mac
