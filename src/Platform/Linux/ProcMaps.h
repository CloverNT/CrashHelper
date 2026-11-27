#pragma once

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace CrashHelper::Linux {

inline constexpr size_t MaxBuildIdBytes = 64;

/// Bump-pointer allocator backed by anonymous MAP_NORESERVE memory so the
/// cloned helper process never touches libc malloc locks.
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

/// Reads target process memory via process_vm_readv, falling back to reading
/// the helper child's own CoW address space when ptrace/yama restricts access.
class ProcessMemoryReader {
public:
    void                 init(pid_t TargetPid, const void* ProbeAddress) noexcept;
    [[nodiscard]] size_t read(uint64_t Address, void* Out, size_t Size) const noexcept;

private:
    [[nodiscard]] static size_t readFromPid(pid_t Pid, uint64_t Address, void* Out, size_t Size) noexcept;

    pid_t Target        = 0;
    bool  CanReadTarget = false;
};

/// Single VMA line parsed from `/proc/<pid>/maps`.
struct MemoryMapping {
    uint64_t    Start      = 0;
    uint64_t    End        = 0;
    uint64_t    FileOffset = 0;
    bool        Readable   = false;
    bool        Executable = false;
    const char* Path       = "";
    size_t      PathLen    = 0;
};

/// Coalesced ELF image discovered in `/proc/<pid>/maps`.
struct ModuleEntry {
    uint64_t    Base                     = 0;
    uint64_t    End                      = 0;
    const char* Path                     = nullptr;
    size_t      PathLen                  = 0;
    uint8_t     BuildId[MaxBuildIdBytes] = {};
    uint32_t    BuildIdSize              = 0;
};

/// Parsed table of process memory mappings and loaded ELF modules.
class ProcMapsTable {
public:
    void parseMaps(const char* MapsText, size_t MapsSize, BumpArena& Arena) noexcept;

    void
    collectModules(const ProcessMemoryReader& Reader, BumpArena& Arena, uint8_t* Scratch, size_t ScratchCap) noexcept;

    /// Locates the readable stack VMA for `Sp`, accounting for thread guard
    /// pages and main-thread stack expansion gaps during stack overflow.
    [[nodiscard]] const MemoryMapping* findStackMapping(uint64_t Sp) const noexcept;

    [[nodiscard]] const MemoryMapping* findMappingAt(uint64_t Address) const noexcept;

    [[nodiscard]] const ModuleEntry* findModuleAt(uint64_t Address) const noexcept;

    [[nodiscard]] const ModuleEntry* modules() const noexcept {
        return Modules;
    }
    [[nodiscard]] size_t moduleCount() const noexcept {
        return ModuleCount;
    }

private:
    [[nodiscard]] bool readElfBuildId(const ProcessMemoryReader& Reader,
                                      uint8_t*                   Scratch,
                                      size_t                     ScratchCap,
                                      ModuleEntry&               Mod) const noexcept;

    MemoryMapping* Mappings     = nullptr;
    size_t         MappingCount = 0;
    ModuleEntry*   Modules      = nullptr;
    size_t         ModuleCount  = 0;
};

} // namespace CrashHelper::Linux
