#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace CrashHelper {

enum class CrashReason : uint32_t {
    UnhandledException = 1,
    HeapCorruption     = 2,
    Abort              = 3,
    Terminate          = 4,
    PureVirtualCall    = 5,
    InvalidParameter   = 6,
    FailFast           = 7,
    FirstUserDefined   = 0x1000,
};

[[nodiscard]] constexpr const char* crashReasonName(uint32_t Reason) noexcept {
    switch (static_cast<CrashReason>(Reason)) {
    case CrashReason::UnhandledException:
        return "UnhandledException";
    case CrashReason::HeapCorruption:
        return "HeapCorruption";
    case CrashReason::Abort:
        return "Abort";
    case CrashReason::Terminate:
        return "StdTerminate";
    case CrashReason::PureVirtualCall:
        return "PureVirtualCall";
    case CrashReason::InvalidParameter:
        return "CrtInvalidParameter";
    case CrashReason::FailFast:
        return "FailFastException";
    default:
        if (Reason >= static_cast<uint32_t>(CrashReason::FirstUserDefined))
            return "FatalError";
        return "Unknown";
    }
}

using AfterDumpFn = void (*)(const char* DumpPathUtf8,
                             const char* ReportPathUtf8,
                             bool        DumpSucceeded,
                             bool        ReportSucceeded);

struct BackendOptions {
    const char* DumpDir          = nullptr;
    const char* FilePrefix       = "qqnt-crash";
    uint32_t    DumpTimeoutMs    = 30000;
    bool        WriteCrashReport = true;
    AfterDumpFn AfterDump        = nullptr;

    uint32_t WindowsDumpType           = 0;
    bool     WindowsFullMemory         = false;
    uint32_t WindowsFatalExceptionCode = 0xE0FA7A10U;

    int      LinuxFatalExitStatus = 250;
    uint32_t LinuxMaxStackBytes   = 256 * 1024;

    int      MacosFatalExitStatus = 250;
    uint32_t MacosMaxStackBytes   = 256 * 1024;
};

struct RuntimeSnapshot {
    char RuntimeMode[32]     = "unknown";
    char QQVersion[64]       = "unknown";
    char CloverVersion[64]   = "unknown";
    char PluginVersion[64]   = "0.1.0";
    char StartTimeUtc[32]    = "";
    char LoadedPlugins[4096] = "";
};

class RuntimeSnapshotStore {
public:
    static RuntimeSnapshotStore& instance() noexcept {
        static RuntimeSnapshotStore Store;
        return Store;
    }

    void publish(const RuntimeSnapshot& Next) noexcept {
        const uint32_t CurIdx  = ActiveIndex.load(std::memory_order_relaxed);
        const uint32_t NextIdx = CurIdx ^ 1U;
        std::memcpy(&Slots[NextIdx], &Next, sizeof(RuntimeSnapshot));
        ActiveIndex.store(NextIdx, std::memory_order_release);
    }

    [[nodiscard]] const RuntimeSnapshot& current() const noexcept {
        const uint32_t CurIdx = ActiveIndex.load(std::memory_order_acquire);
        return Slots[CurIdx & 1U];
    }

    static void copyTruncated(char* Dst, const size_t Capacity, const std::string_view Src) noexcept {
        if (Capacity == 0)
            return;
        const size_t Count = Src.size() < Capacity - 1 ? Src.size() : Capacity - 1;
        if (Count > 0)
            std::memcpy(Dst, Src.data(), Count);
        Dst[Count] = '\0';
    }

private:
    RuntimeSnapshotStore() = default;

    RuntimeSnapshot       Slots[2]{};
    std::atomic<uint32_t> ActiveIndex{0};
};

} // namespace CrashHelper
