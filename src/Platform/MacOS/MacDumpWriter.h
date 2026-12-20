#pragma once

#include "Common/CrashFormatter.h"
#include "Common/MinidumpSpec.h"

#include <cstdint>
#include <limits.h>
#include <mach/mach.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/ucontext.h>

namespace CrashHelper::Mac {

/// Snapshot of the crashing thread captured in-process and consumed by the
/// pre-spawned CrashHelper Mach dump worker thread.
struct MacCrashPayload {
    pid_t       Pid              = 0;
    mach_port_t CrashMachThread  = MACH_PORT_NULL;
    mach_port_t WorkerMachThread = MACH_PORT_NULL;
    uint64_t    CrashTid         = 0;

    int                    SignalNumber = 0; // 0 indicates an explicit fatalError() request.
    siginfo_t              SigInfo{};
    Mdmp::NativeCpuContext CrashContext{};

    uint32_t    Reason           = 0;
    const char* Message          = nullptr;
    uint32_t    MaxStackBytes    = 256 * 1024;
    bool        WriteCrashReport = true;

    UtcDateTime CrashUtc{};
    char        DumpPath[PATH_MAX + 128]   = {};
    char        ReportPath[PATH_MAX + 128] = {};
};

enum MacOutcomeBits : int {
    MacDumpOkBit   = 1 << 0,
    MacReportOkBit = 1 << 1,
};

void fillContextFromDarwinUcontext(const ucontext_t& Uc, Mdmp::NativeCpuContext& Out) noexcept;

[[nodiscard]] int writeMacCrashArtifacts(const MacCrashPayload& Payload) noexcept;

} // namespace CrashHelper::Mac
