#pragma once

#include "Common/CrashFormatter.h"

#include <cstdint>
#include <limits.h>
#include <signal.h>
#include <sys/types.h>
#include <ucontext.h>

namespace CrashHelper::Linux {

/// Snapshot of the crashing parent process captured in the signal handler and
/// inherited via copy-on-write by the cloned helper child.
struct LinuxCrashPayload {
    pid_t      Pid          = 0;
    pid_t      CrashTid     = 0;
    int        SignalNumber = 0; // 0 indicates an explicit fatalError() request.
    siginfo_t  SigInfo{};
    ucontext_t UContext{};
    alignas(16) uint8_t FpState[528] = {};
    bool HasFpState                  = false;

    uint32_t    Reason           = 0;
    const char* Message          = nullptr;
    uint32_t    MaxStackBytes    = 256 * 1024;
    bool        WriteCrashReport = true;

    int SyncReadFd  = -1;
    int SyncWriteFd = -1;

    UtcDateTime CrashUtc{};
    char        DumpPath[PATH_MAX + 128]   = {};
    char        ReportPath[PATH_MAX + 128] = {};
};

/// Result encoded into the helper child's exit code bitmask.
enum ChildExitBits : int {
    ChildDumpOkBit   = 1 << 0,
    ChildReportOkBit = 1 << 1,
};

/// Runs inside the cloned child process; writes `.dmp` and optional `.log`.
/// Returns a bitmask of ChildExitBits.
[[nodiscard]] int writeLinuxCrashArtifacts(const LinuxCrashPayload& Payload) noexcept;

} // namespace CrashHelper::Linux
