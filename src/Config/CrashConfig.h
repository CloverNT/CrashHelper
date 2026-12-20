#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace CloverNT {
class Logger;
} // namespace CloverNT

namespace CrashHelper {

struct CrashConfig {
    bool        Enabled = true;
    std::string DumpDirectory;
    std::string FilePrefix         = "qqnt-crash";
    uint32_t    MaxDumpFiles       = 20;
    uint32_t    DumpTimeoutMs      = 30000;
    bool        WriteCrashReport   = true;
    bool        ProtectHandlers    = true;
    bool        InterceptCrtErrors = true;
    bool        WindowsFullMemory  = false;
    uint32_t    LinuxMaxStackBytes = 256 * 1024;
    uint32_t    MacosMaxStackBytes = 256 * 1024;

    std::filesystem::path ResolvedDumpDir;
};

[[nodiscard]] bool loadOrInitConfig(const std::filesystem::path& ConfigPath,
                                    const std::filesystem::path& DefaultDumpDir,
                                    CrashConfig&                 OutConfig,
                                    CloverNT::Logger&            Log);

void pruneOldDumps(const CrashConfig& Cfg, CloverNT::Logger& Log);

} // namespace CrashHelper
