#include "Config/CrashConfig.h"

#include <algorithm>
#include <fstream>
#include <system_error>
#include <vector>

#include <CloverNT/API/Logger.hpp>
#include <nlohmann/json.hpp>

namespace CrashHelper {

static nlohmann::ordered_json serializeConfig(const CrashConfig& Cfg) {
    nlohmann::ordered_json Json;
    Json["enabled"]            = Cfg.Enabled;
    Json["dumpDirectory"]      = Cfg.DumpDirectory;
    Json["filePrefix"]         = Cfg.FilePrefix;
    Json["maxDumpFiles"]       = Cfg.MaxDumpFiles;
    Json["dumpTimeoutMs"]      = Cfg.DumpTimeoutMs;
    Json["writeCrashReport"]   = Cfg.WriteCrashReport;
    Json["protectHandlers"]    = Cfg.ProtectHandlers;
    Json["interceptCrtErrors"] = Cfg.InterceptCrtErrors;
    Json["windowsFullMemory"]  = Cfg.WindowsFullMemory;
    Json["linuxMaxStackBytes"] = Cfg.LinuxMaxStackBytes;
    Json["macosMaxStackBytes"] = Cfg.MacosMaxStackBytes;
    return Json;
}

static void sanitizeConfig(CrashConfig& Cfg) {
    if (Cfg.FilePrefix.empty())
        Cfg.FilePrefix = "qqnt-crash";

    for (char& Ch: Cfg.FilePrefix) {
        if (Ch == '/' || Ch == '\\' || Ch == ':' || Ch == '*' || Ch == '?' || Ch == '"' || Ch == '<' || Ch == '>' ||
            Ch == '|') {
            Ch = '_';
        }
    }

    constexpr uint32_t MinTimeoutMs = 1000;
    constexpr uint32_t MaxTimeoutMs = 300000;
    Cfg.DumpTimeoutMs               = std::clamp(Cfg.DumpTimeoutMs, MinTimeoutMs, MaxTimeoutMs);

    constexpr uint32_t MinStackBytes = 16 * 1024;
    constexpr uint32_t MaxStackBytes = 16 * 1024 * 1024;
    Cfg.LinuxMaxStackBytes           = std::clamp(Cfg.LinuxMaxStackBytes, MinStackBytes, MaxStackBytes);
    Cfg.MacosMaxStackBytes           = std::clamp(Cfg.MacosMaxStackBytes, MinStackBytes, MaxStackBytes);
}

bool loadOrInitConfig(const std::filesystem::path& ConfigPath,
                      const std::filesystem::path& DefaultDumpDir,
                      CrashConfig&                 OutConfig,
                      CloverNT::Logger&            Log) {
    CrashConfig     Cfg{};
    std::error_code Ec;

    if (const auto Parent = ConfigPath.parent_path(); !Parent.empty())
        std::filesystem::create_directories(Parent, Ec);

    if (std::filesystem::exists(ConfigPath, Ec) && !Ec) {
        if (std::ifstream Input(ConfigPath); Input.is_open()) {
            if (const nlohmann::json Parsed = nlohmann::json::parse(Input, nullptr, /*allow_exceptions=*/false);
                Parsed.is_object()) {
                Cfg.Enabled            = Parsed.value("enabled", Cfg.Enabled);
                Cfg.DumpDirectory      = Parsed.value("dumpDirectory", Cfg.DumpDirectory);
                Cfg.FilePrefix         = Parsed.value("filePrefix", Cfg.FilePrefix);
                Cfg.MaxDumpFiles       = Parsed.value("maxDumpFiles", Cfg.MaxDumpFiles);
                Cfg.DumpTimeoutMs      = Parsed.value("dumpTimeoutMs", Cfg.DumpTimeoutMs);
                Cfg.WriteCrashReport   = Parsed.value("writeCrashReport", Cfg.WriteCrashReport);
                Cfg.ProtectHandlers    = Parsed.value("protectHandlers", Cfg.ProtectHandlers);
                Cfg.InterceptCrtErrors = Parsed.value("interceptCrtErrors", Cfg.InterceptCrtErrors);
                Cfg.WindowsFullMemory  = Parsed.value("windowsFullMemory", Cfg.WindowsFullMemory);
                Cfg.LinuxMaxStackBytes = Parsed.value("linuxMaxStackBytes", Cfg.LinuxMaxStackBytes);
                Cfg.MacosMaxStackBytes = Parsed.value("macosMaxStackBytes", Cfg.MacosMaxStackBytes);
            } else {
                Log.warn("Invalid JSON in {}, falling back to defaults", ConfigPath.string());
            }
        }
    } else {
        std::ofstream Output(ConfigPath, std::ios::trunc);
        if (Output.is_open()) {
            Output << serializeConfig(Cfg).dump(2) << '\n';
        } else {
            Log.warn("Could not write default config file at {}", ConfigPath.string());
        }
    }

    sanitizeConfig(Cfg);

    const std::filesystem::path RawDir =
            Cfg.DumpDirectory.empty() ? DefaultDumpDir : std::filesystem::path(Cfg.DumpDirectory);
    Cfg.ResolvedDumpDir = std::filesystem::absolute(RawDir, Ec).lexically_normal();
    if (Ec)
        Cfg.ResolvedDumpDir = RawDir.lexically_normal();

    if (Cfg.Enabled) {
        std::filesystem::create_directories(Cfg.ResolvedDumpDir, Ec);
        if (Ec && !std::filesystem::exists(Cfg.ResolvedDumpDir, Ec)) {
            Log.error("Failed to create dump directory {}: {}", Cfg.ResolvedDumpDir.string(), Ec.message());
            return false;
        }
    }

    OutConfig = std::move(Cfg);
    return true;
}

void pruneOldDumps(const CrashConfig& Cfg, CloverNT::Logger& Log) {
    if (Cfg.MaxDumpFiles == 0 || Cfg.ResolvedDumpDir.empty())
        return;

    std::error_code Ec;
    if (!std::filesystem::exists(Cfg.ResolvedDumpDir, Ec) || Ec)
        return;

    struct DumpEntry {
        std::filesystem::path           DmpPath;
        std::filesystem::file_time_type ModTime;
    };

    std::vector<DumpEntry> Entries;
    const std::string      ExpectedPrefix = Cfg.FilePrefix + "-";

    for (std::filesystem::directory_iterator It(Cfg.ResolvedDumpDir, Ec);
         !Ec && It != std::filesystem::directory_iterator();
         It.increment(Ec)) {
        std::error_code EntryEc;
        if (!It->is_regular_file(EntryEc) || EntryEc)
            continue;

        const std::filesystem::path Path = It->path();
        if (Path.extension() != ".dmp")
            continue;

        if (const std::string Filename = Path.filename().string(); !Filename.starts_with(ExpectedPrefix))
            continue;

        const auto ModTime = It->last_write_time(EntryEc);
        if (EntryEc)
            continue;

        Entries.push_back(DumpEntry{Path, ModTime});
    }

    if (Entries.size() <= Cfg.MaxDumpFiles)
        return;

    std::ranges::sort(Entries, [](const DumpEntry& Lhs, const DumpEntry& Rhs) {
        if (Lhs.ModTime != Rhs.ModTime)
            return Lhs.ModTime < Rhs.ModTime;
        return Lhs.DmpPath.filename().string() < Rhs.DmpPath.filename().string();
    });

    const size_t ToRemove     = Entries.size() - Cfg.MaxDumpFiles;
    size_t       RemovedCount = 0;
    for (size_t Idx = 0; Idx < ToRemove; ++Idx) {
        std::error_code RmEc;
        if (std::filesystem::remove(Entries[Idx].DmpPath, RmEc) && !RmEc)
            ++RemovedCount;

        std::filesystem::path CompanionLog = Entries[Idx].DmpPath;
        CompanionLog.replace_extension(".log");
        std::filesystem::remove(CompanionLog, RmEc);
    }

    if (RemovedCount > 0)
        Log.info("Pruned {} old crash dump(s) from {}", RemovedCount, Cfg.ResolvedDumpDir.string());
}

} // namespace CrashHelper
