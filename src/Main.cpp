#include "Common/CrashFormatter.h"
#include "Common/CrashTypes.h"
#include "Config/CrashConfig.h"
#include "Guard/CrashBackend.h"
#include "Guard/TakeoverGuard.h"

#include <chrono>
#include <cstring>
#include <mutex>
#include <string>

#include <CloverNT/API/HostEnv.hpp>
#include <CloverNT/API/Logger.hpp>
#include <CloverNT/API/Plugin/PluginBase.hpp>
#include <CloverNT/API/Plugin/PluginManager.hpp>
#include <CloverNT/API/Plugin/RegisterHelper.hpp>

#if defined(_WIN32)
    #include <windows.h>
#else
    #include <unistd.h>
#endif

namespace CrashHelper {

static void emitEmergencyStderr(const char* Text, size_t Len) noexcept {
    if (Text == nullptr || Len == 0)
        return;
#if defined(_WIN32)
    if (const auto StderrHandle = GetStdHandle(STD_ERROR_HANDLE);
        StderrHandle != nullptr && StderrHandle != INVALID_HANDLE_VALUE) {
        DWORD Written = 0;
        (void) WriteFile(StderrHandle, Text, static_cast<DWORD>(Len), &Written, nullptr);
    }
#else
    const ssize_t Unused = write(STDERR_FILENO, Text, Len);
    (void) Unused;
#endif
}

static std::string_view queryHostSelfVersion() noexcept {
#if defined(_WIN32)
    using SelfVersionFn = const char*(__cdecl*) ();
#else
    using SelfVersionFn = const char* (*)();
#endif
    const auto Fn = reinterpret_cast<SelfVersionFn>(CloverNT::Host::ResolveHostSymbol("CloverSelfVersion"));
    if (Fn == nullptr)
        return {};
    const char* Ver = Fn();
    return Ver != nullptr ? std::string_view{Ver} : std::string_view{};
}

static void onAfterCrashArtifacts(const char* DumpPathUtf8,
                                  const char* ReportPathUtf8,
                                  const bool  DumpOk,
                                  const bool  ReportOk) noexcept {
    char              LineBuf[1536];
    FixedBufferWriter Out(LineBuf, sizeof(LineBuf));
    Out.appendStr("[CrashHelper] Crash captured: minidump=").appendStr(DumpOk ? DumpPathUtf8 : "<failed>");
    if (ReportOk && ReportPathUtf8 != nullptr && ReportPathUtf8[0] != '\0')
        Out.appendStr(" report=").appendStr(ReportPathUtf8);
    Out.appendNewline();
    emitEmergencyStderr(Out.c_str(), Out.size());
}

namespace {

    class CrashHelperPlugin final : public CloverNT::Plugin::PluginBase {
    public:
        bool load() {
            const auto ConfigPath = configDir() / "config.json";

            if (const auto DefaultDumpDir = dataDir() / "dumps";
                !loadOrInitConfig(ConfigPath, DefaultDumpDir, Config, logger()))
                return false;

            if (!Config.Enabled) {
                logger().info("CrashHelper is disabled in {}", ConfigPath.string());
                return true;
            }

            pruneOldDumps(Config, logger());
            captureInitialTimestamp();
            refreshRuntimeSnapshot();

            const std::string    DumpDirUtf8 = Config.ResolvedDumpDir.string();
            const BackendOptions Opts{.DumpDir            = DumpDirUtf8.c_str(),
                                      .FilePrefix         = Config.FilePrefix.c_str(),
                                      .DumpTimeoutMs      = Config.DumpTimeoutMs,
                                      .WriteCrashReport   = Config.WriteCrashReport,
                                      .AfterDump          = &onAfterCrashArtifacts,
                                      .WindowsFullMemory  = Config.WindowsFullMemory,
                                      .LinuxMaxStackBytes = Config.LinuxMaxStackBytes,
                                      .MacosMaxStackBytes = Config.MacosMaxStackBytes};


            if (!Backend::install(Opts)) {
                logger().error("Failed to initialize crash backend for directory {}", DumpDirUtf8);
                return false;
            }

            if (Config.InterceptCrtErrors)
                Backend::installCrtHandlers();

            if (!Backend::takeOverUnhandledExceptions()) {
                logger().warn("Failed to install primary VEH/signal crash handlers");
            }

            auto OwnerPtr = CloverNT::Plugin::PluginManager::currentPlugin();
            if (!OwnerPtr || OwnerPtr->name() != name())
                OwnerPtr = CloverNT::Plugin::PluginManager::getPlugin(name());

            const std::string OwnerKey = self().ownerKey();
            Guard.arm(
                    OwnerPtr,
                    OwnerKey,
                    Config.ProtectHandlers,
                    [this](std::string_view) { refreshRuntimeSnapshot(); },
                    logger());

#if defined(_WIN32)
            if (Backend::isSetUnhandledFilterStubbed()) {
                logger().info("Detected host SetUnhandledExceptionFilter stub; routed unhandled "
                              "SEH via UnhandledExceptionFilter hook");
            }
#endif

            BackendActive = true;
            logger().info("CrashHelper active (mode={}) — dumps & reports directory: {}",
                          CloverNT::Host::GetRuntimeModeName(),
                          DumpDirUtf8);
            return true;
        }

        bool unload() {
            Guard.disarm();
            if (BackendActive) {
                Backend::uninstall();
                BackendActive = false;
                logger().info("CrashHelper unloaded and previous handlers restored");
            }
            return true;
        }

    private:
        void captureInitialTimestamp() noexcept {
            const auto        Now  = std::chrono::system_clock::now();
            const auto        Secs = std::chrono::duration_cast<std::chrono::seconds>(Now.time_since_epoch()).count();
            const UtcDateTime Dt   = breakDownUtcSeconds(Secs);
            FixedBufferWriter Writer(StartupTimeUtc, sizeof(StartupTimeUtc));
            formatUtcIso8601(Dt, Writer);
        }

        void refreshRuntimeSnapshot() noexcept {
            try {
                std::lock_guard Lock(SnapshotMutex);
                RuntimeSnapshot Snap{};

                const auto HostEnv = env();
                if (!HostEnv.mode.empty()) {
                    RuntimeSnapshotStore::copyTruncated(Snap.RuntimeMode, sizeof(Snap.RuntimeMode), HostEnv.mode);
                } else {
                    RuntimeSnapshotStore::copyTruncated(
                            Snap.RuntimeMode, sizeof(Snap.RuntimeMode), CloverNT::Host::GetRuntimeModeName());
                }

                if (!HostEnv.qqVersion.empty()) {
                    RuntimeSnapshotStore::copyTruncated(Snap.QQVersion, sizeof(Snap.QQVersion), HostEnv.qqVersion);
                } else if (!HostEnv.buildId.empty()) {
                    RuntimeSnapshotStore::copyTruncated(Snap.QQVersion, sizeof(Snap.QQVersion), HostEnv.buildId);
                }

                if (const std::string_view CloverVer = queryHostSelfVersion(); !CloverVer.empty()) {
                    RuntimeSnapshotStore::copyTruncated(Snap.CloverVersion, sizeof(Snap.CloverVersion), CloverVer);
                }

                if (const auto& Ver = manifest().version) {
                    const std::string VerStr = Ver->toString();
                    RuntimeSnapshotStore::copyTruncated(Snap.PluginVersion, sizeof(Snap.PluginVersion), VerStr);
                }

                RuntimeSnapshotStore::copyTruncated(Snap.StartTimeUtc, sizeof(Snap.StartTimeUtc), StartupTimeUtc);

                FixedBufferWriter PluginsWriter(Snap.LoadedPlugins, sizeof(Snap.LoadedPlugins));
                const auto        Loaded     = CloverNT::Plugin::PluginManager::plugins();
                size_t            Count      = 0;
                bool              SelfListed = false;
                for (const auto& Item: Loaded) {
                    if (!Item || Item->isBuiltin())
                        continue;
                    const bool IsSelf = (Item->name() == name());
                    if (IsSelf)
                        SelfListed = true;
                    if (Count > 0)
                        PluginsWriter.appendNewline();
                    PluginsWriter.appendStr("  - ").appendView(Item->name());
                    if (const auto& ItemVer = Item->manifest().version) {
                        const std::string VerStr = ItemVer->toString();
                        PluginsWriter.appendStr(" v").appendView(VerStr);
                    }
                    ++Count;
                }
                if (!SelfListed && !name().empty()) {
                    if (Count > 0)
                        PluginsWriter.appendNewline();
                    PluginsWriter.appendStr("  - ").appendView(name());
                    if (const auto& Ver = manifest().version) {
                        const std::string VerStr = Ver->toString();
                        PluginsWriter.appendStr(" v").appendView(VerStr);
                    }
                }

                RuntimeSnapshotStore::instance().publish(Snap);
            } catch (...) {}
        }

        CrashConfig   Config;
        TakeoverGuard Guard;
        std::mutex    SnapshotMutex;
        char          StartupTimeUtc[32] = {};
        bool          BackendActive      = false;
    };

} // namespace
} // namespace CrashHelper

CloverNT_REGISTER_PLUGIN(CrashHelper::CrashHelperPlugin)
