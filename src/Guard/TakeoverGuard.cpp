#include "Guard/TakeoverGuard.h"

#include "Guard/CrashBackend.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <string>

#include <CloverNT/API/Events/BuiltInEvents.hpp>
#include <CloverNT/API/Events/EventBus.hpp>
#include <CloverNT/API/Logger.hpp>

#if !defined(_WIN32)
    #include <dlfcn.h>
#endif

namespace CrashHelper {

static std::atomic<bool> GuardHookActive{false};

static bool isCrashReporterModule(const std::string_view BaseName) {
    std::string Lower(BaseName);
    std::ranges::transform(
            Lower, Lower.begin(), [](const unsigned char Ch) { return static_cast<char>(std::tolower(Ch)); });
    return Lower.find("wrapper") != std::string::npos || Lower.find("crash") != std::string::npos ||
           Lower.find("bugly") != std::string::npos || Lower.find("bugreport") != std::string::npos;
}

#if defined(_WIN32)

static CloverNT::Memory::Address resolveKernelSymbol(const char* Name, const void* Fallback) noexcept {
    if (const auto KernelBase = GetModuleHandleW(L"KernelBase.dll")) {
        if (auto Sym = GetProcAddress(KernelBase, Name))
            return reinterpret_cast<CloverNT::Memory::Address>(Sym);
    }
    if (const auto Kernel32 = GetModuleHandleW(L"kernel32.dll")) {
        if (auto Sym = GetProcAddress(Kernel32, Name))
            return reinterpret_cast<CloverNT::Memory::Address>(Sym);
    }
    return reinterpret_cast<CloverNT::Memory::Address>(Fallback);
}

static LONG
detourUnhandledExceptionFilter(const CloverNT::Memory::Hook::OriginalFunction<LONG(EXCEPTION_POINTERS*)>& Original,
                               EXCEPTION_POINTERS*                                                        Pointers) {
    if (!GuardHookActive.load(std::memory_order_acquire))
        return Original(Pointers);

    const auto Action = Backend::handleUnhandledException(Pointers);
    if (Action == EXCEPTION_CONTINUE_SEARCH)
        return Original(Pointers);
    return Action;
}

static VOID detourRaiseFailFastException(
        const CloverNT::Memory::Hook::OriginalFunction<VOID(PEXCEPTION_RECORD, PCONTEXT, DWORD)>& Original,
        PEXCEPTION_RECORD                                                                         Record,
        PCONTEXT                                                                                  Context,
        const DWORD                                                                               Flags) {
    if (!GuardHookActive.load(std::memory_order_acquire) || IsDebuggerPresent()) {
        Original(Record, Context, Flags);
        return;
    }
    Backend::handleFailFastException(Record, Context, Flags);
}

#else

static CloverNT::Memory::Address resolveLibcSymbol(const char* Name, const void* Fallback) noexcept {
    if (void* Sym = dlsym(RTLD_DEFAULT, Name))
        return reinterpret_cast<CloverNT::Memory::Address>(Sym);
    return reinterpret_cast<CloverNT::Memory::Address>(Fallback);
}

static int detourSigaction(
        CloverNT::Memory::Hook::OriginalFunction<int(int, const struct sigaction*, struct sigaction*)>& Original,
        int                                                                                             Signo,
        const struct sigaction*                                                                         NewAct,
        struct sigaction*                                                                               OldAct) {
    if (GuardHookActive.load(std::memory_order_acquire) && Backend::interceptExternalSigaction(Signo, NewAct, OldAct)) {
        return 0;
    }
    in return Original(Signo, NewAct, OldAct);
}

static void (*detourSignal(CloverNT::Memory::Hook::OriginalFunction<void (*(int, void (*)(int)))(int)>& Original,
                           int                                                                          Signo,
                           void (*NewHandler)(int)))(int) {
    void (*Previous)(int) = SIG_DFL;
    if (GuardHookActive.load(std::memory_order_acquire) &&
        Backend::interceptExternalSignal(Signo, NewHandler, &Previous)) {
        return Previous;
    }
    return Original(Signo, NewHandler);
}

#endif

TakeoverGuard::~TakeoverGuard() {
    disarm();
}

void TakeoverGuard::arm(const std::shared_ptr<CloverNT::Plugin::Plugin>& Owner,
                        std::string_view                                 OwnerName,
                        bool                                             InstallApiHooks,
                        ModuleLoadedCallback                             OnModuleLoaded,
                        CloverNT::Logger&                                Log) {
    disarm();
    ModuleCallback = std::move(OnModuleLoaded);

    if (InstallApiHooks) {
        GuardHookActive.store(true, std::memory_order_release);
#if defined(_WIN32)
        const auto UefTarget = resolveKernelSymbol("UnhandledExceptionFilter",
                                                   reinterpret_cast<const void*>(&UnhandledExceptionFilter));
        if (auto Hook = CloverNT::Memory::Hook::Inline::create<UnhandledFilterApiSig>(
                    UefTarget, &detourUnhandledExceptionFilter, {.owner = Owner})) {
            UnhandledFilterHook.emplace(std::move(*Hook));
        } else {
            Log.warn("Failed to hook UnhandledExceptionFilter: {}", Hook.error().message);
        }

        const auto RffTarget =
                resolveKernelSymbol("RaiseFailFastException", reinterpret_cast<const void*>(&RaiseFailFastException));
        if (auto Hook = CloverNT::Memory::Hook::Inline::create<RaiseFailFastApiSig>(
                    RffTarget, &detourRaiseFailFastException, {.owner = Owner})) {
            RaiseFailFastHook.emplace(std::move(*Hook));
        } else {
            Log.warn("Failed to hook RaiseFailFastException: {}", Hook.error().message);
        }
#else
        const auto SigactTarget = resolveLibcSymbol("sigaction", reinterpret_cast<const void*>(&sigaction));
        if (auto Hook = CloverNT::Memory::Hook::Inline::create<SigactionSig>(
                    SigactTarget, &detourSigaction, {.owner = Owner})) {
            SigactionHook.emplace(std::move(*Hook));
        } else {
            Log.warn("Failed to hook sigaction: {}", Hook.error().message);
        }

        const auto SignalTarget = resolveLibcSymbol("signal", reinterpret_cast<const void*>(&signal));
        if (auto Hook = CloverNT::Memory::Hook::Inline::create<SignalApiSig>(
                    SignalTarget, &detourSignal, {.owner = Owner})) {
            SignalHook.emplace(std::move(*Hook));
        } else {
            Log.warn("Failed to hook signal: {}", Hook.error().message);
        }
#endif
    }

    const std::string_view ResolvedOwner =
            !OwnerName.empty() ? OwnerName : Owner ? Owner->name() : std::string_view{};
    auto SubResult = CloverNT::Event::EventBus::on<CloverNT::Event::Events::DllLoad>(
            [this, InstallApiHooks](const CloverNT::Event::DllLoadInfo& Info) {
                if (InstallApiHooks && isCrashReporterModule(Info.baseName))
                    Backend::refreshPriorityHandlers();
                if (ModuleCallback)
                    ModuleCallback(Info.baseName);
            },
            CloverNT::Event::EventPriority::High,
            ResolvedOwner);
    if (SubResult) {
        DllLoadSubscription = std::move(*SubResult);
    } else {
        Log.warn("Failed to subscribe to DllLoad event: {}", SubResult.error().message);
    }
}

void TakeoverGuard::disarm() noexcept {
    GuardHookActive.store(false, std::memory_order_release);

    (void) DllLoadSubscription.unsubscribe();

#if defined(_WIN32)
    if (RaiseFailFastHook) {
        (void) RaiseFailFastHook->remove();
        RaiseFailFastHook.reset();
    }
    if (UnhandledFilterHook) {
        (void) UnhandledFilterHook->remove();
        UnhandledFilterHook.reset();
    }
#else
    if (SignalHook) {
        (void) SignalHook->remove();
        SignalHook.reset();
    }
    if (SigactionHook) {
        (void) SigactionHook->remove();
        SigactionHook.reset();
    }
#endif

    ModuleCallback = nullptr;
}

} // namespace CrashHelper
