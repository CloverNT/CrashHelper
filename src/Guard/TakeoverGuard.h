#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string_view>

#include <CloverNT/API/Events/Subscription.hpp>
#include <CloverNT/API/Memory/Hook.hpp>
#include <CloverNT/API/Plugin/Plugin.hpp>

#if defined(_WIN32)
    #include <windows.h>
#else
    #include <signal.h>
#endif

namespace CloverNT {
class Logger;
} // namespace CloverNT

namespace CrashHelper {

class TakeoverGuard {
public:
    using ModuleLoadedCallback = std::function<void(std::string_view BaseName)>;

    TakeoverGuard() = default;
    ~TakeoverGuard();

    TakeoverGuard(const TakeoverGuard&)            = delete;
    TakeoverGuard& operator=(const TakeoverGuard&) = delete;

    void arm(const std::shared_ptr<CloverNT::Plugin::Plugin>& Owner,
             std::string_view                                 OwnerName,
             bool                                             InstallApiHooks,
             ModuleLoadedCallback                             OnModuleLoaded,
             CloverNT::Logger&                                Log);

    void disarm() noexcept;

private:
#if defined(_WIN32)
    using UnhandledFilterApiSig = LONG(EXCEPTION_POINTERS*);
    using RaiseFailFastApiSig   = VOID(PEXCEPTION_RECORD, PCONTEXT, DWORD);

    std::optional<CloverNT::Memory::Hook::InlineHandle<UnhandledFilterApiSig>> UnhandledFilterHook;
    std::optional<CloverNT::Memory::Hook::InlineHandle<RaiseFailFastApiSig>>   RaiseFailFastHook;
#else
    using SigactionSig = int(int, const struct sigaction*, struct sigaction*);
    using SignalFnPtr  = void (*)(int);
    using SignalApiSig = SignalFnPtr(int, SignalFnPtr);

    std::optional<CloverNT::Memory::Hook::InlineHandle<SigactionSig>> SigactionHook;
    std::optional<CloverNT::Memory::Hook::InlineHandle<SignalApiSig>> SignalHook;
#endif

    CloverNT::Event::ScopedSubscription DllLoadSubscription;
    ModuleLoadedCallback                ModuleCallback;
};

} // namespace CrashHelper
