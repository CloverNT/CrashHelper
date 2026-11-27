#pragma once

#include "Common/CrashTypes.h"

#if defined(_WIN32)
struct _EXCEPTION_POINTERS;
struct _EXCEPTION_RECORD;
struct _CONTEXT;
#else
    #include <signal.h>
#endif

namespace CrashHelper::Backend {

[[nodiscard]] bool install(const BackendOptions& Opts) noexcept;
void               uninstall() noexcept;
void               installCrtHandlers() noexcept;
[[nodiscard]] bool takeOverUnhandledExceptions() noexcept;
void               refreshPriorityHandlers() noexcept;
[[nodiscard]] bool installAltStackForCurrentThread() noexcept;
[[noreturn]] void  fatalError(uint32_t Reason, const char* Message = nullptr) noexcept;

#if defined(_WIN32)
using TopLevelFilterFn = long(__stdcall*)(_EXCEPTION_POINTERS*);

long               handleUnhandledException(_EXCEPTION_POINTERS* Pointers) noexcept;
[[noreturn]] void  handleFailFastException(_EXCEPTION_RECORD* Record, _CONTEXT* Context, uint32_t Flags) noexcept;
[[nodiscard]] bool isSetUnhandledFilterStubbed() noexcept;
#else
using FirstChanceSignalFn = bool (*)(int, siginfo_t*, void*);

void               setFirstChanceSignalHandler(FirstChanceSignalFn Handler) noexcept;
[[nodiscard]] bool isManagedCrashSignal(int Signo) noexcept;
[[nodiscard]] void (*getSignalHandlerAddress() noexcept)(int, siginfo_t*, void*);

bool interceptExternalSigaction(int Signo, const struct sigaction* NewAct, struct sigaction* PreviousOut) noexcept;
bool interceptExternalSignal(int Signo, void (*NewHandler)(int), void (**PreviousOut)(int)) noexcept;
#endif

} // namespace CrashHelper::Backend
