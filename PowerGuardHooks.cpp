#include "PowerGuardHooks.h"
#include "SuspendConsent.h"
#include "ShutdownConsent.h"
#include <powrprof.h>
#include <wtsapi32.h>
#include <intrin.h>
#include <cwchar>
#include <type_traits>
#include "MinHook.h"

namespace {
enum class Action { Shutdown, Restart, Sleep, Hibernate };
enum class Family { Exit, Initiate, System, Extended, Wts, NativeShutdown, NativeInitiate, NativeSet, Suspend, LegacySuspend };
constexpr LONG statusCancelled = static_cast<LONG>(0xC0000120u);
constexpr DWORD allEntries = (1u << PgShutdownEntryCount) - 1;
static_assert(PgShutdownEntryCount < 32);
void* originals[PgShutdownEntryCount]{};
HMODULE providers[PgShutdownEntryCount]{};
INIT_ONCE installOnce = INIT_ONCE_STATIC_INIT;
PowerGuardHookReport installed{sizeof(PowerGuardHookReport), 0, 0};
DWORD installStatus = ERROR_NOT_READY;
LUID localPowerId{}, remotePowerId{};
volatile LONG localAdjustments{}, remoteAdjustments{};

template<int I, class Function>
Function Original() { return reinterpret_cast<Function>(originals[I]); }

struct Request {
    Action action;
    Family family;
    const wchar_t* api;
    wchar_t target[268]{};
    HANDLE wtsServer{};
    UINT exitFlags{};
};

bool SetTarget(Request& request, const wchar_t* name) {
    if (!name || !*name) return true;
    size_t length = wcsnlen_s(name, ARRAYSIZE(request.target));
    if (length >= ARRAYSIZE(request.target)) return false;
    for (size_t i = 0; i < length; ++i) {
        if (name[i] < L' ' || (name[i] >= 0x202A && name[i] <= 0x202E) ||
            (name[i] >= 0x2066 && name[i] <= 0x2069)) return false;
    }
    return wcscpy_s(request.target, name) == 0;
}

bool SetTarget(Request& request, const char* name) {
    if (!name || !*name) return true;
    wchar_t target[ARRAYSIZE(request.target)]{};
    if (!MultiByteToWideChar(CP_ACP, 0, name, -1, target, ARRAYSIZE(target))) return false;
    return SetTarget(request, target);
}

bool Confirm(const Request& request) {
    USEROBJECTFLAGS flags{};
    DWORD length = 0, session = 0;
    if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, &flags, sizeof(flags), &length) ||
        !(flags.dwFlags & WSF_VISIBLE) || !ProcessIdToSessionId(GetCurrentProcessId(), &session) || session == 0)
        return false;
    wchar_t image[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, image, ARRAYSIZE(image))) return false;
    image[ARRAYSIZE(image)-1] = 0;
    const wchar_t* file = wcsrchr(image, L'\\');
    const wchar_t* app = file ? file + 1 : image;
    if (request.action == Action::Sleep || request.action == Action::Hibernate)
        return ConfirmSuspend(app, request.api, request.action == Action::Hibernate);
    const wchar_t* target = request.target[0] ? request.target :
        (request.wtsServer ? L"调用方指定的会话主机" : L"本机");
    wchar_t body[900]{};
    const wchar_t* operation = request.action == Action::Restart ? L"重启" : L"关机";
    if (request.exitFlags & EWX_RESTARTAPPS) operation = L"重启并恢复已注册应用";
    else if ((request.exitFlags & (EWX_SHUTDOWN | EWX_HYBRID_SHUTDOWN)) == (EWX_SHUTDOWN | EWX_HYBRID_SHUTDOWN)) operation = L"混合关机";
    else if (request.exitFlags & EWX_POWEROFF) operation = L"关机并断电";
    const wchar_t* force = (request.exitFlags & EWX_FORCE) ? L"（强制结束应用）" :
                           (request.exitFlags & EWX_FORCEIFHUNG) ? L"（强制结束无响应应用）" : L"";
    swprintf_s(body, L"%s 正在通过 %s 请求%s%s。\r\n目标：%s\r\n是否允许 Windows 开始处理？",
               app, request.api, operation, force, target);
    return AskShutdownQuestion(body);
}

thread_local const Request* forwarding = nullptr;
SRWLOCK decisionLock = SRWLOCK_INIT;

bool IsProviderForward(const Request& next, const void* caller) {
    if (!forwarding || forwarding->action != next.action || forwarding->wtsServer != next.wtsServer ||
        _wcsicmp(forwarding->target, next.target) != 0) return false;
    if (forwarding->family == next.family && wcscmp(forwarding->api, next.api) == 0) return false;
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(caller), &module)) return false;
    // Allow an approved system provider to forward its call, never an application callback.
    for (auto provider : providers) if (provider == module) return true;
    return false;
}

struct ForwardScope {
    const Request* previous;
    explicit ForwardScope(const Request& current) : previous(forwarding) { forwarding = &current; }
    ~ForwardScope() { forwarding = previous; }
};

template<class Result, class Call>
Result Gate(const Request& request, const void* caller, DWORD savedError, Result denied, Call call) {
    constexpr bool usesLastError = std::is_same_v<Result, BOOL> || std::is_same_v<Result, BOOLEAN>;
    if (!IsProviderForward(request, caller)) {
        if (!TryAcquireSRWLockExclusive(&decisionLock)) {
            SetLastError(usesLastError ? ERROR_CANCELLED : savedError);
            return denied;
        }
        const bool allowed = Confirm(request);
        ReleaseSRWLockExclusive(&decisionLock);
        if (!allowed) {
            SetLastError(usesLastError ? ERROR_CANCELLED : savedError);
            return denied;
        }
    }
    ForwardScope scope(request);
    SetLastError(savedError);
    return call();
}

constexpr bool IsExitPower(UINT flags) {
    return (flags & (EWX_SHUTDOWN | EWX_POWEROFF | EWX_REBOOT | EWX_RESTARTAPPS)) != 0;
}
constexpr bool IsNativePower(POWER_ACTION action) {
    return action == PowerActionShutdown || action == PowerActionShutdownOff || action == PowerActionShutdownReset ||
           action == PowerActionSleep || action == PowerActionHibernate;
}
constexpr Action NativeAction(POWER_ACTION action) {
    switch (action) {
    case PowerActionSleep: return Action::Sleep;
    case PowerActionHibernate: return Action::Hibernate;
    case PowerActionShutdownReset: return Action::Restart;
    default: return Action::Shutdown;
    }
}
static_assert(!IsExitPower(EWX_LOGOFF) && !IsExitPower(EWX_LOGOFF | EWX_FORCE));
static_assert(!IsNativePower(PowerActionDisplayOff) && !IsNativePower(PowerActionWarmEject));

BOOL WINAPI HookExit(UINT flags, DWORD reason) {
    auto call = [=] { return Original<PgExitWindowsEx, decltype(&ExitWindowsEx)>()(flags, reason); };
    if (!IsExitPower(flags)) return call();
    Request r{(flags & (EWX_REBOOT | EWX_RESTARTAPPS)) ? Action::Restart : Action::Shutdown, Family::Exit, L"ExitWindowsEx"};
    r.exitFlags = flags;
    return Gate(r, _ReturnAddress(), GetLastError(), FALSE, call);
}

template<int I, class C>
DWORD WINAPI HookInitiate(C* host, C* message, DWORD timeout, DWORD flags, DWORD reason) {
    using Fn = DWORD (WINAPI*)(C*, C*, DWORD, DWORD, DWORD);
    const DWORD saved = GetLastError();
    Request r{(flags & (SHUTDOWN_RESTART | SHUTDOWN_RESTARTAPPS | SHUTDOWN_SOFT_REBOOT | SHUTDOWN_RESTART_BOOTOPTIONS))
        ? Action::Restart : Action::Shutdown, Family::Initiate, I == PgInitiateShutdownA ? L"InitiateShutdownA" : L"InitiateShutdownW"};
    if (!SetTarget(r, host)) { SetLastError(saved); return ERROR_CANCELLED; }
    return Gate(r, _ReturnAddress(), saved, DWORD(ERROR_CANCELLED), [=] {
        return Original<I, Fn>()(host, message, timeout, flags, reason);
    });
}

template<int I, class C>
BOOL WINAPI HookSystem(C* host, C* message, DWORD timeout, BOOL force, BOOL reboot) {
    using Fn = BOOL (WINAPI*)(C*, C*, DWORD, BOOL, BOOL);
    const DWORD saved = GetLastError();
    Request r{reboot ? Action::Restart : Action::Shutdown, Family::System,
              I == PgInitiateSystemShutdownA ? L"InitiateSystemShutdownA" : L"InitiateSystemShutdownW"};
    if (!SetTarget(r, host)) { SetLastError(ERROR_CANCELLED); return FALSE; }
    return Gate(r, _ReturnAddress(), saved, FALSE, [=] {
        return Original<I, Fn>()(host, message, timeout, force, reboot);
    });
}

template<int I, class C>
BOOL WINAPI HookExtended(C* host, C* message, DWORD timeout, BOOL force, BOOL reboot, DWORD reason) {
    using Fn = BOOL (WINAPI*)(C*, C*, DWORD, BOOL, BOOL, DWORD);
    const DWORD saved = GetLastError();
    Request r{reboot ? Action::Restart : Action::Shutdown, Family::Extended,
              I == PgInitiateSystemShutdownExA ? L"InitiateSystemShutdownExA" : L"InitiateSystemShutdownExW"};
    if (!SetTarget(r, host)) { SetLastError(ERROR_CANCELLED); return FALSE; }
    return Gate(r, _ReturnAddress(), saved, FALSE, [=] {
        return Original<I, Fn>()(host, message, timeout, force, reboot, reason);
    });
}

BOOL WINAPI HookWts(HANDLE server, DWORD flags) {
    auto call = [=] { return Original<PgWtsShutdownSystem, decltype(&WTSShutdownSystem)>()(server, flags); };
    if (!(flags & (WTS_WSD_SHUTDOWN | WTS_WSD_POWEROFF | WTS_WSD_REBOOT | WTS_WSD_FASTREBOOT))) return call();
    Request r{(flags & (WTS_WSD_REBOOT | WTS_WSD_FASTREBOOT)) ? Action::Restart : Action::Shutdown, Family::Wts, L"WTSShutdownSystem"};
    r.wtsServer = server;
    return Gate(r, _ReturnAddress(), GetLastError(), FALSE, call);
}

BOOLEAN NTAPI HookWinStation(HANDLE server, ULONG flags) {
    using Fn = BOOLEAN (NTAPI*)(HANDLE, ULONG);
    auto call = [=] { return Original<PgWinStationShutdownSystem, Fn>()(server, flags); };
    if (!(flags & (WTS_WSD_SHUTDOWN | WTS_WSD_POWEROFF | WTS_WSD_REBOOT))) return call();
    Request r{(flags & WTS_WSD_REBOOT) ? Action::Restart : Action::Shutdown, Family::Wts, L"WinStationShutdownSystem"};
    r.wtsServer = server;
    return Gate(r, _ReturnAddress(), GetLastError(), BOOLEAN(FALSE), call);
}

template<int I>
LONG NTAPI HookNtShutdown(ULONG action) {
    using Fn = LONG (NTAPI*)(ULONG);
    // SHUTDOWN_ACTION: 1 is reboot, 3 is reboot for recovery.
    Request r{action == 1 || action == 3 ? Action::Restart : Action::Shutdown, Family::NativeShutdown, L"Nt/ZwShutdownSystem"};
    return Gate(r, _ReturnAddress(), GetLastError(), statusCancelled, [=] { return Original<I, Fn>()(action); });
}

template<int I>
LONG NTAPI HookNtInitiate(POWER_ACTION action, SYSTEM_POWER_STATE state, ULONG flags, BOOLEAN asynchronous) {
    using Fn = LONG (NTAPI*)(POWER_ACTION, SYSTEM_POWER_STATE, ULONG, BOOLEAN);
    auto call = [=] { return Original<I, Fn>()(action, state, flags, asynchronous); };
    if (!IsNativePower(action)) return call();
    Request r{NativeAction(action), Family::NativeInitiate, L"Nt/ZwInitiatePowerAction"};
    return Gate(r, _ReturnAddress(), GetLastError(), statusCancelled, call);
}

template<int I>
LONG NTAPI HookNtSet(POWER_ACTION action, SYSTEM_POWER_STATE state, ULONG flags) {
    using Fn = LONG (NTAPI*)(POWER_ACTION, SYSTEM_POWER_STATE, ULONG);
    auto call = [=] { return Original<I, Fn>()(action, state, flags); };
    if (!IsNativePower(action)) return call();
    Request r{NativeAction(action), Family::NativeSet, L"Nt/ZwSetSystemPowerState"};
    return Gate(r, _ReturnAddress(), GetLastError(), statusCancelled, call);
}

BOOLEAN WINAPI HookSuspend(BOOLEAN hibernate, BOOLEAN force, BOOLEAN disableWake) {
    Request r{hibernate ? Action::Hibernate : Action::Sleep, Family::Suspend, L"SetSuspendState"};
    return Gate(r, _ReturnAddress(), GetLastError(), BOOLEAN(FALSE), [=] {
        return Original<PgSetSuspendState, decltype(&SetSuspendState)>()(hibernate, force, disableWake);
    });
}

BOOL WINAPI HookLegacySuspend(BOOL suspend, BOOL force) {
    Request r{suspend ? Action::Sleep : Action::Hibernate, Family::LegacySuspend, L"SetSystemPowerState"};
    return Gate(r, _ReturnAddress(), GetLastError(), FALSE, [=] {
        return Original<PgSetSystemPowerState, decltype(&SetSystemPowerState)>()(suspend, force);
    });
}

LONG NTAPI ObserveAdjustment(ULONG id, BOOLEAN enable, BOOLEAN threadToken, PBOOLEAN previous) {
    using Fn = LONG (NTAPI*)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
    const LONG status = Original<PgRtlAdjustPrivilege, Fn>()(id, enable, threadToken, previous);
    if (status >= 0) {
        if (localPowerId.LowPart && id == localPowerId.LowPart) InterlockedIncrement(&localAdjustments);
        else if (remotePowerId.LowPart && id == remotePowerId.LowPart) InterlockedIncrement(&remoteAdjustments);
    }
    return status;
}

struct Entry {
    int module;
    const char* name;
    void* replacement;
    int aliasOf;
};
static_assert(std::is_same_v<decltype(&HookExit), decltype(&ExitWindowsEx)>);
static_assert(std::is_same_v<decltype(&HookSuspend), decltype(&SetSuspendState)>);
static_assert(std::is_same_v<decltype(&HookLegacySuspend), decltype(&SetSystemPowerState)>);
static_assert(std::is_same_v<decltype(&HookWts), decltype(&WTSShutdownSystem)>);
static_assert(std::is_same_v<decltype(&HookInitiate<PgInitiateShutdownA,char>), decltype(&InitiateShutdownA)>);
static_assert(std::is_same_v<decltype(&HookInitiate<PgInitiateShutdownW,wchar_t>), decltype(&InitiateShutdownW)>);
static_assert(std::is_same_v<decltype(&HookSystem<PgInitiateSystemShutdownA,char>), decltype(&InitiateSystemShutdownA)>);
static_assert(std::is_same_v<decltype(&HookSystem<PgInitiateSystemShutdownW,wchar_t>), decltype(&InitiateSystemShutdownW)>);
static_assert(std::is_same_v<decltype(&HookExtended<PgInitiateSystemShutdownExA,char>), decltype(&InitiateSystemShutdownExA)>);
static_assert(std::is_same_v<decltype(&HookExtended<PgInitiateSystemShutdownExW,wchar_t>), decltype(&InitiateSystemShutdownExW)>);
const Entry entries[] = {
    {0,"ExitWindowsEx",reinterpret_cast<void*>(&HookExit),-1},
    {1,"InitiateShutdownA",reinterpret_cast<void*>(&HookInitiate<PgInitiateShutdownA,char>),-1},
    {1,"InitiateShutdownW",reinterpret_cast<void*>(&HookInitiate<PgInitiateShutdownW,wchar_t>),-1},
    {1,"InitiateSystemShutdownA",reinterpret_cast<void*>(&HookSystem<PgInitiateSystemShutdownA,char>),-1},
    {1,"InitiateSystemShutdownW",reinterpret_cast<void*>(&HookSystem<PgInitiateSystemShutdownW,wchar_t>),-1},
    {1,"InitiateSystemShutdownExA",reinterpret_cast<void*>(&HookExtended<PgInitiateSystemShutdownExA,char>),-1},
    {1,"InitiateSystemShutdownExW",reinterpret_cast<void*>(&HookExtended<PgInitiateSystemShutdownExW,wchar_t>),-1},
    {2,"WTSShutdownSystem",reinterpret_cast<void*>(&HookWts),-1},
    {3,"NtShutdownSystem",reinterpret_cast<void*>(&HookNtShutdown<PgNtShutdownSystem>),-1},
    {3,"ZwShutdownSystem",reinterpret_cast<void*>(&HookNtShutdown<PgZwShutdownSystem>),PgNtShutdownSystem},
    {3,"NtInitiatePowerAction",reinterpret_cast<void*>(&HookNtInitiate<PgNtInitiatePowerAction>),-1},
    {3,"ZwInitiatePowerAction",reinterpret_cast<void*>(&HookNtInitiate<PgZwInitiatePowerAction>),PgNtInitiatePowerAction},
    {3,"NtSetSystemPowerState",reinterpret_cast<void*>(&HookNtSet<PgNtSetSystemPowerState>),-1},
    {3,"ZwSetSystemPowerState",reinterpret_cast<void*>(&HookNtSet<PgZwSetSystemPowerState>),PgNtSetSystemPowerState},
    {4,"WinStationShutdownSystem",reinterpret_cast<void*>(&HookWinStation),-1},
    {5,"SetSuspendState",reinterpret_cast<void*>(&HookSuspend),-1},
    {6,"SetSystemPowerState",reinterpret_cast<void*>(&HookLegacySuspend),-1},
    {3,"RtlAdjustPrivilege",reinterpret_cast<void*>(&ObserveAdjustment),-1}
};
static_assert(ARRAYSIZE(entries) == PgShutdownEntryCount);

BOOL CALLBACK Install(PINIT_ONCE, void*, void**) {
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(&PowerGuardInstallShutdownHooks), &self)) {
        installStatus = GetLastError();
        return TRUE;
    }
    MH_STATUS initialized = MH_Initialize();
    if (initialized != MH_OK && initialized != MH_ERROR_ALREADY_INITIALIZED) {
        installStatus = ERROR_DLL_INIT_FAILED;
        return TRUE;
    }
    HMODULE modules[] = {LoadLibraryExW(L"user32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32),
                         LoadLibraryExW(L"advapi32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32),
                         LoadLibraryExW(L"wtsapi32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32),
                         GetModuleHandleW(L"ntdll.dll"),
                         LoadLibraryExW(L"winsta.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32),
                         LoadLibraryExW(L"powrprof.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32),
                         GetModuleHandleW(L"kernel32.dll")};
    LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &localPowerId);
    LookupPrivilegeValueW(nullptr, SE_REMOTE_SHUTDOWN_NAME, &remotePowerId);
    void* targets[PgShutdownEntryCount]{};
    for (unsigned i = 0; i < PgShutdownEntryCount; ++i) {
        const Entry& e = entries[i];
        if (!modules[e.module]) continue;
        targets[i] = reinterpret_cast<void*>(GetProcAddress(modules[e.module], e.name));
        if (targets[i]) GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                           reinterpret_cast<LPCWSTR>(targets[i]), &providers[i]);
    }
    for (unsigned i = 0; i < PgShutdownEntryCount; ++i) {
        const Entry& e = entries[i];
        if (!targets[i]) continue;
        if (e.aliasOf >= 0 && targets[i] == targets[e.aliasOf]) {
            if (installed.enabledMask & (1u << e.aliasOf)) installed.enabledMask |= 1u << i;
            continue;
        }
        if (MH_CreateHook(targets[i], e.replacement, &originals[i]) != MH_OK) continue;
        if (MH_EnableHook(targets[i]) != MH_OK) {
            MH_RemoveHook(targets[i]);
            continue;
        }
        installed.enabledMask |= 1u << i;
        ++installed.distinctEnabled;
    }
    installStatus = installed.enabledMask == allEntries ? ERROR_SUCCESS : ERROR_PARTIAL_COPY;
    return TRUE;
}
} // namespace

extern "C" DWORD WINAPI PowerGuardInstallShutdownHooks(PowerGuardHookReport* report) {
    if (!report || report->size != sizeof(*report)) return ERROR_INVALID_PARAMETER;
    if (!InitOnceExecuteOnce(&installOnce, Install, nullptr, nullptr)) return GetLastError();
    *report = installed;
    return installStatus;
}

extern "C" void WINAPI PowerGuardGetPowerPrivilegeCounts(DWORD* local, DWORD* remote) {
    if (local) *local = static_cast<DWORD>(InterlockedCompareExchange(&localAdjustments, 0, 0));
    if (remote) *remote = static_cast<DWORD>(InterlockedCompareExchange(&remoteAdjustments, 0, 0));
}
