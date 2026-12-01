#pragma once
#include <windows.h>

// Bit numbers in enabledMask follow this order. An alias gets its own bit.
enum PowerGuardShutdownEntry {
    PgExitWindowsEx, PgInitiateShutdownA, PgInitiateShutdownW,
    PgInitiateSystemShutdownA, PgInitiateSystemShutdownW,
    PgInitiateSystemShutdownExA, PgInitiateSystemShutdownExW, PgWtsShutdownSystem,
    PgNtShutdownSystem, PgZwShutdownSystem, PgNtInitiatePowerAction, PgZwInitiatePowerAction,
    PgNtSetSystemPowerState, PgZwSetSystemPowerState, PgWinStationShutdownSystem,
    PgSetSuspendState, PgSetSystemPowerState, PgRtlAdjustPrivilege, PgShutdownEntryCount
};

typedef struct PowerGuardHookReport {
    DWORD size;                 // Set to sizeof(PowerGuardHookReport) before calling.
    DWORD enabledMask;
    DWORD distinctEnabled;
} PowerGuardHookReport;

#ifdef __cplusplus
extern "C" {
#endif
// Call during application startup, outside DllMain. Hooks stay installed for this process's lifetime.
// Returns ERROR_SUCCESS, ERROR_PARTIAL_COPY, or a Win32 error if initialization is unavailable.
DWORD WINAPI PowerGuardInstallShutdownHooks(PowerGuardHookReport* report);
// Successful RtlAdjustPrivilege calls for the two shutdown rights in this process.
void WINAPI PowerGuardGetPowerPrivilegeCounts(DWORD* local, DWORD* remote);
#ifdef __cplusplus
}
#endif
