#pragma once
#include <windows.h>

inline constexpr wchar_t sleepSettingsPath[] = L"Software\\PowerGuard";
inline constexpr wchar_t autoSuspendValue[] = L"AutoApproveSuspend";
bool ReadAutoSuspend();
bool ConfirmSuspend(const wchar_t* app, const wchar_t* api, bool hibernate);

struct SuspendIdleClock {
    ULONGLONG deadline = 0;
    DWORD lastInput = 0;
    unsigned SecondsLeft(ULONGLONG now, DWORD input) {
        if (!deadline || input != lastInput) {
            lastInput = input;
            deadline = now + 10000;
        }
        return now >= deadline ? 0u : static_cast<unsigned>((deadline - now + 999) / 1000);
    }
    bool Read(unsigned& seconds);
};
