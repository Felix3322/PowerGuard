#include "SuspendConsent.h"
#include "resource.h"
#include <cwchar>

bool ReadAutoSuspend() {
    DWORD value = 0, size = sizeof(value);
    LSTATUS result = RegGetValueW(HKEY_CURRENT_USER, sleepSettingsPath, autoSuspendValue,
                                   RRF_RT_REG_DWORD, nullptr, &value, &size);
    return result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND || (!result && value == 1);
}

bool SuspendIdleClock::Read(unsigned& seconds) {
    LASTINPUTINFO input{sizeof(input), 0};
    ULONGLONG awake = 0;
    if (!GetLastInputInfo(&input) || !QueryUnbiasedInterruptTime(&awake)) {
        deadline = 0;
        return false;
    }
    seconds = SecondsLeft(awake / 10000, input.dwTime);
    return true;
}

namespace {
struct SleepDialog {
    const wchar_t* app;
    const wchar_t* api;
    bool hibernate;
    SuspendIdleClock idle{};
    int displayed = -3;
};

void Tick(HWND window, SleepDialog& state) {
    unsigned remaining = 0;
    int display = -1;
    if (!ReadAutoSuspend()) state.idle.deadline = 0;
    else if (!state.idle.Read(remaining)) display = -2;
    else {
        if (!remaining) { EndDialog(window, IDYES); return; }
        display = static_cast<int>(remaining);
    }
    if (display == state.displayed) return;
    state.displayed = display;
    wchar_t label[96]{};
    if (display == -1) wcscpy_s(label, L"自动允许已关闭，等待手动选择。");
    else if (display == -2) wcscpy_s(label, L"无法读取空闲时间，请手动选择。");
    else swprintf_s(label, L"再空闲 %u 秒将自动允许。键鼠输入会重新计时。", remaining);
    SetDlgItemTextW(window, IDC_CONSENT_CLOCK, label);
}

INT_PTR CALLBACK SleepProc(HWND window, UINT msg, WPARAM w, LPARAM l) {
    auto* state = reinterpret_cast<SleepDialog*>(GetWindowLongPtrW(window, DWLP_USER));
    if (msg == WM_INITDIALOG) {
        state = reinterpret_cast<SleepDialog*>(l);
        SetWindowLongPtrW(window, DWLP_USER, l);
        wchar_t body[520]{};
        swprintf_s(body, L"%s 正在通过 %s 请求%s。允许此次操作吗？",
                   state->app, state->api, state->hibernate ? L"休眠" : L"睡眠");
        SetDlgItemTextW(window, IDC_CONSENT_TEXT, body);
        if (SetTimer(window, 1, 150, nullptr)) Tick(window, *state);
        else SetDlgItemTextW(window, IDC_CONSENT_CLOCK, L"无法启动倒计时，请手动选择。");
        return TRUE;
    }
    if (msg == WM_TIMER && w == 1 && state) { Tick(window, *state); return TRUE; }
    if (msg == WM_COMMAND && (LOWORD(w) == IDYES || LOWORD(w) == IDCANCEL)) {
        EndDialog(window, LOWORD(w)); return TRUE;
    }
    if (msg == WM_CLOSE || msg == WM_QUERYENDSESSION || (msg == WM_ENDSESSION && w) ||
        (msg == WM_POWERBROADCAST && (w == PBT_APMSUSPEND || w == PBT_APMRESUMEAUTOMATIC || w == PBT_APMRESUMESUSPEND))) {
        EndDialog(window, IDCANCEL);
        if (msg == WM_QUERYENDSESSION) SetWindowLongPtrW(window, DWLP_MSGRESULT, TRUE);
        return TRUE;
    }
    return FALSE;
}
}

bool ConfirmSuspend(const wchar_t* app, const wchar_t* api, bool hibernate) {
    HMODULE module{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&ConfirmSuspend), &module)) return false;
    SleepDialog state{app, api, hibernate};
    return DialogBoxParamW(module, MAKEINTRESOURCEW(IDD_SUSPEND_CONSENT), nullptr, SleepProc,
                           reinterpret_cast<LPARAM>(&state)) == IDYES;
}
