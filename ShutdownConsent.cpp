#include "ShutdownConsent.h"
#include "resource.h"
#include <cwchar>
#include <thread>
#include <exception>

ShutdownQuestion::ShutdownQuestion(const wchar_t* text, HWND window, UINT message)
    : body(text), deadline(GetTickCount64() + shutdownAnswerTimeoutMs), notify(window), notification(message),
      done(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
ShutdownQuestion::~ShutdownQuestion() { if (done) CloseHandle(done); }

DWORD ShutdownQuestion::Remaining() const {
    const auto now = GetTickCount64();
    return now < deadline ? static_cast<DWORD>(deadline - now) : 0;
}

void ShutdownQuestion::Finish(ShutdownAnswer value) {
    if (value == ShutdownAnswer::Allowed && !Remaining()) value = ShutdownAnswer::TimedOut;
    auto expected = ShutdownAnswer::Pending;
    if (!answer.compare_exchange_strong(expected, value)) return;
    if (done) SetEvent(done);
    if (notify) PostMessageW(notify, notification, 0, 0);
}

namespace {
void ShowOnActiveDesktop(ShutdownQuestion& q) {
    // USER32 routes service notifications to the active desktop. Windows may
    // restrict this mode for the caller or desktop. A failed or late response
    // keeps the request blocked.
    using MessageBoxTimeout = int (WINAPI*)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
    const auto function = reinterpret_cast<MessageBoxTimeout>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "MessageBoxTimeoutW"));
    const DWORD timeout = q.Remaining();
    if (!function || !timeout) return;
    const int reply = function(nullptr, q.body.c_str(), L"PowerGuard · 关机确认",
        MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SERVICE_NOTIFICATION,
        0, timeout);
    if (reply == IDYES) q.Finish(ShutdownAnswer::Allowed);
    else if (reply == IDNO) q.Finish(ShutdownAnswer::Declined);
}

enum class DesktopState { Active, Inactive, Unknown };
DesktopState InputState(HDESK desktop) {
    BOOL input = FALSE;
    DWORD bytes = 0;
    if (!GetUserObjectInformationW(desktop, UOI_IO, &input, sizeof(input), &bytes))
        return DesktopState::Unknown;
    return input ? DesktopState::Active : DesktopState::Inactive;
}
struct DialogState {
    ShutdownQuestion& question;
    HDESK desktop;
    bool moved = false;
    DWORD seconds = 0;
};

bool StillVisible(HWND window, DialogState& state) {
    auto& q = state.question;
    const DesktopState input = InputState(state.desktop);
    if (q.answer.load() == ShutdownAnswer::Pending) {
        if (!q.Remaining()) q.Finish(ShutdownAnswer::TimedOut);
        else if (input == DesktopState::Active) return true;
        else if (input == DesktopState::Inactive) state.moved = true;
        else q.Finish(ShutdownAnswer::Unavailable);
    }
    EndDialog(window, IDCANCEL);
    return false;
}

INT_PTR CALLBACK ConsentProc(HWND window, UINT message, WPARAM w, LPARAM l) {
    auto* state = reinterpret_cast<DialogState*>(GetWindowLongPtrW(window, DWLP_USER));
    if (message == WM_INITDIALOG) {
        state = reinterpret_cast<DialogState*>(l);
        SetWindowLongPtrW(window, DWLP_USER, l);
        if (!StillVisible(window, *state)) return TRUE;
        SetDlgItemTextW(window, IDC_CONSENT_TEXT, state->question.body.c_str());
        SetForegroundWindow(window);
        if (!SetTimer(window, 1, 80, nullptr)) {
            state->question.Finish(ShutdownAnswer::Unavailable);
            EndDialog(window, IDCANCEL);
        } else SendMessageW(window, WM_TIMER, 1, 0);
        return TRUE;
    }
    if (!state) return FALSE;
    if (message == WM_TIMER && w == 1) {
        if (!StillVisible(window, *state)) return TRUE;
        DWORD seconds = (state->question.Remaining() + 999) / 1000;
        if (seconds != state->seconds) {
            state->seconds = seconds;
            wchar_t label[64]{};
            swprintf_s(label, L"剩余 %lu 秒，未确认将阻止。", seconds);
            SetDlgItemTextW(window, IDC_CONSENT_CLOCK, label);
        }
        return TRUE;
    }
    if (message == WM_COMMAND && HIWORD(w) == BN_CLICKED && LOWORD(w) == IDYES) {
        if (StillVisible(window, *state)) {
            state->question.Finish(ShutdownAnswer::Allowed);
            EndDialog(window, IDYES);
        }
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(w) == IDCANCEL)) {
        state->question.Finish(ShutdownAnswer::Declined);
        EndDialog(window, IDCANCEL);
        return TRUE;
    }
    // The manager's main window owns the session vote. This transient dialog
    // may itself be enumerated by USER32 and must not cast a second veto.
    if (message == WM_QUERYENDSESSION) {
        SetWindowLongPtrW(window, DWLP_MSGRESULT, TRUE);
        return TRUE;
    }
    if (message == WM_ENDSESSION && w) {
        state->question.Finish(ShutdownAnswer::Cancelled);
        EndDialog(window, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

void ShowQuestion(std::shared_ptr<ShutdownQuestion> q) {
    HMODULE module{};
    HDESK original = GetThreadDesktop(GetCurrentThreadId());
    if (!original || !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                          reinterpret_cast<LPCWSTR>(&ConsentProc), &module)) {
        q->Finish(ShutdownAnswer::Unavailable); return;
    }
    // Bind only this new UI thread. The process keeps its existing credentials.
    for (int attempt = 0; attempt < 2 && q->Remaining() && q->answer.load() == ShutdownAnswer::Pending; ++attempt) {
        HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU |
                                                 DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS);
        if (!input) break;
        bool retry = false;
        if (SetThreadDesktop(input)) {
            DialogState state{*q, input};
            DialogBoxParamW(module, MAKEINTRESOURCEW(IDD_SHUTDOWN_CONSENT), nullptr, ConsentProc, reinterpret_cast<LPARAM>(&state));
            retry = SetThreadDesktop(original) && state.moved;
        }
        CloseDesktop(input);
        if (!retry) break;
    }
    if (q->Remaining() && q->answer.load() == ShutdownAnswer::Pending)
        ShowOnActiveDesktop(*q);
    q->Finish(q->Remaining() ? ShutdownAnswer::Unavailable : ShutdownAnswer::TimedOut);
}
}

std::shared_ptr<ShutdownQuestion> StartShutdownQuestion(const wchar_t* body, HWND notify, UINT message) {
    std::shared_ptr<ShutdownQuestion> q;
    try {
        q = std::make_shared<ShutdownQuestion>(body, notify, message);
        if (q->done) std::thread(ShowQuestion, q).detach();
        else q->Finish(ShutdownAnswer::Unavailable);
    } catch (const std::exception&) {
        if (q) q->Finish(ShutdownAnswer::Unavailable);
    }
    return q;
}

bool AskShutdownQuestion(const wchar_t* body) {
    auto q = StartShutdownQuestion(body);
    if (!q || !q->done) return false;
    DWORD waited = WaitForSingleObject(q->done, q->Remaining());
    if (waited != WAIT_OBJECT_0)
        q->Finish(waited == WAIT_TIMEOUT ? ShutdownAnswer::TimedOut : ShutdownAnswer::Unavailable);
    return q->answer.load() == ShutdownAnswer::Allowed;
}
