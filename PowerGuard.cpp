#include <windows.h>
#include <powrprof.h>
#include <memory>
#include <cwchar>
#include <system_error>
#include <thread>
#include "resource.h"
#include "PowerGuardHooks.h"
#include "AccountRights.h"
#include "SuspendConsent.h"
#include "ShutdownConsent.h"

namespace {
constexpr wchar_t title[] = L"关机确认 · 电源管理器";
constexpr wchar_t reason[] = L"PowerGuard：关机尚未确认，工作可能尚未保存。选择“取消”可返回桌面。";
constexpr UINT_PTR clockTimer = 1;
constexpr UINT_PTR testTimer = 2;
constexpr UINT powerFinished = WM_APP + 1;
constexpr UINT watchStatus = WM_APP + 2;
constexpr UINT countdownAborted = WM_APP + 3;
constexpr UINT testFinished = WM_APP + 4;

enum class Prompt { Idle, Request, Sleep, Hibernate, Poweroff, Restart };
enum class Vote { Waiting, Block, Allow };

struct Guard {
    PowerGuardHookReport hooks{sizeof(PowerGuardHookReport), 0, 0};
    HWND window = nullptr;
    HFONT headingFont = nullptr;
    Prompt prompt = Prompt::Idle;
    Vote vote = Vote::Block;
    unsigned displayedSeconds = 0;
    SuspendIdleClock sleepClock{};
    bool autoSuspend = true;
    bool powerInFlight = false;
    bool clockRunning = false;
    bool reasonRegistered = false;
    bool earlyNotification = false;
    bool ending = false;
    HANDLE stopWatch = nullptr;
    std::thread watch;
    std::shared_ptr<ShutdownQuestion> testQuestion;
};

bool IsSuspend(Prompt prompt) {
    return prompt == Prompt::Sleep || prompt == Prompt::Hibernate;
}

void ShowError(HWND window, const wchar_t* action, DWORD code) {
    wchar_t reasonText[256]{};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0,
                   reasonText, ARRAYSIZE(reasonText), nullptr);
    wchar_t status[384]{};
    swprintf_s(status, L"%s（%lu）%s", action, code, reasonText);
    SetDlgItemTextW(window, IDC_STATUS, status);
}

// Each worker enables the privilege only on its own impersonation token.
DWORD AcquirePowerPrivilege() {
    if (!ImpersonateSelf(SecurityImpersonation)) return GetLastError();
    HANDLE token = nullptr;
    TOKEN_PRIVILEGES requested{};
    requested.PrivilegeCount = 1;
    requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, TRUE, &token) &&
        LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &requested.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &requested, 0, nullptr, nullptr);
    const DWORD error = GetLastError(); // AdjustTokenPrivileges sets ERROR_SUCCESS or ERROR_NOT_ALL_ASSIGNED.
    if (token) CloseHandle(token);
    if (error != ERROR_SUCCESS) RevertToSelf();
    return error;
}

DWORD SubmitPower(Prompt action) {
    DWORD error = AcquirePowerPrivilege();
    if (error) return error;
    BOOL ok = IsSuspend(action) ? SetSuspendState(action == Prompt::Hibernate, FALSE, FALSE)
        : InitiateSystemShutdownExW(nullptr, nullptr, 0, FALSE, action == Prompt::Restart,
                                    SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_FLAG_PLANNED);
    if (!ok) {
        error = GetLastError();
        if (!error) error = ERROR_GEN_FAILURE;
    }
    RevertToSelf();
    return error;
}

void WatchCountdowns(HWND window, HANDLE stop) {
    DWORD error = AcquirePowerPrivilege();
    PostMessageW(window, watchStatus, error, 0);
    if (error) return;
    DWORD previousError = ERROR_SUCCESS;
    for (;;) {
        error = ERROR_SUCCESS;
        if (AbortSystemShutdownW(nullptr)) {
            PostMessageW(window, countdownAborted, 0, 0);
        } else {
            error = GetLastError();
            if (error == ERROR_NO_SHUTDOWN_IN_PROGRESS || error == ERROR_SHUTDOWN_IN_PROGRESS)
                error = ERROR_SUCCESS;
        }
        if (error != previousError) {
            PostMessageW(window, watchStatus, error, 0);
            previousError = error;
        }
        if (WaitForSingleObject(stop, error ? 5000 : 500) != WAIT_TIMEOUT) break;
    }
    RevertToSelf();
}

void ShowControl(HWND window, int id, bool visible) {
    ShowWindow(GetDlgItem(window, id), visible ? SW_SHOW : SW_HIDE);
}

void SetActions(Guard& guard) {
    HWND window = guard.window;
    const bool asking = guard.prompt != Prompt::Idle;
    ShowControl(window, IDC_TEST_CONFIRM, !asking);
    EnableWindow(GetDlgItem(window, IDC_TEST_CONFIRM), !guard.testQuestion && !guard.powerInFlight);
    ShowControl(window, IDC_RIGHTS, !asking);
    ShowControl(window, IDC_EXIT_GUARD, !asking);
    ShowControl(window, IDC_AUTO_SUSPEND, !asking || IsSuspend(guard.prompt));
    ShowControl(window, IDC_SLEEP, !asking);
    ShowControl(window, IDC_HIBERNATE, !asking);
    ShowControl(window, IDC_POWEROFF, !asking);
    ShowControl(window, IDC_RESTART, !asking);
    EnableWindow(GetDlgItem(window, IDC_POWEROFF), !guard.powerInFlight);
    EnableWindow(GetDlgItem(window, IDC_RESTART), !guard.powerInFlight);
    EnableWindow(GetDlgItem(window, IDC_SLEEP), !guard.powerInFlight);
    EnableWindow(GetDlgItem(window, IDC_HIBERNATE), !guard.powerInFlight);
    ShowControl(window, IDC_DENY, asking);
    ShowControl(window, IDC_ALLOW, asking);
    const int defaultId = asking ? IDC_DENY : IDC_TEST_CONFIRM;
    SendMessageW(window, DM_SETDEFID, defaultId, 0);
    SendMessageW(window, WM_NEXTDLGCTL, reinterpret_cast<WPARAM>(GetDlgItem(window, defaultId)), TRUE);
}

void IdleView(Guard& guard, const wchar_t* status) {
    KillTimer(guard.window, clockTimer);
    guard.clockRunning = false;
    guard.prompt = Prompt::Idle;
    guard.vote = Vote::Block;
    SetDlgItemTextW(guard.window, IDC_HEADLINE, L"电源管理器");
    SetDlgItemTextW(guard.window, IDC_BODY,
        L"本进程内的关机调用会先询问。其他进程须自行安装 Hook，才能在提交请求前询问。");
    SetDlgItemTextW(guard.window, IDC_STATUS, status);
    SetActions(guard);
}

void CancelTest(Guard& guard) {
    if (guard.testQuestion) {
        KillTimer(guard.window, testTimer);
        guard.testQuestion->Finish(ShutdownAnswer::Cancelled);
        guard.testQuestion.reset();
    }
}

void SubmitOnWorker(Guard& guard, Prompt action) {
    CancelTest(guard);
    guard.powerInFlight = true;
    IdleView(guard, !IsSuspend(action) ? L"正在处理关机 API 请求。" : L"正在提交电源请求。");
    const bool fallback = !IsSuspend(action) && !(guard.hooks.enabledMask & (1u << PgInitiateSystemShutdownExW));
    try {
        std::thread([window = guard.window, action, fallback] {
            const wchar_t* question = action == Prompt::Restart ? L"允许向 Windows 提交本机重启请求吗？"
                                                                : L"允许向 Windows 提交本机关机请求吗？";
            const DWORD error = fallback && !AskShutdownQuestion(question) ? ERROR_CANCELLED : SubmitPower(action);
            PostMessageW(window, powerFinished, error, static_cast<LPARAM>(action));
        }).detach();
    } catch (const std::system_error&) {
        guard.powerInFlight = false;
        IdleView(guard, L"无法启动电源请求。请重试。");
    }
}

void Decide(Guard& guard, bool allow) {
    if (guard.prompt == Prompt::Idle || guard.vote != Vote::Waiting) return;
    if (guard.prompt == Prompt::Request) {
        if (!allow) guard.vote = Vote::Block;
        return;
    }
    if (IsSuspend(guard.prompt)) {
        const auto action = guard.prompt;
        if (!allow || guard.ending || guard.powerInFlight) {
            IdleView(guard, L"已取消本次电源请求。");
            return;
        }
        SubmitOnWorker(guard, action);
        return;
    }
}

void UpdateClock(Guard& guard) {
    if (!guard.clockRunning || guard.prompt == Prompt::Idle || guard.vote != Vote::Waiting) return;
    unsigned seconds = 0;
    if (!IsSuspend(guard.prompt) || !guard.autoSuspend) return;
    if (!guard.sleepClock.Read(seconds)) {
        KillTimer(guard.window, clockTimer);
        guard.clockRunning = false;
        SetDlgItemTextW(guard.window, IDC_STATUS, L"无法读取会话空闲时间，本次请手动选择。");
        return;
    }
    if (!seconds) {
        Decide(guard, true);
        return;
    }
    if (seconds == guard.displayedSeconds) return;
    guard.displayedSeconds = seconds;
    wchar_t label[80]{};
    swprintf_s(label, L"再空闲 %u 秒将自动允许。键鼠操作会重新计时。", seconds);
    SetDlgItemTextW(guard.window, IDC_STATUS, label);
}

void StartClock(Guard& guard) {
    KillTimer(guard.window, clockTimer);
    guard.clockRunning = false;
    guard.displayedSeconds = 0;
    guard.sleepClock = {};
    if (!guard.autoSuspend) {
        SetDlgItemTextW(guard.window, IDC_STATUS, L"自动允许已关闭，等待手动选择。");
        return;
    }
    if (!SetTimer(guard.window, clockTimer, 125, nullptr)) {
        SetDlgItemTextW(guard.window, IDC_STATUS, L"无法启动倒计时，本次请手动选择。");
        return;
    }
    guard.clockRunning = true;
    UpdateClock(guard);
}

void BeginSuspendPrompt(Guard& guard, Prompt kind) {
    CancelTest(guard);
    guard.prompt = kind;
    guard.vote = Vote::Waiting;
    SetDlgItemTextW(guard.window, IDC_HEADLINE, kind == Prompt::Hibernate ? L"允许电脑进入休眠吗？" : L"允许电脑进入睡眠吗？");
    SetDlgItemTextW(guard.window, IDC_BODY, L"允许后将提交给 Windows。按 Esc 或关闭确认窗口可取消本次请求。");
    if (IsIconic(guard.window)) ShowWindow(guard.window, SW_RESTORE);
    SetActions(guard);
    if (!SetForegroundWindow(guard.window)) {
        FLASHWINFO flash{sizeof(flash), guard.window, FLASHW_TRAY, 2, 0};
        FlashWindowEx(&flash);
    }
    StartClock(guard);
}

void DispatchForDialog(HWND window, MSG& message) {
    if (!IsDialogMessageW(window, &message)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
}

bool OnShutdownQuery(Guard& guard, LPARAM options) {
    const DWORD flags = static_cast<DWORD>(options);
    if (flags & (ENDSESSION_LOGOFF | ENDSESSION_CLOSEAPP)) return true;
    CancelTest(guard);
    if (!guard.reasonRegistered) guard.reasonRegistered = ShutdownBlockReasonCreate(guard.window, reason) != FALSE;
    if (IsSuspend(guard.prompt)) Decide(guard, false);
    if (guard.ending) return false;
    if (guard.prompt == Prompt::Request) {
        guard.vote = Vote::Block;
        return false;
    }
    if (flags & ENDSESSION_CRITICAL) {
        Decide(guard, false);
        return false;
    }
    IdleView(guard, L"Windows 已开始结束会话，等待本次确认。");
    guard.prompt = Prompt::Request;
    guard.vote = Vote::Waiting;
    auto question = StartShutdownQuestion(L"Windows 已开始结束会话。工作可能尚未保存。\r\n是否允许继续关机或重启？");
    while (question && question->done && guard.vote == Vote::Waiting && question->Remaining()) {
        const DWORD ready = MsgWaitForMultipleObjectsEx(1, &question->done, question->Remaining(), QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (ready == WAIT_OBJECT_0) {
            if (question->answer.load() == ShutdownAnswer::Allowed) guard.vote = Vote::Allow;
            break;
        }
        if (ready != WAIT_OBJECT_0 + 1) break;
        MSG message{};
        if (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            if (message.message == WM_QUIT) {
                PostQuitMessage(static_cast<int>(message.wParam));
                break;
            }
            DispatchForDialog(guard.window, message);
        }
    }
    if (question) question->Finish(ShutdownAnswer::Cancelled);
    const bool allowed = guard.vote == Vote::Allow && !guard.ending;
    if (!guard.ending) {
        const wchar_t* status = allowed ? L"已允许本次会话结束请求，等待 Windows 处理。"
                                        : L"已在会话结束阶段返回阻止，其他应用可能已收到退出通知。";
        if (!question || question->answer.load() == ShutdownAnswer::Unavailable)
            status = L"无法在输入桌面显示窗口，已否决会话结束请求。";
        IdleView(guard, status);
    }
    return allowed;
}

INT_PTR CALLBACK GuardDialog(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* guard = reinterpret_cast<Guard*>(GetWindowLongPtrW(window, DWLP_USER));
    if (message == WM_INITDIALOG) {
        guard = reinterpret_cast<Guard*>(lParam);
        SetWindowLongPtrW(window, DWLP_USER, reinterpret_cast<LONG_PTR>(guard));
        guard->window = window;
        LOGFONTW font{};
        const auto base = reinterpret_cast<HFONT>(SendMessageW(window, WM_GETFONT, 0, 0));
        if (GetObjectW(base, sizeof(font), &font)) {
            font.lfWeight = FW_BOLD;
            guard->headingFont = CreateFontIndirectW(&font);
            if (guard->headingFont) SendDlgItemMessageW(window, IDC_HEADLINE, WM_SETFONT,
                reinterpret_cast<WPARAM>(guard->headingFont), TRUE);
        }
        guard->reasonRegistered = ShutdownBlockReasonCreate(window, reason) != FALSE;
        guard->autoSuspend = ReadAutoSuspend();
        CheckDlgButton(window, IDC_AUTO_SUSPEND, guard->autoSuspend ? BST_CHECKED : BST_UNCHECKED);
        const wchar_t* status = L"正在等待当前会话的关机或重启请求。";
        if (!guard->earlyNotification) status = L"正在使用系统默认的关机通知顺序。";
        if (!guard->reasonRegistered) status = L"系统未登记阻止原因。收到普通请求时仍会询问。";
        IdleView(*guard, status);
        guard->stopWatch = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        SetDlgItemTextW(window, IDC_LAYERS, L"正在启动关机倒计时监视。");
        if (guard->stopWatch) {
            try { guard->watch = std::thread(WatchCountdowns, window, guard->stopWatch); }
            catch (const std::system_error&) { PostMessageW(window, watchStatus, ERROR_NO_SYSTEM_RESOURCES, 0); }
        } else PostMessageW(window, watchStatus, GetLastError(), 0);
        return FALSE; // SetActions already selected the initial keyboard focus.
    }
    if (!guard) return FALSE;
    switch (message) {
    case WM_QUERYENDSESSION: {
        const bool allow = OnShutdownQuery(*guard, lParam);
        SetWindowLongPtrW(window, DWLP_MSGRESULT, allow ? TRUE : FALSE);
        return TRUE;
    }
    case WM_ENDSESSION:
        if (wParam) {
            guard->ending = true;
            Decide(*guard, false);
            PostQuitMessage(0);
        } else {
            if (guard->prompt == Prompt::Request) guard->vote = Vote::Block;
            if (guard->prompt == Prompt::Idle && !(static_cast<DWORD>(lParam) & (ENDSESSION_LOGOFF | ENDSESSION_CLOSEAPP)))
                SetDlgItemTextW(window, IDC_STATUS, L"Windows 已取消本次请求。关机保护继续生效。");
        }
        SetWindowLongPtrW(window, DWLP_MSGRESULT, 0);
        return TRUE;
    case WM_POWERBROADCAST:
        if (IsSuspend(guard->prompt) && (wParam == PBT_APMSUSPEND ||
            wParam == PBT_APMRESUMEAUTOMATIC || wParam == PBT_APMRESUMESUSPEND))
            Decide(*guard, false);
        SetWindowLongPtrW(window, DWLP_MSGRESULT, TRUE);
        return TRUE;
    case powerFinished:
        guard->powerInFlight = false;
        EnableWindow(GetDlgItem(window, IDC_TEST_CONFIRM), !guard->testQuestion);
        EnableWindow(GetDlgItem(window, IDC_SLEEP), TRUE);
        EnableWindow(GetDlgItem(window, IDC_HIBERNATE), TRUE);
        EnableWindow(GetDlgItem(window, IDC_POWEROFF), TRUE);
        EnableWindow(GetDlgItem(window, IDC_RESTART), TRUE);
        if (guard->prompt == Prompt::Idle && !guard->ending) {
            if (wParam == ERROR_NOT_ALL_ASSIGNED || wParam == ERROR_PRIVILEGE_NOT_HELD)
                SetDlgItemTextW(window, IDC_STATUS, L"本进程没有电源权限。退出后用获授权的管理员身份启动管理器。");
            else if (wParam == ERROR_CANCELLED) SetDlgItemTextW(window, IDC_STATUS, L"电源 API 请求已取消。");
            else if (wParam) ShowError(window, L"提交电源操作失败", static_cast<DWORD>(wParam));
            else SetDlgItemTextW(window, IDC_STATUS, L"Windows 已接收本次电源请求。");
        }
        return TRUE;
    case watchStatus: {
        wchar_t status[200]{}, watch[80]{};
        if (wParam) swprintf_s(watch, L"倒计时撤销未开启（错误 %lu）。", static_cast<DWORD>(wParam));
        else wcscpy_s(watch, L"正在监视可撤销的关机倒计时。");
        unsigned covered = 0;
        for (DWORD mask = guard->hooks.enabledMask; mask; mask &= mask - 1) ++covered;
        swprintf_s(status, L"本进程电源与权限 API：%u/%u 个导出名，%lu 个独立 Hook。\r\n%s",
                   covered, unsigned(PgShutdownEntryCount), guard->hooks.distinctEnabled, watch);
        SetDlgItemTextW(window, IDC_LAYERS, status);
        return TRUE;
    }
    case countdownAborted:
        if (guard->prompt != Prompt::Request && !guard->ending) {
            IdleView(*guard, L"已撤销 Windows 关机倒计时。保持开机，或手动选择关机／重启。");
            ShowWindow(window, SW_RESTORE);
            SetForegroundWindow(window);
        }
        return TRUE;
    case WM_TIMER:
        if (wParam == testTimer) {
            KillTimer(window, testTimer);
            if (guard->testQuestion) guard->testQuestion->Finish(ShutdownAnswer::TimedOut);
            return TRUE;
        }
        if (wParam != clockTimer) return FALSE;
        UpdateClock(*guard);
        return TRUE;
    case testFinished: {
        if (!guard->testQuestion) return TRUE;
        auto result = guard->testQuestion->answer.load();
        if (result == ShutdownAnswer::Pending) return TRUE;
        KillTimer(window, testTimer);
        guard->testQuestion.reset();
        EnableWindow(GetDlgItem(window, IDC_TEST_CONFIRM), !guard->powerInFlight);
        if (guard->prompt != Prompt::Idle || guard->ending) return TRUE;
        const wchar_t* status = L"窗口测试：已阻止。";
        if (result == ShutdownAnswer::Allowed) status = L"窗口测试：已选择允许。未提交电源请求。";
        else if (result == ShutdownAnswer::TimedOut) status = L"窗口测试：4 秒超时，默认阻止。";
        else if (result == ShutdownAnswer::Unavailable) status = L"窗口测试：无法在当前输入桌面显示，默认阻止。";
        SetDlgItemTextW(window, IDC_STATUS, status);
        return TRUE;
    }
    case WM_COMMAND:
        if (HIWORD(wParam) != BN_CLICKED) return FALSE;
        switch (LOWORD(wParam)) {
        case IDC_RIGHTS:
            if (guard->prompt == Prompt::Idle && !guard->ending) OpenAccountRights(window);
            return TRUE;
        case IDC_POWEROFF:
        case IDC_RESTART:
            if (guard->prompt == Prompt::Idle && !guard->powerInFlight && !guard->ending) {
                const auto action = LOWORD(wParam) == IDC_RESTART ? Prompt::Restart : Prompt::Poweroff;
                SubmitOnWorker(*guard, action);
            }
            return TRUE;
        case IDC_AUTO_SUSPEND: {
            if (guard->prompt != Prompt::Idle && !IsSuspend(guard->prompt)) return TRUE;
            guard->autoSuspend = IsDlgButtonChecked(window, IDC_AUTO_SUSPEND) == BST_CHECKED;
            const DWORD value = guard->autoSuspend ? 1 : 0;
            const LSTATUS saved = RegSetKeyValueW(HKEY_CURRENT_USER, sleepSettingsPath, autoSuspendValue,
                                                  REG_DWORD, &value, sizeof(value));
            if (saved != ERROR_SUCCESS) {
                guard->autoSuspend = ReadAutoSuspend();
                CheckDlgButton(window, IDC_AUTO_SUSPEND, guard->autoSuspend ? BST_CHECKED : BST_UNCHECKED);
            }
            if (IsSuspend(guard->prompt)) StartClock(*guard);
            if (saved != ERROR_SUCCESS)
                ShowError(window, L"保存失败，已重新读取开关", saved);
            else if (guard->prompt == Prompt::Idle)
                SetDlgItemTextW(window, IDC_STATUS, value ? L"已开启睡眠和休眠的空闲自动允许。"
                                                          : L"睡眠和休眠将等待手动选择。");
            return TRUE;
        }
        case IDC_SLEEP:
        case IDC_HIBERNATE: {
            if (guard->prompt != Prompt::Idle || guard->powerInFlight || guard->ending) return TRUE;
            const bool hibernate = LOWORD(wParam) == IDC_HIBERNATE;
            SYSTEM_POWER_CAPABILITIES caps{};
            if (GetPwrCapabilities(&caps)) {
                const bool supported = hibernate ? caps.SystemS4 && caps.HiberFilePresent && caps.HiberFileType != HIBERFILE_TYPE_REDUCED
                                                 : caps.SystemS1 || caps.SystemS2 || caps.SystemS3 || caps.AoAc;
                if (!supported) {
                    SetDlgItemTextW(window, IDC_STATUS, hibernate ? L"当前系统未提供完整休眠。"
                                                                 : L"当前系统未提供睡眠或现代待机。");
                    return TRUE;
                }
            }
            const auto action = hibernate ? Prompt::Hibernate : Prompt::Sleep;
            if (guard->hooks.enabledMask & (1u << PgSetSuspendState)) SubmitOnWorker(*guard, action);
            else BeginSuspendPrompt(*guard, action);
            return TRUE;
        }
        case IDC_TEST_CONFIRM:
            if (guard->prompt == Prompt::Idle && !guard->ending && !guard->powerInFlight && !guard->testQuestion) {
                guard->testQuestion = StartShutdownQuestion(L"测试确认窗口\r\n请选择允许或阻止。两个按钮均不会关机。",
                                                           window, testFinished);
                if (guard->testQuestion) {
                    EnableWindow(GetDlgItem(window, IDC_TEST_CONFIRM), FALSE);
                    if (!SetTimer(window, testTimer, shutdownAnswerTimeoutMs, nullptr))
                        guard->testQuestion->Finish(ShutdownAnswer::Unavailable);
                }
                else SetDlgItemTextW(window, IDC_STATUS, L"无法创建测试确认窗口。");
            }
            return TRUE;
        case IDC_ALLOW:
        case IDC_DENY:
            Decide(*guard, LOWORD(wParam) == IDC_ALLOW);
            return TRUE;
        case IDCANCEL:
            Decide(*guard, false);
            return TRUE;
        case IDC_EXIT_GUARD:
            if (guard->prompt == Prompt::Idle) DestroyWindow(window);
            return TRUE;
        }
        break;
    case WM_CLOSE:
        if (guard->prompt == Prompt::Idle) DestroyWindow(window);
        else Decide(*guard, false);
        return TRUE;
    case WM_DESTROY:
        CancelTest(*guard);
        guard->ending = true;
        guard->vote = Vote::Block;
        if (guard->stopWatch) SetEvent(guard->stopWatch);
        KillTimer(window, clockTimer);
        if (guard->reasonRegistered) ShutdownBlockReasonDestroy(window);
        PostQuitMessage(0);
        return TRUE;
    }
    return FALSE;
}
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR args, int show) {
    constexpr wchar_t rightsArg[] = L"--power-rights";
    constexpr size_t argSize = ARRAYSIZE(rightsArg) - 1;
    if (!wcsncmp(args, rightsArg, argSize) && (args[argSize] == L' ' || !args[argSize])) {
        const wchar_t* account = args + argSize;
        while (*account == L' ') ++account;
        return RunAccountRightsDialog(instance, nullptr, account);
    }
    HANDLE singleton = CreateMutexW(nullptr, FALSE, L"Local\\PowerGuard.Desktop.{6ED54856-ED93-48D7-B4DE-0D2B3AE15E2F}");
    if (!singleton) {
        MessageBoxW(nullptr, L"无法创建会话实例，关机保护未启动。", title, MB_OK | MB_ICONERROR);
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        if (HWND existing = FindWindowW(L"#32770", title)) {
            ShowWindowAsync(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        CloseHandle(singleton);
        return 0;
    }
    Guard guard;
    PowerGuardInstallShutdownHooks(&guard.hooks);
    guard.earlyNotification = SetProcessShutdownParameters(0x3FF, 0) != FALSE;
    HWND window = CreateDialogParamW(instance, MAKEINTRESOURCEW(IDD_GUARD), nullptr,
                                     GuardDialog, reinterpret_cast<LPARAM>(&guard));
    int result = 1;
    if (window) {
        ShowWindow(window, show == SW_HIDE ? SW_SHOWNORMAL : show);
        MSG message{};
        BOOL next;
        while ((next = GetMessageW(&message, nullptr, 0, 0)) > 0) DispatchForDialog(window, message);
        result = next == -1 ? 1 : static_cast<int>(message.wParam);
        if (IsWindow(window)) DestroyWindow(window);
    } else {
        MessageBoxW(nullptr, L"无法创建确认窗口，关机保护未启动。", title, MB_OK | MB_ICONERROR);
    }
    if (guard.stopWatch) SetEvent(guard.stopWatch);
    if (guard.watch.joinable()) guard.watch.join();
    if (guard.stopWatch) CloseHandle(guard.stopWatch);
    if (guard.headingFont) DeleteObject(guard.headingFont);
    CloseHandle(singleton);
    return result;
}
