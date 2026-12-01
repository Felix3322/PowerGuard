#include "AccountRights.h"
#include "resource.h"
#include <ntsecapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <cwchar>
#include <string>
#include <vector>

namespace {
constexpr const wchar_t* names[] = {SE_SHUTDOWN_NAME, SE_REMOTE_SHUTDOWN_NAME};
constexpr int states[] = {IDC_LOCAL_STATE, IDC_REMOTE_STATE};
constexpr int grants[] = {IDC_GRANT_LOCAL, IDC_GRANT_REMOTE};
constexpr int removals[] = {IDC_REMOVE_LOCAL, IDC_REMOVE_REMOTE};

struct RightsView {
    const wchar_t* initial;
    std::vector<BYTE> sid;
};

struct Policy {
    LSA_HANDLE handle{};
    DWORD Open(ACCESS_MASK access) {
        LSA_OBJECT_ATTRIBUTES attributes{};
        attributes.Length = sizeof(attributes);
        return LsaNtStatusToWinError(LsaOpenPolicy(nullptr, &attributes, access, &handle));
    }
    ~Policy() { if (handle) LsaClose(handle); }
};

std::wstring SidText(PSID sid) {
    PWSTR value = nullptr;
    if (!ConvertSidToStringSidW(sid, &value)) return {};
    std::wstring result(value);
    LocalFree(value);
    return result;
}

DWORD Resolve(const wchar_t* text, std::vector<BYTE>& sid, std::wstring& account) {
    PSID parsed{};
    DWORD bytes = 0, domainChars = 0;
    SID_NAME_USE kind{};
    if (ConvertStringSidToSidW(text, &parsed)) {
        sid.resize(GetLengthSid(parsed));
        CopySid(static_cast<DWORD>(sid.size()), sid.data(), parsed);
        LocalFree(parsed);
    } else {
        LookupAccountNameW(nullptr, text, nullptr, &bytes, nullptr, &domainChars, &kind);
        if (!bytes) return GetLastError();
        sid.resize(bytes);
        std::vector<wchar_t> domain(domainChars + 1);
        if (!LookupAccountNameW(nullptr, text, sid.data(), &bytes, domain.data(), &domainChars, &kind))
            return GetLastError();
    }
    DWORD chars = 0;
    domainChars = 0;
    LookupAccountSidW(nullptr, sid.data(), nullptr, &chars, nullptr, &domainChars, &kind);
    if (!chars) return GetLastError();
    std::vector<wchar_t> name(chars), domain(domainChars + 1);
    if (!LookupAccountSidW(nullptr, sid.data(), name.data(), &chars, domain.data(), &domainChars, &kind))
        return GetLastError();
    account = domain[0] ? std::wstring(domain.data()) + L"\\" + name.data() : name.data();
    return ERROR_SUCCESS;
}

DWORD ReadDirect(LSA_HANDLE policy, PSID sid, bool (&held)[2]) {
    PLSA_UNICODE_STRING rights = nullptr;
    ULONG count = 0;
    held[0] = held[1] = false;
    DWORD error = LsaNtStatusToWinError(LsaEnumerateAccountRights(policy, sid, &rights, &count));
    if (error == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;
    if (error) return error;
    for (ULONG i = 0; i < count; ++i)
        for (int n = 0; n < 2; ++n)
            if (rights[i].Length == wcslen(names[n]) * sizeof(wchar_t) &&
                !_wcsnicmp(rights[i].Buffer, names[n], rights[i].Length / sizeof(wchar_t))) held[n] = true;
    if (rights) LsaFreeMemory(rights);
    return ERROR_SUCCESS;
}

DWORD SetDirect(LSA_HANDLE policy, PSID sid, int right, bool grant) {
    auto size = static_cast<USHORT>(wcslen(names[right]) * sizeof(wchar_t));
    LSA_UNICODE_STRING name{size, static_cast<USHORT>(size + sizeof(wchar_t)), const_cast<PWSTR>(names[right])};
    return LsaNtStatusToWinError(grant ? LsaAddAccountRights(policy, sid, &name, 1)
        : LsaRemoveAccountRights(policy, sid, FALSE, &name, 1));
}

void Display(HWND window, const bool* held) {
    for (int i = 0; i < 2; ++i) {
        SetDlgItemTextW(window, states[i], held ? (held[i] ? L"已直接授予" : L"无直接授权") : L"待查询");
        EnableWindow(GetDlgItem(window, grants[i]), held && !held[i]);
        EnableWindow(GetDlgItem(window, removals[i]), held && held[i]);
    }
}

void Error(HWND window, DWORD error) {
    wchar_t system[200]{}, status[250]{};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, error, 0, system, ARRAYSIZE(system), nullptr);
    swprintf_s(status, L"操作未确认（%lu）。%s", error, system);
    SetDlgItemTextW(window, IDC_RIGHTS_STATUS, status);
}

void Query(HWND window, RightsView& view) {
    wchar_t input[512]{};
    GetDlgItemTextW(window, IDC_ACCOUNT, input, ARRAYSIZE(input));
    view.sid.clear();
    Display(window, nullptr);
    SetDlgItemTextW(window, IDC_IDENTITY, L"");
    if (!*input) return;
    std::vector<BYTE> sid;
    std::wstring account;
    Policy policy;
    bool held[2]{};
    DWORD error = Resolve(input, sid, account);
    if (!error) error = policy.Open(POLICY_LOOKUP_NAMES);
    if (!error) error = ReadDirect(policy.handle, sid.data(), held);
    if (error) { Error(window, error); return; }
    SetDlgItemTextW(window, IDC_IDENTITY, (account + L"\r\n" + SidText(sid.data())).c_str());
    view.sid.swap(sid);
    Display(window, held);
    SetDlgItemTextW(window, IDC_RIGHTS_STATUS, L"已读取本机 LSA 策略。");
}

void Change(HWND window, RightsView& view, int index, bool grant) {
    if (view.sid.empty()) return;
    Policy policy;
    bool held[2]{};
    DWORD error = policy.Open(POLICY_LOOKUP_NAMES | (grant ? POLICY_CREATE_ACCOUNT : 0));
    if (!error) error = ReadDirect(policy.handle, view.sid.data(), held);
    if (!error && held[index] != grant) error = SetDirect(policy.handle, view.sid.data(), index, grant);
    if (!error) error = ReadDirect(policy.handle, view.sid.data(), held);
    if (error) { Display(window, nullptr); Error(window, error); return; }
    Display(window, held);
    SetDlgItemTextW(window, IDC_RIGHTS_STATUS, held[index] == grant ? L"已读回并确认目标权限。" : L"读回状态与请求不符，请重新查询。");
}

INT_PTR CALLBACK RightsProc(HWND window, UINT message, WPARAM w, LPARAM l) {
    auto* view = reinterpret_cast<RightsView*>(GetWindowLongPtrW(window, DWLP_USER));
    if (message == WM_INITDIALOG) {
        view = reinterpret_cast<RightsView*>(l);
        SetWindowLongPtrW(window, DWLP_USER, l);
        SendDlgItemMessageW(window, IDC_ACCOUNT, EM_SETLIMITTEXT, 510, 0);
        SetDlgItemTextW(window, IDC_ACCOUNT, view->initial);
        Query(window, *view);
        return TRUE;
    }
    if (message == WM_CLOSE) { EndDialog(window, 0); return TRUE; }
    if (!view || message != WM_COMMAND) return FALSE;
    int id = LOWORD(w);
    if (id == IDC_ACCOUNT && HIWORD(w) == EN_CHANGE) {
        view->sid.clear();
        Display(window, nullptr);
        SetDlgItemTextW(window, IDC_IDENTITY, L"");
        SetDlgItemTextW(window, IDC_RIGHTS_STATUS, L"查询账户后可修改权限。");
    } else if (id == IDC_LOOKUP) Query(window, *view);
    else if (id == IDCANCEL) EndDialog(window, 0);
    else if (id == IDC_GRANT_LOCAL || id == IDC_REMOVE_LOCAL) Change(window, *view, 0, id == IDC_GRANT_LOCAL);
    else if (id == IDC_GRANT_REMOTE || id == IDC_REMOVE_REMOTE) Change(window, *view, 1, id == IDC_GRANT_REMOTE);
    else return FALSE;
    return TRUE;
}
}

int RunAccountRightsDialog(HINSTANCE instance, HWND owner, const wchar_t* initialAccount) {
    RightsView view{initialAccount, {}};
    return DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_RIGHTS), owner, RightsProc,
                           reinterpret_cast<LPARAM>(&view)) == -1 ? 1 : 0;
}

void OpenAccountRights(HWND owner) {
    HANDLE token{};
    std::wstring sid;
    TOKEN_ELEVATION elevation{};
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        std::vector<BYTE> user(size);
        if (size && GetTokenInformation(token, TokenUser, user.data(), size, &size))
            sid = SidText(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid);
        GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
        CloseHandle(token);
    }
    if (elevation.TokenIsElevated) {
        RunAccountRightsDialog(GetModuleHandleW(nullptr), owner, sid.c_str());
        return;
    }
    std::vector<wchar_t> exe(32768);
    DWORD length = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!length || length >= exe.size()) { MessageBoxW(owner,L"读取管理器路径失败。",L"账户关机权限",MB_OK); return; }
    std::wstring args = L"--power-rights " + sid;
    SHELLEXECUTEINFOW launch{sizeof(launch)};
    launch.hwnd = owner;
    launch.lpVerb = L"runas";
    launch.lpFile = exe.data();
    launch.lpParameters = args.c_str();
    launch.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&launch) && GetLastError() != ERROR_CANCELLED)
        MessageBoxW(owner, L"无法打开管理员权限设置窗口。", L"账户关机权限", MB_OK | MB_ICONERROR);
}
