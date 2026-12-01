#pragma once
#include <windows.h>
#include <atomic>
#include <memory>
#include <string>

enum class ShutdownAnswer { Pending, Allowed, Declined, TimedOut, Unavailable, Cancelled };
inline constexpr DWORD shutdownAnswerTimeoutMs = 4000;

struct ShutdownQuestion {
    explicit ShutdownQuestion(const wchar_t* text, HWND window, UINT message);
    ~ShutdownQuestion();
    ShutdownQuestion(const ShutdownQuestion&) = delete;
    ShutdownQuestion& operator=(const ShutdownQuestion&) = delete;
    void Finish(ShutdownAnswer value);
    DWORD Remaining() const;

    const std::wstring body;
    const ULONGLONG deadline;
    const HWND notify;
    const UINT notification;
    const HANDLE done;
    std::atomic<ShutdownAnswer> answer{ShutdownAnswer::Pending};
};

std::shared_ptr<ShutdownQuestion> StartShutdownQuestion(const wchar_t* body, HWND notify = nullptr, UINT message = WM_NULL);
bool AskShutdownQuestion(const wchar_t* body);
