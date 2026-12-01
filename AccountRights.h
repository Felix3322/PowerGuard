#pragma once
#include <windows.h>
void OpenAccountRights(HWND owner);
int RunAccountRightsDialog(HINSTANCE instance, HWND owner, const wchar_t* initialAccount);
