# PowerGuard · Windows 10/11 x64

PowerGuard.exe 启动时在自身进程内安装关机 API Hook，窗口显示当前成功挂接的导出名和独立地址数。关机接口收到请求后先询问，只有明确点“是”才以原参数继续调用。拒绝、超时、会话无法弹窗时会在调用方返回取消。独立 EXE 已内置组件，可直接运行。

## 设置用户关机权限

打开“账户关机权限…”。输入本地或域账户名、组名或 SID，点击“查询”。核对解析出的账户及 SID 后，可对“本机关机”和“远程关机”分别授予或撤销。窗口通过 Windows 本地安全策略（LSA）修改当前机器上的一项直接授权，随即读回核对。普通用户打开设置时会出现 UAC；默认查询对象仍是启动管理器的账户。

本机关机权为 `SeShutdownPrivilege`，从远程系统关闭此计算机的权限为 `SeRemoteShutdownPrivilege`。界面中的“无直接授权”仍可能伴随组授权；撤销用户本人的直接授权不会删除组权利。更改后需重新登录，已有进程继续使用原令牌。域策略也可能覆盖本机分配。[微软本机关机权说明](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/shut-down-the-system)

管理员也可以在 64 位 PowerShell 中执行以下命令，将示例账户替换为实际目标。每条修改命令只操作一个账户的一项权利。

```powershell
.\PowerGuardPolicy.ps1 -Mode Show   -Account "$env:COMPUTERNAME\WorkUser"
.\PowerGuardPolicy.ps1 -Mode Grant  -Account "$env:COMPUTERNAME\WorkUser" -Right Local
.\PowerGuardPolicy.ps1 -Mode Revoke -Account "$env:COMPUTERNAME\WorkUser" -Right Remote
```

## 挂接范围

| 入口 | 处理方式 |
| --- | --- |
| ExitWindowsEx | 确认关机、断电、重启、重启并恢复已注册应用，以及带 EWX_SHUTDOWN 的混合关机。提示显示 FORCE／FORCEIFHUNG 修饰标志。单纯注销（含强制注销）透传。 |
| InitiateShutdownA/W、InitiateSystemShutdownA/W、InitiateSystemShutdownExA/W | 六个发起电源操作的入口。确认框显示请求类型、调用程序及指定的计算机。 |
| WTSShutdownSystem、WinStationShutdownSystem | 检查会话主机电源操作标志，单纯注销透传。 |
| NtShutdownSystem、ZwShutdownSystem | 检查原生关机操作，区分重启和关机。 |
| SetSuspendState（powrprof.dll）、SetSystemPowerState（kernel32.dll） | 睡眠与休眠使用十秒空闲确认。前者首参为真表示休眠，后者首参为真表示睡眠。其余参数原样传递。 |
| NtInitiatePowerAction、ZwInitiatePowerAction、NtSetSystemPowerState、ZwSetSystemPowerState | 关机、重启、断电默认阻止；睡眠与休眠使用空闲确认。关显示器和其他操作透传。 |
| RtlAdjustPrivilege（ntdll.dll） | 原样转发，仅分别统计本机关机权和远程关机权成功调整的次数。它不发起关机，故不会触发确认。使用 PowerGuardGetPowerPrivilegeCounts 可读取本进程计数。 |

Nt/Zw 同地址别名只安装一次。每次启动都从当前系统库解析导出。组件只影响主动安装它的进程，包括安装后通过 GetProcAddress 调用相同地址的代码。其他进程和内核发起的请求超出这组进程内 Hook 的范围。公开接口语义见微软文档。[系统关机函数](https://learn.microsoft.com/en-us/windows/win32/shutdown/system-shutdown-functions) · [远程桌面关机标志](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsshutdownsystem) · [电源操作类型](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-power_action)

### 在其他 x64 应用内启用

把 PowerGuardHooks.dll 随应用放在其安装目录，编译时包含 PowerGuardHooks.h 并链接 PowerGuardHooks.lib。在应用启动且尚未发起电源请求时调用以下函数，调用点需在 DllMain 之外。

```cpp
#include "PowerGuardHooks.h"

PowerGuardHookReport report{sizeof(PowerGuardHookReport), 0, 0};
DWORD result = PowerGuardInstallShutdownHooks(&report);
```

ERROR_SUCCESS 表示全部导出已覆盖。ERROR_PARTIAL_COPY 表示覆盖不全，enabledMask 的位序由头文件枚举定义，distinctEnabled 给出独立地址数。安装可重复调用，组件驻留至进程结束。确认重叠时默认拒绝新的并发询问。BOOL／BOOLEAN 入口以失败及 ERROR_CANCELLED 返回，InitiateShutdown 直接返回 ERROR_CANCELLED，Native 接口返回 STATUS_CANCELLED。

### 系统通知

对于已安装 Hook 的调用进程，PowerGuard 在调用原始关机 API 前显示确认窗。标题为“PowerGuard · 关机确认”，正文显示调用程序、API 和请求操作。超时或拒绝时，Hook 向调用者返回取消。

对于 Windows 已经发出的普通会话结束查询，确认窗正文会显示“Windows 已开始结束会话”。专用 UI 线程将窗口建在当前有权访问的输入桌面上，并置顶显示。如果输入桌面在询问中切换，程序会在原有四秒期限内尝试一次重新绑定。确认窗口无法显示或未获明确允许时，程序否决该请求；Windows 的“应用正在阻止关机”页面可以显示 PowerGuard 登记的警告，用户使用系统的“取消”或“仍要关机”按钮。强制关机和最终“正在关机”画面没有受支持的第三方确认控件插槽。[Windows 关机界面](https://learn.microsoft.com/en-us/windows/win32/shutdown/shutdown-changes-for-windows-vista)

当线程无法绑定输入桌面时，程序还会尝试通过 USER32 的活动桌面服务通知显示确认框。该路径使用未公开的 MessageBoxTimeoutW 导出和 MB_SERVICE_NOTIFICATION，能否显示取决于系统版本、会话及调用令牌。超过四秒或显示失败均返回阻止。安全桌面、锁屏、UAC 和真实关机画面的显示与交互需要在目标虚拟机内逐项验证。

有相应权限时，管理器还会撤销仍有宽限期的关机倒计时。零宽限期请求无法用该接口撤销。开始菜单或桌面 Alt+F4 发起关机时，如果实际调用进程没有安装 Hook，单独运行 PowerGuard 不会在入口暂停它。收到会话查询时，其他进程可能已收到退出通知。维护关闭与某些“重启已注册应用”的操作共用 ENDSESSION_CLOSEAPP，窗口对这个会话标志放行。

## 管理器内的操作

“测试确认窗口”直接打开真实请求使用的同一确认窗。测试会在正文中标识，允许、阻止和超时都只返回测试结果，电脑保持开机。测试按钮可以核对当前桌面的显示效果；进入系统关机页面后的可见性需要在实际来宾环境中验证。

“关机…”或“重启…”在提交请求前需要手动确认。“睡眠…”和“休眠…”默认在当前会话连续十秒无键鼠操作后允许，键鼠输入会重新计时。关闭自动批准后，确认框等待手动选择。当前账户下已安装 Hook 的应用共享此开关，窗口等待期间更改开关也会生效。会话无法显示询问时，Hook 返回取消。

## 清理旧版策略

如果在虚拟机中运行过旧版策略脚本，可在该虚拟机的管理员 PowerShell 中运行以下命令。还原只使用旧版留下的备份；还原用户权限后，保存工作并重新登录以更新令牌。

```powershell
.\PowerGuardPolicy.ps1 -Mode Restore
```

## 构建

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -T host=x64 -DCMAKE_TRY_COMPILE_CONFIGURATION=Release
cmake --build build --config Release --target PowerGuard PowerGuardHooks
```

源码内附 MinHook v1.3.4，许可在 vendor/minhook/LICENSE.txt，二进制包内也附有副本。[MinHook 源码及许可](https://github.com/TsudaKageyu/minhook/tree/v1.3.4)

PowerGuard 源码采用 GPL-3.0-only，许可证全文见 LICENSE。MinHook 及其包含的 Hacker Disassembler Engine 保留其独立许可证。
