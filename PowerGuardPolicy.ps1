#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('Status','Restore','Show','Grant','Revoke')][string]$Mode = 'Status',
    [string]$Account,
    [ValidateSet('Local','Remote')][string]$Right
)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Run this script in 64-bit PowerShell.' }
if (-not ('PowerGuardLocalRightsV2' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public sealed class PowerGuardLocalRightsV2 : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    private struct Attributes {
        public uint Length;
        public IntPtr Root, Name;
        public uint Flags;
        public IntPtr Security, Quality;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Text {
        public ushort Length, MaximumLength;
        public IntPtr Buffer;
    }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref Attributes attr, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaEnumerateAccountsWithUserRight(IntPtr handle, ref Text right, out IntPtr list, out uint count);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, ref Text right, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr handle, byte[] sid, [MarshalAs(UnmanagedType.U1)]bool all, ref Text right, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr buffer);
    private IntPtr handle;
    static void Check(uint status) {
        if (status != 0) throw new Win32Exception((int)LsaNtStatusToWinError(status));
    }
    public PowerGuardLocalRightsV2(bool write) {
        Attributes a = new Attributes();
        a.Length = (uint)Marshal.SizeOf(typeof(Attributes));
        Check(LsaOpenPolicy(IntPtr.Zero, ref a, write ? 0x811u : 0x801u, out handle));
    }
    static Text Right(string name) {
        if (name != "SeShutdownPrivilege" && name != "SeRemoteShutdownPrivilege")
            throw new ArgumentException("Unknown power right.");
        Text t = new Text();
        t.Length = (ushort)(name.Length * 2);
        t.MaximumLength = (ushort)(t.Length + 2);
        t.Buffer = Marshal.StringToHGlobalUni(name);
        return t;
    }
    public string[] Get(string name) {
        Text t = Right(name);
        IntPtr list = IntPtr.Zero;
        try {
            uint count;
            uint status = LsaEnumerateAccountsWithUserRight(handle, ref t, out list, out count);
            if (status == 0x8000001A) return new string[0]; // STATUS_NO_MORE_ENTRIES
            Check(status);
            string[] result = new string[count];
            for (int i=0; i<count; i++)
                result[i] = new SecurityIdentifier(Marshal.ReadIntPtr(list, i * IntPtr.Size)).Value;
            Array.Sort(result, StringComparer.Ordinal);
            return result;
        } finally {
            if (list != IntPtr.Zero) LsaFreeMemory(list);
            Marshal.FreeHGlobal(t.Buffer);
        }
    }
    public void Set(string name, string[] desired) {
        var current = new HashSet<string>(Get(name), StringComparer.Ordinal);
        var wanted = new HashSet<string>(desired, StringComparer.Ordinal);
        Text right = Right(name);
        try {
            foreach (string id in wanted)
                if (!current.Contains(id)) Check(LsaAddAccountRights(handle, Bytes(id), ref right, 1));
            foreach (string id in current)
                if (!wanted.Contains(id)) Check(LsaRemoveAccountRights(handle, Bytes(id), false, ref right, 1));
            if (!wanted.SetEquals(Get(name))) throw new InvalidOperationException("LSA readback failed: " + name);
        } finally { Marshal.FreeHGlobal(right.Buffer); }
    }
    public void ChangeOne(string name, string sid, bool grant) {
        if ((Array.IndexOf(Get(name), sid) >= 0) == grant) return;
        Text right = Right(name);
        try {
            Check(grant ? LsaAddAccountRights(handle, Bytes(sid), ref right, 1)
                        : LsaRemoveAccountRights(handle, Bytes(sid), false, ref right, 1));
        } finally { Marshal.FreeHGlobal(right.Buffer); }
        if ((Array.IndexOf(Get(name), sid) >= 0) != grant)
            throw new InvalidOperationException("Account right readback failed: " + name);
    }
    static byte[] Bytes(string text) {
        var id = new SecurityIdentifier(text);
        byte[] b = new byte[id.BinaryLength];
        id.GetBinaryForm(b, 0);
        return b;
    }
    public void Dispose() {
        if (handle != IntPtr.Zero) { LsaClose(handle); handle = IntPtr.Zero; }
    }
}
'@
}

$machine = [Microsoft.Win32.Registry]::LocalMachine
$powerButton = 'SOFTWARE\Policies\Microsoft\Power\PowerSettings\7648EFA3-DD9C-4E3E-B566-50F929386280'
$fields = @(
    @{ Path='SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name='shutdownwithoutlogon' }
    @{ Path='SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name='NoClose' }
    @{ Path=$powerButton; Name='ACSettingIndex' }
    @{ Path=$powerButton; Name='DCSettingIndex' }
    @{ Path='SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name='NoAutoRebootWithLoggedOnUsers' }
)
$backupPath = 'SOFTWARE\PowerGuard'
$backupName = 'OriginalMachinePowerPolicyV1'

function Read-Field($field) {
    $key = $machine.OpenSubKey($field.Path)
    if ($null -eq $key) { return $null }
    try {
        if ($key.GetValueNames() -notcontains $field.Name) { return $null }
        if ($key.GetValueKind($field.Name) -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            throw "Unexpected registry type: $($field.Path)\$($field.Name)"
        }
        return [int]$key.GetValue($field.Name)
    } finally { $key.Dispose() }
}
function Write-Field($field, $value) {
    if ($null -eq $value) {
        $key = $machine.OpenSubKey($field.Path, $true)
        if ($key) { try { $key.DeleteValue($field.Name, $false) } finally { $key.Dispose() } }
    } else {
        $key = $machine.CreateSubKey($field.Path)
        try { $key.SetValue($field.Name, [int]$value, [Microsoft.Win32.RegistryValueKind]::DWord) }
        finally { $key.Dispose() }
    }
    if ((Read-Field $field) -ne $value) { throw "Registry readback failed: $($field.Name)" }
}
function Set-State($state) {
    $rights.Set('SeShutdownPrivilege', [string[]]@($state.Local))
    $rights.Set('SeRemoteShutdownPrivilege', [string[]]@($state.Remote))
    foreach ($field in $fields) {
        if ($null -ne $state.Settings.PSObject.Properties[$field.Name]) {
            Write-Field $field $state.Settings.($field.Name)
        }
    }
}

$userExplorerPath = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$shellBackupPrefix = 'OriginalUserNoClose-'
$menuLink = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'PowerGuard - Power Menu.lnk'

# Account editing affects one explicitly selected SID and one right.
$backup = $null
$rights = $null
$lock = $null
try {
    if ($Mode -in 'Show','Grant','Revoke') {
        if (!$Account) { throw 'Specify -Account with an account name or SID.' }
        if ($Account -match '^S-\d-') {
            $sid = [Security.Principal.SecurityIdentifier]::new($Account)
            $identity = $sid.Translate([Security.Principal.NTAccount])
        } else {
            $identity = [Security.Principal.NTAccount]::new($Account)
            $sid = $identity.Translate([Security.Principal.SecurityIdentifier])
        }
        $write = $Mode -ne 'Show'
        if ($write -and !$Right) { throw 'Choose -Right Local or -Right Remote.' }
        $rights = [PowerGuardLocalRightsV2]::new($write)
        if ($write) {
            $which = if ($Right -eq 'Local') { 'SeShutdownPrivilege' } else { 'SeRemoteShutdownPrivilege' }
            $rights.ChangeOne($which, $sid.Value, ($Mode -eq 'Grant'))
        }
        [pscustomobject]@{
            Account=$identity.Value; SID=$sid.Value
            LocalDirect=($rights.Get('SeShutdownPrivilege') -contains $sid.Value)
            RemoteDirect=($rights.Get('SeRemoteShutdownPrivilege') -contains $sid.Value)
        }
        return
    }
    if ($Account -or $Right) { throw '-Account and -Right apply only to account-management modes.' }
    if ($Mode -eq 'Restore') {
        $file = Join-Path ([Environment]::SystemDirectory) 'config\PowerGuardPolicy.lock'
        $lock = [IO.FileStream]::new($file, 'OpenOrCreate', 'ReadWrite', 'None', 4096, 'DeleteOnClose')
    }
    $backup = $machine.OpenSubKey($backupPath, $Mode -eq 'Restore')
    if (!$backup) { Write-Output 'No saved PowerGuard policy.'; return }
    $names = @($backup.GetValueNames() | Where-Object {
        $_ -eq $backupName -or $_ -eq 'PowerMenuShortcutTarget' -or $_.StartsWith($shellBackupPrefix)
    })
    if (!$names.Count) { Write-Output 'No saved PowerGuard policy.'; return }
    if ($Mode -eq 'Status') { Write-Output $names; return }
    if ($names -contains $backupName) {
        $state = ConvertFrom-Json ($backup.GetValue($backupName))
        $rights = [PowerGuardLocalRightsV2]::new($true)
        Set-State $state
        $backup.DeleteValue($backupName)
    }
    foreach ($entry in $names) {
        if (!$entry.StartsWith($shellBackupPrefix)) { continue }
        $sid = [Security.Principal.SecurityIdentifier]::new($entry.Substring($shellBackupPrefix.Length)).Value
        $hive = [Microsoft.Win32.Registry]::Users.OpenSubKey($sid, $true)
        if (!$hive) { throw "Sign in as $sid, then run Restore again." }
        try {
            $key = $hive.CreateSubKey($userExplorerPath)
            try {
                $prior = $backup.GetValue($entry)
                if ($prior -eq 'absent') { $key.DeleteValue('NoClose', $false) }
                else { $key.SetValue('NoClose', [int]$prior, 'DWord') }
            } finally { $key.Dispose() }
        } finally { $hive.Dispose() }
        $backup.DeleteValue($entry)
    }
    if ($names -contains 'PowerMenuShortcutTarget') {
        if (Test-Path -LiteralPath $menuLink) {
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($menuLink)
            if ($link.TargetPath -eq $backup.GetValue('PowerMenuShortcutTarget') -and $link.Arguments -eq '--power-menu') {
                [IO.File]::Delete($menuLink)
            }
        }
        $backup.DeleteValue('PowerMenuShortcutTarget')
    }
    Write-Output 'Saved PowerGuard settings restored. Sign in again to refresh the user token.'
} finally {
    if ($rights) { $rights.Dispose() }
    if ($backup) { $backup.Dispose() }
    if ($lock) { $lock.Dispose() }
}
