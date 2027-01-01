# tunlion desktop: add or remove one folder on the user PATH (HKCU\Environment).
# The one place the Windows desktop edits PATH: the NSIS installer hooks
# (desktop/packaging/nsis-hooks.nsh) and the tray's "Add tunlion to the
# command line" (desktop/tray/src/cmdline.rs) both run this file, installed
# beside tunlion.exe.
#
#   powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File user-path.ps1 add|remove <dir>
#
# - Reads Path unexpanded and writes it back as REG_EXPAND_SZ, so entries like
#   %USERPROFILE%\bin stay references.
# - The folder is an argument, never spliced into a command, so any character
#   a Windows path can hold (an apostrophe in C:\Users\O'Brien) is safe.
# - Entries compare expanded, case-insensitive, trailing backslashes trimmed:
#   "C:\x\" and "C:\x" are the same entry.
# - Tells running programs (Explorer, new terminals) that the environment
#   changed, as [Environment]::SetEnvironmentVariable does.
param(
  [Parameter(Mandatory = $true, Position = 0)][ValidateSet('add', 'remove')][string]$Action,
  [Parameter(Mandatory = $true, Position = 1)][string]$Dir,
  # Tests point this at a scratch key under HKCU instead of Environment.
  [string]$Key = 'Environment'
)
$ErrorActionPreference = 'Stop'

function Key-Of([string]$p) {
  [Environment]::ExpandEnvironmentVariables($p).Trim().TrimEnd('\').ToLowerInvariant()
}

$reg = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($Key)
try {
  $old = [string]$reg.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
  $parts = @($old -split ';' | Where-Object { $_.Trim() -ne '' })
  $want = Key-Of $Dir
  $present = @($parts | Where-Object { (Key-Of $_) -eq $want }).Count -gt 0
  if ($Action -eq 'add') {
    if ($present) { exit 0 }
    $parts += $Dir.TrimEnd('\')
  } else {
    if (-not $present) { exit 0 }
    $parts = @($parts | Where-Object { (Key-Of $_) -ne $want })
  }
  $reg.SetValue('Path', ($parts -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
} finally {
  $reg.Close()
}

if ($Key -eq 'Environment') {
  Add-Type -Namespace TunlionPath -Name Native -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
  $r = [UIntPtr]::Zero
  # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG, 5 s
  [void][TunlionPath.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$r)
}
