# Windows overlay service acceptance (run by the windows-overlay-service job
# of .github/workflows/windows-native-overlay.yml, or by hand on a throwaway
# Windows box as Administrator).
#
# A standard (non-admin) local user created for the run gets the kernel
# overlay through the overlay service, as a desktop user does after the
# installer's one approval:
#   1. the service is installed as Administrator for that user's SID, from a
#      per-user-like folder (its own copy goes to %ProgramFiles%\tunlion);
#   2. the user's daemon runs unelevated (a scheduled task as that user);
#   3. asserted: the daemon is not elevated, `doctor` says the overlay is
#      KERNEL, the service's adapter carries the overlay addresses, the
#      device name resolves system-wide and `ping <device>` answers from the
#      overlay address, the pipe refuses another account (this
#      Administrator);
#   4. `tunlion down`: the adapter and our NRPT rules are gone (fail open);
#   5. `overlay-service uninstall`: the service and its folder are gone.
#
# Exit 0 only when every check passed. Evidence under $Work\evidence.
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$Work,
  # The adapter the service creates. A box whose own tunlion already uses
  # tunlion0 passes another name.
  [string]$Adapter = 'tunlion0',
  # A fresh account each run: nothing of an earlier run's profile is reused.
  [string]$User = ('tlsvc' + (Get-Random -Minimum 1000 -Maximum 9999)),
  [string]$Device = 'wsvc-a',
  # A box whose own tunlion already holds the default direct-link port
  # gives the test daemon another, so the two never share a UDP port.
  [int]$DirectPort = 0,
  # Leave the service installed at the end (for a person to look at).
  [switch]$Keep
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# A native command's stderr is text here, not a PowerShell error.
function Native([scriptblock]$b) {
  $ErrorActionPreference = 'Continue'
  & $b 2>&1 | ForEach-Object { "$_" }
}
$Ev = Join-Path $Work 'evidence'
$Inst = Join-Path $Work 'user-bin'
# The user's config: owner-only once written, so one per account.
$Cfg = Join-Path $Work "cfg-$User"
New-Item -ItemType Directory -Force $Ev, $Inst, $Cfg | Out-Null
$failed = @()
function Check([string]$name, [bool]$ok, $detail) {
  $line = "{0} {1}" -f ($(if ($ok) { 'PASS' } else { 'FAIL' })), $name
  Write-Host $line
  Add-Content (Join-Path $Ev 'checks.txt') $line
  if ($detail) { ($detail | Out-String) | Add-Content (Join-Path $Ev "$name.txt") }
  if (-not $ok) { $script:failed += $name }
  return $ok
}

# ---- the per-user copy, as the desktop installs it
Copy-Item -Force $Exe (Join-Path $Inst 'tunlion.exe')
if (Test-Path (Join-Path (Split-Path $Exe) 'wintun.dll')) {
  Copy-Item -Force (Join-Path (Split-Path $Exe) 'wintun.dll') $Inst
} else {
  & (Join-Path $PSScriptRoot 'fetch-wintun.ps1') -Dest $Inst | Out-Null
}
$Tl = Join-Path $Inst 'tunlion.exe'

# ---- the standard user
$pw = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 20 | ForEach-Object { [char]$_ }) + 'a1!'
if (Get-LocalUser -Name $User -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $User }
New-LocalUser -Name $User -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires | Out-Null
Add-LocalGroupMember -Group 'Users' -Member $User -ErrorAction SilentlyContinue
$sid = (Get-LocalUser -Name $User).SID.Value
Write-Host "user $User $sid"
$null = Check 'user-is-not-an-administrator' (-not ((Get-LocalGroupMember -Group 'Administrators').SID.Value -contains $sid)) $null
# Its daemon runs as a scheduled task (Password logon): a standard user
# needs the batch logon right for that, which Windows Server does not give
# the Users group.
$inf = Join-Path $Work 'batch.inf'; $db = Join-Path $Work 'batch.sdb'
Native { secedit /export /cfg $inf /areas USER_RIGHTS } | Out-Null
$lines = Get-Content $inf
$row = $lines | Where-Object { $_ -like 'SeBatchLogonRight*' }
$lines = if ($row) { $lines -replace '^SeBatchLogonRight = (.*)$', "SeBatchLogonRight = `$1,*$sid" } else { $lines -replace '^\[Privilege Rights\]$', "[Privilege Rights]`r`nSeBatchLogonRight = *$sid" }
$lines | Set-Content $inf -Encoding Unicode
Native { secedit /configure /db $db /cfg $inf /areas USER_RIGHTS } | Out-Null
# The user owns its work folder (config, logs), as it owns its profile.
Native { icacls $Work /grant "${User}:(OI)(CI)M" } | Out-Null

# Run `tunlion <args>` as the user, unelevated, through a one-shot scheduled
# task (Password logon, limited run level); returns its output.
$script:n = 0
function As-User([string[]]$a, [int]$within = 120) {
  $script:n++
  $out = Join-Path $Work "as-user-$($script:n).txt"
  $cmd = "set TUNLION_CONFIG_DIR=$Cfg&& set TUNLION_COLOR=never&& `"$Tl`" $($a -join ' ') > `"$out`" 2>&1"
  $name = "tlsvc-$($script:n)"
  $act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/d /c $cmd"
  Register-ScheduledTask -TaskName $name -Action $act -User $User -Password $pw -RunLevel Limited -Force | Out-Null
  Start-ScheduledTask -TaskName $name
  $deadline = (Get-Date).AddSeconds($within)
  do {
    Start-Sleep -Milliseconds 500
    $t = Get-ScheduledTask -TaskName $name
  } while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
  $code = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
  if ($t.State -eq 'Running') { Stop-ScheduledTask -TaskName $name }
  Unregister-ScheduledTask -TaskName $name -Confirm:$false
  $text = if (Test-Path $out) { Get-Content -Raw $out } else { '' }
  return [pscustomobject]@{ code = $code; out = "$text" }
}

# ---- 1. install the service for the user (as Administrator)
Native { & $Tl overlay-service install --owner-sid $sid --adapter $Adapter } | Tee-Object -FilePath (Join-Path $Ev 'install.txt')
$installed = $LASTEXITCODE -eq 0
$svc = Get-CimInstance Win32_Service -Filter "Name='tunlion-overlay'"
$null = Check 'service-installed-running-as-system' ($installed -and $svc.State -eq 'Running' -and $svc.StartName -eq 'LocalSystem') $svc
$pf = Join-Path $env:ProgramFiles 'tunlion-overlay'
$null = Check 'service-runs-from-program-files' ($svc.PathName -like "`"$pf\tunlion.exe`"*" -and (Test-Path "$pf\wintun.dll")) $svc.PathName
if (-not $installed) { throw 'install failed' }

# The pipe refuses this Administrator (not the owner).
$refused = $false
try {
  $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'tunlion-overlay', [System.IO.Pipes.PipeDirection]::InOut)
  $c.Connect(3000); $c.Dispose()
} catch [System.UnauthorizedAccessException] { $refused = $true } catch { $refused = "$_" -match 'denied' }
$null = Check 'pipe-refuses-another-account' $refused $null

# ---- 2. the user's mesh and daemon, unelevated
$setup = As-User @('setup', '--posture', 'files', '--primary-device', '--name', $Device, '--phrase-out', "$Work\rec.txt", '--yes') 180
$null = Check 'user-setup' ($setup.code -eq 0) $setup.out
if ($setup.code -ne 0) { throw "setup as $User failed ($($setup.code)): $($setup.out)" }
if ($DirectPort) {
  $dp = As-User @('set', 'direct-port', "$DirectPort") 60
  $null = Check 'user-direct-port' ($dp.code -eq 0) $dp.out
}
$daemonOut = Join-Path $Work 'daemon.txt'
$cmd = "set TUNLION_CONFIG_DIR=$Cfg&& set TUNLION_COLOR=never&& `"$Tl`" up > `"$daemonOut`" 2>&1"
Register-ScheduledTask -TaskName 'tlsvc-daemon' -User $User -Password $pw -RunLevel Limited -Force `
  -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/d /c $cmd") `
  -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2)) | Out-Null
Start-ScheduledTask -TaskName 'tlsvc-daemon'

$ready = $null
$deadline = (Get-Date).AddSeconds(120)
do {
  Start-Sleep -Seconds 2
  $a = As-User @('addr', '--json') 30
  try { $j = $a.out | ConvertFrom-Json; $l3 = if ($j.l3) { $j.l3 } else { $j.data.l3 } } catch { $j = $null; $l3 = $null }
  if ($l3 -and $l3.state -eq 'ready') { $ready = $j }
} while (-not $ready -and (Get-Date) -lt $deadline)
$null = Check 'daemon-overlay-ready-kernel' ($ready -and $l3.mode -eq 'kernel') $a.out
$proc = Get-CimInstance Win32_Process -Filter "Name='tunlion.exe'" | Where-Object { $_.CommandLine -like '* up*' -and $_.ExecutablePath -eq $Tl }
$owner = if ($proc) { Invoke-CimMethod -InputObject ($proc | Select-Object -First 1) -MethodName GetOwner } else { $null }
$null = Check 'daemon-runs-as-the-user-from-its-folder' ($owner -and $owner.User -eq $User) ($proc | Select-Object ProcessId, CommandLine)

# ---- 3. what the user sees
$doctor = As-User @('doctor') 120
$row = ($doctor.out -split "`n" | Where-Object { $_ -match '(?i)overlay' }) -join "`n"
$null = Check 'doctor-overlay-kernel' ($row -cmatch 'overlay\s+KERNEL') $doctor.out
Write-Host "doctor overlay row(s):`n$row"
if (-not $ready) { throw "the user's daemon never had an overlay: $($a.out)" }
$v4 = $ready.overlayV4; $v6 = $ready.overlayV6
$ips = Get-NetIPAddress -InterfaceAlias $Adapter -ErrorAction SilentlyContinue
$null = Check 'adapter-has-overlay-addresses' (($ips.IPAddress -contains $v4) -and ($ips.IPAddress -contains $v6)) ($ips | Select-Object IPAddress, PrefixLength)
$routes = Get-NetRoute -InterfaceAlias $Adapter -ErrorAction SilentlyContinue
$null = Check 'adapter-has-overlay-routes' (@($routes | Where-Object { $_.DestinationPrefix -like '198.18.*' -or $_.DestinationPrefix -like 'fd*' }).Count -ge 2) ($routes | Select-Object DestinationPrefix, NextHop)
$nrpt = Get-DnsClientNrptRule | Where-Object { $_.Comment -eq "tunlion:$Adapter" }
$null = Check 'device-name-rules-registered' (@($nrpt).Count -ge 1) ($nrpt | Select-Object Namespace, NameServers)
$resolved = $null
$deadline = (Get-Date).AddSeconds(60)
do {
  Clear-DnsClientCache
  $resolved = Resolve-DnsName -Name $Device -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress }
  if (-not $resolved) { Start-Sleep -Seconds 2 }
} while (-not $resolved -and (Get-Date) -lt $deadline)
$null = Check 'device-name-resolves-system-wide' (($resolved.IPAddress -contains $v4) -or ($resolved.IPAddress -contains $v6)) ($resolved | Select-Object Name, IPAddress)
$ping = Native { ping -n 3 $Device } | Out-String
Write-Host $ping
$pinged = (($ping -match [regex]::Escape($v4)) -or ($ping -match [regex]::Escape($v6))) -and ($ping -match '(?i)reply from')
$null = Check 'ping-device-answers-over-the-overlay' $pinged $ping

# A named service: a port shared under a name resolves system-wide, bare,
# to this device (the NRPT rule and the adapter suffix carry it like a
# device name).
$share = As-User @('expose', '18080', 'winsvc', '--to', '127.0.0.1:18080', '--peer', 'mine') 120
Write-Host $share.out
$svcResolved = $null
$deadline = (Get-Date).AddSeconds(90)
do {
  Clear-DnsClientCache
  $svcResolved = Resolve-DnsName -Name 'winsvc' -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress }
  if (-not $svcResolved) { Start-Sleep -Seconds 2 }
} while (-not $svcResolved -and (Get-Date) -lt $deadline)
$null = Check 'service-name-resolves-system-wide' (($svcResolved.IPAddress -contains $v4) -or ($svcResolved.IPAddress -contains $v6)) ($svcResolved | Select-Object Name, IPAddress)

# ---- 4. stop: the service removes what it set
$down = As-User @('down', '-y') 90
$gone = $false
$deadline = (Get-Date).AddSeconds(30)
do {
  $gone = -not (Get-NetAdapter -Name $Adapter -ErrorAction SilentlyContinue)
  if (-not $gone) { Start-Sleep -Seconds 1 }
} while (-not $gone -and (Get-Date) -lt $deadline)
$null = Check 'down-removes-the-adapter' $gone $down.out
$left = Get-DnsClientNrptRule | Where-Object { $_.Comment -eq "tunlion:$Adapter" }
$null = Check 'down-removes-the-name-rules' (@($left).Count -eq 0) ($left | Select-Object Namespace)
Unregister-ScheduledTask -TaskName 'tlsvc-daemon' -Confirm:$false -ErrorAction SilentlyContinue
Get-Content -Raw $daemonOut -ErrorAction SilentlyContinue | Set-Content (Join-Path $Ev 'daemon.txt')
Get-Content -Raw "$pf\overlay-service.log" -ErrorAction SilentlyContinue | Set-Content (Join-Path $Ev 'overlay-service.log')

# ---- 5. uninstall
if (-not $Keep) {
  Native { & $Tl overlay-service uninstall } | Tee-Object -FilePath (Join-Path $Ev 'uninstall.txt')
  $null = Check 'uninstall-removes-service-and-folder' (($LASTEXITCODE -eq 0) -and -not (Get-Service tunlion-overlay -ErrorAction SilentlyContinue) -and -not (Test-Path "$pf\tunlion.exe")) $null
  Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $sid } | Remove-CimInstance -ErrorAction SilentlyContinue
  Remove-LocalUser -Name $User -ErrorAction SilentlyContinue
}

if ($failed.Count) { Write-Host "FAILED: $($failed -join ', ')"; exit 1 }
Write-Host 'all checks passed'
exit 0
