# A staged Windows package holds exactly what packaging/windows-payload.txt
# says every Windows package ships, and its wintun.dll is the pinned one.
#
#   pwsh -File scripts/check-windows-payload.ps1 -Dir <staged package folder> [-Arch amd64|arm64|x86] [-Exact]
# -Arch: the package's architecture (Wintun's names; default amd64, the
#   x86_64-pc-windows-msvc build); its DLL pin is checked. Every architecture
#   the manifest pins must carry a well-formed pin.
# -Exact: and nothing else.
param([Parameter(Mandatory = $true)][string]$Dir, [string]$Arch = 'amd64', [switch]$Exact)
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\packaging\windows-payload.txt')
$ship = $manifest | Where-Object { $_ -match '^ship ' } | ForEach-Object { ($_ -split '\s+')[1] }
$pins = @{}
foreach ($l in ($manifest | Where-Object { $_ -match '^wintun-dll-sha256 ' })) {
  $w = $l -split '\s+'
  if ($w.Count -ne 3 -or $w[2] -cnotmatch '^[0-9a-f]{64}$') { throw "packaging/windows-payload.txt: malformed pin line '$l'" }
  $pins[$w[1]] = $w[2]
}
if (-not $pins.ContainsKey($Arch)) { throw "packaging/windows-payload.txt pins no wintun.dll for $Arch (pins: $($pins.Keys -join ', '))" }
$pin = $pins[$Arch]
foreach ($f in $ship) {
  if (-not (Test-Path -LiteralPath (Join-Path $Dir $f))) { throw "$Dir lacks $f (packaging/windows-payload.txt ships it)" }
}
if ($Exact) {
  $extra = Get-ChildItem -LiteralPath $Dir -File | Where-Object { $ship -notcontains $_.Name } | ForEach-Object Name
  if ($extra) { throw "$Dir holds files packaging/windows-payload.txt does not ship: $($extra -join ', ')" }
}
$got = (Get-FileHash -LiteralPath (Join-Path $Dir 'wintun.dll') -Algorithm SHA256).Hash.ToLower()
if ($got -ne $pin) { throw "$Dir\wintun.dll is not the pinned $Arch wintun.dll ($got)" }
Write-Output "windows payload ok: $Dir ($($ship -join ', '))"
