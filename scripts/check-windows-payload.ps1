# A staged Windows package holds exactly what packaging/windows-payload.txt
# says every Windows package ships, and its wintun.dll is the pinned one.
#
#   pwsh -File scripts/check-windows-payload.ps1 -Dir <staged package folder> [-Exact]
# -Exact: and nothing else.
param([Parameter(Mandatory = $true)][string]$Dir, [switch]$Exact)
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\packaging\windows-payload.txt')
$ship = $manifest | Where-Object { $_ -match '^ship ' } | ForEach-Object { ($_ -split '\s+')[1] }
$pin = (($manifest | Where-Object { $_ -match '^wintun-dll-sha256 amd64 ' }) -split '\s+')[-1]
foreach ($f in $ship) {
  if (-not (Test-Path -LiteralPath (Join-Path $Dir $f))) { throw "$Dir lacks $f (packaging/windows-payload.txt ships it)" }
}
if ($Exact) {
  $extra = Get-ChildItem -LiteralPath $Dir -File | Where-Object { $ship -notcontains $_.Name } | ForEach-Object Name
  if ($extra) { throw "$Dir holds files packaging/windows-payload.txt does not ship: $($extra -join ', ')" }
}
$got = (Get-FileHash -LiteralPath (Join-Path $Dir 'wintun.dll') -Algorithm SHA256).Hash.ToLower()
if ($got -ne $pin) { throw "$Dir\wintun.dll is not the pinned wintun.dll ($got)" }
Write-Output "windows payload ok: $Dir ($($ship -join ', '))"
