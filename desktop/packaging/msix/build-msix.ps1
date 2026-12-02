# Prototype: pack the built Windows app into an UNSIGNED .msix with the
# Windows SDK's makeappx. This proves the package layout. The Store signs on
# submission, which is an owner step that never runs from CI.
#
#   pwsh desktop/packaging/msix/build-msix.ps1 -BinDir <dir with the 4 exes> -Version 0.1.0 -Out tunlion.msix
param(
  [Parameter(Mandatory = $true)] [string] $BinDir,
  [Parameter(Mandatory = $true)] [string] $Version,
  [string] $Out = "tunlion.msix",
  # Placeholders until the Partner Center reservation exists.
  [string] $Identity = "Abdk4Moura.tunlion",
  [string] $Publisher = "CN=00000000-0000-0000-0000-000000000000",
  [string] $PublisherName = "Abdk4Moura"
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$stage = Join-Path $env:RUNNER_TEMP "msix-stage"
if (-not $env:RUNNER_TEMP) { $stage = Join-Path ([IO.Path]::GetTempPath()) "msix-stage" }
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $stage "Assets") | Out-Null
foreach ($b in "tunlion-desktop.exe", "tunlion-tray.exe", "tunlion-popover.exe", "tunlion.exe") { Copy-Item (Join-Path $BinDir $b) $stage }
Copy-Item (Join-Path $here "..\install.json") $stage
Copy-Item (Join-Path $here "..\..\THIRD_PARTY.md") $stage
$icons = Join-Path $here "..\..\src-tauri\icons"
Copy-Item (Join-Path $icons "Square150x150Logo.png") (Join-Path $stage "Assets\Square150x150Logo.png")
Copy-Item (Join-Path $icons "Square44x44Logo.png") (Join-Path $stage "Assets\Square44x44Logo.png")
Copy-Item (Join-Path $icons "StoreLogo.png") (Join-Path $stage "Assets\StoreLogo.png")
$m = Get-Content (Join-Path $here "AppxManifest.xml.in") -Raw
$m = $m.Replace("@IDENTITY@", $Identity).Replace("@PUBLISHER@", $Publisher).Replace("@PUBLISHER_NAME@", $PublisherName).Replace("@VERSION@", $Version)
Set-Content -Path (Join-Path $stage "AppxManifest.xml") -Value $m -Encoding UTF8
$sdk = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\makeappx.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $sdk) { throw "makeappx.exe not found (Windows SDK)" }
& $sdk.FullName pack /o /d $stage /p $Out
if ($LASTEXITCODE -ne 0) { throw "makeappx failed" }
Get-Item $Out | Select-Object Name, Length
