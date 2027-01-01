# The ONE place tunlion fetches wintun.dll (WireGuard LLC's signed userspace
# TUN driver) for Windows packages: the CLI zip, the Inno installer, the
# desktop NSIS installer, the L3 artifact, the CI worker and the acceptance
# script all call this, so the pin cannot drift between them.
#
#   pwsh -File scripts/fetch-wintun.ps1 -Dest <dir>
#
# Supply-chain integrity: the archive is pinned to its SHA256 before anything
# is extracted, the DLL to its own SHA256, and it must carry a valid
# WireGuard LLC Authenticode signature. The pins live in
# packaging/windows-payload.txt. Either check failing throws. The amd64 DLL matches
# x86_64-pc-windows-msvc. Writes <Dest>\wintun.dll and prints its path.
param(
  [Parameter(Mandatory = $true)][string]$Dest
)
$ErrorActionPreference = 'Stop'

# Version and pins come from the one Windows payload manifest.
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\packaging\windows-payload.txt')
function Pin([string]$key) {
  $line = $manifest | Where-Object { $_ -match "^$([regex]::Escape($key)) " } | Select-Object -First 1
  if (-not $line) { throw "packaging/windows-payload.txt has no '$key'" }
  return ($line -split '\s+')[-1]
}
$Version = Pin 'wintun-version'
$Sha256 = Pin 'wintun-zip-sha256'
$DllSha256 = Pin 'wintun-dll-sha256 amd64'
$Url = "https://www.wintun.net/builds/wintun-$Version.zip"

$work = Join-Path ([IO.Path]::GetTempPath()) ("wintun-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
  $zip = Join-Path $work 'wintun.zip'
  $ProgressPreference = 'SilentlyContinue'
  # Windows PowerShell 5.1 may default to TLS 1.0/1.1.
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -Uri $Url -OutFile $zip -UseBasicParsing
  $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $Sha256) { throw "wintun-$Version.zip SHA256 mismatch: got $actual expected $Sha256" }
  Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $work 'x') -Force
  $dll = Join-Path $work 'x\wintun\bin\amd64\wintun.dll'
  $dllActual = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLower()
  if ($dllActual -ne $DllSha256) { throw "wintun.dll SHA256 mismatch: got $dllActual expected $DllSha256" }
  $sig = Get-AuthenticodeSignature -LiteralPath $dll
  if ($sig.Status -ne 'Valid') { throw "wintun.dll Authenticode not Valid: $($sig.Status)" }
  if ($sig.SignerCertificate.Subject -notmatch 'WireGuard LLC') {
    throw "wintun.dll not signed by WireGuard LLC: $($sig.SignerCertificate.Subject)"
  }
  New-Item -ItemType Directory -Force -Path $Dest | Out-Null
  $out = Join-Path $Dest 'wintun.dll'
  Copy-Item -LiteralPath $dll -Destination $out -Force
  Write-Output (Resolve-Path -LiteralPath $out).Path
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
