# Windows test machine for the tunlion desktop app. Prints nothing secret: the
# join key arrives encrypted to a key made here, and the login password is set
# later over tunlion, never through this log.
$ErrorActionPreference = "Stop"
$dir = Join-Path $env:RUNNER_TEMP "wintest"
if (Test-Path (Join-Path $dir "started3")) { Write-Host "WINTEST already set up"; exit 0 }
New-Item -ItemType Directory -Force $dir | Out-Null
New-Item -ItemType File (Join-Path $dir "started3") | Out-Null
$rsa = [System.Security.Cryptography.RSA]::Create(3072)
$pub = [Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo())
Write-Host "WINTEST-PUBKEY $pub"
# Publish the public key on the results branch too (the loop pushes output only after this returns).
$tmp = Join-Path $env:RUNNER_TEMP "wintest-pub"
git clone --depth=1 "https://x-access-token:$env:GITHUB_TOKEN@github.com/$env:GITHUB_REPOSITORY" $tmp 2>&1 | Out-Null
Push-Location $tmp; git checkout -B ci/wintest-pub2 2>&1 | Out-Null
Set-Content -Path pub.txt -Value $pub -NoNewline; git add pub.txt
git -c user.name=wintest -c user.email=wintest@local commit -q -m "wintest public key" 2>&1 | Out-Null
git push -f origin ci/wintest-pub2 2>&1 | Out-Null; Pop-Location
# Wait for the encrypted join key and the installer's run id on the branch.
$deadline = (Get-Date).AddMinutes(200)
while ((Get-Date) -lt $deadline) {
  git fetch --depth=1 origin $env:DEVPUSH_BRANCH 2>&1 | Out-Null
  git reset --hard FETCH_HEAD 2>&1 | Out-Null
  if ((Test-Path .devloop/jk.enc) -and (Test-Path .devloop/installer-run.txt)) { break }
  Start-Sleep -Seconds 10
}
$enc = [Convert]::FromBase64String((Get-Content -Raw .devloop/jk.enc).Trim())
$jk = [Text.Encoding]::UTF8.GetString($rsa.Decrypt($enc, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256))
$jkf = Join-Path $dir "jk"; Set-Content -Path $jkf -Value $jk -NoNewline; $jk = $null
Write-Host "WINTEST join key received"
$run = (Get-Content .devloop/installer-run.txt -TotalCount 1).Trim()
gh run download $run -R $env:GITHUB_REPOSITORY -p "tunlion-desktop-Windows-*" -D (Join-Path $dir "art")
$setup = Get-ChildItem -Recurse (Join-Path $dir "art") -Filter *-setup.exe | Select-Object -First 1
Write-Host "WINTEST installing $($setup.Name)"
Start-Process -Wait $setup.FullName -ArgumentList "/S"
$cli = Get-ChildItem -Recurse "$env:LOCALAPPDATA\tunlion","$env:ProgramFiles\tunlion" -Filter tunlion.exe -ErrorAction SilentlyContinue | Select-Object -First 1
Write-Host "WINTEST cli at $($cli.FullName)"
& $cli.FullName --version
# Remote Desktop on, for the owner over the tunlion overlay only (the runner has no public inbound).
Set-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
Start-Service TermService -ErrorAction SilentlyContinue
# Join and serve, detached so it outlives this script.
Start-Process -WindowStyle Hidden $cli.FullName -ArgumentList "up","--join-key-file",$jkf -RedirectStandardOutput (Join-Path $dir "up.log") -RedirectStandardError (Join-Path $dir "up.err")
Start-Sleep -Seconds 45
Remove-Item -Force $jkf
Get-Content (Join-Path $dir "up.log") -TotalCount 6 | ForEach-Object { if ($_ -notmatch "tlk_") { Write-Host "UP $_" } }
Write-Host "WINTEST ready"
