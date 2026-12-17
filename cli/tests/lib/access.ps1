# Access fixture for PowerShell gates: the same steps as lib/access.sh. What a
# device may do on another is the access engine's decision over signed objects
# (docs/design-access.md). Dot-source it; it uses $Bin and $server.
#
#   Access-Init  DIR NAME                   an identity, once
#   Access-Pair  A_DIR A_NAME B_DIR B_NAME  paired with a code (identity, not authority)
#   Access-Allow DIR SUBJECT_DIR VERB...    enrol SUBJECT and grant it VERBs on DIR

function Access-Key([string]$dir) {
    $raw = [System.IO.File]::ReadAllBytes((Join-Path $dir 'overlay.ed25519'))
    return -join ($raw[($raw.Length - 32)..($raw.Length - 1)] | ForEach-Object { '{0:x2}' -f $_ })
}

function Access-Run([string]$dir, [string[]]$a, [string]$stdinFile = $null) {
    $env:TUNLION_CONFIG_DIR = $dir
    if ($stdinFile) { $out = Get-Content -LiteralPath $stdinFile -Raw | & $Bin @a 2>&1 }
    else { $out = & $Bin @a 2>&1 }
    $rc = $LASTEXITCODE
    Remove-Item Env:TUNLION_CONFIG_DIR
    if ($rc -ne 0) { throw "access fixture: tunlion $($a -join ' ') on $dir failed ($rc): $out" }
    return $out
}

function Access-Init([string]$dir, [string]$name) {
    if (Test-Path -LiteralPath (Join-Path $dir 'overlay.ed25519')) { return }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Access-Run $dir @('setup', '--posture', 'files', '--primary-device', '--name', $name, '--phrase-out', ($dir.TrimEnd('\','/') + '.rec.txt'), '--yes') | Out-Null
}

function Access-Pair([string]$da, [string]$an, [string]$db, [string]$bn) {
    Access-Init $da $an
    Access-Init $db $bn
    $words = 'violet-harbor-' + (-join ((1..6) | ForEach-Object { [char](103 + (Get-Random -Maximum 6)) }))
    $log = Join-Path $da 'pair-add.log'
    $env:TUNLION_CONFIG_DIR = $da
    $add = Start-Process -FilePath $Bin -PassThru -NoNewWindow `
        -ArgumentList @('--server', $server, 'add', '--for', 'person', '--name', $bn, '--word', $words) `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err" -RedirectStandardInput (Join-Path $da 'nul.in')
    Remove-Item Env:TUNLION_CONFIG_DIR
    $code = $null
    for ($i = 0; $i -lt 120 -and -not $code; $i++) {
        Start-Sleep -Milliseconds 500
        $text = ((Get-Content -LiteralPath $log -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath "$log.err" -Raw -ErrorAction SilentlyContinue)) -replace "`e\[[0-9;]*m", ''
        if ($text -match 'using your words: ([a-z0-9-]+)' -and $text -match '(?i)keep this window open|enter this code') { $code = $Matches[1] }
    }
    if (-not $code) { $add.Kill(); throw "access fixture: no pairing code: $text" }
    Access-Run $db @('--server', $server, 'join', $code, '--name', $an) | Out-Null
    if (-not $add.WaitForExit(150000)) { $add.Kill(); throw 'access fixture: add did not finish' }
}

function Access-Allow([string]$dir, [string]$subjectDir, [string[]]$verbs) {
    $phrase = "$($dir.TrimEnd('\','/')).phrase.txt"  # outside the config dir, as setup requires
    if (-not (Test-Path -LiteralPath $phrase)) {
        Access-Run $dir @('setup', '--posture', 'files', '--phrase-out', $phrase, '--yes', '--json') | Out-Null
    }
    $me = Access-Key $dir; $subj = Access-Key $subjectDir
    Access-Run $dir @('pending', 'add', 'enrol', $subj, '--json') | Out-Null
    foreach ($v in $verbs) {
        Access-Run $dir @('pending', 'add', 'grant', '--from', "device:$subj", '--verb', $v, '--target', "device:$me", '--json') | Out-Null
    }
    Access-Run $dir @('pending', 'confirm', '--phrase-file', '-', '--yes', '--json') $phrase | Out-Null
}
