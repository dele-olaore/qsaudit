# Installs the qsaudit release this skill is pinned to, on Windows, and prints
# the path of the binary (the only thing written to the output).
#
#   $qs = & powershell -ExecutionPolicy Bypass -File scripts\install.ps1; & $qs version
#
# Same rules as install.sh: an existing qsaudit of this version (on PATH or at
# $env:QSAUDIT_BIN) is used as is; otherwise the release binary is downloaded
# and checked against the SHA-256 pinned below, and nothing is installed if it
# doesn't match. Installs into $env:QSAUDIT_DIR (default: a qsaudit-<version>
# folder in the temp directory). Windows on ARM runs the amd64 build.
$ErrorActionPreference = 'Stop'

$Version = 'v0.1.1'
# tools/pin-skill.sh rewrites $Version and this sum.
$Sha256 = 'b919b7a763d1d5dcb24b1b54429bbf57a3bdfeed61daf13939e1966abf9ffd48'
$Asset = 'qsaudit-windows-amd64.exe'

function Test-Version($path) {
    if (-not $path -or -not (Test-Path $path)) { return $false }
    try { return ((& $path version 2>$null) -eq "qsaudit $Version") } catch { return $false }
}

foreach ($candidate in @($env:QSAUDIT_BIN, (Get-Command qsaudit -ErrorAction SilentlyContinue).Source)) {
    if (Test-Version $candidate) { Write-Output $candidate; exit 0 }
}

$dir = if ($env:QSAUDIT_DIR) { $env:QSAUDIT_DIR } else { Join-Path ([IO.Path]::GetTempPath()) "qsaudit-$Version" }
$bin = Join-Path $dir 'qsaudit.exe'
if ((Test-Path $bin) -and ((Get-FileHash -Algorithm SHA256 $bin).Hash.ToLower() -eq $Sha256)) {
    Write-Output $bin; exit 0
}
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$url = "https://github.com/dele-olaore/qsaudit/releases/download/$Version/$Asset"
$tmp = Join-Path $dir ".download.$PID"
Write-Host "qsaudit install: downloading $Asset $Version" -ForegroundColor DarkGray
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp
} catch {
    throw "qsaudit install: download failed: $url (no network? install qsaudit $Version yourself and set QSAUDIT_BIN)"
}
$got = (Get-FileHash -Algorithm SHA256 $tmp).Hash.ToLower()
if ($got -ne $Sha256) {
    Remove-Item -Force $tmp
    throw "qsaudit install: checksum mismatch for ${Asset}: expected $Sha256, got $got. Not installed."
}
Move-Item -Force $tmp $bin
Write-Host "qsaudit install: installed $bin" -ForegroundColor DarkGray
Write-Output $bin
