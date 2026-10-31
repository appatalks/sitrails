param(
    [string]$Source = "sitrails[tray,s3] @ https://github.com/appatalks/sitrails/archive/refs/heads/main.tar.gz",
    [string]$UvPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
    throw "Use install.sh on Linux or macOS."
}

$binDirectory = Join-Path $env:USERPROFILE ".local\bin"
New-Item -ItemType Directory -Force -Path $binDirectory | Out-Null

if (-not $UvPath) {
    $command = Get-Command uv -CommandType Application -ErrorAction SilentlyContinue
    if ($command) {
        $UvPath = $command.Source
    } else {
        $UvPath = Join-Path $binDirectory "uv.exe"
    }
}

if (-not (Test-Path -LiteralPath $UvPath -PathType Leaf)) {
    Write-Host "Install uv first: https://docs.astral.sh/uv/getting-started/installation/"
    throw "uv was not found. Install uv, then run this installer again."
}

$previousBin = $env:UV_TOOL_BIN_DIR
try {
    $env:UV_TOOL_BIN_DIR = $binDirectory
    Write-Host "Installing Sitrails for the current Windows user"
    & $UvPath tool install --force --python 3.11 $Source
    if ($LASTEXITCODE -ne 0) {
        throw "uv could not install Sitrails."
    }

    $launcher = Get-Command (Join-Path $binDirectory "sitrails") -CommandType Application
    & $launcher.Source install-launcher
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Could not install the optional Start menu launcher; use sitrails launch."
    }
} finally {
    $env:UV_TOOL_BIN_DIR = $previousBin
}

Write-Host ""
Write-Host "Sitrails installed. Nothing has been started."
Write-Host "Open Sitrails from the Start menu, or run:"
Write-Host "& '$binDirectory\sitrails.exe' launch"