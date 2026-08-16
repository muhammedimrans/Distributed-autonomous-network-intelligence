# =============================================================================
# Zero Protocol Node Official 1-Line Installer for Windows
# Run via PowerShell (Administrator):
#   irm https://get.zeroprotocol.net/install.ps1 | iex
# =============================================================================
param(
    [string]$Role = "mix",
    [string]$Version = "latest"
)

$ErrorActionPreference = "Stop"

# 1. Verify Administrative Privileges
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "This installer must be run as Administrator. Please open PowerShell as Administrator and run again."
    exit 1
}

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "   Zero Protocol v3.0 Node Automated Installer for Windows" -ForegroundColor Cyan
Write-Host "   Target Role: $Role" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

# 2. Setup Directories
$InstallDir = "C:\Program Files\ZeroProtocol"
$DataDir = "C:\ProgramData\ZeroProtocol"
$ConfigFile = "$DataDir\node.toml"
$ExePath = "$InstallDir\zero-node.exe"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\keys" | Out-Null

# 3. Download Windows Binary
$GitHubRepo = "your-org/zero-protocol-releases"
if ($Version -eq "latest") {
    $DownloadUrl = "https://github.com/$GitHubRepo/releases/latest/download/zero-node-latest-windows-x86_64.zip"
} else {
    $DownloadUrl = "https://github.com/$GitHubRepo/releases/download/$Version/zero-node-$Version-windows-x86_64.zip"
}

$TempZip = "$env:TEMP\zero-node.zip"
Write-Host "[1/4] Downloading Zero Protocol binary from $DownloadUrl..." -ForegroundColor Yellow
try {
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempZip
} catch {
    Write-Error "Failed to download binary from $DownloadUrl. Check release asset existence."
    exit 1
}

Write-Host "[2/4] Extracting files to $InstallDir..." -ForegroundColor Yellow
Expand-Archive -Path $TempZip -DestinationPath "$env:TEMP\zero-pkg" -Force
Copy-Item "$env:TEMP\zero-pkg\bin\zero-node.exe" -Destination $ExePath -Force
Remove-Item $TempZip, "$env:TEMP\zero-pkg" -Recurse -Force

# 4. Generate Configuration File
if (-not (Test-Path $ConfigFile)) {
    Write-Host "[3/4] Generating default node configuration..." -ForegroundColor Yellow
    
    $Port = switch ($Role) {
        "guard" { 9001 }
        "mix"   { 9002 }
        "exit"  { 9004 }
        default { 9002 }
    }

    $ConfigContent = @"
# Zero Protocol Node Configuration (Windows)
[identity]
role = "$Role"
bind_addr = "0.0.0.0:$Port"
key_dir = "C:\\ProgramData\\ZeroProtocol\\keys"

[consensus]
dirauth_endpoints = [
  "198.51.100.10:8000",
  "203.0.113.20:8000",
  "192.0.2.30:8000"
]

[privacy]
default_level = 3
constant_rate_padding = true

[transport]
udp_enabled = true
quic_enabled = true
tls_cover_enabled = true
"@
    Set-Content -Path $ConfigFile -Value $ConfigContent
}

# 5. Add to System PATH & Open Firewall Port
Write-Host "[4/4] Configuring Windows Firewall & System PATH..." -ForegroundColor Yellow

$CurrentPath = [Environment]::GetEnvironmentVariable("Path", [EnvironmentVariableTarget]::Machine)
if ($CurrentPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$CurrentPath;$InstallDir", [EnvironmentVariableTarget]::Machine)
}

# Open Firewall Port
New-NetFirewallRule -DisplayName "Zero Protocol Node ($Role)" `
    -Direction Inbound `
    -LocalPort $Port `
    -Protocol UDP `
    -Action Allow `
    -ErrorAction SilentlyContinue | Out-Null

Write-Host "=================================================================" -ForegroundColor Green
Write-Host "   Installation Completed Successfully!" -ForegroundColor Green
Write-Host "   Executable: $ExePath" -ForegroundColor Green
Write-Host "   Config:     $ConfigFile" -ForegroundColor Green
Write-Host "   To start manually: zero-node --config `"$ConfigFile`"" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
