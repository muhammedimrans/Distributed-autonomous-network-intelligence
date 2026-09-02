# =============================================================================
# Zero Protocol Node Installer for Windows — installs from a pre-built GitHub
# Release binary. Does NOT require git, a Rust toolchain, or repository
# source access — only the compiled zero.exe and its checksum, both
# published as public release assets.
#
# Run via PowerShell as Administrator:
#   .\install.ps1 -Role guard|mix|exit [-Version vX.Y.Z] [-BindAddr 0.0.0.0:PORT]
# =============================================================================
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("guard", "mix", "exit")]
    [string]$Role,
    [string]$Version = "latest",
    [string]$BindAddr = ""
)

$ErrorActionPreference = "Stop"
$GitHubRepo = "muhammedimrans/Distributed-autonomous-network-intelligence"

# 1. Verify administrative privileges
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "This installer must be run as Administrator. Open PowerShell as Administrator and run again."
    exit 1
}

$Port = switch ($Role) {
    "guard" { 9001 }
    "mix"   { 9002 }
    "exit"  { 9004 }
}
if ([string]::IsNullOrEmpty($BindAddr)) { $BindAddr = "0.0.0.0:$Port" }

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "   Zero Protocol Node Installer" -ForegroundColor Cyan
Write-Host "   Role: $Role   Bind: $BindAddr   Version: $Version" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

# 2. Resolve the release tag via the GitHub Releases API — no git needed
Write-Host "[1/7] Resolving release..." -ForegroundColor Yellow
if ($Version -eq "latest") {
    $ReleaseUrl = "https://api.github.com/repos/$GitHubRepo/releases/latest"
} else {
    $ReleaseUrl = "https://api.github.com/repos/$GitHubRepo/releases/tags/$Version"
}
try {
    $Release = Invoke-RestMethod -Uri $ReleaseUrl -Headers @{ "User-Agent" = "zero-protocol-installer" }
} catch {
    Write-Error "Failed to resolve a release from $ReleaseUrl. Check that a tagged release has been published and that this host has network access to api.github.com."
    exit 1
}
$Tag = $Release.tag_name

$AssetName = "zero-$Tag-windows-x86_64.zip"
$DownloadUrl = "https://github.com/$GitHubRepo/releases/download/$Tag/$AssetName"
$ChecksumUrl = "https://github.com/$GitHubRepo/releases/download/$Tag/SHA256SUMS.txt"

# 3. Setup directories
$InstallDir = "C:\Program Files\ZeroProtocol"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TempDir = Join-Path $env:TEMP "zero-install-$Tag"
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

# 4. Download and verify
Write-Host "[2/7] Downloading $AssetName ($Tag)..." -ForegroundColor Yellow
$ZipPath = Join-Path $TempDir $AssetName
$ChecksumPath = Join-Path $TempDir "SHA256SUMS.txt"
try {
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $ZipPath
    Invoke-WebRequest -Uri $ChecksumUrl -OutFile $ChecksumPath
} catch {
    Write-Error "Failed to download release assets from $DownloadUrl"
    exit 1
}

Write-Host "[3/7] Verifying checksum..." -ForegroundColor Yellow
$ExpectedLine = Select-String -Path $ChecksumPath -Pattern ([regex]::Escape($AssetName))
if (-not $ExpectedLine) {
    Write-Error "No checksum entry found for $AssetName in SHA256SUMS.txt — refusing to install an unverified binary."
    exit 1
}
$ExpectedHash = ($ExpectedLine.Line -split '\s+')[0]
$ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
if ($ActualHash -ne $ExpectedHash.ToLower()) {
    Write-Error "Checksum mismatch for $AssetName (expected $ExpectedHash, got $ActualHash) — refusing to install."
    exit 1
}

# 5. Extract and install (zero.exe + wintun.dll must sit next to each other —
# zero.exe loads wintun.dll from its own directory)
Write-Host "[4/7] Installing to $InstallDir..." -ForegroundColor Yellow
Expand-Archive -Path $ZipPath -DestinationPath $TempDir -Force
Copy-Item (Join-Path $TempDir "bin\zero.exe") -Destination $InstallDir -Force
Copy-Item (Join-Path $TempDir "bin\wintun.dll") -Destination $InstallDir -Force
Remove-Item $TempDir -Recurse -Force

$ExePath = Join-Path $InstallDir "zero.exe"

# 6. Add to system PATH
$CurrentPath = [Environment]::GetEnvironmentVariable("Path", [EnvironmentVariableTarget]::Machine)
if ($CurrentPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$CurrentPath;$InstallDir", [EnvironmentVariableTarget]::Machine)
}

# 7. Run the real installer. Identity key-at-rest protection on Windows uses
# DPAPI automatically (tied to the account running this command) — there is
# no passphrase environment variable to set, unlike Linux.
Write-Host "[5/7] Running 'zero.exe node install --type $Role --bind $BindAddr'..." -ForegroundColor Yellow
& $ExePath node install --type $Role --bind $BindAddr
if ($LASTEXITCODE -ne 0) {
    Write-Error "zero.exe node install failed (exit code $LASTEXITCODE)"
    exit 1
}

# 8. Open the firewall port
Write-Host "[6/7] Opening Windows Firewall UDP port $Port..." -ForegroundColor Yellow
New-NetFirewallRule -DisplayName "Zero Protocol Node ($Role)" `
    -Direction Inbound -LocalPort $Port -Protocol UDP -Action Allow `
    -ErrorAction SilentlyContinue | Out-Null

# 9. Register a Scheduled Task so the node survives reboots and restarts on
# failure — there is no native Windows Service wrapper in this codebase, so
# Task Scheduler is the supported persistence mechanism for this installer.
#
# IMPORTANT: this must run as the SAME user account that just ran
# `node install` above, not SYSTEM. Identity keys were just DPAPI-encrypted
# under this user's profile, and node.toml was written to
# %USERPROFILE%\.zero_protocol under this same account — a task running as
# SYSTEM would look in SYSTEM's own profile instead and find nothing.
# LogonType S4U lets the task start at boot as this user without needing
# them logged in and without storing a password.
Write-Host "[7/7] Registering scheduled task 'ZeroProtocol-$Role'..." -ForegroundColor Yellow
$TaskName = "ZeroProtocol-$Role"
$CurrentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$Action = New-ScheduledTaskAction -Execute $ExePath -Argument "node $BindAddr --type $Role"
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType S4U -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable -DontStopOnIdleEnd -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger `
    -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "=================================================================" -ForegroundColor Green
Write-Host "   Installation Complete" -ForegroundColor Green
Write-Host "   Role:      $Role" -ForegroundColor Green
Write-Host "   Bind:      $BindAddr" -ForegroundColor Green
Write-Host "   Executable: $ExePath" -ForegroundColor Green
Write-Host "   Config:    $env:USERPROFILE\.zero_protocol\node.toml" -ForegroundColor Green
Write-Host "   Task:      $TaskName (schtasks /query /tn `"$TaskName`")" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
