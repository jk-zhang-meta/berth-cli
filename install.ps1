#Requires -Version 5.1
<#
.SYNOPSIS
    Berth (bh) Windows one-liner installer.

.DESCRIPTION
    Downloads, SHA-256 verifies, and installs berth.exe, bh.exe, berth-vmhost.exe,
    and berth-bridge.exe into %USERPROFILE%\.local\bin, ensures User PATH includes
    the install directory, and registers/starts the persistent warm-VM host service
    (`berth vm service install`).

.EXAMPLE
    irm https://raw.githubusercontent.com/jk-zhang-meta/berth-cli/main/install.ps1 | iex

.EXAMPLE
    .\install.ps1 -Version v8.9.0
#>
[CmdletBinding()]
param(
    [string]$Version = $env:VERSION,
    [string]$Dest = $(if ($env:DEST) { $env:DEST } else { Join-Path $env:USERPROFILE ".local\bin" }),
    [string]$Owner = $(if ($env:OWNER) { $env:OWNER } else { "jk-zhang-meta" }),
    [string]$Repo = $(if ($env:REPO) { $env:REPO } else { "berth-cli" }),
    [switch]$NoVerify,
    [switch]$NoService,
    [switch]$NoPath,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Write-Info([string]$Message) {
    Write-Host "-> $Message" -ForegroundColor Cyan
}

function Write-Ok([string]$Message) {
    Write-Host "[OK] $Message" -ForegroundColor Green
}

function Write-Warn([string]$Message) {
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Resolve-BerthReleaseVersion([string]$OwnerName, [string]$RepoName, [string]$RequestedVersion) {
    if (-not [string]::IsNullOrWhiteSpace($RequestedVersion)) {
        if ($RequestedVersion.StartsWith("v")) {
            return $RequestedVersion
        }
        return "v$RequestedVersion"
    }
    $apiUrl = "https://api.github.com/repos/$OwnerName/$RepoName/releases/latest"
    $headers = @{ "User-Agent" = "berth-installer-ps1" }
    Write-Info "Resolving latest release from $apiUrl"
    $resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get
    if (-not $resp.tag_name) {
        throw "GitHub Releases API returned no tag_name for $OwnerName/$RepoName"
    }
    return [string]$resp.tag_name
}

function Copy-BinarySafe([string]$SourcePath, [string]$TargetPath, [bool]$AllowStageOnLock) {
    if (-not (Test-Path -LiteralPath $SourcePath)) {
        throw "Expected binary missing from release archive: $SourcePath"
    }
    $stageTmp = "$TargetPath.tmp.$PID"
    Copy-Item -LiteralPath $SourcePath -Destination $stageTmp -Force
    try {
        Move-Item -LiteralPath $stageTmp -Destination $TargetPath -Force
        # Remove any stale staged `.new` binary so it can never downgrade a fresh install.
        if (Test-Path -LiteralPath "$TargetPath.new") {
            Remove-Item -LiteralPath "$TargetPath.new" -Force -ErrorAction SilentlyContinue
        }
        return $true
    }
    catch {
        if ($AllowStageOnLock -and (Test-Path -LiteralPath $stageTmp)) {
            $stagedPath = "$TargetPath.new"
            try {
                Move-Item -LiteralPath $stageTmp -Destination $stagedPath -Force
                Write-Warn "Target is in use ($TargetPath); atomically staged updated binary at $stagedPath without disrupting active VMs."
                return $false
            }
            catch {
                if (Test-Path -LiteralPath $stageTmp) {
                    Remove-Item -LiteralPath $stageTmp -Force -ErrorAction SilentlyContinue
                }
                throw
            }
        }
        if (Test-Path -LiteralPath $stageTmp) {
            Remove-Item -LiteralPath $stageTmp -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Ensure-UserPathContains([string]$DirPath) {
    $normTarget = $DirPath.TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
        $entries = @($currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.TrimEnd('\').Equals($normTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyPresent = $true
            break
        }
    }
    if (-not $alreadyPresent) {
        $newUserPath = if ($entries.Count -gt 0) { (@($entries) + @($normTarget)) -join ';' } else { $normTarget }
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        Write-Ok "Added $normTarget to User PATH"
    }
    $sessionEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($env:PATH)) {
        $sessionEntries = @($env:PATH.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.TrimEnd('\').Equals($normTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:PATH = "$normTarget;$env:PATH"
    }
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("berth-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $resolvedTag = Resolve-BerthReleaseVersion -OwnerName $Owner -RepoName $Repo -RequestedVersion $Version
    $targetTriple = "x86_64-pc-windows-gnu"
    $archiveName = "berth-$targetTriple.zip"
    $baseUrl = "https://github.com/$Owner/$Repo/releases/download/$resolvedTag"
    $archiveUrl = "$baseUrl/$archiveName"
    $shaUrl = "$archiveUrl.sha256"

    $archivePath = Join-Path $tmpDir $archiveName
    $shaPath = Join-Path $tmpDir "$archiveName.sha256"

    Write-Info "Downloading $archiveUrl"
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing

    if (-not $NoVerify) {
        Write-Info "Verifying SHA-256 checksum from $shaUrl"
        Invoke-WebRequest -Uri $shaUrl -OutFile $shaPath -UseBasicParsing
        $shaLine = (Get-Content -LiteralPath $shaPath -Raw).Trim()
        $expectedHash = ($shaLine -split '\s+')[0].ToLowerInvariant()
        if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
            throw "Malformed SHA-256 checksum file: $shaLine"
        }
        $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 verification failed! Expected $expectedHash, got $actualHash"
        }
        Write-Ok "Checksum verified ($($actualHash.Substring(0, 16))...)"
    }
    else {
        Write-Warn "Skipping checksum verification (-NoVerify)"
    }

    $extractDir = Join-Path $tmpDir "extract"
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

    New-Item -ItemType Directory -Path $Dest -Force | Out-Null

    $berthSrc = Join-Path $extractDir "berth.exe"
    $vmhostSrc = Join-Path $extractDir "berth-vmhost.exe"
    $bridgeSrc = Join-Path $extractDir "berth-bridge.exe"

    # Fail closed if the release archive is missing any required Windows binary.
    foreach ($req in @($berthSrc, $vmhostSrc, $bridgeSrc)) {
        if (-not (Test-Path -LiteralPath $req)) {
            throw "Release archive $archiveName is incomplete: missing required binary $(Split-Path -Leaf $req)"
        }
    }

    $berthDst = Join-Path $Dest "berth.exe"
    $bhDst = Join-Path $Dest "bh.exe"
    $vmhostDst = Join-Path $Dest "berth-vmhost.exe"
    $bridgeDst = Join-Path $Dest "berth-bridge.exe"

    $berthInstalled = Copy-BinarySafe -SourcePath $berthSrc -TargetPath $berthDst -AllowStageOnLock $true
    $bhInstalled = Copy-BinarySafe -SourcePath $berthSrc -TargetPath $bhDst -AllowStageOnLock $true
    $bridgeInstalled = Copy-BinarySafe -SourcePath $bridgeSrc -TargetPath $bridgeDst -AllowStageOnLock $true
    $vmhostInstalled = Copy-BinarySafe -SourcePath $vmhostSrc -TargetPath $vmhostDst -AllowStageOnLock $true
    if ($berthInstalled -and $bhInstalled -and $bridgeInstalled -and $vmhostInstalled) {
        Write-Ok "Installed Berth binaries to $Dest"
    }
    else {
        Write-Warn "One or more in-use binaries in $Dest were deferred to *.new; stop berth-vmhost.exe once active sessions finish and re-run 'berth vm service install' to promote them."
    }

    if (-not $NoPath) {
        Ensure-UserPathContains -DirPath $Dest
    }

    $skipService = $NoService -or ($env:BERTH_NO_VM_SERVICE -eq "1")
    if (-not $skipService -and -not $berthInstalled) {
        Write-Warn "berth.exe is currently in use and was staged at $berthDst.new; close all running berth.exe/bh.exe processes and re-run this installer to complete upgrade & service registration."
    }
    elseif (-not $skipService) {
        Write-Info "Installing persistent warm-VM host service (BerthVmHost)"
        try {
            $isInteractive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
            $svcArgs = @("vm", "service", "install")
            if ($isInteractive) {
                $svcArgs += "--elevate"
            }
            else {
                $svcArgs += "--no-elevate"
            }
            $svcOut = (& $berthDst @svcArgs 2>&1 | Out-String)
            $svcExit = $LASTEXITCODE
            if (-not [string]::IsNullOrWhiteSpace($svcOut)) {
                Write-Host $svcOut.TrimEnd()
            }
            if ($svcExit -ne 0) {
                Write-Warn "berth vm service install exited with code $svcExit (run in an elevated PowerShell if Administrator privileges are required)"
            }
            elseif ($svcOut -match '(?i)warning:|installed=false|reachable=false') {
                Write-Warn "Persistent warm-VM host service registered with warnings (check output above)"
            }
            else {
                Write-Ok "Persistent warm-VM host service configured"
            }
        }
        catch {
            Write-Warn "Warm-VM host service setup deferred: $_"
        }
    }
    else {
        Write-Info "Skipping warm-VM host service setup (-NoService / BERTH_NO_VM_SERVICE=1)"
    }

    $verOut = & $berthDst --version 2>&1
    Write-Host ""
    Write-Ok "Berth installed: $verOut"
    Write-Host "  Binaries:      $Dest\{berth.exe, bh.exe, berth-vmhost.exe, berth-bridge.exe}"
    if (-not $vmhostInstalled -and (Test-Path -LiteralPath "$vmhostDst.new")) {
        Write-Host "  Note:          When active sessions finish, stop the old berth-vmhost.exe and re-run 'berth vm service install' to auto-promote berth-vmhost.exe.new"
    }
    Write-Host "  Next steps:    bh login | bh vm init | bh vm service status | bh claude"
}
finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
