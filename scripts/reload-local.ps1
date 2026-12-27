#requires -Version 7.2
<#
.SYNOPSIS
Rebuild Codex Hosts cleanly even while running MCP/GUI processes lock the old executable,
so supervisor-backed MCP sessions hot-reload automatically on their next idle tool call.
.DESCRIPTION
Windows NTFS allows renaming an in-use executable in place. This script moves any locked
codex-hosts.exe aside as *.old-* before invoking cargo build, cleans up unlocked previous
*.old-* files, optionally keeps target\release\codex-hosts.exe in sync, and prints the new
binary version, SHA-256, and capabilities.
#>
[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$CodexHome,
    [switch]$Check,
    [bool]$SyncPlainRelease = $true
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) { throw 'This script requires Windows and PowerShell 7.2+.' }
$RepositoryRoot = [IO.Path]::GetFullPath($RepositoryRoot, (Get-Location).Path)
if (-not $CodexHome) {
    $CodexHome = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.codex' }
}

function Move-LockedExecutableAside([string]$ExePath) {
    $dir = Split-Path -Parent $ExePath
    $leaf = Split-Path -Leaf $ExePath
    if (Test-Path -LiteralPath $dir -PathType Container) {
        Get-ChildItem -LiteralPath $dir -Filter "$leaf.old-*" -File -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -notmatch '^codex-hosts\.exe\.old-\d{14}-[0-9a-f]{6}$') { return }
            try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop } catch {}
        }
    }
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $null }
    try {
        $stream = [IO.File]::Open($ExePath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $stream.Dispose()
        return $null
    } catch {
        $backup = Join-Path $dir ("$leaf.old-" + (Get-Date -Format 'yyyyMMddHHmmss') + '-' + ([Guid]::NewGuid().ToString('N').Substring(0, 6)))
        Move-Item -LiteralPath $ExePath -Destination $backup -ErrorAction Stop
        Write-Host "Moved locked executable aside: $backup"
        return $backup
    }
}

function Restore-MovedExecutable([string]$BackupPath, [string]$ExePath) {
    if ($BackupPath -and (Test-Path -LiteralPath $BackupPath -PathType Leaf)) {
        try {
            if (Test-Path -LiteralPath $ExePath -PathType Leaf) {
                $failed = "$ExePath.failed-$([Guid]::NewGuid().ToString('N'))"
                Move-Item -LiteralPath $ExePath -Destination $failed -ErrorAction Stop
                Write-Warning "Kept failed build output at $failed"
            }
            Move-Item -LiteralPath $BackupPath -Destination $ExePath -ErrorAction Stop
            Write-Host "Restored previous executable after failure: $ExePath"
        } catch {
            Write-Warning "Could not restore previous executable from $BackupPath to ${ExePath}: $($_.Exception.Message)"
        }
    }
}

$targetDir = Join-Path $RepositoryRoot 'target'
$releaseExe = Join-Path $targetDir 'x86_64-pc-windows-msvc\release\codex-hosts.exe'
$movedRelease = $null

Push-Location -LiteralPath $RepositoryRoot
try {
    if ($Check) {
        & (Join-Path $RepositoryRoot 'scripts\check.ps1')
        if ($LASTEXITCODE -ne 0) { throw "Checks failed (exit $LASTEXITCODE)." }
    }
    $movedRelease = Move-LockedExecutableAside $releaseExe
    & cargo build --locked --release --target x86_64-pc-windows-msvc --target-dir $targetDir
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)." }
    if (-not (Test-Path -LiteralPath $releaseExe -PathType Leaf)) {
        throw "Expected build output missing: $releaseExe"
    }
    $version = (& $releaseExe --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $version) { throw 'Build version check failed.' }
    $caps = (& $releaseExe --capabilities | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $caps) { throw 'Build capabilities check failed.' }
    $metadata = $caps | ConvertFrom-Json -AsHashtable
    if ($metadata.name -ne 'codex-hosts' -or $version -ne "codex-hosts $($metadata.version)") {
        throw 'Inconsistent build metadata.'
    }
    $newHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $releaseExe).Hash.ToLowerInvariant()
} catch {
    Restore-MovedExecutable $movedRelease $releaseExe
    throw
} finally {
    Pop-Location
}

$plainReleaseDir = Join-Path $targetDir 'release'
$plainReleaseExe = Join-Path $plainReleaseDir 'codex-hosts.exe'
if ($SyncPlainRelease -and (Test-Path -LiteralPath $plainReleaseDir -PathType Container)) {
    $movedPlain = $null
    $stage = "$plainReleaseExe.stage-$([Guid]::NewGuid().ToString('N'))"
    try {
        # A Cargo executable may be hard-linked to a different build artifact.
        # Replace the directory entry only after verifying a private copy.
        [IO.File]::Copy($releaseExe, $stage)
        $plainHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $stage).Hash.ToLowerInvariant()
        if ($plainHash -ne $newHash) { throw 'Synced target\release\codex-hosts.exe SHA-256 mismatch.' }
        $movedPlain = Move-LockedExecutableAside $plainReleaseExe
        [IO.File]::Move($stage, $plainReleaseExe, $true)
    } catch {
        Restore-MovedExecutable $movedPlain $plainReleaseExe
        throw
    } finally {
        if (Test-Path -LiteralPath $stage -PathType Leaf) {
            Remove-Item -LiteralPath $stage -Force
        }
    }
}

$skillExe = Join-Path $CodexHome 'skills\codex-hosts\bin\codex-hosts.exe'
$skillPointsHere = $false
if (Test-Path -LiteralPath $skillExe -PathType Leaf) {
    $skillHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $skillExe).Hash.ToLowerInvariant()
    $skillPointsHere = ($skillHash -eq $newHash)
}

Write-Host "Built:        $releaseExe"
Write-Host "Version:      $version"
Write-Host "SHA-256:      $newHash"
Write-Host "Skill synced: $skillPointsHere ($skillExe)"
Write-Host "Capabilities: $caps"
if ($skillPointsHere) {
    Write-Host 'Active supervisor-backed --mcp sessions will hot-reload automatically on their next idle tool call.'
    Write-Host 'Open GUI windows will show a local new-build restart option in the version popover.'
} else {
    Write-Warning "Installed Skill executable does not match this build. Run scripts/install-local-skill.ps1 to link it."
}
