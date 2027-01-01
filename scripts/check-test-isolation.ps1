# Static guard enforcing test isolation (anti-penetration) and architecture boundaries.
#
# Prevents automated tests from silently penetrating the developer's live
# Windows Credential Manager, %LOCALAPPDATA%\CodexHosts store, tray, or stale
# retired CLI protocols.
#
# Run from the repository root: .\scripts\check-test-isolation.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$failures = [System.Collections.Generic.List[string]]::new()

function Add-Failure([string] $Message) {
    $failures.Add($Message)
}

# 1. No file outside src/credentials.rs may instantiate keyring::Entry directly.
Get-ChildItem -Path (Join-Path $repo 'src') -Recurse -Filter '*.rs' | ForEach-Object {
    $rel = $_.FullName.Substring($repo.Length + 1).Replace('\', '/')
    if ($rel -eq 'src/credentials.rs') { return }
    $hits = Select-String -Path $_.FullName -Pattern 'keyring::Entry|Entry::new\('
    foreach ($hit in $hits) {
        Add-Failure "${rel}:$($hit.LineNumber): direct keyring::Entry access bypasses credentials sandbox"
    }
}

# 2. src/credentials.rs must route store/load/delete through test_keyring under #[cfg(test)].
$credText = Get-Content -Raw -LiteralPath (Join-Path $repo 'src\credentials.rs')
foreach ($needle in @('mod test_keyring', 'test_keyring::store', 'test_keyring::load', 'test_keyring::delete')) {
    if ($credText -notmatch [regex]::Escape($needle)) {
        Add-Failure "src/credentials.rs: missing required test sandbox hook '$needle'"
    }
}

# 3. src/storage.rs must isolate data_directory() under #[cfg(test)] and fail closed in sandboxed binaries.
$storageText = Get-Content -Raw -LiteralPath (Join-Path $repo 'src\storage.rs')
foreach ($needle in @('fn test_sandbox_active()', 'fn test_fallback_data_dir()', 'CODEX_HOSTS_TEST_SANDBOX')) {
    if ($storageText -notmatch [regex]::Escape($needle)) {
        Add-Failure "src/storage.rs: missing required anti-penetration guard '$needle'"
    }
}

# 4. No duplicate child-process isolation harnesses outside src/test_support.rs.
Get-ChildItem -Path (Join-Path $repo 'src') -Recurse -Filter '*.rs' | ForEach-Object {
    $rel = $_.FullName.Substring($repo.Length + 1).Replace('\', '/')
    if ($rel -eq 'src/test_support.rs') { return }
    $hits = Select-String -Path $_.FullName -Pattern '\.env\("CODEX_HOSTS_ISOLATED_TEST",\s*"1"\)'
    foreach ($hit in $hits) {
        Add-Failure "${rel}:$($hit.LineNumber): duplicate CODEX_HOSTS_ISOLATED_TEST=1 harness; use crate::test_support::run_isolated"
    }
}

# 5. No retired --tool-request / --tool-result protocol flags in tracked scripts or local tests/ harnesses.
$scriptRoots = @(
    (Join-Path $repo 'scripts'),
    (Join-Path $repo 'tests')
) | Where-Object { Test-Path -LiteralPath $_ }

foreach ($root in $scriptRoots) {
    Get-ChildItem -Path $root -Recurse -File | Where-Object {
        $_.Extension -in '.ps1', '.rs', '.py', '.sh', '.cmd' -and $_.Name -ne 'check-test-isolation.ps1'
    } | ForEach-Object {
        $rel = $_.FullName.Substring($repo.Length + 1).Replace('\', '/')
        $hits = Select-String -Path $_.FullName -Pattern '--tool-request|--tool-result'
        foreach ($hit in $hits) {
            Add-Failure "${rel}:$($hit.LineNumber): uses retired file-protocol flag (--tool-request/--tool-result); migrate to --mcp"
        }
    }
}

# 6. Verify test_support.rs exists and scrubs ambient secret variables.
$supportPath = Join-Path $repo 'src\test_support.rs'
if (-not (Test-Path -LiteralPath $supportPath)) {
    Add-Failure 'src/test_support.rs: missing unified test sandbox module'
} else {
    $supportText = Get-Content -Raw -LiteralPath $supportPath
    foreach ($var in @('BW_SESSION', 'CODEX_HOSTS_BW_PASSWORD', 'OP_SERVICE_ACCOUNT_TOKEN', 'CODEX_HOSTS_OP_LIVE')) {
        if ($supportText -notmatch [regex]::Escape($var)) {
            Add-Failure "src/test_support.rs: must scrub ambient secret env var '$var'"
        }
    }
}

# 7. Architecture size guard rails: prevent God-files (>2500 prod lines) and
# mega-functions (>400 prod lines) from growing back.
$maxProdFileLines = 2500
$maxProdFnLines = 400
Get-ChildItem -Path (Join-Path $repo 'src') -Recurse -Filter '*.rs' | Where-Object {
    $_.Name -notmatch 'tests\.rs$'
} | ForEach-Object {
    $rel = $_.FullName.Substring($repo.Length + 1).Replace('\', '/')
    $lines = Get-Content -LiteralPath $_.FullName
    $prodEnd = $lines.Count
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*#\[cfg\(test\)\]' -and ($i + 1 -lt $lines.Count) -and $lines[$i + 1] -match '^\s*mod\s+') {
            $prodEnd = $i
            break
        }
    }
    if ($prodEnd -gt $maxProdFileLines) {
        Add-Failure "${rel}: production section is $prodEnd lines (limit: $maxProdFileLines); split into focused submodules"
    }
    $fnStarts = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $prodEnd; $i++) {
        if ($lines[$i] -match '^\s{0,4}(pub(\([^)]+\))?\s+)?(async\s+)?fn\s+([a-zA-Z0-9_]+)') {
            $fnStarts.Add([pscustomobject]@{ Line = $i + 1; Name = $Matches[4] })
        }
    }
    for ($j = 0; $j -lt $fnStarts.Count; $j++) {
        $start = $fnStarts[$j].Line
        $end = if ($j + 1 -lt $fnStarts.Count) { $fnStarts[$j + 1].Line - 1 } else { $prodEnd }
        $len = $end - $start + 1
        if ($len -gt $maxProdFnLines) {
            Add-Failure "${rel}:${start}: function '$($fnStarts[$j].Name)' is $len lines (limit: $maxProdFnLines); decompose into helpers"
        }
    }
}

# 8. Keep durable source comments free of patch-round chatter (`// Round N`).
Get-ChildItem -Path (Join-Path $repo 'src') -Recurse -Filter '*.rs' | ForEach-Object {
    $rel = $_.FullName.Substring($repo.Length + 1).Replace('\', '/')
    $hits = Select-String -Path $_.FullName -Pattern '^\s*//.*\bRound\s+\d+'
    foreach ($hit in $hits) {
        Add-Failure "${rel}:$($hit.LineNumber): replace patch-round comment chatter with a direct invariant description"
    }
}

if ($failures.Count -gt 0) {
    foreach ($failure in $failures) {
        Write-Host "FAIL $failure" -ForegroundColor Red
    }
    exit 1
}

Write-Host 'OK   test-isolation: hermetic sandbox, architecture size limits, and comment hygiene verified'
