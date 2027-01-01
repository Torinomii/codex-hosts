# Runs offline checks with fake CLI processes inside a hermetic test sandbox,
# stopping at the first failure.
# The real 1Password app is used only by the explicitly selected op-live step.
# op-live only: CODEX_HOSTS_OP_LIVE (process or user environment) is
# <op.exe>|<account id>|<vault id>; the vault contains the p0-fake-host fixture.
#
#   .\scripts\check.ps1                # format, lint, test, dependency & isolation guards
#   .\scripts\check.ps1 -Step test     # one step
#   .\scripts\check.ps1 -Step op-live  # real 1Password listing and item read
#   .\scripts\check.ps1 -Fix           # apply cargo fmt instead of checking it

param(
    [ValidateSet('all', 'format', 'lint', 'test', 'op-live', 'guard')]
    [string] $Step = 'all',
    [switch] $Fix
)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Get-HostStoreCanary([string] $RealDir) {
    $state = [ordered]@{}
    if ([string]::IsNullOrWhiteSpace($RealDir) -or -not (Test-Path -LiteralPath $RealDir)) {
        return $state
    }
    foreach ($name in @('hosts.json', 'hosts.json.bak', 'hosts.lock', 'credentials.lock', 'hosts.journal.json', 'test-keyring.json')) {
        $p = Join-Path $RealDir $name
        if (Test-Path -LiteralPath $p) {
            $item = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
            if ($null -ne $item) {
                $state[$name] = "$($item.Length):$($item.LastWriteTimeUtc.Ticks)"
            }
        }
    }
    return $state
}

$steps = [ordered]@{
    format = { if ($Fix) { cargo fmt --all } else { cargo fmt --all --check } }
    lint   = { cargo clippy --locked --all-targets -- -D warnings }
    # --no-fail-fast reports every failing test target, not only the first.
    # Tests run inside an isolated temporary sandbox with ambient secret vars
    # scrubbed and a before/after canary check against %LOCALAPPDATA%\CodexHosts.
    test   = {
        $sandboxDir = Join-Path ([IO.Path]::GetTempPath()) ("codex-hosts-check-sandbox-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $sandboxDir -Force | Out-Null

        $realDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            Join-Path $env:LOCALAPPDATA 'CodexHosts'
        } else {
            ''
        }
        $liveAppRunning = @(Get-Process -Name 'codex-hosts' -ErrorAction SilentlyContinue).Count -gt 0
        $canaryBefore = Get-HostStoreCanary $realDir

        $managedVars = @(
            'CODEX_HOSTS_TEST_SANDBOX',
            'CODEX_HOSTS_DATA_DIR',
            'CODEX_HOSTS_ISOLATED_TEST',
            'BW_SESSION',
            'CODEX_HOSTS_BW_PASSWORD',
            'OP_SERVICE_ACCOUNT_TOKEN',
            'CODEX_HOSTS_OP_LIVE',
            'CODEX_HOSTS_LOG',
            'SSH_AUTH_SOCK'
        )
        $savedVars = @{}
        foreach ($varName in $managedVars) {
            $savedVars[$varName] = [Environment]::GetEnvironmentVariable($varName, 'Process')
            Remove-Item "Env:$varName" -ErrorAction SilentlyContinue
        }

        try {
            $env:CODEX_HOSTS_TEST_SANDBOX = '1'
            $env:CODEX_HOSTS_DATA_DIR = $sandboxDir

            cargo build --locked --examples
            if ($LASTEXITCODE -eq 0) {
                cargo test --locked --all-targets --no-fail-fast
            }
            $testExit = $LASTEXITCODE

            if (-not [string]::IsNullOrWhiteSpace($realDir)) {
                $leakedKeyring = Join-Path $realDir 'test-keyring.json'
                if (Test-Path -LiteralPath $leakedKeyring) {
                    throw "Test penetration detected: $leakedKeyring was created in the real user data directory!"
                }
                if (-not $liveAppRunning) {
                    $canaryAfter = Get-HostStoreCanary $realDir
                    $beforeJson = $canaryBefore | ConvertTo-Json -Compress
                    $afterJson = $canaryAfter | ConvertTo-Json -Compress
                    if ($beforeJson -ne $afterJson) {
                        throw "Test penetration detected: real user store $realDir changed during offline tests! Before=$beforeJson After=$afterJson"
                    }
                }
            }
            $global:LASTEXITCODE = $testExit
        } finally {
            foreach ($varName in $managedVars) {
                $prev = $savedVars[$varName]
                if ($null -eq $prev) {
                    Remove-Item "Env:$varName" -ErrorAction SilentlyContinue
                } else {
                    [Environment]::SetEnvironmentVariable($varName, $prev, 'Process')
                }
            }
            if (Test-Path -LiteralPath $sandboxDir) {
                Remove-Item -LiteralPath $sandboxDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
    guard  = {
        & "$PSScriptRoot\check-dependency-direction.ps1"
        if ($LASTEXITCODE -eq 0) {
            & "$PSScriptRoot\check-test-isolation.ps1"
        }
    }
}
$defaultSteps = @($steps.Keys)
$steps['op-live'] = {
    $previous = $env:CODEX_HOSTS_OP_LIVE
    $config = if ([string]::IsNullOrWhiteSpace($previous)) {
        [Environment]::GetEnvironmentVariable('CODEX_HOSTS_OP_LIVE', 'User')
    } else {
        $previous
    }
    if ([string]::IsNullOrWhiteSpace($config)) {
        throw 'The manual live 1Password test needs CODEX_HOSTS_OP_LIVE=<op.exe>|<account id>|<vault id>, the 1Password app and the p0-fake-host test fixture.'
    }
    try {
        $env:CODEX_HOSTS_OP_LIVE = $config
        & cargo test --locked --bin codex-hosts onepassword::tests::live_listing_and_item_read -- --ignored --exact --test-threads=1 --nocapture 2>&1 |
            Tee-Object -Variable liveOutput
        $liveExit = $LASTEXITCODE
        if ($liveExit -eq 0 -and ($liveOutput -join "`n") -notmatch '(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored;') {
            throw 'The manual live 1Password test did not run and pass exactly once.'
        }
        $global:LASTEXITCODE = $liveExit
    } finally {
        if ($null -eq $previous) {
            Remove-Item Env:CODEX_HOSTS_OP_LIVE -ErrorAction SilentlyContinue
        } else {
            $env:CODEX_HOSTS_OP_LIVE = $previous
        }
    }
}

$selected = if ($Step -eq 'all') { $defaultSteps } else { @($Step) }
foreach ($name in $selected) {
    Write-Host "==> $name" -ForegroundColor Cyan
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $global:LASTEXITCODE = 0
    & $steps[$name]
    if ($LASTEXITCODE -ne 0) {
        Write-Host "==> $name failed (exit $LASTEXITCODE) after $([int]$timer.Elapsed.TotalSeconds) s" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "==> $name passed in $([int]$timer.Elapsed.TotalSeconds) s" -ForegroundColor Green
}
