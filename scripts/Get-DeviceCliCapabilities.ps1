#requires -Version 7.2
<#
.SYNOPSIS
Inspect local Codex Hosts executables without launching them or reading host data.
.DESCRIPTION
Reports static build markers, PE product version and SHA-256. This does not
identify a process that was started before the executable was replaced.
For a running MCP client check its cached initialize.serverInfo.title.
#>
[CmdletBinding()]
param(
    [string[]] $ExecutablePath = @(
        (Join-Path $PSScriptRoot '..\target\debug\codex-hosts.exe'),
        (Join-Path $PSScriptRoot '..\target\release\codex-hosts.exe'),
        (Join-Path $PSScriptRoot '..\target\x86_64-pc-windows-msvc\release\codex-hosts.exe'),
        (Join-Path $PSScriptRoot '..\skill\codex-hosts\bin\codex-hosts.exe')
    )
)
$ErrorActionPreference = 'Stop'
foreach ($path in $ExecutablePath) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Write-Warning "Missing executable $path"
        continue
    }
    $file = Get-Item -LiteralPath $path
    $binary = if ($file.LinkType -eq 'SymbolicLink') { $file.ResolveLinkTarget($true) } else { $file }
    if (-not $binary -or -not $binary.Exists) {
        Write-Warning "Missing executable target for $path"
        continue
    }
    $bytes = [IO.File]::ReadAllBytes($binary.FullName)
    $ascii = [Text.Encoding]::Latin1.GetString($bytes)
    [pscustomobject]@{
        Path = $file.FullName
        Target = $binary.FullName
        Version = $binary.VersionInfo.ProductVersion
        Sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
        DeviceCli = if ($ascii.Contains('device-cli/2')) { 'device-cli/2' } else { 'not advertised' }
        StepOutcomes = $ascii.Contains('possibly_executed') -and $ascii.Contains('may_have_applied')
        CloseDiagnostics = $ascii.Contains('prompt_settling') -and $ascii.Contains('terminal bytes')
        LogDateIncludeNoMatch = $ascii.Contains('log_date_include_no_match') -and $ascii.Contains('log_filter_result')
        TraceReadback = $ascii.Contains('ssh_cli_trace_check')
    }
}
