#requires -Version 7.2

<#
.SYNOPSIS
Preview fixed DCFOS execution-mode help or validate a proposed IPv4/UDP filter offline.
.DESCRIPTION
-RequestHelp requests fixed keys on a dedicated SSH PTY without Enter.
-Verify only reads show debug and show dp filter. Neither operation enters
configuration mode, answers pagers, starts traces, removes filters or reads logs.
An empty baseline is insufficient proof of exclusive ownership or safe expiry.
.NOTES
The wrapper starts a new local debug MCP process. Build it once with
cargo build --locked --offline --bin codex-hosts
The preview never checks a saved host. When explicitly requested, both
network operations honor the saved target and jump-host approval settings
and use the usual SSH host-key checks.

Only status=checked with both booleans present describes a complete
readback. A false value means occupied or unrecognized. A missing result,
error or timeout leaves the state unknown. can_start remains false even
when both checks are empty. Neither the script nor the MCP tool can start
basic tracing or remove a filter. Do not substitute a global debug command.
.EXAMPLE
./scripts/Invoke-DeviceCliTrace.ps1 -Alias offline-fixture -HelpTopic debug_dp_filter_proto
Returns an offline preview of the keys for protocol help.
.EXAMPLE
./scripts/Invoke-DeviceCliTrace.ps1 -Alias offline-fixture -SrcIp 192.0.2.1 -DstIp 198.51.100.1 -DstPort 4500
Validates one proposed filter locally. No connection or trace is started.
#>
[CmdletBinding(DefaultParameterSetName = 'Help')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Alias,

    [Parameter(Mandatory, ParameterSetName = 'Help')]
    [ValidateSet('debug','debug_dp','debug_dp_filter','debug_dp_filter_proto','debug_dp_basic',
                 'undebug_dp','undebug_dp_filter','undebug_dp_filter_id','undebug_dp_basic',
                 'show_dp','show_debug','show_logging','show_logging_debug')]
    [string] $HelpTopic,

    [Parameter(ParameterSetName = 'Help')]
    [switch] $RequestHelp,

    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [ValidateNotNullOrEmpty()]
    [string] $SrcIp,
    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [ValidateNotNullOrEmpty()]
    [string] $DstIp,
    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [ValidateSet('500','4500')]
    [string] $DstPort,
    [Parameter(ParameterSetName = 'Check')]
    [switch] $Verify,
    [string] $ExecutablePath
)
$ErrorActionPreference = 'Stop'
$transport = Join-Path $PSScriptRoot 'Invoke-DeviceMcp.ps1'
if ($PSCmdlet.ParameterSetName -eq 'Help') {
    $result = & $transport -ExecutablePath $ExecutablePath -Tool ssh_cli_help -ToolArguments @{
        alias = $Alias
        topic = $HelpTopic.ToLowerInvariant()
        request = $RequestHelp.IsPresent
    }
    $expected = if ($RequestHelp) { 'ok' } else { 'preview' }
} else {
    $result = & $transport -ExecutablePath $ExecutablePath -Tool ssh_cli_trace_check -ToolArguments @{
        alias = $Alias
        src_ip = $SrcIp
        dst_ip = $DstIp
        dst_port = [int] $DstPort
        proto = 'udp'
        verify = $Verify.IsPresent
    }
    $expected = if ($Verify) { 'checked' } else { 'preview' }
}
$result | ConvertTo-Json -Depth 12
if ($result.status -ne $expected) { exit 1 }
exit 0
