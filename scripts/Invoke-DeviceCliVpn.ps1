#requires -Version 7.2

<#
.SYNOPSIS
Preview fixed DCFOS VPN help or a single-target candidate offline.
.DESCRIPTION
-RequestHelp requests a fixed context-help topic without pressing Enter after ?.
-Apply requires -SyntaxVerified and a fresh matching device help response.
Both modes use the saved target and jump hosts' call approval settings.
Use -SyntaxVerified only after checking the exact syntax for that firmware.
Session IDs must be a single positive decimal integer through 4294967295.
Fresh session help must contain just one matching numeric range or the
exact NUMBER field with the description "Session ID value".
.EXAMPLE
./scripts/Invoke-DeviceCliVpn.ps1 -Alias offline-fixture -ClearTopic clear_session_id -Target '42'
Preview one session ID offline. A preview does not verify firmware syntax.
.EXAMPLE
./scripts/Invoke-DeviceCliVpn.ps1 -Alias offline-fixture -HelpTopic clear_isakmp_sa
Preview the exact help keys without opening an SSH connection.
.EXAMPLE
./scripts/Invoke-DeviceCliVpn.ps1 -Alias offline-fixture -HelpTopic clear_isakmp_sa_after_ip
Preview the fixed documentation address followed by a space and ?. This is help only.
.EXAMPLE
./scripts/Invoke-DeviceCliVpn.ps1 -Alias offline-fixture -ClearTopic clear_isakmp_sa -Target '192.0.2.8'
Preview a single IKE peer candidate. No device is contacted.
.EXAMPLE
./scripts/Invoke-DeviceCliVpn.ps1 -Alias offline-fixture -ClearTopic clear_ipsec_sa -Target '0x20'
Keep hexadecimal SA identifiers quoted. Session IDs accept only decimal digits.
#>
[CmdletBinding(DefaultParameterSetName = 'Help')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Alias,

    [Parameter(Mandatory, ParameterSetName = 'Help')]
    [ValidateSet('clear_isakmp_sa','clear_isakmp_sa_after_ip','clear_ipsec_sa','show_session','show_session_id','clear_session','clear_session_id')]
    [string] $HelpTopic,

    [Parameter(ParameterSetName = 'Help')]
    [switch] $RequestHelp,

    [Parameter(Mandatory, ParameterSetName = 'Clear')]
    [ValidateSet('clear_isakmp_sa','clear_ipsec_sa','clear_session_id')]
    [string] $ClearTopic,

    [Parameter(Mandatory, ParameterSetName = 'Clear')]
    [ValidateNotNullOrEmpty()]
    [string] $Target,

    [Parameter(ParameterSetName = 'Clear')]
    [switch] $SyntaxVerified,

    [Parameter(ParameterSetName = 'Clear')]
    [switch] $Apply,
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
    $result = & $transport -ExecutablePath $ExecutablePath -Tool exec_cli_clear -ToolArguments @{
        alias = $Alias
        topic = $ClearTopic.ToLowerInvariant()
        target = $Target
        apply = $Apply.IsPresent
        syntax_verified = $SyntaxVerified.IsPresent
    }
    $expected = if ($Apply) { 'ok' } else { 'preview' }
}
$result | ConvertTo-Json -Depth 12
if ($result.status -ne $expected) { exit 1 }
exit 0
