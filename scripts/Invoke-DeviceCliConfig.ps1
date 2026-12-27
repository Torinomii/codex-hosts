#requires -Version 7.2

<#
.SYNOPSIS
Preview an ordered DCFOS NAT plan through a new Codex Hosts MCP process.
.DESCRIPTION
By default this validates syntax offline. -Apply uses the target and jump
hosts' call approval settings. A separate -PromptOnly run checks mode
transitions without sending rule changes. No automatic retry or save.
Pass the command array in memory. Do not include secrets.
#>
[CmdletBinding(DefaultParameterSetName = 'Plan')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Alias,

    [Parameter(Mandatory, ParameterSetName = 'Plan')]
    [ValidateNotNullOrEmpty()]
    [string[]] $Commands,

    [Parameter(Mandatory, ParameterSetName = 'Probe')]
    [switch] $PromptOnly,

    [Parameter(ParameterSetName = 'Probe')]
    [ValidatePattern('\A[A-Za-z0-9._-]+\z')]
    [string] $Vrouter,

    [switch] $Apply,
    [string] $ExecutablePath
)

$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -eq 'Probe') {
    $Commands = @('configure')
    if ($Vrouter) {
        # Only name a vrouter whose existence was verified read-only.
        $Commands += 'ip vrouter "{0}"' -f $Vrouter
    }
    $Commands += 'end'
}
$result = & (Join-Path $PSScriptRoot 'Invoke-DeviceMcp.ps1') -ExecutablePath $ExecutablePath -Tool exec_cli_config -ToolArguments @{
    alias = $Alias
    commands = $Commands
    apply = $Apply.IsPresent
    connect_timeout_ms = 15000
    command_timeout_ms = 60000
}
$result | ConvertTo-Json -Depth 12
$expected = if ($Apply) { 'ok' } else { 'preview' }
if ($result.status -ne $expected -or ($Apply -and $result.completed -ne $Commands.Count)) { exit 1 }
exit 0
