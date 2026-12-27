#requires -Version 7.2
# Shared transport for typed device wrappers. The server validates
# the input schema and the saved host policy. Never retry a failed request.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('exec_cli_config','ssh_cli_help','exec_cli_clear','ssh_cli_trace_check')]
    [string] $Tool,
    [Parameter(Mandatory)]
    [hashtable] $ToolArguments,
    [string] $ExecutablePath
)
$ErrorActionPreference = 'Stop'
$startInfo = [System.Diagnostics.ProcessStartInfo]::new()
if (-not $ExecutablePath) { $ExecutablePath = Join-Path $PSScriptRoot '..\target\debug\codex-hosts.exe' }
$startInfo.FileName = (Get-Item -LiteralPath $ExecutablePath).FullName
$startInfo.ArgumentList.Add('--mcp')
$startInfo.UseShellExecute = $false
$startInfo.CreateNoWindow = $true
$startInfo.RedirectStandardInput = $true
$startInfo.RedirectStandardOutput = $true
$startInfo.RedirectStandardError = $true
$startInfo.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
$startInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
if (-not $startInfo.Environment.ContainsKey('CODEX_HOSTS_DATA_DIR')) {
    $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\Local' }
    $startInfo.Environment['CODEX_HOSTS_DATA_DIR'] = Join-Path $localAppData 'CodexHosts'
}
if (-not $startInfo.Environment.ContainsKey('CODEX_HOSTS_NO_HOT_RELOAD')) {
    $startInfo.Environment['CODEX_HOSTS_NO_HOT_RELOAD'] = '1'
}

function Invoke-DeviceMcpRequest {
    param([int] $Id, [string] $Method, [hashtable] $Parameters)
    $request = @{ jsonrpc = '2.0'; method = $Method; params = $Parameters }
    if ($Id) { $request.id = $Id }
    $server.StandardInput.WriteLine(($request | ConvertTo-Json -Depth 10 -Compress))
    $server.StandardInput.Flush()
    if (-not $Id) { return }
    do {
        # PowerShell 7.2 runs on .NET 6, before the cancellable ReadLineAsync overload.
        $line = $server.StandardOutput.ReadLineAsync().WaitAsync($deadline.Token).GetAwaiter().GetResult()
        if ($null -eq $line) { throw 'MCP closed without a reply. Check device state before further action.' }
        $reply = $line | ConvertFrom-Json -AsHashtable -Depth 24
    } until (-not $reply.ContainsKey('method') -and $reply['id'] -is [long] -and $reply['id'] -eq $Id)
    if ($reply['error']) { throw "MCP request failed ($($reply.error.code)). Do not replay." }
    $reply.result
}

$server = [System.Diagnostics.Process]::Start($startInfo)
$drain = $server.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
$deadline = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(10))
try {
    $initialized = Invoke-DeviceMcpRequest 1 'initialize' @{
        protocolVersion = '2025-06-18'
        capabilities = @{}
        clientInfo = @{ name = 'codex-hosts-device'; version = '1.0' }
    }
    Invoke-DeviceMcpRequest 0 'notifications/initialized' @{}
    $tools = Invoke-DeviceMcpRequest 2 'tools/list' @{}
    Write-Verbose ("{0} {1} / {2} tools / {3}" -f $initialized.serverInfo.title, $initialized.serverInfo.version, $tools.tools.Count, $startInfo.FileName)
    if ($tools.tools.name -notcontains $Tool) { throw "Rebuild Codex Hosts with $Tool support first." }
    $reply = Invoke-DeviceMcpRequest 3 'tools/call' @{ name = $Tool; arguments = $ToolArguments }
    if (-not $reply['structuredContent']) { throw 'Missing structured MCP result. Check state before further action.' }
    if ($reply['isError'] -and $reply.structuredContent.status -ne 'error') {
        throw 'Inconsistent MCP failure. Check device state before further action.'
    }
    $reply.structuredContent
} finally {
    try {
        try { $server.StandardInput.Close() } catch [IO.IOException] {}
        if (-not $server.WaitForExit(3000)) {
            try { $server.Kill() } catch [InvalidOperationException] {}
            if (-not $server.WaitForExit(3000)) { throw 'MCP did not exit. Check device state before further action.' }
        }
        if ($drain.IsCompleted) { $null = $drain.GetAwaiter().GetResult() }
    } finally {
        $deadline.Dispose()
        $server.Dispose()
    }
}
