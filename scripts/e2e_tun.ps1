# End-to-end test of the TUN client on Windows (Linux and macOS: scripts/e2e_tun.sh). Run as administrator, with
# wintun.dll beside tauwave.exe.
#
#   pwsh scripts/e2e_tun.ps1 -Tauedge path\to\tauwave.exe
#
# Runs `tauedge run` with a TUN inbound that routes only a few prefixes into the device, never the default route:
#   1.1.1.1/32, 1.0.0.1/32  Cloudflare, which serves HTTPS on those addresses with IP SANs
#   192.0.2.53/32           TEST-NET-1: a DNS server that exists nowhere, answered by dns_hijack
# and checks that
#   1. curl https://1.1.1.1/cdn-cgi/trace works, the route to 1.1.1.1 is the device's, and the node logged the
#      session;
#   2. a DNS query to 192.0.2.53 is answered through the hijack and its upstreams;
#   3. Ctrl-C (sent to the node's own console) stops it with status 0, and the adapter and its routes are gone.
# Everything is printed when a check fails.
param(
    [Parameter(Mandatory = $true)] [string] $Tauedge
)

$ErrorActionPreference = 'Continue'
$Tauedge = (Resolve-Path $Tauedge).Path
$adapter = 'tauEDGE-e2e'
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$work = Join-Path $base ("tauedge-e2e-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
$config = Join-Path $work 'client-e2e.toml'
$log = Join-Path $work 'tauedge.log'
$stdout = Join-Path $work 'tauedge.out'
$script:failures = 0
$process = $null # the node
$shell = $null   # cmd.exe around it

function Fail([string] $message)
{
    Write-Host "FAIL: $message"
    $script:failures++
}

function Show-Diagnostics
{
    Write-Host "---- tauedge log ($log)"
    if (Test-Path $log) { Get-Content $log }
    if (Test-Path $stdout) { Get-Content $stdout }
    Write-Host '---- adapters and routes'
    Get-NetAdapter | Format-Table -AutoSize Name, InterfaceDescription, ifIndex, Status | Out-String | Write-Host
    Get-NetRoute -AddressFamily IPv4 | Format-Table -AutoSize DestinationPrefix, NextHop, InterfaceAlias, RouteMetric |
        Out-String | Write-Host
}

function Route-Interface([string] $address)
{
    try
    {
        Find-NetRoute -RemoteIPAddress $address -ErrorAction Stop | Where-Object { $_.InterfaceAlias } |
            Select-Object -First 1 -ExpandProperty InterfaceAlias
    }
    catch
    {
        ''
    }
}

function Finish
{
    if ($shell -and -not $shell.HasExited)
    {
        & taskkill.exe /T /F /PID $shell.Id 2>&1 | Out-Null
    }
    if ($script:failures -ne 0)
    {
        Show-Diagnostics
        Write-Host "$($script:failures) check(s) failed"
        exit 1
    }
    Write-Host 'end-to-end TUN client test passed'
    exit 0
}

# Sends CTRL_C_EVENT to the console of process $Id from a separate PowerShell, which detaches from its own console,
# attaches to the target's and ignores the event itself. The node runs in a console of its own (cmd.exe started
# through the shell, below); if that console turns out to hold more than cmd, the node and this sender, it is shared
# with the CI job, and the event is not sent (exit code 1000 + the number of processes).
$ctrlC = Join-Path $work 'send-ctrl-c.ps1'
@'
param([int] $Id)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ConsoleControl
{
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool AttachConsole(uint processId);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint GetConsoleProcessList(uint[] list, uint count);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint group);
    public static int SendCtrlC(uint processId)
    {
        FreeConsole();
        if (!AttachConsole(processId)) { return Marshal.GetLastWin32Error(); }
        uint[] list = new uint[64];
        uint attached = GetConsoleProcessList(list, (uint)list.Length);
        if (attached > 3) { FreeConsole(); return 1000 + (int)attached; }
        SetConsoleCtrlHandler(IntPtr.Zero, true);
        if (!GenerateConsoleCtrlEvent(0, 0)) { return Marshal.GetLastWin32Error(); }
        System.Threading.Thread.Sleep(1000);
        FreeConsole();
        return 0;
    }
}
"@
exit [ConsoleControl]::SendCtrlC([uint32] $Id)
'@ | Set-Content -Path $ctrlC -Encoding UTF8

@"
[node]
id = "e2e"
roles = ["client"]

[log]
level = "debug"

[[inbound]]
tag = "tun-e2e"
type = "tun"
interface_name = "$adapter"
mtu = 9000
address = ["10.96.0.1/30"]
route_address = ["1.1.1.1/32", "1.0.0.1/32", "192.0.2.53/32"]
dns_hijack = ["8.8.8.8", "1.1.1.1"]

[[outbound]]
tag = "direct"
type = "direct"
bind_interface = "auto"
connect_timeout = "10s"
"@ | Set-Content -Path $config -Encoding UTF8

Write-Host '== tauedge check'
& $Tauedge check -c $config
if ($LASTEXITCODE -ne 0)
{
    Fail 'tauedge check rejected the configuration'
    Finish
}

Write-Host '== tauedge run'
# Through the shell, so the node gets a (hidden) console of its own and the Ctrl-C below reaches only it; cmd.exe
# redirects the log and passes the node's exit code on.
$start = New-Object System.Diagnostics.ProcessStartInfo
$start.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
$start.Arguments = "/d /s /c `"`"$Tauedge`" run -c `"$config`" 1>`"$stdout`" 2>`"$log`"`""
$start.UseShellExecute = $true
$start.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
$shell = [System.Diagnostics.Process]::Start($start)
# The node itself, for its exit code (cmd.exe's own after a Ctrl-C is not the node's). Reading Handle keeps the
# process handle open, so ExitCode stays readable after it exits.
for ($i = 0; $i -lt 50 -and -not $process; $i++)
{
    $child = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($shell.Id)" |
        Where-Object { $_.Name -eq [IO.Path]::GetFileName($Tauedge) } | Select-Object -First 1
    if ($child)
    {
        $process = Get-Process -Id $child.ProcessId -ErrorAction SilentlyContinue
        if ($process) { $null = $process.Handle }
    }
    if (-not $process) { Start-Sleep -Milliseconds 100 }
}
$up = $false
for ($i = 0; $i -lt 100 -and $process; $i++)
{
    if ((Test-Path $log) -and (Select-String -Path $log -Pattern 'direct sockets leave through' -Quiet)) { $up = $true; break }
    if ($process.HasExited) { break }
    Start-Sleep -Milliseconds 200
}
if (-not $up -or $process.HasExited)
{
    Fail 'the node did not come up'
    Finish
}

Write-Host '== 1. HTTPS to 1.1.1.1 through the adapter'
$via = Route-Interface '1.1.1.1'
Write-Host "route to 1.1.1.1: $via"
if ($via -ne $adapter) { Fail "1.1.1.1 is routed through '$via', not $adapter" }
$trace = $null
for ($attempt = 1; $attempt -le 3 -and -not $trace; $attempt++)
{
    # --ssl-no-revoke: Schannel's revocation lookup is not what this tests.
    $trace = & curl.exe -sS --max-time 20 --ssl-no-revoke https://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -ne 0) { Write-Host "curl attempt $attempt failed"; $trace = $null; Start-Sleep -Seconds 1 }
}
$trace | Write-Host
if (-not ($trace -match '^ip=')) { Fail 'curl https://1.1.1.1/cdn-cgi/trace did not answer' }
if (-not (Select-String -Path $log -Pattern 'tun-e2e tcp .* -> 1\.1\.1\.1:443' -Quiet))
{
    Fail 'the node did not log a TCP session to 1.1.1.1:443'
}

Write-Host '== 2. DNS to 192.0.2.53, answered by the hijack'
$via = Route-Interface '192.0.2.53'
if ($via -ne $adapter) { Fail "192.0.2.53 is routed through '$via', not $adapter" }
$answer = $null
for ($attempt = 1; $attempt -le 3 -and -not $answer; $attempt++)
{
    try
    {
        $answer = Resolve-DnsName -Name example.com -Type A -Server 192.0.2.53 -DnsOnly -NoHostsFile -ErrorAction Stop |
            Where-Object { $_.Type -eq 'A' }
    }
    catch
    {
        Write-Host "DNS attempt ${attempt}: $_"
    }
}
if ($answer) { $answer | Format-Table -AutoSize Name, IPAddress | Out-String | Write-Host }
else { Fail 'no DNS answer from 192.0.2.53' }
if (-not (Select-String -Path $log -Pattern 'tun-e2e udp .* -> 192\.0\.2\.53:53' -Quiet))
{
    Fail 'the node did not log the DNS session'
}

Write-Host '== 3. Ctrl-C'
& pwsh -NoProfile -NonInteractive -File $ctrlC -Id $process.Id
if ($LASTEXITCODE -ne 0) { Fail "sending Ctrl-C failed (Win32 error $LASTEXITCODE)" }
if (-not $process.WaitForExit(20000))
{
    Fail 'the node did not stop within 20 s of Ctrl-C'
    Finish
}
$process.WaitForExit() # flushes the exit code
Write-Host "exit status $($process.ExitCode)"
if ($process.ExitCode -ne 0) { Fail "the node exited with status $($process.ExitCode) after Ctrl-C" }
if (-not (Select-String -Path $log -Pattern 'stopped after' -Quiet)) { Fail 'the node did not log its shutdown' }
if (Get-NetAdapter -Name $adapter -ErrorAction SilentlyContinue) { Fail "adapter $adapter still exists" }
$via = Route-Interface '1.1.1.1'
Write-Host "route to 1.1.1.1 after stop: $via"
if ($via -eq $adapter) { Fail "1.1.1.1 is still routed through $adapter" }
Get-Content $log -Tail 5
Finish
