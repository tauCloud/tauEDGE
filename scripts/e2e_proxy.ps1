# End-to-end test of the local proxy node on Windows (Linux and macOS: scripts/e2e_proxy.sh). No administrator
# rights needed.
#
#   pwsh scripts/e2e_proxy.ps1 -Tauedge path\to\tauwave.exe
#
# Runs `tauedge run` with a mixed inbound on 127.0.0.1 (a port the system picks, read from the log), a rule sending
# example.org to `block`, and a [dns] section with 1.1.1.1, then checks that
#   1. curl through socks5h:// and http:// reaches https://1.1.1.1/cdn-cgi/trace and, by name (resolved by the
#      node's DNS client), https://www.cloudflare.com/cdn-cgi/trace;
#   2. example.org is blocked;
#   3. adding a second inbound to the file starts it (Windows has no SIGHUP: the file watch reloads), and curl
#      works through it;
#   4. Ctrl-C (sent to the node's own console) stops it with status 0.
# Everything is printed when a check fails.
param(
    [Parameter(Mandatory = $true)] [string] $Tauedge
)

$ErrorActionPreference = 'Continue'
$Tauedge = (Resolve-Path $Tauedge).Path
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$work = Join-Path $base ("tauedge-e2e-proxy-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
$config = Join-Path $work 'proxy-e2e.toml'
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

function Finish
{
    if ($shell -and -not $shell.HasExited)
    {
        & taskkill.exe /T /F /PID $shell.Id 2>&1 | Out-Null
    }
    if ($script:failures -ne 0)
    {
        Write-Host "---- tauedge log ($log)"
        if (Test-Path $log) { Get-Content $log }
        if (Test-Path $stdout) { Get-Content $stdout }
        Write-Host "---- configuration ($config)"
        if (Test-Path $config) { Get-Content $config }
        Write-Host "$($script:failures) check(s) failed"
        exit 1
    }
    Write-Host 'end-to-end proxy test passed'
    exit 0
}

# The port inbound $Tag listens on, once the log says so (10 s at most); empty otherwise.
function Wait-Port([string] $Tag)
{
    for ($i = 0; $i -lt 50; $i++)
    {
        if (Test-Path $log)
        {
            $found = Select-String -Path $log -Pattern "${Tag}: [a-z]+ inbound listening on 127\.0\.0\.1:(\d+)" |
                Select-Object -Last 1
            if ($found) { return $found.Matches[0].Groups[1].Value }
        }
        if ($process.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    return ''
}

# curl through proxy $Proxy to $Url, three attempts; checks the trace answered.
function Check-Trace([string] $Proxy, [string] $Url)
{
    $trace = $null
    for ($attempt = 1; $attempt -le 3 -and -not $trace; $attempt++)
    {
        # --ssl-no-revoke: Schannel's revocation lookup is not what this tests.
        $trace = & curl.exe -sS --max-time 20 --ssl-no-revoke -x $Proxy $Url
        if ($LASTEXITCODE -ne 0) { Write-Host "curl -x $Proxy $Url attempt $attempt failed"; $trace = $null; Start-Sleep -Seconds 1 }
    }
    $trace | Where-Object { $_ -match '^(h|ip)=' } | Write-Host
    if (-not ($trace -match '^ip=')) { Fail "curl -x $Proxy $Url did not answer" }
}

# Sends CTRL_C_EVENT to the console of process $Id (see scripts/e2e_tun.ps1).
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

@'
[node]
id = "e2e-proxy"
roles = ["client"]

[log]
level = "debug"

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"

[[outbound]]
tag = "direct"
type = "direct"
connect_timeout = "10s"

[[outbound]]
tag = "block"
type = "block"

[[route.rules]]
domain_suffix = ["example.org"]
outbound = "block"

[[dns.servers]]
tag = "cloudflare"
address = "1.1.1.1"
'@ | Set-Content -Path $config -Encoding UTF8

Write-Host '== tauedge check'
& $Tauedge check -c $config
if ($LASTEXITCODE -ne 0)
{
    Fail 'tauedge check rejected the configuration'
    Finish
}

Write-Host '== tauedge run'
# Through the shell, so the node gets a (hidden) console of its own and the Ctrl-C below reaches only it.
$start = New-Object System.Diagnostics.ProcessStartInfo
$start.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
$start.Arguments = "/d /s /c `"`"$Tauedge`" run -c `"$config`" 1>`"$stdout`" 2>`"$log`"`""
$start.UseShellExecute = $true
$start.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
$shell = [System.Diagnostics.Process]::Start($start)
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
if (-not $process)
{
    Fail 'the node did not start'
    Finish
}
$port = Wait-Port 'mixed-in'
if (-not $port)
{
    Fail 'the node did not come up'
    Finish
}
Write-Host "mixed inbound on 127.0.0.1:$port"

Write-Host '== 1. curl through the mixed inbound'
foreach ($proxy in @("socks5h://127.0.0.1:$port", "http://127.0.0.1:$port"))
{
    Check-Trace $proxy 'https://1.1.1.1/cdn-cgi/trace'
    Check-Trace $proxy 'https://www.cloudflare.com/cdn-cgi/trace'
}
if (-not (Select-String -Path $log -Pattern 'mixed-in tcp .* -> www\.cloudflare\.com:443' -Quiet))
{
    Fail 'the node did not log a session to www.cloudflare.com'
}

Write-Host '== 2. a blocked domain'
foreach ($proxy in @("socks5h://127.0.0.1:$port", "http://127.0.0.1:$port"))
{
    & curl.exe -sS --max-time 20 --ssl-no-revoke -x $proxy https://example.org/ 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { Fail "example.org was not blocked ($proxy)" }
}
if (-not (Select-String -Path $log -Pattern 'blocked by outbound "block"' -Quiet)) { Fail 'the node did not log the blocked session' }

Write-Host '== 3. reload: a second inbound'
@'

[[inbound]]
tag = "socks-2"
type = "socks"
listen = "127.0.0.1:0"
'@ | Add-Content -Path $config -Encoding UTF8
$second = Wait-Port 'socks-2'
if (-not $second)
{
    Fail 'the file change did not start the second inbound'
}
else
{
    Write-Host "second inbound on 127.0.0.1:$second"
    Check-Trace "socks5h://127.0.0.1:$second" 'https://www.cloudflare.com/cdn-cgi/trace'
}

Write-Host '== 4. Ctrl-C'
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
if (-not (Select-String -Path $log -Pattern 'tauwave stopped' -Quiet)) { Fail 'the node did not log its shutdown' }
Get-Content $log -Tail 5
Finish
