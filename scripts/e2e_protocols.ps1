# End-to-end test of the protocol servers and clients on Windows (Linux and macOS: scripts/e2e_protocols.sh). No
# administrator rights needed.
#
#   pwsh scripts/e2e_protocols.ps1 -Tauedge path\to\tauwave.exe
#
# For each of anytls, vless (over TLS) and hysteria2 it runs two nodes with `tauedge run`:
#   - a server: the protocol inbound on 127.0.0.1 (a port the system picks, read from the log) with the test
#     certificate, in front of a direct outbound;
#   - a client: a mixed inbound on 127.0.0.1 in front of the protocol outbound pointing at the server;
# then checks that
#   1. curl through the client's mixed inbound (socks5h:// and http://) reaches https://1.1.1.1/cdn-cgi/trace and,
#      by name (resolved by the server), https://www.cloudflare.com/cdn-cgi/trace;
#   2. the server logged the session with the protocol's inbound;
#   3. Ctrl-C (sent to each node's own console) stops both with status 0.
# The vless server also runs a REALITY inbound borrowing www.cloudflare.com:443: a plain TLS client (curl) gets the
# real site through it. Everything is printed when a check fails.
param(
    [Parameter(Mandatory = $true)] [string] $Tauedge
)

$ErrorActionPreference = 'Continue'
$Tauedge = (Resolve-Path $Tauedge).Path
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
# TOML basic strings take forward slashes as they are; backslashes would be escapes.
$tlsDir = (Join-Path $root 'edge\tests\data\tls').Replace('\', '/')
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$work = Join-Path $base ("tauedge-e2e-protocols-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
$script:failures = 0
$script:nodes = @() # @{ Name; Shell; Process; Log }

function Fail([string] $message)
{
    Write-Host "FAIL: $message"
    $script:failures++
}

function Stop-All
{
    foreach ($node in $script:nodes)
    {
        if ($node.Shell -and -not $node.Shell.HasExited)
        {
            & taskkill.exe /T /F /PID $node.Shell.Id 2>&1 | Out-Null
        }
    }
    $script:nodes = @()
}

function Finish
{
    Stop-All
    if ($script:failures -ne 0)
    {
        foreach ($file in Get-ChildItem -Path $work -File)
        {
            Write-Host "---- $($file.FullName)"
            Get-Content $file.FullName
        }
        Write-Host "$($script:failures) check(s) failed"
        exit 1
    }
    Write-Host 'end-to-end protocol test passed'
    exit 0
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

# Starts `tauedge run -c $Config` through cmd.exe, so the node gets a (hidden) console of its own and a Ctrl-C reaches
# only it. Returns the node, or $null when it did not start.
function Start-Node([string] $Name, [string] $Config)
{
    $log = Join-Path $work "$Name.log"
    $stdout = Join-Path $work "$Name.out"
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $start.Arguments = "/d /s /c `"`"$Tauedge`" run -c `"$Config`" 1>`"$stdout`" 2>`"$log`"`""
    $start.UseShellExecute = $true
    $start.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $shell = [System.Diagnostics.Process]::Start($start)
    $process = $null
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
    $node = @{ Name = $Name; Shell = $shell; Process = $process; Log = $log }
    $script:nodes += $node
    if (-not $process) { return $null }
    return $node
}

# The port inbound $Tag of $Node listens on, once its log says so (10 s at most); empty otherwise.
function Wait-Port($Node, [string] $Tag)
{
    for ($i = 0; $i -lt 50; $i++)
    {
        if (Test-Path $Node.Log)
        {
            $found = Select-String -Path $Node.Log -Pattern "${Tag}: [a-z0-9]+ inbound listening on 127\.0\.0\.1:(\d+)" |
                Select-Object -Last 1
            if ($found) { return $found.Matches[0].Groups[1].Value }
        }
        if ($Node.Process.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    return ''
}

# Ctrl-C to $Node, then its exit status must be 0.
function Stop-Node($Node)
{
    & pwsh -NoProfile -NonInteractive -File $ctrlC -Id $Node.Process.Id
    if ($LASTEXITCODE -ne 0) { Fail "sending Ctrl-C to $($Node.Name) failed (Win32 error $LASTEXITCODE)" }
    if (-not $Node.Process.WaitForExit(20000))
    {
        Fail "$($Node.Name) did not stop within 20 s of Ctrl-C"
        return
    }
    $Node.Process.WaitForExit() # flushes the exit code
    if ($Node.Process.ExitCode -ne 0) { Fail "$($Node.Name) exited with status $($Node.Process.ExitCode) after Ctrl-C" }
    if (-not (Select-String -Path $Node.Log -Pattern 'tauwave stopped' -Quiet)) { Fail "$($Node.Name) did not log its shutdown" }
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

$uuid = (& $Tauedge generate uuid | Select-Object -First 1)
$keys = & $Tauedge generate reality-keypair
$realityPrivate = ($keys | Where-Object { $_ -match '^PrivateKey: ' } | ForEach-Object { $_.Substring(12) })
$realityShortId = ($keys | Where-Object { $_ -match '^ShortId: ' } | ForEach-Object { $_.Substring(9) })
if (-not $uuid -or -not $realityPrivate -or -not $realityShortId)
{
    Fail 'tauedge generate printed no key material'
    Finish
}

$serverTls = @"

[inbound.tls]
certificate_path = "$tlsDir/localhost.pem"
key_path = "$tlsDir/localhost.key"
"@
$clientTls = "tls = { server_name = `"localhost`", certificate_path = `"$tlsDir/ca.pem`" }"

$servers = @{
    anytls = @"
[[inbound]]
tag = "anytls-in"
type = "anytls"
listen = "127.0.0.1:0"
users = [{ name = "e2e", password = "e2e-anytls" }]
$serverTls
"@
    vless = @"
[[inbound]]
tag = "vless-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{ name = "e2e", uuid = "$uuid" }]
$serverTls

[[inbound]]
tag = "reality-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{ name = "e2e", uuid = "$uuid", flow = "xtls-rprx-vision" }]

[inbound.reality]
dest = "www.cloudflare.com:443"
server_names = ["www.cloudflare.com"]
private_key = "$realityPrivate"
short_id = ["$realityShortId"]
"@
    hysteria2 = @"
[[inbound]]
tag = "hysteria2-in"
type = "hysteria2"
listen = "127.0.0.1:0/udp"
users = [{ name = "e2e", password = "e2e-hysteria2" }]
obfs = { type = "salamander", password = "e2e-obfs" }
$serverTls
"@
}

function Client-Outbound([string] $Protocol, [string] $Port)
{
    switch ($Protocol)
    {
        'anytls' { return "[[outbound]]`ntag = `"proxy`"`ntype = `"anytls`"`nserver = `"127.0.0.1:$Port`"`npassword = `"e2e-anytls`"`n$clientTls`n" }
        'vless' { return "[[outbound]]`ntag = `"proxy`"`ntype = `"vless`"`nserver = `"127.0.0.1:$Port`"`nuuid = `"$uuid`"`ntls = { enabled = true, server_name = `"localhost`", certificate_path = `"$tlsDir/ca.pem`" }`n" }
        'hysteria2' { return "[[outbound]]`ntag = `"proxy`"`ntype = `"hysteria2`"`nserver = `"127.0.0.1:$Port`"`npassword = `"e2e-hysteria2`"`nobfs = { type = `"salamander`", password = `"e2e-obfs`" }`n$clientTls`n" }
    }
}

foreach ($protocol in @('anytls', 'vless', 'hysteria2'))
{
    Write-Host "==== $protocol"
    $serverConfig = Join-Path $work "$protocol-server.toml"
    $clientConfig = Join-Path $work "$protocol-client.toml"
    @"
[node]
id = "e2e-$protocol-server"
roles = ["server"]

[log]
level = "debug"

$($servers[$protocol])

[[outbound]]
tag = "direct"
type = "direct"
"@ | Set-Content -Path $serverConfig -Encoding UTF8
    & $Tauedge check -c $serverConfig
    if ($LASTEXITCODE -ne 0) { Fail "tauedge check rejected the $protocol server configuration"; continue }
    $server = Start-Node "$protocol-server" $serverConfig
    if (-not $server) { Fail "the $protocol server did not start"; Stop-All; continue }
    $serverPort = Wait-Port $server "$protocol-in"
    if (-not $serverPort) { Fail "the $protocol server did not come up"; Stop-All; continue }
    Write-Host "$protocol server on 127.0.0.1:$serverPort"

    @"
[node]
id = "e2e-$protocol-client"
roles = ["client"]

[log]
level = "debug"

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"

$(Client-Outbound $protocol $serverPort)
"@ | Set-Content -Path $clientConfig -Encoding UTF8
    & $Tauedge check -c $clientConfig
    if ($LASTEXITCODE -ne 0) { Fail "tauedge check rejected the $protocol client configuration"; Stop-All; continue }
    $client = Start-Node "$protocol-client" $clientConfig
    if (-not $client) { Fail "the $protocol client did not start"; Stop-All; continue }
    $mixedPort = Wait-Port $client 'mixed-in'
    if (-not $mixedPort) { Fail "the $protocol client did not come up"; Stop-All; continue }
    Write-Host "$protocol client: mixed inbound on 127.0.0.1:$mixedPort"

    Write-Host "== 1. curl through the client and the $protocol server"
    foreach ($proxy in @("socks5h://127.0.0.1:$mixedPort", "http://127.0.0.1:$mixedPort"))
    {
        Check-Trace $proxy 'https://1.1.1.1/cdn-cgi/trace'
        Check-Trace $proxy 'https://www.cloudflare.com/cdn-cgi/trace'
    }

    Write-Host "== 2. the server's log"
    if (-not (Select-String -Path $server.Log -Pattern "$protocol-in tcp .* -> www\.cloudflare\.com:443" -Quiet))
    {
        Fail "the $protocol server did not log a session to www.cloudflare.com"
    }

    if ($protocol -eq 'vless')
    {
        Write-Host '== REALITY: a plain TLS client reaches the borrowed site'
        $realityPort = Wait-Port $server 'reality-in'
        if (-not $realityPort) { Fail 'the REALITY inbound did not come up' }
        else
        {
            & curl.exe -sS --max-time 20 --ssl-no-revoke -o NUL -w "HTTP %{http_code} from the site`n" `
                --resolve "www.cloudflare.com:${realityPort}:127.0.0.1" "https://www.cloudflare.com:$realityPort/cdn-cgi/trace"
            if ($LASTEXITCODE -ne 0) { Fail 'a TLS client through the REALITY inbound did not get www.cloudflare.com' }
        }
    }

    Write-Host '== 3. Ctrl-C'
    Stop-Node $client
    Stop-Node $server
    $script:nodes = @()
}
Finish
