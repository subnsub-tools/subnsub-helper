<#
Runs a built subnsub-helper on this Windows machine and checks what it does.

  pwsh go/smoke-windows.ps1 -Exe path\to\subnsub-helper.exe [-Arch amd64|arm64]

Four things, in order:

  1. `version` prints a version.
  2. Run with no arguments, it prints one reading of this machine: Windows,
     the processor it was built for, memory, the system disk and uptime.
  3. `connect` pushes that reading to a relay. The relay here is this script,
     listening on 127.0.0.1 alone: it checks the token, the machine's id and
     the reading of two pushes, the second with the processor's load in it.
  4. `serve` answers /quota on 127.0.0.1 with the same reading.

Nothing is installed. The helper is given a folder of its own as its home
(USERPROFILE, APPDATA, LOCALAPPDATA), which is removed at the end, so the id
and the files it keeps are not this user's, and it is started without the
variables that would point it at this user's accounts or at a relay token
(MON_*, SUBNSUB_*, the agents' *_HOME and *_CONFIG_DIR). The token is one it
made up itself, and the only relay it is told about is the one in this
script. The variables are put back when the script ends.

The workflow .github/workflows/windows.yml runs this after the tests. The
console, the tunnel and the commands a dashboard sends are covered there, by
`go test`; this is the program itself, started the way an install starts it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [ValidateSet('', 'amd64', 'arm64')][string]$Arch = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Exe = (Resolve-Path -LiteralPath $Exe).Path
$Scratch = Join-Path ([IO.Path]::GetTempPath()) ('helper-smoke-' + [guid]::NewGuid().ToString('N'))
$HomeDir = Join-Path $Scratch 'home'
New-Item -ItemType Directory -Path $HomeDir -Force | Out-Null
$started = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()

function Say([string]$Text) { Write-Host "smoke: $Text" }

# One property of a parsed reading, or nothing: under strict mode a missing
# one would stop the script with a message about PowerShell, not the reading.
function Field($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Read-Text([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $t = Get-Content -LiteralPath $Path -Raw
    if ($null -eq $t) { return '' }
    return [string]$t
}

# Starts the helper with its home in the scratch folder. Output goes to
# files: a pipe nobody reads would stop a helper that logs a lot.
function Start-Helper([string[]]$Arguments, [string]$Name) {
    $sp = @{
        FilePath               = $Exe
        NoNewWindow            = $true
        PassThru               = $true
        RedirectStandardOutput = (Join-Path $Scratch "$Name.out")
        RedirectStandardError  = (Join-Path $Scratch "$Name.err")
    }
    if ($Arguments.Count -gt 0) { $sp.ArgumentList = $Arguments }
    $p = Start-Process @sp
    $null = $p.Handle   # held, so that ExitCode can be read after it ends
    $started.Add($p)
    return $p
}

function Invoke-Helper([string[]]$Arguments, [string]$Name, [int]$TimeoutSec = 120) {
    $p = Start-Helper $Arguments $Name
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        Stop-Process -Id $p.Id -Force
        throw "$Name did not end within $TimeoutSec s. It wrote: $(Read-Text (Join-Path $Scratch "$Name.err"))"
    }
    $p.WaitForExit()
    $out = Read-Text (Join-Path $Scratch "$Name.out")
    if ($p.ExitCode -ne 0) {
        throw "$Name ended with $($p.ExitCode). It wrote: $(Read-Text (Join-Path $Scratch "$Name.err"))"
    }
    return $out
}

function Get-FreePort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $port = $l.LocalEndpoint.Port
    $l.Stop()
    return $port
}

function Send-Answer($Context, [int]$Code, [string]$Text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $Context.Response.StatusCode = $Code
    $Context.Response.ContentType = 'application/json'
    $Context.Response.ContentLength64 = $bytes.Length
    $Context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Context.Response.Close()
}

# What every reading of a Windows machine has to say, whichever way it left.
function Assert-Reading($Reading, [string]$From) {
    if ((Field $Reading 'helper_version') -ne $script:Version) {
        throw "$($From): helper_version is '$(Field $Reading 'helper_version')', the program says $script:Version"
    }
    $id = [string](Field $Reading 'agent_id')
    if ($id.Length -lt 8) { throw "$($From): agent_id is '$id'" }
    $sys = Field $Reading 'system'
    if ($null -eq $sys) { throw "$($From): no system block" }
    if ((Field $sys 'ok') -ne $true) { throw "$($From): system.ok is not true: $($sys | ConvertTo-Json -Compress -Depth 4)" }
    if ((Field $sys 'platform') -ne 'windows') { throw "$($From): platform is '$(Field $sys 'platform')'" }
    if ($Arch -and (Field $sys 'arch') -ne $Arch) { throw "$($From): arch is '$(Field $sys 'arch')', expected $Arch" }
    if ([string](Field $sys 'os_version') -notmatch '^\d+\.\d+') { throw "$($From): os_version is '$(Field $sys 'os_version')'" }
    if (-not ((Field $sys 'cpu_count') -ge 1)) { throw "$($From): cpu_count is '$(Field $sys 'cpu_count')'" }
    if (-not ((Field $sys 'mem_total') -gt 0)) { throw "$($From): mem_total is '$(Field $sys 'mem_total')'" }
    foreach ($name in 'mem_used_percent', 'disk_used_percent') {
        $v = Field $sys $name
        if ($null -eq $v -or $v -lt 0 -or $v -gt 100) { throw "$($From): $name is '$v'" }
    }
    if (-not ((Field $sys 'uptime_sec') -gt 0)) { throw "$($From): uptime_sec is '$(Field $sys 'uptime_sec')'" }
    return $id
}

$listener = $null
# The environment the helper is started in: this process's, changed here and
# put back in the finally block.
$savedEnv = @{}
function Set-HelperEnv([string]$Name, $Value) {
    if (-not $savedEnv.ContainsKey($Name)) { $savedEnv[$Name] = [Environment]::GetEnvironmentVariable($Name) }
    [Environment]::SetEnvironmentVariable($Name, $Value)
}
try {
    foreach ($sub in 'AppData\Roaming', 'AppData\Local') { New-Item -ItemType Directory -Path (Join-Path $HomeDir $sub) -Force | Out-Null }
    Set-HelperEnv 'USERPROFILE' $HomeDir
    Set-HelperEnv 'HOME' $HomeDir
    Set-HelperEnv 'APPDATA' (Join-Path $HomeDir 'AppData\Roaming')
    Set-HelperEnv 'LOCALAPPDATA' (Join-Path $HomeDir 'AppData\Local')
    foreach ($name in @([Environment]::GetEnvironmentVariables().Keys)) {
        if ($name -match '^(MON_|SUBNSUB_|XDG_)' -or $name -match '_(HOME|CONFIG_DIR)$') { Set-HelperEnv $name $null }
    }

    # 1. The version.
    $script:Version = (Invoke-Helper @('version') 'version').Trim()
    if ($script:Version -notmatch '^\d{4}\.\d{2}\.\d{2}\.\d+$') { throw "version printed '$script:Version'" }
    Say "version $script:Version"

    # 2. One reading.
    $one = (Invoke-Helper @() 'reading') | ConvertFrom-Json
    $id = Assert-Reading $one 'the reading'
    $sys = Field $one 'system'
    $line = 'reading: Windows {0} {1}, {2} processors, memory {3}% of {4} bytes, disk {5}%, up {6} s' -f (Field $sys 'os_version'), (Field $sys 'arch'), (Field $sys 'cpu_count'), (Field $sys 'mem_used_percent'), (Field $sys 'mem_total'), (Field $sys 'disk_used_percent'), (Field $sys 'uptime_sec')
    Say $line
    $kept = Join-Path $HomeDir '.config\subnsub-helper'
    if (-not (Test-Path -LiteralPath $kept)) { throw "the helper kept nothing in $kept" }
    Say ('kept in its home: ' + ((Get-ChildItem -LiteralPath $kept -Name) -join ', '))

    # 3. The push.
    $token = (Invoke-Helper @('token') 'token').Trim()
    if ($token.Length -lt 32) { throw "token printed '$token'" }
    $port = Get-FreePort
    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    $listener.Start()
    $daemon = Start-Helper @('connect', "http://127.0.0.1:$port", $token) 'connect'
    $pushes = [System.Collections.Generic.List[object]]::new()
    $asked = [System.Collections.Generic.List[string]]::new()
    $deadline = (Get-Date).AddSeconds(150)
    $pending = $listener.GetContextAsync()
    while ($pushes.Count -lt 2) {
        if ((Get-Date) -gt $deadline) {
            throw "$($pushes.Count) of 2 pushes within 150 s; asked: $($asked -join ', '). The helper wrote: $(Read-Text (Join-Path $Scratch 'connect.err'))"
        }
        if (-not $pending.Wait(1000)) {
            if ($daemon.HasExited) { throw "connect ended with $($daemon.ExitCode). It wrote: $(Read-Text (Join-Path $Scratch 'connect.err'))" }
            continue
        }
        $ctx = $pending.Result
        $pending = $listener.GetContextAsync()
        $req = $ctx.Request
        $reader = [IO.StreamReader]::new($req.InputStream, [Text.Encoding]::UTF8)
        $body = $reader.ReadToEnd()
        $reader.Dispose()
        $asked.Add("$($req.HttpMethod) $($req.Url.AbsolutePath)")
        if ($req.HttpMethod -eq 'POST' -and $req.Url.AbsolutePath -eq '/push') {
            if ($req.Headers['Authorization'] -ne "Bearer $token") { Send-Answer $ctx 401 '{}'; throw 'a push without the token it was given' }
            if ($req.UserAgent -ne 'subnsub-helper') { Send-Answer $ctx 400 '{}'; throw "a push from '$($req.UserAgent)'" }
            $pushes.Add(($body | ConvertFrom-Json))
            Send-Answer $ctx 200 '{}'
            Say "push $($pushes.Count): $($body.Length) characters"
        } else {
            Send-Answer $ctx 404 '{}'
        }
    }
    if ($daemon.HasExited) { throw "connect ended with $($daemon.ExitCode) after its pushes" }
    Stop-Process -Id $daemon.Id -Force
    $n = 0
    foreach ($p in $pushes) {
        $n++
        $from = Assert-Reading $p "push $n"
        if ($from -ne $id) { throw "push $n is from $from, the reading before it from $($id): the id was not kept" }
    }
    $cpu = Field (Field $pushes[1] 'system') 'cpu_percent'
    if ($null -eq $cpu -or $cpu -lt 0 -or $cpu -gt 100) { throw "the second push has cpu_percent '$cpu'" }
    $others = @($asked | Where-Object { $_ -ne 'POST /push' } | Sort-Object -Unique) -join ', '
    Say "pushed twice as $id, processor at $cpu%; also asked: $others"

    # 4. The local server.
    $sport = Get-FreePort
    $server = Start-Helper @('serve', "$sport") 'serve'
    $got = $null
    $until = (Get-Date).AddSeconds(90)
    while ($null -eq $got) {
        $left = [int]($until - (Get-Date)).TotalSeconds
        if ($left -lt 1) { break }
        if ($server.HasExited) { throw "serve ended with $($server.ExitCode). It wrote: $(Read-Text (Join-Path $Scratch 'serve.err'))" }
        try { $got = Invoke-RestMethod -Uri "http://127.0.0.1:$sport/quota" -TimeoutSec ([Math]::Min(45, $left)) } catch { Start-Sleep -Milliseconds 500 }
    }
    if ($null -eq $got) { throw "serve did not answer /quota within 90 s. It wrote: $(Read-Text (Join-Path $Scratch 'serve.err'))" }
    $sid = Assert-Reading $got '/quota'
    if ($sid -ne $id) { throw "/quota is from $sid, not $id" }
    Stop-Process -Id $server.Id -Force
    Say 'serve answered /quota'

    Say 'ok'
}
finally {
    if ($null -ne $listener) { try { $listener.Stop(); $listener.Close() } catch {} }
    foreach ($p in $started) {
        if (-not $p.HasExited) { try { Stop-Process -Id $p.Id -Force } catch {} }
    }
    foreach ($name in 'connect', 'serve') {
        $log = Read-Text (Join-Path $Scratch "$name.err")
        if ($log) { Write-Host "--- what $name wrote ---"; Write-Host $log.TrimEnd() }
    }
    foreach ($name in @($savedEnv.Keys)) { [Environment]::SetEnvironmentVariable($name, $savedEnv[$name]) }
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $Scratch -Recurse -Force -ErrorAction SilentlyContinue
}
