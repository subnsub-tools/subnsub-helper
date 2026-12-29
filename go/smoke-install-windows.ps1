<#
Runs install.ps1 on this machine, for real, and takes it off again.

  ./smoke-install-windows.ps1 -Exe <built helper> -Installer <install.ps1>

Meant for a machine that is thrown away afterwards (the windows workflow's
runner): it installs under this user's profile, registers the scheduled task,
and refuses to start where a helper's files are already there. The installer
runs in Windows PowerShell 5.1, which is what a person pasting the line has.

What it checks: the files the Dashboard's line asks for (the token, the name,
the three switches, the dashboard key, the passkey, the joining key); that the
task runs the helper; that a second run adds a second key and keeps the first,
and turns off a switch given as off; that a key of the wrong shape is refused;
and that -Uninstall removes the task, the program and what it kept.

The relay is a name that does not resolve: nothing is reported anywhere.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Installer
)
$ErrorActionPreference = 'Stop'
function Say([string]$m) { Write-Host "install: $m" }

$Exe = (Resolve-Path -LiteralPath $Exe).Path
$Installer = (Resolve-Path -LiteralPath $Installer).Path
$conf = Join-Path $HOME '.config\subnsub-helper'
$bindir = Join-Path ([IO.Path]::GetTempPath()) ('helper-bin-' + [IO.Path]::GetRandomFileName())
$bin = Join-Path $bindir 'subnsub-helper.exe'
# What is there already is somebody's helper, and is left alone -- except on
# a GitHub runner, a machine made for this run, where the steps before this
# one ran the helper and left its log, its clock and what it scanned behind.
if (Test-Path -LiteralPath $conf) {
    $there = @(Get-ChildItem -LiteralPath $conf -Force | ForEach-Object { $_.Name })
    $spare = @($there | Where-Object { $_ -notin @('log', 'log.1', 'last-tick', 'storage') })
    if ($env:GITHUB_ACTIONS -eq 'true' -and $spare.Count -eq 0) {
        Remove-Item -LiteralPath $conf -Recurse -Force
    } else {
        throw "a helper's files are already in $conf; not touching them. There: $($there -join ', ')"
    }
}
if (Get-ScheduledTask -TaskName 'subnsub-helper' -ErrorAction SilentlyContinue) { throw 'a subnsub-helper task is already registered here' }

function New-Bytes([int]$n) { $b = New-Object byte[] $n; (New-Object Random).NextBytes($b); return $b }
$letters = 'abcdefghijklmnopqrstuvwxyz0123456789'
$token = -join (1..40 | ForEach-Object { $letters[(Get-Random -Maximum $letters.Length)] })
$pub = [Convert]::ToBase64String((New-Bytes 32))
Start-Sleep -Milliseconds 20
$pub2 = [Convert]::ToBase64String((New-Bytes 32))
$pk = 'es256:' + [Convert]::ToBase64String((New-Bytes 91))
$join = [Convert]::ToBase64String((New-Bytes 32)).TrimEnd('=').Replace('+', '-').Replace('/', '_')

$env:MON_RELAY = 'https://relay.invalid'
$env:MON_BINDIR = $bindir
foreach ($n in 'SUBNSUB_MONITOR_TOKEN', 'MON_PUBKEY', 'MON_PASSKEY', 'MON_JOIN', 'MON_NAME', 'MON_BASE') { [Environment]::SetEnvironmentVariable($n, $null) }

# The installer's exit code, with what it printed shown as it goes.
function Invoke-Installer([string]$More) {
    $cmd = "& '$Installer' $More; exit `$LASTEXITCODE"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | ForEach-Object { Write-Host "  | $_" }
    return $LASTEXITCODE
}
function Install([string]$More) {
    $code = Invoke-Installer "-Token $token -LocalBinary '$Exe' $More"
    if ($code -ne 0) { throw "install.ps1 $More ended with $code" }
}
function Kept([string]$Name) { return Test-Path -LiteralPath (Join-Path $conf $Name) }
# With the comma: a file of one line would otherwise come back as that line, and [0] be its first letter.
function Lines([string]$Name) { return ,@([IO.File]::ReadAllLines((Join-Path $conf $Name)) | Where-Object { $_ -ne '' }) }
function Wait-Running {
    $until = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $until) {
        $p = Get-Process -Name 'subnsub-helper' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $bin }
        if ($p) { return }
        Start-Sleep -Milliseconds 500
    }
    $task = Get-ScheduledTask -TaskName 'subnsub-helper' -ErrorAction SilentlyContinue
    $info = if ($task) { $task | Get-ScheduledTaskInfo } else { $null }
    $log = Join-Path $conf 'log'
    $said = if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 20 | Out-String } else { '' }
    throw "the task did not start the helper within 60 s (state $($task.State), last result $($info.LastTaskResult)). Its log: $said"
}

try {
    Install "-Name 'smoke box' -PubKey '$pub' -Passkey '$pk' -Join '$join' -Console -RemoteUpdate -AutoUpdate"
    foreach ($f in 'token', 'name', 'console', 'update', 'autoupdate', 'trusted-keys', 'trusted-passkeys', 'manifest', 'agent-id') {
        if (-not (Kept $f)) { throw "no $f after the install" }
    }
    if (-not (Test-Path -LiteralPath $bin)) { throw "no program at $bin" }
    if ((Lines 'token')[0] -ne "SUBNSUB_MONITOR_TOKEN=$token") { throw 'the token file does not hold the token' }
    if ((Lines 'name')[0] -ne 'smoke box') { throw "the name is '$((Lines 'name')[0])'" }
    $keys = Lines 'trusted-keys'
    if ($keys.Count -ne 1 -or ($keys[0] -split '\s+')[0] -cne $pub) { throw "trusted-keys holds: $($keys -join ' | ')" }
    if ((Lines 'trusted-passkeys') -cnotcontains $pk) { throw 'the passkey was not kept' }
    # The joining key is the helper's to use once and delete: there, or gone
    # with the helper running, but never anything else.
    if ((Kept 'join-seed') -and (Lines 'join-seed')[0] -cne $join) { throw 'join-seed holds something else' }
    $first = [IO.File]::ReadAllBytes((Join-Path $conf 'token'))
    if ($first.Length -ge 3 -and $first[0] -eq 0xEF -and $first[1] -eq 0xBB -and $first[2] -eq 0xBF) { throw 'the token file starts with a byte-order mark' }
    $task = Get-ScheduledTask -TaskName 'subnsub-helper'
    Say "task registered ($($task.Principal.LogonType)), state $($task.State)"
    Wait-Running
    Say 'the task runs the helper'
    $said = & $bin version
    Say "installed version $said"
    # The command a person is told to type: subnsub, beside the program.
    $short = Join-Path (Split-Path -Parent $bin) 'subnsub.cmd'
    if (-not (Test-Path -LiteralPath $short)) { throw "no command at $short" }
    $shortSaid = & $short version
    if ("$shortSaid" -ne "$said") { throw "subnsub.cmd says '$shortSaid', the program '$said'" }

    # Again, as from a second browser: its key beside the first, and the
    # console switched off because the line said so.
    Install "-PubKey '$pub2' -Console:`$false"
    $keys = Lines 'trusted-keys'
    $firsts = @($keys | ForEach-Object { ($_ -split '\s+')[0] })
    if ($firsts.Count -ne 2 -or $firsts -cnotcontains $pub -or $firsts -cnotcontains $pub2) { throw "after a second install trusted-keys holds: $($keys -join ' | ')" }
    if (Kept 'console') { throw 'the console is still on after -Console:$false' }
    if (-not (Kept 'update') -or -not (Kept 'autoupdate')) { throw 'a switch the second line did not name was changed' }
    if ((Lines 'name')[0] -ne 'smoke box') { throw 'the name was lost by a line that gave none' }
    Wait-Running
    Say 'a second install adds a key, keeps the first, and switches off what it is told to'

    # A key that is not one is refused, and nothing is changed by the try.
    $code = Invoke-Installer "-Token $token -LocalBinary '$Exe' -PubKey 'not-a-key'"
    if ($code -eq 0) { throw 'a dashboard key of the wrong shape was taken' }
    if ((Lines 'trusted-keys').Count -ne 2) { throw 'a refused install changed trusted-keys' }
    Say 'a key of the wrong shape is refused'

    # As the Dashboard's line runs it: the text of the installer, made a script
    # block in the PowerShell that is open. A refusal there must not close the
    # window ("exit" would), and the tunnel's switch is written.
    $text = "& ([scriptblock]::Create([IO.File]::ReadAllText('$Installer'))) -Token $token -LocalBinary '$Exe'"
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { $text -PubKey 'not-a-key' } catch { 'refused: ' + `$_ }; 'still-here'" 2>&1 | ForEach-Object { "$_" }
    $out | ForEach-Object { Write-Host "  | $_" }
    if (-not ($out -match '^refused: error: -PubKey')) { throw 'run inline, a key of the wrong shape was not refused with its reason' }
    if ($out -notcontains 'still-here') { throw 'run inline, a refusal ended the PowerShell it ran in' }
    if (Kept 'direct') { throw 'the tunnel is on before anything asked for it' }
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$text -Direct; 'still-here'" 2>&1 | ForEach-Object { "$_" }
    $out | ForEach-Object { Write-Host "  | $_" }
    if ($out -notcontains 'still-here') { throw 'run inline, an install ended the PowerShell it ran in' }
    if (-not (Kept 'direct')) { throw '-Direct did not turn the tunnel on' }
    if ((Lines 'trusted-keys').Count -ne 2) { throw 'an install run inline changed trusted-keys' }
    Wait-Running
    $code = Invoke-Installer "-Token $token -LocalBinary '$Exe' -Primary 'not.a.token' -Direct"
    if ($code -eq 0) { throw 'a primary token of the wrong shape was taken' }
    Say 'run inline: a refusal leaves the window open, and -Direct turns the tunnel on'
}
finally {
    $code = Invoke-Installer '-Uninstall'
    $left = @()
    if (Test-Path -LiteralPath $conf) { $left = @(Get-ChildItem -LiteralPath $conf -Name -Force) }
    Remove-Item -LiteralPath $conf -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $bindir -Recurse -Force -ErrorAction SilentlyContinue
    $task = Get-ScheduledTask -TaskName 'subnsub-helper' -ErrorAction SilentlyContinue
    if ($task) { Unregister-ScheduledTask -TaskName 'subnsub-helper' -Confirm:$false }
    $still = Get-Process -Name 'subnsub-helper' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $bin }
    if ($still) { $still | Stop-Process -Force }
    if ($code -ne 0) { throw "install.ps1 -Uninstall ended with $code" }
    if ($task) { throw '-Uninstall left the task registered' }
    if ($still) { throw '-Uninstall left the helper running' }
    foreach ($f in 'token', 'token.current', 'agent-id', 'trusted-keys', 'trusted-passkeys', 'join-seed', 'console', 'update', 'autoupdate', 'tailcat.key', 'mesh-seed') {
        if ($left -contains $f) { throw "-Uninstall left $f behind (and: $($left -join ', '))" }
    }
    if ($left.Count -gt 0) { Say "left by -Uninstall, removed here: $($left -join ', ')" }
}
Say 'ok'
