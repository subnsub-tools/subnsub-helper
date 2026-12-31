<#
subnsub installer for Windows.

The program and its command are subnsub. Its file, its folder
(~\.config\subnsub-helper) and its scheduled task keep the name they had before
2026-12-27: scripts go by those.

Windows 10 (1809) or later, x64 or ARM64. Run it in PowerShell:

  & ([scriptblock]::Create((irm https://tools.subnsub.com/monitor/install.ps1))) -Token <TOKEN>

Paste the same token on every machine you want to watch -- each one gets its own
dashboard, told apart by a random id it creates on first run. To name one, add
-Name:

  ... -Token <TOKEN> -Name "tokyo build box"

The line copied from the Dashboard may carry a short code instead, five groups
of five letters and digits:

  ... -Code k7qd2.m9xtp.4hzra.8wn3c.6fjvb

It stands for a whole line of this kind -- token, keys and switches -- which the
Dashboard sealed with a key made from the code. The site keeps the sealed line
for 7 days and cannot read or change it; subnsub fetches it and opens it
with the code (go/installcode.go), and this script then checks every value as
it checks one typed out. A switch given beside -Code has the last word.

The dashboard can also run commands on a machine, and that is OFF unless you ask
for it right here -- add -Console, or turn it on later with
`subnsub console on`. With it on, this machine runs what you type on the
dashboard, as this user, and writes every command to its own log first.

Those commands never pass through the relay: they come only through the
end-to-end encrypted tunnel, and only from a browser whose key this machine has
pinned -- the line copied from your account's Dashboard carries one (-PubKey),
your account's passkeys (-Passkey), which let a browser this machine has never
seen be let in when a passkey signs for it, and a joining key (-Join), which
puts this computer in your network. All three are public keys or one-time
values; see install.sh, which takes the same three as MON_PUBKEY, MON_PASSKEY
and MON_JOIN.

And it can update subnsub for you, so a new release does not mean logging
into every box. Also off by default: add -RemoteUpdate, or turn it on later with
`subnsub update on`. -Console implies it -- a console can already run this
installer. Nothing is downloaded until you press the button, and what gets
installed is checked against its published checksum, so the dashboard chooses
only WHEN. Or let subnsub press it: add -AutoUpdate (or
`subnsub autoupdate on` later) and it looks once an hour and installs a
newer release by itself. That switch counts only with remote updates on.

A switch given as off (-Console:$false, -RemoteUpdate:$false,
-AutoUpdate:$false) turns it off on a machine where an earlier install turned
it on; a switch not given leaves it as it was.

The SUB&SUB network's SSH: a rule on the Dashboard that lets one of your
computers use SSH here signs it in as this user, in PowerShell (a command
given with the connection runs in cmd.exe).

Source: https://github.com/subnsub-tools/subnsub-helper (Apache-2.0)

...and if you would rather look first, which is the reasonable instinct for
anything that installs a background process:

  irm https://tools.subnsub.com/monitor/install.ps1 -OutFile install.ps1
  notepad install.ps1
  .\install.ps1 -Token <TOKEN>

Installs a single binary to %USERPROFILE%\.local\bin and registers a scheduled
task that runs it at logon. No administrator rights, nothing written outside
your profile, no service and no driver.

Uninstall:  .\install.ps1 -Uninstall

WHY A SCHEDULED TASK AND NOT A SERVICE. A Windows service has to answer the
service control manager, which means either a second executable or a Go
dependency this project does not carry -- and registering one needs
administrator rights that nothing else about this install needs. A task runs as
you, is visible in a tool everybody already has, and is removed by deleting it.
The cost is that it starts at logon rather than at boot; -RemoteUpdate and
-Console both work either way, and the note at the end says which trigger this
machine ended up with.
#>
[CmdletBinding()]
param(
    [string]$Token = $env:SUBNSUB_MONITOR_TOKEN,
    [string]$Name = $env:MON_NAME,
    [string]$CpaUrl = $env:MON_CPA_URL,
    [string]$CpaKey = $env:MON_CPA_KEY,
    # As the line copied from the Dashboard carries them: the dashboard key
    # allowed to command this machine, the account's passkeys (one or more of
    # es256:<base64> or rs256:<base64>, commas between), and a joining key.
    [string]$PubKey = $env:MON_PUBKEY,
    [string]$Passkey = $env:MON_PASSKEY,
    [string]$Join = $env:MON_JOIN,
    # The short code a line from the Dashboard may carry in place of all of the
    # above and the switches below (install.sh takes it where the token goes).
    [string]$Code,
    [switch]$Console,
    [switch]$RemoteUpdate,
    [switch]$AutoUpdate,
    # The end-to-end tunnel the Dashboard's Files, Speed and the helper network
    # travel over (install.sh's --direct), and the token of the computer that
    # coordinates the others (its --primary). The Dashboard's line carries
    # both where they are needed.
    [switch]$Direct,
    # Whether this computer's readings are kept on the relay (install.sh's
    # --relay-store): -RelayStore for on, -RelayStore:$false for off. Written
    # only when given.
    [switch]$RelayStore,
    [string]$Primary = $env:MON_PRIMARY,
    [switch]$Uninstall,
    # Install from a binary you already have, for testing a build before it is
    # published. The checksum step is skipped: you supplied the file, so there
    # is nothing here to authenticate.
    [string]$LocalBinary
)

$ErrorActionPreference = 'Stop'
# Invoke-WebRequest draws a progress bar by repainting the console on every
# chunk, which makes a 10 MB download take minutes on Windows PowerShell.
$ProgressPreference = 'SilentlyContinue'

$Relay    = if ($env:MON_RELAY) { $env:MON_RELAY } else { 'https://monitor.subnsub.com' }
$Base     = if ($env:MON_BASE)  { $env:MON_BASE }  else { 'https://tools.subnsub.com/monitor' }
# GitHub first: the public repository's release of this very version, whose
# files anybody can check against the source. $Base when GitHub cannot be
# reached; the checksums below decide either way.
$GitHubReleases = 'https://github.com/subnsub-tools/subnsub-helper/releases'
$Release = '2026.12.31.1'   # stamped by the release
$AppName  = 'subnsub-helper'
$TaskName = 'subnsub-helper'
$BinDir   = if ($env:MON_BINDIR) { $env:MON_BINDIR } else { Join-Path $HOME '.local\bin' }
# The same directory the helper itself reads, and the same one the Unix
# installer writes: ~/.config/subnsub-helper. Not %APPDATA%, which is where a
# Windows program would ordinarily put this -- one path for all platforms is what
# lets a single -Uninstall, and a single reader in the helper, be correct
# everywhere. The helper looks here and nowhere else.
$ConfDir  = Join-Path $HOME '.config\subnsub-helper'

# Expected SHA-256 of each published binary, baked in.
#
# This is the whole point of the script being readable before you run it. A
# checksum fetched from the same host the binary came from proves nothing --
# whoever can swap one can swap both. These live here, in the file you were
# invited to read, and are regenerated alongside each upload by the release
# script that publishes the binaries. A binary that does not match is not
# installed, and a swapped binary would otherwise be free to read
# ~/.claude/.credentials.json and post it somewhere, which no amount of care in
# the Go source can prevent.
$SUM_windows_amd64 = '82997e440f63770c529aac71a2a8be924afb3082e6b6f66d7f4acdaf90d8e708'
$SUM_windows_arm64 = 'e3cf5ae9c189f4f60f081b46c3f4b9d546193aa8136858ffe541d6b277392948'

function Say([string]$m) { Write-Host $m }
# Run as the Dashboard's line runs it -- fetched and run in the PowerShell
# window somebody has open -- this is not a file, and "exit" would close that
# window with the reason still unread. There it stops with an error instead.
$script:AsFile = [bool]$PSCommandPath
# The downloaded binary, from the moment it is fetched until it is installed
# or given up on. Named here because a run in a window that an earlier run was
# made in would otherwise find that run's.
$script:HelperTmp = $null
function Die([string]$m) {
    if ($script:HelperTmp) { Remove-Item -LiteralPath $script:HelperTmp -Force -ErrorAction SilentlyContinue; $script:HelperTmp = $null }
    if ($script:AsFile) { Write-Host "error: $m" -ForegroundColor Red; exit 1 }
    throw "error: $m"
}

# UTF-8 with NO byte-order mark, and this is not a preference.
#
# Set-Content -Encoding UTF8 writes a BOM on Windows PowerShell. The token file
# is read by the helper as KEY=VALUE lines, and a BOM prefixes the first KEY --
# so the name stops matching, the token is not found, and the machine installs
# perfectly and never appears on the dashboard. The helper strips one defensively
# now; this side still writes none.
function Write-TextFile([string]$Path, [string]$Text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

# The Windows equivalent of chmod 0600 on a file holding a bearer secret.
#
# A profile directory is already out of reach of other standard users, so this
# is the second lock rather than the first -- but the first one is a default, and
# defaults are what an inherited ACL from a redirected or shared profile
# directory quietly changes. Inheritance is switched OFF and the list rebuilt
# from nothing: this user, and the administrators who could read it anyway.
function Protect-File([string]$Path) {
    try {
        $acl = Get-Acl $Path
        $acl.SetAccessRuleProtection($true, $false)   # no inheritance, no copy
        foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $me, 'FullControl', 'None', 'None', 'Allow')))
        $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
        [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $admins, 'FullControl', 'None', 'None', 'Allow')))
        Set-Acl -Path $Path -AclObject $acl
    } catch {
        # A filesystem without ACLs at all (a FAT-formatted removable disk, a
        # network redirector). Said out loud rather than swallowed: the file
        # holds a bearer secret and the operator should know it is sitting
        # somewhere its permissions could not be set.
        Say "note: could not restrict permissions on $Path ($($_.Exception.Message))"
    }
}

function Read-Manifest {
    $p = Join-Path $ConfDir 'manifest'
    $out = @{}
    if (Test-Path $p) {
        foreach ($line in Get-Content -LiteralPath $p) {
            $k, $v = $line -split '=', 2
            if ($v) { $out[$k.Trim()] = $v.Trim() }
        }
    }
    return $out
}

# Stop whatever is running from this path, so the file can be replaced.
#
# Windows will not let a running image be overwritten, which the Unix installer
# never has to think about. Both the task and any copy someone started by hand
# have to go, and then the file has to actually become free -- Stop-Process
# returns before the process is gone.
function Stop-Helper([string]$BinPath) {
    try {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        }
    } catch {}
    Get-Process -Name $AppName -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path -eq $BinPath } |
        ForEach-Object {
            try { $_.Kill(); [void]$_.WaitForExit(5000) } catch {}
        }
}

# ---------------------------------------------------------------- uninstall
if ($Uninstall) {
    $man = Read-Manifest
    $bin = if ($man['INSTALLED_BIN']) { $man['INSTALLED_BIN'] } else { Join-Path $BinDir "$AppName.exe" }
    Stop-Helper $bin
    try {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
    } catch {}
    # Stop first, but retain the binary and credentials for this one attempt.
    # An older helper may not have the command; say so without blocking local
    # uninstall, and never print the credential or put it in process arguments.
    $relay = if ($man['INSTALLED_RELAY']) { $man['INSTALLED_RELAY'] } else { $Relay }
    if ((Test-Path -LiteralPath $bin) -and (Test-Path -LiteralPath (Join-Path $ConfDir 'agent-id'))) {
        try {
            & $bin unregister $relay
            if ($LASTEXITCODE -ne 0) { throw "subnsub returned $LASTEXITCODE" }
        } catch {
            Say "warning: relay was not notified; removing the local installation anyway"
        }
    }
    # agent-id and name go too: leaving the id behind means a reinstall silently
    # reclaims the same dashboard card, which is surprising when the point of
    # uninstalling was to stop watching this machine.
    #
    # token.current is the renewed token the helper writes for itself; it is a
    # bearer secret like the installed one and has to go with it. token.current.new
    # too -- it is the write-then-rename staging name, and a crash between the two
    # steps leaves a readable bearer secret under it that nothing else would ever
    # clean up.
    #
    # The .prev binary is what the last self-update moved aside, and the log is
    # this machine's own record -- the one thing here that is not a secret, and
    # still not something to leave behind after an uninstall.
    foreach ($f in @($bin, "$bin.prev",
                     (Join-Path $ConfDir 'token'), (Join-Path $ConfDir 'token.current'),
                     (Join-Path $ConfDir 'token.current.new'), (Join-Path $ConfDir 'agent-id'),
                     (Join-Path $ConfDir 'rejoin'),
                     (Join-Path $ConfDir 'name'), (Join-Path $ConfDir 'console'),
                     (Join-Path $ConfDir 'update'), (Join-Path $ConfDir 'diagnostics'),
                     (Join-Path $ConfDir 'log'),
                     (Join-Path $ConfDir 'log.1'), (Join-Path $ConfDir 'manifest'))) {
        Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    }
    # And what the helper keeps for the tunnel and the helper network: the
    # keys it pinned, its own, and what your other computers were told of it.
    # Named one by one, as in install.sh, so that they are gone even where
    # the directory itself cannot be removed below.
    foreach ($n in @('autoupdate', 'trusted-keys', 'trusted-passkeys', 'join-seed', 'join-seed.new',
                     'direct', 'allowed-clients', 'allowed-clients.new', 'derpmap',
                     'tailcat.key', 'tailcat.region', 'tailcat.region.new', 'tailcat.psk', 'tailcat.psk.new',
                     'address', 'address.new', 'probes-state.json', 'probes-state.json.new',
                     'probes.key', 'probes.key.new', 'update-github-down', 'access-asked',
                     'mesh-peers', 'mesh-peers.new', 'mesh-seed', 'mesh-seed.new', 'mesh-carry', 'mesh.sock', 'udp-off', 'udp-auto',
                     'mesh-net', 'mesh-net.new', 'net-join', 'net-join.new', 'metrics.sock',
                     'pairing', 'pairing.new', 'clones', 'clones.new', 'clone-access', 'clone-access.new',
                     'primary-sign', 'primary-seed', 'primary-roster', 'primary-roster.new',
                     'primary-tickets', 'primary-tickets.new', 'primary-join', 'primary-join.new',
                     'primary-drops', 'primary-drops.new', 'delegated-keys', 'delegated-keys.new',
                     'run.lock', 'twin-split', 'twin-note', 'second', 'refused', 'first-report')) {
        Remove-Item -LiteralPath (Join-Path $ConfDir $n) -Force -ErrorAction SilentlyContinue
    }
    # Then the directory itself, with whatever else the helper kept in it: an
    # uninstall leaves nothing of the helper's behind, as the uninstall from
    # the panel leaves nothing (go/uninstall.go). Through .NET: it never asks
    # (Remove-Item would, and where nobody can be asked Windows PowerShell
    # fails on the question itself), and a link to another directory is
    # removed as a link, not walked into.
    if (Test-Path -LiteralPath $ConfDir) {
        try { [System.IO.Directory]::Delete($ConfDir, $true) }
        catch { Say "warning: some of $ConfDir could not be removed: $($_.Exception.Message)" }
    }
    # subnsub.cmd, the command a release from 2026-12-27 on puts beside the
    # program (go/name.go), where it is that one: it says so on its first line.
    $shim = Join-Path (Split-Path -Parent $bin) 'subnsub.cmd'
    if (Test-Path -LiteralPath $shim) {
        $first = Get-Content -LiteralPath $shim -TotalCount 1 -ErrorAction SilentlyContinue
        if ($first -and ([string]$first).StartsWith('@rem subnsub: runs the program beside this file')) {
            Remove-Item -LiteralPath $shim -Force -ErrorAction SilentlyContinue
        }
    }
    Say "removed subnsub"
    if ($script:AsFile) { exit 0 }
    return
}

# ----------------------------------------------- os / arch, fetch (Get-Helper)
# A function because it runs at one of two moments: where it always did, after
# the line has been checked, or straight away for a line that carries an
# install code -- the binary is what reads the code, so it has to be here, and
# verified, before there is a line to check at all. It gives the path of the
# downloaded binary, in the temporary directory; nothing is installed by it.
function Get-Helper {
    if (-not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) {
        Die "this needs the ScheduledTasks module (Windows 8 / Server 2012 or newer)"
    }

    # RuntimeInformation first, because the environment variables lie in the one
    # case that matters: an x64 PowerShell emulated on an ARM64 machine reports
    # AMD64, and would install the emulated build on hardware that can run the
    # native one.
    $goarch = $null
    try {
        switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
            'X64'   { $goarch = 'amd64' }
            'Arm64' { $goarch = 'arm64' }
        }
    } catch {}
    if (-not $goarch) {
        $a = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        switch ($a) {
            'AMD64' { $goarch = 'amd64' }
            'ARM64' { $goarch = 'arm64' }
        }
    }
    if (-not $goarch) { Die "unsupported architecture: $env:PROCESSOR_ARCHITECTURE (64-bit x64 or ARM64 only)" }
    $asset = "$AppName-windows-$goarch.exe"

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("$AppName-" + [System.IO.Path]::GetRandomFileName() + '.exe')
    $ok = $false
    try {
        if ($LocalBinary) {
            Say "installing from $LocalBinary"
            Copy-Item -LiteralPath $LocalBinary -Destination $tmp -Force
        } else {
            try {
                # Windows PowerShell defaults to whatever SecurityProtocol the
                # machine was configured with, and on an unpatched build that can
                # still be TLS 1.0 -- which the download hosts refuse.
                [Net.ServicePointManager]::SecurityProtocol =
                    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            } catch {}
            # GitHub's release of this version first, and then the same file from
            # $Base. Either way the checksum below is this script's own, so where
            # the bytes came from does not change what is accepted; a file that
            # fails it is refused, not fetched again from the other place. Not
            # tried with MON_BASE set (a test host) or from an unstamped copy.
            $fetched = $false
            if (-not $env:MON_BASE -and $Release -notlike 'PLACEHOLDER_*') {
                Say "downloading subnsub $Release (windows-$goarch) from GitHub"
                try {
                    Invoke-WebRequest -Uri "$GitHubReleases/download/v$Release/$asset" -OutFile $tmp -UseBasicParsing -TimeoutSec 60
                    $fetched = (Test-Path -LiteralPath $tmp) -and ((Get-Item -LiteralPath $tmp).Length -gt 0)
                } catch {}
                if (-not $fetched) { Say "GitHub could not be reached, or does not have $Release yet; downloading from $($Base -replace '^https://','') instead" }
            }
            if (-not $fetched) {
                Say "downloading subnsub (windows-$goarch)"
                try {
                    Invoke-WebRequest -Uri "$Base/$asset" -OutFile $tmp -UseBasicParsing
                } catch {
                    Die "download failed: $Base/$asset ($($_.Exception.Message))"
                }
            }
        }
        if (-not (Test-Path $tmp) -or (Get-Item $tmp).Length -eq 0) { Die "downloaded file is empty" }

        # Verify before anything is made runnable. Skipped only for -LocalBinary.
        if (-not $LocalBinary) {
            $want = (Get-Variable -Name "SUM_windows_$goarch" -ValueOnly)
            if ($want -like 'PLACEHOLDER_*') {
                Die "this installer has no checksum for windows/$goarch -- refusing to run an unverified binary"
            }
            $got = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLower()
            if ($got -ne $want.ToLower()) {
                Die "checksum mismatch -- expected $want, got $got. NOT installing."
            }
            Say "checksum ok"
        }

        # Run it BEFORE it replaces anything. A binary that downloads and verifies
        # but cannot execute here must not take out a working install on its way past.
        & $tmp token *> $null
        if ($LASTEXITCODE -ne 0) { Die "the downloaded binary does not run on this machine" }
        $ok = $true
    } finally {
        if (-not $ok) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
    $tmp
}

# ------------------------------------------------------------- install code
if ($Code) {
    if ($Code -notmatch '^[0-9A-Za-z]{5}(\.[0-9A-Za-z]{5}){4}$') {
        Die "-Code is not an install code (five groups of five letters and digits, as the Dashboard shows it)"
    }
    # What was typed beside -Code, by name: it stays as typed, whatever the
    # code says of it.
    $typed = @{}
    foreach ($k in @($PSBoundParameters.Keys)) { $typed[$k] = $true }
    $script:HelperTmp = Get-Helper
    $read = $false
    try {
        # The helper says why on the error stream when it cannot. Where that
        # stream is not a console's (ISE, a remote session), Windows PowerShell
        # makes an error of each line of it, and under 'Stop' the first would end
        # this script before the exit code is looked at.
        $out = $null
        $eap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $out = & $script:HelperTmp install-code --json $Code } finally { $ErrorActionPreference = $eap }
        if ($LASTEXITCODE -ne 0) { Die "the install code could not be used" }
        $line = $null
        try { $line = ($out | Out-String) | ConvertFrom-Json } catch {}
        if (-not $line -or -not $line.args) { Die "the install code holds no install line" }
        # The line is install.sh's: its three keys, the token first, then its
        # switches, which are given here the names this script takes them under.
        # A switch said twice goes by the last, as it does there.
        if ($line.env) {
            if ($line.env.MON_PUBKEY  -and -not $typed.ContainsKey('PubKey'))  { $PubKey  = [string]$line.env.MON_PUBKEY }
            if ($line.env.MON_PASSKEY -and -not $typed.ContainsKey('Passkey')) { $Passkey = [string]$line.env.MON_PASSKEY }
            if ($line.env.MON_JOIN    -and -not $typed.ContainsKey('Join'))    { $Join    = [string]$line.env.MON_JOIN }
        }
        $words = @($line.args | ForEach-Object { [string]$_ })
        $names = @{ 'console' = 'Console'; 'remote-update' = 'RemoteUpdate'; 'auto-update' = 'AutoUpdate'; 'direct' = 'Direct'; 'relay-store' = 'RelayStore' }
        for ($n = 0; $n -lt $words.Count; $n++) {
            $w = $words[$n]
            if ($n -eq 0 -and $w -notlike '-*') { if (-not $typed.ContainsKey('Token')) { $Token = $w }; continue }
            $sw = [regex]::Match($w, '^--(console|remote-update|auto-update|direct|relay-store)(=(on|yes|1|off|no|0))?$')
            if ($sw.Success) {
                $param = $names[$sw.Groups[1].Value]
                if (-not $typed.ContainsKey($param)) {
                    $on = @('off', 'no', '0') -notcontains $sw.Groups[3].Value
                    $PSBoundParameters[$param] = [switch]$on
                    Set-Variable -Name $param -Value ([switch]$on)
                }
            } elseif ($w -match '^--diagnostics(=(on|yes|1|off|no|0))?$') {
                # accepted and changes nothing, as in install.sh
            } elseif (($w -eq '--name' -or $w -eq '--primary') -and $n + 1 -lt $words.Count) {
                $n++
                if ($w -eq '--name') { if (-not $typed.ContainsKey('Name')) { $Name = $words[$n] } }
                elseif (-not $typed.ContainsKey('Primary')) { $Primary = $words[$n] }
            } else {
                Die "the install code carries a switch this installer does not take on Windows: $w"
            }
        }
        $read = $true
    } finally {
        # Ctrl+C while the helper is asking, or anything thrown above: the
        # binary fetched for the code does not stay behind.
        if (-not $read -and $script:HelperTmp) {
            Remove-Item -LiteralPath $script:HelperTmp -Force -ErrorAction SilentlyContinue
            $script:HelperTmp = $null
        }
    }
    Say "install code ok"
}

# -------------------------------------------------------------- token / name
if (-not $Token) {
    Die "no token. Usage: .\install.ps1 -Token <TOKEN> [-Name LABEL] [-Console] [-RemoteUpdate] [-AutoUpdate]   or   .\install.ps1 -Code <CODE>"
}
# Same shape the relay accepts. Beyond catching typos this is what keeps a token
# with a quote in it from becoming part of a task definition, which is XML.
if ($Token -notmatch '^[A-Za-z0-9_-]+$') { Die "token has characters outside [A-Za-z0-9_-]" }
if ($Token.Length -lt 24 -or $Token.Length -gt 128) { Die "token must be 24-128 characters" }

# The three the Dashboard's line carries, by shape: each is about to be a line
# of a file the helper reads, and one that is not what it says is refused
# here, while somebody is watching, rather than left where it lets nobody in.
if ($PubKey -and $PubKey -cnotmatch '^[A-Za-z0-9+/]{43}=$') { Die "-PubKey is not a dashboard key (32 bytes in base64)" }
$Passkeys = @()
if ($Passkey) {
    foreach ($one in ($Passkey -split ',')) {
        if ($one -cnotmatch '^(es256|rs256):[A-Za-z0-9+/_=-]{40,1600}$') { Die "-Passkey is not a list of passkeys (es256:<base64> or rs256:<base64>, commas between)" }
        $Passkeys += $one
    }
}
if ($Join -and $Join -cnotmatch '^[A-Za-z0-9_-]{43}$') { Die "-Join is not a joining key" }
# The primary token, as install.sh checks it: <b64 signing key>.<64 hex>.<64
# hex>.<tc address>. Shape only; the helper checks the rest. It needs the
# tunnel the join travels over.
$PrimaryParts = $null
if ($Primary) {
    if ($Primary -cnotmatch '^([A-Za-z0-9+/]{43}=)\.([0-9a-f]{64})\.([0-9a-f]{64})\.(tc[A-Za-z0-9_-]{16,2048})$') {
        Die "-Primary is not a primary token (want <key>.<node>.<join>.<tc address>)"
    }
    $PrimaryParts = @($Matches[1], $Matches[2], $Matches[3], $Matches[4])
    $directOn = if ($PSBoundParameters.ContainsKey('Direct')) { [bool]$Direct } else { Test-Path -LiteralPath (Join-Path $ConfDir 'direct') -PathType Leaf }
    if (-not $directOn) { Die "-Primary needs -Direct (or a machine where the tunnel is already on)" }
}

# The relay URL is interpolated into the task's arguments. Keep it to an https
# URL made of characters that cannot end an argument and start another.
if ($Relay -notmatch '^https://[A-Za-z0-9:/._-]+$') { Die "relay must be an https:// URL" }

# Where tokens get renewed, for people running their own relay. It has to
# survive into the TASK -- a task carries no environment at all, so this goes in
# the same file as the token and the helper reads both from there.
$Site = $env:SUBNSUB_MONITOR_SITE
if ($Site -and $Site -notmatch '^https://[A-Za-z0-9:/._-]+$') {
    Die "SUBNSUB_MONITOR_SITE must be an https:// URL"
}

# ----------------------------------------------------------------- fetch
# Here already where the line carried an install code. Before the directories
# are made, as it always was: a machine this cannot run on is left untouched.
if (-not $script:HelperTmp) { $script:HelperTmp = Get-Helper }
$tmp = $script:HelperTmp

try {
    New-Item -ItemType Directory -Force -Path $BinDir  | Out-Null
    New-Item -ItemType Directory -Force -Path $ConfDir | Out-Null
    $bin = Join-Path $BinDir "$AppName.exe"
    # Land the verified bytes in the TARGET directory first, so the step that
    # replaces anything is a rename within one filesystem.
    #
    # $tmp is in the system temp directory, which is very often a different
    # volume -- and `Move-Item` across volumes silently degrades into a copy.
    # A copy is not atomic: interrupt it and the service path holds half a
    # binary, which is worse than holding the old one, and worse still because
    # the old process has already been stopped by then.
    $staged = Join-Path $BinDir ".$AppName.new"
    Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $tmp -Destination $staged -Force
    # Windows will not overwrite a running image, so whatever is running from
    # this path has to stop first. The Unix installer can skip this entirely.
    Stop-Helper $bin
    # The same order the agent uses to replace itself, for the same reason: the
    # running image can be RENAMED but not replaced in place, so it moves aside
    # and the new one takes the name. Both steps are renames inside one
    # directory, and the previous binary is kept -- `.prev` is what somebody
    # reaches for when an install goes wrong on a machine they cannot see.
    $prev = "$bin.prev"
    $done = $false
    foreach ($try in 1..10) {
        try {
            if (Test-Path -LiteralPath $bin) {
                Remove-Item -LiteralPath $prev -Force -ErrorAction SilentlyContinue
                Move-Item -LiteralPath $bin -Destination $prev -Force
            }
            try {
                Move-Item -LiteralPath $staged -Destination $bin -Force
            } catch {
                # Put the working one back before giving up. Without this the
                # service path is left empty by a failure the operator is about
                # to be told was survivable.
                if (Test-Path -LiteralPath $prev) {
                    Move-Item -LiteralPath $prev -Destination $bin -Force -ErrorAction SilentlyContinue
                }
                throw
            }
            $done = $true; break
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $done) {
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        Die "could not replace $bin -- something is still running it"
    }
    # The command, subnsub: a subnsub.cmd beside the program that runs it, put
    # here so that it is there for the lines printed below. The program writes
    # the same one itself where an earlier installer did not (go/name.go), and
    # -Uninstall knows it by its first line, as this does; one that runs a
    # program of an older name is written again for this one. A subnsub of
    # somebody's own is left alone, and the lines below then name the file.
    $cmd = $bin
    $shim = Join-Path $BinDir 'subnsub.cmd'
    $shimMark = '@rem subnsub: runs the program beside this file, installed under its earlier name.'
    try {
        $shimText = $shimMark + "`r`n" + '@"%~dp0' + (Split-Path -Leaf $bin) + '" %*' + "`r`n"
        if (Test-Path -LiteralPath $shim) {
            $ours = ([System.IO.File]::ReadAllText($shim)).StartsWith($shimMark)
        } else {
            $ours = -not (Test-Path -LiteralPath (Join-Path $BinDir 'subnsub.exe'))
        }
        if ($ours) {
            [System.IO.File]::WriteAllText($shim, $shimText)
            $cmd = $shim
        }
    } catch { }
    Say "installed $cmd"
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $script:HelperTmp = $null
}

# ----------------------------------------------------------------- token file
# Kept out of the task definition and out of the process arguments, so it does
# not show up in a process list.
#
# This matters more here than on Linux, where systemd reads a separate
# token-only EnvironmentFile and the token never reaches a command line. A
# scheduled task carries NO environment: the only two other places a token could
# go on this platform are the task's arguments -- readable by every process on
# the machine -- or the user's persistent environment, which would hand it to
# every program that user ever starts. So the helper reads this file itself.
#
# This is the BOOTSTRAP token and it is not the last word. Tokens expire after
# 30 days, and the helper trades its own in for a fresh one before that, writing
# the replacement to `token.current` beside this file. Re-running this installer
# with a newly pasted token still wins: the helper picks whichever of the two
# lasts longer, and a just-issued one always does.
$tokenFile = Join-Path $ConfDir 'token'
# Extra settings (the CLI Proxy API today) ride in the same private file; a
# plain reinstall preserves earlier lines unless the parameter is given again.
# Service checks are not configured here: they live in probes.json beside the
# token, written by the operator and read by the helper alone.
$extra = @{}
if (Test-Path -LiteralPath $tokenFile -PathType Leaf) {
    foreach ($line in [IO.File]::ReadAllLines($tokenFile)) {
        if ($line -match '^(MON_CPA_URL|MON_CPA_KEY)=(.*)$') {
            $extra[$Matches[1]] = $Matches[2]
        }
    }
}
foreach ($pair in @(@('MON_CPA_URL',$CpaUrl), @('MON_CPA_KEY',$CpaKey))) {
    if ($null -ne $pair[1] -and $pair[1] -ne '') { $extra[$pair[0]] = [string]$pair[1] }
}
foreach ($value in $extra.Values) {
    if ($value -match '[\x00-\x1F\x7F]') { Die 'CLI Proxy API configuration contains a control character' }
}
$lines = "SUBNSUB_MONITOR_TOKEN=$Token`n"
if ($Site) { $lines += "SUBNSUB_MONITOR_SITE=$Site`n" }
foreach ($key in @('MON_CPA_URL','MON_CPA_KEY')) {
    if ($extra.ContainsKey($key)) { $lines += "$key=$($extra[$key])`n" }
}
Write-TextFile $tokenFile $lines
Protect-File $tokenFile

# Record what this run actually installed, so -Uninstall removes THIS install
# rather than whatever the defaults would point at today.
Write-TextFile (Join-Path $ConfDir 'manifest') "INSTALLED_BIN=$bin`nINSTALLED_LABEL=$TaskName`nINSTALLED_RELAY=$Relay`n"

# ------------------------------------------------------------------ name file
# Written as a file rather than passed through the task definition on purpose: a
# name is free text -- spaces, quotes, CJK -- and a task definition is XML. The
# helper reads it, trims it and drops control characters; nothing here has to be
# escaped because nothing here is a template.
if ($Name) {
    $nameFile = Join-Path $ConfDir 'name'
    Write-TextFile $nameFile "$Name`n"
    Protect-File $nameFile
}

# --------------------------------------------------------- console / update
# The switches that let the dashboard run commands here and replace this binary.
# Their EXISTENCE is the setting; nothing reads what is in them. Written only
# when asked for, and removed only when given as off (-Console:$false) -- a
# reinstall that does not name a switch leaves an operator's earlier decision
# alone rather than silently reversing it in either direction.
function Set-Switch([string]$File, [string]$Param) {
    $f = Join-Path $ConfDir $File
    if (-not $script:Given.ContainsKey($Param)) { return }
    if ($script:Given[$Param]) {
        Write-TextFile $f "on`n"
        Protect-File $f
    } else {
        Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    }
}
$script:Given = @{}
foreach ($k in @('Console', 'RemoteUpdate', 'AutoUpdate', 'Direct')) {
    if ($PSBoundParameters.ContainsKey($k)) { $script:Given[$k] = [bool]$PSBoundParameters[$k] }
}
Set-Switch 'console' 'Console'
# As in install.sh: its own file, also beside the console's, so that a later
# `console off` leaves an update switch that was set here explicitly.
Set-Switch 'update' 'RemoteUpdate'
# The timer's switch. Harmless on its own, since the helper counts it only
# beside the update switch -- and said out loud when that one is not on.
Set-Switch 'autoupdate' 'AutoUpdate'
if ($AutoUpdate -and -not (Test-Path (Join-Path $ConfDir 'update')) -and -not (Test-Path (Join-Path $ConfDir 'console'))) {
    Say "note: -AutoUpdate counts only with remote updates on; add -RemoteUpdate, or run:  & '$cmd' update on"
}
# Until 2026-10-13 a marker file here switched the read-only diagnostics on.
# The helper no longer reads it, so a leftover is removed.
Remove-Item -LiteralPath (Join-Path $ConfDir 'diagnostics') -Force -ErrorAction SilentlyContinue

# --------------------------------------------------------- trusted key files
# APPENDED, never overwritten: running the installer again from a second
# browser is how a second key gets added, and truncating here would silently
# revoke the first one. A key is present when it is a line's first field: the
# helper writes a browser's key with the passkey that vouched for it after it.
function Add-Line([string]$File, [string]$Line, [switch]$FirstField) {
    $f = Join-Path $ConfDir $File
    $have = @()
    if (Test-Path -LiteralPath $f -PathType Leaf) { $have = @([IO.File]::ReadAllLines($f)) }
    foreach ($l in $have) {
        $got = if ($FirstField) { ($l.Trim() -split '\s+', 2)[0] } else { $l }
        if ($got -ceq $Line) { return }
    }
    $text = ''
    foreach ($l in $have) { if ($l -ne '') { $text += "$l`n" } }
    Write-TextFile $f ($text + "$Line`n")
    Protect-File $f
}
if ($PubKey) { Add-Line 'trusted-keys' $PubKey -FirstField }
foreach ($one in $Passkeys) { Add-Line 'trusted-passkeys' $one }

# ------------------------------------------------------------- joining key
# For the helper alone, which deletes it once it has signed with it. Written
# under another name first, so that the helper never reads half of it.
if ($Join) {
    $f = Join-Path $ConfDir 'join-seed'
    Write-TextFile "$f.new" "$Join`n"
    Protect-File "$f.new"
    Move-Item -LiteralPath "$f.new" -Destination $f -Force
}

# ------------------------------------------------------------- the tunnel
# The same shape as the console's switch: existence is the setting, written
# only when asked for and removed only when given as off (-Direct:$false).
Set-Switch 'direct' 'Direct'
# Readings kept on the relay, or not: the word itself, since no file means a
# computer from before the switch, which reported.
if ($PSBoundParameters.ContainsKey('RelayStore')) {
    $f = Join-Path $ConfDir 'relay-store'
    Write-TextFile $f ($(if ($RelayStore) { 'on' } else { 'off' }) + "`n")
    Protect-File $f
}
# The address changes if the tunnel's identity does, and an old one would be
# shown as though it were current.
if ($script:Given.ContainsKey('Direct') -and $script:Given['Direct']) {
    Remove-Item -LiteralPath (Join-Path $ConfDir 'address') -Force -ErrorAction SilentlyContinue
}
# The primary join (go/primary.go), as install.sh writes it: the signing key
# pinned for the coordination kinds only, and the join key held until the
# helper's join lands. Each under another name first.
if ($PrimaryParts) {
    $f = Join-Path $ConfDir 'delegated-keys'
    Write-TextFile "$f.new" "$($PrimaryParts[0]) nodekey:$($PrimaryParts[1]) primary`n"
    Protect-File "$f.new"
    Move-Item -LiteralPath "$f.new" -Destination $f -Force
    $f = Join-Path $ConfDir 'primary-join'
    Write-TextFile "$f.new" "$($PrimaryParts[3])`n$($PrimaryParts[2])`n"
    Protect-File "$f.new"
    Move-Item -LiteralPath "$f.new" -Destination $f -Force
}

# Materialise this machine's dashboard id now rather than leaving it to the
# first run of the task.
& $bin name *> $null

# A computer removed from the Dashboard (the x on its card) is refused by the
# relay until the helper is installed again on it: this is that word, carried
# by the next report. On a computer that was never removed it changes nothing.
& $bin rejoin *> $null

# ------------------------------------------------------------------ task
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $bin -Argument "connect $Relay" -WorkingDirectory $HOME

# Two triggers, and the second one is what stands in for `Restart=always`.
#
# A task that fails can be restarted, but a task that EXITS CLEANLY has simply
# finished -- and exiting cleanly is exactly what a helper does after replacing
# its own binary. So the restart cannot hang off failure. A trigger that fires
# every minute, combined with IgnoreNew below, does the job with no timer and no
# state: while the helper is running the trigger starts nothing at all, and the
# minute it is not, one starts.
$atLogon = New-ScheduledTaskTrigger -AtLogOn -User $me
# With no duration the repeating goes on for good, on every Windows this
# installer runs on (10 and later). [TimeSpan]::MaxValue, which older advice
# gives for "for good", is refused when the task is registered there.
$every = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
# Should a build refuse that one, the fallback is DAILY, not a single 24-hour
# window, and the difference is the whole point: a one-shot trigger repeating
# for a day stops repeating after a day, and a machine that stays logged in --
# a server, which is most of them -- would then have no restart path at all.
# A daily trigger takes no repetition from the cmdlet, so it borrows one.
$daily = New-ScheduledTaskTrigger -Daily -At (Get-Date)
$daily.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) `
    -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Hours 24)).Repetition
$triggerSets = @(@($atLogon, $every), @($atLogon, $daily))

$settings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
# Deliberately NOT -Hidden. A background process that phones out belongs in the
# list the machine's owner sees when they go looking for background processes
# that phone out.

# S4U runs the task whether or not anybody is signed in, which is what a server
# needs and what a laptop does not care about. It also needs a privilege a
# standard user usually does not have, so it is tried and not required.
$registered = $false
$whenever = $false
$why = ''
# -ErrorAction on each call: these cmdlets live in a module, which does not see
# this script's $ErrorActionPreference, and a registration that failed would
# otherwise be reported as done.
foreach ($logon in @('S4U', 'Interactive')) {
    foreach ($set in $triggerSets) {
        try {
            $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType $logon -RunLevel Limited -ErrorAction Stop
            Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $set `
                -Settings $settings -Principal $principal -Force -ErrorAction Stop `
                -Description "subnsub - pushes AI coding quota to $Relay" | Out-Null
            $registered = $true
            $whenever = ($logon -eq 'S4U')
            break
        } catch { $why = "$_".Trim() }
    }
    if ($registered) { break }
}
if (-not $registered) {
    Die "could not register the scheduled task ($why). Run manually:  & '$cmd' connect $Relay"
}
try { Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { Die "the scheduled task is registered and did not start ($("$_".Trim())). Run manually:  & '$cmd' connect $Relay" }
Say "started (Get-ScheduledTask $TaskName)"
if ($whenever) {
    Say "runs:           whether or not you are signed in"
} else {
    # The same warning `loginctl enable-linger` exists for on Linux, and the
    # same consequence: on a box you sign into occasionally, signing out stops
    # the thing that was supposed to be watching it.
    Say "runs:           while you are signed in (signing out stops it)"
    Say "                for a headless machine, re-run this from an elevated"
    Say "                PowerShell to register it to run whether or not you are."
}

Say ""
Say "pushing to $Relay every 30s."
Say "check locally:  & '$cmd'"
# Stated on every install, not only when it was just switched on: a machine that
# can be typed at from a web page is something the person standing here should
# be told about, including when they inherited the setting from whoever
# installed it last.
if (Test-Path (Join-Path $ConfDir 'console')) {
    Say "console:        ON - the dashboard can run commands here as $me."
    Say "                off with:  & '$cmd' console off"
} else {
    # No caveat about a sandbox here, unlike Linux: there is no confinement on
    # this platform for the switch to disagree with, so turning it on later is
    # the whole procedure.
    Say "console:        off. Turn it on with:  & '$cmd' console on"
}
if (Test-Path (Join-Path $ConfDir 'trusted-keys')) {
    Say "dashboard key:  pinned - the console and the files answer that browser alone,"
    Say "                over the encrypted tunnel."
}
if (Test-Path (Join-Path $ConfDir 'console')) {
    Say "update:         ON - implied by the console, which can already run this installer."
} elseif (Test-Path (Join-Path $ConfDir 'update')) {
    Say "update:         ON - the dashboard can replace subnsub here. Nothing downloads"
    Say "                until you press it, and only a checksummed release will install."
    Say "                off with:  & '$cmd' update off"
} else {
    Say "update:         off. Turn it on with:  & '$cmd' update on"
}
Say "log:            $(Join-Path $ConfDir 'log')"
Say "uninstall:      .\install.ps1 -Uninstall"
