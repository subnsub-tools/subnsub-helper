# subnsub

> The program and its command are `subnsub`. Until 2026-12-27 both were called `subnsub-helper`, and some names stay as they were, so that scripts, permissions and updates go on working: the file `~/.local/bin/subnsub-helper` (with the command `subnsub` beside it), the folder `~/.config/subnsub-helper`, the service, and this repository. `subnsub-helper …` does the same as `subnsub …`, and every release carries each binary under both names, `subnsub-<os>-<arch>` and `subnsub-helper-<os>-<arch>`, the same bytes.
>
> Until 2026-11-06 the program and this repository were called `subnsub-monitor`. A machine installed before then keeps its old binary, directory and service names until it is installed again (the installer moves it over), and runs the same code: it updates itself as before.

The open-source host agent for [SUB&SUB Monitor](https://tools.subnsub.com/monitor) — a single static Go binary that runs on remote machines, collects AI coding tool quotas and system health metrics, and reports them outbound without opening any inbound ports.

```
  Remote machine                                       Browser
  ┌──────────────────┐                           ┌─────────────────┐
  │     subnsub      │── HTTPS push ──▶ Relay ◀──│  Monitor page   │  Relay mode (with account)
  │                  │                           │                 │
  │                  │◀══ WireGuard (tailcat) ══▶│                 │  Direct mode (no account,
  └──────────────────┘    via DERP relay         └─────────────────┘  no relay, no token)
```

Nothing listens on the machine for the internet. subnsub dials out: either pushing snapshots over HTTPS to the relay, or establishing an end-to-end encrypted WireGuard tunnel (via a DERP relay) that only authorized browsers can open. The one exception is direct mode: on a Tailscale, EasyTier, ZeroTier or NetBird network, subnsub also answers on the machine's address there (see [Tailnet road](#tailnet-road) and [Other private networks](#other-private-networks)).

This repository contains subnsub (`go/`), the installation scripts (`install.sh`, `install.ps1`), ready-to-use custom metric definitions (`metrics.d.examples/`), and the single-file Python reference implementation (`reference/monitor.py`). For a complete breakdown of what leaves the machine, what the relay stores, and how command signing works, see the [Trust & Security Model](https://tools.subnsub.com/monitor-security).

## Contents

- [Installation](#installation)
  - [Android over USB](#android-over-usb)
- [Direct mode](#direct-mode)
  - [Tailnet road](#tailnet-road)
  - [Other private networks](#other-private-networks)
  - [Music](#music)
  - [Files](#files)
  - [Speed](#speed)
  - [Logins](#logins)
  - [Cloud keys](#cloud-keys)
  - [SUB&SUB network](#subsub-network)
  - [Pairing](#pairing)
- [Supported providers](#supported-providers)
  - [Subprocess execution rules](#subprocess-execution-rules)
- [Security & privacy model](#security--privacy-model)
- [System metrics](#system-metrics)
- [Machine identity & naming](#machine-identity--naming)
- [Remote console & command signing](#remote-console--command-signing)
  - [Command signing (`trust`)](#command-signing-trust)
  - [A browser the account's passkey vouches for (`passkey`)](#a-browser-the-accounts-passkey-vouches-for-passkey)
  - [Portable terminal access (`clone`)](#portable-terminal-access-clone)
- [Updates](#updates)
- [Coding-agent sessions](#coding-agent-sessions)
- [Service checks](#service-checks)
- [Custom metrics (`metrics.d`)](#custom-metrics-metricsd)
  - [Command-backed tiles (`exec`)](#command-backed-tiles-exec)
  - [Tile actions](#tile-actions)
  - [Built-in icons](#built-in-icons)
  - [Pushing metrics over `metrics.sock`](#pushing-metrics-over-metricssock)
  - [Custom quota cards](#custom-quota-cards)
  - [Example definitions](#example-definitions)
- [CLI Proxy API](#cli-proxy-api)
- [CLI reference](#cli-reference)
- [Environment variables](#environment-variables)
- [Configuration & state files](#configuration--state-files)
- [Building from source](#building-from-source)
- [Reference implementation](#reference-implementation)
- [Attribution](#attribution)
- [Reporting issues](#reporting-issues)
- [License](#license)

## Installation

**Supported platforms:** `linux/amd64`, `linux/arm64`, `linux/arm` (ARMv7), `darwin/amd64`, `darwin/arm64`, `freebsd/amd64`, `freebsd/arm64`, `windows/amd64`, `windows/arm64` (Windows 10 1809 or later), and `android/arm64` (installed over USB; see [Android over USB](#android-over-usb)).

```sh
curl -fsSL https://tools.subnsub.com/monitor/install.sh | sh -s -- <TOKEN>
```

To inspect the script before running it:

```sh
curl -fsSL https://tools.subnsub.com/monitor/install.sh -o install.sh
less install.sh && sh install.sh <TOKEN>
```

From subnsub 2026.12.24.2 the line may carry a short code in place of the token, the keys and the switches (`installcode.go`):

```sh
curl -fsSL https://tools.subnsub.com/monitor/install.sh | sh -s -- k7qd2.m9xtp.4hzra.8wn3c.6fjvb
```

The page that makes the line seals all of it in the browser and leaves the sealed box with the site. The code never goes to the site: two things are derived from it with HKDF-SHA256, the name the box is kept under and the AES-256-GCM key that seals it, with the name bound in as additional data. The installer downloads subnsub and verifies it as it always does, runs `subnsub install-code CODE`, which fetches the box and opens it, and goes on as if the long line had been typed. A box that was changed, or one handed out under another name, does not open. On Windows the code is given as `-Code`.

From subnsub 2026.12.28.3 the sealed line may come without the token (format 2). The installer then asks the site for it when it runs: `install-code` sends the name, a third value derived from the code (the site holds only its SHA-256, so it knows the asker has the code without having it), and a mark of this computer that is the same on every asking and different under every command (16 bytes of SHA-256 over a fixed word, the command's name and the system's install id). The site answers while the command stands: not taken back by its owner, not past its day, and not having installed more computers than it was made for. A command that was taken back or used up is refused in plain words and nothing is installed. What this does not do: the token is the account's machine token, the same for every computer, so a command that was taken back stops the next use, not a token that was already given.

On Windows, in PowerShell:

```powershell
& ([scriptblock]::Create((irm https://tools.subnsub.com/monitor/install.ps1))) -Token <TOKEN>
```

To inspect that script first:

```powershell
irm https://tools.subnsub.com/monitor/install.ps1 -OutFile install.ps1
notepad install.ps1
.\install.ps1 -Token <TOKEN>
```

The installer places a single static binary in `~/.local/bin/subnsub-helper`, with the command `subnsub` as a link beside it, and registers it to start at login — a systemd **user** unit on Linux (or a `crontab @reboot` keep-alive loop where user systemd is unavailable), and a LaunchAgent on macOS. It requires no `sudo` and writes nothing outside your home directory. On Windows, `install.ps1` places `subnsub-helper.exe` in `%USERPROFILE%\.local\bin`, with a `subnsub.cmd` beside it that runs it, and registers a scheduled task, `subnsub-helper`, that starts it at logon and starts it again within a minute if it has stopped. It requires no administrator rights, installs no service and writes nothing outside your profile.

To uninstall:

```sh
sh install.sh --uninstall
```

On Windows: `.\install.ps1 -Uninstall`.

Uninstalling stops the service, notifies the relay that the machine has been removed, and deletes the binary and subnsub's configuration directory. From subnsub 2026.12.27.4 the whole directory goes (`~/.config/subnsub-helper`): credentials first, then everything else in it, so nothing of subnsub's is left behind (earlier versions kept `trusted-keys`, `econ-key`, `history.jsonl` and `metrics.d/`). The same call also stops the Tailscale Serve entries subnsub made and signs its Telegram sessions out. If something is mounted inside the directory, the installer leaves the folder in place, says so, and asks you to restart the computer and run the uninstall again.

A computer's card on the dashboard can also uninstall subnsub, which then removes itself in the same way. From subnsub 2026.12.27.4 the main computer answers that request with `uninstall-primary` and does nothing: the main computer is uninstalled at the machine itself, with the line above. Its card can still be removed from the dashboard.

Removing a computer on the dashboard (the × on the card of one that has stopped reporting) does not uninstall anything. From subnsub 2026.12.09.1, the relay answers that computer's reports with `410 machine removed` and keeps nothing from them, so its card does not come back when subnsub reports again. subnsub writes that response to its log once and retries about once an hour. Running the install command on that computer again brings it back: the installer runs `subnsub rejoin`, which leaves a mark (`rejoin` in the configuration directory); the next report carries it, and the mark is deleted when a report is accepted. The machine keeps its `agent_id`. It stays out of the SUB&SUB network until a rule that names it is confirmed with the passkey. A computer removed before this relay update still comes back with its next report.

The `<TOKEN>` comes from your signed-in Monitor dashboard. You can use the same token on every machine you want to watch; each machine generates its own random `agent_id` on first run and appears as a separate card. All flags below are optional:

| Flag | Description |
|---|---|
| `--name "tokyo build box"` | Set the display name shown on the machine card (never inferred from the hostname) |
| `--second` | This subnsub shares its computer, or its computer's identifier, with another one of the same account on purpose (see [Machine identity & naming](#machine-identity--naming)) |
| `--console` | Allow the dashboard to run shell commands on this machine (off by default; see [Remote console & command signing](#remote-console--command-signing)) |
| `--remote-update` | Allow the dashboard to trigger binary updates (implied by `--console`) |
| `--auto-update` | Check hourly for newer releases and install automatically (requires remote updates enabled) |
| `--sessions-sync` | Redact and sync local coding-agent transcripts to your account archive |
| `--direct --allow nodekey:…` | Enable direct mode for the specified browser node key (no account or token required; see [Direct mode](#direct-mode)) |
| `--pair <token>` | Pair with the self-hosted Monitor page that made the line, for the last `--allow` key on it, so the machine shows up there without its address being pasted back (see [Pairing](#pairing)) |
| `--derpmap https://…` | Use a custom DERP map URL instead of the default public map |
| `--music` | With `--direct`, switch music on for the browsers on the direct allowlist; no folder is shared until one is named with `--music-dir` or `music add`, or chosen on the page where the console is on. On a machine that already runs subnsub, the same line switches it on there (`--music=off` stops sharing; see [Music](#music)) |
| `--music-dir PATH` | Share this folder (repeatable; implies `--music`) |

`install.ps1` takes the same choices as parameters: `-Name`, `-Console`, `-RemoteUpdate`, `-AutoUpdate` and `-Direct`, and `-PubKey`, `-Passkey` and `-Join` for the keys a dashboard's line carries. A switch written `-Console:$false` turns it off on a machine where an earlier install turned it on. It has no parameters for `--allow`, `--pair`, `--derpmap`, `--sessions-sync` or music.

When copied from a signed-in dashboard, the install command also sets `MON_PUBKEY=…` to pin your dashboard's Ed25519 public key in `~/.config/subnsub-helper/trusted-keys` (see [Command signing (`trust`)](#command-signing-trust)).

**Inline checksum verification:** `install.sh` embeds the expected SHA-256 checksums for every published binary directly in the script (`SUM_*`), and `install.ps1` those of the two Windows binaries (`$SUM_windows_*`). Each downloads the binary from this repository's release of its version first, and from `tools.subnsub.com` only when GitHub cannot be reached; the embedded checksum decides either way, and the site serves the same files as the release.

**Where the binaries come from:** every release is built by this repository's [release workflow](.github/workflows/release.yml) on GitHub's runners, from the tagged source: it runs the tests, builds the binaries with `go/build.sh`, stamps `install.sh` and `install.ps1` with their checksums (`go/stamp-install.sh`) and attaches a signed build provenance attestation to each binary. To check that a binary was built there, from that tag:

```sh
gh attestation verify subnsub-helper-linux-amd64 --repo subnsub-tools/subnsub-helper
```

Verify downloaded scripts against [`install.sh`](install.sh) in this repository or build from source to confirm binary reproducibility.

**macOS code signature:** the two macOS binaries are code-signed by the release workflow ([`go/sign-darwin.sh`](go/sign-darwin.sh)) under the identifier `com.subnsub.helper`, with the self-signed certificate in [`go/macos-signing-cert.pem`](go/macos-signing-cert.pem). macOS keeps the access a person gave a program (Downloads, Documents, another disk) against its signing identity; an unsigned or ad-hoc signed binary is a new program after every update and is asked about again, while one certificate and one identifier make every release the same program. The certificate is not issued by Apple and is no statement of origin — the attestation and the checksums above are. `codesign -d -r- ~/.local/bin/subnsub-helper` shows the identity: `identifier "com.subnsub.helper" and certificate root = H"48400064df8062436ac6e9db1091d76aff6509a4"`. From 2026.12.10.2, the two macOS builds of `subnsub-telegram` (see [out on the owner's Macs](#out-on-the-owners-macs)) are signed the same way, under the identifier `com.subnsub.telegram`.

**Local Network on macOS:** macOS asks before a program connects to a device on the local network: Wi-Fi, Ethernet and the other interfaces it counts as local, ZeroTier's `feth` among them, but not the VPN interfaces Tailscale, EasyTier and NetBird use. subnsub runs as a LaunchAgent, which macOS does not exempt (Apple's TN3179). The first time it connects to such a device (tailcat's direct path to another of your computers on the same network, a [service check](#service-checks), a WebDAV music folder), macOS asks whether `subnsub` (`subnsub-helper` on a Mac installed before 2026-12-28) may find and connect to devices on your local network. Until it is allowed, at that prompt or later in System Settings → Privacy & Security → Local Network, those connections fail: two of your computers on that network do not connect directly over it, and those checks and folders cannot be reached. Connections to subnsub need no such permission, and its connections over the tailnet, to the Mac's own addresses and to the internet are not affected. The macOS binaries carry an Info.plist ([`go/macos-info.plist`](go/macos-info.plist)), whose `NSLocalNetworkUsageDescription` is the reason the prompt gives. The Go linker cannot embed one, so `build.sh` puts it in the section `__TEXT,__info_plist` itself ([`go/tools/infoplist`](go/tools/infoplist/main.go)), and `sign-darwin.sh` checks that the signature covers it.

**Platform notes:**
- **FreeBSD:** Because FreeBSD has no default per-user service manager, `install.sh` installs the binary and token without modifying system files, then prints a ready-to-use `daemon(8)` command and an `/etc/rc.d` script you can install if desired.
- **OpenWrt:** When run as `root`, subnsub registers `/etc/init.d/subnsub-helper` (`procd`) via `subnsub autostart` so it survives router reboots.
- **Windows:** From subnsub 2026.12.08.1, Windows binaries are published again (they were withdrawn on 2026-08-01). On Windows, subnsub reports to Monitor, serves [Files](#files) and takes part in the [SUB&SUB network](#subsub-network), including its SSH. From subnsub 2026.12.08.3 it also gives a terminal (a pseudoconsole; PowerShell 7, else Windows PowerShell, else `cmd.exe`), the programs and listening ports, storage readings, and [Logins](#logins) where OpenSSH for Windows is installed: its configuration in `%ProgramData%\ssh`, where its server listens, the keys of subnsub's account and `administrators_authorized_keys`, and the last 24 hours of the event log's `OpenSSH/Operational` channel, counting only what OpenSSH wrote as the system. Ending a program there is always immediate (`TerminateProcess`), a scan does not enter junctions or mounted folders, and nothing is moved to the Recycle Bin. Logons at the screen and over Remote Desktop are not read. It runs as a scheduled task of the signed-in user, not as a service, and keeps its state in `%USERPROFILE%\.config\subnsub-helper`.
- **Android:** From subnsub 2026.12.10.1, the Android binary is published again (it was withdrawn on 2026-12-05). On a phone, subnsub is installed over USB from a computer, not with `install.sh`, which stops on Android and prints where to install it instead; see [Android over USB](#android-over-usb).

### Android over USB

subnsub is installed on a phone over USB from a browser on a computer (Chrome or Edge), not from Termux: inside Termux subnsub runs as an Android app, and Android prevents apps from reading the system's CPU usage, load, disk throughput, network counters, process count and temperatures.

With **USB debugging** on and the phone plugged into the computer, go to the [Dashboard](https://dashboard.subnsub.com), choose **Android** in **Add a computer** (a new account is asked for its first computer the same way), and press **Connect phone**:
1. The browser speaks ADB over WebUSB, downloads `subnsub-helper-android-arm64`, verifies its SHA-256 against `SHA256SUMS`, pushes it to `/data/local/tmp`, and starts it as the `shell` user (UID 2000), which has read access to system health metrics without root.
2. subnsub started as the shell user stops when the phone restarts or USB debugging is switched off. On a phone rooted with **Magisk**, the **Root** switch installs subnsub under `/data/adb/subnsub-monitor` with a `/data/adb/service.d` boot script; what runs as root is a copy whose SHA-256 has been checked.
3. subnsub runs on Android 8 and later and is supported from Android 11. The shell user cannot read `/sys/class/thermal`, so temperatures come from the thermal service (`dumpsys thermalservice`), along with the device's throttling status and the battery. Where the shell user cannot create a socket file, subnsub's local sockets are abstract ones, and both ends check that the other is the same user or root. Set `MON_DNS=<ip>[,<ip>]` if the device blocks the shell user from querying the system DNS resolver. Run `subnsub selftest` to inspect what the device allows subnsub to read.

To uninstall subnsub from a phone, run this from a computer with `adb`: `adb shell 'pkill -f "/data/local/tmp/subnsub-monitor-home/[s]ubnsub-helper"; rm -rf /data/local/tmp/subnsub-monitor-home /data/local/tmp/subnsub-monitor /data/local/tmp/subnsub-setup.sh'`. If it was installed with root, run the same as root with `/data/adb/subnsub-monitor` in place of `/data/local/tmp/subnsub-monitor-home`, and remove `/data/adb/service.d/subnsub-helper.sh` too. If it was installed under Termux before 2026-10-02, run `sh install.sh --uninstall`.

## Direct mode

Direct mode connects your browser straight to the machine without an account, a relay token, or any SUB&SUB server storing your metrics:

```sh
curl -fsSL https://tools.subnsub.com/monitor/install.sh | sh -s -- --direct --allow nodekey:<YOUR_BROWSER_KEY>
```

The Direct card on the Monitor page generates a browser node key and prints this command. When installation completes, subnsub opens an end-to-end encrypted WireGuard tunnel (using the tailcat data plane over a DERP relay) and prints its `tc1:…` address. Paste that address into the Monitor page to connect directly.

- **Zero server-side storage:** The DERP relay forwards encrypted WireGuard packets only. By default subnsub uses the public tailcat DERP map; pass `--derpmap` / `MON_DERPMAP` to use your own DERP server. All metrics and 30-day history stay on the machine and in your browser.
- **Relay features not present in standalone direct mode:** Cloud presence history, relay-stored trends while the machine is unreachable, cloud session archiving, web push notifications, and cross-machine account folding require an account and relay connection.
- **Read-only by default:** The tunnel only starts when at least one browser key is listed in `~/.config/subnsub-helper/allowed-clients` (`subnsub allow <key>` / `disallow <key>`). Allowing a browser node key grants **read-only** observation (`hello`, snapshots, 1 Hz health stream, and local history). Commands, interactive terminals and the machine's screen require the browser's Ed25519 signing key to be pinned in `trusted-keys` (`MON_PUBKEY` or `subnsub trust <key>`).
- **A first key from a dashboard:** the install line of a signed-in dashboard carries no browser tunnel key. The page sends the key as a signed `allow` through the relay's mailbox once the machine's first reading has arrived. From subnsub 2026.12.08.2, a machine checks the mailbox every 5 seconds for its first 3 minutes if the tunnel is switched on, a key or passkey is pinned, no browser is on its list, and the console, remote updates or diagnostics are on; before, that first wait could last a minute. The tunnel starts as soon as the key is written (previously, the list was read every 10 seconds), a tunnel that is up admits a new key at once, and the result of the `allow` is held for up to 4 seconds so that it carries the tunnel's address.
- **Hybrid mode (Relay + Direct):** When configured with both a relay token and `--direct`, both transports run side by side. Interactive terminals, the machine's screen and plaintext shell commands always travel exclusively over the direct tunnel, never through the relay. Set `MON_TRANSPORT=relay` or `MON_TRANSPORT=tailcat` to force a single transport.
- **CLI controls:** `subnsub direct on|off`, `allow`, `disallow`, and `address` (prints the direct address and node key, and a pairing still waiting). From subnsub 2026.11.05.1 there is no transfer pipe: browsers send files to each other over tailcat with no machine in the middle, so `transfer` only says so, and `MON_TRANSFER` and the `no-transfer` file are no longer read.

### Tailnet road

From subnsub 2026.11.03.1, a machine in direct mode that is on a Tailscale network also listens on its Tailscale address (normally port 8126), so a browser on a computer that runs Tailscale reaches it through the operating system's Tailscale, directly over UDP whenever Tailscale can manage it, instead of through DERP. The page tries this road first, then the tunnel, then the relay.

- **Tailscale's own address only:** from subnsub 2026.12.10.3, the address is one reported for this machine by Tailscale's local API (`status?peers=false`) and present on one of the machine's interfaces. Where that API cannot be queried, an address on an interface that only Tailscale creates (`tailscale0`, `Tailscale`), or one named by Tailscale's resolver at `100.100.100.100`, is used instead. Other networks (NetBird, Cloudflare Mesh) assign addresses in the same `100.64.0.0/10` range and use `utun` interfaces on macOS just as Tailscale does, so such an address is never used on its own. The name comes from Tailscale's resolver (`tailnet.go`). Nothing listens while Tailscale is down or no browser key is allowed. `MON_TAILNET=off` keeps the port closed.
- **The network is not trusted:** anything on the tailnet can reach the port. A browser takes the machine's X25519 key from a hello that came through the tunnel, its own key must be on `allowed-clients`, and a session is derived from both plus a fresh key on each side (HKDF-SHA256). Every request and answer is AES-256-GCM to that session, numbered so none can be replayed, cut short or moved. A struck key is refused on its next request.
- **What it carries:** the same read-only view, commands, terminals, screens, music and files as the tunnel.
- **Browsers:** Chrome, which can reach a local network address from an https page once the user allows local network access. Other browsers stay on the tunnel. See [the Monitor docs](https://tools.subnsub.com/monitor-docs) for the API.

### Other private networks

From subnsub 2026.12.10.4, the same road opens on EasyTier, ZeroTier and NetBird (`privroad.go`). On each address the network's own program reports as this machine's, subnsub listens with the same sealed session as on the tailnet (normally port 8126), and the hello lists these roads (`roads`: the network, address, port and key). The page dials the tailnet and all of these at once, keeps the first that answers the hello, and falls back to the tunnel.

- **The network's own word, never a range:** an address never counts by its range alone; the network's program on this machine must report it, except for ZeroTier without its API key. EasyTier: `easytier-cli peer`, the row whose cost is `Local`, on each RPC port from 15888 to 15899 that answers. ZeroTier: its local API (`/network`), the networks whose status is `OK`; without its API key, an address on an interface only ZeroTier creates (`feth` on macOS, `zt…` on Linux, `ZeroTier One [network]` on Windows), and only while ZeroTier is installed. NetBird: `netbird status --json`. The address must also be IPv4, in a range Chrome treats as local (10/8, 172.16/12, 192.168/16, 100.64/10), on one of the machine's interfaces, and not the tailnet's. At most four per network and eight in all, checked every minute; an address the system will not yet let subnsub listen on (Windows holds a new one back for a few seconds while it checks that no other machine has it) is tried again after 2, 5, 10 and 20 seconds. Nothing listens while no browser key is allowed.
- **Which way the bytes go:** `GET /v1/roadpath`, on these roads only and for browsers on `allowed-clients`, answers whether the connection to the browser's machine is direct or relayed, as that network reports it. EasyTier: the cost (`p2p` or `relay(N)`) and latency. ZeroTier: `/peer/<address>`, direct when it has an active, unexpired path and the service is not on its TCP fallback; the address comes from the browser machine's MAC address on that network's interface (`privroad_zerotier.go`). NetBird: the connection type (`P2P` or `Relayed`) and latency. The answer is `{"why":"unknown"}` when the network does not say, `"absent"` when its program cannot be asked, and `"local"` when the browser is on this machine.
- **ZeroTier's API key:** read from the copy ZeroTier's own app keeps in the user's folder (macOS, Windows) or from `~/.zeroTierOneAuthToken`, and on Linux also from the service's own file, which only root can read. It is sent only to ZeroTier's service. On Linux, subnsub first checks in `/proc/net/tcp` that every socket on the API port that `127.0.0.1` reaches belongs to root or to the owner of the service's folder. Elsewhere it uses only the port the service wrote down, as ZeroTier's own app does. Redirects are not followed.
- **The network is not trusted:** as on the tailnet, the session is sealed to the machine's key and the browser's, so the network underneath carries ciphertext only. Shelf links (`/s/`), `put` between Macs (`/tn/put`) and `/v1/tsping` stay on Tailscale's road and answer 404 on these.
- **A browser on a Mac and ZeroTier:** on macOS, ZeroTier's interface is an Ethernet interface (`feth`), so macOS counts its addresses as the local network: an app can connect to them only when it is turned on in System Settings → Privacy & Security → Local Network. A browser on a Mac can therefore reach a machine over ZeroTier only with that switch on. Accepting connections needs no such permission, so a Mac running subnsub can be reached over ZeroTier either way. Tailscale, EasyTier and NetBird use VPN interfaces (`utun`) on macOS, so the Local Network permission does not apply.
- **Off:** `MON_PRIVATE_ROADS=off` keeps these ports closed; `MON_TAILNET=off` closes them and the tailnet's.

### Music

From subnsub 2026.11.04.1, a machine in direct mode can share the music on it with the browsers on its `allowed-clients` list. The Monitor page's music player reads it over the tailnet road or the tunnel, never through the relay: no music route is reachable from the relay's mailbox, and the `music` command kind is refused there (`music.go`).

- **Switched on at the machine:** `subnsub music on` (which shares no folder by itself: from 2026.11.04.3 there is no default), `music add FOLDER`, `music add-webdav URL [--user NAME]` (the password comes from `MON_WEBDAV_PASSWORD` or is asked for), `music remove ID|FOLDER|URL`, `music rescan`, `music off`, and `music` to list what is shared. At install, `--music` turns it on (`--music-dir PATH`, repeatable, names folders; `--music=off` turns it off); rerunning the install line with `--music` on a machine that already has subnsub switches it on there. `MON_MUSIC=off` keeps it off for a run.
- **Or by the console:** from subnsub 2026.11.04.2, a machine whose console is on and which has pinned a dashboard key has music on without `music on`. That dashboard may already run any line here as this account, so every file the account can read is already its to read; holding the music back behind a second switch would add nothing (`update` follows the console for the same reason). From 2026.11.04.3 nothing is shared, and nothing on the disk is read, until a person chooses a folder: the dashboard may look through the machine's folders when somebody opens them on the page, and share the one chosen, by signed `browse` and `add-dir` commands over the tunnel; only then is that folder walked. The Music folder 2026.11.04.2 shared by itself, and wrote down in `music.json` when another folder was added from a page, is known by its id and dropped, with its index. A listing is one folder's own entries: its folders, how many audio files sit in it and the first of their names, read on a 15-second clock and never recursively; with an empty path it is the places to begin from (the Music folder, home, Downloads, `/`, mounted disks, `/Volumes/*`, drive letters). On macOS the places are named without being looked at, and a link in a listing is not followed to see where it leads, so nothing beyond what was opened is touched. macOS asks the person at the Mac before Desktop, Documents, Downloads, the media folders, iCloud Drive, other apps' data or another disk is read (a folder linked to one of them counts as it), and the read waits for the answer: a look held up there for 1.5 seconds is answered `permission-wait` while it goes on, and the page says the machine is waiting for permission and asks again until the panel is closed (an answer that comes after the page stopped waiting is kept ten seconds for the next ask); a walk held up the same way names the folder in its root's `ask`. A folder inside one already shared is refused as `already-shared`, one around shared folders takes their place, and `/`, `/proc`, `/sys` and `/dev` are refused as `too-broad`. Whether a folder is already shared is judged as the walk reaches it: a link inside a shared folder is not followed by the walk, so the folder it leads to may be shared on its own, and a link to `/` is refused like `/`. The checks on a folder run on the same clock as a listing, so a network disk that went away does not hold up the machine's other commands. `music off` at the machine, or `MON_MUSIC=off`, wins over the console (a `music.json` from before 2026.11.04.2 that says off stays off), and with the console off a machine never switched on at its keyboard shares nothing.
- **Only what the walk indexed:** a folder is walked for audio files (MP3, AAC/M4A, FLAC, Ogg/Opus, WAV, AIFF, WebM, CAF), at most 16 folders per machine, 100,000 tracks per folder and 24 levels deep. A request names a track by its path in that folder's index and is answered only if the index holds it; local reads go through `os.Root`, which refuses any path that leaves the folder. Tags, durations and covers are read on the machine (`musictags.go`); covers are scaled there (128, 256, 512 or 1024 px).
- **What travels:** `GET /v1/music` (the folders, their track counts and revisions), `/v1/music/index` (one page of a folder's tracks), `/v1/music/file` (a range of a track's bytes, at most 4 MiB per request) and `/v1/music/art` (a scaled cover), all over the tunnel or the tailnet road, sealed as everything else there is.
- **WebDAV:** a WebDAV folder (a NAS, Nextcloud) is listed with `PROPFIND` and read by range by subnsub itself (`musicdav.go`). A browser whose signing key the machine has pinned may add one, look through any folder again, or stop sharing one, by a signed `music` command over the tunnel; unless the console is on, it cannot look through or name a local folder, which is then added only at the machine. The account and password are kept in `music.json` (mode `0600`) on the machine and nowhere else. A server whose certificate the system does not trust is refused until its SHA-256 fingerprint is pinned (`cert-untrusted` carries the fingerprint for the page to show); a changed certificate is refused as `cert-changed`.

### Files

From subnsub 2026.11.05.1, the Monitor page's Files tab can look through, search, read and change the files on a machine whose console is on and which has pinned the dashboard's signing key. That key may already run a shell there as this account, so there is no second switch. It travels only over the tunnel or the tailnet road: the relay's mailbox refuses the `files` command kind (`tunnel-only`), and portable copies (`clone`) are refused. The hello reports `files`, and `files-write` for the commands that change the disk (`files.go`, `fileswrite.go`).

- **Reading:** signed `files` commands `list` (one folder's own entries), `search`, `walk`, `stop` and `open`. A search walks the disks while it runs and keeps nothing: no index is built and nothing is written. It goes home first, then each mounted disk, breadth first, each root on its own disk, never following a link and never entering hidden folders or package internals such as `node_modules`. A name matches when it holds every word of the question (case-insensitive; `*` and `?` as wildcards). A search stops at 1,000 matches, 200,000 folders or 90 seconds, or once the browser has not collected results for 30 seconds; a machine runs at most four at once, one per browser. `walk` lists every entry under one folder for copying it (hidden ones and package internals included, a link reported as a link, at most 100,000 entries). `search`, `walk` and `open` answer a 128-bit token for `/v1/files/search` (results, long-polled) and `/v1/files/file` (a file's bytes, at most 4 MiB a request, refused as `changed` once the file's size or time moved). A token works only on the tunnel of the peer that asked for it, and only while the console is on, that peer is on `allowed-clients` and the key that signed the command is still pinned; a file token lapses ten minutes after its last read.
- **Writing:** `put` opens an upload into a hidden part file beside its destination (`.subnsub-<k>.part`, created `0600` whatever the umask, never through a link), `POST /v1/files/put` carries its bytes in order (at most 4 MiB a piece), and `done` syncs it to the disk and gives it its name: by a hard link where the disk has them, so a name that is taken is never overwritten unless `replace` was asked for (`keep` takes "name (2)" instead, `fail` lets the page ask). An upload the page gave a key resumes from its part file's length after a dropped tunnel or a restart. A save that names what the page saw (`was`: the size and time from the listing) is refused as `changed-since` when the file changed on the disk meanwhile. `mkdir`, `rename`, `move` (within one disk; `cross-device` otherwise) and `trash` complete the set. Nothing is deleted: `trash` moves into this user's own trash (`~/.Trash` on macOS, the freedesktop trash elsewhere, from which the desktop can restore it), and where there is none to move into (Windows, Android, another disk) it answers `trash-unavailable`. The root, the system's top-level folders, the home folder and a mounted disk itself are refused as `too-broad`.
- **Bounded:** the disk work runs on a 15-second clock outside the command lock, so a network disk that went away holds up nothing else on the machine; a machine keeps at most 32 uploads open, 16 per browser, and closes one that has had no piece for 15 minutes.
- **Copies between computers:** from subnsub 2026.11.06.1, a copy or move from one machine (A) to another (B) is fetched by subnsub on B straight from A's, and the page only gives the orders (`filesgrant.go`, `filesfetch.go`, `fetchtailnet.go`). B makes a node key for the job (`fetch-key`; its private half never leaves B), the page signs a read-only grant for that key with its pinned dashboard key (`mon-grant-v1`: the agent, the node key, the paths, at most 24 hours) and enrolls it on A by a signed `grant` command, then sends B the job (`fetch`, `fetch-status`, `fetch-stop`). From subnsub 2026.11.15.1 B fetches over A's tailnet listener, where A has one, and over tailcat at once (direct where the two can reach each other, through DERP where they cannot): each road asks for the next piece of the file nobody has asked for, a road with nothing new to ask for asks for the piece the other is still bringing, and whichever copy arrives first is written while the other request is cancelled; with no tailnet listener, over tailcat alone. Pieces are written in order, and `fetch-status` names the roads, how each carries (direct, a peer relay, DERP) and the bytes each brought. (Before 2026.11.15.1: the tailnet first, tailcat when that did not answer.) Under the grant that key reaches A's hello, `/v1/files/grant/open`, `/v1/files/grant/walk`, `/v1/files/file`, `/v1/files/search` and `/v1/files/grant/done` inside the grant's paths, and nothing else: no command, terminal, upload, snapshot or music. A grant counts only while the key that signed it is pinned on A and A's console is on; B writes through the same part files as the page's uploads, so a stopped job resumes, and checks the size, time and hello A answers against what the page saw. The hello reports `files-grant` (A takes grants; only while its tailcat address is up) and `files-fetch` (B fetches).

**Full Disk Access on macOS:** from subnsub 2026.12.04.2 (`access.go`). macOS asks the person at the screen before a program reads Desktop, Documents, Downloads, the media folders, iCloud Drive or another disk, one folder at a time, and the read waits for the answer. For a `files` or `music` command that carries `acc`, subnsub without Full Disk Access does not read such a folder the first time: it answers `access-ask`, and the system shows no question. Three commands follow, behind the gate Files has: `access` says whether subnsub has Full Disk Access; `access-open` opens that page of System Settings on the Mac with `/usr/bin/open` (`no-screen` where there is no graphical session); `access-folders` says the folders are to be asked about one at a time. Either answer is kept in `access-asked`, and from then on a guarded folder is read as before, with the system's own question. Whether subnsub has the access is tested by opening `~/Library/Application Support/com.apple.TCC/TCC.db`, which macOS refuses at once and without a question. A command without `acc` is handled as before. The hello reports `access` on macOS.

### Speed

From subnsub 2026.11.06.1, the Speed tab measures the road between two of the person's own devices: this browser and one of its machines, or two machines (`speed.go`, `speedpeer.go`). The measured end serves `GET /v1/speed/ping` (an empty answer), `GET /v1/speed/down?n=` (n random bytes, at most 2 GiB, two minutes and a 20-second stall per write) and `POST /v1/speed/up` (read and dropped, at most 64 MiB a piece, answered with the bytes and milliseconds), at most eight transfers at once (`busy` beyond that). It answers browsers on `allowed-clients` (the hello reports `speed`), never a portable copy, and another machine holding a `speed` grant: the same `mon-grant-v1` shape with no paths and 15 minutes, which reaches the hello, these three paths and its own `grant/done`, and only while the console is on. Between two machines the page has the measuring one (B) make a node key (`speed-key`), signs a `speed` grant for it on the other (A), and starts `speed-run`; B checks A's hello, then measures 12 round trips (median and jitter), four streams down and four up for 3 to 20 seconds each (8 by default, the first second left out), over the tailnet listener first, else tailcat, and reports the phase, the live rate, the result and the route (`tailnet`, `direct` or `derp`) through `speed-status`. A stream that breaks before its time is up fails the run. The grant ends with the run (`grant/done`, and the page revokes it too). The hello reports `speed-peer` where the console is on.

A machine also measures its own line to the internet (`speed-net`, `speednet.go`), as the Speed tab measures the browser's: against Cloudflare's speed test at `speed.cloudflare.com`, with the requests that test's own page makes (`GET /cdn-cgi/trace` for the code of the edge that answered and the country, `GET /__down?bytes=`, `POST /__up`), four streams each way over HTTP/1.1, each on a connection of its own. The address in the trace answer is read past, never kept or sent on. Cloudflare turns an address away for a while (429 with `Retry-After`) once it has drawn a good deal from the test, which a fast line does in a run or two. From subnsub 2026.12.25.2:

- **Our own test, for computers on the official relay:** turned away by Cloudflare, a computer whose relay is `monitor.subnsub.com` starts over against `https://speed.subnsub.com`, an endpoint of ours on Cloudflare's network that answers the same two requests at the edge nearest the machine (the bytes are made there, an upload is read and dropped). Such a run says `via: "own"` in `speed-status` and has no TCP figures. A computer connected to a relay of your own (`connect URL` with another host), or not run with `connect` at all, is never sent to that endpoint. Its source is kept with the site's, not in this repository.
- **A ticket for each run (from subnsub 2026.12.25.3):** that endpoint answers only a request that carries a ticket (`X-Speed-Ticket`), so before it starts over subnsub asks its relay for one: `POST /speed-ticket?agent=…`, under the machine's token and signed with its key, as the check from the internet is (`speedNetTicket` in `speednet.go`; waited for 10 seconds, asked once more after a 401). The relay gives a machine six an hour and not two within 20 seconds, and an account's machines thirty an hour together; past that it answers 429 with `Retry-After`. A ticket is `st1.<expiry>.<word>.<mac>`: good for 150 seconds, a word for the machine that does not say which machine it is, and an HMAC-SHA256 under a secret the relay and the endpoint hold. The relay keeps the times tickets were given for an hour, for the count; the endpoint stores and logs nothing about a run, counts the requests that carry data under a ticket's word for about a minute, and refuses a request made by a browser (`Origin` or `Sec-Fetch-*` present). Cloudflare, in front of it, counts requests by address for ten seconds. subnsub sends the ticket to that endpoint only, never to Cloudflare's test. With no ticket to be had (a relay that gives none, the hour's tickets used up) subnsub does not start over and tells Cloudflare's refusal. subnsub 2026.12.25.2 asks for no ticket; the endpoint refuses it, and it tells Cloudflare's refusal too.
- **The wait:** where no measurement can be had, the refusal (`net-refused`) carries `retry`, the seconds still to wait: Cloudflare's `Retry-After` (seconds or a date, a day at most, the latest of the streams turned away), or our endpoint's or the relay's (no ticket for now) where that wait is over first. The page says "try again in 55 min" instead of "in a while".

### Demos

From subnsub 2026.11.21.1, the Monitor page's Demos tab lists the web pages a machine serves on its tailnet and can serve a folder there (`serve.go`). It has the gate Files has: the console on, the dashboard's signing key pinned, the tunnel or the tailnet road only (the commands travel as `files` commands, which the relay refuses). The hello reports `serve` where the console is on.

- **Listing:** `serve-list` reads Tailscale's serve configuration through the local `tailscaled` API, the one `tailscale serve` reads and writes: every web handler by port, background and foreground (a folder, a proxy, a text, a TCP forward). A folder is looked at within limits (1.5 seconds and 20,000 files each, 6 seconds for the whole list): the title of its `index.html` if that is a plain file, a picture the page names for itself (`og:image`, inside the folder) or one named like `preview` or `cover`, the number of files, their size and the newest change; `.git` and `node_modules` are not counted.
- **Serving a folder:** `serve-add` serves the folder on `127.0.0.1`, on a port from 20000 to 29999 (below the ranges systems hand out to a program that asks for any port), and adds a proxy from the tailnet port to it to the serve configuration. The folder served is the one a link leads to; the root, the home folder, the system's top-level folders and a mounted disk itself are refused as `too-broad`, and so are ports below 1024 and subnsub's own tailnet port. Only `GET` and `HEAD` are answered. Reads go through `os.Root`, which refuses any path that leaves the folder; nothing whose name starts with a dot is served or listed, no link is followed, and only folders and plain files are opened. The folders are kept in `serve.json` and served again when subnsub starts; one whose local port is taken by then gets another, and only its own proxy is pointed at it; one whose port was taken off the serve configuration meanwhile is forgotten.
- **Stopping:** `serve-stop` takes one handler off the serve configuration, and only while it still serves the folder or address the page saw (`changed` otherwise); the port goes with it once no other handler is left there. The folder stays where it is.
- **Writing the configuration:** it is written whole under the ETag it was read with (`If-Match`), and read again when someone else wrote meanwhile; fields this version does not know of are sent back as they came. Tailscale decides who may write it: on Linux subnsub's user must be its operator (`sudo tailscale set --operator=$USER`, else `ts-denied`), and while Tailscale serves a folder itself it takes changes only from root, or from an operator who may use sudo (`ts-admin`).

### Ports

From subnsub 2026.11.26.2, the Demos tab has a Ports view: what listens on each machine’s TCP ports, one row per program, with the app’s own icon, and a way to end one (`ports.go`). It has the gate Demos has: the console on, the dashboard’s signing key pinned, `files` commands over the tunnel or the tailnet road only. The hello reports `ports` where the console is on, on Linux (Android included) and macOS.

- **Every program:** from subnsub 2026.11.29.2, `procs-list` answers as `ports-list` does, with a row for each program that holds no port as well, and for each row the share of one processor it is using (`procs.go`; measured over 0.4 s on Linux, as `ps` reports it on macOS). The hello reports `procs`. A program of another account is named and weighed and no more: its command line and folder are never read.
- **Disk:** from subnsub 2026.12.01.1, each `procs-list` row also carries what the program read from and wrote to storage over the same 0.4 s, in bytes a second: `read_bytes` and `write_bytes` of `/proc/<pid>/io` on Linux, `proc_pid_rusage` on macOS. Both answer for the programs of subnsub's own account, and for every program only where subnsub runs as root; a row without the figure was not read, and the answer's `disk` says whether the figure is read on that machine at all.
- **Threads, CPU time and state:** from subnsub 2026.12.02.1, each `procs-list` row also carries how many threads the program runs (`thr`), the processor time it has used since it started (`ct`, seconds) and what is wrong with it, if anything (`state`): `zombie` (it has ended and its parent has not collected it), `stopped` (paused by a signal or a debugger), `disk` (in an uninterruptible wait at both readings, `D` on Linux and `U` on macOS) and, on macOS, `hung` (an app of subnsub's own account that the window server marks as not responding). Linux reads them from `/proc/<pid>/stat`, macOS from `ps`, for every account. The `hung` question uses private macOS calls, so it is asked by a short-lived child, `subnsub hung <pid>...`, never by subnsub itself. Programs that have ended are listed too, with nothing to end, and programs with a state are kept when the list is cut to size. The answer's `tasks` says the rows carry these, `nAll`, `thrAll` and `ctAll` are the machine's totals before the cut, and `hung` says the window server was asked.
- **Each process's past hour:** from subnsub 2026.12.04.1, each `procs-list` row also carries the process's CPU usage over the past hour, if any (`prochist_own.go`): `hour`, in five-minute intervals with the last covering the five minutes in progress, as shares of one processor like the row's CPU figure; and `top`, the peak ten-second usage and the start of the five-minute interval that peak fell in. `past` is the name the program is recorded under in the local history, when that differs from the name shown. In the response, `hourAt` is when the five-minute interval in progress began, `hourN` is how many of the hour's thirteen five-minute intervals have been measured, and `hourCut` indicates that rows after the sixtieth were sent without past-hour data to keep the response within its size limit. Past-hour data is kept in memory only and resets when subnsub restarts.
- **Children after an update:** an update puts the new binary in place of the old one in the same process. From 2026.12.02.1 the new binary collects the children the old one was still waiting for (`reap_unix.go`); before, each stayed in the process table as a zombie for as long as subnsub ran.
- **Listing:** `ports-list` gives each program its listening ports and the addresses they listen on, its command line (at most 600 bytes), folder, parent, start time, memory and account. On Linux subnsub reads `/proc/net/tcp` and `tcp6` and matches each socket to its process through `/proc/*/fd`; the process’s cgroup names a systemd unit, a Flatpak, a snap or a container, and a program started from a terminal that has since closed is marked as such (no unit, package or container, its session’s leader gone, and `TERM` other than `dumb`, or `SSH_TTY`, in its environment). On macOS it runs `lsof`, `netstat`, `ps` and `sysctl`, and reads an app’s name and icon from its bundle. Docker’s containers are asked of its socket, one row each, with the ports its forwarder holds for them. Another account’s ports are one row per account and its programs are not read, also where subnsub runs as root. Where the port table cannot be read (Android from version 10 on), or Docker’s socket refuses this account, the answer says so. At most 240 rows and 100 KiB.
- **Icons:** `ports-icons` answers only for a key a list gave: on Linux the icon a program’s `.desktop` entry names, from the icon theme; on macOS the app bundle’s, converted with `sips`. Only from a plain file, and only a PNG or an SVG, at most 64 KB each.
- **Ending a program:** `ports-end` names it by its pid and its start time. On Linux subnsub holds the process by a pidfd first, so the signal can reach no other; elsewhere it checks again just before the signal. A start time that is not the one the page saw is refused as `changed`, and so is a thread’s id. Another account’s programs, subnsub itself and what it runs under, Tailscale, and the system’s own programs are not ended (`guard-*`). It sends SIGTERM, or SIGKILL when asked to force, and waits up to 3 seconds for the program to go. `ports-stop-container` stops a container whose name is still the one the page saw.
- **Serving a port:** `serve-port` adds a proxy from a tailnet port (from 1024 up, not subnsub’s own and not already in the serve configuration) to the address a program listens on: only one of this machine’s own addresses (for a wildcard, the loopback address of its family), and only when it answers `HEAD` as a web server does (`not-http` otherwise).

### Storage

From subnsub 2026.12.03.1, the dashboard’s Storage Manager tab shows what fills a machine’s volumes and can clear a fixed list of places (`storage.go`). It has the gate Files has: the console on, the dashboard’s signing key pinned, `files` commands over the tunnel or the tailnet road only. The hello reports `storage` on Linux and macOS when the console is on.

- **Volumes:** `storage-volumes` lists the mounted disks with their size and free space, as the system metrics do.
- **Scanning:** nothing is read until `storage-scan` names a volume. subnsub then walks it once: a file counts for the blocks it holds on disk, a file with several names counts once, no link is followed and another filesystem mounted inside is not entered (on macOS the startup disk’s system and data volumes are read as one). One scan runs at a time, and `storage-stop` ends it. What is kept: for each folder its size, item count and its 60 largest entries (the list is omitted for very small folders), the totals by kind of content (system, apps, developer files, containers, documents, movies, photos, music, caches, logs, trash, other), the 100 largest files, and how many folders subnsub could not read. `storage-status` returns one folder’s entries from what is kept, and the scan’s progress while it runs. An entry whose name is not valid UTF-8 is counted but not listed.
- **Non-blocking scans, saved results, background refresh:** from subnsub 2026.12.03.2. On macOS, opening a folder that requires permission does not return until someone answers the system’s dialog. Without Full Disk Access subnsub does not open those folders at all (Desktop, Documents, Downloads, Music, Movies, Pictures, iCloud Drive, `CloudStorage`, and the `Containers` folders of the Library) and reports them as not read. On every system, a folder that does not open within 3 seconds is skipped, and after 12 such timeouts the scan ends with what it has. While a scan runs, `storage-status` returns the top-level folders finished so far and the totals by kind. A finished scan is written to `storage/` in subnsub’s configuration directory and read back after a restart, if the same filesystem is still mounted there. A volume that has been scanned once is scanned again slowly in the background when its result is a day old; the kept result is replaced only by a finished scan, and an on-demand scan takes precedence. A volume never scanned on demand is never read.
- **Clearing:** `storage-clean` takes the id of one entry of subnsub’s own list and nothing else: the page never names a path or a command. The list: the Trash, the caches of npm, pip, Yarn and Go builds, thumbnails, Homebrew’s downloads, Xcode’s build data, and, through Docker’s socket, the images no container uses and the build cache. A place is cleared only if it stands where its name says: it is a folder and not a link, and no link below the home folder leads to it. It is opened once and emptied through that handle (`os.Root`), the folder itself stays, and anything in it that is, or holds, another filesystem’s mount point is left. In the freedesktop Trash, an item’s `.trashinfo` is removed only after the item itself. What this account may not remove (apt’s downloaded packages) is listed with the command an administrator would run, and never cleared. Clearing runs beside the command channel, at most one at a time and for up to ten minutes; `storage-cleaned` reports the result, the bytes cleared and what could not be removed. Docker’s entries are offered only for the volume Docker keeps its data on.
- **A file or a folder:** `storage-trash` moves one to the Trash as Files’ `trash` does, with the same refusals, and only if its kind and last-changed time still match what the scan saw (`changed` otherwise). Nothing is deleted.

### out on the owner's Macs

From subnsub 2026.11.19.1, out, the voice-typing app for macOS ([subnsub-out](https://github.com/subnsub-tools/subnsub-out)), connects to out on the owner's other Macs through subnsub here and there (`put.go`). The app was called put until 2026-11-20, and the names on the wire and on disk (`put.sock`, the `put` cap, `put-key` and the rest) keep that name. out pairs nothing and needs no Tailscale: the tunnel carries it, directly where a path forms and through DERP where none does.

- **Who is a peer:** the Monitor page names them, from the machines in its own list. It first asks each machine whose hello reports `put` a signed `put-key`, which carries no secret and is answered only under a signature the machine verifies: the key it dials each other machine from and a digest of each entry it holds. Only among the machines that answered, it then sends a signed `put-peer` (agent id, name, tunnel address and the key that machine dials this one from) for each entry not held already; `put-peers` keeps only the listed ones. All three travel the tunnel alone (`tunnel-only` on the relay road, since an address holds the tunnel's pre-shared key) and need a pinned key. The list is `put-peers` (mode `0600`). A page adds and changes entries and never prunes what it does not know; a machine forgotten on the page is taken off the others. From subnsub 2026.11.20.1, `put-key` also says whether out is on the machine (`present`: its app is in Applications, or out has asked subnsub something since it started; a lookup subnsub cannot make fails the command instead of saying no). A machine without out gives no dial keys, is named to no other, and is taken off every list that holds it (an empty `put-peer`), also on a machine that was offline then, once it is back; it is named again once subnsub there says out is there. The `put` cap in hello still says only that the machine can carry put.
- **Over the tailnet first:** from subnsub 2026.11.22.3, where both Macs are on the same Tailscale network, a stream goes there first, through the operating system’s Tailscale, and through the tunnel when that does not answer within two seconds. The tailnet road takes `POST /tn/put` (`Upgrade: put-tn`, `Put-From`: the caller’s agent id) and makes the connection a Noise IK session (`tailscale.com/control/controlbase`) in which each side proves the key the tunnel knows it by: the caller the key in its `put-peers` entry, this Mac the key it dials the caller from. Inside, the stream is asked for and answered as on the tunnel. Each side names its tailnet road (`Put-Tailnet: ip:port`, Tailscale’s 100.64.0.0/10 only) in the put upgrade through the tunnel, and the other keeps it in memory, so the first stream after subnsub starts goes by the tunnel. A peer whose tailnet did not answer is left to the tunnel for a minute.
- **A Mac with no Tailscale of its own calls back:** from 2026.12.29.7 (`put_back.go`). A Mac behind a router that is on the tailnet reaches the other Macs’ tailnet road, but they cannot call it there, so streams they opened went through the tunnel. Now the Mac that opens the stream first asks the other through the tunnel to call back (`GET /v1/put/back?id=…`, naming its own road in `Put-Tailnet`). A Mac that has no road of its own and reaches that one answers 200 and calls it; any other answers 404, and a version that does not know the request answers 403. The call is the same Noise IK session as above, followed by `GET /v1/put/back?id=…` with `Upgrade: put-back`; an id nobody is waiting on is refused. On that session the Mac that called hands the stream to Out!, and the Mac that asked requests it as usual. The request has four seconds to be answered and the call six to arrive; after that the stream goes through the tunnel. A peer that said no or did not come is not asked again for a minute (ten minutes when it does not know the request).
- **What a peer may do:** open `GET /v1/put/stream` (`Upgrade: put`) to this machine, which is handed to out here, and from 2026.12.29.7 ask this machine to call back for such a stream (`GET /v1/put/back`), and nothing else: no hello, readings, commands, files or terminal. The bytes are out's own protocol, which out encrypts end to end between the two apps. A peer removed or changed is cut off at once, streams included.
- **out on this machine:** `put.sock` (mode `0600`; its directory is made `0700` first): one JSON line asks and one answers. `{"op":"peers"}` lists the peers (no addresses), `{"op":"open","agent":"…"}` opens a stream to one, `{"op":"accept"}` waits for one from any, and from subnsub 2026.12.05.1 `{"op":"sync"}` asks the main computer (below) to send the list out again and answers whether there is one to ask. This machine dials each peer from a key of its own, derived from `put-seed` and that peer's agent id, never the tunnel's own: one key in two clients would push each other off the DERP relay. From subnsub 2026.11.20.2, a client kept from an earlier stream gets 5 seconds to answer; one that does not (its relay session can end while the machine sleeps, without the client noticing) is dropped and a fresh one is tried at once, a client that fails is not kept, and every client is dropped when the machine wakes.
- **subnsub in Out!’s settings (`manage.go`):** from subnsub 2026.12.12.5, Out!’s General settings show and set subnsub on the same Mac, over `put.sock`: `{"op":"manage","what":"state"}` answers with its version, name, whether the tunnel and the direct connection are on, updates, the number of trusted browsers and passkeys (never their keys), and, on the main computer, how much it keeps for the Shelf’s links and History. `name`, `auto`, `direct`, `update` and `restart` change what the command line also changes, and answer with the state after it. `console` takes only `"on":false`: the console is turned on in a terminal on the machine, with `subnsub console on`.
- **Direct off holds:** from the same version, `subnsub direct off` (and the switch in Out!) leaves a file, `direct-off`, and a dashboard that enrolls its browser by itself is refused until the direct connection is turned on again on the machine. Before, an open dashboard could turn it back on.
- **The Mac’s screen in out’s window:** from subnsub 2026.11.25.4, out does the work at both ends and subnsub only carries the bytes. out on the Mac that watches is the client of the other Mac’s own macOS Screen Sharing, and out on that Mac passes Screen Sharing’s bytes on as they are, over the same streams as everything else between the two. From 2026.11.22.2 to 2026.11.25.3 subnsub on the watched Mac was that client itself (`screenhp.go`, `applehp/`, `{"op":"screen-hp"}` on `put.sock`).
- **The path and the stream, for out’s screen window (`put_path.go`):** from subnsub 2026.11.22.4, `{"op":"path","agent":"…"}` on `put.sock` answers `{"ok":true}` and then, for as long as out keeps the connection (at most six hours), pings the other Mac on each road on its own and writes a line for each ping: `{"at":ms,"tailnet":{ok,ms,via,where,node,why}}` from this machine’s Tailscale, as `tailscale ping --until-direct=false` does (via is direct, peer-relay or derp; where is the endpoint, the relay or the region), and `{"at":ms,"tailcat":{…}}` from the tunnel’s own disco ping, read the same way. A road with nothing to ping says null.
- **Links to the Shelf (`host.go`):** from subnsub 2026.11.22.1, out can give any item on its Shelf a link that opens only on the tailnet. out asks subnsub on its Mac (`{"op":"host","id","name","size","have"}` on `put.sock`); the item is kept once, on the main computer (below), and the answer is `http://<the primary’s tailnet name or address>:<port>/s/<token>/<name>`, served by the listener the tailnet road already has, on tailnet addresses only, and given only where the address is known to be Tailscale’s (a MagicDNS name, or a `tailscale*` interface on Linux). The 128-bit token is the whole of the access: anyone on the tailnet with the link can read it. Members find the primary through `host-key`, a delegated command carrying its tunnel address and answered with the key the member dials it from; that key reaches `/v1/host/have`, `/v1/host/put`, `/v1/host/drop` and, from subnsub 2026.12.05.1, `/v1/host/sync` (below) and nothing else, and only while the member is on the roster. Files live in `hosted/` in the config directory (at most 400, 10 GB in all by default, `MON_HOST_MAX_GB`; full is refused, nothing is evicted), go when out takes them down (`{"op":"unhost"}`; out does so when an item leaves its Shelf, at the latest after thirty days) and all go with `primary-off`, unless it carries `{"keep":true}`, which the page sends from subnsub 2026.12.05.2 when another machine becomes primary. Then the machine keeps them and goes on answering their links, and moves each to the next primary over the road members use (`have`, then `put` with `moved=1`) once that primary's `host-key` says where it is. The old link of a moved item answers `307` with its new one (`hosted/moved.json`, 60 days, at most 2,000; not permanent, since an item can move again); what the new primary has no room for stays and is still answered; a move that fails is tried again after 1, 5, 15 and 60 minutes. The primary notes the items taken down (`hosted/dropped.json`, 60 days, at most 4,000) and answers a moved `put` of one with `dropped`, so an item taken down there before it arrived is not brought back; out's own `put` clears the note. A machine without out that still holds items reports `host` and takes `host-key`, so that it learns where to move them. A link is lost only when the machine in it is gone for good. Images, audio, video, PDF and plain text open in the browser; anything else is sent as an attachment, and SVG under `Content-Security-Policy: sandbox`. `MON_HOST=off` turns it off.
- **Adding to the Shelf from the dashboard (`shelf_put.go`):** from subnsub 2026.12.26.4, the Shelf's door on the main computer takes what an approved browser or app adds to the Shelf or takes off it: `POST /v1/shelf/file` (the pieces of an image or a file, in order), `/v1/shelf/add` (the item, with its text or its small picture) and `/v1/shelf/remove`. Only a key on the machine's allowlist may write, as for reading; every Mac takes the change at its next pass over the list.
- **History on the Monitor page (`put_history.go`):** from subnsub 2026.11.26.2, the Dashboard’s Clipboard tab shows each Mac’s History in out: what was said and what was copied on that Mac. out keeps a connection or two waiting at `put.sock` (`{"op":"history"}`). When the page asks, with the `files` command `put-history` (the gate Files has), subnsub asks out on the newest one for one page and reads its answer, one line, within 5 seconds; out then leaves another. subnsub keeps nothing: it checks each entry, keeps them newest first, pages them (`before`, `more`) to what one result frame carries, and cuts an entry’s text past 16 KB. A copy carries its text (its first 2,000 characters), the names of its files or the size of its image, and the app it was copied in; images and files themselves are not sent. Unless Show on the Dashboard is on in out’s Settings on that Mac, out answers only that it is off (`out-off`); `no-out`, `out-not-running` and `out-old` say why there is nothing else. The hello reports `put-history` on a Mac where out is and the console is on.
- **The Shelf's list says when it changes (`shelf_list.go`):** from subnsub 2026.12.27.4 the main computer's list carries a revision, and `GET /v1/host/shelf/wait?rev=` is held (up to 30 seconds) until the list is no longer at that revision. Out! asks subnsub on its own Mac over `put.sock` (`{"op":"shelf-list","do":"wait","what":rev}`), so an item taken off, or added from a browser, shows on every Mac at once instead of at its next pass. An Out! that does not ask works as before.
- **Locked Shelf items (`shelf_list.go`, `shelf_put.go`):** from 2026.12.28.1, an item on the Shelf can be locked: it stays until it is unlocked, and neither a removal nor the end of its time takes it off. A lock is kept beside the item with the time it was made, and the later change counts. Out! on each Mac sends its own (`POST /v1/host/shelf/lock`); an approved browser locks or unlocks one item with `POST /v1/shelf/lock` (`{"id","on","why"}`), and `/v1/shelf/remove` answers 409 `locked` for a locked one. `why` is empty, or `background` for the picture the Dashboard's background was chosen from: one at a time. The hello reports `shelf-lock`.

- **Backing up the Shelf to Telegram (`telegram.go`, [`telegram/`](telegram)):** Out! backs up Shelf items to Saved Messages in the selected Telegram account, or to another chat you choose. It sends text as messages, and images and files in their original format. Removing an item from the Shelf leaves the backup in Telegram. From 2026.12.29.4, `lookup` with `check` also asks Telegram whether the messages are still there. To set up backups, enter the `api_id` and `api_hash` from [my.telegram.org](https://my.telegram.org/apps) in Out! and sign in with a QR code or phone number. Enter the Telegram password if prompted.

  Starting with subnsub 2026.12.12.2, all linked Macs use the same selected account. Switching accounts pauses pending backups for the previous account until you switch back. New accounts start with manual backups only. Automatic backup applies to new items from the selected Macs. **Back Up Everything on the Shelf** asks for confirmation and includes existing items from all Macs, regardless of automatic backup filters. It skips items already backed up to that account or queued on this Mac.

  Starting with subnsub 2026.12.12.3, **Back Up To** lists the account's chats that accept files: people, bots, groups, and channels the account can post to. The main computer's client reads the names of up to 1,000 recent chats when that page is open. The choice applies to all linked Macs, and each chat has its own pending items and backup history. The primary keeps the chat's access hash and refuses a send that names another chat or, once a chat other than Saved Messages is chosen, none.

  Only the main computer contacts Telegram. It downloads `subnsub-telegram` (built with [gotd/td](https://github.com/gotd/td), MIT) on demand, verifies it against `SHA256SUMS` for the same release and runs it as a separate process. Update subnsub both here and on the main computer: the `telegram-v2` and `telegram-send-v2` requests on `put.sock` use `POST /v1/host/telegram-v2` and `/v1/host/telegram-v2/send` over the tunnel. The primary checks the destination account before sending and uses its hosted copy of each file. Turning off Telegram backups or retiring the primary removes its `telegram/` directory and asks Telegram to end the sessions. For testing, `MON_TELEGRAM_BIN` selects a local client build.

  **Telegram chats in Out! (`telegram_talk.go`):** starting with subnsub 2026.12.13.1, the main computer's copy of `subnsub-telegram` (run with `--talk`) also serves the chats in Out! on every Mac of the owner, on the account signed in for the backups, so no Mac signs in on its own. It reads chats only while an Out! is connected. An Out! connects over `put.sock` on its own Mac; on a Mac other than the primary, subnsub there passes the connection on through the tunnel (`/v1/host/telegram-chat`, with the same keys as the backups). `telegram-chat` is a stream of JSON lines; `telegram-chat-file` and `telegram-chat-put` carry pictures and files each way. Out! can read and write chats this way, but cannot sign in or out, and can open only files the program fetched for the chats. Messages are not logged or stored by subnsub; fetched pictures and files stay in the program's cache beside its session (up to 256 MB, oldest first out), and a file to be sent is deleted once it is sent. Update subnsub on the primary and on each Mac.

  Without a main computer, Out! runs the program itself (`--chat`, from subnsub 2026.12.12.4), with a sign-in and the user's own `api_id` and `api_hash` kept on that Mac. Out! 0.2.171 can still ask the main computer for the `api_id` and `api_hash` entered for the backups; the session is never given out.
- **History kept on the primary (`history_archive.go`):** from subnsub 2026.12.11.1, the main computer (below) keeps a copy of out's History, so that nothing is lost with a Mac: every record as out wrote it, and its parts: a dictation's recording (and a memo's loudness), a copy's formats, each file a copy named and each folder it named, zipped by the Mac that copied it. Parts take at most 20 GB in all by default (`MON_HOST_HISTORY_MAX_GB`), apart from the Shelf's links, 2 GB at most each. When a newer record's part needs room, the recordings and files of older records that are not pinned go, oldest first, only once that part has fully arrived; the records stay, and a part let go is not asked for again. Text and a copy's formats are never let go for room. Removals and clears are kept for good (`gone.jsonl`, `cleared.json`), so a Mac that was away removes what was removed meanwhile and nothing removed comes back. out on each Mac asks subnsub on its own Mac over `put.sock` (`{"op":"history-archive","do":"list|entry|entry-put|part|part-put|remove|clear",…}`); subnsub answers itself on the primary, and on a member carries the question to the primary over the road the Shelf's links use, on `/v1/host/history/` (`list`, `entry`, `part`, `remove`, `clear`), which a member's host key reaches besides the files' paths. A part carries the time its file last changed, so a file changed in place is taken again. A record put without a list of parts, or with an empty one while it has parts (a Mac that cannot read the files now), keeps the parts it has. Every computer with hosting on reports `history-archive`. On the primary, the files commands `history-parts` (`{"id"}`) and `history-open` (`{"id","part"}`: a token read as the Files tab reads a file) let the Monitor page play a recording and download a copy's files. With `primary-off` carrying `{"keep":true}`, the copy moves to the next primary after the Shelf's links: removals and clears first, then each record (`moved=1`) with the parts it wants. A record or part that cannot be read stays for the next round, and nothing is deleted if this machine has become the primary again. A machine without out that holds only History still reports `host` and takes `host-key`. Without `keep`, the copy is removed. `MON_HOST=off` turns it off.
- **History removed from the Dashboard:** from 2026.12.28.1, the files command `history-remove` (`{"ids":[…]}`, at most 200) on the main computer removes records on every Mac, as Out! does. The same item on the Shelf goes with it unless it is locked there; the answer says how many stayed (`{"removed","kept"}`). The hello reports `history-remove`. From 2026.12.29.4 the Shelf's item goes first, and where it could not be removed the record stays too, so that removing it again takes both.
- **History backed up to Telegram, one file for each day (`history_backup*.go`, `telegram_pack.go`, [`telegram/pack.go`](telegram/pack.go)):** from 2026.12.28.1, off until it is turned on in Out!. At 3:00 each day, in the time zone of the Mac it was turned on from, the main computer makes a file of the previous day's History and sends it to the chat chosen for the Shelf's backups. Turned on, it sends the earlier days first. A day of more than 512 MB goes as several files; a file the Shelf already sent is named by its message, not sent again; a record waits up to three days for a recording or a file that has not arrived.
  - **The file** is an ordinary ZIP (`index.json`, `History.txt`, and the recordings, images and files) inside a second one encrypted with AES-256 (WinZip AE-2), so that no file name shows. The key is one made on the main computer, or the user's own password (8 to 128 ASCII characters), with which apps such as 7-Zip and Keka open the file; or the file is not encrypted, if the user chooses that. Never sent unencrypted because a key is missing.
  - **The keys** are in `history-backup/settings.json` (mode `0600`) on the main computer. Out! on each Mac keeps an encrypted copy and gives it to a new main computer. They are never given to a browser, written to the log or put on a command line.
  - **Asked for** on `/v1/host/history/backup`, which only a member's host key and Out! on the same machine reach: `GET` answers how it stands (`what=records`: which records are backed up as they are now; `what=copy`: all of it, for another machine), `POST` with `do=set`, `restore`, `delete` or `take` changes it. A day put back adds what is no longer in History as new records.
  - **What counts as backed up**, from 2026.12.29.4, is what Telegram holds now, not what was once sent: the main computer asks for the messages (`look` in [`telegram/pack.go`](telegram/pack.go)), and a file counts when its message is there with a file of the same size, in the account in use, and this computer has the key that opens it. The answer is used for two minutes. When Telegram cannot be asked, `what=records` answers with no record and `unsure` with the reason. What was in a file that is gone is sent again with the next backup.
  - **A record in several files** is put back from the last whole copy of it. A record that came back without all its parts is put back whole by the next try, unless it was changed or pinned since.

### Main computer

From subnsub 2026.11.19.2, one computer can coordinate the others for out, so the owner's Macs keep their out lists up to date while the Monitor page is closed, and machines installed from a line that names it join it automatically (`primary.go`, `delegate.go`).

- **Becoming primary:** the Monitor page sends `primary-on` over the tunnel, signed with its own key. The machine makes an Ed25519 signing key of its own (`primary-sign`, mode `0600`), which never leaves it, and answers with the public half. `primary-off` ends the role and removes the key, the roster and the tickets. From subnsub 2026.12.05.2 it takes `{"keep":true}`, which keeps the hosted items (above); any other argument is refused with `bad-args`, and the page then sends it with none.
- **What members accept from it:** the page sends each member a signed `delegate` naming the primary's public key and the tunnel key the primary dials that member from; both are kept in `delegated-keys` (mode `0600`). A signature by the primary's signing key is accepted for `put-key`, `put-peer`, `put-peers`, `rename`, `update`, `refresh`, `inspect`, `myip`, from subnsub 2026.12.25.5 `ts-names`, and from subnsub 2026.12.26.1 `clone` and `unclone` (carrying a portable copy's certificate or its revocation, see below), and for nothing else. Everything else, including the console, terminals, the screen, files, music, `allow`, signing a portable copy and the seven primary and delegation commands listed below, still needs a key in `trusted-keys`, and is refused with `not-delegated`. The primary's tunnel key is not added to `allowed-clients`: it reaches `GET /v1/hello` and `POST /v1/command` and nothing else. `undelegate` revokes the delegation.
- **The roster and the rounds:** the page sends the roster with `primary-roster` (agent id, name and tunnel address of each machine). Every ten minutes, and whenever the roster changes, the primary does what the page's own sweep does: it asks each member whose hello reports `put` for `put-key`, sends the `put-peer` entries that member does not hold yet, and takes a member whose `put-key` says out is not on it off the others. It dials each member from a key of its own, derived from `primary-seed`. From subnsub 2026.12.05.1, every member is asked at once and has 12 seconds to answer; a connection kept from an earlier round gets 8 seconds, then a fresh one is tried (a kept connection does not notice when the member's tunnel restarts, and never answers again), and a connection that did not answer is not kept. A member also asks for a round itself with `POST /v1/host/sync`, which carries nothing: when its tunnel comes up, when the machine wakes, when out first asks subnsub something, when out could not reach another Mac (at most every five minutes), and on `{"op":"sync"}`. The list still goes only as the primary's signed `put-key` and `put-peer`. While a primary every member follows is live, the page gives only an entry a Mac does not hold at all. A machine taken off the roster is dropped from the others' lists; the removal is kept in `primary-drops` until every member has acknowledged it, or for 30 days.
- **The names (`primary_names.go`, from subnsub 2026.12.25.5):** every two minutes the primary does what a Monitor page did only while it was open. It reads the account's names from its relay (`POST /names`, signed with the machine's key; the relay answers only the machine the owner's pages name as the primary, and only where that machine's id is held by its key), and asks each member whose hello reports `ts-names` what it is called and which device names its Tailscale sees (`ts-names`, signed by the primary, over the tunnel only: the machine's own node and the name, address and online state of each device, nothing else of the tailnet view). Of two computers with one name, the later one takes `-2`. A computer under the name of another device on the tailnet takes the next free `-N` once the clash has stood ten minutes, and its name before again ten minutes after that device is gone. The comparison is made on the primary: the relay is sent the names and, with a name given in place of another, a 16-digit fingerprint of the tailnet's name, never the device names or addresses. A name the owner typed in the Dashboard that the machine does not say of itself is written to the machine with `rename`. While the relay has heard from the primary in the last ten minutes, the pages leave the names to it; after that a page keeps them again. `primary-names` (mode `0600`) keeps which node each computer named.
- **Joining:** `primary-ticket` makes a one-time ticket that lasts seven days, and the page puts it on its install line as `--primary <key>.<node>.<join>.<address>`: the primary's public key, the tunnel key the primary will dial this machine from, a one-time join key, and the primary's `tc…` address. The installer writes the first two to `delegated-keys` and the last two to `primary-join`. Once the tunnel is up, subnsub dials the primary with the join key, which reaches `POST /v1/primary/join` and nothing else, and sends its agent id, name and address. The primary adds it to the roster and spends the ticket. It returns `409 agent-taken`, without spending the ticket, for an agent id that is its own or that is already on the roster from the page or another ticket, and `409 roster-full` beyond 32 machines. The primary keeps only the public half of the join key. Treat a line with `--primary` like a password until it has run.
- **The id of a new computer:** from 2026.12.28.1, a computer added with a voucher takes the agent id that voucher's key gives (`voucherAgentID` in `agent.go`), so that the rules chosen for it on the page can be confirmed together with the voucher. A computer that already has an id keeps it. The id belongs to its voucher alone; a second computer given the same install line is refused once and then takes an id of its own.
- **Portable copies and the roster (`primary_copies.go`, from subnsub 2026.12.26.1):** a portable copy used to be admitted and revoked only by the page that made it, while that page was open and the machine was on. Now the page leaves with the primary what it could not deliver itself (`primary-copies`: the certificate of a copy a machine has not taken yet, or the id of a revoked one, and the machines owed it; kept in `primary-copies`, mode `0600`, at most 64 copies, dropped at the copy's expiry). Each round the primary sends a member `clone` with the certificate as it was signed, or `unclone` with the copy's id, and does the same on itself in process, until the machine has answered. Nothing new is granted by this. A machine admits a certificate only where a key in its own `trusted-keys` signed it, it names that machine, it has not expired, and it was not revoked there; who carried it does not matter, and a certificate signed by the primary's own key is refused everywhere. So the primary's key can end a copy early and can deliver a certificate the owner signed for that machine, and nothing else. Members without the `copies` capability (older versions) are not sent these and are told by the page as before. The roster: a member's name follows the name the account's room has for it, and a member that no longer answers at the roster's address is tried at the address on its own card (signed by the machine's key, which the owner's policy names). Adding a machine to the roster stays with the page or the join ticket, because a member accepts the primary only after a browser's key has said so with `delegate`.
- **On the wire:** all seven commands (`primary-on`, `primary-off`, `primary-roster`, `primary-ticket`, `primary-copies`, `delegate`, `undelegate`) travel over the tunnel only (`tunnel-only` on the relay road) and need a pinned key. The hello reports `primary` and `delegate` where a key is pinned, and `"primary": true` on the primary itself.

### Logins

From subnsub 2026.12.06.1, a machine reports who can log in to it and who did, for the dashboard's Security tab (`logins.go`, `tsview.go`). It is read-only: nothing on the machine is changed, and no log line leaves it, only counts, source addresses and user names. It answers the browsers on `allowed-clients`, over the tunnel or the tailnet road, never through the relay. The hello reports `logins` on Linux and macOS.

- **Whether Tailscale is here at all (from subnsub 2026.12.25.4):** a tailnet view whose `state` is `absent` (no tailscaled answered) also carries `has`: `no` where the places Tailscale lives on the system, the commands on the path, the running processes (Linux) and the interfaces were looked at and nothing of it was found; `yes` at the first sign of it (installed and stopped, or running where subnsub cannot ask it); left out where that cannot be told (Android, a system `tspresent.go` does not know, processes that cannot be read). The Dashboard keeps a computer from going by the name of another device on the tailnet, and takes a computer that named no node of its own for another device only when subnsub there says `no`. The names are compared in the browser.
- **Tailscale SSH:** `GET /v1/tailnet` also carries `ssh`: whether Tailscale SSH is enabled on this machine, and each unexpired rule of the SSH policy the control plane sent it. A rule names the devices it lets in (`src`, as IPv4 addresses: a rule written by IPv6 address, node id or the owner's login name is converted on the machine, and login names do not leave it), the local user each requested name logs in as (`users`), the action (`accept`, `check` or `reject`), what may be forwarded, whether the session is recorded, and when the rule expires. It is read from the LocalAPI's current netmap, which needs the same write access as the access rules; without it the answer is `denied`. A rule that maps more than 64 names is not sent, and the answer is marked `cut` from that rule on.
- **OpenSSH (`GET /v1/logins`, `sshd`):** whether it is installed, the addresses and ports it listens on now (`/proc/net/tcp` and `tcp6` on Linux, `netstat` on macOS), `PermitRootLogin`, whether password, keyboard-interactive and public-key logins are on, and whether the configuration has `Match` blocks. If the configuration, or any file it includes, cannot be read, the answer is `denied`.
- **Authorized keys (`keys`):** for subnsub's own account and root (where subnsub runs as root, also the other accounts that can log in; 16 accounts at most), found through `AuthorizedKeysFile`: how many keys, of which types, and how many carry `command=` or `from=`. The keys themselves do not leave the machine. Only plain files are read; a file inside a Photos or Music library is not opened, and on macOS a folder the system would ask about is not entered.
- **The past 24 hours (`open`, `ts`):** for OpenSSH and for Tailscale SSH, successful and failed logins as totals and by hour; the 12 sources with the most attempts, each with up to 4 of the names used and the time of the last attempt, and the rest as one figure; up to 12 refused names; and, apart from these, what came from public addresses. On Linux subnsub reads the journal and takes the sender as the journal recorded it (`_COMM` of `sshd`, `sshd-session` or `sshd-auth` with `_UID=0`; `tailscaled` by its unit), not the name a line gives itself. Without a journal it reads `/var/log/auth.log` or `/var/log/secure`, where a local program can pose as sshd. An account that may not read the system's journal gets `denied`. On macOS subnsub reads sshd's lines of the unified log, from the programs on the system volume only; the Tailscale apps for macOS have no Tailscale SSH, so `ts` is `unsupported`. At most 64 MiB of each log is read, and `cut` says the oldest part was dropped. A line that reads two ways (a requested name that holds an address, with a key comment after it) is not counted. For Tailscale SSH, only sessions that opened and refusals that tailscaled states are counted.
- **Pace:** the logs are read at most once a minute on Linux and once every 5 minutes on macOS. A request that arrives during a read waits up to 8 seconds, then gets the previous answer, marked `busy`.

### Firewall

From subnsub 2026.12.13.2, a machine reports its firewall and the ports it listens on, for the dashboard's Security tab (`firewall.go`, `firewall_linux.go`, `firewall_darwin.go`, `firewall_windows.go`, `firewall_rules.go`). It is read-only: nothing on the machine is changed. Like [Logins](#logins), it answers the browsers on `allowed-clients`, over the tunnel or the tailnet road, never through the relay. The hello reports `firewall` on Linux, macOS and Windows.

- **What is read (`GET /v1/firewall`):** whether the system firewall is on and what it does with a new connection by default; the TCP and UDP ports something listens on beyond loopback (200 at most, marked `cut` when there were more), whether each listens on every address, on one address or on the tailnet alone, and, where the system names them, the program, its systemd unit or Docker container, and its account; and where the machine sits: a cloud provider's machine, a public address of its own, Wi-Fi, or a tunnel the default route leaves through. Where the rules can be read, each port gets the verdict a new connection to it would meet from the internet and from the local network, and the rules that decide it are sent with it.
  - Linux: `ufw status verbose`, `firewall-cmd` (its state, default zone and zones), `nft -j list ruleset`, `iptables-save`, `ip -o route get 1.1.1.1`, `/proc/net/{tcp,udp}[6]` and `ss -Hlntu --cgroup`. The ufw, nftables and iptables rules need root: subnsub running as root reads them itself, and one that does not reads only what `firewall-read on` leaves for it.
  - macOS: `socketfilterfw` (the application firewall's state, its block-all and stealth settings and its list of apps, which any account may read), the listening ports through `lsof` and `netstat`, `route -n get default` and `networksetup -listallhardwareports`.
  - Windows: one PowerShell command reading `Get-NetFirewallProfile`, `Get-NetConnectionProfile` and the default route's adapter.
- **`firewall-read on` (Linux, with sudo):** lets subnsub of an account that is not root show the rules. Run it at the machine, from an SSH or local terminal: subnsub's own Terminal and SSH run with no new privileges, so sudo does not work there. It sets up a fixed script owned by root (`/usr/local/libexec/subnsub-helper/firewall-read`) that reads ufw's status, firewalld's zones, the nftables and iptables rules and `ss`'s listening sockets, changes nothing, and takes no input but the account's number; a folder owned by root (`/var/lib/subnsub-helper/firewall/<uid>`) whose one file only that account may read; and a systemd path unit, with the template service it starts, that runs the script when that account's subnsub writes `firewall/ask` in its config directory, which it does when a page looks. Root runs its own script, never the account's own subnsub binary, which the account may replace. Without systemd the script runs once, and `firewall-read on` reads again. `firewall-read off` removes all of it, `firewall-read` alone says which is set, and `--user NAME` names another account.
- **The check from the internet (`POST /v1/firewall/check`):** only when a page asks. subnsub sends the relay's `/probe`, with the machine's token and its signature, the numbers of its TCP ports that listen beyond loopback and the tailnet: 40 at most, and never 25. The relay connects back to the address that request came from, and to no other, on those ports and no others, waits up to 3 seconds for each, and says which answered. It refuses an address that is not public, and allows one check every 15 seconds and 12 an hour per machine, and 60 an hour per account. subnsub checks once over IPv4 and, where the machine has a global IPv6 address, once over IPv6; it does not check when the default route leaves through a tunnel, where the relay would be trying the tunnel's far end. The last result is kept in `firewall-check.json`, without the address.

### Permissions

From subnsub 2026.12.24.2, a machine reports what its operating system lets subnsub do, for the dashboard's Security tab (`perms.go`). It is read-only: nothing on the machine is changed. Like [Logins](#logins), it answers the browsers on `allowed-clients`, over the tunnel or the tailnet road, never through the relay. The hello reports `perms` on every system but Windows.

- **Who it runs as (`GET /v1/perms`, `as`):** `root`; `admin`, an account that is not root but is in a group one step from it (`sudo`, `wheel`, `admin`, `docker`, `lxd` or `incus-admin`, named in `groups`); or `user`. This is read from the process's own user id, group and group list. Nothing is run to find out: no `sudo -n`, which would leave a line in the machine's authentication log each time the page is opened. The account's name and its ids are not sent.
- **Full Disk Access (`disk`, macOS only):** whether subnsub has it, and the name System Settings lists subnsub under. The check is an attempt to open the account's privacy database; the first refused attempt makes macOS add subnsub to the Full Disk Access list, switched off, where the owner can switch it on.
  From 2026.12.28.1, once System Settings is open, Out! on that Mac is asked to show its guide beside it (`put_guide.go`): Out! keeps a connection waiting on `put.sock` (`{"op":"guide"}`) and is given only the name of the entry in the list. Without Out!, System Settings opens alone.
- **out:** on a Mac, out's subnsub panel shows the same two (the `manage` answer on `put.sock` says `as` and `disk`) and opens that list in System Settings. The switch is the owner's to turn: macOS lets no program give the permission to another.

### Cloud keys

From subnsub 2026.12.13.4, the dashboard's cloud cards keep their provider keys on the account's main computer, and every request to a provider is made from there (`cloud.go`, and a file or more for each provider). Oracle Cloud was the first provider served this way (`cloud_oci.go`). AWS (Amazon EC2 and Lightsail: `cloud_aws.go`, `cloud_ec2.go`, `cloud_lightsail.go`, `cloud_awslist.go`) and Alibaba Cloud (ECS and Simple Application Server: `cloud_aly.go`, `cloud_swas.go`) followed in 2026.12.14.1, and Azure (`cloud_az.go`), Google Cloud (`cloud_gcp.go`) and Vultr (`cloud_vul.go`; what these share is in `cloud_rest.go`) in 2026.12.14.2. DigitalOcean, Linode and Hetzner were served from 2026.12.14.2 to 2026.12.30.5 and are no longer supported: a key of theirs kept from then is neither listed nor used. The usage cards followed in 2026.12.14.3: Cloudflare (`cloud_cf.go`), Anthropic and OpenAI (what an organization has spent this month: `cloud_ai.go`) and GitHub (an account's billing usage: `cloud_gh.go`); these are only read. From the version after 2026.12.30.5 every provider is only read (see **Nothing is changed** below). The page shows what subnsub answers; it never holds a key, and no part of a key goes to the relay or to the site. It answers the browsers on `allowed-clients`, over the tunnel or the tailnet road, never through the relay, and only where a dashboard signing key is pinned. The hello reports `cloud`.

- **Handing a key over (`cloud-key`):** a signed command carries the key once (`{"op":"add","p","name","f"}`), and subnsub answers with an id. From then on the page names the key by that id and reads back only its public names (for Oracle Cloud: the tenancy, user, fingerprint and region; for AWS and Alibaba Cloud: the access key ID; for Azure: the tenant, client and subscription; for Google Cloud: the service account and project; for a token (Vultr, Cloudflare, GitHub) or an admin key (Anthropic, OpenAI): its last four characters), never the secret. A key for an account subnsub already has replaces it. `{"op":"rm","id"}` forgets one. From subnsub 2026.12.14.5, `keep` on an `add` takes no other key's place (the same key again is fine, another is refused as `full`), and `mark`, on an `rm` or a reading, names the key meant, so one replaced since is neither forgotten nor read in its place; the list of keys says `marks`, and from subnsub 2026.12.14.9 `free` (see **No charge** below). At most 6 Oracle Cloud keys, 8 AWS keys, one each for Cloudflare, GitHub, Anthropic and OpenAI (another takes its place) and 4 of each other provider, and 64 in all, are kept, in `cloud-keys.json` (mode `0600`).
- **Reading (`POST /v1/cloud`):** `{"op":"keys"}` lists what is kept and the providers this version serves; `summary`, `firewall` and `detail` ask one key's account for its usage and instances, its firewalls (Oracle Cloud's security lists and network security groups, AWS's and Alibaba Cloud's security groups, the firewalls of Lightsail and of Simple Application Server, Azure's network security groups, Google Cloud's VPC firewall rules, and Vultr's firewall groups) with their inbound rules, or one instance. For AWS and Alibaba Cloud, `where` finds the regions an account has instances in, `bill` reads the month's bill (Alibaba Cloud's; not AWS's, see **No charge** below) and `list` one kind of what else an AWS account has: volumes and snapshots, addresses, load balancers, databases, buckets that have something in them (as CloudWatch measures them), domains and certificates, distributions, alarms, and Lightsail's own. The usage cards have `summary` (Cloudflare: usage and the projected bill of Workers Paid; Anthropic and OpenAI: the month's cost; GitHub: the month's billing usage) and, for Cloudflare, `traffic` (thirty days of each zone) and `domains` (when each zone's registration and edge certificate run out), for GitHub, `who` (the accounts the token reads for). `of` names one account where a key reaches several. At most four requests to providers run at once; one Oracle Cloud account is read at most 30 times a minute, an AWS or Alibaba Cloud account 120 (a card reads each region and service on its own), any other 30.
- **Everything a provider answered (`cloud_raw.go`):** from subnsub 2026.12.30.1, any reading takes `"raw": true`. It makes the same requests, and answers with what each of them returned: the request's name, the host, the status, and every field as a path and a value, in the provider's own order. Empty fields are left out. A field that may hold a secret (a password, a key, a token, a signed address, user data, a startup script, a cluster's configuration) is told by its path alone, without its value, and the secrets of the account's own key are taken out wherever they appear. A text over 300 characters is cut, and what does not fit in one answer is counted in `left`. The answer goes to the page that asked, over the tunnel; it is not written to disk or to the log. The list of keys says `raw`.
- **No charge (`cloud_free.go`):** from subnsub 2026.12.14.9, nothing a card reads is charged for by the provider. An API that is charged for by the request is not used: AWS's Cost Explorer, CloudWatch's `GetMetricData`, S3's own lists. What is free only up to a monthly allowance (CloudWatch's other requests, Alibaba Cloud's CloudMonitor, Azure's platform metrics and Google Cloud's time series, a million each; Oracle Cloud's telemetry) is counted in `cloud-free.json`, all of a provider's keys together, and stopped at a tenth of it with `free-used`; where the count cannot be read or written, none of these is asked. What the owner's other tools have used of the same allowance cannot be read. The list of keys says `free`.
- **Nothing is changed:** up to subnsub 2026.12.30.5 a signed command, `cloud`, added and removed firewall rules and started and stopped instances, with the owner's passkey. Later versions change nothing at a provider: the command is gone and answers `unknown-kind`, no provider's file holds a call that writes, a reading named `change` or `power` answers `bad-request`, and `detail` no longer lists `actions`. What is to be changed is changed in the provider's own console, which the cards link to. `cloud-key` and every reading are as before; the permissions a key needs are those that read.
- **Where requests go:** each provider's own API hosts, built from what the key names, a region checked before it is put in a host name, never across a redirect: Oracle Cloud's `<service>.<region>.oraclecloud.com` or `<service>.<region>.oci.oraclecloud.com`; AWS's `<service>.<region>.amazonaws.com` and, in us-east-1, Route 53 and CloudFront (Signature Version 4); Alibaba Cloud's `ecs`, `swas` and `metrics.<region>.aliyuncs.com`, `sts.aliyuncs.com` (or `sts.cn-hangzhou.aliyuncs.com`) and `business.aliyuncs.com` (ACS3-HMAC-SHA256); Azure's `login.microsoftonline.com` (a token for the app's secret) and `management.azure.com`, whose next pages are followed only on that host and under the path first asked; Google Cloud's `oauth2.googleapis.com` (a token for a JWT the key signs), `compute.googleapis.com` and `monitoring.googleapis.com`; `api.vultr.com`, `api.cloudflare.com`, `api.openai.com` and `api.github.com` (the token as a bearer); `api.anthropic.com` (`x-api-key`). `domains` also asks, without any key, `data.iana.org` which registry answers for a top-level domain, and that registry's RDAP service, over HTTPS, about the domain name. A provider's error text is not passed on, only which kind of refusal it was, except the first 120 characters of Cloudflare's, with the token taken out should it be quoted.
- **Both commands** come by the tunnel alone (refused as `tunnel-only` through the relay's mailbox) and are never a portable copy's or a delegated key's.

### SUB&SUB network

From subnsub 2026.12.06.1, one of the owner's computers can connect to a TCP port on another through subnsub on both, directly or carried by up to three others (`mesh.go`, `mesh_stream.go`, `mesh_local.go`, `mesh_links.go`). The port is one on the other machine's loopback address (a development server, a database), and the program that listens there authenticates the caller as it always does. From subnsub 2026.12.08.1, `ssh` is the exception: subnsub answers it itself (see below). The tunnel carries the connection, and no Tailscale is needed. Windows takes part from subnsub 2026.12.08.1. The hello reports `mesh` where a key is pinned.

- **At the machine:** `subnsub nc MACHINE SERVICE [--via MACHINE,… | --direct]` joins standard input and output to the port; `SERVICE` is `ssh` or a port number. Without `--via` or `--direct` it takes the route kept in the entry. For ssh: `ssh -o ProxyCommand='subnsub nc %h ssh' MACHINE`, and scp, rsync and editors that work over ssh follow. A machine is named by its agent id, by its name (case, spaces and hyphens ignored) or by a unique prefix; an ambiguous name is refused. `subnsub peers` lists the entries this machine holds; from subnsub 2026.12.08.2 it asks the running subnsub, which alone holds the entries worked out from signed rules, or reads the files when subnsub is not running. `subnsub carry [on|off]` shows or sets whether this machine carries connections between the owner's other computers; it is off by default.
- **Who may reach what:** only signed commands from a dashboard decide: `mesh-key`, `mesh-peer`, `mesh-peers` and `mesh-narrow`. They travel the tunnel alone (`tunnel-only` on the relay road), need a pinned key, and are refused from a portable copy and from a main computer's delegated key. Each machine holds only its own entries, in `mesh-peers` (mode `0600`), and enforces them itself. An entry names one other machine: its tunnel address (this machine may dial it), the tunnel key it dials this machine from, its identity (Ed25519), what it may ask for here (`in`: `ssh`, `tcp:<port>`, `carry`), and the route this machine takes to it (`v`: up to three agent ids in order; empty is direct). `mesh-peers` keeps the listed entries and removes every other. `mesh-narrow` only reduces an entry: `in` becomes what the old list and the given one share, the route is replaced, and the address and keys stay; it makes no entry. An entry counts only while the key that signed it is in `trusted-keys`. No two entries may share a dial key or an identity.
- **Two keys:** this machine dials each peer from a key of its own, derived from `mesh-seed` and that peer's agent id (two clients sharing one key would push each other off the DERP relay). That key says only who is at the door. Who is asking is proven inside the stream: each stream is a TLS 1.3 session between its two ends, with self-signed certificates checked against the identity in the entry. The far end finds the caller's entry by that identity and checks `in`; the caller accepts only the machine it asked for. A machine that carries a stream sees ciphertext, and cannot pose as either end.
- **The door and carrying:** there is one path on the tunnel, `/v1/mesh/stream` (`Upgrade: mesh`), and a peer's key opens that path and nothing else. Without `X-Mesh-Route` the stream is for this machine. With it (the agent ids still to go, the destination last), this machine passes the stream to the first of them, if the entry of the machine at the door names `carry`, `carry on` is set here, and this machine holds the next machine's address. Each hop judges only the hop before it. A route may not name a machine twice, or the machine itself.
- **Latency of each hop:** `mesh-links` (also `tunnel-only`) takes a list of agent ids. For those this machine holds entries for, it pings each a few times with the tunnel's own ping, keeps the best, and answers `{links: {agent: {ms, road, at, err?}}, pending: […]}`; `road` says whether the path is direct or through DERP. A figure taken within the last minute is given as it is, and the machines still being measured are listed in `pending`. This command measures only when a page asks; what is measured without being asked is the next point.
- **Line quality, measured all the time (`mesh_probe.go`, `mesh_quality.go`):** from subnsub 2026.12.20.2, a machine whose `measure` switch says so pings each of the owner's other computers that measure too: once a minute, five of the tunnel's own pings (some tens of bytes each). It keeps how many came back, the middle time, the jitter, and whether the path was direct or through DERP (and which region). `subnsub measure on|off|auto` sets the switch; `auto`, the default, measures while the machine is on mains power and never on a phone. On a battery nothing is measured. A machine that is paid for by the hour it is awake is not recognised: switch it `off` there. The tunnel to each measured computer stays up between rounds.
  - **Who is measured:** the switch is said on the machine's signed card, the way `carry` is. Computers that say it hold one another with an entry that names no service: enough to be pinged, and nothing else. No rule is needed, and a computer that does not measure is not pinged.
  - **What is kept, and where:** the last hour round by round and eight days hour by hour, in `mesh-quality` (mode 0600) on the machine that measured. None of it is sent to the relay. The card carries the one bit that says the machine measures.
  - **The score:** 0 to 100, `100 x latency^0.35 x loss^0.35 x jitter^0.10 x steady^0.20`. Latency is 1 at 20 ms and under and 0 at 400 ms and over (by the logarithm); loss is 1 at none, 0.5 at 2% and 0 at 10% and over; jitter is 1 at 5 ms and under and, from subnsub 2026.12.20.4, never under 0.2 (reached at 81 ms), so jitter alone takes at most about 15% off; steady comes from the last day (rounds that got through, times the path was lost, changes between direct and DERP). The score given is half the last five minutes, three tenths the last hour and two tenths the same hour of the day over the last week. From subnsub 2026.12.20.4 the loss of the last five minutes is counted with as many pings again taken as answered, so a single lost ping reads as 2% and a ping lost every round as 10%. It falls at once and rises two points a round at most; under thirty rounds it is marked provisional. The numbers are a first setting.
  - **Through another computer:** computers that measure tell one another their scores every few minutes, over the tunnel between them (kept in memory, never sent to the relay). From them subnsub works out what the path to a computer would score through one or two others: the times add, the loss compounds, three points come off for each computer in between, and a path never scores over its worst leg. From subnsub 2026.12.20.3 new streams follow it (next point).
  - **The route a new stream takes (`mesh_route.go`):** from subnsub 2026.12.20.3, when the path to a computer through one or two others has scored ten points over the straight one for three rounds in a row, new streams to it (`nc`, ssh, `mcp`, subnsub's own update) go that way. The route is kept while it stays five points over, and left after three rounds under; scores still marked provisional are not used. An open stream is never moved. A chosen route that fails before the request reaches the destination is dropped and the stream goes straight there. A route the owner's rules name, or one given with `--via` or `--direct`, is used as it is. `subnsub links` says which computers new connections go through, and from subnsub 2026.12.20.4 each change is written to subnsub's log with the two scores.
  - **Who carries:** a computer that measures carries streams between the owner's other computers that measure, with no rule and without `carry on`: what may be reached straight may be reached through another of the owner's computers. What is carried is the two ends' own TLS session, which the computer in between cannot read. Whether a service may be asked of a computer is unchanged: the destination judges it by the owner's rules and the caller's own identity. `measure off` on a machine ends its carrying of this kind; `carry` still governs the routes the rules name.
  - **Reading it:** `subnsub links` prints one line a computer. A page reads it with the signed, `tunnel-only` command `mesh-quality` (`{"history":true}` adds the rounds and hours, and from subnsub 2026.12.20.5 each kept hour's own score, so that a page scores nothing itself; with `"peer":"<agent>"` beside it, only that computer's, since the history of every line can be more than one answer holds; `{"net":true}` adds what the other computers said); it changes nothing. The Dashboard shows these under Security, SUB&SUB network. Hello reports the capability `mesh-quality`.
- **The switches here win:** a port is given only while the console is on (a port on the loopback address is no more than what one shell line reaches). Carrying on a route the rules name needs `carry on`, set at this machine; between computers that measure it follows `measure` (below). `MON_MESH=off` turns all of it off. The destination is always a port on this machine's loopback address, never another address on its network.
- **A network that holds UDP back:** two computers meet through the DERP relay (TCP 443) and then look for a way straight to each other over UDP, which is nearly always the better road. On a machine whose provider shapes outgoing UDP (one hosted notebook: 1 Mbit/s of UDP in all, with TCP at ten times that and more) the straight road is the slow one, and a ping does not show it. From subnsub 2026.12.27.1, `subnsub udp off` at that machine writes `udp-off`: subnsub's connections open no UDP socket and everything they send goes through the relay over TCP, and the other end, with nothing answering it over UDP, sends the same way. The switch is taken when subnsub starts (it sets the tunnel library's own switch before any tunnel exists), so the running subnsub starts again within a few seconds of the file changing; on Windows its task starts it again, within about a minute. A config directory that cannot be read is not taken as the switch turned. Nothing changes in who may reach what or in what a relay sees: the tunnel is WireGuard whichever road its packets take, and a port given through it is a TLS 1.3 session between the two ends inside that. It covers subnsub's own connections; choosing a relay region for the first time still measures the regions with a few STUN packets, and the operating system's Tailscale, where a machine has one, is not subnsub's to switch. The default public relay is best effort; `MON_DERPMAP` names your own. From subnsub 2026.12.27.2 the Security tab has the same switch on each computer's own page: the page sends the signed command `mesh-udp` (`on` or `off`; over the tunnel alone, never under a delegated key), subnsub writes the same file and starts again once its answer has had three seconds to get back, and it refuses `on` (`held`) where its environment keeps UDP off. The console's switch and `carry` stay the machine's own; this one only chooses the road, and the tunnel the page speaks through comes back through the relay, so a page that turned it off can turn it on again. From subnsub 2026.12.27.3 the switch has a third setting, `subnsub udp auto` (the file `udp-auto`; `mesh-udp` takes `auto`, and the Security tab's switch is now this one): subnsub uses UDP as usual, and takes the relay only for as long as UDP is seen to be the slow road. Nothing is sent to find out. subnsub times its own writes into the streams between the owner's computers: a second in which writing mostly waited for the tunnel to take more is a second the tunnel held back, and ten of those in a row at under 200 KB/s, on a tunnel whose packets go straight to the peer, is UDP seen slow (slow through the relay is not, and a stream the other end does not read is not). The road still changes only by starting again, so subnsub waits until no stream is open, takes none from then until it has started again, and changes rarely: the relay is kept six hours the first time and twice as long each time after, up to seven days, then UDP is tried again; where the relay turns out no faster to the same computer (under half as fast again) it goes back to UDP at once and leaves the relay alone for a day, doubling likewise. `udp-off` beside it wins, and so does the environment. It cannot judge a machine that only receives, or sending that is over within ten seconds; a stream that never ends holds a change off; and the numbers come from one network that shapes UDP, so expect them to move.
- **When a stream ends:** when either end closes it; at once when the peer's entry is changed or removed; within seconds when the console is turned off, `carry off` is set, or the key that signed the entry is removed. At most 64 streams run at a time (in, out and carried together). After one end has finished writing, a stream with no bytes the other way for two minutes ends.
- **`mesh.sock`** (mode `0600`, in a `0700` directory) is how `nc` reaches the running subnsub, which holds the one tunnel client for each peer. `{"op":"peers"}` gives no addresses and no keys. On Windows it is a Unix-domain socket too, and the access control lists of its folder and of the socket itself stand in for the modes: each must let in only this user, SYSTEM and the administrators (`transport/owner_windows.go`).

From subnsub 2026.12.08.1, subnsub answers the `ssh` service itself (`mesh_ssh.go`, `mesh_ssh_unix.go`, `mesh_ssh_windows.go`, `sshfs.go`), and nothing is passed to the machine's SSH server. A stream that asks for `ssh` speaks the SSH protocol on the stream. No port is opened for it, and it makes no difference whether the machine runs an SSH server. To reach the machine's own sshd, give `tcp:22`, which is a port like any other. `MON_SSH_PORT` is gone. The hello reports `mesh-ssh`.

- **Who gets in:** that is settled before the first SSH byte. The stream's TLS session has proved which machine is calling, and its entry here names `ssh`. No key or password is asked for, and the user name the client sends is not read. The caller is signed in as the user subnsub runs as, in that user's shell (`cmd.exe` on Windows). The console switch decides here as it does for ports.
- **Sessions:** a shell, a command (the user's shell with `-c`; `cmd /d /s /c` on Windows) and `sftp`. On Windows, from subnsub 2026.12.08.3, a shell on a terminal is PowerShell 7, else Windows PowerShell, else `cmd.exe`. A terminal (a pseudoconsole on Windows) is given when the client asks for one, with its size, `TERM`, window changes and the terminal modes the client sends. Without one the session has three pipes, and the end of input is passed on, which scp, rsync and git rely on. The environment is subnsub's own with what a login adds; the client may set only `LANG`, `LC_*` and `COLORTERM`. `SSH_CLIENT` and `SSH_CONNECTION` name the loopback address, because a stream has no caller address to give. The exit status is carried back; a process ended by a signal reports 128 plus the signal's number.
- **Ports:** `direct-tcpip` (`ssh -L`, `-D`, an editor's remote mode) reaches ports on this machine's loopback address only. Nothing listens for the caller (`-R`), and no agent or X11 is forwarded.
- **sftp:** subnsub starts another process of itself for each sftp session and serves the protocol on its standard input and output. The files are those subnsub's user can reach, with the one refusal the rest of subnsub keeps: a Photos or Music library is not opened, read, changed or listed, and a link that leads into one is not followed. A new file is made `0600` and a new folder `0700` unless the request gives a mode. The protocol's own rename does not replace an existing name; the POSIX rename extension does. A session holds at most 256 open files and folders. On Windows a path is written `/C:/Users/me`, only drive letters are reached (no `\\server\share`, no device paths), and `/` itself cannot be listed.
- **Files for a coding agent (`mcp`, `mesh_agent.go`, `mesh_mcp.go`):** from subnsub 2026.12.20.1, `subnsub mcp MACHINE [--root DIR] [--via MACHINE,… | --direct]` is an MCP server on standard input and output, for a coding agent on this machine. Its tools read a file, list a folder, find files by a pattern and search their text on the other machine. Nothing is written, moved, deleted or run. It asks the running subnsub for a stream to the other machine's `ssh`, as `nc` does, and opens the SSH subsystem `subnsub-agent` there, which subnsub serves as it serves `sftp`: another process of itself, with one JSON request and one answer a line. The entry that lets this machine ask `ssh` there is what lets it in, and the console switch decides as it does for a shell; it gives nothing that a shell on the same connection does not. `--root` is the folder its paths start from (the home folder there when left out), not a boundary: a full path is answered. A Photos or Music library is refused as everywhere else. A read gives at most 10,000 lines or 256 KiB at a time, of a text file of at most 32 MiB. A search does not enter `.git`, or `node_modules` unless asked, follows no link, passes by files over 4 MiB and files that are not text, and answers with what it has after 30 seconds. A stream that is lost is opened again at the next call. An older version refuses the subsystem. To add it to an agent, give it as a command, for example `claude mcp add server -- subnsub mcp server --root '~/project'`. From subnsub 2026.12.20.2 a search leaves out what the repository it runs in ignores (its `.gitignore` files and `.git/info/exclude`), `node_modules`, and any other repository inside it; `all: true` searches those too.
- **When it ends:** with the stream (see "When a stream ends" above). On Linux, macOS and FreeBSD the session's processes are hung up and, two seconds later, killed; a session that ends by itself leaves alone what it put in the background. On Windows the session's processes run in a job object that ends with the session. Before subnsub replaces itself in an update, it ends every SSH session. A connection carries at most 64 channels.
- **Host key:** the machine's SUB&SUB network identity, the key the stream's TLS session has already proved. A client that reached this machine's sshd through `nc` before holds sshd's key in `known_hosts`; `ssh-keygen -R MACHINE` removes it.
- **Not in Logins:** these sessions are not counted in [Logins](#logins), which reads the SSH server's and Tailscale SSH's logs.

From subnsub 2026.12.07.1, a machine with a pinned passkey keeps the owner's network for itself (`net.go`, `machine.go`): it fetches signed documents from the relay, checks them, and works out its own entries, so a change of rules arrives with no dashboard page open. The hello reports `net`.

- **This machine's key:** the identity derived from `mesh-seed` (Ed25519). Every request to the relay carries its signature in `X-Mon-Agent`, `X-Mon-Key`, `X-Mon-At`, `X-Mon-Nonce` and `X-Mon-Sig`, over `subnsub-machine-v1`, the request's kind (`push`, `commands`, `result`, `sync`, `uninstall`, `net`), the agent id, the time in seconds, the nonce and the SHA-256 of the body. Where this machine's clock is more than 90 seconds from the relay's, the time is the relay's. `subnsub peers` prints the key's fingerprint and whether this machine is in the network.
- **The documents:** each travels as `{doc, by, sig, cert?}`: the JSON text that was signed, the device key that signed it, the signature, and that device's enrollment by a passkey. A policy (`subnsub-net-v1`) holds `rev`, `members` (agent id to machine key), `tags`, `out` (machines removed), `void` (vouchers withdrawn), `rules` (`from` and `to` are an agent id, `tag:<name>` or `*`; `svc` lists `ssh` or `tcp:<port>`) and `roads` (`"<from>><to>"` to the machines that carry). A voucher (`subnsub-voucher-v1`) names a joining key `k`, a name and tags where given, and `exp`, seven days away at most. A join is a machine's key signed by a voucher's key (`subnsub-join-v1`). A card (`subnsub-card-v1`) is signed by a machine's own key: its tunnel address, the key it dials each other machine from, whether it carries and whether it gives ports.
- **Whose signature counts:** a device key that a passkey in `trusted-passkeys` vouched for: one in `trusted-keys` marked with that passkey, or one whose `cert` verifies under a pinned passkey. A machine with no pinned passkey takes no network from the relay, and its entries come from the dashboard's signed commands, as above. Nothing counts because the relay said it.
- **Who is in the network:** a machine that the policy's `members` names with its key; or a machine whose key was signed by a voucher's key, where the voucher was signed by a device key that counts, the policy has neither put the voucher in `void` nor the machine in `out`, and the voucher had not expired when this machine first saw the join. A voucher counts for the first machine only, and an agent id for the first key; only `members` gives an agent id another key.
- **Joining:** an install line may carry `MON_JOIN`, 32 random bytes in base64url. `install.sh` writes them to `join-seed` (mode `0600`). subnsub signs this machine's key with them once, keeps the join in `net-join`, and deletes the seed. Until it has run, treat a line with `MON_JOIN` like a password.
- **Fetching:** the relay's answer to a push carries `net`, the number its copy stands at. When this machine holds another number, it asks with `POST /net`; it also asks at start, when its own card changes, and every ten minutes. What it holds is in `mesh-net` (mode `0600`). A policy is taken only when its `rev` is higher than the one held, and it stays when the relay no longer has it. Vouchers, joins and cards follow the relay's current list. From subnsub 2026.12.08.3, a dashboard that has just saved a change says so over the tunnel (`mesh-key` with the target `net:<number>`): subnsub asks the relay at once and answers the dashboard when that round is over, 2 seconds at most. The number decides only when to ask; what subnsub takes is checked as before.
- **Taking effect:** the entries worked out from the rules replace the list the dashboard sent; dialing, answering and carrying are as above. A machine that holds a policy refuses `mesh-peer`, `mesh-peers` and `mesh-narrow` with `net-held`. Once the device key that signed the policy no longer counts on this machine, no entry does.
- **What the relay can do:** withhold documents, so the machines go on with the rules they hold and a removal arrives late; or leave a machine off its list, so the others cannot reach it. It cannot add a machine or a rule.

From subnsub 2026.12.08.1, signed rules give no more than what the owner's passkey approved (`net.go`: `netRatchet`, `netRead`, `netTake`, `netGuard`). A device key signs the policy, and anything that runs in the browser can use that key; the passkey's signature is asked for on a page of its own.

- **The approval:** a policy may carry `ok = {set, ad, cd, sig}`. `set` is the JSON text of a list `{n, members, tags, rules, vouch, exp}`: the machines the network may hold, their tags, the services of each rule, the vouchers not yet used and when each expires. `n` only rises. The rest is a passkey assertion whose challenge is `SHA-256("subnsub-net-ok-v1\n" + len(d) + ":" + d + "\n")`, where `d` is the base64 SHA-256 of `set`. The text has one reading (`netOkStrict`): known lowercase names only, none of them twice, nothing after the text, and `vouch` and `exp` pair one to one.
- **What it bounds:** the machine keeps the approval with the highest `n` it has seen (`allow` in `mesh-net`) and takes from a policy only what that approval also lists. What a policy has taken away since stays away until a newer approval: a machine in `out`, an unused voucher in `void`, and the rule services and tags in `cut` under the same `n`. Taking away needs no approval. Routes (`roads`) are not in the list.
- **Vouchers:** a voucher's key must be in `vouch`. A voided voucher admits no new machine. A voucher expires at the earlier of its own `exp` and the list's. A join first seen after that counts only where the list names that machine with that key, and an agent id the list names belongs to the key it names.
- **Whose approval counts:** a passkey pinned at the machine, by the install line's `MON_PASSKEY` or by `subnsub passkey add`. One added from a dashboard with a browser's key is marked `via=key` in `trusted-passkeys`: it vouches for browsers as before, and approves nothing for the network until `passkey add` is run for it on the machine. Passkeys added that way before this version carry no mark and count. Once the passkey that signed an approval is removed, the approval no longer counts.
- **Without an approval:** a machine that held a policy before is held to what that policy gave, from its first fetch on this version (`netFrozen`). A machine that held only entries sent over the tunnel is held to the first policy it fetches. A newly installed machine takes nothing.
- **Over the tunnel:** on a machine with such a passkey pinned, `mesh-peer` may keep or narrow an entry. A new machine, a changed key or an added service is refused with `needs-passkey`.

### Pairing

From subnsub 2026.10.28.1 the self-hosted Monitor page (`/monitor`) adds `--pair <token>` to its line, and pins its own signing key with `MON_PUBKEY`. The token is a one-time tailcat identity that page made for this machine: 64 hex characters of a node private key, a dot, and that node's `tc…` address, which names one DERP region. The installer writes it, with the browser key it is for, to `~/.config/subnsub-helper/pairing` (mode `0600`).

While the file is there and the machine's own tunnel is up, subnsub starts a second, short-lived node under that identity (`pairing.go`, `transport/pair.go`). It admits only that one browser key, re-checked against `allowed-clients` on every request, and serves one frame: `GET /v1/pair` answers with the machine's own tunnel address. The page then dials that address like any other. The pairing is deleted once that browser says hello to the machine's own node after the pairing was written, once its key is disallowed, or a week after the file was written, whichever comes first.

The machine's own node key, pre-shared key and region are generated on the machine as always and never travel in a line. Until the pairing is done, treat the line like a password: whoever runs it first is the machine the page shows.

## Supported providers

subnsub collects AI coding quotas using three methods, plus custom quota scripts:

| Collection method | Providers | How it works | Credentials read by subnsub |
|---|---|---|---|
| **Vendor CLI** | Codex (`codex app-server`, JSON-RPC over stdio), Amp (`amp usage`), Antigravity (`agy -p /usage --output-format json`) | Runs the official CLI and parses its output; network requests are made by the vendor CLI itself | None |
| **Local credential file** | Claude Code (`~/.claude/.credentials.json` or macOS Keychain), GitHub Copilot (`~/.config/github-copilot/apps.json`), Kimi (`~/.kimi-code/credentials/kimi-code.json`), Grok (`~/.grok/auth.json`), Kilo (`~/.local/share/kilo/auth.json`) | Reads the access token stored by the CLI and queries the vendor's official usage endpoint directly (read-only) | Held in memory for a single HTTPS request to the vendor |
| **CLI Proxy API** | Any credential managed by CLI Proxy API | Off by default: only when you give subnsub the proxy's management key, it queries the proxy's local management API (see [CLI Proxy API](#cli-proxy-api)) | Proxy management key only |

For **Antigravity**, apart from accounts held by CLI Proxy API, the CLI (`agy`) is the only source: subnsub (2026.12.02.2 and later) never reads Antigravity's sign-in token and never connects to its local language server, as Antigravity's terms (2026-12-01) permit running the unmodified CLI headless but not using its credentials in other software. `agy` runs only on request from a dashboard, or once when subnsub starts, never on the ten-minute automatic schedule.

For **Codex**, if no executable Codex binary is available, subnsub falls back to reading the latest rate-limit envelope recorded in `~/.codex/sessions/**/rollout-*.jsonl`. When the CLI ran and the vendor refused the account's sign-in, that is what the reading says and the log is not read (2026.12.18.1 and later): its figure would be from before the sign-in went. From `~/.codex/auth.json`, only the non-secret `id_token` claims (email and account ID) are decoded to label the account; `access_token` and `refresh_token` are never parsed.

Every reading reports the quota windows (used percentage, window duration, reset timestamp, and monetary/credit amounts), the plan label, and the **account identifier** (email or handle) so the dashboard can deduplicate shared accounts across multiple machines. Providers that are not installed on a machine report `not-signed-in` and are folded into a single summary line.

### Subprocess execution rules

For collectors that invoke a local CLI (`codex`, `amp`, `agy`), subnsub enforces strict execution boundaries (`go/clirun.go`):

- Binaries are resolved against a fixed list of known installation paths and standard package manager prefixes rather than trusting an arbitrary `PATH` entry first (`MON_AMP_BIN`, `MON_AGY_BIN` and `MON_CODEX_BIN` override the path; an invalid override fails closed).
- World-writable binaries and parent directories are refused.
- Subprocesses run with `stdin` connected to `/dev/null`, a strict execution timeout, bounded output buffers, and a minimal environment.
- Error messages never echo the executable file path, preventing local OS usernames in home directory paths from appearing in published error states.

## Security & privacy model

**Reading a credential locally never means transmitting it.**

- **Credentials stay on the machine:** OAuth and API tokens read from disk or the macOS Keychain are used for a single HTTPS request to the issuing vendor's hardcoded endpoint and immediately discarded from memory. They are never logged, cached on disk, or sent to the relay. In `~/.claude/.credentials.json`, only the four scalar fields under `claudeAiOauth` are read; `mcpOAuth` entries are untouched.
- **Read-only credential access:** subnsub never refreshes tokens or modifies credential files. If a token expires, subnsub reports `token-expired` until the vendor CLI renews it.
- **Sanitized error reporting:** Because collector error codes are included in snapshots, raw HTTP library errors, URLs, and headers are never interpolated into published output. All failures map to a closed vocabulary of error and detail codes (`go/detail.go`).
- **No intrusive host access:** subnsub never reads browser cookies, shell history, SSH private keys, or arbitrary environment variables. It counts the public keys in `authorized_keys` (see [Logins](#logins)); the keys themselves stay on the machine. On macOS it has Full Disk Access only where a person turns it on in System Settings (see [Files](#files)).
- **Photos and Music libraries are never opened:** from subnsub 2026.12.06.1 (`private.go`). A Photos, iPhoto, Aperture or Music library (`.photoslibrary`, `.photolibrary`, `.migratedphotolibrary`, `.aplibrary`, `.musiclibrary`), Photo Booth's library, and the files iTunes kept its library in (`.itl`, `.itdb`, `iTunes Library`, `iTunes Library.xml`, `iTunes Music Library.xml`, `Previous iTunes Libraries`) are known by their names, on every system and wherever they are kept. subnsub does not list, read, copy, move, serve, count or clear what is in one, with or without Full Disk Access. A path that names one, lies inside one or reaches one through a link is refused with `private`, and every walk passes it by: Files' search and copy, Music's scans, Storage's scan and its emptying of the Trash, a served folder. A library is never the reason Full Disk Access is offered. From subnsub 2026.12.20.1 the same holds for iCloud Drive (`Mobile Documents`, `com~apple~CloudDocs`, `CloudDocs`, and the `iCloudDrive` and `iCloud Photos` folders of iCloud for Windows), for the folder `Library/Photos`, and for the caches and containers macOS names for Photos, Music and TV (`com.apple.Photos`, `com.apple.Music`, `com.apple.TV` and their agents), at any depth and with or without Full Disk Access, so that a scan does not have macOS ask for Photos or for Media & Apple Music. The folder around a library still lists its name. The audio files in the Music app's media folder are not a library, and Music can share them. Commands typed in a terminal are the person's own, and are not covered.
- **Music only when shared:** nothing on the disk is read until a person chooses a folder, at the machine or (with the console on and a dashboard key pinned, which already grants every file this account can read) on the page; then only the audio files and covers in the shared folders, and only for the browsers on the direct allowlist, over the tunnel or the tailnet road, never through the relay (see [Music](#music)).
- **Quota request pacing:** Remote vendor APIs are queried on demand when you click refresh (or at most once every 10 minutes while actively watching a machine configured for automatic refresh), preventing background rate-limit exhaustion (`go/pace.go`).

**What is included in a snapshot (`go/types.go`):**
- Provider quota percentages, window lengths, reset times, plan labels, and account email/handle.
- System health metrics (with kernel version truncated to `major.minor`, e.g., `6.8` rather than `6.8.0-1050-oracle`, to avoid fingerprinting cloud images).
- Network interface names and addresses, plus public IPv4 (queried every 30 minutes via `https://1.1.1.1/cdn-cgi/trace`; disable with `MON_IPV4=off`).
- Sanitized mount paths (paths under `/home/...`, `/Users/...`, `/run/media/...`, or `/media/...` collapse to their root prefix so OS usernames are never sent). A Mac's external disks are sent as `/Volumes/<name>`, one row each; the system's own volumes (`/System/...`, simulator runtimes, read-only hidden mounts) are not sent, and the root figure counts the whole APFS container. From subnsub 2026.12.26.4 a volume of the startup disk's own container is not sent either when it has no size of its own, such as the Recovery volume on a Mac that has it mounted at `/Volumes/Recovery`: the system answers for it with the container's size and free space, so its row repeated the root figure under another name. A volume given its own size keeps its row, and the Storage Manager still lists every volume. From subnsub 2026.12.26.5 the two sizes are compared with a tolerance of 1% (on some Macs one volume of the container answers with a few megabytes more than the others, and the exact comparison switched the rule off there), a mount whose mount point is a single file is not sent, and a row may carry `same_disk`: `true` when the filesystem is on the disk `/` is on (on Linux a partition of the same drive, or a mapped volume standing on one, read from `/sys/dev/block`; on a Mac a volume of the startup disk's container), `false` when it is on another disk, and absent when subnsub could not tell. The Monitor card lists the `true` ones, such as `/boot` and `/boot/efi`, under its Disk tile, and keeps a tile of its own for another disk.
- Installed coding-agent CLI versions, read directly from package manifests on disk without executing `--version` (`go/clis.go`; disable with `MON_CLIS=off`).
- Token counts for Claude Code, Codex, Antigravity and Amp: by UTC hour (the last 25) and UTC day (the last 32), per tool and model, in five kinds (input, output, cache read, cache write, reasoning) with a reply count. Numbers and model names only, never a prompt, a reply, a path or a session id (`go/tokens.go`; disable with `MON_TOKENS=off`). Where they come from:
  - Claude Code and Codex: their transcripts on disk.
  - Antigravity: its conversation databases on disk (`~/.gemini/antigravity-cli/conversations/*.db`, and the editor extension's `~/.gemini/antigravity/conversations/*.db`), opened read-only by a small SQLite file-format reader of subnsub's own (`go/sqliteread.go`, `go/tokens_agy.go`; no SQLite library is linked in). The read follows the `-wal` file to its last commit and is taken only when no commit landed while it ran.
  - Amp: its threads live on Amp's servers, so subnsub runs Amp's own CLI in the background, at most every 10 minutes: `amp threads list --json --include-archived`, then `amp threads export <id>` for a thread whose `updated` moved, with the same trimmed environment and output caps as `amp usage` (`go/tokens_amp.go`). Only threads that ran on this machine count (matched by Amp's installation id in `device-id.json`, or by the hostname a thread records), so one account on two machines is not counted twice. Only the counts are kept, in `amp-usage.json` beside subnsub's token. Amp's legacy local thread files are read for threads the CLI does not name.
  These readers follow [Tokscale](https://github.com/junhoyeo/tokscale) (MIT).

Run `subnsub` with no arguments to inspect the exact JSON snapshot produced on your machine.

**What the relay is sent, and what it can read (`go/seal.go`, from subnsub 2026.12.17.5):**

- **Readings on the relay are a switch on each machine:** `subnsub store on|off`, the installer's `--relay-store` / `--relay-store=off` (`-RelayStore` / `-RelayStore:$false` on Windows), or the machine's card on the dashboard, which sends a signed `store` command the machine takes only from a browser whose key it has pinned. The setting is the file `relay-store`. Off, a push is a directory entry and nothing else: the machine's ID, subnsub version, switches, key fingerprints, tunnel address, namespace exit names, and when it was offline or installed again. On, a machine no browser reaches over the tunnel also pushes its reading. No file is an install from before the switch, which goes on reporting; a file that cannot be read, or holds neither word, counts as off.
- **Sealed to the browsers the machine allows:** when the relay's answer says `seal` and `allowed-clients` holds at least one browser key, the label, public IPv4, terminal list and update times of an entry, or the whole reading, travel in an envelope the relay stores and forwards and cannot open. One AES-256-GCM data key (file `seal-data`, replaced when a browser is removed from the list) seals the document, with the machine's ID as associated data; that key is wrapped once for each allowed browser under a key from X25519 between the machine's `econ-key` and the browser's key, through HKDF-SHA256 (salt `subnsub-monitor seal v1`, info: machine ID, machine key, browser key). A browser the machine does not allow sees the machine's ID and no more.
- **What stays readable by the relay:** the directory entry's fields listed above and the source IP of the push; a name typed for the machine on the dashboard; and, only while the relay's answer says `alerts` (somebody on the account has push notifications on), the facts a notification is made of: the label, the tiles in a bad state, and for a reading the quota windows and disk usage.
- **When it does not seal:** the relay says `seal` only after a dashboard page that can open envelopes has been seen and no older page has been open for three days; a machine with the tunnel switched off has no browser key to seal to and, with readings on, pushes them as before. `MON_STORE=on|off` sets the switch for one run.

## System metrics

| Metric | Linux | macOS | FreeBSD | Windows |
|---|---|---|---|---|
| CPU usage & split | user / system / **iowait** / **steal** | user / sys | — | user / system |
| Memory (total / available / cached) | Yes | Yes | — | Yes |
| Swap & page in/out rates | Yes | — | — | — |
| Filesystems & mount usage | Yes | Yes | — | Fixed and removable volumes |
| Disk read / write throughput | Yes | — | — | Yes |
| Network throughput, totals, errors, drops | Yes | Throughput & totals | — | Yes |
| Network interfaces & addresses | Yes | Yes | Yes | Yes |
| TCP established / `TIME_WAIT` / retransmits | Yes | — | — | — |
| Process count | Yes | Yes | — | Yes |
| Hardware temperatures | Yes (`hwmon` / `thermal_zone`) | Yes (SMC / HID) | — | — |
| GPU use, memory, temperature, power | NVIDIA (`nvidia-smi`) | Yes (`ioreg`; Apple Silicon and Intel) | — | Yes (the system's GPU counters; `nvidia-smi` adds temperature and power) |
| Load average | Yes | Yes | — | — |
| Uptime, CPU cores, architecture, kernel | Yes | Yes | Partial | Yes |
| Virtio balloon host memory pressure | Yes | — | — | — |

- **GPUs (from subnsub 2027.01.01.1):** Each GPU's model, use, memory, temperature and power, as far as its driver says, with the busiest one's use kept in the history. On Linux, `nvidia-smi` runs beside subnsub and prints a row a second; a laptop's card that the kernel powers off when idle is asked twice a minute and never while it is off, so reading it does not keep it awake. On Windows it is asked every ten seconds, and not on battery. On a Mac the IORegistry is read, which needs no root. A GPU that works in the machine's own memory (Apple Silicon, a built-in Intel GPU) reports what it holds of it and no total, and Apple Silicon publishes no power figure. On Windows (10 version 1709 and later, from subnsub 2027.01.02.2) every maker's GPU is read from the system's own GPU counters, the ones Task Manager shows, with the model and the card's own memory from DXGI; Microsoft's basic display adapter is not a GPU. For an NVIDIA card `nvidia-smi` adds temperature and power, and the greater of the two figures of use is shown: the counters do not count compute work, and `nvidia-smi` does not count video decoding. Compute work on an AMD or Intel GPU on Windows may therefore read low. AMD and Intel GPUs on Linux are not read. A GPU's serial number, UUID and bus address are never asked for.
- **Process diagnostics:** On Linux (and Android running as `shell` or `root`), the dashboard can request a read-only top-20 process resource table (PID, executable name, CPU%, memory%, and age — never command-line arguments, environment variables, or open files). On those platforms, and on macOS from subnsub 2026.12.04.1, subnsub also records the top 5 process names alongside each bucket of its local 30-day history (`history.jsonl`), served only over the direct tunnel. Every ten seconds it reads each process's cumulative CPU time: from `/proc/<pid>/stat` on Linux, and from `ps` on macOS alongside total processor time from the kernel (`prochist_darwin.go`). On macOS, a program inside an app bundle is recorded under the app's name, and any other under its file name, never its path. `kernel_task` is not in the list `ps` returns, so its share is part of the unnamed remainder.
- **Outage & wipe detection:** subnsub maintains a local heartbeat timestamp and records intervals when the machine was powered down, suspended, or wiped and re-provisioned (distinguishing a fresh OS install from a reboot via `/etc/machine-id`, `/etc/hostid`, or macOS root APFS volume UUID in `host-id`, which never leaves the machine; from subnsub 2026.12.24.2 a short hash of it with the account's id is reported, see [Machine identity & naming](#machine-identity--naming)).
- **Reach while the relay is unreachable:** While its pushes to the relay are failing, subnsub records the stretches the machine was demonstrably online anyway: a browser was receiving its tailcat stream and acknowledging it, or a TLS connection to the tunnel's DERP region succeeded (dialed exactly as the tunnel's own DERP client dials it, every 30 seconds, and only while pushes fail). The stretches (`reach.json`, start, end and which evidence) are sent with the next accepted push, so the dashboard does not count the relay's own silence as the machine's downtime (`go/reach.go`).

## Machine identity & naming

Each machine generates a 12-character random base64url `agent_id` on first run and stores it in `~/.config/subnsub-helper/agent-id`. It is never derived from hardware identifiers, MAC addresses, or `/etc/machine-id`. Deleting `agent-id` creates a new identity; setting `MON_AGENT_ID` pins a fixed ID (useful for stateless containers).

Display names are optional and never taken from the system hostname:

```sh
sh install.sh <TOKEN> --name "tokyo build box"   # set during installation
subnsub name "tokyo build box"           # set or update anytime
subnsub name                             # print current name
```

Names are stripped of control characters and bidirectional overrides and capped at 24 characters.

**Copies, and a second subnsub on one computer** (from subnsub 2026.12.24.2, `twin.go`). The id and the keys are files, so a cloned disk, a virtual machine made from another, or a home directory restored elsewhere would report as the computer it was copied from. Every report to the relay therefore carries two more words: `run`, twelve random bytes made when the process started, and `host`, the first 12 bytes of SHA-256 over the account's id and the operating system installation's identifier (`/etc/machine-id`, `/etc/hostid`, or the macOS root volume's UUID). The identifier itself stays on the machine; Windows and Android send no `host`.

- **Two installations under one machine id:** the relay answers the copy `409 machine id in use on another computer`. The copy makes itself a new id and new keys, starts over, and appears as a computer of its own. The token, the name, the switches and the browsers that may watch stay: it is the same owner's computer. One whose id is pinned with `MON_AGENT_ID` cannot do this and logs it instead.
- **A new id on an installation that already has one of the same account reporting:** the relay answers `409 another helper on this computer`, and `install.sh` says so and exits. `--second` on the install line, or `MON_SECOND=1`, says it is meant, and `host` is then left out.

From subnsub 2026.11.06.1 the machine also reports what it is, so the page can draw it as itself: a `device` with the vendor, the model name, Apple's model identifier and a form (`laptop`, `desktop`, `mini`, `aio`, `server`, `vm`, `nas`, `board`, `phone`, `tablet`), and a storage appliance's own system (DSM, QTS, Unraid, TrueNAS) (`device.go`). It is read once per process from `system_profiler -detailLevel mini` and `hw.model` on macOS, DMI, the device tree and NAS markers on Linux, and `getprop` on Android. Serial numbers and UUIDs are never read; the DMI asset tag is only compared against a short list of cloud markers and dropped.

## Remote console & command signing

The remote console is **disabled by default** and can only be enabled locally on the machine:

```sh
sh install.sh <TOKEN> --console     # enable at install time
subnsub console on          # enable later (takes effect within one poll)
subnsub console off         # disable immediately
```

Enabling the console creates `~/.config/subnsub-helper/console` (`MON_CONSOLE=1` overrides it for a single run). When enabled, commands run via `/bin/sh -c` under subnsub's user account in `$HOME`, with a 30-second timeout, a 16 KiB output cap, process-group cleanup on exit, and mandatory pre-execution logging to stderr (systemd journal on Linux, launchd log on macOS).

**Transport paths for commands:**
- **Direct tunnel (`direct.go`, `pty.go`):** Interactive PTY terminals (`>_`) and standard shell commands travel exclusively over the end-to-end encrypted WireGuard tunnel. The relay's command mailbox refuses plaintext shell commands outright (`mailboxRefusal`).
- **Screen (`screen.go`):** from subnsub 2026.11.07.2, a browser that may open a terminal may also see and work the machine's screen in the Monitor panel. subnsub connects to the VNC server already running on the machine (macOS Screen Sharing, a Linux desktop's own remote desktop, wayvnc, x11vnc, or TightVNC/UltraVNC/TigerVNC on Windows) at `127.0.0.1:5900` (`MON_SCREEN_PORT` for another port; loopback only) and carries its bytes both ways; the page's viewer (noVNC, loaded the first time a screen opens) speaks VNC to that server itself, so the server asks for its own password and subnsub sees only bytes. It never starts, configures or bypasses a VNC server. Opening one takes a signed `screen` command from a pinned key, the console switch on, and an allowed browser key (not a portable copy); the relay never carries it. A session is one output stream: VNC cannot resume, so a stream that ends ends the session. At most three at once; a session the page stops beating for three minutes is ended, as is every session when the console is switched off, the signing key is unpinned, or the browser key leaves the allowlist. `MON_SCREEN=off` turns the screen off while leaving the terminal on. From subnsub 2026.11.21.2, a Mac's screen is shown only where out, the voice-typing app ([subnsub-tools/subnsub-out](https://github.com/subnsub-tools/subnsub-out)), is installed, and there out can show it itself: while its own switch for that is on, out keeps a connection waiting at subnsub's socket (`put.sock`, `{"op":"screen"}`), and a signed `screen` command whose `cmd` is `out` hands that connection the session's two streams, which then carry out's frames (video, the Mac's sound, the pointer, keys and clipboard) instead of a VNC server's bytes. subnsub reads none of them, and the same gates and bounds apply. `out-not-ready` is the answer where out keeps no connection waiting, `no-out` where the Mac has no out (then there is no `screen` capability either); `screen-out` is the capability that says out is there. From subnsub 2026.12.20.1, a signed `screen` command whose `cmd` is `eco` opens a low-bandwidth session under the same gates and bounds: on a Mac, out keeps a connection waiting for it at `put.sock`, and the capability `screen-eco` says one is there (`out-not-ready` and `no-out` answer as above). An Android phone has no VNC server, so there subnsub serves that session itself (`screen_android_linux.go`, [`go/androidscreen`](go/androidscreen)): a small host started with `app_process` as the shell user, with no root and no installed app, mirrors the display into the phone's hardware encoder (HEVC, or H.264 where the page cannot decode HEVC) and turns the page's pointer, wheel and keys into touches and keys. There is one host a session, and it ends with its viewer.
- **A Windows computer's own picture (`screen_windows.go`, `screenhost*.go`):** from subnsub 2026.12.26.2, a Windows computer shows its screen without a VNC server. subnsub starts a second copy of itself, `subnsub screen-host <socket>`, in the signed-in user's desktop: as a child where subnsub itself runs there, and through a one-use scheduled task (registered, run and deleted at once) where subnsub runs with nobody's desktop (a task that runs whether or not the user is signed in). The two meet on a Unix socket in a folder of a random name under subnsub's own folder. The host copies the primary display (GDI), encodes it with the system's own H.264 encoder (Media Foundation; nothing is bundled), and sends it in the frames the phone's host uses, so the page shows it with the viewer it already has; pointer, keys and wheel are `SendInput`, and the clipboard goes both ways as plain text (256 KiB at most; what the computer copies goes only to a browser that may act, and what was on it before the session began stays). It needs the same signed `screen` command, console switch and allowed browser key as any screen, and ends with the session. Only where the encoder is: Windows 10 and 11 have it, Windows Server once the Media Foundation feature is installed; elsewhere, and whenever the host cannot start (nobody signed in), the page falls back on the machine's VNC server as before. It cannot show or work the sign-in screen, the lock screen or an elevation prompt; it runs without elevation, so a window run as administrator takes no input from it and, while in front, keeps it from the others; primary display only; no sound.
- **A Linux computer's own picture (`screen_linux.go`, `screenhost_linux.go`, `screenhost_x11_linux.go`, `screenhost_clip_linux.go`):** from subnsub 2026.12.26.3, a Linux computer with an X desktop shows its screen without a VNC server, where an `ffmpeg` that encodes H.264 (`libx264`, else `libopenh264`) is installed. Nothing is bundled or installed for it. subnsub starts `subnsub screen-host <socket>` as its own user and meets it on a Unix socket in a folder of a random name under its own folder. The host speaks the X protocol itself (subnsub links no library of the system's): it copies the root window, through shared memory where the server has MIT-SHM, hands the whole display to `ffmpeg`, which scales and encodes it, and reads the pictures back as an FLV stream; pointer, wheel and keys are XTEST, a text no key stands for is typed through key codes that mean nothing, and the clipboard goes both ways as plain text (256 KiB at most) by owning and asking for `CLIPBOARD`. The display is `MON_SCREEN_DISPLAY` if set, else `DISPLAY`, else each socket in `/tmp/.X11-unix`; the authority cookie is read from `XAUTHORITY`, `~/.Xauthority` and the session's usual files, and is sent only to a server run by this user or by root (the socket's peer credentials). A Wayland desktop is not served (its X server shows only the programs that still speak X): there, with no `ffmpeg`, as another user than the desktop's, or when the host does not start, the page falls back on the machine's VNC server as before. `ffmpeg` takes neither a new bitrate nor the wish for a whole picture while it runs, so it is started anew for either. No sound; with several monitors the picture is the whole X screen.
- **End-to-end encrypted relay console (`econ.go`):** For machines that can only make outbound HTTPS requests and cannot establish a direct tunnel, the browser can seal a command to the machine's X25519 public key (`econ-key`) using `X25519 + HKDF-SHA256 + AES-256-GCM` (with the command ID bound as AAD). The relay transports only ciphertext and cannot decrypt either the command or its sealed output. Requires both `console on` and a pinned signing key.

On Linux, when installed **without** `--console`, the systemd user unit runs under `ProtectSystem=strict` and `ProtectHome=read-only` (with write access limited to `~/.config/subnsub-helper`).

### Command signing (`trust`)

Enabling the console controls *whether* the machine accepts commands; `trusted-keys` controls *who* is authorized to issue them (`go/signing.go`):

```sh
subnsub trust                 # list pinned Ed25519 public keys
subnsub trust <KEY>           # trust an additional browser/operator key
subnsub untrust <KEY>         # revoke a key
```

The install command copied from a signed-in dashboard pins a signing key via `MON_PUBKEY`. Until subnsub 2026.12.04.2 no network command could add or remove a trusted key. From that version one kind can, on the word of a passkey pinned at the machine: see the next section.

Once at least one key is pinned (`sealed` trust state):
- Every command must carry a valid Ed25519 signature over the canonical signing payload (`mon-cmd-v1` / `mon-cmd-v2`), generated in your browser by a private key that never leaves the browser.
- Signatures expire 5 minutes from `issued_at`, and command IDs are deduplicated within the freshness window to prevent replay.
- Shell commands, sealed console commands, tunnel commands, terminals, screens, renames, custom tile actions, and portable copy enrollments all require a pinned key.

### A browser the account's passkey vouches for (`passkey`)

From subnsub 2026.12.04.2 (`go/passkey.go`). Each browser makes a signing key of its own, which never leaves it. Beside its trusted keys the machine pins the **public** key of the account's passkey (`trusted-passkeys`). A browser the machine has never seen presents an enrollment: a WebAuthn assertion made by that passkey, with the person present and verified, whose challenge is the SHA-256 of the browser's public key, the time and a label under the version line `mon-enroll-v1`. An enrollment that verifies puts the browser's key in `trusted-keys`, and from then on it is a pinned key like any other. The relay and the account's server hold the passkey's public half and nothing that signs.

```sh
subnsub passkey                 # list pinned passkeys, and how many keys each vouched for
subnsub passkey add <LINE>      # pin one: es256:<base64> or rs256:<base64>, the public key
subnsub passkey remove <FP>     # remove one, and every key it vouched for
```

The install command pins the account's passkeys via `MON_PASSKEY`. The first passkey is pinned at the machine, by the installer or by `passkey add`, never by a command from the relay's mailbox.

What subnsub checks before it takes an enrollment (the `enroll` command):
- The signature, under a passkey pinned on this machine (ES256 or RS256).
- The origin: `https://approve.subnsub.com`, a host that serves the one button that asks for this and no sign-in. Signing in asks the same passkey to sign bytes the server chose, so an assertion made on the sign-in pages or on the dashboard itself is refused, whatever it is over. The button is shown in a frame; where the browser names the page on top, it must be `https://dashboard.subnsub.com`.
- The relying party (`subnsub.com`), user presence and user verification.
- The command that carries it is signed by the key being enrolled, fresh and unused like any command, so only the browser holding that key can present its own enrollment.

An enrollment does not expire. `untrust` ends a browser's key and records the removal (`trusted-keys.revoked`), so the same enrollment cannot bring the key back; `trust <KEY>` at the machine can. Removing a passkey removes every key it vouched for and records that too; `passkey add` at the machine brings it back.

From the network, only a key that a pinned passkey vouched for may remove a key (the `untrust` command) or add or remove a passkey (the `passkey` command). A key pinned by the install command or by `trust` runs commands as before and can send neither command. With the console on, a pinned key can run any shell line as subnsub's account, this binary's own commands among them. `passkey offer <LINE>...` is the form meant for the console: it pins each passkey given unless that passkey was removed at this machine, and exits 3 when that leaves nothing to pin. From subnsub 2026.12.04.3, `trust <KEY>` run from the console does not bring back a key that was removed at this machine (it exits 3); typed at the machine, it does.

From subnsub 2026.12.04.3, the `untrust` command takes the word `keep`. The key is removed and recorded as any other: it signs nothing afterward, and the terminal tokens it was given are revoked. The terminal sessions it opened keep running (`trusted-keys.kept`), and a key that is still pinned can attach to them. A removal without `keep`, from the network or with `untrust` at the machine, ends those sessions as before. A removal with `keep` is refused (`has-copies`) while a portable copy signed by that key is still valid on this machine.

A machine pins at most 16 passkeys and 64 keys. Its snapshot and its beacon name them by fingerprint (`pk`, `tk`: the first 8 bytes of a SHA-256, in hex), and the hello reports `enroll`.

### Portable terminal access (`clone`)

You can delegate temporary CLI access to a machine from the Monitor page (**Terminal → Create a copy**, valid for 1 hour, 1 day, or 7 days). On the client computer:

```sh
pbpaste | subnsub clone use          # import the delegated access credential
subnsub run <machine> -- <command>   # execute a command over tailcat and return exit status
subnsub shell <machine>              # open an interactive PTY session over tailcat
subnsub clone                        # inspect covered machines and expiration time
subnsub clone forget                 # delete local credential
```

A portable copy consists of a fresh Ed25519 signing keypair, a tailcat node key, and an authorization certificate (`mon-clone-v1`) signed by your dashboard's pinned key. Target machines verify the certificate signature, machine scope, and expiration against their own clock before admitting any command, and can revoke an active copy at any time via `subnsub clones revoke <id>`.

## Updates

When remote updates are enabled (`--remote-update`, `--console`, or `subnsub update on`), the dashboard can instruct subnsub to update itself, or subnsub can check hourly when `autoupdate on` is also set:

```sh
sh install.sh <TOKEN> --remote-update
subnsub update on|off
subnsub autoupdate on|off
```

**Update security invariants (`go/update.go`):**
- **The dashboard chooses *when*; the release bucket chooses *what*.** The update command envelope contains no version string, URL, or checksum field.
- subnsub reads `VERSION` from this repository's latest release, then that release's `SHA256SUMS` and binary, following redirects only to GitHub's download hosts. Only when GitHub cannot be reached (no connection, a 5xx or a 429) does it ask the compiled-in site (`https://tools.subnsub.com/monitor`): at once for an update somebody asked for, and for the hourly check only after GitHub has been out of reach for six hours. An answer from GitHub (a missing release, an older version, a checksum that does not match) never sends it to the site. The manifest and the binary always come from the same place. `MON_UPDATE_BASE` (local only) points it at one other base instead. It validates the `YYYY.MM.DD.N` version format and refuses downgrades.
- After verifying the downloaded binary's SHA-256 against `SHA256SUMS`, subnsub runs `<new-binary> version` and verifies that the binary reports the exact expected version before atomically replacing itself (keeping `<binary>.prev` as a backup).
- On Linux hosts with multiple named network namespaces (such as VPN exits on a router), `subnsub roads` benchmarks reachability across namespaces and downloads updates over the fastest route.
- **Through another of your computers (`mesh_release.go`):** from subnsub 2026.12.20.2, when this machine's own route to the release hosts is out or slower than 300 kB/s, subnsub asks up to three of the owner's other computers (the ones whose line scores best, see SUB&SUB network) to fetch the same quarter-megabyte sample, and then tries every route, its own and theirs, in the order of the measured speed. With a good route of its own, the other computers are only tried after it. The computer in between opens a TCP connection to `github.com`, GitHub's two download hosts or `tools.subnsub.com`, port 443, and passes bytes; these names are compiled in and it connects to nothing else. The TLS session is between the updating machine and the release host, so the invariants above hold unchanged. Only computers that measure (`measure`) do this, for one another; `MON_ROADS=off` turns it off. From subnsub 2026.12.20.3 that computer is reached by the route a stream to it takes (SUB&SUB network), so through one or two more where that scores better.

## Coding-agent sessions

When `--console` is enabled, the dashboard can search and read local transcripts from **Claude Code, Codex, Cursor, Grok, and Amp** on demand (`go/sessions.go`, `go/sessionsread.go`). Transcripts are scanned directly in place — no background indexer daemon is started, no database is built, and only matching redacted snippets or requested message pages leave the machine:

```sh
subnsub sessions search <query>
subnsub sessions recent
subnsub sessions open --id <session-id>
```

**Optional cloud archive (`sessions sync`):** To search sessions while a machine is offline, enable session syncing locally (`--sessions-sync` or `subnsub sessions sync on`). subnsub incrementally parses local transcripts, redacts common secret patterns (API keys, bearer tokens, JWTs, PEM private keys, and `KEY=VALUE` secret assignments), truncates messages to 4,000 characters, and uploads them to your account's archive. Run `subnsub sessions sync --dry-run` to preview what would be synced without network traffic.

## Service checks

Configure local HTTP, TCP, and DNS uptime probes in `~/.config/subnsub-helper/probes.json` (mode `0600`). subnsub reloads the file automatically whenever it changes:

```json
{
  "name": "Home services",
  "probes": [
    {"name": "Blog", "type": "http", "url": "https://blog.example.com"},
    {"name": "API", "type": "http", "url": "https://api.example.com/health",
     "expect": [200, 204], "keyword": "\"ok\"", "interval": 30, "retries": 2},
    {"name": "Postgres", "type": "tcp", "host": "10.0.0.5", "port": 5432},
    {"name": "Zone", "type": "dns", "host": "example.com", "tags": {"env": "prod"}}
  ]
}
```

| Field | Description |
|---|---|
| `type` | `http`, `tcp`, or `dns` |
| `url` | For `http`: `http://` or `https://` target URL (must not contain embedded credentials) |
| `host`, `port` | For `tcp`: target host and port; for `dns`: hostname to resolve |
| `name` | Display label shown on the dashboard (defaults to `id`) |
| `id` | Optional `[A-Za-z0-9_-]{1,48}`; defaults to an HMAC of the target using `~/.config/subnsub-helper/probes.key` |
| `interval` | Seconds between checks (`15`–`3600`, default `60`) |
| `timeout` | Seconds per check (`1`–`60`, default `10`) |
| `retries` | Consecutive failures tolerated before reporting `down` (reported as `pending` meanwhile; default `0`) |
| `maintenance` | When `true`, pauses probing and reports state as `maintenance` |
| `expect` | For `http`: list of acceptable HTTP status codes (default `200`–`299`) |
| `keyword` | For `http`: substring that must appear in the first 1 MiB of the response body |
| `method` | For `http`: `GET` (default) or `HEAD` |
| `insecure` | For `http`: skip TLS chain verification and check certificate expiration dates only |
| `tags` | Key-value labels shown on the card (keys resembling targets or secrets are stripped) |

Up to 64 probes per machine. Target URLs, IP addresses, hostnames, ports, and failure messages never leave the machine — only the probe label, type, state, latency, 24h/30d/365d uptime percentages (tracked in `probes-state.json`), and TLS certificate expiry days are published. Test your configuration anytime with `subnsub probes` (or `subnsub probes --json`).

## Custom metrics (`metrics.d`)

Publish custom gauges, counters, status indicators, text badges, or custom quota cards onto a machine's card using either the CLI or JSON files in `~/.config/subnsub-helper/metrics.d/`:

```sh
subnsub metric set gpu_temp 71 --name GPU --type gauge --unit celsius --warn 80 --bad 90 --icon gpu --history
subnsub metric set ups 96 --type gauge --unit percent --invert --warn 40 --bad 15 --icon battery
subnsub metric set backup ok --label "02:14 · 38 GB" --icon shield
subnsub metric set solar 12.4 --suffix kWh --icon sun --history
subnsub metric set build v2026.09.17.2 --type text --icon tag --tint muted
subnsub metric ls
subnsub metric rm build
```

You can also place `<source>.json` files directly in `~/.config/subnsub-helper/metrics.d/`:

```json
{
  "name": "Home lab",
  "tiles": [
    {"id": "gpu_temp", "name": "GPU", "type": "gauge", "value": 71,
     "unit": "celsius", "max": 100, "warn": 80, "bad": 90, "icon": "gpu",
     "history": true, "ttl": 120},
    {"id": "ups", "name": "UPS", "type": "gauge", "value": 96, "unit": "percent",
     "invert": true, "warn": 40, "bad": 15, "icon": "battery", "group": "Power"},
    {"id": "backup", "name": "Nightly backup", "type": "status",
     "value": "ok", "label": "02:14 · 38 GB", "icon": "shield"},
    {"id": "fan", "name": "Fan", "type": "number", "unit": "rpm", "icon": "fan",
     "exec": "sensors | awk '/fan1/{print $2}'", "interval": 30}
  ]
}
```

| Field | Description |
|---|---|
| `id` | `[A-Za-z0-9_-]{1,48}`; derived from `name` if omitted |
| `name` | Display label shown on the card |
| `group` | Optional section header on the card |
| `type` | `gauge`, `number`, `status`, `text`, or `quota` |
| `value` | Numeric value for `gauge`/`number`, state word (`ok`, `warn`, `bad`, `pending`, `unknown`) for `status`, or string for `text` |
| `label` | Secondary text displayed beside a `status` state |
| `min`, `max` | Gauge range (default `0`–`100`) |
| `unit` | Built-in unit formatter: `percent`, `bytes`, `bytes_s`, `bits_s`, `ms`, `s`, `celsius`, `count`, `usd`, `credits`, `watts`, `rpm`, `hz` |
| `suffix` | Custom unit suffix up to 8 characters (e.g., `kWh`, `ppm`); mutually exclusive with `unit` |
| `warn`, `bad` | Alert thresholds (gauges default to 75% / 90% unless `"alerts": false`) |
| `invert` | Set `true` when lower values are worse (e.g., battery charge or cache hit rate) |
| `icon` | Built-in icon name (below) or `emoji:<char>` |
| `tint` | Color for `number`/`text` tiles: `accent`, `ok`, `warn`, `bad`, `muted`, `blue`, `violet`, `pink`, `orange`, `teal`, `green`, `red` |
| `at`, `ttl` | Measurement Unix timestamp and staleness TTL in seconds |
| `history` | Set `true` to record a 48-hour sparkline trend (up to 8 history tiles per machine) |
| `fold` | Aggregation for 5-minute history buckets: `max` (default) or `min` |
| `tags` | Up to 4 short labels shown in the tile footer |
| `exec` | Shell command string or argv array executed periodically to produce the tile |
| `interval`, `timeout` | Execution interval (`5`–`3600`s, default `60`s) and timeout (`1`–`60`s, default `10`s) for `exec` |

A machine takes as many tiles, in as many files, as you write; versions up to 2026.11.29.2 stop at 32 tiles in 8 files. A file is at most 256 KB, and one reading is at most 240 KB on its way to the relay and 480 KB over the direct tunnel: when the tiles do not fit beside the rest of the reading, subnsub leaves the last of them out and says how many in its log. Run `subnsub metrics` (or `subnsub metrics --json`) to validate all files and execute each command once.

From subnsub 2026.12.01.1, a tile at its bad level (a `status` saying `bad`, a gauge or a number past `bad`) can reach a phone or a desktop with the page closed, through the dashboard's Notifications. For this, subnsub tells the relay, with every push, the name of each tile whose value is bad and its few words (a status's label, the number with its unit), also from a machine on the direct tunnel, which otherwise sends the relay none of its tiles.

### Command-backed tiles (`exec`)

An `exec` command runs under subnsub's user account from `$HOME` and can print:
1. **A plain value** on its first line (`42`, `71.5%`, `ok`, `DOWN since 02:14`).
2. **A JSON object** overriding fields of the tile (`{"value": 71, "label": "…"}`).
3. **A JSON array of tile objects**, allowing a single command (such as `nvidia-smi` or `zpool list`) to emit multiple tiles dynamically while inheriting default properties (`group`, `unit`, `icon`, thresholds) from the parent entry.

### Tile actions

Tiles in `metrics.d/` can declare interactive `actions` that run predefined local commands when clicked on the dashboard (`go/tileaction.go`):

```json
{"id": "weights", "exec": ["/home/me/weights.sh", "show"], "interval": 15, "group": "Weights",
 "actions": [
   {"id": "set", "label": "Set", "exec": ["/home/me/weights.sh", "set"],
    "input": {"min": 0, "max": 20, "step": 1}},
   {"id": "reset", "label": "Reset", "exec": ["/home/me/weights.sh", "reset"], "confirm": true}
 ]}
```

The dashboard never sends a command string — only the action `id` and, if `input` is declared, a validated numeric value on the `[min, max, step]` grid. subnsub passes `SUBNSUB_TILE`, `SUBNSUB_ACTION`, `SUBNSUB_VALUE`, and `SUBNSUB_SOURCE` via environment variables, requires an Ed25519 signature from a pinned key in `trusted-keys`, logs every invocation, and immediately refreshes the tile after execution.

### Built-in icons

`gpu` `thermometer` `fan` `battery` `plug` `bolt` `database` `container` `cloud` `clock` `calendar` `timer` `dollar` `users` `mail` `shield` `lock` `camera` `home` `bulb` `sun` `moon` `leaf` `wind` `snow` `gear` `chart` `check` `warning` `bell` `file` `printer` `globe` `heart` `star` `download` `upload` `percent` `hash` `terminal` `code` `git` `rocket` `car` `video` `phone` `radio` `pin` `coffee` `game` `music` `cpu` `memory` `disk` `server` `storage` `network` `wifi` `swap` `gauge` `pulse` `drop` `key` `tag` `list` `flag` `city` `office` `palette` (or `emoji:<char>`).

### Pushing metrics over `metrics.sock`

High-frequency daemons can stream updates over the Unix domain socket `~/.config/subnsub-helper/metrics.sock` without writing to disk:

```sh
subnsub metric push '{"id":"bench","name":"Bench","type":"gauge","value":41.5,"unit":"celsius"}'
subnsub metric push '{"id":"bench","value":42.1}'
subnsub metric push '{"id":"bench","remove":true}'
```

Orchestration tools can also declare known downtime or rebuild windows over the socket (or by writing `~/.config/subnsub-helper/declared-outage` before boot):

```sh
subnsub metric push '{"declare":{"kind":"wipe","at":1790371049,"end":1790371965,"by":"restore-service"}}'
```

### Custom quota cards

For platforms whose billing or usage requires your own API key or script (e.g., Cloudflare Workers, OpenCode, or internal gateways), set `"type": "quota"` to render the tile on the main Agent Quota board:

```json
{"tiles": [
  {"id": "opencode", "name": "OpenCode", "type": "quota",
   "exec": "sh ~/.config/subnsub-helper/opencode-quota.sh", "interval": 300, "timeout": 20}
]}
```

The command prints a JSON object matching the quota schema:

```json
{"plan": "Zen Pro",
 "windows": [
   {"key": "monthly", "label": "30d", "used": 7.5, "total": 20, "unit": "usd",
    "minutes": 43200, "resets_at": "2026-11-01T00:00:00Z"},
   {"key": "weekly", "used_percent": 62}
 ],
 "balance": "12.50"}
```

### Example definitions

See [`metrics.d.examples/`](metrics.d.examples/) for ready-to-copy configurations covering NVIDIA GPUs (`nvidia-smi`), `lm-sensors`, NUT UPS (`upsc`), Docker containers, failed `systemd` units, SMART disk health (`smartctl`), ZFS pools (`zpool`), Pi-hole v6, network latency, a custom quota template (`quota-demo.json`), and Cloudflare Workers Paid billing (`cloudflare.json` + `cloudflare-bill.sh`).

## CLI Proxy API

If the host runs [CLI Proxy API](https://github.com/router-for-me/CLIProxyAPI), subnsub can query quotas for every credential managed by the proxy (Claude, Codex, Antigravity, Kimi, and Grok — one tile per account) through the proxy's management API without the credentials ever entering the subnsub process:

**Off unless you turn it on.** subnsub does not look for CLI Proxy API and
never contacts it by itself, whether or not the proxy is installed or running on
the machine. It reads through the proxy only after you give it the proxy's
management key (`MON_CPA_KEY`) at install. With neither variable set, the
proxy's port is never opened and every vendor is read by subnsub's own
collectors. To turn it off again, run `install.sh` once more with
`MON_CPA_KEY=` and `MON_CPA_URL=` set to empty: the saved values are dropped.
Reading quota is the only thing subnsub uses the proxy for.

```sh
export MON_CPA_URL='http://127.0.0.1:8317'   # default loopback address
export MON_CPA_KEY='<MANAGEMENT_KEY>'         # remote-management.secret-key

curl -fsSL https://tools.subnsub.com/monitor/install.sh | sh -s -- '<MONITOR_TOKEN>'
```

- When CLI Proxy API holds a credential for a vendor, that vendor is read through the proxy. subnsub's own reading of the vendor is dropped when it is of an account the proxy holds too, and shown beside the proxy's when it is of another account (2026.12.17.10 and later); vendors not present in the proxy continue using their native collectors.
- `MON_CPA_URL` permits plain HTTP only on loopback (`127.0.0.1` / `::1` / `localhost`); remote addresses require HTTPS.
- Vendor request templates and response paths are defined in [`go/adapters.json`](go/adapters.json). The running daemon periodically checks for newer Ed25519-signed adapter tables (`adapters.json` + `adapters.sig`, verified against `adapterFeedPubKey` in [`go/adapterfeed.go`](go/adapterfeed.go)) so vendor response format changes can be adapted without rebuilding the binary. Set `MON_ADAPTERS=off` to disable hot-updates and use only the embedded table. Since 2026.12.17.7 a table row may also run a vendor CLI subnsub already runs (`amp`, `agy`; [`go/tabled.go`](go/tabled.go)): the arguments are limited to flags, slash commands and single plain words, never a program of the table's choosing, a prompt or a path, and a table naming anything else is refused whole. Copilot, Kilo, Amp and Antigravity have rows; each is asked when its built-in collector ran and could not read what came back.

## CLI reference

```
subnsub                        Print one JSON snapshot to stdout and exit
subnsub watch [SEC]            Continuously print snapshots every SEC seconds
subnsub serve [PORT]           Serve /quota and /events on 127.0.0.1
subnsub connect URL [TOKEN]    Dial out and push snapshots to the relay (daemon mode)
subnsub unregister URL         Notify the relay that this machine is being removed
subnsub rejoin                 Say with the next report that subnsub was installed again (the installer runs this)
subnsub install-code CODE      Fetch and open the install line a short code stands for (the installer runs this)
subnsub name [LABEL]           Show or set this machine's display name
subnsub console [on|off]       Show or set whether the dashboard may run commands here
subnsub update [on|off]        Show or set whether the dashboard may update this binary
subnsub autoupdate [on|off]    Show or set hourly automatic binary updates
subnsub store [on|off]         Show or set whether this machine's readings are kept on the relay
subnsub diagnostics            Report whether read-only process diagnostics are available
subnsub autostart              OpenWrt: install or report the /etc/init.d procd boot service
subnsub spaces [RELAY]         Probe public exit IPs across named Linux network namespaces
subnsub netns                  Report network namespace count and current namespace
subnsub roads                  Benchmark reachability to the release host across exits
subnsub probes [--json]        Run all service checks in probes.json once and print results
subnsub metrics [--json]       Run all custom metrics in metrics.d/ once and print tiles
subnsub metric set ID VALUE    Create or update a custom tile (also: metric rm / ls / push)
subnsub temps                  Print hardware temperature sensors as JSON
subnsub sessions search TEXT   Search local coding-agent session transcripts
subnsub sessions recent        List recent coding-agent sessions on this machine
subnsub sessions open --id ID  Print messages from a session transcript (paginated)
subnsub sessions sync [on|off] Show or set transcript archiving (--dry-run to preview)
subnsub approvals list         List the permission questions open from agents the Dashboard started
subnsub trust [KEY]            List or add a trusted Ed25519 command-signing public key
subnsub untrust KEY            Remove a trusted command-signing public key
subnsub passkey [add LINE]     List or pin a passkey public key that may vouch for a browser's key
subnsub passkey remove FP      Remove a pinned passkey and every key it vouched for
subnsub direct [on|off]        Show or set direct browser tunnel mode
subnsub allow [KEY]            List or add a browser tailcat node key for direct mode
subnsub disallow KEY           Revoke a browser tailcat node key
subnsub address                Print this machine's direct tunnel address and node key
subnsub music [on|off]         List what is shared with direct-mode browsers, or switch it on or off
subnsub music add FOLDER       Share a local folder (at the machine, or from a page when the console is on)
subnsub music add-webdav URL   Share a WebDAV folder (--user NAME; password from MON_WEBDAV_PASSWORD)
subnsub music remove ID        Stop sharing a folder, named by its ID, its path or its URL
subnsub music rescan           Have the running subnsub walk every shared folder again
subnsub clone [use|forget]     Show, import, or delete a delegated terminal access copy
subnsub run MACHINE -- CMD     Run a single command on a remote machine via a delegated copy
subnsub shell MACHINE          Open an interactive terminal on a remote machine
subnsub clones [revoke ID]     List or revoke delegated copies admitted by this machine
subnsub peers                  List your other computers this machine reaches, and what each may ask here
subnsub nc MACHINE SERVICE     Join standard input and output to a port on another of your computers
subnsub mcp MACHINE            An MCP server for a coding agent: read and search files on another of your computers
subnsub carry [on|off]         Show or set whether this machine carries connections between your other computers
subnsub udp [on|off|auto]      Show or set whether subnsub's connections use UDP; off sends everything through the relay, over TCP; auto takes the relay while UDP is seen to be slow
subnsub measure [on|off|auto]  Show or set whether this machine measures the line to your other computers
subnsub links                  The score of the line to each of your other computers
subnsub firewall               Print what the Security tab reads of this machine's firewall and listening ports, as JSON
subnsub firewall-read [on|off] Linux, with sudo: let this account's subnsub read the firewall's rules, or stop it
subnsub version                Print build version and exit
subnsub selftest               Inspect collector paths and local permissions
```

## Environment variables

Every persistent toggle is stored as a file in `~/.config/subnsub-helper/`; environment variables override file settings for a single process run:

| Variable | Description |
|---|---|
| `SUBNSUB_MONITOR_TOKEN` | Relay authentication token (overrides `~/.config/subnsub-helper/token`) |
| `SUBNSUB_MONITOR_SITE` | Custom HTTPS origin for automatic token renewal |
| `MON_NAME` | Machine display label (if `~/.config/subnsub-helper/name` is not set) |
| `MON_AGENT_ID` | Pin a specific `agent_id` instead of `~/.config/subnsub-helper/agent-id` |
| `MON_SECOND` | `1`: this subnsub shares its computer's identifier with another on purpose, as `--second` says at install (containers started from one image) |
| `MON_CONSOLE` | `1` or `0`: override the `console` switch for this run |
| `MON_UPDATE`, `MON_AUTOUPDATE` | `1` or `0`: override the `update` and `autoupdate` switches |
| `MON_UPDATE_BASE` | Override the HTTPS release base URL used by self-update |
| `MON_ADAPTERS` | Set `off` to disable signed `adapters.json` hot-updates |
| `MON_SYNC` | `1` or `0`: override the `sessions-sync` switch |
| `MON_DIRECT` | `1` or `0`: override the `direct` tunnel switch |
| `MON_SCREEN` | Set `off` to keep the machine's screen closed while the console is on |
| `MON_SCREEN_PORT` | The local VNC server's port, on `127.0.0.1` (default `5900`) |
| `MON_DERPMAP` | Custom HTTPS URL for the tailcat DERP map |
| `MON_TRANSPORT` | `relay` or `tailcat`: force a single transport mode |
| `MON_MUSIC` | Set `off` to share no music for this run, whatever `music.json` says |
| `MON_WEBDAV_PASSWORD` | The password `music add-webdav` stores for the folder (asked for when unset) |
| `MON_MESH` | Set `off` to close the SUB&SUB network on this machine: no entries count, no port is given and nothing is carried |
| `MON_UDP` | Set `off` for subnsub's connections to use no UDP: everything they send goes through the DERP relay, over TCP (as `subnsub udp off` does) |
| `MON_BEACON` | Set `off` to keep sending full snapshots to the relay while a direct tunnel is active |
| `MON_STORE` | `on` or `off`: whether readings are kept on the relay, for this run, whatever `relay-store` says |
| `MON_IPV4` | `off`, or a custom `cdn-cgi/trace`-compatible HTTPS URL for public IPv4 lookup |
| `MON_MYIP` | `off`, or a custom HTTPS origin for on-demand exit IP checks |
| `MON_NETNS` | `off`, or comma-separated namespace names (`a,b`) to probe on Linux |
| `MON_ROADS` | Set `off` to skip multi-exit speed probing before binary updates |
| `MON_CLIS` | Set `off` to disable reporting installed coding-agent CLI versions |
| `MON_TOKENS` | Set `off` to disable reporting coding-agent token counts |
| `MON_CPA_URL`, `MON_CPA_KEY` | CLI Proxy API management base URL and secret key |
| `MON_COPILOT_TOKEN`, `MON_GROK_TOKEN`, `MON_KILO_TOKEN`, `MON_KIMI_TOKEN` | Provide a vendor token via environment instead of reading the CLI's file |
| `MON_AMP_BIN`, `MON_AGY_BIN`, `MON_CODEX_BIN` | Explicit absolute path to the respective vendor CLI binary |
| `MON_AUTOSTART` | Set `off` on OpenWrt to prevent creating `/etc/init.d/subnsub-helper` |
| `MON_DNS` | Android: comma-separated DNS resolver IPs when the system resolver is restricted |
| `MON_PUBKEY`, `MON_PASSKEY`, `MON_JOIN`, `MON_RELAY`, `MON_BASE`, `MON_BINDIR` | Used by `install.sh` during installation |

## Configuration & state files

All state lives in `~/.config/subnsub-helper/` (mode `0700`; `%USERPROFILE%\.config\subnsub-helper` on Windows):

| File | Purpose |
|---|---|
| `token`, `token.current`, `service.env` | Installed relay token, renewed token, and service environment configuration |
| `agent-id`, `name`, `host-id` | Random machine ID, display label, and local OS installation UUID (never transmitted) |
| `console`, `update`, `autoupdate`, `direct`, `sessions-sync`, `derpmap` | Feature switches (file presence enables the feature) |
| `direct-off` | The direct connection was turned off on this machine: a dashboard cannot turn it on again |
| `relay-store` | `on` or `off`: whether this machine's readings are kept on the relay (no file: an install from before the switch, on) |
| `seal-data`, `seal-hint` | The data key pushes are sealed with and the browsers it is wrapped for; whether the relay last asked for sealed pushes |
| `trusted-keys`, `econ-key` | Pinned Ed25519 command-signing public keys and the machine's X25519 sealing key |
| `trusted-passkeys`, `trusted-keys.revoked` | Pinned passkey public keys that may vouch for a browser's key, and the keys and passkeys that were removed |
| `trusted-keys.kept` | Removed keys whose terminal sessions were left running (at most 16) |
| `access-asked` | macOS: the Full Disk Access offer has been answered on this Mac |
| `allowed-clients`, `tailcat.key`, `tailcat.psk`, `address` | Authorized browser node keys and WireGuard/tailcat tunnel credentials |
| `pairing` | A pairing token from the self-hosted page's line and the browser key it is for, until that browser has the address (at most a week) |
| `music.json`, `music-index.json` | The shared music folders once chosen (with `off` for `music off` at the machine), with a WebDAV folder's account and password (mode `0600`), and the index of their tracks |
| `clone-access`, `clones`, `clones.revoked` | Client-side delegated access credential and host-side admitted/revoked copy records |
| `probes.json`, `probes.key`, `probes-state.json` | Service probe definitions, target HMAC key, and rolling uptime buckets |
| `metrics.d/`, `metrics.sock` | Custom metric definitions and the local Unix domain push socket |
| `firewall/ask`, `firewall-check.json` | The file whose change asks `firewall-read`'s job to read the rules again (Linux), and the last check from the internet, without the address |
| `cloud-keys.json` | On the main computer: the cloud cards’ provider keys and their names (mode `0600`) |
| `cloud-free.json` | On the main computer: how many of each cloud provider's free metric requests were used, by month (mode `0600`) |
| `serve.json` | The folders this computer serves on the tailnet: tailnet port, folder and local port |
| `put-peers`, `put-seed`, `put.sock` | The owner's other Macs for out, the seed of the keys this Mac dials them from, and out's local socket (macOS) |
| `mesh-peers`, `mesh-seed`, `mesh-carry`, `mesh.sock` | The owner's other computers this machine reaches and what each may ask here, the seed of the keys it dials them from and of its identity, the `carry` switch, and the local socket `nc` uses |
| `mesh-measure`, `mesh-quality` | The `measure` switch (no file means `auto`), and what this machine measured of the line to each other computer: the last hour and eight days |
| `udp-off` | The `udp` switch: with this file subnsub's connections use no UDP (no file means on) |
| `udp-auto` | The `udp` switch set to automatic, and what subnsub learned: the road in use, until when, and the rates it saw (`udp-off` beside it wins) |
| `mesh-net`, `net-join`, `join-seed` | The owner's signed network as this machine holds it, this machine's join, and the joining key from an install line until subnsub has used it |
| `delegated-keys`, `primary-join` | A main computer's signing key and the tunnel key it dials this machine from (coordination commands only), and a join still to be made |
| `primary-sign`, `primary-seed`, `primary-roster`, `primary-tickets`, `primary-drops`, `primary-names`, `primary-copies` | On a main computer only: its signing key, the seed of its dial keys, the roster, unspent tickets (public keys only), removals not yet acknowledged, the tailnet node each computer named, and the portable copies it is carrying word of (certificates, which hold no private key, and which machines have been told) |
| `history-archive/` | On the main computer: out's History, each record (`items/`, mode `0600`), its recordings and files (`parts/`, mode `0600`), and the removals and clears (`gone.jsonl`, `cleared.json`); moved to the next primary with the role, or removed with it |
| `history-backup/` | On the main computer: the daily backup of History to Telegram: what was chosen and the keys (`settings.json`, mode `0600`), what each file sent holds (`packs/`), and files being made (`work/`, emptied at each start); moved to the next main computer, or removed with the role |
| `telegram/` | On the main computer: `subnsub-telegram`, its version, `app.json` (API credentials, account list and settings), separate session directories and a backup record for each account (`sent-<account>.jsonl`); removed when Telegram backups are turned off |
| `history.jsonl`, `outages.json`, `reach.json`, `declared-outage` | Local 30-day 5-minute metric archive, outage records, and reach records |
| `adapters.json`, `adapters.sig` | Cached hot-updated adapter table and its Ed25519 signature |

## Building from source

```sh
cd go && sh build.sh          # builds dist/subnsub-helper-<goos>-<goarch>, dist/subnsub-telegram-<goos>-<goarch>, SHA256SUMS, VERSION
go test ./...
cd ../telegram && go test ./...
```

Builds are reproducible (`CGO_ENABLED=0 -trimpath -buildvcs=false`; the Info.plist that `build.sh` embeds in the macOS binaries depends on nothing but the source). Compiling the same release commit produces byte-for-byte identical binaries matching `SHA256SUMS` and the `SUM_*` constants in [`install.sh`](install.sh) and [`install.ps1`](install.ps1) — except the two macOS binaries, which a release signs after building them (see above) and which therefore match the "as built, before signing" checksums in that release's notes instead:

```sh
cd go && sh build.sh && sha256sum dist/*
```

> **Note:** Building requires Go 1.21 or newer on `PATH`; `build.sh` automatically fetches the pinned Go 1.27 toolchain via `GOTOOLCHAIN=auto`. Cross-repo lockstep tests (`coverage_test.go`, `clis_test.go`, `detail_test.go`) automatically skip when run outside the monorepo. A push that changes `go/` or `install.ps1` runs [the Windows workflow](.github/workflows/windows.yml) on x64 and ARM64: `go vet`, the tests, a smoke run of the binary, three computers reached with the system's `ssh.exe` and `scp.exe`, and the installer.

## Reference implementation

[`reference/monitor.py`](reference/monitor.py) is the original single-file, zero-dependency Python 3 implementation of the local Codex and Claude Code quota collectors. It produces the same `Snapshot` JSON schema and is preserved as an auditable reference alongside the production Go binary in `go/`.

## Attribution

The concept of surfacing local AI coding tool quotas from the files and CLIs already on your machine was inspired by **[CodexBar](https://github.com/steipete/CodexBar)** by [Peter Steinberger](https://github.com/steipete) (MIT). subnsub is an independent headless implementation and contains no CodexBar source code.

## Reporting issues

Found a bug, a broken vendor adapter, or a platform compatibility issue? Please open an issue on [subnsub-tools/subnsub-helper](https://github.com/subnsub-tools/subnsub-helper/issues).

## License

Licensed under the [Apache License 2.0](LICENSE). See [`NOTICE`](NOTICE) for third-party software attributions, including the BSD-3-Clause tailcat/Tailscale WireGuard transport packages.
