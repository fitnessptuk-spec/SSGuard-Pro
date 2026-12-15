# SSGuard Pro 🔭 — a live connection monitor with intrusion detection

> **SSGuard Pro** grows out of [SSGuard](https://github.com/fitnessptuk-spec/SSGuard) towards an
> interactive application firewall: new outbound connections are held until a rule or
> you allow or block them. Work in progress – see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
> Phase 1 is in: **shadow mode** names the program behind every new outbound connection
> and logs what the firewall would ask – it never blocks anything yet.

**`ss -tunap`, but live.** Every few seconds SSGuard Pro snapshots the TCP/UDP socket table,
detects **new connections and new listening ports**, scores the risk with rules
(Internet, suspicious ports, processes running from `/tmp`, deleted binaries) and **alerts**:
coloured terminal, desktop notifications, a JSONL log and, optionally, your own script.

![SSGuard Pro network console on Omarchy](docs/screenshots/console.png)

<p align="center"><sub>The full-screen network console (<code>Super + Ctrl + G</code> on Omarchy)</sub></p>

<table>
  <tr>
    <td width="38%"><img src="docs/screenshots/hud.png" alt="The HUD card that opens from the shield on the bar"></td>
    <td><img src="docs/screenshots/terminal.png" alt="The live view in a terminal"></td>
  </tr>
  <tr>
    <td align="center"><sub>The HUD from the shield on the Omarchy bar</sub></td>
    <td align="center"><sub>The live view in any terminal (<code>ssguard-pro</code>)</sub></td>
  </tr>
</table>

```text
SSGUARD PRO ▏ Mon, 02 Nov 2026 16:03:22 ▏ sockets: 42 ▏ listeners: 14 ▏ inbound: 1 ▏ alerts this session: 2
────────────────────────────────────────────────────────────────────────────────
PRO  LOCAL                 REMOTE                DIR        PROCESS                LEVEL        REASONS
tcp  127.0.0.1:8099        127.0.0.1:43520       inbound    xmrig(12)              CRITICAL     process running from a temp…
tcp  192.168.1.20:22       45.148.10.12:4444     inbound    sshd(812)              WARNING      inbound connection from the…
tcp  192.168.100.22:52878  142.251.9.188:5228    outbound   chrome(2743)           INFO ≈
────────────────────────────────────────────────────────────────────────────────
RECENT EVENTS
 16:03:21 ALERT         CRITICAL tcp 127.0.0.1:8099 → 0.0.0.0:0 [listen] xmrig(12) — new listener…
 16:03:22 NEW-LISTEN    INFO     tcp 127.0.0.1:5432 → 0.0.0.0:0 [listen] postgres(901)
```

---

## Features

- 📡 **Live table** of all tcp/udp sockets (like `ss -tunap`, refreshed in a loop)
- 🚨 **Event detection**: new connection, closed connection, **new listening port** (a
  classic backdoor trace!), listener gone
- 🧠 **Threat score 0–10+** with concrete, human-readable reasons
- 🔔 **Alerts**: terminal bell, `notify-send`, JSONL log, external hook (stdin = JSON)
- ✅ **Whitelists**: ports, processes, CIDR networks — process red flags always get
  through (a trusted process running from `/tmp` still alerts)
- 🎓 **Learning mode** (`--learn`): SSGuard Pro records your machine's normal traffic and
  afterwards alerts mostly about **what's new** — far fewer false positives
- 🔎 **Context for every connection**, all looked up on your machine: country, city and
  network owner (offline DB-IP Lite databases), reverse DNS, port service name; the
  program's path, user, parent processes, systemd unit and the **package it came from**
  (a program that belongs to no package is a classic red flag)
- 📊 **Score breakdown**: every point has a reason, an explanation and advice on what to
  check
- 🧾 **JSON state file** (`/run/ssguard-pro/state.json`) for widgets, e.g. the Omarchy bar
- 📄 **Modes**: `live` (screen), `stream` (event lines — perfect for journald/systemd),
  `--once` (single snapshot), `--json` (machine-readable snapshot)
- 🧩 **Zero dependencies** — pure Python 3 (stdlib) + `ss` from iproute2

## On Omarchy: bar widget + network console

On [Omarchy](https://omarchy.org) this repository is also a shell plugin:

- a **shield on the bar** that turns yellow or red with the number of new alerts,
- a **HUD card** on click: a threat gauge, live stats and activity, the riskiest sockets
  and recent events with their country and network owner; click one to open it in the
  console,
- a **full-screen network console** (`Super + Ctrl + G`): every socket in a filterable
  table, views for threats / inbound / listening / outbound, the event timeline, and an
  inspector that tells the whole story of a socket or an event: the program (path,
  parents, package), the other end (location, network owner, host name) and why it
  scored what it did, with advice on what to check.

Install the plugin and the daemon:

```bash
omarchy plugin add https://github.com/fitnessptuk-spec/SSGuard-Pro.git --enable   # the widget, on the bar
cd ~/.config/omarchy/plugins/snax2.ssguard-pro && make service           # the daemon (asks for sudo)
```

Then add the hotkey to `~/.config/hypr/bindings.lua`:

```lua
o.bind("SUPER + CTRL + G", "SSGuard Pro console", { panel = "snax2.ssguard-pro" })
```

Details: [omarchy-plugin/README.md](omarchy-plugin/README.md).

## Requirements

- Linux + Python 3.10+ + `ss` (package **iproute2** — present on every distribution)
- `sudo` — to see processes and program names of **all** users
  (it works without root too, but other users' processes show as `(?)`)
- Optional: `libnotify` (`notify-send`) for desktop notifications

## Quick start (from the repository)

```bash
./bin/ssguard-pro                # live view (without root: only your processes)
sudo ./bin/ssguard-pro           # full monitoring – the recommended way to run it
```

or:

```bash
python3 -m ssguard_pro
sudo python3 -m ssguard_pro -i 1          # refresh every second
```

## Installation

```bash
make install          # system-wide: /usr/local/bin/ssguard-pro + /etc/ssguard-pro/ssguard-pro.conf
make user-install     # just for you: ~/.local/bin/ssguard-pro
make service          # as above + a systemd service (monitoring in the background)
make test             # unit tests
```

Manually: `sudo ./install.sh [--user] [--service]`, uninstall: `sudo ./install.sh --uninstall`.

Upgrades are safe to interrupt: the new package is copied beside the installed one,
compiled as a check, then swapped in with one atomic exchange (`renameat2`
`RENAME_EXCHANGE`), so a complete package is in place at every moment. The replaced
version stays in `/usr/local/lib/ssguard-pro/ssguard_pro.prev`, and if the service does not
come back up with the new code, the installer exchanges the previous version back the
same way and restarts it. Where the exchange is not available (old kernel, or a file
system without it), the installer stops and leaves the installed version untouched.

The **systemd service** writes events to the journal (`stream` mode). It runs as root,
but hardened: only the capabilities it needs (`CAP_SYS_PTRACE`,
`CAP_DAC_READ_SEARCH`, `CAP_SETUID/GID`) and a read-only file system apart from its
own directories (`/run/ssguard-pro`, `/var/lib/ssguard-pro`, `/var/log/ssguard-pro`):

```bash
journalctl -u ssguard-pro -f        # follow live
systemctl status ssguard-pro
```

## How SSGuard Pro scores threats

| Situation | Points |
|---|---|
| Public remote address (Internet) | +2 |
| Inbound connection from the Internet to a non-whitelisted port | +2 |
| Suspicious remote port (4444, 31337, 1337, 9001, 6667, …) | +3 |
| Process started from `/tmp`, `/var/tmp`, `/dev/shm` | +4 |
| Suspicious tool (nc/ncat/socat/xmrig/masscan/…) | +4 |
| Binary **deleted from disk** while running (malware!) | +5 |
| Process running **from memory** (`memfd:`, fileless malware) | +6 |
| Binary replaced by a **package upgrade** (e.g. after `pacman -Syu`) | 0 (info only) |
| New listener on `0.0.0.0`/`::` (not whitelisted, not in the baseline) | +3 |
| Socket whose process can't be determined (as root) | +2 |
| LAN traffic in `--paranoid` mode | +1 |

**Levels:** `INFO` (1–2), `WARNING` (3–5), `CRITICAL` (6+).
An **ALERT** is raised when the score ≥ `alert_threshold` (default 3). The whitelist and
the baseline clear the network part, but **never** hide process red flags.

Suspicious tools are recognised by the process name **and** by the executable — renaming
the process (`xmrig` posing as `kworker`) doesn't help. For the same reason the whitelist
entry `firefox` only matches a process whose executable is also called `firefox` (you can
also give a full path, e.g. `/usr/lib/firefox/firefox`).

## CLI options

```
-i, --interval SEC        polling interval (default 2)
-m, --mode live|stream    display mode (live; stream when there is no terminal)
    --once                single snapshot and exit
    --json                single snapshot as JSON
-t, --alert-threshold N   ALERT threshold (default 3)
    --paranoid            also alert on local-network traffic
    --whitelist-port 22,2049          local ports without alerts
    --whitelist-process firefox,sshd  trusted processes
    --whitelist-cidr 192.168.0.0/16   trusted remote networks
    --learn               learning mode: add normal traffic to the baseline
    --no-baseline         ignore the baseline
    --baseline-file FILE  baseline file
    --state-file FILE / --no-state  JSON state file for widgets
-c, --config FILE         INI file (otherwise: ./ → ~/.config/ssguard-pro/ → /etc/ssguard-pro/)
    --log-file FILE / --no-log      JSONL event log
    --no-notify / --no-color        disable notifications / colours
```

Examples:

```bash
sudo ssguard-pro -i 1 -t 2                       # sensitive: alert from 2 points
sudo ssguard-pro --whitelist-port 22,2049,5432   # my services, no alerts
ssguard-pro --once                               # a nicer ss -tunap
ssguard-pro --json | jq '.[] | select(.score>2)' # filter risky sockets in scripts
```

## Configuration (INI)

Copy `config/ssguard-pro.conf.example` to `~/.config/ssguard-pro/ssguard-pro.conf`
or `/etc/ssguard-pro/ssguard-pro.conf` and adjust the sections `[watch]`, `[whitelist]`,
`[rules]`, `[baseline]`, `[alerts]`. Everything is explained by comments in the file.

## Learning mode (baseline)

Every machine has its own "normal" traffic: the browser to 443, a messenger to 5222,
your own listening services. Instead of whitelisting all of it by hand, let SSGuard Pro learn:

```bash
sudo ssguard-pro --learn            # leave it running for a few hours – ideally a day of normal use
```

It records the pattern **process | direction | protocol | service port** (no remote
address, because CDNs keep changing it), e.g. `firefox|out|tcp|443`. Sockets with red
flags or without a known process are never recorded. Afterwards known patterns
(marked `≈`) don't raise the score, and a known listener that comes back after a service
restart isn't reported as "new". What remains are alerts about things never seen before.

Baseline: `/var/lib/ssguard-pro/baseline.json` (root) or `~/.local/state/ssguard-pro/baseline.json`.
To start over, delete the file. To ignore it once: `--no-baseline`.

## Context: location, network owner, program

Every socket and event carries context, collected on this machine (`[intel]` in the
config):

| | |
|---|---|
| Other end | scope (Internet / LAN / …), service name, reverse DNS, country / city / network owner (ASN), first seen |
| Program | path, user, parent processes, start time, systemd unit, owning package (pacman / dpkg / rpm) |
| Only for WARN and above | the command line, with secret-looking values (passwords, tokens, keys) masked |

Locations come from the free **DB-IP Lite** databases, kept on disk so your connections
are never sent to a lookup service. `make service` installs a monthly timer
(`ssguard-pro-geo-update.timer`) and starts the first download (~65 MB); by hand:
`sudo ssguard-pro --update-geo`. Without the databases everything else still works.

> IP geolocation by [DB-IP](https://db-ip.com), licensed
> [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Reverse DNS goes through your normal resolver; whoever runs the DNS for an address can
see that it was looked up. Turn it off with `reverse_dns = off`.

## State file for widgets

While running, SSGuard Pro writes `state.json` (atomically) every cycle: stats, the worst
level, up to 500 sockets (riskiest first) and the 20 most recent events. The service writes to
`/run/ssguard-pro/state.json`; a regular user writes to
`$XDG_RUNTIME_DIR/ssguard-pro/state.json`. Bar widgets read this file.

The file describes every process and connection on the machine (command lines of
flagged processes included, with secrets redacted), so it is never world-readable. The
service writes it as `0640 root:ssguard-pro`; only members of the `ssguard-pro` group can read
it. `install.sh --service` creates the group and adds the user who ran `sudo` to it
(log out and back in once). Add someone else with `sudo gpasswd -a <user> ssguard-pro`.
Without the group the file falls back to `0600`. The group is set by `state_group` in
`[watch]`; an `ssguard-pro` you run yourself writes `0600` to your own runtime folder.

> Text fields (e.g. the process name) come from the programs being watched, i.e.
> potentially from an intruder — display them as plain text, never as HTML/markup.

## Firewall – shadow mode (phase 1)

SSGuard Pro is growing an interactive application firewall (see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)). Phase 1 runs it in **shadow mode**: nftables
hands the first packet of every new outbound TCP/UDP connection to SSGuard Pro, which works
out the program behind it and **always lets it through**. The first time a program reaches
a destination you get a `WOULD_ASK` event – the prompt the firewall would show later.

```bash
sudo ./bin/ssguard-pro --firewall shadow                 # live view with a 🛡 firewall line
sudo ./bin/ssguard-pro --firewall shadow --mode stream   # WOULD-ASK lines, one per new destination
```

For the service, set `mode = shadow` in the `[firewall]` section of
`/etc/ssguard-pro/ssguard-pro.conf` and restart it. The state file then carries a
`firewall` object: new flows, how many were tied to a program (`identified_pct`), how
(`methods`), lookup latency (`lat_avg_ms`, `lat_p95_ms`) and how many prompts there would
have been (`would_ask`).

Shadow mode is built to stay out of the way:

- it is **fail-open**: the queue rule has `bypass`, so if SSGuard Pro stops or crashes the
  kernel lets traffic through; a clean stop deletes the `inet ssguard_pro` table, and the
  service deletes it after a crash too;
- only the first packet of a connection waits (≈ 0.1–2 ms while the program is looked up);
  everything after it is handled by conntrack alone;
- loopback traffic is not queued, and neither is SSGuard Pro's own traffic when it runs as
  the service.

Known limit: a program that sends one UDP packet and exits at once can be gone before the
lookup – the event then names only its user (`socket-only` / `uid-only` in `methods`).

## Log and hook

Every event goes to a JSONL log (default `~/.local/state/ssguard-pro/events.jsonl`,
as root `/var/log/ssguard-pro/events.jsonl`). The log is rotated past `log_max_mb`
(default 10 MB), keeping `log_keep` old files:

```json
{"kind":"ALERT","level":"CRITICAL","score":8,"proto":"tcp","laddr":"127.0.0.1","lport":8099,
 "raddr":"127.0.0.1","rport":43520,"direction":"in","process":"xmrig(12)",
 "reasons":["process running from a temp directory (/tmp/xmrig, pid 12)"],
 "ts_iso":"2026-11-02T16:03:22+0100"}
```

In `[alerts]` you can set `hook = /path/to/script` — on every ALERT it receives the
event JSON on stdin, e.g. to forward it to Telegram or a log server:

```bash
#!/usr/bin/env bash
read -r event
echo "$event" | jq -r '.reasons[]' | curl -s -d "text=SSGuard Pro: $event" https://your-webhook/…
```

As root (sudo or the service) SSGuard Pro reads **only** `/etc/ssguard-pro/ssguard-pro.conf`, and
that file and the hook must be owned by root and not writable by others. Otherwise
anyone who can write to the directory you ran `sudo ssguard-pro` in could plant an
`ssguard-pro.conf` with a hook that runs as root.

## FAQ

**Why sudo?** `ss -p` only shows your own user's processes. With sudo you see everyone's
— without it an intruder on another account would just show up as `(?)`.

**Notifications from the systemd service?** The service runs as root but sends each
notification as the logged-in user, to their session (DBus at `/run/user/<uid>/bus`),
so the pop-ups appear on your desktop. They're shown from `notify_threshold` points up.

**CRITICAL after a system upgrade?** Not any more: a binary replaced by the package
manager is just information ("restart the program"). The alert stays when the file is
really gone from disk or the process runs from `memfd:`.

**False positives?** Start with learning mode (`--learn`). Beyond that, raise
`alert_threshold` or add your services/processes to the whitelist
(`--whitelist-port 22` or the config file). A trusted process that suddenly runs from
`/tmp` **still** alerts — that's intended.

**How many resources does it use?** One `ss` call per interval (≈ a few ms) — under 1% CPU.

**My `ss` has no `--json` option?** No problem — SSGuard Pro parses the plain-text output
and works with every iproute2 version.

## Project layout

```
ssguard_pro/     modules: snapshot (parsing ss), classify (rules), watcher (loop,
                 state.json), intel (context), mmdb (offline IP database reader),
                 geoupdate (DB-IP download), baseline (learning mode), events,
                 alerts (notify/log/hook), ui (live/stream), cli, config;
                 firewall (nftables + shadow mode), nfqueue and netlink (the queue
                 over netlink), sockdiag (packet → socket → process)
bin/ssguard-pro      launcher (repository + system install)
config/          example configuration
packaging/       systemd units (the service, the monthly geo database update)
tests/           unit tests (Python: python3 -m unittest discover -s tests,
                 plugin logic: node --test tests/plugin); the firewall test runs
                 nftables + NFQUEUE for real in a throw-away user/network namespace
manifest.json    Omarchy plugin manifest (the repository is the plugin folder)
omarchy-plugin/  Omarchy bar widget, HUD and console (QML) reading the daemon's state.json
install.sh       installer: system / --user / --service / --uninstall
Makefile         make install | user-install | service | plugin | test | clean
```

## License

MIT — see [LICENSE](LICENSE). The DB-IP Lite databases that `--update-geo` downloads are
not part of this repository; they are © DB-IP.com, licensed CC BY 4.0.
