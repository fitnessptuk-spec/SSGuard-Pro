# SSGuard Pro 🔭 — a live connection monitor with intrusion detection

> **SSGuard Pro** grows out of [SSGuard](https://github.com/fitnessptuk-spec/SSGuard) towards an
> interactive application firewall: new outbound connections are held until a rule or
> you allow or block them. Work in progress – see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
> Phases 1–4 are in: the program behind every new outbound connection, rules
> (`ssguard-pro rules`), a dry-run `shadow` mode, an `enforce` mode that blocks,
> **prompts in the bar** – allow or block, this time, until restart or always – and
> **host names** learned from DNS, with a rules view in the console.

![SSGuard Pro 0.5.0: the network console, the firewall prompt, the alert list, the rules and the bar HUD](preview.png)

**`ss -tunap`, but live.** Every few seconds SSGuard Pro snapshots the TCP/UDP socket table,
detects **new connections and new listening ports**, scores the risk with rules
(Internet, suspicious ports, processes running from `/tmp`, deleted binaries) and **alerts**:
coloured terminal, desktop notifications, a JSONL log and, optionally, your own script.

![SSGuard Pro network console on Omarchy, showing a critical alert](docs/screenshots/console.png)

<p align="center"><sub>The full-screen network console (<code>Super + Ctrl + G</code> on Omarchy). The screenshots
show a staged demo: ordinary traffic and one program from <code>/tmp</code> calling port 4444.</sub></p>

<table>
  <tr>
    <td width="38%"><img src="docs/screenshots/hud.png" alt="The HUD card that opens from the shield on the bar"></td>
    <td><img src="docs/screenshots/terminal.png" alt="The live view in a terminal"></td>
  </tr>
  <tr>
    <td align="center"><sub>The HUD from the shield on the Omarchy bar</sub></td>
    <td align="center"><sub>The live view in any terminal (<code>ssguard-pro</code>)</sub></td>
  </tr>
  <tr>
    <td width="38%"><img src="docs/screenshots/alert.png" alt="A desktop notification: SSGuard Pro, possible intruder"></td>
    <td><img src="docs/screenshots/prompt.png" alt="The firewall asks whether ollama may connect"></td>
  </tr>
  <tr>
    <td align="center"><sub>The alert as a desktop notification</sub></td>
    <td align="center"><sub>The firewall asks before a program connects (<code>default_action = ask</code>)</sub></td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/screenshots/alerts.png" alt="The console's alert list with every reason"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><sub>The alert list – click the red ALERTS count</sub></td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/screenshots/rules.png" alt="The console's rules view: allow and block rules, yours can be flipped or deleted"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><sub>The firewall's rules – flip or delete your own; host names like <code>registry.ollama.ai</code></sub></td>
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
  parents, package), the other end (location, network owner, host name), why it
  scored what it did with advice on what to check, and – with the firewall on – whether
  it is allowed or blocked, with **Allow** / **Block** to change that,
- an **alert list**: click the red alert count for the last 50 alerts in full.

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

## Firewall

SSGuard Pro is growing an interactive application firewall (see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)). nftables hands it the first packet of every
new outbound TCP/UDP connection; it works out the program behind it (exe, systemd unit,
user), checks your rules and answers. With `default_action = ask` a connection no rule
covers waits while the bar asks you.

| `[firewall] mode` | what happens |
|---|---|
| `off` (default) | monitoring only |
| `shadow` | a dry run: rules are checked, **nothing is blocked**; `WOULD_ASK` / `WOULD_BLOCK` events |
| `enforce` | what a rule (or `default_action = deny`) denies is refused at once (`BLOCKED` events) |

```bash
sudo ./bin/ssguard-pro --firewall shadow                 # live view with a 🛡 firewall line
sudo ./bin/ssguard-pro --firewall enforce --mode stream  # BLOCKED / WOULD-ASK lines
```

For the service, set `mode` in the `[firewall]` section of `/etc/ssguard-pro/ssguard-pro.conf`
and restart it. A blocked program gets "connection refused" straight away (TCP reset,
ICMP for UDP), not a two-minute timeout.

### Prompts

![SSGuard Pro asks whether ollama may connect](docs/screenshots/prompt.png)

With `mode = enforce` and `default_action = ask`, a connection no rule covers is held in
the kernel and the shield on the bar opens a card: the program (path, user, service,
command line, who started it) and the destination (address, host, place, network owner).
Pick what to remember – this address and port, the port anywhere, or anywhere – and for
how long – this time only, until restart, or always (a rule in `50-local.json`) – then
**Allow** or **Block**. Other questions the new rule already answers close by themselves.

- Nobody answers within `ask_timeout` (60 s): `timeout_action` (deny). Not at the screen
  all the time? **Wait** in the card stops the countdown; the question then stays open
  for up to 10 minutes (the program may give up connecting sooner – the answer still
  becomes a rule for next time).
- No bar connected (nobody logged in, plugin not installed): `ask_fallback` (allow), so a
  boot or a headless machine is never stuck.
- The bar talks to `/run/ssguard-pro/control.sock`, which only members of the
  `ssguard-pro` group can open; every answer is logged with the uid and pid that gave it.
- A program waiting on a question sees a slow connect, not an error: TCP retries on its
  own, and the answer applies to the retries too.

### Rules

```bash
ssguard-pro rules list
sudo ssguard-pro rules add allow --exe /usr/bin/ollama --port 443 --proto tcp
sudo ssguard-pro rules add deny  --exe llama-server              # a command name is resolved
sudo ssguard-pro rules add deny  --exe /usr/bin/curl --to 203.0.113.0/24 --for 2h
sudo ssguard-pro rules add allow --exe /usr/bin/ollama --host registry.ollama.ai --port 443
sudo ssguard-pro rules add allow --unit systemd-timesyncd.service --port 123 --proto udp
sudo ssguard-pro rules delete <id>
sudo ssguard-pro rules reset                  # all your rules; a copy goes to 50-local.json.bak
sudo ssguard-pro rules restore                # brings them back
ssguard-pro rules test --exe /usr/bin/ollama --to 104.18.1.1 --port 443   # which rule decides?
```

Rules are JSON files in `/etc/ssguard-pro/rules.d/` (`rules add` writes `50-local.json`;
edit them by hand if you like). The running service reloads them within one interval.
A rule names a program (`exe` – a path, `*` allowed – or `unit` or `user`, or none for
every program), optionally a destination (`cidr`, `port`, `proto`) and optionally an end
(`until`). When several match: more conditions win, then exe over unit over user, then
the narrower network, and on a full tie deny beats allow. `00-system.json` (installed
once, never overwritten) allows DNS, NTP and DHCP, so `default_action = deny` does not
cut the network.

A rule can also name hosts: `--host registry.ollama.ai` or `--host '*.githubusercontent.com'`
(`"dest": {"host": …}`). The firewall learns names from the DNS answers this machine
receives; names it never saw (DNS over TLS/HTTPS) simply do not match, so a host rule never
lets through more than an address rule would. Prompts offer "this name" when one is known,
and the console's **Rules** tab lists every rule – yours can be flipped or deleted there.
A rule that covers every program of a user to any address is marked **BROAD** – it keeps
prompts quiet for everything that user runs; a prompt about a program the firewall could not
identify therefore offers "this address" only. When a rule blocks a program you get a desktop
note (`notify_blocked`, once per program and rule every 30 minutes).
**Delete my rules** (asks twice) clears all of yours at once and keeps a copy: **Undo** brings
them back for a minute, `sudo ssguard-pro rules restore` later. System rules are never touched.

As root, rule files (and every directory above them) must be owned by root and not
writable by others, like the config file.

### Safety

- **fail-open by default:** the queue rule has `bypass`, so if SSGuard Pro stops or
  crashes the kernel lets traffic through; a clean stop deletes the `inet ssguard_pro`
  table, and the service deletes it after a crash too.
- **`fail_closed = on`** (enforce only): no bypass, a full queue drops, errors deny, and
  after a crash the table stays – new connections fail until the service is back.
  A clean stop still opens everything. To open by hand: `sudo nft delete table inet ssguard_pro`.
- Only the first packet of a connection waits (≈ 0.1–2 ms); loopback is never queued,
  nor SSGuard Pro's own traffic when it runs as the service.

Known limits: a program that sends one UDP packet and exits at once can be gone before
the lookup – only its user is known, so only `user` rules and the default apply to it.
Rules for an interpreter (`/usr/bin/python3`, `node`) cover every script it runs.

The state file carries a `firewall` object: mode, rules, flows, how many were tied to a
program (`identified_pct`, `methods`), lookup latency, `allowed` / `denied`, `would_ask`.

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
                 firewall (nftables, shadow/enforce, prompts), control (the socket
                 the bar talks to), rules + rulescli (rule files, `ssguard-pro rules`),
                 nfqueue and netlink (the queue over netlink), sockdiag (packet →
                 socket → process)
bin/ssguard-pro      launcher (repository + system install)
config/          example configuration, rules.d/00-system.json (DNS, NTP, DHCP)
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
