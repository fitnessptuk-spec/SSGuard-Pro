# SSGuard Pro – firewall architecture (draft)

SSGuard watches sockets after they exist. SSGuard Pro adds an **interactive application
firewall**: the first packet of every new outbound connection is held in the kernel until
a rule, or the user, allows or blocks it.

```
 app (ollama, llama-server, …)
   │ connect()
   ▼
 nftables  table inet ssguard_pro, hook output
   │ ct state new → queue num 4242 bypass
   ▼
 ssguard-pro daemon (root, CAP_NET_ADMIN)
   ├─ which process?   5-tuple → sock_diag → inode → /proc/<pid>
   ├─ rules            /etc/ssguard-pro/rules.d/
   ├─ no rule → prompt ──► control.sock ──► Omarchy plugin: [Allow] [Block] + scope
   └─ verdict ACCEPT / DROP back to the kernel
```

## Kernel side: nftables + NFQUEUE

The daemon creates its own table at start and deletes it at stop:

```nft
table inet ssguard_pro {
  chain output {
    type filter hook output priority filter; policy accept;
    oifname "lo" accept
    socket cgroupv2 level 2 "system.slice/ssguard-pro.service" accept  # our own lookups
    ct state established,related accept
    ct state new meta l4proto { tcp, udp } queue num 4242 bypass
  }
}
```

- **Only the first packet of a flow** is queued (`ct state new`); once accepted, conntrack
  lets the rest through without the daemon. Per-packet cost is paid once per connection.
- **Fail-open (default):** `bypass` lets packets pass when no process listens on the
  queue, so a crashed or stopped daemon never cuts the network. A `fail_closed` option
  drops `bypass` for people who prefer no network over an unwatched network.
- A daemon that is alive but stuck would hold packets: every pending verdict has a
  timeout, and systemd's watchdog (`WatchdogSec=`) restarts a daemon that stops answering.
- `inet` covers IPv4 and IPv6. Out of scope for now: forwarded traffic (containers, VMs)
  and inbound connections.

The queue is read over netlink (`NETLINK_NETFILTER`) with the standard library only,
like the existing MaxMind reader: no compiled dependencies running as root.

## Which process is it?

NFQUEUE hands us the packet (and, with `NFQA_CFG_F_UID_GID`, the socket's uid/gid), not
the process. For a new flow we:

1. look up the socket by 5-tuple with `sock_diag` (`inet_diag`) → socket inode;
2. map the inode to a pid through a cache of `/proc/<pid>/fd`, refreshed on miss;
3. reuse the existing process context: exe path, cmdline, user, systemd unit, package owner.

A process that exits before step 2 is reported as "unknown (uid N)"; rules can still
match it by user. TCP SYN retransmits of a flow already waiting for a decision are
attached to that pending decision, not prompted again.

## Rules

One JSON file per rule set in `/etc/ssguard-pro/rules.d/`, written atomically by the
daemon (and editable by hand):

```json
{"id": "r-20261215-01", "action": "allow",
 "app":  {"exe": "/usr/bin/ollama"},
 "dest": {"host": "registry.ollama.ai", "port": 443, "proto": "tcp"},
 "duration": "forever", "created": "2026-12-15T12:00:00Z", "by": "snax2"}
```

- `app`: exe path, systemd unit, or uid; `"any"` allowed.
- `dest`: IP, CIDR, host name (matched through observed DNS answers), port, protocol.
- `duration`: `once`, `until-restart` (in memory), `forever`, or an end time.
- Precedence: the most specific rule wins; on a tie, `deny` beats `allow`.
- No rule: `default_action` from the config (`allow` by default, so a headless boot is
  never blocked). `ask` holds the connection for a prompt; with no plugin connected
  `ask_fallback` (allow) decides, and an unanswered prompt gets `timeout_action` (deny).
- Prompt timeout (default 30 s): `timeout_action`, `deny` by default, never saved as a rule.

**Host names.** Packets carry IPs. To show and match `registry.ollama.ai` instead of
`104.18.x.x`, the daemon reads copies of DNS answers (`udp sport 53 log group 4243`,
NFLOG: copies, never held) and keeps an IP → name map. DNS over TLS/HTTPS hides this;
those flows fall back to the IP, ASN and country we already resolve offline.

## Control channel: daemon ↔ plugin

`/run/ssguard-pro/control.sock`, mode `0660 root:ssguard`, JSON lines.

- daemon → client: `prompt` (flow, process context, geo/ASN, suggested scopes),
  `prompt-closed` (answered elsewhere or timed out), `rule-changed`.
- client → daemon: `verdict {prompt, action, scope, duration}`, `rule-delete {id}`.
- The daemon logs the peer of every verdict (`SO_PEERCRED`: pid, uid).
- state.json stays for the bar widget; prompts go only through the socket
  (Quickshell's `Socket` type).

## Threat model – what this does and does not protect against

It **does** stop applications you run from talking to the Internet without your
consent: telemetry, model downloads, an LLM tool calling out, an unexpected updater.

It **does not** stop malware already running as your user: a process in the `ssguard`
group can send a verdict for its own connection, and anything with root can remove the
table. Raising that bar (accepting verdicts only from the shell's own process, a
confirmation the compositor draws) is an open question for a later phase.

## Service changes

- `CapabilityBoundingSet` gains `CAP_NET_ADMIN` (nftables, queue binding).
- `ExecStopPost=` deletes `table inet ssguard_pro`.
- `Type=notify` + `WatchdogSec=`.
- The installer disables the plain `ssguard.service` (done).

## Phases

0. **Fork** – SSGuard Pro as its own project, renamed throughout. ✅
1. **Shadow mode** – nftables table + NFQUEUE reader that always accepts, identifies the
   process and logs "would prompt". Measures overhead and identification accuracy safely. ✅
   `--firewall shadow` / `[firewall] mode = shadow`. Learned while building it:
   - `udp_diag` looks sockets up with source and destination swapped compared with
     `tcp_diag`; we ask both ways, then fall back to `/proc/net/udp{,6}`.
   - A one-shot UDP sender can exit before the lookup (`socket-only` / `uid-only`):
     the decision for such flows will have to rest on the uid. The shadow statistics
     show how often this happens on a real desktop.
   - After `ENOBUFS` (the kernel dropped notifications) the next verdict is a batch
     verdict, so no packet is left waiting.
2. **Rules engine** – rules.d, precedence, `default_action`, `fail_closed`, enforcement on. ✅
   `[firewall] mode = enforce`, `ssguard-pro rules list|add|delete|test`. Decisions:
   - A deny is `NF_REPEAT` with mark `0x55a9d000`; the table rejects marked packets
     (TCP reset, ICMP admin-prohibited), so programs fail at once instead of timing out.
     An exact mark value, not a bit, so VPN marks never collide with it.
   - `shadow` evaluates the rules too: a dry run before `enforce`.
   - `dest.host` is refused until phase 4 – a host rule that silently matched nothing
     would look like protection and be none.
   - The service's `ExecStopPost` runs `ssguard-pro --firewall-cleanup`: it deletes the
     table unless `fail_closed` is on and the service failed (`$SERVICE_RESULT`).
   - In `fail_closed`, a dead firewall thread stops the daemon with exit code 3 and
     leaves the table, so systemd restarts it while nothing slips through.
3. **Prompts** – control socket, plugin prompt card with scopes, timeout. ✅
   `default_action = ask`. Decisions:
   - Held packets wait in the kernel; later packets of the same program → destination
     (SYN retransmits, parallel connects) join the same prompt, and the answer releases all.
   - Answers reach the firewall thread through a queue, so prompts have one owner; it
     polls every 0.1 s while any prompt is open, every 0.5 s otherwise.
   - Lost notifications are found as gaps in the kernel's sequential packet ids and
     released one by one – a batch verdict would also release the held packets.
   - "Always" writes `50-local.json` (the unit gains `ReadWritePaths=` for rules.d only);
     if that fails the rule holds until restart and the bar is told.
   - The firewall thread has its own `Intel` (geo, ASN, command line), so prompt details
     never touch the watcher's caches from another thread.
   - The plugin connects only when state.json says the daemon asks, and validates every
     line (Model.parseControl) before anything reaches a PlainText label.
4. **Names and management** – DNS answer map, rules list in the console (edit, delete).
5. **Hardening** – watchdog, verdict-source checks, fuzzing of the netlink parser.
