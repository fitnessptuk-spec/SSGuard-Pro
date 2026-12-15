"""SSGuard Pro command-line interface."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import sys

from . import __version__
from .baseline import Baseline
from .config import load_config
from .snapshot import run_snapshot
from .ui import UI
from .intel import Intel
from .watcher import Watcher, build_view, enrich_rows, public_row

EXAMPLES = """\
examples:
  sudo ssguard-pro                          full monitoring (processes of all users)
  ssguard-pro -i 1                          refresh every second
  ssguard-pro --once                        a single snapshot (like ss -tunap, but readable)
  ssguard-pro --json                        a single snapshot as JSON (for scripts)
  ssguard-pro --mode stream                 events line by line (for journald/systemd)
  sudo ssguard-pro -t 1 --paranoid          sensitive mode: also alert on LAN traffic
  sudo ssguard-pro --whitelist-port 22,2049 no inbound alerts for ports 22 and 2049
  sudo ssguard-pro --learn                  learning mode: record normal traffic (e.g. for a day)
  sudo ssguard-pro --update-geo             download the offline IP location databases (DB-IP Lite)
  sudo ssguard-pro --firewall shadow        firewall dry run: name the program behind every new
                                            outbound connection, check the rules, block nothing
  sudo ssguard-pro --firewall enforce       firewall: deny what the rules deny
  ssguard-pro rules --help                  list, add, delete and test firewall rules
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ssguard-pro",
        description=("SSGuard Pro – a live network connection monitor (ss -tunap in real "
                     "time) with intrusion detection."),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"SSGuard Pro {__version__}")
    p.add_argument("-i", "--interval", type=float,
                   help="polling interval in seconds (default 2)")
    p.add_argument("-m", "--mode", choices=["live", "stream"],
                   help="display mode (default live; stream when there is no terminal)")
    p.add_argument("--once", action="store_true",
                   help="print a single snapshot and exit")
    p.add_argument("--json", action="store_true",
                   help="print a single snapshot as JSON and exit")
    p.add_argument("-c", "--config", help="path to an INI config file")
    p.add_argument("-t", "--alert-threshold", type=int,
                   help="minimum threat score for an ALERT (default 3)")
    p.add_argument("--paranoid", action="store_true",
                   help="also alert on traffic from local networks (LAN)")
    p.add_argument("--whitelist-port", action="append", metavar="PORTS",
                   help="local ports without alerts, e.g. 22,2049")
    p.add_argument("--whitelist-process", action="append", metavar="NAMES",
                   help="trusted processes, e.g. firefox,sshd")
    p.add_argument("--whitelist-cidr", action="append", metavar="NETWORKS",
                   help="trusted remote networks, e.g. 192.168.0.0/16")
    p.add_argument("--learn", action="store_true",
                   help="learning mode: add normal traffic to the baseline")
    p.add_argument("--no-baseline", action="store_true",
                   help="ignore the baseline (score everything from scratch)")
    p.add_argument("--baseline-file", help="baseline file (overrides the config)")
    p.add_argument("--state-file", help="JSON state file for widgets (overrides the config)")
    p.add_argument("--no-state", action="store_true", help="do not write the state file")
    p.add_argument("--log-file", help="JSONL log file (overrides the config)")
    p.add_argument("--no-log", action="store_true", help="disable logging to a file")
    p.add_argument("--no-notify", action="store_true", help="disable desktop notifications")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--firewall", choices=["off", "shadow", "enforce"],
                   help="application firewall (needs root): shadow = check every new outbound "
                        "flow against the rules but block nothing; enforce = deny what they deny")
    p.add_argument("--firewall-cleanup", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--firewall-queue", type=int, metavar="N",
                   help="NFQUEUE number for the firewall (default 4242)")
    p.add_argument("--update-geo", action="store_true",
                   help="download/refresh the offline IP location databases and exit")
    p.add_argument("--force", action="store_true",
                   help="with --update-geo: download even if the databases are recent")
    return p


def _apply_overrides(cfg, args) -> None:
    if args.interval is not None:
        cfg.interval = max(0.5, args.interval)
    if args.alert_threshold is not None:
        cfg.alert_threshold = max(0, args.alert_threshold)
    if args.paranoid:
        cfg.paranoid = True
    if args.no_notify:
        cfg.notify = False
    if args.learn:
        cfg.learn = True
    if args.no_baseline:
        cfg.use_baseline = False
    if args.firewall:
        cfg.firewall = args.firewall
    if args.firewall_queue is not None:
        cfg.firewall_queue = min(65535, max(0, args.firewall_queue))
    if args.baseline_file:
        cfg.baseline_file = args.baseline_file
    for spec in args.whitelist_port or []:
        cfg.whitelist_ports |= {int(x) for x in spec.split(",") if x.strip().isdigit()}
    for spec in args.whitelist_process or []:
        cfg.whitelist_processes |= {x.strip().lower() for x in spec.split(",") if x.strip()}
    for spec in args.whitelist_cidr or []:
        for c in spec.split(","):
            c = c.strip()
            if not c:
                continue
            try:
                cfg.whitelist_cidrs.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                print(f"[!] SSGuard Pro: skipping invalid CIDR network: {c}", file=sys.stderr)


def cmd_snapshot(cfg, color: bool, as_json: bool) -> int:
    if cfg.use_baseline:
        bl = Baseline(cfg.baseline_file)
        bl.load()
        cfg.baseline = bl.sigs
    socks = run_snapshot()
    rows, _, _, _, _ = build_view(socks, cfg)
    if as_json:
        intel = Intel(cfg, background=False)   # geolocation only: no waiting for DNS
        enrich_rows(rows, intel)
        intel.close()
        out = [public_row(r) for r in rows]
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    size = shutil.get_terminal_size((120, 30))
    stats = {
        "conns": sum(1 for r in rows if r["dir"] != "listen"),
        "listeners": sum(1 for r in rows if r["dir"] == "listen"),
        "inbound": sum(1 for r in rows if r["dir"] == "in"),
        "alerts": 0,
    }
    ui = UI(color=color)
    print(ui.render_live(rows, [], stats, size.columns, cfg.interval,
                         os.geteuid() == 0, footer=False))
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["rules"]:
        from .rulescli import main as rules_main
        return rules_main(argv[1:])
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    _apply_overrides(cfg, args)

    if args.firewall_cleanup:
        # the service's ExecStopPost
        from .firewall import cleanup_after_stop
        print(f"[i] SSGuard Pro: {cleanup_after_stop(cfg)}")
        return 0

    color = sys.stdout.isatty() and not args.no_color
    log_file = "" if args.no_log else (args.log_file or cfg.log_file)
    state_file = "" if args.no_state else (args.state_file or cfg.state_file)

    if args.update_geo:
        from .geoupdate import main as update_geo
        return update_geo(cfg, force=args.force)
    if args.json or args.once:
        return cmd_snapshot(cfg, color=color, as_json=args.json)
    mode = args.mode or ("live" if sys.stdout.isatty() else "stream")
    return Watcher(cfg, mode=mode, color=color, log_file=log_file,
                   state_file=state_file).run()
