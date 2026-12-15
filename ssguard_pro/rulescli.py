"""`ssguard-pro rules …` – list, add, delete and test firewall rules."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from types import SimpleNamespace

from .config import load_config
from .rules import (LOCAL_FILE, RuleError, add_rule, decide, delete_rule, load_rules, new_id,
                    parse_rule)

EXAMPLES = """\
examples:
  ssguard-pro rules list
  sudo ssguard-pro rules add allow --exe /usr/bin/ollama --port 443 --proto tcp
  sudo ssguard-pro rules add deny --exe llama-server                 # resolved to its full path
  sudo ssguard-pro rules add deny --exe /usr/bin/curl --to 203.0.113.0/24 --for 2h
  sudo ssguard-pro rules add allow --exe /usr/bin/ollama --host registry.ollama.ai --port 443
  sudo ssguard-pro rules add allow --unit systemd-timesyncd.service --port 123 --proto udp
  sudo ssguard-pro rules delete r-20261215-120000-ab12
  ssguard-pro rules test --exe /usr/bin/ollama --to 104.18.1.1 --port 443

The running service picks changes up within one polling interval.
"""

_DURATION = re.compile(r"^(\d+)\s*([smhdw])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ssguard-pro rules", description="Firewall rules.",
                                epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-c", "--config", help="config file (for rules_dir)")
    p.add_argument("--dir", help="rules directory (overrides the config)")
    sub = p.add_subparsers(dest="cmd", required=True)

    ls = sub.add_parser("list", help="show the rules and any errors in the files")
    ls.add_argument("--json", action="store_true")

    def app_args(sp, required):
        g = sp.add_mutually_exclusive_group(required=required)
        g.add_argument("--exe", help="program: absolute path (* and ? allowed) or a command name")
        g.add_argument("--unit", help="systemd unit, e.g. ollama.service")
        g.add_argument("--user", help="user name or uid")

    def dest_args(sp):
        sp.add_argument("--to", action="append", metavar="CIDR", help="destination address or network")
        sp.add_argument("--host", action="append", metavar="NAME",
                        help="destination host name, or *.example.com for every name under it")
        sp.add_argument("--port", action="append", metavar="PORT", help="port or range, e.g. 443 or 8000-8100")
        sp.add_argument("--proto", choices=["tcp", "udp"])

    add = sub.add_parser("add", help=f"add a rule (written to {LOCAL_FILE})")
    add.add_argument("action", choices=["allow", "deny"])
    app_args(add, required=False)
    dest_args(add)
    end = add.add_mutually_exclusive_group()
    end.add_argument("--for", dest="duration", metavar="DURATION", help="expire after e.g. 30m, 2h, 7d")
    end.add_argument("--until", metavar="TIME", help="expire at an ISO 8601 time")
    add.add_argument("--id", help="rule id (default: generated)")
    add.add_argument("--note", default="", help="free text, shown in the list")
    add.add_argument("--everything", action="store_true",
                     help="confirm a rule without any condition (it matches every connection)")

    rm = sub.add_parser("delete", help="delete a rule by id")
    rm.add_argument("id")

    t = sub.add_parser("test", help="which rule would decide a connection")
    app_args(t, required=False)
    t.add_argument("--to", required=True, metavar="IP")
    t.add_argument("--host", action="append", metavar="NAME", help="the name(s) DNS gave for the address")
    t.add_argument("--port", required=True, type=int)
    t.add_argument("--proto", choices=["tcp", "udp"], default="tcp")
    return p


def resolve_exe(value: str) -> str:
    """A command name or path → the path the kernel reports for the running program."""
    if any(c in value for c in "*?["):
        return value
    path = value if "/" in value else (shutil.which(value) or value)
    return os.path.realpath(path) if os.path.isabs(path) else path


def _until(args):
    if args.duration:
        m = _DURATION.match(args.duration.strip())
        if not m:
            raise RuleError(f"bad duration {args.duration!r} – use e.g. 30m, 2h, 7d")
        end = time.time() + int(m.group(1)) * _UNITS[m.group(2)]
        return datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return args.until


def _rule_from_args(args) -> dict:
    rule = {"id": args.id or new_id(), "action": args.action}
    if args.exe:
        rule["app"] = {"exe": resolve_exe(args.exe)}
    elif args.unit:
        rule["app"] = {"unit": args.unit}
    elif args.user:
        rule["app"] = {"user": args.user}
    dest = {}
    if args.to:
        dest["cidr"] = args.to if len(args.to) > 1 else args.to[0]
    if getattr(args, "host", None):
        dest["host"] = args.host if len(args.host) > 1 else args.host[0]
    if args.port:
        ports = [int(p) if p.isdigit() else p for p in args.port]
        dest["port"] = ports if len(ports) > 1 else ports[0]
    if args.proto:
        dest["proto"] = args.proto
    if dest:
        rule["dest"] = dest
    until = _until(args)
    if until:
        rule["until"] = until
    if args.note:
        rule["note"] = args.note
    rule["created"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rule["by"] = os.environ.get("SUDO_USER") or os.environ.get("USER") or str(os.getuid())
    return rule


def _expires(r, now) -> str:
    if r.until is None:
        return "never"
    if r.expired(now):
        return "expired"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(r.until))


def cmd_list(directory, as_json) -> int:
    rules, errors = load_rules(directory)
    now = time.time()
    if as_json:
        print(json.dumps({"dir": directory, "errors": errors,
                          "rules": [dict(r.raw, file=r.source, expired=r.expired(now)) for r in rules]},
                         indent=2, ensure_ascii=False))
        return 0
    print(f"rules in {directory}")
    if not rules:
        print("  (none)")
    for r in rules:
        print(f"  {r.id:<28} {r.describe()}")
        extra = f"expires: {_expires(r, now)} · {r.source}"
        if r.note:
            extra += f" · {r.note}"
        print(f"  {'':<28} {extra}")
    for e in errors:
        print(f"[!] {e}", file=sys.stderr)
    return 1 if errors else 0


def cmd_add(directory, args) -> int:
    if not (args.exe or args.unit or args.user or args.to or args.host or args.port or args.proto
            or args.everything):
        raise RuleError("this rule has no condition, so it would match every connection – "
                        "add --exe/--unit/--user/--to/--port/--proto, or --everything if you mean it")
    rule = _rule_from_args(args)
    parsed = add_rule(directory, rule)
    print(f"[✓] added {parsed.id}: {parsed.describe()}")
    if args.exe and rule["app"]["exe"] != args.exe:
        print(f"    program resolved to {rule['app']['exe']}")
    return 0


def cmd_test(directory, args) -> int:
    rules, errors = load_rules(directory)
    uid = None
    if args.user:
        uid = parse_rule({"id": "t", "action": "allow", "app": {"user": args.user}}).uid
    flow = SimpleNamespace(proto=args.proto, daddr=args.to, dport=args.port,
                           exe=resolve_exe(args.exe) if args.exe else "",
                           unit=args.unit or "", uid=uid, names=tuple(args.host or ()))
    cfg = load_config(args.config)
    d = decide(rules, flow, cfg.firewall_default)
    who = flow.exe or flow.unit or (f"uid {uid}" if uid is not None else "an unknown program")
    if d.rule:
        print(f"{d.action.upper()} {who} → {args.to}:{args.port}/{args.proto} by rule {d.rule.id} "
              f"({d.rule.describe()})")
    else:
        print(f"{d.action.upper()} {who} → {args.to}:{args.port}/{args.proto} – no rule matches, "
              f"default_action = {cfg.firewall_default}")
    for e in errors:
        print(f"[!] {e}", file=sys.stderr)
    return 0


def main(argv) -> int:
    args = _parser().parse_args(argv)
    directory = args.dir or load_config(args.config).rules_dir
    try:
        if args.cmd == "list":
            return cmd_list(directory, args.json)
        if args.cmd == "add":
            return cmd_add(directory, args)
        if args.cmd == "delete":
            name = delete_rule(directory, args.id)
            print(f"[✓] deleted {args.id} from {name}")
            return 0
        if args.cmd == "test":
            return cmd_test(directory, args)
    except RuleError as e:
        print(f"[✗] {e}", file=sys.stderr)
        return 1
    except PermissionError as e:
        print(f"[✗] {e.filename or directory}: permission denied – run it with sudo", file=sys.stderr)
        return 1
    return 2
