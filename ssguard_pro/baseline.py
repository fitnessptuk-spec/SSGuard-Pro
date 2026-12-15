"""Baseline of "normal" traffic (learning mode).

For a while (e.g. a day) `ssguard-pro --learn` records signatures of sockets
without process red flags: "process | direction | protocol | service port".
Afterwards that known behaviour no longer raises the network part of the
score – what remains are alerts about NEW things. Process red flags (/tmp,
memfd, deleted binary, nc/xmrig…) always apply, known signatures included.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

MAX_SIGS = 20000          # hard cap so the file can't grow forever
SAVE_EVERY = 30.0         # seconds between saves in learning mode


class Baseline:
    def __init__(self, path: str):
        self.path = Path(path).expanduser() if path else None
        self.sigs: set = set()
        self._dirty = False
        self._last_save = time.monotonic()

    def load(self) -> None:
        if not self.path or not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            sigs = data.get("signatures", []) if isinstance(data, dict) else []
            self.sigs = {s for s in sigs if isinstance(s, str) and len(s) < 300}
        except (OSError, ValueError) as e:
            print(f"[!] SSGuard Pro: cannot read baseline {self.path}: {e}", file=sys.stderr)

    def add(self, sig: str) -> None:
        if sig not in self.sigs and len(self.sigs) < MAX_SIGS:
            self.sigs.add(sig)
            self._dirty = True

    def save_if_due(self) -> None:
        if self._dirty and time.monotonic() - self._last_save >= SAVE_EVERY:
            self.save()

    def save(self) -> None:
        if not self.path or not self._dirty:
            return
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {"schema": 1, "updated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                       "signatures": sorted(self.sigs)}
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)
            self._dirty = False
            self._last_save = time.monotonic()
        except OSError as e:
            self._last_save = time.monotonic()   # don't retry every cycle
            print(f"[!] SSGuard Pro: cannot save baseline {self.path}: {e}", file=sys.stderr)
