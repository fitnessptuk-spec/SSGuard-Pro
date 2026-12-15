"""The control socket: the daemon ↔ the bar plugin, JSON lines over a unix socket.

/run/ssguard-pro/control.sock, mode 0660 root:<state_group> – only members of
the group can connect. Messages are one JSON object per line:

daemon → client
  {"type": "hello", "version", "mode", "default_action", "ask_timeout", "prompts": [prompt, …]}
  {"type": "prompt", "prompt": {…}}               a connection waits for an answer
  {"type": "prompt-closed", "id", "action", "how"} answered (here or elsewhere) or timed out
  {"type": "error", "id"?, "error"}                a message we could not use
  {"type": "pong"}
client → daemon
  {"type": "verdict", "id", "action": "allow"|"deny",
   "scope": "once"|"session"|"forever", "target": "destination"|"port"|"anywhere"}
  {"type": "ping"}

Everything a client sends is checked; a client that floods us is dropped.
Each verdict is logged with the peer's uid and pid (SO_PEERCRED).
"""
from __future__ import annotations

import grp
import json
import os
import selectors
import socket
import stat
import struct
import sys
import threading
from pathlib import Path

MAX_LINE = 16 * 1024
MAX_CLIENTS = 8
MAX_OUTBUF = 1 << 20
_UCRED = struct.Struct("3i")


def default_control_socket() -> str:
    if os.geteuid() == 0:
        return "/run/ssguard-pro/control.sock"
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return f"{runtime}/ssguard-pro/control.sock"


class _Client:
    __slots__ = ("sock", "inbuf", "outbuf", "pid", "uid", "gid", "dead")

    def __init__(self, sock):
        self.sock = sock
        self.inbuf = bytearray()
        self.outbuf = bytearray()
        self.dead = False
        try:
            self.pid, self.uid, self.gid = _UCRED.unpack(
                sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size))
        except OSError:
            self.pid = self.uid = self.gid = -1

    @property
    def peer(self) -> dict:
        return {"pid": self.pid, "uid": self.uid}


class ControlServer:
    """A small selector loop in its own thread.

    on_message(peer, msg) runs in that thread and may return a reply (a dict);
    hello() gives the first message for a new client. broadcast() may be called
    from any thread.
    """

    def __init__(self, path: str, group: str = "", on_message=None, hello=None):
        self.path = path
        self.group = group
        self.on_message = on_message or (lambda peer, msg: None)
        self.hello = hello or (lambda: {"type": "hello"})
        self._lock = threading.Lock()
        self._clients = {}
        self._stop = threading.Event()
        self._thread = None
        self._server = None
        self._wake_r = self._wake_w = None

    # ---------- life cycle ----------
    def start(self) -> None:
        p = Path(self.path)
        gid = None
        if self.group:
            try:
                gid = grp.getgrnam(self.group).gr_gid
            except KeyError:
                print(f"[!] SSGuard Pro: group '{self.group}' does not exist – the control socket "
                      f"is owner-only", file=sys.stderr)
        p.parent.mkdir(mode=0o755 if gid is not None else 0o700, parents=True, exist_ok=True)
        try:
            if stat.S_ISSOCK(p.lstat().st_mode):
                p.unlink()                    # left over from a crash
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(p))                  # the umask (0027 in the service) keeps others out meanwhile
            if gid is not None:
                os.chown(p, -1, gid)
                os.chmod(p, 0o660)
            else:
                os.chmod(p, 0o600)
            srv.listen(MAX_CLIENTS)
            srv.setblocking(False)
        except BaseException:
            srv.close()
            raise
        self._server = srv
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)
        self._thread = threading.Thread(target=self._loop, name="ssguard-pro-control", daemon=True)
        self._thread.start()

    def close(self) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._wake()
        self._thread.join(timeout=3)
        try:
            os.unlink(self.path)
        except OSError:
            pass
        for fd in (self._wake_r, self._wake_w):
            try:
                os.close(fd)
            except OSError:
                pass
        self._thread = None

    @property
    def clients(self) -> int:
        with self._lock:
            return sum(1 for c in self._clients.values() if not c.dead)

    # ---------- sending ----------
    def _wake(self) -> None:
        try:
            os.write(self._wake_w, b"x")
        except (OSError, TypeError):
            pass

    def _queue(self, client, msg: dict) -> None:
        data = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(client.outbuf) + len(data) > MAX_OUTBUF:
            client.dead = True                # not reading: drop it rather than buffer forever
            return
        client.outbuf += data

    def broadcast(self, msg: dict) -> None:
        with self._lock:
            for c in self._clients.values():
                self._queue(c, msg)
        self._wake()

    # ---------- the loop ----------
    def _loop(self) -> None:
        sel = selectors.DefaultSelector()
        sel.register(self._server, selectors.EVENT_READ, "server")
        sel.register(self._wake_r, selectors.EVENT_READ, "wake")
        try:
            while not self._stop.is_set():
                with self._lock:
                    clients = list(self._clients.values())
                for c in clients:
                    if c.dead:
                        self._drop(sel, c)
                        continue
                    want = selectors.EVENT_READ | (selectors.EVENT_WRITE if c.outbuf else 0)
                    sel.modify(c.sock, want, c)
                for key, events in sel.select(timeout=1.0):
                    if key.data == "server":
                        self._accept(sel)
                    elif key.data == "wake":
                        try:
                            os.read(self._wake_r, 4096)
                        except OSError:
                            pass
                    else:
                        c = key.data
                        if events & selectors.EVENT_READ:
                            self._read(c)
                        if events & selectors.EVENT_WRITE and not c.dead:
                            self._write(c)
        except Exception as e:
            print(f"[!] SSGuard Pro: control socket stopped: {e!r}", file=sys.stderr)
        finally:
            with self._lock:
                clients = list(self._clients.values())
            for c in clients:
                self._drop(sel, c)
            sel.close()
            self._server.close()

    def _accept(self, sel) -> None:
        try:
            conn, _ = self._server.accept()
        except OSError:
            return
        conn.setblocking(False)
        c = _Client(conn)
        with self._lock:
            if len(self._clients) >= MAX_CLIENTS:
                conn.close()
                return
            self._clients[conn.fileno()] = c
            self._queue(c, self.hello())
        sel.register(conn, selectors.EVENT_READ, c)

    def _drop(self, sel, c) -> None:
        with self._lock:
            self._clients.pop(c.sock.fileno(), None)
        try:
            sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        c.sock.close()

    def _read(self, c) -> None:
        try:
            data = c.sock.recv(4096)
        except BlockingIOError:
            return
        except OSError:
            c.dead = True
            return
        if not data:
            c.dead = True
            return
        c.inbuf += data
        while True:
            nl = c.inbuf.find(b"\n")
            if nl < 0:
                if len(c.inbuf) > MAX_LINE:
                    c.dead = True             # one line this long is not ours
                return
            line, c.inbuf = bytes(c.inbuf[:nl]), c.inbuf[nl + 1:]
            if len(line) > MAX_LINE or not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                msg = None
            if not isinstance(msg, dict):
                reply = {"type": "error", "error": "expected a JSON object per line"}
            elif msg.get("type") == "ping":
                reply = {"type": "pong"}
            else:
                try:
                    reply = self.on_message(c.peer, msg)
                except Exception as e:
                    reply = {"type": "error", "error": f"internal error: {e.__class__.__name__}"}
            if reply:
                with self._lock:
                    self._queue(c, reply)

    def _write(self, c) -> None:
        with self._lock:
            data = bytes(c.outbuf)
        try:
            n = c.sock.send(data)
        except BlockingIOError:
            return
        except OSError:
            c.dead = True
            return
        with self._lock:
            del c.outbuf[:n]
