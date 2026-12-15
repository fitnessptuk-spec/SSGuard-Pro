"""SSGuard Pro – a live network connection monitor (`ss -tunap` in real time).

Every N seconds it snapshots the TCP/UDP socket table, detects NEW connections
and listeners, scores the risk with rules (public remote address, suspicious
ports, processes running from temp directories, deleted binaries) and alerts:
coloured terminal, desktop notifications, a JSONL log and an optional hook.
"""

__version__ = "0.4.0"
