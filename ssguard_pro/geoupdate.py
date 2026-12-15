"""Download the free DB-IP Lite databases (city + ASN) for offline lookups.

    ssguard-pro --update-geo            (the ssguard-pro-geo-update.timer runs it monthly)

The databases are published at the start of each month under
https://download.db-ip.com/free/ – licensed CC BY 4.0, "IP Geolocation by
DB-IP" (https://db-ip.com). This is the only network request SSGuard Pro makes
on its own, and it sends nothing about this machine: the URL is the same for
everyone.

A download is checked before it replaces the current file: size limits,
gzip, a valid MaxMind DB of the expected type, and a sample lookup. A failed
update keeps the previous database.
"""
from __future__ import annotations

import gzip
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .intel import ASN_DB, CITY_DB
from .mmdb import MmdbError, Reader

BASE_URL = "https://download.db-ip.com/free/"
DATABASES = (
    # (kind in the URL, file name, expected database_type prefix, max compressed MB)
    ("city", CITY_DB, "DBIP-City", 200),
    ("asn", ASN_DB, "DBIP-ASN", 40),
)
MAX_EXPANDED = 600 * 1024 * 1024
FRESH_DAYS = 20


def _months(now=None):
    t = time.gmtime(now if now is not None else time.time())
    this = (t.tm_year, t.tm_mon)
    prev = (t.tm_year - 1, 12) if t.tm_mon == 1 else (t.tm_year, t.tm_mon - 1)
    return [f"{y:04d}-{m:02d}" for y, m in (this, prev)]


def _download(url: str, dest: Path, max_bytes: int) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": f"SSGuard-Pro/{__version__}"})
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
        total = 0
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"download larger than {max_bytes // (1 << 20)} MB")
            out.write(chunk)


def _expand(src: Path, dest: Path) -> None:
    total = 0
    with gzip.open(src, "rb") as zin, open(dest, "wb") as out:
        while True:
            chunk = zin.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_EXPANDED:
                raise ValueError("database larger than expected")
            out.write(chunk)


def _check(path: Path, prefix: str) -> None:
    with Reader(path) as r:
        if not r.database_type.startswith(prefix):
            raise MmdbError(f"unexpected database type {r.database_type!r}")
        if not isinstance(r.get("8.8.8.8"), dict):
            raise MmdbError("sample lookup failed")


def update(geo_dir, force: bool = False, log=print) -> int:
    """Fetch the databases into geo_dir; return the number of failures."""
    geo_dir = Path(os.path.expanduser(str(geo_dir)))
    geo_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    failures = 0
    for kind, name, prefix, max_mb in DATABASES:
        target = geo_dir / name
        try:
            age = time.time() - target.stat().st_mtime
        except OSError:
            age = None
        if age is not None and age < FRESH_DAYS * 86400 and not force:
            log(f"[i] {name}: up to date ({int(age // 86400)} days old)")
            continue
        gz = geo_dir / (name + ".download")
        tmp = geo_dir / (name + ".new")
        ok = False
        for month in _months():
            url = f"{BASE_URL}dbip-{kind}-lite-{month}.mmdb.gz"
            try:
                _download(url, gz, max_mb * 1024 * 1024)
                _expand(gz, tmp)
                _check(tmp, prefix)
                os.chmod(tmp, 0o644)
                os.replace(tmp, target)
                log(f"[✓] {name}: {month} ({target.stat().st_size // (1 << 20)} MB)")
                ok = True
                break
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    log(f"[!] {name}: {url}: HTTP {e.code}")
                    break
            except (OSError, ValueError, EOFError, MmdbError, urllib.error.URLError) as e:
                log(f"[!] {name}: {e}")
                break
            finally:
                for f in (gz, tmp):
                    try:
                        f.unlink()
                    except OSError:
                        pass
        if not ok:
            failures += 1
            log(f"[!] {name}: not updated" + (" – keeping the previous database" if age is not None else ""))
    if failures == 0:
        log("IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0")
    return failures


def main(cfg, force: bool = False) -> int:
    if not cfg.geo:
        print("[i] geolocation is off ([intel] geo = off)", file=sys.stderr)
        return 0
    return 1 if update(cfg.geo_dir, force=force) else 0
