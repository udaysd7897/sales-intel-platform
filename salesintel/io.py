"""Stream Shodan JSONL (zstd or plain) and slim rows to the fields the pipeline needs."""
from __future__ import annotations

import base64
import copy
import hashlib
import io
from pathlib import Path
from typing import Iterator

import orjson
import zstandard

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
HTML_MAX = 4096
DATA_MAX = 2048
VULNS_MAX = 50


def _open_text(path: Path):
    path = Path(path)
    with open(path, "rb") as f:
        magic = f.read(4)
    raw = open(path, "rb")
    if magic == ZSTD_MAGIC:
        stream = zstandard.ZstdDecompressor(max_window_size=2**31).stream_reader(raw, read_size=1 << 20)
        return io.TextIOWrapper(io.BufferedReader(stream, buffer_size=1 << 20), encoding="utf-8", errors="replace")
    return io.TextIOWrapper(raw, encoding="utf-8", errors="replace")


def iter_rows(path: Path, limit: int | None = None, start_line: int = 0) -> Iterator[tuple[int, dict | None]]:
    """Yield (line_no, row); row is None for lines that do not parse to a JSON object."""
    emitted = 0
    with _open_text(path) as fh:
        for line_no, line in enumerate(fh):
            if line_no < start_line:
                continue
            if limit is not None and emitted >= limit:
                return
            emitted += 1
            try:
                row = orjson.loads(line)
            except orjson.JSONDecodeError:
                yield line_no, None
                continue
            yield line_no, row if isinstance(row, dict) else None


VULN_KEEP = ("cvss", "epss", "ranking_epss", "kev", "ransomware_campaign", "verified")
SUMMARY_MAX = 300


def _slim_vuln(v) -> dict:
    v = v if isinstance(v, dict) else {}
    out = {k: v.get(k) for k in VULN_KEEP if k in v}
    if isinstance(v.get("summary"), str):
        out["summary"] = v["summary"][:SUMMARY_MAX]
    return out


def host_ip(row: dict) -> str | None:
    return row.get("ip_str") or row.get("ipv6") or None


def slim(row: dict) -> dict:
    """Copy of row with base64 blobs replaced by hashes and long text truncated."""
    out = dict(row)
    http = row.get("http")
    if isinstance(http, dict):
        http = dict(http)
        fav = http.get("favicon")
        if isinstance(fav, dict) and fav.get("data"):
            fav = {k: v for k, v in fav.items() if k != "data"}
            try:
                fav["md5"] = hashlib.md5(base64.b64decode(row["http"]["favicon"]["data"])).hexdigest()
            except (ValueError, TypeError):
                pass
            http["favicon"] = fav
        if isinstance(http.get("html"), str) and len(http["html"]) > HTML_MAX:
            http["html"] = http["html"][:HTML_MAX]
        out["http"] = http
    shot = row.get("screenshot")
    if isinstance(shot, dict):
        out["screenshot"] = {k: v for k, v in shot.items() if k != "data"}
    if isinstance(row.get("data"), str) and len(row["data"]) > DATA_MAX:
        out["data"] = row["data"][:DATA_MAX]
    vulns = row.get("vulns")
    if isinstance(vulns, dict):
        out["_vulns_total"] = len(vulns)
        top = sorted(vulns.items(), key=lambda kv: -((kv[1] or {}).get("epss") or 0))[:VULNS_MAX]
        out["vulns"] = {cve: _slim_vuln(v) for cve, v in top}
    return out
