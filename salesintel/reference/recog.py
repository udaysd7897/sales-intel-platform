"""Rapid7 Recog fingerprints applied passively to (slimmed) Shodan rows.

Port of exploration/scripts/recog_match.py; favicons match on http.favicon.md5 set by io.slim().
"""
from __future__ import annotations

import glob
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def _hdr(r, name):
    h = (r.get("http") or {}).get("headers") or {}
    v = h.get(name)
    return [v] if isinstance(v, str) else (v or [])


def _first_line(r):
    return (r.get("data") or "").split("\n", 1)[0].strip()


def _after_code(r, code="220"):
    m = re.match(rf"^{code}[ -](.*)$", _first_line(r))
    return [m.group(1).strip()] if m else []


def _module(r):
    return (r.get("_shodan") or {}).get("module") or ""


def _ssh(r):
    m = re.match(r"^SSH-\d+\.\d+-(.*)$", _first_line(r))
    return [m.group(1).strip()] if m else []


def _favicon_md5(r):
    md5 = ((r.get("http") or {}).get("favicon") or {}).get("md5")
    return [md5] if md5 else []


def _title(r):
    t = (r.get("http") or {}).get("title")
    return [t] if t else []


def _server(r):
    s = (r.get("http") or {}).get("server")
    return [s] if s else _hdr(r, "server")


def _snmp(r):
    d = (r.get("snmp") or {}).get("description")
    return [d] if d else []


EXTRACT = {
    "http_header.server": _server,
    "http_header.x-powered-by": lambda r: _hdr(r, "x-powered-by"),
    "http_header.cookie": lambda r: _hdr(r, "set-cookie"),
    "http_header.wwwauth": lambda r: _hdr(r, "www-authenticate"),
    "html_title": _title,
    "favicon.md5": _favicon_md5,
    "ssh.banner": _ssh,
    "ftp.banner": lambda r: _after_code(r) if r.get("port") in (21, 2121) or _module(r).startswith("ftp") else [],
    "smtp.banner": lambda r: _after_code(r) if r.get("port") in (25, 465, 587) or _module(r).startswith("smtp") else [],
    "snmp.sys_description": _snmp,
}


def _ruby_to_py(p: str) -> str:
    return p.replace(r"\A", "^").replace(r"\z", r"\Z").replace(r"\h", "[0-9a-fA-F]")


class RecogDB:
    def __init__(self, dbs):
        self.dbs = dbs  # [(target, filename, [(regex, params), ...])]

    @classmethod
    def load(cls, xml_dir: Path) -> "RecogDB":
        dbs = []
        for path in sorted(glob.glob(os.path.join(str(xml_dir), "*.xml"))):
            root = ET.parse(path).getroot()
            target = root.get("matches")
            if target not in EXTRACT:
                continue
            fps = []
            for fp in root.findall("fingerprint"):
                flags = re.I if "REG_ICASE" in (fp.get("flags") or "") else 0
                try:
                    rx = re.compile(_ruby_to_py(fp.get("pattern")), flags)
                except re.error:
                    continue
                params = [(int(p.get("pos")), p.get("name"), p.get("value")) for p in fp.findall("param")]
                fps.append((rx, params))
            dbs.append((target, os.path.basename(path), fps))
        return cls(dbs)

    def match(self, row: dict) -> dict:
        out: dict = {}
        for target, fname, fps in self.dbs:
            for s in EXTRACT[target](row):
                if not isinstance(s, str):
                    continue
                for rx, params in fps:
                    m = rx.search(s)
                    if not m:
                        continue
                    for pos, name, value in params:
                        if pos == 0:
                            out.setdefault(name, value)
                        else:
                            try:
                                g = m.group(pos)
                            except IndexError:
                                g = None
                            if g:
                                out.setdefault(name, g)
                    out.setdefault("_sources", []).append(fname)
                    break
        return out
