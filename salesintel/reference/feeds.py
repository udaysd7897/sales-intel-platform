"""Loaders for CISA KEV, FIRST EPSS and endoflife.date product files."""
from __future__ import annotations

import csv
import gzip
import json
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml


@dataclass(frozen=True)
class KevEntry:
    vendor: str
    product: str
    ransomware: bool
    date_added: date | None = None


def load_kev(path: Path) -> dict[str, KevEntry]:
    data = json.loads(Path(path).read_text())
    return {
        v["cveID"]: KevEntry(v.get("vendorProject", ""), v.get("product", ""),
                             v.get("knownRansomwareCampaignUse") == "Known", _as_date(v.get("dateAdded")))
        for v in data.get("vulnerabilities", [])
    }


def load_epss(path: Path) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    with gzip.open(path, "rt") as fh:
        lines = (l for l in fh if not l.startswith("#"))
        for row in csv.DictReader(lines):
            try:
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
            except (KeyError, ValueError):
                continue
    return out


def _as_date(v) -> date | None:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    if isinstance(v, str):
        try:
            return date.fromisoformat(v)
        except ValueError:
            return None
    return None


def _front_matter(text: str) -> dict:
    parts = text.split("---", 2)
    return yaml.safe_load(parts[1]) if len(parts) >= 3 else {}


class EolIndex:
    """lookup(text, version, on) -> (is_eol, eol_date); (None, None) when unknown."""

    def __init__(self, releases: dict[str, list[dict]], rules: list[tuple[re.Pattern, str, str | None]]):
        self.releases = releases
        self.rules = rules

    @classmethod
    def load(cls, products_dir: Path, eol_map: dict) -> "EolIndex":
        rules = [(re.compile(m["match"], re.I), m["slug"], m.get("cycle")) for m in eol_map.get("map", [])]
        slugs = {slug for _, slug, _ in rules}
        releases = {}
        for slug in slugs:
            p = Path(products_dir) / f"{slug}.md"
            if p.exists():
                releases[slug] = _front_matter(p.read_text()).get("releases") or []
        return cls(releases, rules)

    def _cycle_for(self, rels: list[dict], version: str | None) -> dict | None:
        if not version:
            return None
        vparts = re.split(r"[.\-_]", version.lower())
        best, best_len = None, 0
        for r in rels:
            cparts = str(r.get("releaseCycle", "")).lower().split(".")
            if len(cparts) <= len(vparts) and vparts[: len(cparts)] == cparts and len(cparts) > best_len:
                best, best_len = r, len(cparts)
        return best

    def release(self, slug: str, cycle: str, on: date) -> tuple[bool | None, date | None]:
        rel = next((r for r in self.releases.get(slug) or [] if str(r.get("releaseCycle")) == cycle), None)
        return self._status(rel, on)

    @staticmethod
    def _status(rel: dict | None, on: date) -> tuple[bool | None, date | None]:
        if rel is None:
            return None, None
        eol = rel.get("eol")
        if eol is True:
            return True, None
        if eol is False or eol is None:
            return False, None
        d = _as_date(eol)
        return (d <= on, d) if d else (None, None)

    def lookup(self, text: str | None, version: str | None, on: date) -> tuple[bool | None, date | None]:
        if not text:
            return None, None
        for rx, slug, fixed in self.rules:
            if not rx.search(text.strip()):
                continue
            rels = self.releases.get(slug)
            if not rels:
                return None, None
            if fixed:
                rel = next((r for r in rels if str(r.get("releaseCycle")) == fixed), None)
            else:
                rel = self._cycle_for(rels, version)
            if rel is None:
                return None, None
            eol = rel.get("eol")
            if eol is True:
                return True, None
            if eol is False or eol is None:
                return False, None
            d = _as_date(eol)
            return (d <= on, d) if d else (None, None)
        return None, None
