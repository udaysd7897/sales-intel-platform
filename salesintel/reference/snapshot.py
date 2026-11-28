"""Dated reference snapshot: download (refresh) and load into memory (load)."""
from __future__ import annotations

import subprocess
import urllib.request
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from salesintel.config import Config
from salesintel.reference.feeds import EolIndex, KevEntry, load_epss, load_kev

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
REPOS = {"eol": "https://github.com/endoflife-date/endoflife.date.git",
         "recog": "https://github.com/rapid7/recog.git"}


@dataclass
class ReferenceSnapshot:
    snapshot_date: date
    kev: dict[str, KevEntry]
    epss: dict[str, tuple[float, float]]
    eol: EolIndex
    recog: object  # RecogDB

    @classmethod
    def load(cls, ref_dir: Path, cfg: Config) -> "ReferenceSnapshot":
        from salesintel.reference.recog import RecogDB

        ref_dir = Path(ref_dir)
        try:
            snap_date = date.fromisoformat(ref_dir.name)
        except ValueError:
            snap_date = date.today()
        return cls(
            snapshot_date=snap_date,
            kev=load_kev(ref_dir / "kev.json"),
            epss=load_epss(ref_dir / "epss.csv.gz"),
            eol=EolIndex.load(ref_dir / "eol" / "products", cfg.eol_map),
            recog=RecogDB.load(ref_dir / "recog" / "xml"),
        )


def refresh(dest_root: Path) -> Path:
    """Download today's KEV, EPSS, endoflife.date and Recog into dest_root/<today>/."""
    dest = Path(dest_root) / date.today().isoformat()
    dest.mkdir(parents=True, exist_ok=True)
    for url, name in ((KEV_URL, "kev.json"), (EPSS_URL, "epss.csv.gz")):
        req = urllib.request.Request(url, headers={"User-Agent": "salesintel-reference-refresh"})
        with urllib.request.urlopen(req, timeout=120) as r:
            (dest / name).write_bytes(r.read())
    for name, url in REPOS.items():
        target = dest / name
        if not target.exists():
            subprocess.run(["git", "clone", "-q", "--depth", "1", url, str(target)], check=True)
    return dest
