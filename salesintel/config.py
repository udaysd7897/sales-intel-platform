"""Load scoring config (TOML) and list files. All tunables live under config/."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1] / "config"


@dataclass(frozen=True)
class Config:
    root: Path
    scoring: dict
    device_classes: dict = field(default_factory=dict)
    favicon_hashes: dict = field(default_factory=dict)
    eol_map: dict = field(default_factory=dict)
    relevance_rules: dict = field(default_factory=dict)
    distro_packages: dict = field(default_factory=dict)
    lists: dict[str, frozenset[str]] = field(default_factory=dict)


def _read_toml(path: Path) -> dict:
    return tomllib.loads(path.read_text()) if path.exists() else {}


def _read_list(path: Path) -> frozenset[str]:
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line.lower())
    return frozenset(out)


def load_config(root: Path | None = None) -> Config:
    root = Path(root) if root else DEFAULT_ROOT
    lists = {p.stem: _read_list(p) for p in sorted((root / "lists").glob("*.txt"))}
    return Config(
        root=root,
        scoring=_read_toml(root / "scoring.toml"),
        device_classes=_read_toml(root / "device_classes.toml"),
        favicon_hashes=_read_toml(root / "favicon_hashes.toml"),
        eol_map=_read_toml(root / "eol_map.toml"),
        relevance_rules=_read_toml(root / "relevance_rules.toml"),
        distro_packages=_read_toml(root / "distro_packages.toml"),
        lists=lists,
    )
