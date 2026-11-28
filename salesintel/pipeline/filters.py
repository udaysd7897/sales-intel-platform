"""② Noise filters. Ordered; first match wins (spec §5.1 ②, amended: honeypot before infra)."""
from __future__ import annotations

import re
from functools import lru_cache

from salesintel.config import Config
from salesintel.models import DeviceClass, DropReason, Identity

ANCIENT_STACK = re.compile(r"Apache/(1\.|2\.0\.)|PHP/(4|5\.[0-2])\b|IIS/[1-6]\.")


@lru_cache(maxsize=8)
def _residential_regexes(patterns: frozenset[str]) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(p, re.I) for p in sorted(patterns))


def _server_header(row: dict) -> str:
    http = row.get("http") or {}
    return http.get("server") or (http.get("headers") or {}).get("server") or ""


def is_infra_asn(row: dict, cfg: Config) -> bool:
    return (row.get("asn") or "").lower() in cfg.lists.get("infra_asns", frozenset())


def _on_cloud(row: dict, cfg: Config) -> bool:
    return is_infra_asn(row, cfg) or bool(row.get("cloud"))


def _vendor_contradiction(row: dict, ident: Identity) -> bool:
    sp = (row.get("product") or "").lower()
    if not sp or not ident.recog_vendors:
        return False
    first = sp.split()[0]
    return first not in ident.recog_vendors and not any(v in sp for v in ident.recog_vendors)


def _is_honeypot(row: dict, ident: Identity, cfg: Config) -> bool:
    if "honeypot" in (row.get("tags") or []):
        return True
    if not _on_cloud(row, cfg):
        return False
    th = cfg.scoring["thresholds"]
    if _vendor_contradiction(row, ident):
        return True
    products = set(row.get("cpe23") or []) | set(((row.get("http") or {}).get("components") or {}).keys())
    if len(products) > th["max_products_per_port"]:
        return True
    if ANCIENT_STACK.search(_server_header(row)):
        return True
    total = row.get("_vulns_total", len(row.get("vulns") or {}))
    return total >= th["vuln_count_outlier"]


def _is_hostile(row: dict, cfg: Config) -> bool:
    if "open-dir" not in (row.get("tags") or []):
        return False
    html = ((row.get("http") or {}).get("html") or "").lower()
    return any(m in html for m in cfg.lists.get("hostile_opendir_markers", ()))


def _looks_residential(row: dict, cfg: Config) -> bool:
    fields = [row.get("org") or "", row.get("isp") or "", *(row.get("hostnames") or [])]
    rx = _residential_regexes(cfg.lists.get("residential_patterns", frozenset()))
    return any(r.search(f) for r in rx for f in fields)


def classify_noise(row: dict, ident: Identity, cfg: Config, has_customer_clue: bool) -> DropReason | None:
    country = ((row.get("location") or {}).get("country_code") or "").lower()
    if country in cfg.lists.get("sanctioned", frozenset()):
        return DropReason.SANCTIONED
    if _is_honeypot(row, ident, cfg):
        return DropReason.HONEYPOT
    asn = (row.get("asn") or "").lower()
    if asn in cfg.lists.get("cdn_asns", frozenset()):
        return DropReason.INFRA  # CDN edge: whatever the cert says, the banner describes the CDN, not the customer
    if is_infra_asn(row, cfg) and not has_customer_clue:
        return DropReason.INFRA
    if _is_hostile(row, cfg):
        return DropReason.HOSTILE
    if ident.device_class == DeviceClass.CONSUMER:
        return DropReason.CONSUMER
    business_only = set(cfg.device_classes.get("business_only", []))
    if (_looks_residential(row, cfg) and ident.device_class.value not in business_only
            and not has_customer_clue):
        return DropReason.RESIDENTIAL
    return None
