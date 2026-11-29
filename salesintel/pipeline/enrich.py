"""④ Enrich: EOL status, KEV/EPSS on CVEs, relevance rules, KEV-family exposure."""
from __future__ import annotations

import re
from datetime import date
from functools import lru_cache

from salesintel.config import Config
from salesintel.models import CveFinding, Enrichment, Identity

STOP = {"server", "http", "the", "and", "for", "of", "microsoft", "inc", "web", "service", "services", "2"}
SHAREPOINT_HEADERS = ("sprequestguid", "microsoftsharepointteamservices")


def _tokens(*texts) -> set[str]:
    out: set[str] = set()
    for t in texts:
        if t:
            out |= {w for w in re.split(r"[^a-z0-9]+", str(t).lower()) if len(w) >= 2 and w not in STOP}
    return out


def _identity_terms(row: dict, ident: Identity) -> set[str]:
    headers = ((row.get("http") or {}).get("headers") or {}).keys()
    extra = ["sharepoint"] if any(h.lower() in SHAREPOINT_HEADERS for h in headers) else []
    cpe_products = [c.split(":")[4] for c in row.get("cpe23") or [] if len(c.split(":")) > 4]
    return _tokens(ident.product, ident.os, ident.shodan_product, *cpe_products, *extra)


def _service_is_ssh(row: dict) -> bool:
    return row.get("port") == 22 or "ssh" in ((row.get("_shodan") or {}).get("module") or "") \
        or (row.get("data") or "").startswith("SSH-")


APACHE_VER = re.compile(r"Apache/(\d+)\.(\d+)\.(\d+)")
DISTRO_BUILD = re.compile(r"\((Red Hat|CentOS|Rocky|AlmaLinux|Ubuntu|Debian|SUSE|Oracle|Amazon|Fedora|Raspbian)",
                          re.I)


def _server(row: dict) -> str:
    http = row.get("http") or {}
    return http.get("server") or (http.get("headers") or {}).get("server") or ""


SSH_DISTRO = re.compile(r"^SSH-[\d.]+-OpenSSH_\S+ (Ubuntu|Debian|Raspbian|FreeBSD)", re.I)


def _distro_build(row: dict) -> bool:
    return bool(DISTRO_BUILD.search(_server(row)) or SSH_DISTRO.search(row.get("data") or ""))


def _precondition_holds(cond: str, row: dict, ident: Identity) -> bool:
    if ";" in cond:
        return all(_precondition_holds(c.strip(), row, ident) for c in cond.split(";"))
    if cond == "never":
        return False
    if cond.startswith("apache_version:"):
        lo, hi = (tuple(int(x) for x in v.split(".")) for v in cond.split(":", 1)[1].split("-"))
        m = APACHE_VER.search(_server(row))
        return bool(m) and lo <= tuple(int(x) for x in m.groups()) <= hi
    if cond.startswith("server_matches:"):
        return bool(re.search(cond.split(":", 1)[1], _server(row), re.I))
    if cond == "no_distro_backport":
        return not DISTRO_BUILD.search(_server(row))
    if cond.startswith("page_contains:"):
        http = row.get("http") or {}
        hay = f"{http.get('title') or ''} {http.get('html') or ''}".lower()
        return cond.split(":", 1)[1].lower() in hay
    if cond == "h2_offered":
        return "h2" in ((row.get("ssl") or {}).get("alpn") or [])
    if cond.startswith("html_contains:"):
        return cond.split(":", 1)[1] in ((row.get("http") or {}).get("html") or "")
    if cond.startswith("os_not:"):
        needle = cond.split(":", 1)[1].lower()
        hay = " ".join(str(x) for x in (ident.os, ident.product, row.get("os"), row.get("data", "")[:300]) if x).lower()
        return needle not in hay
    if cond == "service_is:ssh":
        return _service_is_ssh(row)
    return True


class Enricher:
    def __init__(self, ref, cfg: Config):
        self.ref = ref
        self.cfg = cfg
        self.rules = cfg.relevance_rules.get("rules", {})
        self._kev_by_vendor: dict[str, list[set[str]]] = {}
        for e in ref.kev.values():
            self._kev_by_vendor.setdefault(e.vendor.lower(), []).append(_tokens(e.product))
        self._eol = lru_cache(maxsize=200_000)(self._eol_uncached)

    def eol_cache_info(self):
        return self._eol.cache_info()

    def _eol_uncached(self, os_name, product, version, on: date):
        for text, ver in ((os_name, None), (product, version)):
            res = self.ref.eol.lookup(text, ver, on)
            if res[0] is not None:
                return res
        return None, None

    def _kev_family(self, ident: Identity) -> bool:
        if ident.version or not ident.vendor or not ident.product:
            return False
        prod = _tokens(ident.product)
        return any(prod & toks for toks in self._kev_by_vendor.get(ident.vendor.lower(), []))

    def _finding(self, cve: str, v: dict, row: dict, ident: Identity, terms: set[str]) -> CveFinding:
        kev_entry = self.ref.kev.get(cve)
        kev = bool(kev_entry) or bool(v.get("kev"))
        ransomware = (kev_entry.ransomware if kev_entry else v.get("ransomware_campaign") == "Known")
        epss = self.ref.epss.get(cve, (v.get("epss") or 0.0, None))[0]
        relevant, suppressed = True, None
        rule = self.rules.get(cve)
        if rule:
            if not _precondition_holds(rule["require"], row, ident):
                relevant, suppressed = False, rule["require"]
        elif kev_entry and not (_tokens(kev_entry.product) & terms):
            relevant, suppressed = False, "product_mismatch"
        elif not kev and _distro_build(row):
            # version-matched guess on a distro package: distros backport fixes without bumping the version
            relevant, suppressed = False, "distro_backport"
        return CveFinding(cve=cve, cvss=v.get("cvss"), epss=float(epss or 0.0), kev=kev,
                          ransomware=bool(ransomware), relevant=relevant, suppressed_by=suppressed)

    def enrich(self, row: dict, ident: Identity, scan_date: date) -> Enrichment:
        eol, eol_date = self._eol(ident.os, ident.product, ident.version, scan_date)
        terms = _identity_terms(row, ident)
        vulns = row.get("vulns") or {}
        cves = tuple(self._finding(cve, v or {}, row, ident, terms) for cve, v in vulns.items())
        return Enrichment(eol=eol, eol_date=eol_date, cves=cves, kev_family=self._kev_family(ident))
