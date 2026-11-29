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


DOS_WORDS = re.compile(r"denial[- ]of[- ]service|\bdos\b|resource (consumption|exhaustion)|\bcrash|"
                       r"infinite loop|excessive (cpu|memory)", re.I)
COMPROMISE_WORDS = re.compile(r"execut|bypass|escalat|inject|traversal|arbitrary (file|code|command)|"
                              r"disclos|read (arbitrary|sensitive)|write|xss|cross-site|ssrf|takeover|"
                              r"authenticat|privilege|overflow|memory (leak|disclosure)|smuggl|spoof|hijack", re.I)
INFO_ONLY = re.compile(r"user(name)? enumeration|enumerate (valid )?user", re.I)
FIRMWARE_CLASSES = {"edge_security", "ot", "cctv", "network", "collaboration", "infra_mgmt"}


def _impact(summary: str) -> str | None:
    """'dos_only' / 'info_only' when Shodan's CVE summary describes no compromise path, else None."""
    if INFO_ONLY.search(summary) and not COMPROMISE_WORDS.search(INFO_ONLY.sub("", summary)):
        return "info_only"
    if DOS_WORDS.search(summary) and not COMPROMISE_WORDS.search(summary):
        return "dos_only"
    return None


def _exchange_cycle(build: str) -> str | None:
    """Exchange build -> product cycle: 15.0 = 2013, 15.1 = 2016, 15.2 < 2562 = 2019, 15.2.2562+ = SE."""
    parts = [int(x) for x in re.findall(r"\d+", build)[:3]]
    if len(parts) < 2:
        return None
    major = tuple(parts[:2])
    if major == (15, 2):
        return "subscription" if len(parts) > 2 and parts[2] >= 2562 else "2019"
    return {(15, 1): "2016", (15, 0): "2013", (14, 3): "2010", (14, 2): "2010", (14, 1): "2010",
            (14, 0): "2010", (8, 3): "2007", (8, 2): "2007", (8, 1): "2007", (8, 0): "2007"}.get(major)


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
        self._pkgs = [(re.compile(p["match"], re.I), p["slug"], str(p["cycle"]), p["label"])
                      for p in cfg.distro_packages.get("pkg", [])]

    def eol_cache_info(self):
        return self._eol.cache_info()

    def _eol_uncached(self, os_name, product, version, on: date, banner: str, distro: bool, exch_build: str):
        """(eol, eol_date, subject). Order: distro package -> Exchange build -> OS -> upstream product.

        A distro-tagged build is patched by the distro, so the upstream branch's EOL never applies to it."""
        for rx, slug, cycle, label in self._pkgs:
            if rx.search(banner):
                eol, d = self.ref.eol.release(slug, cycle, on)
                return eol, d, label
        if exch_build:
            cycle = _exchange_cycle(exch_build)
            if cycle:
                eol, d = self.ref.eol.release("msexchange", cycle, on)
                return eol, d, f"Exchange Server {cycle}"
        candidates = [(os_name, None)] if distro else [(os_name, None), (product, version)]
        for text, ver in candidates:
            eol, d = self.ref.eol.lookup(text, ver, on)
            if eol is not None:
                return eol, d, " ".join(x for x in (text, ver) if x)
        return None, None, None

    def _kev_family(self, ident: Identity) -> bool:
        if ident.version or not ident.vendor or not ident.product:
            return False
        if ident.device_class.value not in FIRMWARE_CLASSES | {"nas"}:   # appliances hide versions; runtimes don't count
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
        impact = _impact(v.get("summary") or "")
        built = ident.fw_build_date
        if impact:   # a crash or a username leak is not a compromise path
            relevant, suppressed = False, impact
        elif (kev_entry and kev_entry.date_added and built and ident.device_class.value in FIRMWARE_CLASSES
              and built > kev_entry.date_added):
            relevant, suppressed = False, "build_after_fix"   # firmware built after CISA listed it: likely patched
        elif rule:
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
        banner = f"{_server(row)} {(row.get('data') or '').splitlines()[0] if row.get('data') else ''}"
        exch = (row.get("microsoft_exchange") or {}).get("build_number") or \
            ((row.get("http") or {}).get("headers") or {}).get("x-owa-version") or ""
        eol, eol_date, subject = self._eol(ident.os, ident.product, ident.version, scan_date, banner,
                                           _distro_build(row), str(exch))
        terms = _identity_terms(row, ident)
        vulns = row.get("vulns") or {}
        cves = tuple(self._finding(cve, v or {}, row, ident, terms) for cve, v in vulns.items())
        return Enrichment(eol=eol, eol_date=eol_date, cves=cves, kev_family=self._kev_family(ident),
                          eol_subject=subject if eol else None)
