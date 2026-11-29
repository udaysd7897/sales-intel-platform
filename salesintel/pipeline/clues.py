"""⑤ Attribution clues: who owns this host? (spec §5.1 ⑤, plan Task 8)."""
from __future__ import annotations

import codecs
import re
from functools import lru_cache

import tldextract

from salesintel.config import Config
from salesintel.models import Clue

_TLD = tldextract.TLDExtract(suffix_list_urls=())
ISP_WORDS = re.compile(r"telecom|communications?|broadband|cable|internet|telmex|verizon|comcast|telekom|"
                       r"telecomunica|networks?\b|\bisp\b|mobile|wireless|fib(er|re)|\bnet\b|online|telco|provider", re.I)
GENERIC_ORG = re.compile(r"customer|static|dynamic|pool|subscriber|dsl|addresses|\bip\b|b2c|residential|"
                         r"clients?|users?|broadband|\bpop\b", re.I)
HOSTING_WORDS = re.compile(r"hosting|\bhost|cloud|server|data ?cent(er|re)|\bvps\b|colo", re.I)
GENERIC_TITLES = {"login", "log in", "index", "home", "welcome", "moved", "302 found", "301 moved permanently",
                  "page redirecting", "redirect", "404 not found", "403 forbidden", "directory listing for /"}
PROVIDER_LABEL = re.compile(r"(?=(?:.*\d){4})[a-z0-9]{8,}", re.I)


@lru_cache(maxsize=100_000)
def registrable(name: str | None) -> str | None:
    if not name:
        return None
    name = name.strip().lower().lstrip("*.").rstrip(".")
    ext = _TLD(name)
    if not ext.suffix or not ext.domain:
        return None
    return f"{ext.domain}.{ext.suffix}"


def san_names(data: str) -> list[str]:
    """DNS names from Shodan's escaped DER subjectAltName string."""
    try:
        raw = codecs.escape_decode(data.encode("latin-1", "backslashreplace"))[0]
    except (ValueError, UnicodeError):
        return []
    out, i = [], 0
    while i < len(raw) - 1:
        if raw[i] == 0x82 and raw[i + 1] < 0x80:
            n = raw[i + 1]
            chunk = raw[i + 2:i + 2 + n]
            if len(chunk) == n and all(32 < b < 127 for b in chunk):
                out.append(chunk.decode())
                i += 2 + n
                continue
        i += 1
    return out


def _vendor_default(text: str, cfg: Config) -> bool:
    t = (text or "").lower()
    return any(m in t for m in cfg.lists.get("vendor_default_certs", ()))


def _provider_ptr(host: str, ip: str | None, cfg: Config) -> bool:
    h = host.lower()
    if registrable(h) in cfg.lists.get("infra_domains", frozenset()):
        return True
    if any(re.search(p, h) for p in cfg.lists.get("residential_patterns", ())):
        return True
    if ip and ip.count(".") == 3:
        o = [int(x) for x in ip.split(".")]
        if "".join(map(str, o)) in re.sub(r"\D", "", h) or "".join(f"{x:02x}" for x in o) in h:
            return True
        runs = [int(x) for x in re.findall(r"\d+", h) if len(x) <= 3]
        pairs = {(runs[i], runs[i + 1]) for i in range(len(runs) - 1)}
        for a, b in zip(o, o[1:]):
            if (a, b) in pairs or (b, a) in pairs:
                return True
    return bool(PROVIDER_LABEL.fullmatch(h.split(".")[0]))


def _cert_clues(row: dict, cfg: Config) -> list[Clue]:
    cert = (row.get("ssl") or {}).get("cert") or {}
    if not cert:
        return []
    subj, issuer = cert.get("subject") or {}, cert.get("issuer") or {}
    if _vendor_default(f"{subj.get('O', '')} {subj.get('CN', '')} {issuer.get('O', '')}", cfg):
        return []
    out = []
    org = subj.get("O")
    if org:
        self_signed = subj == issuer or (issuer.get("O") == org)
        out.append(Clue("cert_org", org, "weak" if self_signed else "strong", "ssl.cert.subject.O"))
    names = [subj.get("CN")] if subj.get("CN") else []
    for ext in cert.get("extensions") or []:
        if ext.get("name") == "subjectAltName" and isinstance(ext.get("data"), str):
            names += san_names(ext["data"])
    domains = {d for d in (registrable(n) for n in names) if d}
    if domains and len(domains) <= cfg.scoring["thresholds"]["shared_cert_san_limit"]:
        infra = cfg.lists.get("infra_domains", frozenset())
        out += [Clue("cert_domain", d, "strong", "ssl.cert.subject.CN/SAN") for d in sorted(domains) if d not in infra]
    return out


def _ntlm_clues(row: dict) -> list[Clue]:
    nt = row.get("ntlm") or {}
    out, seen = [], set()
    for f in ("dns_domain_name", "dns_forest_name"):
        d = registrable(nt.get(f))
        if d and d not in seen:
            seen.add(d)
            out.append(Clue("ntlm_domain", d, "strong", f"ntlm.{f}"))
    for f in ("netbios_domain_name", "netbios_computer_name"):
        if nt.get(f):
            out.append(Clue("netbios", nt[f], "weak", f"ntlm.{f}"))
    return out


def extract_clues(row: dict, cfg: Config) -> list[Clue]:
    infra = (row.get("asn") or "").lower() in cfg.lists.get("infra_asns", frozenset())
    out = _cert_clues(row, cfg) + _ntlm_clues(row)
    if infra:
        return out
    ip = row.get("ip_str")
    for host in row.get("hostnames") or []:
        d = registrable(host)
        if d and not _provider_ptr(host, ip, cfg):
            out.append(Clue("rdns_domain", d, "medium", "hostnames"))
    org, isp = (row.get("org") or "").strip(), (row.get("isp") or "").strip()
    # a network operator's name is never the customer (spec: own ASN that is not an ISP / hosting reseller)
    network_org = (not org or ISP_WORDS.search(org) or HOSTING_WORDS.search(org) or GENERIC_ORG.search(org)
                   or org.lower() in cfg.lists.get("provider_orgs", frozenset()))
    if not network_org:
        out.append(Clue("org_assignment" if org != isp else "own_asn", org, "medium", "org" if org != isp else "org=isp"))
    nb = row.get("netbios") or {}
    for name in (nb.get("names") or []) if isinstance(nb, dict) else []:
        val = name.get("name") if isinstance(name, dict) else name
        if val:
            out.append(Clue("netbios", str(val).strip(), "weak", "netbios.names"))
    title = ((row.get("http") or {}).get("title") or "").strip()
    if title and title.lower() not in GENERIC_TITLES and len(title) <= 120:
        out.append(Clue("html_text", title, "weak", "http.title"))
    return out


def has_customer_clue(clues: list[Clue]) -> bool:
    return any(c.strength in ("strong", "medium") for c in clues)


def footprint_names(raw: dict) -> set[tuple[str, str, str]]:
    """(registrable domain, fqdn, /24) for every DNS name a row reveals, dropped rows included.

    Size proxy (missed-signals review #2): a company's estate behind CDNs/clouds is invisible to host counts
    but its names still appear in hostnames and certificates."""
    ip = str(raw.get("ip_str") or "")
    net = ip.rsplit(".", 1)[0] if "." in ip else ip.rsplit(":", 4)[0]
    names = list(raw.get("hostnames") or [])
    cert = ((raw.get("ssl") or {}).get("cert")) or {}
    if (cert.get("subject") or {}).get("CN"):
        names.append(cert["subject"]["CN"])
    for ext in cert.get("extensions") or []:
        if ext.get("name") == "subjectAltName" and isinstance(ext.get("data"), str):
            names += san_names(ext["data"])
    out = set()
    for n in names:
        if not isinstance(n, str):
            continue
        fq = n.strip().lower().lstrip("*.").rstrip(".")
        d = registrable(fq)
        if d:
            out.add((d, fq, net))
    return out
