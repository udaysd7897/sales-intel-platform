"""⑥ Row-level signals, each with a short evidence string naming field + value."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from salesintel.config import Config
from salesintel.models import DeviceClass, Enrichment, Identity, Signal

EXPOSURE_CLASSES = {DeviceClass.OT, DeviceClass.EDGE_SECURITY, DeviceClass.REMOTE_ACCESS,
                    DeviceClass.DATABASE, DeviceClass.CCTV, DeviceClass.COLLABORATION,
                    DeviceClass.INFRA_MGMT, DeviceClass.NAS}
DEFAULT_PAGE = re.compile(r"IIS Windows Server|Apache2 .* Default Page|Welcome to nginx|Test Page for the Apache|"
                          r"It works!", re.I)
LEGACY_TLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
BIGIP = re.compile(r"BIGipServer[^=]*=(\d+)\.\d+\.\d+")
IP_IN_TEXT = re.compile(r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b")
MAX_EVIDENCE = 300


FIRMWARE_CLASSES = {"edge_security", "ot", "cctv", "network", "collaboration"}


def _ev(text: str) -> str:
    return text[:MAX_EVIDENCE]


def _ts(row: dict) -> datetime | None:
    try:
        return datetime.fromisoformat(row["timestamp"]).replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError):
        return None


def _cert_dt(v: str | None) -> datetime | None:
    try:
        return datetime.strptime(v, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc) if v else None
    except ValueError:
        return None


def _bigip_private(cookie: str) -> str | None:
    m = BIGIP.search(cookie)
    if not m:
        return None
    n = int(m.group(1))
    if n >= 2**32:
        return None
    ip = ipaddress.IPv4Address(n.to_bytes(4, "little"))
    return str(ip) if ip.is_private else None


def row_signals(row: dict, ident: Identity, enr: Enrichment, cfg: Config) -> dict[str, Signal]:
    s: dict[str, Signal] = {}

    def add(name, value, evidence):
        s[name] = Signal(name, value, _ev(evidence))

    http = row.get("http") or {}
    headers = http.get("headers") or {}
    ssl = row.get("ssl") or {}
    cert = ssl.get("cert") or {}
    ts = _ts(row)

    if ident.device_class in EXPOSURE_CLASSES and not ident.class_by_port:   # a bare port is not a product
        add("exposure_class", ident.device_class.value,
            f"{ident.vendor or ''} {ident.product or ''} on port {row.get('port')} ({', '.join(ident.sources) or 'banner'})".strip())

    rel = [f for f in enr.cves if f.relevant]
    ransom = [f for f in rel if f.ransomware]
    kev = [f for f in rel if f.kev]
    if ransom:
        add("ransomware_kev", True, f"vulns: {', '.join(f.cve for f in ransom[:3])} (CISA KEV, ransomware use: Known)")
    if kev:
        add("relevant_kev", True, f"vulns: {', '.join(f.cve for f in kev[:3])} (CISA KEV)")
    if rel:
        top = max(rel, key=lambda f: f.epss)
        add("max_relevant_epss", round(top.epss, 4), f"vulns.{top.cve}.epss = {top.epss:.3f}")
    if enr.kev_family:
        add("kev_family", True, f"{ident.vendor} {ident.product} (version hidden) has CISA KEV history")
    if enr.eol:
        add("eol", True, f"{enr.eol_subject or ident.os or ident.product} end of life {enr.eol_date or ''} "
                         f"(endoflife.date)".strip())
    # a web page's Last-Modified is when someone edited a file, not device firmware: devices only
    if ident.fw_build_date and ts and ident.device_class in FIRMWARE_CLASSES:
        age = round((ts.date() - ident.fw_build_date).days / 365.25, 2)
        add("firmware_age_years", age, f"build/last-modified {ident.fw_build_date.isoformat()} (etag/last-modified)")

    if cert:
        subj, issuer = cert.get("subject") or {}, cert.get("issuer") or {}
        if cert.get("expired"):
            add("cert_expired", True, f"ssl.cert.expires = {cert.get('expires')}")
        defaults = cfg.lists.get("vendor_default_certs", ())
        subj_text = f"{subj.get('O', '')} {subj.get('CN', '')}".lower()
        if subj == issuer or "self-signed" in (row.get("tags") or []) or any(d in subj_text for d in defaults):
            add("cert_factory_or_self_signed", True, f"ssl.cert.subject CN={subj.get('CN')} O={subj.get('O')}")
        exp = _cert_dt(cert.get("expires"))
        if exp and ts and not cert.get("expired"):
            add("cert_days_to_expiry", (exp - ts).days, f"ssl.cert.expires = {exp.date().isoformat()}")

    date_hdr = headers.get("date")
    if isinstance(date_hdr, str) and ts:
        try:
            skew = abs((parsedate_to_datetime(date_hdr) - ts).total_seconds()) / 60
            add("clock_skew_minutes", round(skew, 1), f"http.headers.date = {date_hdr} vs scan {row.get('timestamp')}")
        except (TypeError, ValueError):
            pass

    title = http.get("title") or ""
    if DEFAULT_PAGE.search(title) or DEFAULT_PAGE.search((http.get("html") or "")[:2000]):
        add("default_page", True, f"http.title = {title[:80]}")

    versions = [v for v in ssl.get("versions") or [] if not v.startswith("-")]
    legacy = [v for v in versions if v in LEGACY_TLS]
    if legacy:
        add("tls_legacy", True, f"ssl.versions accepts {', '.join(legacy)}")
    bits = (ssl.get("dhparams") or {}).get("bits")
    if isinstance(bits, int) and bits < 2048:
        add("weak_dh", True, f"ssl.dhparams.bits = {bits}")
    if (row.get("isakmp") or {}).get("aggressive"):
        add("ike_aggressive", True, "isakmp.aggressive present (IKE Aggressive Mode answers)")

    data = row.get("data") or ""
    port = row.get("port")
    if port in (25, 587) and "AUTH" in data and "STARTTLS" not in data:
        add("plaintext_auth", True, "SMTP offers AUTH without STARTTLS")
    elif port == 21 and not ssl and "AUTH TLS" not in data:
        add("plaintext_auth", True, "FTP without TLS")

    rdp = row.get("rdp_encryption") or {}
    protos = rdp.get("protocols") or []
    if protos and any("CredSSP" not in p for p in protos):
        add("rdp_nla_off", True, f"rdp_encryption.protocols includes {next(p for p in protos if 'CredSSP' not in p)}")
    if (row.get("smb") or {}).get("smb_version") == 1:
        add("smbv1", True, "smb.smb_version = 1")

    leak = None
    for k, v in headers.items():
        vals = v if isinstance(v, list) else [v]
        for val in vals:
            if not isinstance(val, str):
                continue
            if "cookie" in k.lower():
                leak = leak or _bigip_private(val)
            if k.lower() in ("location", "x-forwarded-for", "x-real-ip"):
                m = IP_IN_TEXT.search(val)
                leak = leak or (m.group(1) if m else None)
    if leak:
        add("internal_ip_leak", True, f"internal address {leak} exposed in response headers")

    if isinstance(row.get("uptime"), (int, float)):
        add("uptime_days", int(row["uptime"] // 1440), f"uptime = {row['uptime']} minutes")
    return s
