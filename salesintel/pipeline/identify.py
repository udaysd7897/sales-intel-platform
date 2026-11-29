"""③ Identify: vendor/product/version/OS, device class and firmware build date."""
from __future__ import annotations

import re
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime

from salesintel.config import Config
from salesintel.models import DeviceClass, Identity

ETAG_TS = re.compile(r'^(?:W/)?"?[0-9a-fA-F]+-([0-9a-fA-F]{8})"?$')
MIN_BUILD = date(2005, 1, 1)


def _norm(word: str) -> str:
    return re.sub(r"[^a-z0-9]", "", word.lower())


def scan_date(row: dict) -> date:
    ts = row.get("timestamp")
    try:
        return datetime.fromisoformat(ts).date() if ts else date.today()
    except ValueError:
        return date.today()


def _cpe_vendor_product(row: dict) -> tuple[str | None, str | None, str | None]:
    for c in row.get("cpe23") or []:
        parts = c.split(":")
        if len(parts) >= 5:
            ver = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else None
            return parts[3], parts[4], ver
    return None, None, None


def _build_date(row: dict, today: date) -> date | None:
    headers = (row.get("http") or {}).get("headers") or {}
    etag = headers.get("etag")
    if isinstance(etag, str):
        m = ETAG_TS.match(etag.strip())
        if m:
            d = datetime.fromtimestamp(int(m.group(1), 16), tz=timezone.utc).date()
            if MIN_BUILD <= d <= today:
                return d
    lm = headers.get("last-modified")
    if isinstance(lm, str):
        try:
            d = parsedate_to_datetime(lm).date()
            if MIN_BUILD <= d <= today:
                return d
        except (TypeError, ValueError):
            pass
    bt = (row.get("draytek_vigor") or {}).get("build_time")
    if isinstance(bt, str):
        for fmt in ("%b %d %Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(bt.strip(), fmt).date()
            except ValueError:
                continue
    return None


def _device_class(haystack: str, port, cfg: Config) -> tuple[DeviceClass, bool]:
    """(class, inferred_from_port_only)."""
    dc = cfg.device_classes
    kw = dict(dc.get("keywords", {}))
    kw["consumer"] = sorted(cfg.lists.get("consumer_markers", ()))
    for cls in dc.get("order", []):
        if any(k in haystack for k in kw.get(cls, [])):
            return DeviceClass(cls), False
    for cls, ports in dc.get("ports", {}).items():
        if port in ports:
            return DeviceClass(cls), True
    return DeviceClass.UNKNOWN, False


def identify(row: dict, recog, cfg: Config) -> Identity:
    m = recog.match(row)
    http = row.get("http") or {}
    today = scan_date(row)
    shodan_product = row.get("product")
    sources: list[str] = list(dict.fromkeys(m.get("_sources", [])))

    fav = cfg.favicon_hashes.get("hashes", {}).get(str((http.get("favicon") or {}).get("hash")))
    cpe_v, cpe_p, cpe_ver = _cpe_vendor_product(row)
    if fav:
        vendor, product, version = fav["vendor"], fav["product"], None
        sources.append("favicon_hash")
    elif m.get("service.product") or m.get("service.vendor"):
        vendor, product, version = m.get("service.vendor"), m.get("service.product"), m.get("service.version")
    elif m.get("hw.product") or m.get("hw.vendor"):
        vendor, product, version = m.get("hw.vendor"), m.get("hw.product"), m.get("hw.version")
    elif cpe_p:
        vendor, product, version = cpe_v, cpe_p, cpe_ver or row.get("version")
        sources.append("cpe23")
    elif shodan_product:
        vendor, product, version = shodan_product.split()[0].lower(), shodan_product, row.get("version")
        sources.append("shodan_product")
    else:
        vendor = product = version = None
    os_name = m.get("os.product") if m.get("os.product") not in (None, "Linux", "Windows") else None
    os_name = os_name or row.get("os") or m.get("os.product")

    recog_vendors = frozenset(
        v.split()[0].lower() for k, v in m.items() if k.endswith(".vendor") and isinstance(v, str) and v)
    recog_terms = frozenset(
        w for k, v in m.items() if k.endswith((".vendor", ".product", ".family")) and isinstance(v, str)
        for w in (_norm(x) for x in v.split()) if w)

    header_names = " ".join((http.get("headers") or {}).keys())
    haystack = " ".join(str(x) for x in (
        vendor, product, os_name, shodan_product, " ".join(row.get("cpe23") or []), http.get("title"),
        http.get("server"), m.get("hw.device"), m.get("hw.product"), header_names,
        fav and fav.get("device_class"),
    ) if x).lower()
    by_port = False
    if fav and fav.get("device_class"):
        device_class = DeviceClass(fav["device_class"])
    else:
        device_class, by_port = _device_class(haystack, row.get("port"), cfg)
        protocol_only = (DeviceClass.DATABASE, DeviceClass.REMOTE_ACCESS)
        if (device_class in protocol_only and http
                and row.get("port") not in cfg.device_classes.get("ports", {}).get(device_class.value, [])):
            device_class = DeviceClass.WEB   # a web page mentioning MySQL/VNC is not an exposed database/remote desktop
        if device_class == DeviceClass.UNKNOWN and http:
            device_class = DeviceClass.WEB

    return Identity(
        vendor=vendor, product=product, version=version, os=os_name, device_class=device_class,
        fw_build_date=_build_date(row, today), recog_vendors=recog_vendors,
        shodan_product=shodan_product, sources=tuple(sources), recog_terms=recog_terms, class_by_port=by_port,
    )
