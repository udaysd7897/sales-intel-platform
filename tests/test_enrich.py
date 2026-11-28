from datetime import date
from pathlib import Path

import pytest

from salesintel.config import load_config
from salesintel.io import slim
from salesintel.models import DeviceClass, Identity
from salesintel.pipeline.enrich import Enricher
from salesintel.pipeline.identify import identify
from salesintel.reference.snapshot import ReferenceSnapshot

REF = Path(__file__).parent / "fixtures" / "ref"
SCAN = date(2026, 11, 27)


@pytest.fixture(scope="module")
def ctx():
    cfg = load_config()
    ref = ReferenceSnapshot.load(REF, cfg)
    return ref, cfg, Enricher(ref, cfg)


def enrich_ip(ctx, pilot_by_ip, ip):
    ref, cfg, enr = ctx
    row = slim(pilot_by_ip[ip])
    return enr.enrich(row, identify(row, ref.recog, cfg), SCAN)


def finding(e, cve):
    return next(f for f in e.cves if f.cve == cve)


def test_newark_ransomware_relevant(ctx, pilot_by_ip):
    e = enrich_ip(ctx, pilot_by_ip, "208.68.191.7")
    f = finding(e, "CVE-2019-0604")
    assert f.ransomware and f.relevant and f.kev
    assert e.eol is True


def test_http2_suppressed_without_h2(ctx):
    _, _, enr = ctx
    row = {"port": 443, "ssl": {"alpn": []}, "timestamp": "2026-11-27T00:00:00",
           "vulns": {"CVE-2023-44487": {"epss": 0.9, "kev": True, "cvss": 7.5}}}
    ident = Identity("f5", "nginx", "1.22.1", None, DeviceClass.WEB)
    f = finding(enr.enrich(row, ident, SCAN), "CVE-2023-44487")
    assert f.relevant is False and f.suppressed_by == "h2_offered"


def test_http2_relevant_with_h2(ctx):
    _, _, enr = ctx
    row = {"port": 443, "ssl": {"alpn": ["h2", "http/1.1"]},
           "vulns": {"CVE-2023-44487": {"epss": 0.9, "kev": True}}}
    ident = Identity("f5", "nginx", "1.22.1", None, DeviceClass.WEB)
    assert finding(enr.enrich(row, ident, SCAN), "CVE-2023-44487").relevant is True


def test_grafana_flag_suppressed(ctx, pilot_by_ip):
    f = finding(enrich_ip(ctx, pilot_by_ip, "38.188.186.6"), "CVE-2024-9264")
    assert f.relevant is False and f.suppressed_by.startswith("html_contains")


def test_kev_product_mismatch_suppressed(ctx):
    _, _, enr = ctx
    row = {"port": 80, "vulns": {"CVE-2019-0604": {"epss": 0.99, "kev": True}}}
    ident = Identity("apache", "HTTPD", "2.4.16", None, DeviceClass.WEB)
    f = finding(enr.enrich(row, ident, SCAN), "CVE-2019-0604")
    assert f.relevant is False and f.suppressed_by == "product_mismatch"


def test_fortigate_kev_family(ctx, pilot_by_ip):
    assert enrich_ip(ctx, pilot_by_ip, "186.86.124.125").kev_family is True


def test_versioned_product_not_kev_family(ctx, pilot_by_ip):
    assert enrich_ip(ctx, pilot_by_ip, "208.68.191.7").kev_family is False


def test_enrich_cache_hits(ctx):
    _, _, enr = ctx
    ident = Identity("x", "CentOS", "7", "CentOS", DeviceClass.WEB)
    enr.enrich({"port": 1}, ident, SCAN)
    enr.enrich({"port": 2}, ident, SCAN)
    assert enr.eol_cache_info().hits >= 1
