from pathlib import Path

import pytest

from salesintel.config import load_config
from salesintel.io import slim
from salesintel.pipeline.enrich import Enricher
from salesintel.pipeline.identify import identify, scan_date
from salesintel.pipeline.signals import row_signals
from salesintel.reference.snapshot import ReferenceSnapshot

REF = Path(__file__).parent / "fixtures" / "ref"


@pytest.fixture(scope="module")
def ctx():
    cfg = load_config()
    ref = ReferenceSnapshot.load(REF, cfg)
    return ref, cfg, Enricher(ref, cfg)


def sig(ctx, pilot_by_ip, ip):
    ref, cfg, enr = ctx
    row = slim(pilot_by_ip[ip])
    ident = identify(row, ref.recog, cfg)
    return row_signals(row, ident, enr.enrich(row, ident, scan_date(row)), cfg)


def test_ivu_clock_skew(ctx, pilot_by_ip):
    assert 55 <= sig(ctx, pilot_by_ip, "63.231.92.59")["clock_skew_minutes"].value <= 57


def test_fortigate_clock_skew(ctx, pilot_by_ip):
    assert 24 <= sig(ctx, pilot_by_ip, "186.86.124.125")["clock_skew_minutes"].value <= 26


def test_iqvia_cert_expiring(ctx, pilot_by_ip):
    assert sig(ctx, pilot_by_ip, "162.44.60.14")["cert_days_to_expiry"].value == 27


def test_iqvia_internal_ip_leak(ctx, pilot_by_ip):
    s = sig(ctx, pilot_by_ip, "162.44.60.14")["internal_ip_leak"]
    assert s.value is True and "172.22.96.27" in s.evidence


def test_newark_signals(ctx, pilot_by_ip):
    s = sig(ctx, pilot_by_ip, "208.68.191.7")
    assert s["ransomware_kev"].value is True
    assert s["eol"].value is True
    assert s["uptime_days"].value == 149
    assert "CVE-2019-0604" in s["ransomware_kev"].evidence


def test_ivu_factory_cert(ctx, pilot_by_ip):
    assert sig(ctx, pilot_by_ip, "63.231.92.59")["cert_factory_or_self_signed"].value is True


def test_tls_legacy_ignores_minus_prefixed(ctx, pilot_by_ip):
    s = sig(ctx, pilot_by_ip, "210.61.15.29")["tls_legacy"]
    assert s.value is True and "SSLv3" not in s.evidence


def test_rdp_nla_off(ctx, pilot_by_ip):
    assert sig(ctx, pilot_by_ip, "5.252.167.204")["rdp_nla_off"].value is True


def test_smbv1(ctx, pilot_by_ip):
    assert sig(ctx, pilot_by_ip, "114.33.196.152")["smbv1"].value is True


def test_ike_aggressive(ctx, pilot_by_ip):
    assert sig(ctx, pilot_by_ip, "64.27.67.79")["ike_aggressive"].value is True


def test_fortigate_firmware_age_and_exposure(ctx, pilot_by_ip):
    s = sig(ctx, pilot_by_ip, "186.86.124.125")
    assert 2.4 < s["firmware_age_years"].value < 2.7
    assert s["exposure_class"].value == "edge_security"
    assert s["kev_family"].value is True


def test_every_signal_has_evidence(ctx, pilot_rows):
    ref, cfg, enr = ctx
    for r in pilot_rows:
        row = slim(r)
        ident = identify(row, ref.recog, cfg)
        for s in row_signals(row, ident, enr.enrich(row, ident, scan_date(row)), cfg).values():
            assert s.evidence and len(s.evidence) <= 300


def test_last_modified_on_web_page_is_not_firmware_age(ctx):
    ref, cfg, enr = ctx
    row = {"ip_str": "1.2.3.4", "port": 443, "timestamp": "2026-11-27T00:00:00",
           "http": {"title": "IIS Windows Server", "server": "Microsoft-IIS/10.0",
                    "headers": {"last-modified": "Mon, 25 Jan 2016 10:00:00 GMT"}}}
    ident = identify(row, ref.recog, cfg)
    assert ident.device_class == "web"
    s = row_signals(row, ident, enr.enrich(row, ident, ident.fw_build_date or __import__("datetime").date(2026, 11, 27)), cfg)
    assert "firmware_age_years" not in s


def test_esxi_exposed_is_exposure_signal(ctx):
    ref, cfg, enr = ctx
    row = {"ip_str": "1.2.3.4", "port": 902, "timestamp": "2026-11-27T00:00:00",
           "product": "VMware Authentication Daemon", "data": "220 VMware Authentication Daemon Version 1.10"}
    ident = identify(row, ref.recog, cfg)
    s = row_signals(row, ident, enr.enrich(row, ident, scan_date(row)), cfg)
    assert s["exposure_class"].value == "infra_mgmt"


def _sig_row(ctx, row):
    ref, cfg, enr = ctx
    ident = identify(row, ref.recog, cfg)
    return ident, row_signals(row, ident, enr.enrich(row, ident, scan_date(row)), cfg)


def test_bare_ike_port_is_not_exposure(ctx):
    ident, s = _sig_row(ctx, {"ip_str": "1.2.3.4", "port": 500, "transport": "udp", "timestamp": "2026-11-27T00:00:00",
                              "data": "VPN (IKE)\n\nInitiator SPI: 0a1b\nResponder SPI: 0000\n",
                              "_shodan": {"module": "ike"}})
    assert ident.device_class == "edge_security" and "exposure_class" not in s


def test_unlabelled_ot_port_is_not_exposure(ctx):
    ident, s = _sig_row(ctx, {"ip_str": "1.2.3.4", "port": 1911, "timestamp": "2026-11-27T00:00:00",
                              "data": "\x00\x01garbage", "_shodan": {"module": "fox"}})
    assert "exposure_class" not in s


def test_named_ot_product_on_port_is_exposure(ctx):
    ident, s = _sig_row(ctx, {"ip_str": "1.2.3.4", "port": 1911, "timestamp": "2026-11-27T00:00:00",
                              "product": "Niagara Fox", "data": "fox a 0 -1 fox hello", "_shodan": {"module": "fox"}})
    assert s["exposure_class"].value == "ot"


def test_kev_family_only_for_appliances(ctx):
    from salesintel.models import DeviceClass, Identity
    ref, _, enr = ctx
    e = next(v for v in ref.kev.values() if v.vendor == "Fortinet")
    web = Identity(e.vendor.lower(), e.product, None, None, DeviceClass.WEB)
    edge = Identity(e.vendor.lower(), e.product, None, None, DeviceClass.EDGE_SECURITY)
    assert enr.enrich({"port": 80}, web, scan_date({})).kev_family is False
    assert enr.enrich({"port": 443}, edge, scan_date({})).kev_family is True
