from datetime import date
from pathlib import Path

import pytest

from salesintel.config import load_config
from salesintel.io import slim
from salesintel.models import DeviceClass
from salesintel.pipeline.identify import identify
from salesintel.reference.recog import RecogDB

XML = Path(__file__).parent / "fixtures" / "ref" / "recog" / "xml"


@pytest.fixture(scope="module")
def ctx():
    return RecogDB.load(XML), load_config()


def ident(ctx, pilot_by_ip, ip):
    recog, cfg = ctx
    return identify(slim(pilot_by_ip[ip]), recog, cfg)


def test_fortigate_build_date(ctx, pilot_by_ip):
    i = ident(ctx, pilot_by_ip, "186.86.124.125")
    assert i.device_class == DeviceClass.EDGE_SECURITY
    assert i.fw_build_date == date(2024, 5, 14)
    assert (i.vendor, i.product) == ("fortinet", "fortios")


def test_ivu_is_ot(ctx, pilot_by_ip):
    i = ident(ctx, pilot_by_ip, "63.231.92.59")
    assert i.device_class == DeviceClass.OT
    assert i.product == "i-Vu"


def test_newark_collab(ctx, pilot_by_ip):
    i = ident(ctx, pilot_by_ip, "208.68.191.7")
    assert i.os == "Windows Server 2008 R2"
    assert i.device_class == DeviceClass.COLLABORATION


def test_ps5_consumer(ctx, pilot_by_ip):
    assert ident(ctx, pilot_by_ip, "90.39.144.183").device_class == DeviceClass.CONSUMER


def test_hue_consumer(ctx, pilot_by_ip):
    assert ident(ctx, pilot_by_ip, "212.92.83.73").device_class == DeviceClass.CONSUMER


def test_dahua_cctv(ctx, pilot_by_ip):
    i = ident(ctx, pilot_by_ip, "85.221.196.190")
    assert i.device_class == DeviceClass.CCTV
    assert i.version == "3.210.0002.0"


def test_recog_vendors_recorded(ctx, pilot_by_ip):
    assert "moxa" in ident(ctx, pilot_by_ip, "139.9.44.223").recog_vendors


def test_unknown_row_does_not_crash(ctx):
    recog, cfg = ctx
    i = identify({"port": 4444, "timestamp": "2026-11-27T00:00:00"}, recog, cfg)
    assert i.device_class == DeviceClass.UNKNOWN


def test_ipsec_vpn_is_edge(ctx, pilot_by_ip):
    assert ident(ctx, pilot_by_ip, "64.27.67.79").device_class == DeviceClass.EDGE_SECURITY


def test_database_keyword_on_website_is_web(ctx):
    recog, cfg = ctx
    row = {"port": 443, "timestamp": "2026-11-27T00:00:00", "http": {"title": "MySQL backup portal", "server": "nginx"}}
    assert identify(row, recog, cfg).device_class == DeviceClass.WEB


def test_database_on_db_port_kept(ctx):
    recog, cfg = ctx
    row = {"port": 3306, "timestamp": "2026-11-27T00:00:00", "product": "MySQL", "data": "5.7.33"}
    assert identify(row, recog, cfg).device_class == DeviceClass.DATABASE


def _id(ctx, row):
    recog, cfg = ctx if isinstance(ctx, tuple) else (ctx, load_config())
    return identify(row, recog, cfg)


def test_esxi_auth_daemon_is_infra_mgmt(ctx):
    row = {"port": 902, "product": "VMware Authentication Daemon", "data": "220 VMware Authentication Daemon Version 1.10"}
    assert _id(ctx, row).device_class == DeviceClass.INFRA_MGMT


def test_goanywhere_title_is_infra_mgmt(ctx):
    row = {"port": 443, "http": {"title": "GoAnywhere Web Client - Login", "server": "Apache"}}
    assert _id(ctx, row).device_class == DeviceClass.INFRA_MGMT


def test_synology_is_nas(ctx):
    row = {"port": 5001, "http": {"title": "office - Synology DiskStation", "server": "nginx"}}
    assert _id(ctx, row).device_class == DeviceClass.NAS


def test_company_suffix_plc_is_not_ot(ctx):
    row = {"port": 443, "product": "Pace Micro Technology plc", "http": {"title": "Router", "server": "x"}}
    assert _id(ctx, row).device_class != DeviceClass.OT
