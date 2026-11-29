from pathlib import Path

import pytest

from salesintel.config import load_config
from salesintel.io import slim
from salesintel.models import DropReason
from salesintel.pipeline.clues import extract_clues, has_customer_clue
from salesintel.pipeline.filters import classify_noise
from salesintel.pipeline.identify import identify
from salesintel.reference.recog import RecogDB

XML = Path(__file__).parent / "fixtures" / "ref" / "recog" / "xml"


@pytest.fixture(scope="module")
def ctx():
    return RecogDB.load(XML), load_config()


def drop(ctx, pilot_by_ip, ip, clue=None):
    recog, cfg = ctx
    row = slim(pilot_by_ip[ip])
    if clue is None:
        clue = has_customer_clue(extract_clues(row, cfg))
    return classify_noise(row, identify(row, recog, cfg), cfg, clue)


CASES = [
    ("1.0.0.1", False, DropReason.INFRA),
    ("212.92.83.73", False, DropReason.CONSUMER),
    ("90.39.144.183", False, DropReason.CONSUMER),
    ("2.181.48.4", False, DropReason.SANCTIONED),
    ("85.221.196.190", False, DropReason.RESIDENTIAL),
    ("139.9.44.223", False, DropReason.HONEYPOT),
    ("3.11.68.121", False, DropReason.HONEYPOT),
    ("192.236.187.90", False, DropReason.HOSTILE),
    ("186.86.124.125", False, None),   # business device overrides residential-looking line
    ("208.68.191.7", True, None),
    ("162.44.60.14", True, None),
]


@pytest.mark.parametrize("ip,_clue,expected", CASES)
def test_pilot_scenarios(ctx, pilot_by_ip, ip, _clue, expected):
    assert drop(ctx, pilot_by_ip, ip) == expected


def test_isp_contradiction_not_honeypot(ctx, pilot_by_ip):
    # Shodan says Linksys, Recog says OpenSSH, but on an ISP (RailTel), not a cloud: Shodan is just wrong.
    assert drop(ctx, pilot_by_ip, "36.255.14.35", False) != DropReason.HONEYPOT


def test_honeypot_tag(ctx, pilot_by_ip):
    assert drop(ctx, pilot_by_ip, "60.205.134.118", False) == DropReason.HONEYPOT


def test_customer_clue_keeps_cloud_workload(ctx):
    recog, cfg = ctx
    row = {"ip_str": "52.1.2.3", "port": 443, "asn": "AS14618", "org": "Amazon.com", "isp": "Amazon.com",
           "http": {"title": "Acme portal"}, "timestamp": "2026-11-27T00:00:00"}
    assert classify_noise(row, identify(row, recog, cfg), cfg, True) is None


def test_cdn_dropped_even_with_customer_cert(ctx):
    recog, cfg = ctx
    row = {"ip_str": "45.60.1.1", "port": 443, "asn": "AS19551", "org": "Incapsula Inc", "isp": "Incapsula Inc",
           "http": {"title": "Acme"}, "timestamp": "2026-11-27T00:00:00"}
    assert classify_noise(row, identify(row, recog, cfg), cfg, True) == DropReason.INFRA


def test_hosting_asn_without_clue_is_infra(ctx):
    recog, cfg = ctx
    row = {"ip_str": "149.248.1.1", "port": 8080, "asn": "AS40509", "org": "Fly.io, Inc.", "isp": "Fly.io, Inc.",
           "timestamp": "2026-11-27T00:00:00"}
    assert classify_noise(row, identify(row, recog, cfg), cfg, False) == DropReason.INFRA


def _cloud_row(**kw):
    return {"ip_str": "35.221.196.215", "asn": "AS396982", "org": "Google LLC", "isp": "Google LLC",
            "cloud": {"provider": "Google"}, "location": {"country_code": "US"}, **kw}


def _ident(**kw):
    from salesintel.models import DeviceClass, Identity
    base = dict(vendor=None, product=None, version=None, os=None, device_class=DeviceClass.WEB)
    return Identity(**{**base, **kw})


def test_openssh_on_gcp_is_not_honeypot():
    row = _cloud_row(port=22, product="OpenSSH", data="SSH-2.0-OpenSSH_9.9")
    ident = _ident(vendor="OpenBSD", product="OpenSSH", recog_vendors=frozenset({"openbsd"}),
                   recog_terms=frozenset({"openbsd", "openssh"}), sources=("ssh_banners.xml",))
    assert classify_noise(row, ident, load_config(), True) != DropReason.HONEYPOT


def test_cloudfront_is_not_honeypot():
    row = _cloud_row(port=80, product="CloudFront httpd")
    ident = _ident(vendor="Amazon", product="CloudFront Load Balancer", recog_vendors=frozenset({"amazon"}),
                   recog_terms=frozenset({"amazon", "cloudfront", "load", "balancer"}),
                   sources=("http_servers.xml",))
    assert classify_noise(row, ident, load_config(), True) != DropReason.HONEYPOT


def test_xpoweredby_only_match_is_not_contradiction():
    row = _cloud_row(port=443, product="Apache httpd")
    ident = _ident(vendor="PHP", product="PHP", recog_vendors=frozenset({"php"}), recog_terms=frozenset({"php"}),
                   sources=("http_xpoweredby.xml",))
    assert classify_noise(row, ident, load_config(), True) != DropReason.HONEYPOT


def test_two_server_products_on_one_port_is_honeypot():
    row = _cloud_row(port=443, product="Sophos UTM")
    ident = _ident(vendor="Moxa", product="NPort", recog_vendors=frozenset({"moxa"}),
                   recog_terms=frozenset({"moxa", "nport"}), sources=("http_servers.xml",))
    assert classify_noise(row, ident, load_config(), True) == DropReason.HONEYPOT


def test_wordpress_with_12_components_is_not_honeypot():
    comps = {c: {} for c in ["WordPress", "PHP", "MySQL", "jQuery", "jQuery Migrate", "Google Analytics",
                             "Google Tag Manager", "Contact Form 7", "Lightbox", "Font Awesome", "Bootstrap", "Yoast"]}
    row = _cloud_row(port=443, product=None, http={"components": comps, "server": "nginx"},
                     cpe23=["cpe:2.3:a:wordpress:wordpress", "cpe:2.3:a:php:php", "cpe:2.3:a:jquery:jquery"])
    assert classify_noise(row, _ident(), load_config(), True) != DropReason.HONEYPOT


def test_tr069_home_gateway_is_consumer():
    row = {"ip_str": "106.70.115.116", "port": 7547, "asn": "AS4804", "org": "Optus", "isp": "Optus",
           "location": {"country_code": "AU"}, "data": "HTTP/1.1 401 Unauthorized\r\nServer: gSOAP/2.8\r\n"}
    assert classify_noise(row, _ident(device_class=__import__("salesintel.models").models.DeviceClass.UNKNOWN),
                          load_config(), True) == DropReason.CONSUMER
