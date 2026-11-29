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


def _apache(ctx, server, cve="CVE-2021-40438"):
    _, _, enr = ctx
    row = {"port": 80, "http": {"server": server, "headers": {"server": server}},
           "vulns": {cve: {"epss": 0.99, "kev": True}}}
    ident = Identity("apache", "HTTPD", None, None, DeviceClass.WEB)
    return finding(enr.enrich(row, ident, SCAN), cve)


def test_40438_not_on_apache_22(ctx):
    assert _apache(ctx, "Apache/2.2.15 (CentOS)").relevant is False


def test_40438_not_on_distro_backport(ctx):
    assert _apache(ctx, "Apache/2.4.37 (Rocky Linux)").relevant is False
    assert _apache(ctx, "Apache/2.4.41 (Ubuntu)").relevant is False


def test_40438_applies_to_unpatched_vanilla(ctx):
    assert _apache(ctx, "Apache/2.4.43 (Win64) OpenSSL/1.1.1g").relevant is True


def test_40438_not_after_fix(ctx):
    assert _apache(ctx, "Apache/2.4.49 (Win64)").relevant is False


def test_jquery_client_side_cve_never_scored(ctx):
    assert _apache(ctx, "nginx", cve="CVE-2020-11023").relevant is False


def test_musl_sshd_cve_never_scored(ctx):
    _, _, enr = ctx
    row = {"port": 22, "data": "SSH-2.0-OpenSSH_9.2p1 Debian-2", "vulns": {"CVE-2026-123158": {"epss": 0.9, "kev": True}}}
    ident = Identity("openbsd", "OpenSSH", "9.2p1", "Debian", DeviceClass.UNKNOWN)
    assert finding(enr.enrich(row, ident, SCAN), "CVE-2026-123158").relevant is False


def test_cwp_cve_needs_cwp_page(ctx):
    assert _apache(ctx, "Apache/2.4.6 (CentOS)", cve="CVE-2026-109619").relevant is False


def test_0190_only_apache_2437(ctx):
    assert _apache(ctx, "Apache/2.4.41", cve="CVE-2019-0190").relevant is False
    assert _apache(ctx, "Apache/2.4.37", cve="CVE-2019-0190").relevant is True


def test_ms15_034_not_on_iis10(ctx):
    assert _apache(ctx, "Microsoft-IIS/10.0", cve="CVE-2015-1635").relevant is False
    assert _apache(ctx, "Microsoft-IIS/8.5", cve="CVE-2015-1635").relevant is True


def test_php_cgi_needs_windows(ctx):
    assert _apache(ctx, "Apache/2.4.58 (Unix) PHP/8.1.2", cve="CVE-2024-4577").relevant is False
    assert _apache(ctx, "Apache/2.4.58 (Win64) PHP/8.1.2", cve="CVE-2024-4577").relevant is True


def test_nginx_resolver_never(ctx):
    assert _apache(ctx, "nginx/1.18.0", cve="CVE-2021-23017").relevant is False


def test_jquery_11022_not_relevant(ctx):
    assert _apache(ctx, "nginx", cve="CVE-2020-11022").relevant is False


def _non_kev(ctx, server, cve="CVE-2021-99999"):
    _, _, enr = ctx
    row = {"port": 80, "http": {"server": server, "headers": {"server": server}}, "vulns": {cve: {"epss": 0.9}}}
    return finding(enr.enrich(row, Identity("apache", "HTTPD", None, None, DeviceClass.WEB), SCAN), cve)


def test_non_kev_cve_suppressed_on_distro_build(ctx):
    f = _non_kev(ctx, "Apache/2.4.37 (Red Hat Enterprise Linux)")
    assert f.relevant is False and f.suppressed_by == "distro_backport"


def test_non_kev_cve_suppressed_on_distro_ssh_banner(ctx):
    _, _, enr = ctx
    row = {"port": 22, "data": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "vulns": {"CVE-2021-99998": {"epss": 0.7}}}
    ident = Identity("openbsd", "OpenSSH", "8.2p1", "Ubuntu", DeviceClass.UNKNOWN)
    assert finding(enr.enrich(row, ident, SCAN), "CVE-2021-99998").relevant is False


def test_non_kev_cve_kept_on_vanilla_build(ctx):
    assert _non_kev(ctx, "Apache/2.4.43 (Win64)").relevant is True


def _eol(ctx, server=None, data=None, os=None, product=None, version=None, port=443, extra=None):
    _, _, enr = ctx
    row = {"port": port, **({"http": {"server": server, "headers": {"server": server}}} if server else {}),
           **({"data": data} if data else {}), **(extra or {})}
    return enr.enrich(row, Identity(None, product, version, os, DeviceClass.WEB), SCAN)


def test_ubuntu_2404_nginx_not_eol(ctx):
    e = _eol(ctx, server="nginx/1.24.0 (Ubuntu)", os="Ubuntu", product="nginx", version="1.24.0")
    assert not e.eol


def test_centos7_apache_package_is_eol(ctx):
    e = _eol(ctx, server="Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips", product="Apache httpd", version="2.4.6")
    assert e.eol and e.eol_subject == "CentOS 7"


def test_ubuntu_1804_ssh_package_is_eol(ctx):
    e = _eol(ctx, data="SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.5\r\n", port=22, product="OpenSSH", version="7.6p1")
    assert e.eol and e.eol_subject == "Ubuntu 18.04"


def test_windows_2008_non_r2_is_eol(ctx):
    e = _eol(ctx, os="Windows Server 2008", product="IIS", version="7.0")
    assert e.eol and "2008" in e.eol_subject


def test_exchange_2016_build_is_eol(ctx):
    e = _eol(ctx, product="Exchange Server", extra={"microsoft_exchange": {"build_number": "15.1.2507.34"}})
    assert e.eol and e.eol_subject == "Exchange Server 2016"


def test_exchange_se_build_not_eol(ctx):
    e = _eol(ctx, product="Exchange Server", extra={"microsoft_exchange": {"build_number": "15.2.2562.17"}})
    assert not e.eol


def _cve(ctx, summary, cve="CVE-2099-0001", kev=False, ident=None, row_extra=None):
    _, _, enr = ctx
    row = {"port": 443, "http": {"server": "Apache/2.4.43 (Win64)"},
           "vulns": {cve: {"epss": 0.9, "kev": kev, "summary": summary}}, **(row_extra or {})}
    return finding(enr.enrich(row, ident or Identity("apache", "HTTPD", "2.4.43", None, DeviceClass.WEB), SCAN), cve)


def test_dos_only_cve_not_exploitable(ctx):
    f = _cve(ctx, "The HTTP/2 protocol allows a denial of service (server resource consumption) because request "
                  "cancellation can reset many streams quickly.")
    assert f.relevant is False and f.suppressed_by == "dos_only"


def test_user_enumeration_cve_not_exploitable(ctx):
    f = _cve(ctx, "OpenSSH through 7.7 is prone to a user enumeration vulnerability due to not delaying bailout.")
    assert f.relevant is False and f.suppressed_by == "info_only"


def test_rce_cve_with_dos_wording_still_relevant(ctx):
    f = _cve(ctx, "A buffer overflow allows remote attackers to cause a denial of service or execute arbitrary code.")
    assert f.relevant is True


def test_kev_suppressed_when_firmware_built_after_kev_listing(ctx):
    from datetime import date as _d
    ref, _, enr = ctx
    cve = next(iter(ref.kev))
    added = ref.kev[cve].date_added
    ident = Identity(ref.kev[cve].vendor.lower(), ref.kev[cve].product, None, None, DeviceClass.EDGE_SECURITY,
                     fw_build_date=_d(added.year + 1, 1, 1))
    row = {"port": 443, "vulns": {cve: {"epss": 0.9, "kev": True, "summary": "remote code execution"}}}
    f = finding(enr.enrich(row, ident, SCAN), cve)
    assert f.relevant is False and f.suppressed_by == "build_after_fix"
