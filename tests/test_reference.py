from datetime import date
from pathlib import Path

from salesintel.config import load_config
from salesintel.reference.feeds import EolIndex, load_epss, load_kev

REF = Path(__file__).parent / "fixtures" / "ref"
SCAN = date(2026, 11, 27)


def _eol():
    return EolIndex.load(REF / "eol" / "products", load_config().eol_map)


def test_kev_ransomware_flag():
    kev = load_kev(REF / "kev.json")
    assert kev["CVE-2019-0604"].ransomware is True
    assert kev["CVE-2023-44487"].ransomware is False
    assert kev["CVE-2019-0604"].product == "SharePoint"


def test_epss_parses():
    score, pct = load_epss(REF / "epss.csv.gz")["CVE-2019-0604"]
    assert 0 <= score <= 1 and 0 <= pct <= 1


def test_eol_windows_2008r2():
    assert _eol().lookup("Windows Server 2008 R2", None, SCAN)[0] is True


def test_eol_centos7():
    assert _eol().lookup("CentOS", "7", SCAN) == (True, date(2024, 6, 30))


def test_eol_grafana_prefix_cycle():
    eol, _ = _eol().lookup("Grafana", "13.3.2", SCAN)
    assert eol is False


def test_eol_apache_24_not_eol():
    assert _eol().lookup("Apache", "2.4.16", SCAN) == (False, None)


def test_eol_unknown_product():
    assert _eol().lookup("Acme Widget", "1.0", SCAN) == (None, None)


def test_snapshot_loads_fixture():
    from salesintel.reference.snapshot import ReferenceSnapshot
    snap = ReferenceSnapshot.load(REF, load_config())
    assert "CVE-2019-0604" in snap.kev and snap.recog.dbs
