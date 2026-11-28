from pathlib import Path

import pytest

from salesintel.io import slim
from salesintel.reference.recog import RecogDB

XML = Path(__file__).parent / "fixtures" / "ref" / "recog" / "xml"


@pytest.fixture(scope="module")
def db():
    return RecogDB.load(XML)


def m(db, pilot_by_ip, ip):
    return db.match(slim(pilot_by_ip[ip]))


def test_newark_os(db, pilot_by_ip):
    r = m(db, pilot_by_ip, "208.68.191.7")
    assert r["os.product"] == "Windows Server 2008 R2"
    assert r["service.product"] == "IIS"


def test_moxa_contradiction_visible(db, pilot_by_ip):
    assert m(db, pilot_by_ip, "139.9.44.223")["service.vendor"] == "Moxa"


def test_hue_device(db, pilot_by_ip):
    assert m(db, pilot_by_ip, "212.92.83.73")["hw.device"] == "Light Bulb"


def test_checkpoint_firewall(db, pilot_by_ip):
    assert m(db, pilot_by_ip, "41.66.212.34")["hw.device"] == "Firewall"


def test_favicon_md5_used(db, pilot_by_ip):
    # some pilot row matches via favicons.xml after slimming (base64 replaced by md5)
    hits = [ip for ip, r in pilot_by_ip.items() if "favicons.xml" in db.match(slim(r)).get("_sources", [])]
    assert hits
