import pytest

from salesintel.accounts.sector import rule_sector


@pytest.mark.parametrize("key,expected", [
    ("maine.edu", "education"), ("uq.edu.au", "education"), ("cam.ac.uk", "education"), ("ntust.edu.tw", "education"),
    ("ct.gov", "government"), ("danang.gov.vn", "government"), ("cedsif.gov.mz", "government"),
    ("sat.gob.mx", "government"), ("interieur.gouv.fr", "government"), ("army.mil", "government"),
    ("trt2.jus.br", "government"), ("montreal.ca", None), ("acme.com", None), ("iqvia holdings inc", None),
])
def test_rule_sector(key, expected):
    assert rule_sector(key) == expected


from salesintel.accounts.sector import cert_org_sector


@pytest.mark.parametrize("orgs,expected", [
    (["SPRINGHILL MEMORIAL HOSPITAL"], "healthcare"),
    (["PEREZ LLORCA ABOGADOS SLP."], "legal"),
    (["Protective Industrial Products, Inc"], "manufacturing"),
    (["First Community Credit Union"], "finance"),
    (["Acme Bank", "Acme Hospital"], None),                 # two sectors -> ambiguous
    (["A Clinic", "B Ltd", "C Ltd", "D Ltd"], None),        # > 3 cert orgs -> multi-tenant front door
    (["Acme Widgets Ltd"], None),
])
def test_cert_org_sector(orgs, expected):
    assert cert_org_sector(orgs) == expected


@pytest.mark.parametrize("key,expected", [
    ("cesnet.cz", "telecom"), ("ternet.or.tz", "telecom"), ("sproutfiberinternet.com", "telecom"),
    ("myisp.co.ke", "telecom"), ("acmebroadband.net", "telecom"), ("uni-bonn.de", None), ("stevenson.edu", "education"),
])
def test_provider_sector_from_key(key, expected):
    assert rule_sector(key) == expected
