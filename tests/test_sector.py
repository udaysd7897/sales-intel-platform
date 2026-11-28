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
