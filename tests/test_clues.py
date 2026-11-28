from salesintel.config import load_config
from salesintel.io import slim
from salesintel.pipeline.clues import extract_clues, has_customer_clue, san_names


def clues(pilot_by_ip, ip):
    return extract_clues(slim(pilot_by_ip[ip]), load_config())


def test_san_names_decoded():
    data = '0"\\x82\\x10*.newarkohio.net\\x82\\x0enewarkohio.net'
    assert san_names(data) == ["*.newarkohio.net", "newarkohio.net"]


def test_newark_strong_clues(pilot_by_ip):
    cs = clues(pilot_by_ip, "208.68.191.7")
    strong = [c for c in cs if c.strength == "strong"]
    assert {c.value for c in strong} == {"newarkohio.net"}
    assert len({c.kind for c in strong}) >= 2


def test_iqvia_ov(pilot_by_ip):
    cs = clues(pilot_by_ip, "162.44.60.14")
    assert any(c.kind == "cert_org" and c.value == "IQVIA Holdings Inc" and c.strength == "strong" for c in cs)
    assert any(c.kind == "cert_domain" and c.value == "iqvia.com" for c in cs)


def test_fortigate_factory_cert_ignored(pilot_by_ip):
    cs = clues(pilot_by_ip, "186.86.124.125")
    assert not [c for c in cs if c.strength in ("strong", "medium")]
    assert not has_customer_clue(cs)


def test_ivu_default_cert_ignored(pilot_by_ip):
    assert not [c for c in clues(pilot_by_ip, "63.231.92.59") if c.kind == "cert_org"]


def test_cloudflare_infra_no_customer_clue(pilot_by_ip):
    assert not has_customer_clue(clues(pilot_by_ip, "1.0.0.1"))


def test_isp_generated_ptr_not_a_clue(pilot_by_ip):
    # dynamic-ip-18686124125.cable.net.co / S010618c24161ace1.no.shawcable.net are provider PTRs
    for ip in ("186.86.124.125", "70.67.192.241"):
        assert not [c for c in clues(pilot_by_ip, ip) if c.kind == "rdns_domain"]


def test_shared_hosting_cert_skipped():
    sans = "".join(f"\\x82\\x0cshop{i:02d}-a.com" for i in range(40))
    row = {"ip_str": "5.6.7.8", "asn": "AS1", "org": "x", "isp": "x",
           "ssl": {"cert": {"subject": {"CN": "shop00-a.com"}, "issuer": {"CN": "R3", "O": "Let's Encrypt"},
                            "extensions": [{"name": "subjectAltName", "data": "0\\x82" + sans}]}}}
    assert not [c for c in extract_clues(row, load_config()) if c.kind == "cert_domain"]
