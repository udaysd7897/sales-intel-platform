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


def _rdns(ip, host, asn="AS7843"):
    row = {"ip_str": ip, "asn": asn, "org": "Charter", "isp": "Charter", "hostnames": [host]}
    return [c for c in extract_clues(row, load_config()) if c.kind == "rdns_domain"]


def test_zero_padded_octets_ptr_not_clue():
    assert not _rdns("66.24.233.21", "syn-066-024-233-021.res.spectrum.com")


def test_hex_ip_ptr_not_clue():
    assert not _rdns("91.15.223.201", "p5b0fdfc9.dip0.t-ipconnect.de")


def test_partial_octets_ptr_not_clue():
    assert not _rdns("97.177.249.187", "187.sub-97-177-249.myvzw.com")


def test_company_ptr_still_a_clue():
    assert _rdns("208.68.191.7", "nfd.newarkohio.net")


def test_platform_cert_domain_not_clue():
    row = {"ip_str": "1.2.3.4", "asn": "AS8075", "org": "Microsoft", "isp": "Microsoft",
           "ssl": {"cert": {"subject": {"CN": "*.azurecontainerapps.io"}, "issuer": {"O": "Microsoft", "CN": "x"}}}}
    assert not [c for c in extract_clues(row, load_config()) if c.kind == "cert_domain"]


def test_vendor_default_and_ddns_domains_not_clues():
    for cn in ("vigor.draytek.com", "tplinkwifi.net", "fritz.box", "office.synology.me", "www.example.com"):
        row = {"ip_str": "9.9.9.9", "asn": "AS1", "org": "x", "isp": "y",
               "ssl": {"cert": {"subject": {"CN": cn}, "issuer": {"CN": "ca", "O": "Some CA"}}}}
        assert not [c for c in extract_clues(row, load_config()) if c.kind == "cert_domain"], cn


def test_openssl_placeholder_org_not_a_clue():
    row = {"ip_str": "9.9.9.9", "asn": "AS1", "org": "x", "isp": "y",
           "ssl": {"cert": {"subject": {"O": "Internet Widgits Pty Ltd", "CN": "box.selfhost.co"},
                            "issuer": {"CN": "ca", "O": "Some CA"}}}}
    assert not [c for c in extract_clues(row, load_config()) if c.kind in ("cert_org", "cert_domain")]


def test_telco_org_assignment_is_not_customer_clue():
    row = {"org": "British Telecommunications Limited", "isp": "BT", "asn": "AS2856", "ip_str": "81.1.1.1"}
    assert not any(c.kind == "org_assignment" for c in extract_clues(row, load_config()))


def test_listed_provider_org_is_not_own_asn():
    cfg = load_config()
    cfg.lists["provider_orgs"] = frozenset({"videotron ltee"})
    row = {"org": "Videotron Ltee", "isp": "Videotron Ltee", "asn": "AS5769", "ip_str": "24.1.1.1"}
    assert not any(c.kind in ("own_asn", "org_assignment") for c in extract_clues(row, cfg))
