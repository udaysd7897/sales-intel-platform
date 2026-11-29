from salesintel.accounts.score import FitEvidence, HostView, score_account, talking_points
from salesintel.config import load_config
from salesintel.models import Signal

CFG = load_config()


def S(**kw):
    return {k: Signal(k, v, f"{k} evidence") for k, v in kw.items()}


def host(i, dc, **sig):
    return HostView(f"10.0.0.{i}:443/tcp", dc, S(**sig))


FIT_NEWARK = FitEvidence(own_asn=False, org_ne_isp=True, ov_ev_cert=False, business_device=True,
                         attributed_domain=True, priority_sector=False)
NO_FIT = FitEvidence(False, False, False, False, False, False)


def test_newark_like():
    sc = score_account([host(1, "collaboration", exposure_class="collaboration", ransomware_kev=True, eol=True)],
                       FIT_NEWARK, CFG, account_key="newarkohio.net", confidence="high")
    assert sc.need == 60
    assert sc.fit == 0.55
    assert sc.rank_score == 33.0
    assert sc.account_key == "newarkohio.net" and sc.confidence == "high"


def test_caps_hold():
    sig = dict(exposure_class="ot", ransomware_kev=True, relevant_kev=True, max_relevant_epss=0.99, kev_family=True,
               eol=True, firmware_age_years=9.0, cert_expired=True, cert_factory_or_self_signed=True,
               clock_skew_minutes=500.0, default_page=True, tls_legacy=True, weak_dh=True, rdp_nla_off=True,
               cert_days_to_expiry=3)
    sc = score_account([host(1, "ot", **sig)], NO_FIT, CFG)
    assert sc.need <= 100
    by_cat = {}
    for r in sc.reasons:
        by_cat[r.category] = by_cat.get(r.category, 0) + r.points
    for cat, pts in by_cat.items():
        assert pts <= CFG.scoring["caps"][cat]


def test_large_company_not_rewarded_for_size():
    hosts = [host(i, "web", tls_legacy=True) for i in range(30)]
    assert score_account(hosts, NO_FIT, CFG).need == 5


def test_breadth_capped():
    hosts = [host(i, "database", exposure_class="database") for i in range(30)]
    assert score_account(hosts, NO_FIT, CFG).need == 20 + 5


def test_reasons_traceable():
    sc = score_account([host(1, "edge_security", exposure_class="edge_security", kev_family=True,
                             firmware_age_years=2.5, clock_skew_minutes=25.0, cert_factory_or_self_signed=True)],
                       NO_FIT, CFG)
    assert sc.need == 10 + 20 + 5 + 5 + 5
    assert all(r.host_id and r.field for r in sc.reasons)
    assert round(sum(r.points for r in sc.reasons), 6) == sc.need


def test_small_clock_skew_ignored():
    assert score_account([host(1, "web", clock_skew_minutes=3.0)], NO_FIT, CFG).need == 0


def test_cert_expiring_urgency():
    sc = score_account([host(1, "web", cert_days_to_expiry=27)], NO_FIT, CFG)
    assert sc.need == 5 and sc.reasons[0].category == "urgency"


def test_fit_capped_at_one():
    fit = FitEvidence(True, True, True, True, True, True)
    assert score_account([host(1, "web")], fit, CFG).fit == 1.0


def test_zero_reason_account():
    sc = score_account([host(1, "web")], NO_FIT, CFG)
    assert sc.need == 0 and sc.reasons == () and talking_points(sc) == []


def test_talking_points_top3():
    sc = score_account([host(1, "collaboration", exposure_class="collaboration", ransomware_kev=True, eol=True,
                             tls_legacy=True)], FIT_NEWARK, CFG)
    tps = talking_points(sc)
    assert len(tps) == 3 and "ransomware" in tps[0].lower()


def test_large_footprint_penalised():
    fit = FitEvidence(own_asn=False, org_ne_isp=True, ov_ev_cert=False, business_device=True,
                      attributed_domain=True, priority_sector=False, large_footprint=True)
    sc = score_account([host(1, "collaboration", exposure_class="collaboration")], fit, CFG)
    assert sc.fit == 0.05


def test_fit_never_negative():
    fit = FitEvidence(False, False, False, False, False, False, large_footprint=True)
    assert score_account([host(1, "web")], fit, CFG).fit == 0


def test_provider_sector_penalised():
    fit = FitEvidence(own_asn=False, org_ne_isp=True, ov_ev_cert=False, business_device=True,
                      attributed_domain=True, priority_sector=False, provider_sector=True)
    assert score_account([host(1, "web")], fit, CFG).fit == 0.05


def test_footprint_threshold_is_30_hosts():
    assert CFG.scoring["fit"]["large_footprint_hosts"] == 30


def test_llm_not_business_zero_fit():
    fit = FitEvidence(True, True, True, True, True, True, not_business=True)
    assert score_account([host(1, "web")], fit, CFG).fit == 0


def test_large_footprint_counts_distinct_ips_not_rows():
    import pandas as pd
    from salesintel.accounts.reduce_run import _fit_evidence
    from salesintel.config import load_config
    rows = pd.DataFrame({"attribution_clues": ["[]"] * 40, "device_class": ["web"] * 40,
                         "ip": ["1.2.3.4"] * 40})
    assert _fit_evidence("acme.com", rows, None, load_config()).large_footprint is False
