from salesintel.config import load_config


def test_caps_match_spec():
    cfg = load_config()
    caps = cfg.scoring["caps"]
    assert caps["exploitable"] == 35
    assert sum(caps[k] for k in ("exploitable", "exposure", "staleness", "neglect", "crypto", "urgency")) == 100


def test_lists_loaded():
    cfg = load_config()
    assert "ir" in cfg.lists["sanctioned"]
    assert "as13335" in cfg.lists["infra_asns"]
    assert not any(x.startswith("#") for x in cfg.lists["sanctioned"])
