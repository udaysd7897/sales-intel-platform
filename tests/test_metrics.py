import csv
from pathlib import Path

from salesintel.eval.metrics import attribution_metrics, class_metrics, predicted_class
from salesintel.eval.sample import random_sample
from salesintel.models import DropReason, Observation


def _write(p: Path, rows):
    with open(p, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return p


def test_precision_recall_math():
    labels = ["business", "business", "home", "infra", "honeypot", "business"]
    preds = ["business", "home", "home", "infra", "infra", "business"]
    m = class_metrics(labels, preds)
    assert m["business"]["precision"] == 1.0
    assert m["business"]["recall"] == 2 / 3
    assert m["home"]["precision"] == 0.5 and m["home"]["recall"] == 1.0
    assert m["infra"]["precision"] == 0.5
    assert m["honeypot"]["recall"] == 0.0
    assert m["_overall"]["accuracy"] == 4 / 6


def test_attribution_metrics():
    rows = [  # (label_class, owner_domain, pred_key)
        ("business", "acme.com", "acme.com"),
        ("business", "acme.com", "other.com"),
        ("business", "beta.org", None),
        ("business", "", None),            # owner unknown to the labeller: excluded
        ("home", "", None),
    ]
    m = attribution_metrics(rows)
    assert m["precision"] == 0.5          # 1 of 2 predicted keys correct
    assert m["coverage"] == 2 / 3         # 2 of 3 labelled-with-owner business rows got a key


def test_predicted_class_mapping():
    assert predicted_class((DropReason.RESIDENTIAL, "h")) == "home"
    assert predicted_class((DropReason.CONSUMER, "h")) == "home"
    assert predicted_class((DropReason.INFRA, "h")) == "infra"
    assert predicted_class((DropReason.HONEYPOT, "h")) == "honeypot"
    assert predicted_class((DropReason.SANCTIONED, "h")) == "other"
    obs = Observation("f", "h", "1.1.1.1", 80, "tcp", "", None, None, None, None, None, None, None, None, None,
                      "web", None, account_key="acme.com")
    assert predicted_class(obs) == "business"
    obs.account_key = None
    assert predicted_class(obs) == "other"
    obs.device_class = "edge_security"
    assert predicted_class(obs) == "business"


def test_random_sample_reproducible(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text("".join(f'{{"i":{i}}}\n' for i in range(1000)))
    a = random_sample(p, n=20, seed=7)
    b = random_sample(p, n=20, seed=7)
    assert [r["i"] for r in a] == [r["i"] for r in b] and len(a) == 20
    assert len({r["i"] for r in a}) == 20
