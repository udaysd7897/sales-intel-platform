"""Measurement: pipeline predictions vs human-reviewed labels.

CLI:
  python -m salesintel.eval.metrics sample   --input FILE --n 200          -> data/labels/sample_rows.jsonl + labels.csv template
  python -m salesintel.eval.metrics predict  --ref DIR                     -> data/labels/predictions.csv
  python -m salesintel.eval.metrics compute  --db data/out/app.duckdb      -> metrics table + printout
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from salesintel.models import DeviceClass, DropReason, Observation

LABEL_DIR = Path("data/labels")
CLASSES = ("business", "home", "infra", "honeypot", "other")
BUSINESS_CLASSES = {DeviceClass.EDGE_SECURITY.value, DeviceClass.OT.value, DeviceClass.COLLABORATION.value,
                    DeviceClass.DATABASE.value, DeviceClass.REMOTE_ACCESS.value, DeviceClass.CCTV.value,
                    DeviceClass.MAIL.value, DeviceClass.INFRA_MGMT.value}


def predicted_class(out) -> str:
    if isinstance(out, Observation):
        if out.account_key or out.device_class in BUSINESS_CLASSES:
            return "business"
        return "other"
    reason = out[0]
    return {DropReason.RESIDENTIAL: "home", DropReason.CONSUMER: "home", DropReason.INFRA: "infra",
            DropReason.HONEYPOT: "honeypot"}.get(reason, "other")


def class_metrics(labels: list[str], preds: list[str]) -> dict:
    out = {}
    for c in CLASSES:
        tp = sum(1 for l, p in zip(labels, preds) if l == c and p == c)
        pp = sum(1 for p in preds if p == c)
        lp = sum(1 for l in labels if l == c)
        out[c] = {"precision": tp / pp if pp else None, "recall": tp / lp if lp else None, "support": lp}
    out["_overall"] = {"accuracy": sum(l == p for l, p in zip(labels, preds)) / len(labels) if labels else None,
                       "n": len(labels)}
    return out


def attribution_metrics(rows: list[tuple[str, str, str | None]]) -> dict:
    """rows: (label_class, owner_domain, predicted_key). Only business rows with a known owner count."""
    rel = [(o.strip().lower(), (k or "").strip().lower()) for c, o, k in rows if c == "business" and o and o.strip()]
    predicted = [(o, k) for o, k in rel if k]
    return {"precision": sum(o == k for o, k in predicted) / len(predicted) if predicted else None,
            "coverage": len(predicted) / len(rel) if rel else None, "n_with_owner": len(rel)}


# ---- CLI ---------------------------------------------------------------------------------
def _cmd_sample(a):
    from salesintel.eval.sample import random_sample
    from salesintel.io import slim
    LABEL_DIR.mkdir(parents=True, exist_ok=True)
    rows = random_sample(Path(a.input), n=a.n, seed=a.seed)
    with open(LABEL_DIR / "sample_rows.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(slim(r), default=str) + "\n")
    with open(LABEL_DIR / "labels.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["row_id", "ip", "port", "label_class", "owner_domain", "sector", "risky", "labeller",
                    "reviewed_by", "notes"])
        for r in rows:
            w.writerow([r["_row_id"], r.get("ip_str") or r.get("ipv6"), r.get("port"), "", "", "", "", "", "", ""])
    print(f"sampled {len(rows)} rows -> {LABEL_DIR}")


def _cmd_predict(a):
    from salesintel.config import load_config
    from salesintel.pipeline.enrich import Enricher
    from salesintel.pipeline.map_run import process_row
    from salesintel.reference.snapshot import ReferenceSnapshot
    cfg = load_config()
    ref = ReferenceSnapshot.load(Path(a.ref), cfg)
    enr = Enricher(ref, cfg)
    with open(LABEL_DIR / "predictions.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["row_id", "pred_class", "pred_key", "drop_reason", "device_class"])
        for line in open(LABEL_DIR / "sample_rows.jsonl"):
            r = json.loads(line)
            out = process_row(r, ref, enr, cfg, "sample")
            if isinstance(out, Observation):
                w.writerow([r["_row_id"], predicted_class(out), out.account_key or "", "", out.device_class])
            else:
                w.writerow([r["_row_id"], predicted_class(out), "", out[0].value, ""])


def _cmd_compute(a):
    import duckdb
    labels = {r["row_id"]: r for r in csv.DictReader(open(LABEL_DIR / "labels.csv")) if r["label_class"]}
    preds = {r["row_id"]: r for r in csv.DictReader(open(LABEL_DIR / "predictions.csv"))}
    ids = [i for i in labels if i in preds]
    reviewed = sum(1 for i in ids if labels[i]["reviewed_by"].strip())
    cm = class_metrics([labels[i]["label_class"] for i in ids], [preds[i]["pred_class"] for i in ids])
    am = attribution_metrics([(labels[i]["label_class"], labels[i]["owner_domain"], preds[i]["pred_key"] or None)
                              for i in ids])
    confusion = Counter((labels[i]["label_class"], preds[i]["pred_class"]) for i in ids)
    rows = [("labelled_rows", len(ids), f"{reviewed} human-reviewed")]
    for c in CLASSES:
        for k in ("precision", "recall"):
            if cm[c][k] is not None:
                rows.append((f"{c}_{k}", round(cm[c][k], 3), f"support={cm[c]['support']}"))
    rows.append(("class_accuracy", round(cm["_overall"]["accuracy"], 3), ""))
    if am["precision"] is not None:
        rows.append(("attribution_precision", round(am["precision"], 3), f"n_with_owner={am['n_with_owner']}"))
    if am["coverage"] is not None:
        rows.append(("attribution_coverage", round(am["coverage"], 3), ""))
    extra = Path(LABEL_DIR / "extra_metrics.json")
    if extra.exists():
        rows += [(k, v["value"], v.get("detail", "")) for k, v in json.loads(extra.read_text()).items()]
    print(json.dumps({"class": cm, "attribution": am,
                      "confusion": {f"{l}->{p}": n for (l, p), n in confusion.items()}}, indent=1))
    con = duckdb.connect(a.db)
    con.execute("create or replace table metrics(name varchar, value double, detail varchar)")
    con.executemany("insert into metrics values (?,?,?)", rows)
    con.close()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--input", required=True)
    s.add_argument("--n", type=int, default=200)
    s.add_argument("--seed", type=int, default=20261128)
    p = sub.add_parser("predict")
    p.add_argument("--ref", required=True)
    c = sub.add_parser("compute")
    c.add_argument("--db", default="data/out/app.duckdb")
    a = ap.parse_args()
    {"sample": _cmd_sample, "predict": _cmd_predict, "compute": _cmd_compute}[a.cmd](a)


if __name__ == "__main__":
    main()
