"""REDUCE stage: observations -> accounts -> scores (+ budget-capped LLM naming) -> app.duckdb.

CLI: python -m salesintel.accounts.reduce_run --obs 'data/out/observations/*/*.parquet' \
        --drops 'data/out/drops/*.parquet' --ref data/reference/<date> --out data/out/app.duckdb [--no-llm]
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import duckdb
import pandas as pd

from salesintel.accounts.resolve import resolve_accounts
from salesintel.accounts.score import FitEvidence, HostView, score_account, talking_points
from salesintel.config import Config, load_config
from salesintel.models import Signal

BUSINESS_DEVICE = {"edge_security", "ot", "collaboration", "database"}
HOST_COLS = ["host_id", "ip", "port", "transport", "country", "city", "asn", "org", "vendor", "product", "version",
             "os", "device_class", "fw_build_date", "signals", "evidence"]


def _signals(js: str) -> dict[str, Signal]:
    try:
        d = json.loads(js) if js else {}
    except ValueError:
        return {}
    return {k: Signal(k, v.get("value"), v.get("evidence", "")) for k, v in d.items()}


def _clue_list(js: str) -> list[dict]:
    try:
        return json.loads(js) if js else []
    except ValueError:
        return []


def _fit_evidence(key: str, rows: pd.DataFrame, sector: str | None, cfg: Config) -> FitEvidence:
    kinds = Counter()
    for js in rows["attribution_clues"]:
        for c in _clue_list(js):
            kinds[(c["kind"], c["strength"])] += 1
    return FitEvidence(
        own_asn=kinds[("own_asn", "medium")] > 0,
        org_ne_isp=kinds[("org_assignment", "medium")] > 0,
        ov_ev_cert=kinds[("cert_org", "strong")] > 0,
        business_device=bool(set(rows["device_class"]) & BUSINESS_DEVICE),
        attributed_domain="." in key and " " not in key,
        priority_sector=bool(sector) and sector in cfg.scoring["sectors"]["priority"],
    )


def _llm_evidence(key: str, display: str, rows: pd.DataFrame) -> dict:
    titles, netbios = [], []
    for js in rows["evidence"]:
        t = json.loads(js or "{}").get("title")
        if t and t not in titles:
            titles.append(t)
    for js in rows["attribution_clues"]:
        netbios += [c["value"] for c in _clue_list(js) if c["kind"] == "netbios"]
    mode = lambda s: s.dropna().mode().iloc[0] if not s.dropna().empty else None  # noqa: E731
    return {"domain": key if "." in key else None, "cert_org": display if display != key else None,
            "titles": titles[:5], "city": mode(rows["city"]), "country": mode(rows["country"]),
            "device_classes": sorted(set(rows["device_class"])), "netbios_names": sorted(set(netbios))[:5],
            "org": mode(rows["org"]), "products": sorted({p for p in rows["product"].dropna()})[:5]}


def _score_all(accounts: pd.DataFrame, hosts: pd.DataFrame, sectors: dict, cfg: Config) -> list[dict]:
    out = []
    by_key = dict(tuple(hosts.groupby("account_key")))
    for a in accounts.itertuples():
        rows = by_key[a.account_key]
        hv = [HostView(r.host_id, r.device_class, _signals(r.signals)) for r in rows.itertuples()]
        sc = score_account(hv, _fit_evidence(a.account_key, rows, sectors.get(a.account_key), cfg), cfg,
                           account_key=a.account_key, confidence=a.attribution_confidence)
        out.append({"account_key": a.account_key, "need": sc.need, "fit": sc.fit, "rank_score": sc.rank_score,
                    "confidence": sc.confidence,
                    "reasons_json": json.dumps([r.__dict__ for r in sc.reasons]),
                    "talking_points_json": json.dumps(talking_points(sc))})
    return out


def run_reduce(obs_glob: str, drops_glob: str, ref_dir: Path, out_db: Path, llm: bool = True,
               llm_client=None, sample_keys: list[str] | None = None, cfg: Config | None = None) -> None:
    cfg = cfg or load_config()
    out_db = Path(out_db)
    if out_db.exists():
        out_db.unlink()
    con = duckdb.connect(str(out_db))
    resolve_accounts(con, obs_glob)
    accounts = con.execute("select * from accounts").df()
    hosts = con.execute("select * from account_hosts").df()

    sectors: dict[str, str] = {}
    names: dict[str, dict] = {}
    if llm:
        from salesintel.llm.ledger import Ledger
        from salesintel.llm.namer import AccountNamer
        import anthropic
        namer = AccountNamer(llm_client or anthropic.Anthropic(), Ledger(con), cfg)
        prelim = pd.DataFrame(_score_all(accounts, hosts, {}, cfg))
        order = _llm_order(accounts, hosts, prelim, sample_keys or [])
        by_key = dict(tuple(hosts.groupby("account_key")))
        disp = dict(zip(accounts["account_key"], accounts["display_name"]))
        for key in order:
            g = namer.name(key, _llm_evidence(key, disp[key], by_key[key]))
            if g is None and namer.ledger.spent_usd() >= namer.budget * 0.999:
                break
            if g:
                sectors[key] = g.sector
                names[key] = g.model_dump()
    else:
        from salesintel.llm.ledger import Ledger
        Ledger(con)

    scores = pd.DataFrame(_score_all(accounts, hosts, sectors, cfg),
                          columns=["account_key", "need", "fit", "rank_score", "confidence", "reasons_json",
                                   "talking_points_json"])
    geo = hosts.groupby("account_key").agg(
        country=("country", lambda s: s.dropna().mode().iloc[0] if not s.dropna().empty else None),
        city=("city", lambda s: s.dropna().mode().iloc[0] if not s.dropna().empty else None)).reset_index()
    accounts = accounts.merge(geo, on="account_key", how="left")
    accounts["sector"] = accounts["account_key"].map(lambda k: sectors.get(k, "unknown"))
    accounts["llm_name"] = accounts["account_key"].map(lambda k: names.get(k, {}).get("name"))
    accounts["llm_is_business"] = accounts["account_key"].map(lambda k: names.get(k, {}).get("is_business"))
    accounts["llm_rationale"] = accounts["account_key"].map(lambda k: names.get(k, {}).get("rationale"))
    con.register("acc2", accounts)
    con.execute("create or replace table accounts as select * from acc2")
    con.register("sc", scores)
    con.execute("create or replace table account_scores as select * from sc")
    con.execute(f"create or replace table account_hosts as select account_key, {', '.join(HOST_COLS)} "
                f"from account_hosts where account_key in (select account_key from account_scores where need > 0)")
    _unattributed_scores(con, cfg)
    _funnel(con, drops_glob)
    con.execute("create table if not exists metrics(name varchar, value double, detail varchar)")
    con.execute("drop table if exists obs")
    con.close()


def _llm_order(accounts, hosts, prelim, sample_keys) -> list[str]:
    weak_text = set()
    for r in hosts.itertuples():
        if '"html_text"' in (r.attribution_clues or "") or '"netbios"' in (r.attribution_clues or ""):
            weak_text.add(r.account_key)
    conf = dict(zip(accounts["account_key"], accounts["attribution_confidence"]))
    ranked = prelim.sort_values("rank_score", ascending=False)
    ranked = ranked[ranked["need"] > 0]["account_key"].tolist()
    first = [k for k in sample_keys if k in conf]
    second = [k for k in ranked if conf.get(k) in ("low", "medium") and k in weak_text]
    return list(dict.fromkeys(first + second + ranked))


def _unattributed_scores(con, cfg: Config) -> None:
    df = con.execute("select * from unattributed_hosts").df()
    rows = []
    nofit = FitEvidence(False, False, False, False, False, False)
    for r in df.itertuples():
        sc = score_account([HostView(r.host_id, r.device_class, _signals(r.signals))], nofit, cfg,
                           account_key=r.host_id)
        if sc.need > 0:
            rows.append({"host_id": r.host_id, "ip": r.ip, "port": r.port, "country": r.country, "city": r.city,
                         "org": r.org, "device_class": r.device_class, "product": r.product, "need": sc.need,
                         "reasons_json": json.dumps([x.__dict__ for x in sc.reasons])})
    u = pd.DataFrame(rows, columns=["host_id", "ip", "port", "country", "city", "org", "device_class", "product",
                                    "need", "reasons_json"])
    con.register("u", u)
    con.execute("create or replace table unattributed_hosts as select * from u")


def _funnel(con, drops_glob: str) -> None:
    drops = con.execute(f"select reason, sum(count)::bigint c from read_parquet('{drops_glob}') "
                        f"where reason <> 'none' group by 1").fetchall()
    kept = con.execute("select count(*) from obs").fetchall()[0][0]
    stages = [("rows_in", kept + sum(c for _, c in drops))]
    stages += [(f"dropped:{r}", c) for r, c in sorted(drops, key=lambda x: -x[1])]
    stages += [("kept_services", kept),
               ("attributed_hosts", con.execute("select count(*) from obs o join accounts a using(account_key)")
                .fetchall()[0][0]),
               ("accounts", con.execute("select count(*) from accounts").fetchall()[0][0]),
               ("accounts_with_need", con.execute("select count(*) from account_scores where need > 0")
                .fetchall()[0][0]),
               ("unattributed_risky_hosts", con.execute("select count(*) from unattributed_hosts").fetchall()[0][0])]
    con.register("f", pd.DataFrame(stages, columns=["stage", "count"]))
    con.execute("create or replace table funnel as select * from f")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--obs", required=True)
    ap.add_argument("--drops", required=True)
    ap.add_argument("--ref", required=True)
    ap.add_argument("--out", default="data/out/app.duckdb")
    ap.add_argument("--no-llm", action="store_true")
    a = ap.parse_args()
    run_reduce(a.obs, a.drops, Path(a.ref), Path(a.out), llm=not a.no_llm)


if __name__ == "__main__":
    main()
