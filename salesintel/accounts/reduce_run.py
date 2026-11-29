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
from salesintel.accounts.sector import cert_org_sector, rule_sector
from salesintel.accounts.score import FitEvidence, HostView, score_account, talking_points
from salesintel.config import Config, load_config
from salesintel.models import Signal

CUSTOMER_NETNAME = r"(?i)customers?|clients?|subscribers?|residential"
BUSINESS_DEVICE = {"edge_security", "ot", "collaboration", "database", "infra_mgmt"}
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


def _fit_evidence(key: str, rows: pd.DataFrame, sector: str | None, cfg: Config,
                  not_business: bool = False, wide_names: bool = False) -> FitEvidence:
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
        large_footprint=wide_names or rows["ip"].nunique() > cfg.scoring["fit"]["large_footprint_hosts"],
        provider_sector=bool(sector) and sector in cfg.scoring["fit"].get("provider_sectors", []),
        not_business=not_business,
    )


def _wide_name_keys(con, names_glob: str, keys: set, cfg: Config) -> set:
    """Accounts whose DNS-name estate across the WHOLE file (CDN/cloud rows included) is large: a size proxy
    host counts miss (missed-signals review #2: flags 10/25 too-large vs 2/15 good fits in the round-3 audit)."""
    f = cfg.scoring["fit"]
    con.execute(f"""create or replace table name_footprint as
        select domain, count(distinct fqdn) n_fqdn, count(distinct net24) n_nets
        from read_parquet('{names_glob}') group by domain""")
    infra = cfg.lists.get("infra_domains", frozenset())
    rows = con.execute("select domain from name_footprint where n_fqdn >= ? and n_nets >= 2",
                       [int(f.get("large_footprint_fqdns", 30))]).fetchall()
    return {d for (d,) in rows if d in keys and d not in infra}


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


def _score_all(accounts: pd.DataFrame, hosts: pd.DataFrame, sectors: dict, cfg: Config,
               not_business: set | None = None, wide: set | None = None) -> list[dict]:
    out = []
    by_key = dict(tuple(hosts.groupby("account_key")))
    for a in accounts.itertuples():
        rows = by_key[a.account_key]
        hv = [HostView(r.host_id, r.device_class, _signals(r.signals)) for r in rows.itertuples()]
        nb = a.account_key in (not_business or set())
        sc = score_account(hv, _fit_evidence(a.account_key, rows, sectors.get(a.account_key), cfg, nb,
                                               a.account_key in (wide or set())), cfg,
                           account_key=a.account_key, confidence=a.attribution_confidence)
        out.append({"account_key": a.account_key, "need": sc.need, "fit": sc.fit, "rank_score": sc.rank_score,
                    "confidence": sc.confidence,
                    "reasons_json": json.dumps([r.__dict__ for r in sc.reasons]),
                    "talking_points_json": json.dumps(talking_points(sc))})
    return out


def run_reduce(obs_glob: str, drops_glob: str, ref_dir: Path, out_db: Path, llm: bool = True,
               llm_client=None, sample_keys: list[str] | None = None, cfg: Config | None = None,
               llm_store: Path | None = None, names_glob: str | None = None) -> None:
    cfg = cfg or load_config()
    out_db = Path(out_db)
    work_db = out_db.with_suffix(".work.duckdb")
    for p in (out_db, work_db):
        if p.exists():
            p.unlink()
    con = duckdb.connect(str(work_db))
    resolve_accounts(con, obs_glob)
    accounts = con.execute("select * from accounts").df()
    hosts = con.execute("select * from account_hosts").df()

    wide = _wide_name_keys(con, names_glob, set(accounts["account_key"]), cfg) if names_glob else set()
    sectors: dict[str, str] = {
        k: s for k, orgs in zip(accounts["account_key"], accounts["cert_orgs_json"])
        if (s := rule_sector(k) or cert_org_sector(json.loads(orgs or "[]")))}
    names: dict[str, dict] = {}
    if llm:
        from salesintel.llm.ledger import Ledger
        from salesintel.llm.namer import AccountNamer
        import anthropic
        store_con = duckdb.connect(str(llm_store or Path(out_db).parent / "llm_store.duckdb"))
        namer = AccountNamer(llm_client or anthropic.Anthropic(), Ledger(store_con), cfg)
        prelim = pd.DataFrame(_score_all(accounts, hosts, sectors, cfg, wide=wide))
        order = _llm_order(prelim, sample_keys or [])[: int(cfg.scoring["llm"].get("max_accounts", 2500))]
        by_key = dict(tuple(hosts.groupby("account_key")))
        disp = dict(zip(accounts["account_key"], accounts["display_name"]))

        def _one(key):
            return key, namer.name(key, _llm_evidence(key, disp[key], by_key[key]))

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(int(cfg.scoring["llm"].get("concurrency", 8))) as ex:
            for key, g in ex.map(_one, order):
                if g:
                    sectors[key] = g.sector
                    names[key] = g.model_dump()
        from salesintel.llm.namer import AccountGuess
        known = set(accounts["account_key"])
        for key, js in store_con.execute("select account_key, output_json from llm_cache").fetchall():
            if key in known and key not in names:   # paid-for names outside this run's naming window
                g = AccountGuess.model_validate_json(js)
                sectors[key] = g.sector
                names[key] = g.model_dump()
        for t in ("llm_ledger", "llm_cache"):   # copy the cumulative store into this build
            con.register(f"_{t}", store_con.execute(f"select * from {t}").df())
            con.execute(f"create or replace table {t} as select * from _{t}")
        store_con.close()
    else:
        from salesintel.llm.ledger import Ledger
        Ledger(con)

    not_biz = {k for k, g in names.items() if g.get("is_business") is False}
    for key in accounts["account_key"]:   # network-operator evidence beats an LLM sector guess
        if rule_sector(key) == "telecom":
            sectors[key] = "telecom"
    # hosts on netnames like "<ISP> customers in <city>" belong to the ISP's subscribers: the account is the ISP
    share = hosts.assign(_c=hosts["org"].fillna("").str.contains(CUSTOMER_NETNAME)).groupby("account_key")["_c"].mean()
    for key in share[share >= 0.25].index:
        sectors[key] = "telecom"
    scores = pd.DataFrame(_score_all(accounts, hosts, sectors, cfg, not_biz, wide),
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
    _export_compact(con, out_db)
    con.close()
    work_db.unlink()


UNATTRIBUTED_MAX = 50_000


def _export_compact(con, out_db: Path) -> None:
    """Copy only what the app reads into a fresh file (DuckDB never shrinks a file after drops)."""
    con.execute(f"attach '{out_db}' as appout")
    keep = "(select account_key from account_scores where need > 0)"
    con.execute(f"create table appout.account_scores as select * from account_scores where need > 0")
    con.execute(f"create table appout.accounts as select * from accounts where account_key in {keep}")
    con.execute(f"create table appout.account_hosts as select * exclude (signals) from account_hosts "
                f"where account_key in {keep}")
    con.execute(f"create table appout.unattributed_hosts as select * from unattributed_hosts "
                f"order by need desc limit {UNATTRIBUTED_MAX}")
    for t in ("funnel", "metrics", "llm_ledger", "llm_cache"):
        con.execute(f"create table appout.{t} as select * from {t}")
    con.execute("detach appout")


def _llm_order(prelim, sample_keys) -> list[str]:
    """Measurement sample first, then accounts by preliminary rank (only accounts with need > 0)."""
    ranked = prelim[prelim["need"] > 0].sort_values(["rank_score", "need"], ascending=False)["account_key"].tolist()
    known = set(prelim["account_key"])
    return list(dict.fromkeys([k for k in sample_keys if k in known] + ranked))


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
    kept = con.execute("select count(*) from obs").fetchall()[0][0]            # distinct services (deduped)
    kept_rows = con.execute("select kept_rows from obs_stats").fetchall()[0][0]   # rows before dedup
    stages = [("rows_in", kept_rows + sum(c for _, c in drops))]
    stages += [(f"dropped:{r}", c) for r, c in sorted(drops, key=lambda x: -x[1])]
    stages += [("kept_rows", kept_rows), ("kept_services", kept),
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
    ap.add_argument("--names", default=None, help="footprint names parquet glob from the map stage")
    a = ap.parse_args()
    run_reduce(a.obs, a.drops, Path(a.ref), Path(a.out), llm=not a.no_llm, names_glob=a.names)


if __name__ == "__main__":
    main()
