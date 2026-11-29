"""Group kept observations into accounts, reject provider keys, grade attribution confidence."""
from __future__ import annotations

import json
from collections import Counter, defaultdict

import duckdb
import pandas as pd

from salesintel.pipeline.clues import HOSTING_WORDS, ISP_WORDS

STRONG_KINDS = {"cert_domain", "ntlm_domain", "cert_org"}
BUSINESS_CLASSES = {"edge_security", "ot", "collaboration", "database", "remote_access", "cctv", "mail",
                    "infra_mgmt"}
MAX_ASNS_PER_ACCOUNT = 5          # a key spread over more networks is a platform/provider, not one customer
ISP_PTR_MIN_HOSTS = 25            # rdns-only keys this large on ISP/hosting networks are the provider's PTR zone


def _clues(js: str) -> list[dict]:
    try:
        return json.loads(js) if js else []
    except ValueError:
        return []


def _support(key: str, clues: list[dict]) -> tuple[set[str], set[str], list[str]]:
    """Strong kinds, medium kinds and cert org names on one host that support `key`."""
    strong, medium, orgs = set(), set(), []
    domain_hit = any(c["value"] == key for c in clues)
    for c in clues:
        same = c["value"] == key or (c["kind"] == "cert_org" and c["value"].strip().lower() == key)
        if c["strength"] == "strong" and (same or (c["kind"] == "cert_org" and domain_hit)):
            strong.add(c["kind"])
            if c["kind"] == "cert_org":
                orgs.append(c["value"])
        elif c["strength"] == "medium" and (same or c["kind"] in ("org_assignment", "own_asn")):
            medium.add(c["kind"])
    return strong, medium, orgs


NETWORK_KINDS = ("own_asn", "org_assignment")
PROVIDER_MIN_ACCOUNTS = 20


def _network_values(df: pd.DataFrame) -> set[str]:
    """org/ASN names seen on hosts of >= PROVIDER_MIN_ACCOUNTS distinct account keys: networks, not owners."""
    keys: dict[str, set] = {}
    for key, cl in zip(df["account_key"], df["_clues"]):
        if key is None or key != key:
            continue
        for c in cl:
            if c["kind"] in NETWORK_KINDS:
                keys.setdefault(c["value"], set()).add(key)
    return {v for v, ks in keys.items() if len(ks) >= PROVIDER_MIN_ACCOUNTS}


def provider_networks(con: duckdb.DuckDBPyConnection) -> set[str]:
    return {r[0] for r in con.execute("select value from provider_networks").fetchall()}


def _is_provider_key(rows: pd.DataFrame, kinds: Counter) -> bool:
    if rows["asn"].nunique() > MAX_ASNS_PER_ACCOUNT:
        return True
    rdns_only = set(kinds) <= {"rdns_domain", "org_assignment", "own_asn"}
    if rdns_only:
        providerish = rows.apply(lambda r: bool(ISP_WORDS.search(f"{r['org']} {r['isp']}") or
                                                HOSTING_WORDS.search(f"{r['org']} {r['isp']}")), axis=1).mean()
        if len(rows) >= ISP_PTR_MIN_HOSTS or providerish >= 0.5:
            return True
    return False


def resolve_accounts(con: duckdb.DuckDBPyConnection, obs_glob: str) -> None:
    con.execute(f"create or replace table obs_stats as select count(*) kept_rows "
                f"from read_parquet('{obs_glob}', union_by_name=true)")
    # Shodan re-scans a service many times per file: keep the latest row per ip:port/transport
    df = con.execute(f"""select * from read_parquet('{obs_glob}', union_by_name=true)
                         qualify row_number() over (partition by host_id order by scan_ts desc) = 1""").df()
    df["_clues"] = df["attribution_clues"].map(_clues)
    providers = _network_values(df)
    if providers:   # network names shared by many accounts are providers, not owners: strip those clues
        df["_clues"] = df["_clues"].map(lambda cl: [c for c in cl if not (
            c["kind"] in NETWORK_KINDS and c["value"] in providers)])
        df["attribution_clues"] = df["_clues"].map(json.dumps)
    con.register("_prov", pd.DataFrame({"value": sorted(providers)}, dtype="object"))
    con.execute("create or replace table provider_networks as select * from _prov")
    con.register("_obs_df", df.drop(columns=["_clues"]))
    con.execute("create or replace table obs as select * from _obs_df")

    accounts, rejected = [], set()
    for key, rows in df[df["account_key"].notna()].groupby("account_key"):
        kinds, strong_kinds, medium_kinds, orgs = Counter(), set(), set(), []
        for cl in rows["_clues"]:
            kinds.update(c["kind"] for c in cl if c["value"] == key or c["value"].strip().lower() == key)
            s, m, o = _support(key, cl)
            strong_kinds |= s
            medium_kinds |= m
            orgs += o
        if _is_provider_key(rows, kinds):
            rejected.add(key)
            continue
        conf = "high" if len(strong_kinds) >= 2 else "medium" if (strong_kinds or len(medium_kinds) >= 2) else "low"
        display = Counter(orgs).most_common(1)[0][0] if orgs else key
        accounts.append({
            "account_key": key, "display_name": display, "attribution_confidence": conf,
            "clues_json": json.dumps({"strong": sorted(strong_kinds), "medium": sorted(medium_kinds),
                                      "kinds": dict(kinds)}),
            "n_hosts": len(rows), "first_seen": rows["scan_ts"].min(), "last_seen": rows["scan_ts"].max(),
            "cert_orgs_json": json.dumps(sorted(set(orgs))[:10]),
        })

    acc = pd.DataFrame(accounts, columns=["account_key", "display_name", "attribution_confidence", "clues_json",
                                          "n_hosts", "first_seen", "last_seen", "cert_orgs_json"])
    con.register("acc_df", acc)
    con.execute("create or replace table accounts as select * from acc_df")
    rej = pd.DataFrame({"account_key": sorted(rejected)}, dtype="object")
    con.register("rej_df", rej)
    con.execute("create or replace table rejected_keys as select * from rej_df")
    con.execute("""
        create or replace table account_hosts as
        select o.* from obs o join accounts a using (account_key)""")
    con.execute(f"""
        create or replace table unattributed_hosts as
        select o.* exclude (account_key) from obs o
        where (o.account_key is null or o.account_key in (select account_key from rejected_keys))
          and (o.device_class in ({",".join(f"'{c}'" for c in sorted(BUSINESS_CLASSES))})
               or o.attribution_clues like '%"org_assignment"%' or o.attribution_clues like '%"own_asn"%')""")
