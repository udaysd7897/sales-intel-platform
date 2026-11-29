"""Read-only queries the Streamlit app uses. Every function returns a DataFrame (or dict) and never raises on
empty results."""
from __future__ import annotations

import json

import duckdb
import pandas as pd

LIST_COLS = ["account_key", "display_name", "sector", "country", "city", "need", "fit", "rank_score", "confidence",
             "n_hosts", "top_reasons"]

PLAYS: dict[str, str] = {
    "Ransomware-exploited flaw": "reasons_json like '%\"ransomware_kev\"%'",
    "Edge device exposed + old firmware": "reasons_json like '%exposure:edge_security%' "
                                          "and reasons_json like '%\"firmware_age\"%'",
    "Building/industrial control exposed": "reasons_json like '%exposure:ot%'",
    "Certificate expiring ≤30 days": "reasons_json like '%\"cert_expiring\"%'",
    "EOL server software": "reasons_json like '%\"eol\"%'",
    "Remote access exposed": "reasons_json like '%exposure:remote_access%'",
    "Database exposed": "reasons_json like '%exposure:database%'",
    "Ransomware-target infrastructure exposed": "reasons_json ~ '.*exposure:(infra_mgmt|nas).*'",
}

SIGNAL_FILTERS = {
    "Ransomware-exploited flaw": "ransomware_kev", "Actively exploited flaw (KEV)": "relevant_kev",
    "Edge device exposed": "exposure:edge_security", "Industrial/building control": "exposure:ot",
    "CCTV recorder": "exposure:cctv", "Remote access": "exposure:remote_access",
    "Database": "exposure:database", "End-of-life software": "\"eol\"", "Old firmware": "firmware_age",
    "Factory/self-signed cert": "cert_factory_or_self_signed", "Certificate expiring": "cert_expiring",
    "Hypervisor / server mgmt / file transfer": "exposure:infra_mgmt", "NAS exposed": "exposure:nas",
}

_BASE = """
select a.account_key, coalesce(a.llm_name, a.display_name) display_name, a.sector, a.country, a.city,
       s.need, s.fit, s.rank_score, s.confidence, a.n_hosts, s.reasons_json
from account_scores s join accounts a using (account_key)
where s.need > 0
"""


def _top_reasons(js: str) -> str:
    rs = sorted(json.loads(js or "[]"), key=lambda r: -r["points"])[:3]
    return " · ".join(f"{r['field'].replace('exposure:', '')} (+{r['points']:g})" for r in rs)


def _finish(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=LIST_COLS)
    df["top_reasons"] = df["reasons_json"].map(_top_reasons)
    return df[LIST_COLS]


def list_accounts(con: duckdb.DuckDBPyConnection, country: str | None = None, sector: str | None = None,
                  confidence: str | None = None, signal: str | None = None, limit: int = 200) -> pd.DataFrame:
    sql, params = _BASE, []
    if country:
        sql += " and a.country = ?"
        params.append(country)
    if sector:
        sql += " and a.sector = ?"
        params.append(sector)
    if confidence:
        sql += " and s.confidence = ?"
        params.append(confidence)
    if signal:
        sql += " and s.reasons_json like ?"
        params.append(f"%{SIGNAL_FILTERS.get(signal, signal)}%")
    sql += " order by s.rank_score desc, s.need desc limit ?"
    params.append(int(limit))
    return _finish(con.execute(sql, params).df())


def play(con: duckdb.DuckDBPyConnection, name: str, limit: int = 500) -> pd.DataFrame:
    cond = PLAYS[name]
    return _finish(con.execute(f"{_BASE} and s.{cond} order by s.rank_score desc limit {int(limit)}").df())


def account_detail(con: duckdb.DuckDBPyConnection, key: str) -> dict | None:
    a = con.execute("select * from accounts a join account_scores s using (account_key) where account_key = ?",
                    [key]).df()
    if a.empty:
        return None
    row = a.iloc[0].to_dict()
    hosts = con.execute("select * exclude (account_key) from account_hosts where account_key = ? "
                        "order by device_class", [key]).df()
    return {"account": row, "reasons": json.loads(row["reasons_json"] or "[]"),
            "talking_points": json.loads(row["talking_points_json"] or "[]"),
            "clues": json.loads(row["clues_json"] or "{}"), "hosts": hosts}


def funnel(con: duckdb.DuckDBPyConnection) -> pd.DataFrame:
    return con.execute("select * from funnel").df()


def ledger_summary(con: duckdb.DuckDBPyConnection) -> dict:
    r = con.execute("""select count(*), coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0),
                       coalesce(sum(usd),0), count(*) filter (where status='ok') from llm_ledger""").fetchall()[0]
    calls, tin, tout, usd, ok = r
    return {"calls": calls, "ok": ok, "input_tokens": tin, "output_tokens": tout, "usd": round(usd, 4),
            "usd_per_1k_accounts": round(usd / ok * 1000, 2) if ok else None}


def metrics(con: duckdb.DuckDBPyConnection) -> pd.DataFrame:
    return con.execute("select * from metrics order by name").df()


def unattributed(con: duckdb.DuckDBPyConnection, limit: int = 200) -> pd.DataFrame:
    return con.execute(f"select host_id, country, city, org, device_class, product, need from unattributed_hosts "
                       f"order by need desc limit {int(limit)}").df()


def countries(con) -> list[str]:
    return [r[0] for r in con.execute("select distinct country from accounts where country is not null "
                                      "order by 1").fetchall()]


def sectors(con) -> list[str]:
    return [r[0] for r in con.execute("select distinct sector from accounts order by 1").fetchall()]
