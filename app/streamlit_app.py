"""Sales intelligence app: find and prioritise accounts that need cybersecurity help.

Reads one precomputed DuckDB file (data/out/app.duckdb, or $SALESINTEL_DB; downloads $SALESINTEL_DB_URL if absent).
Run: streamlit run app/streamlit_app.py
"""
from __future__ import annotations

import os
import sys
import urllib.request
from pathlib import Path

import duckdb
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import queries as q  # noqa: E402

DB = Path(os.environ.get("SALESINTEL_DB", Path(__file__).resolve().parents[1] / "data/out/app.duckdb"))
st.set_page_config(page_title="Exposure-led Prospecting", page_icon="🛡️", layout="wide")


@st.cache_resource
def connect():
    if not DB.exists() and os.environ.get("SALESINTEL_DB_URL"):
        DB.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(os.environ["SALESINTEL_DB_URL"], DB)
    return duckdb.connect(str(DB), read_only=True)


def empty(msg: str):
    st.info(msg)


con = connect()
st.title("Exposure-led prospecting")
st.caption("Companies whose internet-facing systems show they need security help now — ranked by Need × Fit, "
           "with the evidence behind every point. Source: one passive internet-scan snapshot (27 Nov 2026).")

tab_acc, tab_detail, tab_plays, tab_unattr, tab_method = st.tabs(
    ["Accounts", "Account", "Plays", "Unattributed", "Method & metrics"])

with tab_acc:
    c1, c2, c3, c4, c5 = st.columns([1, 1, 1, 2, 1])
    country = c1.selectbox("Country", [""] + q.countries(con), format_func=lambda x: x or "All")
    sector = c2.selectbox("Sector", [""] + q.sectors(con), format_func=lambda x: x or "All")
    conf = c3.selectbox("Attribution confidence", ["", "high", "medium", "low"], format_func=lambda x: x or "All")
    signal = c4.selectbox("Signal", [""] + list(q.SIGNAL_FILTERS), format_func=lambda x: x or "Any")
    limit = c5.number_input("Rows", 50, 5000, 200, step=50)
    df = q.list_accounts(con, country or None, sector or None, conf or None, signal or None, int(limit))
    if df.empty:
        empty("No accounts match these filters.")
    else:
        st.dataframe(df, use_container_width=True, hide_index=True,
                     column_config={"rank_score": st.column_config.ProgressColumn("Rank", min_value=0, max_value=100,
                                                                                  format="%.1f"),
                                    "need": st.column_config.NumberColumn("Need", format="%d"),
                                    "fit": st.column_config.NumberColumn("Fit", format="%.2f")})
        st.download_button("Download CSV", df.to_csv(index=False), "accounts.csv", "text/csv")
        st.session_state.setdefault("account", df.iloc[0]["account_key"])

with tab_detail:
    key = st.text_input("Account (domain or organisation key)", st.session_state.get("account", ""))
    d = q.account_detail(con, key) if key else None
    if not d:
        empty("Pick an account from the Accounts tab or type its key.")
    else:
        a = d["account"]
        st.subheader(a.get("llm_name") or a["display_name"])
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Need", f"{a['need']:.0f} / 100")
        m2.metric("Fit", f"{a['fit']:.2f}")
        m3.metric("Rank", f"{a['rank_score']:.1f}")
        m4.metric("Attribution", a["attribution_confidence"])
        st.caption(f"{a.get('sector') or 'unknown'} · {a.get('city') or ''} {a.get('country') or ''} · "
                   f"{a['n_hosts']} hosts seen · key `{a['account_key']}`")
        if a.get("llm_rationale"):
            st.caption(f"LLM naming: {a['llm_rationale']}")
        st.markdown("**Talking points**")
        if d["talking_points"]:
            for tp in d["talking_points"]:
                st.markdown(f"- {tp}")
        else:
            empty("No risk signals on this account.")
        st.markdown("**Why this rank** (every point traces to a field)")
        if d["reasons"]:
            st.dataframe(pd.DataFrame(d["reasons"])[["category", "points", "field", "host_id", "text"]],
                         use_container_width=True, hide_index=True)
        st.markdown("**Hosts**")
        h = d["hosts"]
        if h.empty:
            empty("No hosts with risk signals.")
        else:
            st.dataframe(h.drop(columns=["signals", "evidence"], errors="ignore"), use_container_width=True, hide_index=True)
        st.markdown("**Attribution evidence**")
        st.json(d["clues"])

with tab_plays:
    name = st.selectbox("Play", list(q.PLAYS))
    df = q.play(con, name)
    if df.empty:
        empty("No accounts in this play.")
    else:
        st.write(f"{len(df)} accounts")
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button("Download CSV", df.to_csv(index=False), f"play-{name[:20]}.csv", "text/csv")

with tab_unattr:
    st.caption("Business-like systems with risk signals whose owner could not be identified from this scan. "
               "Next step: passive DNS / certificate-transparency lookups.")
    df = q.unattributed(con)
    if df.empty:
        empty("No unattributed hosts.")
    else:
        st.dataframe(df, use_container_width=True, hide_index=True)

with tab_method:
    st.markdown("**Funnel**: from raw scan rows to ranked accounts")
    f = q.funnel(con)
    if f.empty:
        empty("No funnel data.")
    else:
        st.dataframe(f, use_container_width=True, hide_index=True)
        st.bar_chart(f.set_index("stage")["count"])
    st.markdown("**Measured quality**")
    mt = q.metrics(con)
    if mt.empty:
        empty("Metrics not computed yet.")
    else:
        st.dataframe(mt, use_container_width=True, hide_index=True)
    st.markdown("**LLM cost ledger**")
    st.json(q.ledger_summary(con))
