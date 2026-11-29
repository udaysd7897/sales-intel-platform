from pathlib import Path

import duckdb
import pytest

from app import queries as q
from salesintel.accounts.reduce_run import run_reduce

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def con(pilot_out, tmp_path_factory):
    db = tmp_path_factory.mktemp("app") / "app.duckdb"
    run_reduce(f"{pilot_out}/observations/*/*.parquet", f"{pilot_out}/drops/*.parquet", FIX / "ref", db, llm=False)
    c = duckdb.connect(str(db), read_only=True)
    yield c
    c.close()


def test_list_accounts_sorted(con):
    df = q.list_accounts(con)
    assert len(df) > 0
    assert list(df["rank_score"]) == sorted(df["rank_score"], reverse=True)


def test_empty_filter_returns_empty_frame(con):
    df = q.list_accounts(con, country="ZZ")
    assert df.empty and {"account_key", "rank_score", "need", "confidence"} <= set(df.columns)


def test_newark_detail(con):
    d = q.account_detail(con, "newarkohio.net")
    assert d["account"]["display_name"]
    assert any("CVE-2019-0604" in r["text"] for r in d["reasons"])
    assert len(d["hosts"]) >= 1 and d["talking_points"]


def test_unknown_account_detail_is_none(con):
    assert q.account_detail(con, "no-such-account.example") is None


def test_funnel_sums(con):
    f = q.funnel(con)
    assert int(f.loc[f["stage"] == "rows_in", "count"].iloc[0]) == 100


def test_play_ransomware(con):
    df = q.play(con, "Ransomware-exploited flaw")
    assert "newarkohio.net" in set(df["account_key"])


def test_every_play_runs(con):
    for name in q.PLAYS:
        q.play(con, name)  # must not raise, may be empty


def test_unattributed_and_ledger(con):
    assert "host_id" in q.unattributed(con).columns
    assert q.ledger_summary(con)["calls"] == 0


def test_streamlit_app_renders_without_exceptions(pilot_out, tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    db = tmp_path / "app.duckdb"
    run_reduce(f"{pilot_out}/observations/*/*.parquet", f"{pilot_out}/drops/*.parquet", FIX / "ref", db, llm=False)
    monkeypatch.setenv("SALESINTEL_DB", str(db))
    at = AppTest.from_file(str(Path(__file__).parents[1] / "app" / "streamlit_app.py"), default_timeout=60).run()
    assert not at.exception
    assert any("Exposure-led" in t.value for t in at.title)


def test_app_db_is_compact(con):
    tables = {r[0] for r in con.execute("show tables").fetchall()}
    assert tables == {"accounts", "account_scores", "account_hosts", "unattributed_hosts", "funnel", "metrics",
                      "llm_ledger", "llm_cache"}
    assert "signals" not in set(con.execute("select * from account_hosts limit 0").df().columns)
    assert con.execute("select count(*) from account_scores where need = 0").fetchall() == [(0,)]


def test_ransomware_target_infra_play_and_filter_exist():
    assert "Ransomware-target infrastructure exposed" in q.PLAYS
    assert q.SIGNAL_FILTERS["Hypervisor / server mgmt / file transfer"] == "exposure:infra_mgmt"
    assert q.SIGNAL_FILTERS["NAS exposed"] == "exposure:nas"
