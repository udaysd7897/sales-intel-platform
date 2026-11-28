import dataclasses
from pathlib import Path
from types import SimpleNamespace

import duckdb

from salesintel.accounts.reduce_run import run_reduce
from salesintel.config import load_config
from salesintel.llm.namer import AccountGuess

FIX = Path(__file__).parent / "fixtures"


class Fake:
    def __init__(self):
        self.keys = []

    def parse(self, **kw):
        self.keys.append(kw["messages"][0]["content"])
        g = AccountGuess(name="X Org", sector="healthcare", is_business=True, confidence="high", rationale="r")
        return SimpleNamespace(parsed_output=g, stop_reason="end_turn",
                               usage=SimpleNamespace(input_tokens=500, output_tokens=100))


def test_reduce_names_top_accounts_within_cap(pilot_out, tmp_path):
    base = load_config()
    llm = dict(base.scoring["llm"], max_accounts=2, concurrency=4)
    cfg = dataclasses.replace(base, scoring=dict(base.scoring, llm=llm))
    fake = Fake()
    db = tmp_path / "app.duckdb"
    run_reduce(f"{pilot_out}/observations/*/*.parquet", f"{pilot_out}/drops/*.parquet", FIX / "ref", db,
               llm=True, llm_client=SimpleNamespace(messages=fake), cfg=cfg)
    c = duckdb.connect(str(db), read_only=True)
    assert c.sql("select count(*) from llm_ledger where status='ok'").fetchall() == [(2,)]
    top = c.sql("select account_key from account_scores order by rank_score desc limit 2").fetchall()
    named = {r[0] for r in c.sql("select account_key from accounts where llm_name is not null").fetchall()}
    assert named == {t[0] for t in top}
    assert c.sql("select count(*) from accounts where sector='healthcare'").fetchall() == [(2,)]
