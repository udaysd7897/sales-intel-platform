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


def test_llm_store_persists_across_runs(pilot_out, tmp_path):
    base = load_config()
    cfg = dataclasses.replace(base, scoring=dict(base.scoring, llm=dict(base.scoring["llm"], max_accounts=2)))
    store = tmp_path / "llm_store.duckdb"
    args = (f"{pilot_out}/observations/*/*.parquet", f"{pilot_out}/drops/*.parquet", FIX / "ref")
    f1, f2 = Fake(), Fake()
    run_reduce(*args, tmp_path / "a.duckdb", llm=True, llm_client=SimpleNamespace(messages=f1), cfg=cfg,
               llm_store=store)
    run_reduce(*args, tmp_path / "b.duckdb", llm=True, llm_client=SimpleNamespace(messages=f2), cfg=cfg,
               llm_store=store)
    assert len(f1.keys) == 2 and len(f2.keys) == 0
    c = duckdb.connect(str(tmp_path / "b.duckdb"), read_only=True)
    assert c.sql("select count(*) from accounts where llm_name is not null").fetchall() == [(2,)]


def test_cached_names_applied_outside_naming_window(pilot_out, tmp_path):
    base = load_config()
    mk = lambda n: dataclasses.replace(base, scoring=dict(base.scoring, llm=dict(base.scoring["llm"], max_accounts=n)))
    store = tmp_path / "llm_store.duckdb"
    args = (f"{pilot_out}/observations/*/*.parquet", f"{pilot_out}/drops/*.parquet", FIX / "ref")
    run_reduce(*args, tmp_path / "a.duckdb", llm=True, llm_client=SimpleNamespace(messages=Fake()), cfg=mk(2),
               llm_store=store)
    f2 = Fake()
    run_reduce(*args, tmp_path / "b.duckdb", llm=True, llm_client=SimpleNamespace(messages=f2), cfg=mk(0),
               llm_store=store)
    c = duckdb.connect(str(tmp_path / "b.duckdb"), read_only=True)
    assert len(f2.keys) == 0
    assert c.sql("select count(*) from accounts where llm_name is not null").fetchall() == [(2,)]


def test_rule_sector_applied_without_llm(tmp_path):
    import json as _json
    import pyarrow as pa, pyarrow.parquet as pq
    clue = _json.dumps([{"kind": "cert_domain", "value": "smalltown.edu", "strength": "strong", "field": "cn"},
                        {"kind": "ntlm_domain", "value": "smalltown.edu", "strength": "strong", "field": "ntlm"}])
    sig = _json.dumps({"exposure_class": {"value": "remote_access", "evidence": "rdp"}})
    row = dict(file_id="t", host_id="5.5.5.5:3389/tcp", ip="5.5.5.5", port=3389, transport="tcp",
               scan_ts="2026-11-27T00:00:00", country="US", city="X", asn="AS9", org="Smalltown College",
               isp="Some ISP", vendor=None, product=None, version=None, os=None, device_class="remote_access",
               fw_build_date=None, signals=sig, attribution_clues=clue, account_key="smalltown.edu", evidence="{}")
    obs = tmp_path / "obs"
    obs.mkdir()
    pq.write_table(pa.Table.from_pylist([row]), obs / "o.parquet")
    pq.write_table(pa.Table.from_pylist([{"file_id": "t", "reason": "infra", "count": 1, "sample_host_ids": []}]),
                   tmp_path / "d.parquet")
    db = tmp_path / "app.duckdb"
    run_reduce(str(obs / "*.parquet"), str(tmp_path / "d.parquet"), FIX / "ref", db, llm=False)
    c = duckdb.connect(str(db), read_only=True)
    assert c.sql("select sector from accounts where account_key='smalltown.edu'").fetchall() == [("education",)]


def test_cert_org_sector_applied(tmp_path):
    import json as _json
    import pyarrow as pa, pyarrow.parquet as pq
    clue = _json.dumps([{"kind": "cert_domain", "value": "springhill.org", "strength": "strong", "field": "cn"},
                        {"kind": "cert_org", "value": "SPRINGHILL MEMORIAL HOSPITAL", "strength": "strong",
                         "field": "ssl.cert.subject.O"}])
    sig = _json.dumps({"exposure_class": {"value": "remote_access", "evidence": "rdp"}})
    row = dict(file_id="t", host_id="6.6.6.6:3389/tcp", ip="6.6.6.6", port=3389, transport="tcp",
               scan_ts="2026-11-27T00:00:00", country="US", city="X", asn="AS9", org="X", isp="Some ISP",
               vendor=None, product=None, version=None, os=None, device_class="remote_access", fw_build_date=None,
               signals=sig, attribution_clues=clue, account_key="springhill.org", evidence="{}")
    obs = tmp_path / "obs"
    obs.mkdir()
    pq.write_table(pa.Table.from_pylist([row]), obs / "o.parquet")
    pq.write_table(pa.Table.from_pylist([{"file_id": "t", "reason": "infra", "count": 1, "sample_host_ids": []}]),
                   tmp_path / "d.parquet")
    db = tmp_path / "app.duckdb"
    run_reduce(str(obs / "*.parquet"), str(tmp_path / "d.parquet"), FIX / "ref", db, llm=False)
    c = duckdb.connect(str(db), read_only=True)
    assert c.sql("select sector from accounts where account_key='springhill.org'").fetchall() == [("healthcare",)]


def test_wide_name_footprint_is_large(tmp_path):
    import json as _json
    import pyarrow as pa, pyarrow.parquet as pq
    clue = _json.dumps([{"kind": "cert_domain", "value": "bigco.com", "strength": "strong", "field": "cn"}])
    sig = _json.dumps({"exposure_class": {"value": "remote_access", "evidence": "rdp"}})
    row = dict(file_id="t", host_id="7.7.7.7:3389/tcp", ip="7.7.7.7", port=3389, transport="tcp",
               scan_ts="2026-11-27T00:00:00", country="US", city="X", asn="AS9", org="X", isp="Some ISP",
               vendor=None, product=None, version=None, os=None, device_class="remote_access", fw_build_date=None,
               signals=sig, attribution_clues=clue, account_key="bigco.com", evidence="{}")
    (tmp_path / "obs").mkdir()
    pq.write_table(pa.Table.from_pylist([row]), tmp_path / "obs" / "o.parquet")
    (tmp_path / "names").mkdir()
    pq.write_table(pa.Table.from_pylist([{"domain": "bigco.com", "fqdn": f"h{i}.bigco.com", "net24": f"10.0.{i % 3}"}
                                         for i in range(40)]), tmp_path / "names" / "n.parquet")
    pq.write_table(pa.Table.from_pylist([{"file_id": "t", "reason": "infra", "count": 1, "sample_host_ids": []}]),
                   tmp_path / "d.parquet")
    fits = []
    for names in (None, str(tmp_path / "names" / "*.parquet")):
        db = tmp_path / f"app{len(fits)}.duckdb"
        run_reduce(str(tmp_path / "obs" / "*.parquet"), str(tmp_path / "d.parquet"), FIX / "ref", db, llm=False,
                   names_glob=names)
        c = duckdb.connect(str(db), read_only=True)
        fits.append(c.sql("select fit from account_scores where account_key='bigco.com'").fetchall()[0][0])
        c.close()
    assert fits[1] < fits[0]


def test_funnel_counts_raw_rows_and_distinct_services(tmp_path):
    import json as _json
    import pyarrow as pa, pyarrow.parquet as pq
    clue = _json.dumps([{"kind": "cert_domain", "value": "dup.com", "strength": "strong", "field": "cn"}])
    rows = [dict(file_id="t", host_id="8.8.8.1:500/udp", ip="8.8.8.1", port=500, transport="udp",
                 scan_ts=f"2026-11-27T00:00:{i:02d}", country="US", city="X", asn="AS9", org="X", isp="Y",
                 vendor=None, product=None, version=None, os=None, device_class="edge_security", fw_build_date=None,
                 signals="{}", attribution_clues=clue, account_key="dup.com", evidence="{}") for i in range(5)]
    (tmp_path / "obs").mkdir()
    pq.write_table(pa.Table.from_pylist(rows), tmp_path / "obs" / "o.parquet")
    pq.write_table(pa.Table.from_pylist([{"file_id": "t", "reason": "infra", "count": 10, "sample_host_ids": []}]),
                   tmp_path / "d.parquet")
    db = tmp_path / "app.duckdb"
    run_reduce(str(tmp_path / "obs" / "*.parquet"), str(tmp_path / "d.parquet"), FIX / "ref", db, llm=False)
    f = dict(duckdb.connect(str(db), read_only=True).sql("select stage, count from funnel").fetchall())
    assert f["rows_in"] == 15 and f["kept_rows"] == 5 and f["kept_services"] == 1


def test_account_on_customer_netnames_is_provider(tmp_path):
    import json as _json
    import pyarrow as pa, pyarrow.parquet as pq
    clue = _json.dumps([{"kind": "rdns_domain", "value": "ask4.example", "strength": "medium", "field": "hostnames"},
                        {"kind": "cert_domain", "value": "ask4.example", "strength": "strong", "field": "cn"}])
    sig = _json.dumps({"exposure_class": {"value": "cctv", "evidence": "dvr"}})
    rows = [dict(file_id="t", host_id=f"9.1.1.{i}:80/tcp", ip=f"9.1.1.{i}", port=80, transport="tcp",
                 scan_ts="2026-11-27T00:00:00", country="GB", city="X", asn="AS9",
                 org="Ask4 customers in Leeds" if i < 3 else "Ask4", isp="ASK4", vendor=None, product=None,
                 version=None, os=None, device_class="cctv", fw_build_date=None, signals=sig,
                 attribution_clues=clue, account_key="ask4.example", evidence="{}") for i in range(4)]
    (tmp_path / "obs").mkdir()
    pq.write_table(pa.Table.from_pylist(rows), tmp_path / "obs" / "o.parquet")
    pq.write_table(pa.Table.from_pylist([{"file_id": "t", "reason": "infra", "count": 1, "sample_host_ids": []}]),
                   tmp_path / "d.parquet")
    db = tmp_path / "app.duckdb"
    run_reduce(str(tmp_path / "obs" / "*.parquet"), str(tmp_path / "d.parquet"), FIX / "ref", db, llm=False)
    c = duckdb.connect(str(db), read_only=True)
    assert c.sql("select sector from accounts where account_key='ask4.example'").fetchall() == [("telecom",)]


def test_provider_rule_overrides_llm_sector(tmp_path):
    import json as _json
    import pyarrow as pa, pyarrow.parquet as pq
    clue = _json.dumps([{"kind": "cert_domain", "value": "cesnet.cz", "strength": "strong", "field": "cn"}])
    sig = _json.dumps({"exposure_class": {"value": "database", "evidence": "mysql"}})
    row = dict(file_id="t", host_id="9.2.2.2:3306/tcp", ip="9.2.2.2", port=3306, transport="tcp",
               scan_ts="2026-11-27T00:00:00", country="CZ", city="X", asn="AS2852", org="CESNET", isp="CESNET",
               vendor=None, product=None, version=None, os=None, device_class="database", fw_build_date=None,
               signals=sig, attribution_clues=clue, account_key="cesnet.cz", evidence="{}")
    (tmp_path / "obs").mkdir()
    pq.write_table(pa.Table.from_pylist([row]), tmp_path / "obs" / "o.parquet")
    pq.write_table(pa.Table.from_pylist([{"file_id": "t", "reason": "infra", "count": 1, "sample_host_ids": []}]),
                   tmp_path / "d.parquet")
    db = tmp_path / "app.duckdb"
    run_reduce(str(tmp_path / "obs" / "*.parquet"), str(tmp_path / "d.parquet"), FIX / "ref", db, llm=True,
               llm_client=SimpleNamespace(messages=Fake()), llm_store=tmp_path / "s.duckdb")   # Fake says healthcare
    c = duckdb.connect(str(db), read_only=True)
    assert c.sql("select sector from accounts where account_key='cesnet.cz'").fetchall() == [("telecom",)]
