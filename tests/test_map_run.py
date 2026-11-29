import csv
import json
from pathlib import Path

import duckdb
import pytest

from salesintel.config import load_config
from salesintel.models import Observation
from salesintel.pipeline.enrich import Enricher
from salesintel.pipeline.map_run import process_row, run_map
from salesintel.reference.snapshot import ReferenceSnapshot

FIX = Path(__file__).parent / "fixtures"
GOLDEN = list(csv.DictReader(open(FIX / "golden.csv")))


@pytest.fixture(scope="module")
def ctx():
    cfg = load_config()
    ref = ReferenceSnapshot.load(FIX / "ref", cfg)
    return ref, cfg, Enricher(ref, cfg)


@pytest.mark.parametrize("g", GOLDEN, ids=lambda g: f"{g['ip']}:{g['port']}")
def test_golden_pilot_rows(ctx, pilot_rows, g):
    ref, cfg, enr = ctx
    row = next(r for r in pilot_rows if r.get("ip_str") == g["ip"] and str(r.get("port")) == g["port"])
    out = process_row(row, ref, enr, cfg, "pilot")
    exp = g["expected"]
    if exp.startswith("kept"):
        assert isinstance(out, Observation), out
        if ":" in exp:
            assert out.account_key == exp.split(":", 1)[1]
    else:
        assert not isinstance(out, Observation) and out[0].value == exp


def test_run_map_on_fixture(tmp_path):
    stats = run_map(FIX / "pilot100.jsonl", tmp_path, FIX / "ref", workers=1, chunk_lines=17, file_id="pilot")
    assert stats.rows == 100
    assert stats.kept + sum(stats.drops.values()) + stats.malformed == 100
    n = duckdb.sql(f"select count(*) from read_parquet('{tmp_path}/observations/pilot/*.parquet')").fetchall()[0][0]
    assert n == stats.kept
    d = duckdb.sql(f"select sum(count) from read_parquet('{tmp_path}/drops/pilot.parquet')").fetchall()[0][0]
    assert d == sum(stats.drops.values())


def test_no_free_text_in_observations(tmp_path):
    run_map(FIX / "pilot100.jsonl", tmp_path, FIX / "ref", workers=1, file_id="pilot")
    rows = duckdb.sql(f"select * from read_parquet('{tmp_path}/observations/pilot/*.parquet')").fetchall()
    for r in rows:
        for v in r:
            if isinstance(v, str):
                assert "Samuss" not in v
                if not v.startswith(("{", "[")):
                    assert len(v) <= 300


def test_malformed_lines_counted(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text('not json\n{"port": 80}\n')
    stats = run_map(p, tmp_path / "out", FIX / "ref", workers=1, file_id="bad")
    assert stats.malformed == 1 and stats.rows == 2
    assert stats.drops.get("malformed") == 1  # parsed but no IP


def test_run_map_cli_parallel(tmp_path):
    """The multi-process path, run as production runs it: a separate process via the CLI."""
    import subprocess, sys
    out = subprocess.run([sys.executable, "-m", "salesintel.pipeline.map_run", "--input", str(FIX / "pilot100.jsonl"),
                          "--out", str(tmp_path), "--ref", str(FIX / "ref"), "--workers", "2", "--file-id", "pilot"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    stats = json.loads(out.stdout[out.stdout.index("{"):])
    assert stats["rows"] == 100 and stats["kept"] + sum(stats["drops"].values()) == 100


def test_footprint_names_include_dropped_rows(tmp_path):
    import json as _json
    import duckdb
    rows = [{"ip_str": "104.16.0.1", "port": 443, "transport": "tcp", "asn": "AS13335", "org": "Cloudflare",
             "isp": "Cloudflare", "location": {"country_code": "US"}, "timestamp": "2026-11-27T00:00:00",
             "hostnames": ["www.acme.com"], "ssl": {"cert": {"subject": {"CN": "shop.acme.com"}, "issuer": {"O": "LE"}}}}]
    p = tmp_path / "in.jsonl"
    p.write_text("\n".join(_json.dumps(r) for r in rows) + "\n")
    stats = run_map(p, tmp_path / "out", FIX / "ref", workers=1, file_id="t")
    assert stats.kept == 0
    got = duckdb.sql(f"select domain, fqdn from read_parquet('{tmp_path}/out/names/t/*.parquet') order by fqdn").fetchall()
    assert got == [("acme.com", "shop.acme.com"), ("acme.com", "www.acme.com")]
