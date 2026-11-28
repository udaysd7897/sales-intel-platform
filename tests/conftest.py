import json
from pathlib import Path

import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def pilot_rows():
    return [json.loads(l) for l in (FIX / "pilot100.jsonl").read_text().splitlines() if l.strip()]


@pytest.fixture(scope="session")
def pilot_by_ip(pilot_rows):
    return {(r.get("ip_str") or r.get("ipv6")): r for r in pilot_rows}


@pytest.fixture(scope="session")
def pilot_out(tmp_path_factory):
    """Map-stage output for the 100 pilot rows (observations + drops parquet)."""
    from salesintel.pipeline.map_run import run_map
    out = tmp_path_factory.mktemp("pilot_out")
    run_map(FIX / "pilot100.jsonl", out, FIX / "ref", workers=1, file_id="pilot")
    return out
