import json

from salesintel.io import host_ip, iter_rows, slim


def test_slim_replaces_favicon_with_md5(pilot_rows):
    row = next(r for r in pilot_rows if ((r.get("http") or {}).get("favicon") or {}).get("data"))
    fav = slim(row)["http"]["favicon"]
    assert "data" not in fav
    assert len(fav["md5"]) == 32
    assert "hash" in fav
    assert "data" in row["http"]["favicon"]  # input not mutated


def test_slim_bounds_size(pilot_rows):
    assert max(len(json.dumps(slim(r))) for r in pilot_rows) < 60_000


def test_iter_rows_marks_malformed(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"a":1}\nnot json\n{"b":2\n')
    got = list(iter_rows(p))
    assert got == [(0, {"a": 1}), (1, None), (2, None)]


def test_iter_rows_limit_and_start(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text("".join(f'{{"i":{i}}}\n' for i in range(10)))
    assert [r["i"] for _, r in iter_rows(p, limit=3, start_line=4)] == [4, 5, 6]


def test_iter_rows_reads_zstd(tmp_path):
    import zstandard
    p = tmp_path / "x.zst"
    p.write_bytes(zstandard.ZstdCompressor().compress(b'{"a":1}\n{"a":2}\n'))
    assert [r["a"] for _, r in iter_rows(p)] == [1, 2]


def test_host_ip_ipv6():
    assert host_ip({"ipv6": "2001:db8::1"}) == "2001:db8::1"
    assert host_ip({"ip_str": "1.2.3.4", "ipv6": "x"}) == "1.2.3.4"
    assert host_ip({}) is None


def test_slim_tolerates_missing_sections():
    out = slim({"port": 80, "vulns": None, "http": None})
    assert out["port"] == 80


def test_slim_cuts_vulns_top50_by_epss():
    vulns = {f"CVE-2020-{i}": {"epss": i / 100} for i in range(80)}
    out = slim({"vulns": vulns})
    assert len(out["vulns"]) == 50
    assert out["_vulns_total"] == 80
    assert "CVE-2020-79" in out["vulns"] and "CVE-2020-0" not in out["vulns"]
