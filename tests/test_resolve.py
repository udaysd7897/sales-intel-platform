import json

import duckdb
import pytest

from salesintel.accounts.resolve import resolve_accounts


@pytest.fixture(scope="module")
def con(pilot_out):
    c = duckdb.connect()
    resolve_accounts(c, f"{pilot_out}/observations/*/*.parquet")
    return c


def one(con, sql):
    return con.sql(sql).fetchall()


def test_newark_high(con):
    assert one(con, "select attribution_confidence from accounts where account_key='newarkohio.net'") == [("high",)]


def test_iqvia_high_with_org_name(con):
    assert one(con, "select attribution_confidence, display_name from accounts where account_key='iqvia.com'") == \
        [("high", "IQVIA Holdings Inc")]


def test_fortigate_unattributed(con):
    assert one(con, "select count(*) from unattributed_hosts where host_id='186.86.124.125:10443/tcp'") == [(1,)]


def test_hosts_linked(con):
    assert one(con, "select count(*) from account_hosts where account_key='newarkohio.net'")[0][0] >= 1


def test_every_account_host_has_account(con):
    assert one(con, "select count(*) from account_hosts h left join accounts a using(account_key) "
                    "where a.account_key is null") == [(0,)]


def _obs(tmp_path, rows):
    import pyarrow as pa, pyarrow.parquet as pq
    base = dict(file_id="t", port=80, transport="tcp", scan_ts="2026-11-27T00:00:00", country="US", city=None,
                vendor=None, product=None, version=None, os=None, fw_build_date=None, signals="{}", evidence="{}")
    pq.write_table(pa.Table.from_pylist([{**base, **r} for r in rows]), tmp_path / "o.parquet")
    return str(tmp_path / "o.parquet")


def test_isp_ptr_key_rejected(tmp_path):
    clue = json.dumps([{"kind": "rdns_domain", "value": "ocn.ne.jp", "strength": "medium", "field": "hostnames"}])
    rows = [dict(host_id=f"1.1.1.{i}:80/tcp", ip=f"1.1.1.{i}", asn="AS4713", org="Open Computer Network",
                 isp="NTT Communications", device_class="web", attribution_clues=clue, account_key="ocn.ne.jp")
            for i in range(30)]
    c = duckdb.connect()
    resolve_accounts(c, _obs(tmp_path, rows))
    assert c.sql("select count(*) from accounts where account_key='ocn.ne.jp'").fetchall() == [(0,)]


def test_key_spanning_many_asns_rejected(tmp_path):
    clue = json.dumps([{"kind": "cert_org", "value": "Cloudy Corp", "strength": "strong", "field": "o"}])
    rows = [dict(host_id=f"2.2.{i}.1:443/tcp", ip=f"2.2.{i}.1", asn=f"AS{100 + i}", org=f"Net {i}", isp=f"Net {i}",
                 device_class="web", attribution_clues=clue, account_key="cloudy corp") for i in range(8)]
    c = duckdb.connect()
    resolve_accounts(c, _obs(tmp_path, rows))
    assert c.sql("select count(*) from accounts").fetchall() == [(0,)]


def test_duplicate_rows_collapsed_to_one_service(tmp_path):
    clue = json.dumps([{"kind": "cert_domain", "value": "acme.com", "strength": "strong", "field": "ssl"}])
    rows = [dict(host_id="1.2.3.4:500/udp", ip="1.2.3.4", port=500, transport="udp", asn="AS1", org="Acme",
                 isp="Acme", device_class="edge_security", attribution_clues=clue, account_key="acme.com",
                 scan_ts=f"2026-11-27T00:00:{i:02d}") for i in range(31)]
    c = duckdb.connect()
    resolve_accounts(c, _obs(tmp_path, rows))
    assert c.sql("select n_hosts from accounts where account_key='acme.com'").fetchall() == [(1,)]
    assert c.sql("select count(*) from account_hosts where account_key='acme.com'").fetchall() == [(1,)]


def test_network_org_shared_by_many_accounts_is_not_customer_clue(tmp_path):
    from salesintel.accounts.resolve import provider_networks
    rows = []
    for i in range(25):
        clues = json.dumps([{"kind": "cert_domain", "value": f"co{i}.com", "strength": "strong", "field": "ssl"},
                            {"kind": "own_asn", "value": "Videotron Ltee", "strength": "medium", "field": "org"}])
        rows.append(dict(host_id=f"9.9.{i}.1:443/tcp", ip=f"9.9.{i}.1", asn="AS5769", org="Videotron Ltee",
                         isp="Videotron Ltee", device_class="web", attribution_clues=clues, account_key=f"co{i}.com"))
    c = duckdb.connect()
    resolve_accounts(c, _obs(tmp_path, rows))
    assert "Videotron Ltee" in provider_networks(c)
    assert '"own_asn"' not in c.sql("select clues_json from accounts where account_key='co3.com'").fetchall()[0][0]
