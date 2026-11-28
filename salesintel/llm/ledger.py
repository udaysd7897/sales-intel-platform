"""Cost ledger for every LLM call (tokens, $ and status), stored in DuckDB."""
from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone

import duckdb


class Ledger:
    def __init__(self, con: duckdb.DuckDBPyConnection):
        self.con = con
        self._lock = threading.RLock()
        con.execute("""create table if not exists llm_ledger(
            call_id varchar, account_key varchar, model varchar, input_tokens bigint, output_tokens bigint,
            usd double, latency_ms bigint, prompt_version varchar, status varchar, output_json varchar, ts varchar)""")
        con.execute("create table if not exists llm_cache(account_key varchar primary key, output_json varchar)")

    def record(self, account_key, model, input_tokens, output_tokens, usd, latency_ms, prompt_version, status,
               output_json, call_id: str | None = None) -> None:
        if call_id is None:
            call_id = uuid.uuid4().hex
        with self._lock:
            self.con.execute("insert into llm_ledger values (?,?,?,?,?,?,?,?,?,?,?)",
                             [call_id, account_key, model, input_tokens, output_tokens, usd, latency_ms,
                              prompt_version, status, output_json, datetime.now(timezone.utc).isoformat()])

    def spent_usd(self) -> float:
        with self._lock:
            return float(self.con.execute("select coalesce(sum(usd), 0) from llm_ledger").fetchall()[0][0])

    def cached(self, account_key: str) -> str | None:
        with self._lock:
            r = self.con.execute("select output_json from llm_cache where account_key = ?", [account_key]).fetchall()
        return r[0][0] if r else None

    def cache(self, account_key: str, output_json: str) -> None:
        with self._lock:
            self.con.execute("insert or replace into llm_cache values (?, ?)", [account_key, output_json])
