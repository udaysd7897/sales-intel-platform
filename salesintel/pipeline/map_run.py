"""MAP stage: stream one raw file through ①–⑥ and write Parquet observations + drop counts.

A single reader streams raw line batches to a worker pool (decompression happens once).
CLI: python -m salesintel.pipeline.map_run --input FILE --out data/out --ref data/reference/<date>
"""
from __future__ import annotations

import argparse
import dataclasses
import io
import json
import multiprocessing as mp
import os
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import orjson
import pyarrow as pa
import pyarrow.parquet as pq
import zstandard

from salesintel.config import Config, load_config
from salesintel.io import ZSTD_MAGIC, host_ip, slim
from salesintel.models import Clue, DropReason, Observation
from salesintel.pipeline.clues import footprint_names, extract_clues, has_customer_clue
from salesintel.pipeline.enrich import Enricher
from salesintel.pipeline.filters import classify_noise
from salesintel.pipeline.identify import identify, scan_date
from salesintel.pipeline.signals import row_signals
from salesintel.reference.snapshot import ReferenceSnapshot

EVIDENCE_MAX = 120
FLUSH_ROWS = 200_000
SAMPLE_IDS = 20


@dataclass
class MapStats:
    rows: int = 0
    malformed: int = 0
    kept: int = 0
    drops: dict[str, int] = field(default_factory=dict)
    seconds: float = 0.0
    rows_per_sec: float = 0.0


def provisional_account_key(clues: list[Clue]) -> str | None:
    def pick(cands):
        if not cands:
            return None
        c = Counter(cands)
        return sorted(c, key=lambda k: (-c[k], k))[0]

    strong_domains = [c.value for c in clues if c.strength == "strong" and c.kind in ("cert_domain", "ntlm_domain")]
    if strong_domains:
        return pick(strong_domains)
    strong_org = [c.value.strip().lower() for c in clues if c.strength == "strong" and c.kind == "cert_org"]
    if strong_org:
        return pick(strong_org)
    return pick([c.value for c in clues if c.kind == "rdns_domain"])


def _evidence(row: dict) -> dict:
    http = row.get("http") or {}
    subj = ((row.get("ssl") or {}).get("cert") or {}).get("subject") or {}
    ev = {"title": http.get("title"), "server": http.get("server") or (http.get("headers") or {}).get("server"),
          "cert_o": subj.get("O"), "cert_cn": subj.get("CN")}
    return {k: str(v)[:EVIDENCE_MAX] for k, v in ev.items() if v}


def process_row(raw: dict, ref: ReferenceSnapshot, enricher: Enricher, cfg: Config,
                file_id: str) -> Observation | tuple[DropReason, str]:
    ip = host_ip(raw)
    host_id = f"{ip}:{raw.get('port')}/{raw.get('transport') or 'tcp'}"
    if not ip:
        return DropReason.MALFORMED, host_id
    row = slim(raw)
    ident = identify(row, ref.recog, cfg)
    clues = extract_clues(row, cfg)
    reason = classify_noise(row, ident, cfg, has_customer_clue(clues))
    if reason:
        return reason, host_id
    enr = enricher.enrich(row, ident, scan_date(row))
    sigs = row_signals(row, ident, enr, cfg)
    loc = row.get("location") or {}
    return Observation(
        file_id=file_id, host_id=host_id, ip=ip, port=int(row.get("port") or 0),
        transport=row.get("transport") or "tcp", scan_ts=row.get("timestamp") or "",
        country=loc.get("country_code"), city=loc.get("city"), asn=row.get("asn"),
        org=row.get("org"), isp=row.get("isp"), vendor=ident.vendor, product=ident.product,
        version=ident.version, os=ident.os, device_class=ident.device_class.value,
        fw_build_date=ident.fw_build_date.isoformat() if ident.fw_build_date else None,
        signals={k: {"value": s.value, "evidence": s.evidence} for k, s in sigs.items()},
        attribution_clues=[dataclasses.asdict(c) for c in clues],
        account_key=provisional_account_key(clues), evidence=_evidence(row),
    )


# ---- worker pool -------------------------------------------------------------------------
_W: dict = {}


def _init_worker(ref_dir: str, file_id: str):
    cfg = load_config()
    ref = ReferenceSnapshot.load(Path(ref_dir), cfg)
    _W.update(cfg=cfg, ref=ref, enricher=Enricher(ref, cfg), file_id=file_id)


def _process_batch(lines: list[bytes]):
    obs, drops, samples, malformed, names = [], Counter(), defaultdict(list), 0, set()
    for line in lines:
        try:
            raw = orjson.loads(line)
        except orjson.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(raw, dict):
            malformed += 1
            continue
        names |= footprint_names(raw)
        out = process_row(raw, _W["ref"], _W["enricher"], _W["cfg"], _W["file_id"])
        if isinstance(out, Observation):
            obs.append(_obs_record(out))
        else:
            reason, hid = out
            drops[reason.value] += 1
            if len(samples[reason.value]) < SAMPLE_IDS:
                samples[reason.value].append(hid)
    return len(lines), malformed, obs, drops, samples, names


def _obs_record(o: Observation) -> dict:
    d = dataclasses.asdict(o)
    for k in ("signals", "attribution_clues", "evidence"):
        d[k] = json.dumps(d[k], default=str)
    return d


def _open_binary(path: Path):
    with open(path, "rb") as f:
        magic = f.read(4)
    raw = open(path, "rb")
    if magic == ZSTD_MAGIC:
        return io.BufferedReader(zstandard.ZstdDecompressor(max_window_size=2**31).stream_reader(raw, read_size=1 << 22),
                                 buffer_size=1 << 22)
    return raw


def _batches(path: Path, size: int, limit: int | None):
    n = 0
    batch: list[bytes] = []
    with _open_binary(path) as fh:
        for line in fh:
            if limit is not None and n >= limit:
                break
            if not line.strip():
                continue
            batch.append(line)
            n += 1
            if len(batch) >= size:
                yield batch
                batch = []
    if batch:
        yield batch


def run_map(path: Path, out_dir: Path, ref_dir: Path, workers: int | None = None, chunk_lines: int = 5_000,
            limit: int | None = None, file_id: str | None = None, progress: bool = False) -> MapStats:
    path, out_dir = Path(path), Path(out_dir)
    file_id = file_id or path.name.split(".")[0]
    obs_dir = out_dir / "observations" / file_id
    obs_dir.mkdir(parents=True, exist_ok=True)
    for old in obs_dir.glob("part-*.parquet"):
        old.unlink()
    (out_dir / "drops").mkdir(parents=True, exist_ok=True)
    names_dir = out_dir / "names" / file_id
    names_dir.mkdir(parents=True, exist_ok=True)
    for old in names_dir.glob("part-*.parquet"):
        old.unlink()
    stats, drops, samples = MapStats(), Counter(), defaultdict(list)
    buf: list[dict] = []
    names_buf: set = set()
    names_part = 0

    def flush_names():
        nonlocal names_part, names_buf
        if names_buf:
            d, f, n = zip(*names_buf)
            pq.write_table(pa.table({"domain": list(d), "fqdn": list(f), "net24": list(n)}),
                           names_dir / f"part-{names_part:05d}.parquet", compression="zstd")
            names_part += 1
            names_buf = set()
    part = 0
    t0 = time.time()

    def flush():
        nonlocal part, buf
        if buf:
            pq.write_table(pa.Table.from_pylist(buf), obs_dir / f"part-{part:05d}.parquet", compression="zstd")
            part += 1
            buf = []

    workers = workers or os.cpu_count() or 1
    if workers == 1:   # inline: no pool (tests, small files)
        _init_worker(str(ref_dir), file_id)
        results = map(_process_batch, _batches(path, chunk_lines, limit))
        pool = None
    else:
        pool = mp.get_context("spawn").Pool(workers, initializer=_init_worker, initargs=(str(ref_dir), file_id))
        results = pool.imap_unordered(_process_batch, _batches(path, chunk_lines, limit))
    try:
        for n, malformed, obs, d, smp, nm in results:
            names_buf |= nm
            if len(names_buf) >= FLUSH_ROWS:
                flush_names()
            stats.rows += n
            stats.malformed += malformed
            stats.kept += len(obs)
            drops.update(d)
            for k, v in smp.items():
                samples[k].extend(v[: SAMPLE_IDS - len(samples[k])])
            buf.extend(obs)
            if len(buf) >= FLUSH_ROWS:
                flush()
            if progress and stats.rows % 1_000_000 < chunk_lines:
                el = time.time() - t0
                print(f"{stats.rows:,} rows  {stats.rows / el:,.0f} rows/s  kept {stats.kept:,}", flush=True)
    finally:
        if pool:
            pool.close()
            pool.join()
    flush()
    flush_names()
    stats.drops = dict(drops)
    pq.write_table(pa.Table.from_pylist(
        [{"file_id": file_id, "reason": r, "count": c, "sample_host_ids": samples[r]} for r, c in drops.items()]
        or [{"file_id": file_id, "reason": "none", "count": 0, "sample_host_ids": []}]),
        out_dir / "drops" / f"{file_id}.parquet")
    stats.seconds = round(time.time() - t0, 1)
    stats.rows_per_sec = round(stats.rows / stats.seconds, 1) if stats.seconds else 0.0
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", default="data/out")
    ap.add_argument("--ref", required=True)
    ap.add_argument("--workers", type=int)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--file-id")
    a = ap.parse_args()
    stats = run_map(Path(a.input), Path(a.out), Path(a.ref), a.workers, limit=a.limit, file_id=a.file_id, progress=True)
    print(json.dumps(dataclasses.asdict(stats), indent=1))


if __name__ == "__main__":
    main()
