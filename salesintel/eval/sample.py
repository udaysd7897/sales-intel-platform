"""Uniform random sample of rows from a (zstd) JSONL file: reservoir sampling, one pass, reproducible."""
from __future__ import annotations

import random
from pathlib import Path

import orjson

from salesintel.pipeline.map_run import _open_binary


def random_sample(path: Path, n: int = 200, seed: int = 20261128) -> list[dict]:
    rng = random.Random(seed)
    reservoir: list[tuple[int, bytes]] = []
    with _open_binary(Path(path)) as fh:
        for i, line in enumerate(fh):
            if len(reservoir) < n:
                reservoir.append((i, line))
            else:
                j = rng.randint(0, i)
                if j < n:
                    reservoir[j] = (i, line)
    out = []
    for i, line in sorted(reservoir):
        try:
            row = orjson.loads(line)
        except orjson.JSONDecodeError:
            continue
        if isinstance(row, dict):
            row["_row_id"] = i
            out.append(row)
    return out
