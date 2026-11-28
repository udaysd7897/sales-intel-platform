# Exposure-led prospecting — sales intelligence from internet-scan data

A small platform that turns a raw Shodan banner export (16.9M rows, one file) into a ranked list of
**organisations that need cybersecurity help now**, with the evidence behind every point.

- **App:** Streamlit, reads one precomputed DuckDB file (`data/out/app.duckdb`).
- **Write-up:** [`docs/WRITEUP.md`](docs/WRITEUP.md) — approach, key decisions, how it was measured.
- **Design / plan:** `docs/superpowers/specs/` and `docs/superpowers/plans/`.
- **Exploration that shaped the signals:** `exploration/pilot/` (10 agents × 10 rows, synthesis).

## Pipeline

```
raw .zst file ──► MAP (per file, parallel, stateless)                       ──► observations/*.parquet
                   slim → identify (Recog) → filter noise → enrich (EOL/KEV/EPSS + relevance rules)
                   → attribution clues → row signals
observations  ──► REDUCE: resolve accounts (+provider rejection) → Need × Fit scoring with reasons
                   → budget-capped LLM naming (per account, cached)                ──► app.duckdb
app.duckdb    ──► Streamlit app (accounts · account page · plays · unattributed · method & metrics)
```

## Setup

```bash
uv venv --python 3.12 .venv && uv pip install -p .venv -e '.[dev]'
```

## Run

```bash
# 1. reference data snapshot (CISA KEV, FIRST EPSS, endoflife.date, Rapid7 Recog) -> data/reference/<today>/
.venv/bin/python -c "from pathlib import Path; from salesintel.reference.snapshot import refresh; print(refresh(Path('data/reference')))"

# 2. map stage over a raw file (~6 min for 16.9M rows on 8 cores)
.venv/bin/python -m salesintel.pipeline.map_run --input b2_download_file_by_id \
    --out data/out --ref data/reference/<date> --file-id shodan_20261127

# 3. reduce stage -> app DB (add --no-llm to skip naming; LLM spend is capped in config/scoring.toml)
export ANTHROPIC_API_KEY=...
.venv/bin/python -m salesintel.accounts.reduce_run --obs 'data/out/observations/*/*.parquet' \
    --drops 'data/out/drops/*.parquet' --ref data/reference/<date> --out data/out/app.duckdb

# 4. app
.venv/bin/streamlit run app/streamlit_app.py        # or SALESINTEL_DB_URL=<url> to download the DB
```

## Measure

```bash
.venv/bin/python -m salesintel.eval.metrics sample --input b2_download_file_by_id --n 200   # blind label template
.venv/bin/python -m salesintel.eval.metrics predict --ref data/reference/<date>              # pipeline predictions
.venv/bin/python -m salesintel.eval.metrics compute --db data/out/app.duckdb                 # metrics -> app
```

## Tests

```bash
.venv/bin/pytest -q          # unit + golden regression tests on real pilot rows
```

All tunables (weights, caps, thresholds, lists, LLM budget) live in `config/`. Analysis is passive only: nothing
in this repo connects to a scanned host.
