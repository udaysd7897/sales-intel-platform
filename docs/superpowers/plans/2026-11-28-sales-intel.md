# Sales Intelligence Platform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn a 16.9M-row Shodan banner export into a hosted, ranked list of companies that need cybersecurity help, with traceable evidence, measured accuracy and logged LLM cost.

**Architecture:** A stateless per-file **map** stage streams rows through identify → filter → enrich → clues → signals and writes Parquet observations. A **reduce** stage groups observations into accounts, scores them as Need × Fit with confidence, and names new accounts with a budget-capped LLM. A Streamlit app reads one precomputed DuckDB file.

**Tech Stack:** Python 3.12, zstandard, orjson, pyarrow, duckdb, tldextract, pyyaml, pydantic, anthropic SDK, streamlit, pytest.

**Spec:** `docs/superpowers/specs/2026-11-28-sales-intel-design.md` (read it first; this plan does not repeat its rationale).

## Global Constraints

- Passive only: no code ever opens a network connection to a scanned IP or hostname. The only network access is reference-data downloads and the Anthropic API.
- Never write banner free text (`data`, raw HTML) into any table the app reads. Only derived fields and short, whitelisted evidence strings (header values, cert fields, titles ≤ 120 chars) may be written.
- Excluded countries: `IR, KP, CU, SY, RU, BY` (+ occupied Ukrainian regions when `location.region_code` identifies them).
- The LLM has a hard spend cap of **$20 total**, enforced from the ledger before every call. The LLM is never called per row.
- Rank = Need × Fit. Confidence is displayed and filterable, never multiplied into rank.
- All scoring weights, caps and thresholds live in `config/scoring.toml`. No magic numbers in code.
- Data paths: the raw file is `b2_download_file_by_id` (never committed) and the reference snapshot is `data/reference/<YYYY-MM-DD>/`. Outputs go to `data/out/`.
- Commit only when the user asks. Commit steps below are prepared commands; run them when committing is approved.

**Spec amendments made while planning** (applied to the spec in Task 1):
1. Filter order puts **honeypot before infra**, so honeypots on clouds are counted as honeypots.
2. Exploitable adds `kev_family` (+10): a product family with KEV history whose version is unknown (e.g. FortiOS from a banner with no version). `relevant_kev` comes only from version-matched CVEs that pass relevance rules.

## Review Focus

1. **Malformed or partial rows:** lines that fail to parse, rows missing `http`/`ssl`/`location`, `vulns` that is `null`, IPv6 rows with `ipv6` instead of `ip_str`. These must be counted as `malformed` or processed, never crash the run. Tests: Task 2.
2. **Shared-hosting certificates:** a cert with dozens of unrelated SAN domains, or a CDN/hosting cert, must not merge unrelated customers into one account. Test: Task 8.
3. **Shodan product contradicted by Recog on a non-cloud ISP** (e.g. 36.255.14.35, "Linksys" vs OpenSSH on RailTel) must not be dropped as a honeypot. Test: Task 6.
4. **LLM failure or budget exhaustion:** timeout, refusal, invalid JSON or cap reached must leave the account with its rule-based name, sector `unknown`, and a ledger row. Test: Task 13.
5. **Empty app filters:** filters with no results, or an account with zero reasons, must render a clear empty state, not an exception. Test: Task 14.

---

## File Structure

```
pyproject.toml · .gitignore · README.md · docs/WRITEUP.md
config/
  scoring.toml            weights, caps, thresholds, fit points, llm settings, prices
  device_classes.toml     product/vendor keyword → device_class; business-only classes
  favicon_hashes.toml     shodan mmh3 favicon hash → (vendor, product, device_class)
  eol_map.toml            identified product/os regex → endoflife slug [+ cycle]
  relevance_rules.toml    cve → precondition
  lists/infra_asns.txt · sanctioned.txt · residential_patterns.txt
       vendor_default_certs.txt · consumer_markers.txt · hostile_opendir_markers.txt
salesintel/
  models.py               dataclasses + enums shared by all stages
  config.py               load_config() → Config
  io.py                   iter_rows(), slim()
  reference/recog.py      RecogDB (port of exploration/scripts/recog_match.py)
  reference/feeds.py      load_kev(), load_epss(), EolIndex
  reference/snapshot.py   ReferenceSnapshot.load(dir), refresh(dir)
  pipeline/identify.py    identify()
  pipeline/filters.py     classify_noise()
  pipeline/enrich.py      Enricher
  pipeline/clues.py       extract_clues()
  pipeline/signals.py     row_signals()
  pipeline/map_run.py     process_row(), run_map()  (CLI: python -m salesintel.pipeline.map_run)
  accounts/resolve.py     resolve_accounts()
  accounts/score.py       score_account(), talking_points()
  accounts/reduce_run.py  run_reduce() → data/out/app.duckdb (CLI)
  llm/ledger.py           Ledger
  llm/namer.py            AccountNamer
  eval/sample.py · eval/metrics.py
app/queries.py · app/streamlit_app.py
tests/fixtures/pilot100.jsonl · tests/fixtures/golden.csv · tests/fixtures/ref/…
tests/test_*.py (one per module)
```

---

### Task 1: Scaffold, config and shared models

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `salesintel/__init__.py`, `salesintel/models.py`, `salesintel/config.py`, `config/scoring.toml`, `config/lists/*.txt` (seed contents below), `tests/fixtures/pilot100.jsonl` (copy of `exploration/pilot/all100.jsonl`), `tests/test_config.py`
- Modify: `docs/superpowers/specs/2026-11-28-sales-intel-design.md` (apply the two amendments in §5.1 ② and §5.3)

**Interfaces:**
- Produces, in `salesintel/models.py`:
  - `class DropReason(StrEnum)`: `SANCTIONED, HONEYPOT, INFRA, HOSTILE, CONSUMER, RESIDENTIAL, MALFORMED`
  - `DeviceClass` (StrEnum): `EDGE_SECURITY, REMOTE_ACCESS, DATABASE, OT, CCTV, MAIL, COLLABORATION, WEB, NETWORK, CONSUMER, UNKNOWN`
  - `Identity(vendor, product, version, os, device_class: DeviceClass, fw_build_date: date|None, recog_vendors: frozenset[str], shodan_product: str|None, sources: tuple[str,...])`
  - `CveFinding(cve, cvss: float|None, epss: float, kev: bool, ransomware: bool, relevant: bool, suppressed_by: str|None)`
  - `Enrichment(eol: bool|None, eol_date: date|None, cves: tuple[CveFinding,...], kev_family: bool)`
  - `Clue(kind: str, value: str, strength: Literal["strong","medium","weak"], field: str)`
  - `Signal(name: str, value: float|bool|int|str, evidence: str)`
  - `Observation`: one dataclass with the fields of spec §6 `observations`, plus `host_id` (`f"{ip}:{port}/{transport}"`)
  - `Reason(category: str, points: float, text: str, host_id: str, field: str)`
  - `AccountScore(account_key, need: float, fit: float, rank_score: float, confidence: Literal["high","medium","low"], reasons: tuple[Reason,...])`
- Produces `load_config(root: Path = Path("config")) -> Config`. `Config` holds the parsed toml dicts and the list files as `frozenset[str]` (lowercased, `#` comments stripped).

- [ ] **Step 1: Initialise the repo.** Run `git init` in `/Users/sid/sales-platform`. `.gitignore` covers: `b2_download_file_by_id`, `data/`, `exploration/vendor/`, `exploration/sample/`, `*.parquet`, `*.duckdb`, `.env`, `__pycache__/`, `.venv/`. Create a venv and install the package with dev dependencies (`pip install -e '.[dev]'`).
- [ ] **Step 2: Write `config/scoring.toml`** with the exact §5.3 values:
  ```toml
  [caps]      exploitable=35 exposure=25 staleness=15 neglect=15 crypto=5 urgency=5 breadth=5
  [exploitable] ransomware_kev=35 relevant_kev=25 epss_ge_0_5=15 kev_family=10
  [exposure]  ot=25 edge_security=20 remote_access=20 rdp_nla_off_bonus=5 database=20 cctv=15 collaboration=10
  [staleness] eol=15 fw_gt_3y=10 fw_gt_1_5y=5
  [neglect]   factory_or_self_signed_cert=5 expired_cert=5 clock_skew=5 default_page=5
  [crypto]    any=5
  [urgency]   cert_expiring=5 new_exposure=5
  [breadth]   per_extra_risky_host=1
  [fit]       own_asn=0.3 org_ne_isp=0.15 ov_ev_cert=0.2 business_device=0.2 attributed_domain=0.2 priority_sector=0.1 cap=1.0
  [thresholds] clock_skew_minutes=15 cert_expiring_days=30 epss_high=0.5 vuln_count_outlier=300 shared_cert_san_limit=10 max_products_per_port=10
  [llm] model="claude-opus-5-5" budget_usd=20.0 price_in_per_mtok=4.00 price_out_per_mtok=20.00 max_tokens=2048
  [sectors] priority=["healthcare","government","education","finance","manufacturing","legal"]
  ```
- [ ] **Step 3: Seed the list files.** One entry per line.
  - `sanctioned.txt`: the six country codes.
  - `infra_asns.txt`: AS13335, AS16509, AS14618, AS15169, AS396982, AS8075, AS45102, AS37963, AS132203, AS45090, AS55990, AS20940, AS16625, AS19551, AS14061, AS16276, AS24940, AS63949, AS54113, AS714, AS36692, AS8068.
  - `residential_patterns.txt` (regexes, case-insensitive, matched against `org`, `isp` and each hostname): `\bb2c\b`, `dynamic`, `\bdyn\b`, `\bdsl\b`, `adsl`, `\bcable\b`, `\bpool\b`, `abo\.wanadoo`, `home`, `broadband`, `residential`, `\bfttx?h\b`, `customer[- ]?ip`.
  - `vendor_default_certs.txt` (substring matched against cert subject O/CN): `fortinet`, `draytek`, `192.168.168.168`, `sonicwall`, `cvuunit`, `ivu`, `localhost`, `synology`, `qnap`, `hikvision`, `dahua`, `ubiquiti`.
  - `consumer_markers.txt` (substring of product/title/`data`): `hue`, `spotify connect`, `gameconsole`, `playstation`, `xbox`, `chromecast`, `roku`, `sonos`, `satisfactory`, `minecraft`, `light bulb`.
  - `hostile_opendir_markers.txt`: `run_cmd`, `waf_bisect`, `webconfig`, `webshell`, `shell.asp`, `cmd.asp`, `exploit`, `payload`, `mimikatz`, `beacon`.
- [ ] **Step 4: Write failing test `tests/test_config.py`.**
  - `test_caps_match_spec`: `cfg.scoring["caps"]["exploitable"] == 35` and `sum(cfg.scoring["caps"][k] for k in ("exploitable","exposure","staleness","neglect","crypto","urgency")) == 100`
  - `test_lists_loaded`: `"ir" in cfg.lists["sanctioned"]` and `"as13335" in cfg.lists["infra_asns"]`
- [ ] **Step 5: Run and confirm failure.** `pytest tests/test_config.py -v` → FAIL (ImportError).
- [ ] **Step 6: Implement `models.py` and `config.py`** with the interfaces above (`tomllib`, frozen dataclasses).
- [ ] **Step 7: Run and confirm pass.** `pytest tests/test_config.py -v` → PASS.
- [ ] **Step 8: Apply the two spec amendments**, then commit: `git add -A && git commit -m "chore: scaffold salesintel package, config and models"`

### Task 2: Streaming reader and slimming

**Files:** Create `salesintel/io.py`, `tests/test_io.py`

**Interfaces:**
- Produces:
  - `iter_rows(path: Path, limit: int|None = None, start_line: int = 0) -> Iterator[tuple[int, dict|None]]`: yields `(line_no, row)` with `row=None` for unparseable lines. Reads zstd when the file starts with the zstd magic `28 b5 2f fd`, plain JSONL otherwise.
  - `slim(row: dict) -> dict`: returns a copy with
    - `http.favicon.data` replaced by `http.favicon.md5` (hex MD5 of the base64-decoded bytes), with Shodan's `hash` kept
    - `screenshot.data` removed
    - `http.html` truncated to 4,096 chars
    - `data` truncated to 2,048 chars
    - `vulns` sorted by EPSS descending and cut to the top 50, with `_vulns_total` added
  - `host_ip(row) -> str|None`: `ip_str`, else `ipv6`, else None

- [ ] **Step 1: Write failing tests.**
  - `test_slim_replaces_favicon_with_md5`: for the first pilot row that has `http.favicon.data`, the slimmed row has no `data` key in the favicon, and `md5` has length 32.
  - `test_slim_bounds_size`: the max `len(orjson.dumps(slim(r)))` over pilot100 is < 60_000.
  - `test_iter_rows_marks_malformed`: write a tmp JSONL with lines `{"a":1}`, `not json` and `{"b":2`. Collecting it gives `[(0, {...}), (1, None), (2, None)]`.
  - `test_host_ip_ipv6`: `host_ip({"ipv6": "2001:db8::1"}) == "2001:db8::1"`
  - `test_slim_tolerates_missing_sections`: `slim({"port": 80, "vulns": None})` does not raise.
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_io.py -v` → FAIL
- [ ] **Step 3: Implement `salesintel/io.py`**: `zstandard.ZstdDecompressor().stream_reader` wrapped in `io.TextIOWrapper` and parsed with `orjson.loads`.
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_io.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: streaming zstd reader and row slimming"`

### Task 3: Reference feeds and snapshot

**Files:** Create `salesintel/reference/feeds.py`, `salesintel/reference/snapshot.py`, `config/eol_map.toml`, `tests/fixtures/ref/` (tiny copies: a 3-entry `kev.json` with CVE-2019-0604 ransomware "Known", CVE-2023-44487 "Unknown", and one more; a 4-row `epss.csv.gz` with the `#model_version` comment line; `eol/products/windows-server.md`, `centos.md`, `grafana.md` copied from `exploration/vendor/eol/products/`), `tests/test_reference.py`

**Interfaces:**
- Produces:
  - `load_kev(path) -> dict[str, KevEntry]`, where `KevEntry(vendor: str, product: str, ransomware: bool)`
  - `load_epss(path) -> dict[str, tuple[float, float]]` (score, percentile; skips the `#` line)
  - `EolIndex.load(products_dir: Path, eol_map: dict) -> EolIndex`, with `EolIndex.lookup(text: str, version: str|None, on: date) -> tuple[bool|None, date|None]`
    - `text` is an identified product/OS string; `eol_map` regexes map it to a slug and an optional fixed cycle.
    - Otherwise the cycle is the longest `releaseCycle` that is a prefix of `version` (by dotted segments).
    - `eol: false` means not EOL. An unknown product gives `(None, None)`.
  - `ReferenceSnapshot.load(dir: Path, cfg: Config) -> ReferenceSnapshot`, with fields `kev`, `epss`, `eol`, `recog` (Task 4) and `snapshot_date`
  - `refresh(dest_root: Path) -> Path`: downloads into `dest_root/<today>/`:
    - KEV from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
    - EPSS from `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
    - shallow git clones of `endoflife-date/endoflife.date` and `rapid7/recog`
- `eol_map.toml` seed:
  - `Windows Server 2008 R2` → `windows-server` / `2008-r2-sp1`
  - `Windows Server 2012 R2` → `windows-server` / `2012-r2`
  - `CentOS` → `centos`
  - `Grafana` → `grafana`
  - `Apache` HTTPD → `apache-http-server`
  - `nginx` → `nginx`
  - `PHP` → `php`
  - `FortiOS` → `fortios`
  - `SharePoint` → `sharepoint`
  - `MariaDB` → `mariadb`
  - `RabbitMQ` → `rabbitmq`
  - `Tomcat` → `tomcat`
  - `Debian` → `debian`
  - `Ubuntu` → `ubuntu`
  - `FreeBSD` → `freebsd`

- [ ] **Step 1: Write failing tests.**
  - `test_kev_ransomware_flag`: `load_kev(...)["CVE-2019-0604"].ransomware is True`
  - `test_epss_parses`: the fixture EPSS score for `CVE-2019-0604` is a float in [0, 1]
  - `test_eol_windows_2008r2`: `idx.lookup("Windows Server 2008 R2", None, date(2026,11,27))[0] is True`
  - `test_eol_centos7`: `lookup("CentOS", "7", date(2026,11,27)) == (True, date(2024,6,30))`
  - `test_eol_unknown_product`: `lookup("Acme Widget", "1.0", ...) == (None, None)`
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_reference.py -v` → FAIL
- [ ] **Step 3: Implement `feeds.py` and `snapshot.py`** (YAML front matter parsed with `yaml.safe_load` on the text between the first two `---` lines).
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_reference.py -v` → PASS
- [ ] **Step 5: Download the real snapshot.** Run `python -c "from salesintel.reference.snapshot import refresh; print(refresh(Path('data/reference')))"`. Expected: a printed path, and that dir contains `kev.json`, `epss.csv.gz`, `eol/`, `recog/`.
- [ ] **Step 6: Commit.** `git commit -am "feat: KEV/EPSS/endoflife reference loaders and refresh"`

### Task 4: Recog matcher

**Files:** Create `salesintel/reference/recog.py` (port of `exploration/scripts/recog_match.py`), `config/favicon_hashes.toml`, `tests/test_recog.py`

**Interfaces:**
- Produces `RecogDB.load(xml_dir: Path) -> RecogDB` and `RecogDB.match(row: dict) -> dict[str, str]`.
  - The returned keys are Recog param names (`service.vendor`, `service.product`, `service.version`, `hw.vendor`, `hw.device`, `os.vendor`, `os.product`, `os.version`, `service.cpe23`) plus `_sources`.
  - It runs on a **slimmed** row, using `http.favicon.md5` instead of decoding base64.
- `favicon_hashes.toml` seed: `-563462974 = {vendor="Carrier", product="i-Vu", device_class="ot"}`. Add more as Task 15 audits find them.

- [ ] **Step 1: Write failing tests** on pilot rows (look them up by `ip_str`, then `slim`):
  - `test_newark_os`: for `208.68.191.7`, `m["os.product"] == "Windows Server 2008 R2"` and `m["service.product"] == "IIS"`
  - `test_moxa_contradiction_visible`: for `139.9.44.223`, `m["service.vendor"] == "Moxa"`
  - `test_hue_device`: for `212.92.83.73`, `m["hw.device"] == "Light Bulb"`
  - `test_checkpoint_firewall`: for `41.66.212.34`, `m["hw.device"] == "Firewall"`
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_recog.py -v` → FAIL
- [ ] **Step 3: Port the matcher.** Keep the `EXTRACT` map and the Ruby→Python regex shim from the exploration script. The favicon extractor now reads `favicon.md5`.
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_recog.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: Recog fingerprint matcher"`

### Task 5: Identify

**Files:** Create `salesintel/pipeline/identify.py`, `config/device_classes.toml`, `tests/test_identify.py`

**Interfaces:**
- Consumes: `RecogDB.match`, `Config`, `models.Identity`, `models.DeviceClass`
- Produces `identify(row: dict, recog: RecogDB, cfg: Config) -> Identity`.
  - **Vendor/product/version:** Recog `service.*`, else `hw.*`, else the vendor and product of the first `cpe23` (e.g. `cpe:2.3:o:fortinet:fortios` → `fortinet` / `fortios`), else Shodan `product` (vendor = its first token) and `version`.
  - **OS:** Recog `os.product`, else Shodan `os`.
  - **`recog_vendors`:** lowercased first token of every Recog `*.vendor` value.
  - **`device_class`:** resolved in this order:
    1. favicon hash table
    2. `device_classes.toml` keyword match on product/vendor/title/`hw.device`
    3. port map (3389/5900/21116 → remote_access; 3306/5432/27017/6379/9200/5672/1433 → database; 502/102/9600/47808/20000/44818 → ot; 37777 → cctv; 25/465/587/993/995 → mail)
    4. `web` if `http` is present, else `unknown`
  - **`fw_build_date`:**
    1. ETag `"<hex>-<hex8>"`: take the last hex group as a Unix timestamp when it is between 2005-01-01 and the scan date
    2. else `http.headers.last-modified`
    3. else `draytek_vigor.build_time`
- `device_classes.toml` seed:
  - **edge_security:** fortigate, fortinet, sonicwall, check point, draytek, sophos, palo alto, pan-os, pfsense, cisco asa, watchguard, firewall, vpn, globalprotect, pulse secure, citrix gateway, opengear
  - **cctv:** dahua, hikvision, dw spectrum, cp plus, intelbras, nvr, dvr, xvr
  - **ot:** i-vu, omron, modbus, niagara, scada, bacnet, plc
  - **collaboration:** sharepoint, domino, nextcloud, grafana, tableau, exchange, owncloud, confluence, jira
  - **remote_access:** rdp, vnc, rustdesk, teamviewer
  - **consumer:** see `consumer_markers.txt`
  - **business_only:** `["edge_security","ot","collaboration","database"]`

- [ ] **Step 1: Write failing tests:**
  - `test_fortigate_build_date`: `186.86.124.125` → `device_class == EDGE_SECURITY` and `fw_build_date == date(2024,5,14)` (ETag `"83-6642a980"`)
  - `test_ivu_is_ot`: `63.231.92.59` → `device_class == OT` and `product == "i-Vu"`
  - `test_newark_collab`: `208.68.191.7` → `os == "Windows Server 2008 R2"` and `device_class == COLLABORATION` (the `SPRequestGuid` header ⇒ SharePoint; add `sprequestguid` to the collaboration keywords matched on header names)
  - `test_ps5_consumer`: `90.39.144.183` → `device_class == CONSUMER`
  - `test_dahua_cctv`: `85.221.196.190` → `device_class == CCTV`
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_identify.py -v` → FAIL
- [ ] **Step 3: Implement `identify()`.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_identify.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: identify product, OS, device class and firmware age"`

### Task 6: Noise filters

**Files:** Create `salesintel/pipeline/filters.py`, `tests/test_filters.py`

**Interfaces:**
- Consumes: `Identity`, `Config`, and `extract_clues` (Task 8; imported lazily, or pass `has_customer_clue: bool` in — use the parameter)
- Produces `classify_noise(row: dict, ident: Identity, cfg: Config, has_customer_clue: bool) -> DropReason | None`.
  The checks run **in this order** and the first match wins:
  1. **SANCTIONED:** `location.country_code` (lowercased) is in `sanctioned`.
  2. **HONEYPOT**, any of:
     - `"honeypot" in tags`
     - **vendor contradiction:** the Shodan product's first token isn't in `recog_vendors`, none of `recog_vendors` appears in the lowercased Shodan product, and the ASN is in `infra_asns` or `cloud` is set
     - more than `max_products_per_port` distinct entries across `cpe23` and the `http.components` keys, **on infra/cloud only**
     - an **ancient stack on cloud:** the server header matches `Apache/(1\.|2\.0\.)|PHP/(4|5\.[0-2])\b|IIS/[1-6]\.`, and the ASN is infra or `cloud` is set
     - `_vulns_total >= vuln_count_outlier` on infra/cloud
  3. **INFRA:** the ASN is in `infra_asns` and not `has_customer_clue`.
  4. **HOSTILE:** `open-dir` in tags and any `hostile_opendir_markers` substring appears in `http.html`.
  5. **CONSUMER:** `device_class == CONSUMER`.
  6. **RESIDENTIAL:** a `residential_patterns` regex matches `org`, `isp` or a hostname, **and** `device_class` is not in `business_only` **and** not `has_customer_clue`.

- [ ] **Step 1: Write failing tests** (pilot rows → `identify` → `classify_noise`, with `has_customer_clue` from `extract_clues` once Task 8 exists; until then pass the literal shown):

  | Test | IP | `has_customer_clue` | Expected |
  |---|---|---|---|
  | `test_cloudflare_infra` | `1.0.0.1` | False | `INFRA` |
  | `test_hue_consumer` | `212.92.83.73` | False | `CONSUMER` |
  | `test_ps5_consumer` | `90.39.144.183` | False | `CONSUMER` |
  | `test_iran_sanctioned` | `2.181.48.4` | False | `SANCTIONED` |
  | `test_gpon_b2c_residential` | `85.221.196.190` | False | `RESIDENTIAL` |
  | `test_sophos_moxa_honeypot` | `139.9.44.223` | False | `HONEYPOT` |
  | `test_ancient_stack_honeypot` | `3.11.68.121` | False | `HONEYPOT` |
  | `test_opendir_hostile` | `192.236.187.90` | False | `HOSTILE` |
  | `test_fortigate_on_cable_kept` | `186.86.124.125` | False | `None` (business device overrides residential) |
  | `test_newark_kept` | `208.68.191.7` | True | `None` |
  | `test_iqvia_kept` | `162.44.60.14` | True | `None` |
  | `test_isp_contradiction_not_honeypot` (Review Focus 3) | `36.255.14.35` | False | not `HONEYPOT` |

- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_filters.py -v` → FAIL
- [ ] **Step 3: Implement `classify_noise()`.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_filters.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: ordered noise filters with honeypot contradiction rules"`

### Task 7: Enrich with relevance rules

**Files:** Create `salesintel/pipeline/enrich.py`, `config/relevance_rules.toml`, `tests/test_enrich.py`

**Interfaces:**
- Consumes: `ReferenceSnapshot`, `Identity`
- Produces `Enricher(ref: ReferenceSnapshot, cfg: Config)`, with `Enricher.enrich(row: dict, ident: Identity, scan_date: date) -> Enrichment`.
  - **EOL:** call `ref.eol.lookup` on `ident.os`, then `ident.product`, using the first non-None result. Memoize this by `(vendor, product, version, os)` with `functools.lru_cache(maxsize=200_000)`.
  - **CVEs:** take the CVEs from `row["vulns"]`, with KEV and ransomware from `ref.kev` (falling back to the row flags) and EPSS from `ref.epss` (falling back to the row). For each one, set `relevant = True` unless a rule suppresses it, and record the rule name in `suppressed_by`.
  - **Product-mismatch rule:** if the CVE is in KEV, its KEV `product` must fuzzy-match (lowercase token overlap) one of `ident.product`, `ident.os`, or a collaboration keyword found in the headers.
  - **`kev_family`:** `ident.version is None`, and some KEV entry's `vendor` matches `ident.vendor` and its `product` matches `ident.product`.
- `relevance_rules.toml`:
  ```toml
  [rules."CVE-2023-44487"] require = "h2_offered"           # ssl.alpn contains "h2"
  [rules."CVE-2024-9264"]  require = "html_contains:sqlExpressions"
  [rules."CVE-2026-123158"] require = "os_not:centos"       # musl-only; CentOS is glibc
  [rules."CVE-2023-48795"] require = "service_is:ssh"       # Terrapin only on SSH ports
  ```

- [ ] **Step 1: Write failing tests:**
  - `test_newark_ransomware_relevant`: `208.68.191.7` → some finding `cve=="CVE-2019-0604"` with `ransomware and relevant`, and `enrichment.eol is True`
  - `test_http2_suppressed_without_h2`: for a row with `ssl.alpn == []` and `vulns` containing `CVE-2023-44487`, that finding has `relevant is False` and `suppressed_by == "h2_offered"`
  - `test_grafana_flag_suppressed`: `38.188.186.6` → `CVE-2024-9264.relevant is False`
  - `test_fortigate_kev_family`: `186.86.124.125` → `kev_family is True` (needs a KEV entry with vendor Fortinet in the fixture)
  - `test_enrich_cache_hits`: enriching the same identity twice calls `eol.lookup` once (assert via `cache_info().hits >= 1`)
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_enrich.py -v` → FAIL
- [ ] **Step 3: Implement `Enricher`.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_enrich.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: EOL/KEV/EPSS enrichment with CVE relevance rules"`

### Task 8: Attribution clues

**Files:** Create `salesintel/pipeline/clues.py`, `tests/test_clues.py`

**Interfaces:**
- Produces `extract_clues(row: dict, cfg: Config) -> list[Clue]` and `has_customer_clue(clues: list[Clue]) -> bool` (True when any clue is strong or medium). The `value` of a domain clue is the registrable domain from `tldextract` (offline: `tldextract.TLDExtract(suffix_list_urls=())`).

  | Clue | Source | Strength |
  |---|---|---|
  | `cert_org` | `ssl.cert.subject.O`, if not vendor-default | strong only when the issuer CN contains `OV` or `EV`, or is from Sectigo/DigiCert OV/EV; otherwise medium |
  | `cert_domain` | CN and SAN registrable domains | strong; **skipped entirely** if the cert has > `shared_cert_san_limit` distinct registrable domains (shared hosting) or matches a vendor-default cert |
  | `ntlm_domain` | `ntlm.dns_domain_name` / `dns_forest_name` | strong |
  | `rdns_domain` | each hostname's registrable domain, if not an ISP/cloud domain | medium. ISP/cloud means the domain matches a residential pattern, belongs to an `infra_asns` provider (`amazonaws.com`, `googleusercontent.com`, `hwclouds-dns.com`, `your-server.de`, …; keep this list in `infra_asns.txt` under a `# domains` section), or equals the registrable domain of the `isp` hostname |
  | `org_assignment` | `org` | medium, when `org != isp` and the org isn't a hosting reseller |
  | `own_asn` | `org` | medium, when `org == isp` and the org isn't an ISP or telco (keyword check: telecom, communications, broadband, cable, internet, telmex, verizon, comcast…) |
  | `netbios` | `netbios` names | weak |

  **On infra ASNs** (`infra_asns`), only `cert_org`, `cert_domain` and `ntlm_domain` clues are emitted. Reverse DNS and `org` there describe the provider, not a customer (e.g. `1.0.0.1` has `org: APNIC…` ≠ `isp: Cloudflare` and hostname `one.one.one.one`, and neither is a customer).
  | `html_text` | `http.title` | weak, if not generic (`login`, `index`, `home`, `welcome`, `moved`) |

- [ ] **Step 1: Write failing tests:**
  - `test_newark_three_strong`: `208.68.191.7` → the `{c.value for c in clues if c.strength=="strong"} == {"newarkohio.net"}`, with ≥2 strong clues
  - `test_iqvia_ov`: `162.44.60.14` → has a `cert_org` clue `"IQVIA Holdings Inc"` with strength strong, and a `cert_domain` clue `iqvia.com`
  - `test_fortigate_factory_cert_ignored`: `186.86.124.125` → no strong or medium clues
  - `test_ivu_default_cert_ignored`: `63.231.92.59` → no `cert_org` clue
  - `test_shared_hosting_cert_skipped` (Review Focus 2): a synthetic row whose cert has 40 SANs across 40 registrable domains → no `cert_domain` clues
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_clues.py -v` → FAIL
- [ ] **Step 3: Implement**, then switch the Task 6 tests to compute `has_customer_clue` from `extract_clues`.
- [ ] **Step 4: Run both and confirm pass.** `pytest tests/test_clues.py tests/test_filters.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: attribution clue extraction"`

### Task 9: Row signals

**Files:** Create `salesintel/pipeline/signals.py`, `tests/test_signals.py`

**Interfaces:**
- Produces `row_signals(row: dict, ident: Identity, enr: Enrichment, cfg: Config) -> dict[str, Signal]`. These are the spec §5.1 ⑥ names, exactly:
  - `exposure_class`
  - `relevant_kev`, `ransomware_kev`, `max_relevant_epss`, `kev_family`
  - `eol`, `firmware_age_years`
  - `cert_expired`, `cert_factory_or_self_signed`, `cert_days_to_expiry`
  - `clock_skew_minutes`, `default_page`
  - `tls_legacy`, `weak_dh`, `ike_aggressive`, `plaintext_auth`, `rdp_nla_off`, `smbv1`
  - `internal_ip_leak`, `uptime_days`

  Only present (truthy or numeric) signals are returned, and each `evidence` names the field path and value. Notes:
  - `clock_skew_minutes`: `abs(parse(http.headers.date) − timestamp)` in minutes.
  - `uptime_days`: `uptime // 1440` (floor). `cert_days_to_expiry`: floor of `(expires − timestamp).days`.
  - `default_page`: the title or HTML matches `IIS Windows Server|Apache2 .* Default Page|Welcome to nginx|Test Page for the Apache|It works!`.
  - `internal_ip_leak`: the `BIGipServer` cookie decodes to an RFC1918 address, or an `X-Forwarded`/`Location` header contains an RFC1918 address.

- [ ] **Step 1: Write failing tests:**
  - `test_ivu_clock_skew`: `63.231.92.59` → `clock_skew_minutes.value` between 55 and 57
  - `test_fortigate_clock_skew`: `186.86.124.125` → between 24 and 26
  - `test_iqvia_cert_expiring`: `162.44.60.14` → `cert_days_to_expiry.value == 27`
  - `test_newark_signals`: `208.68.191.7` → `ransomware_kev.value is True`, `eol.value is True`, `uptime_days.value == 149`
  - `test_ivu_factory_cert`: `63.231.92.59` → `cert_factory_or_self_signed.value is True`
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_signals.py -v` → FAIL
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_signals.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: row-level signals"`

### Task 10: Map runner, golden test and full-file run

**Files:** Create `salesintel/pipeline/map_run.py`, `tests/fixtures/golden.csv`, `tests/test_map_run.py`

**Interfaces:**
- Consumes: everything from Tasks 2–9
- Produces:
  - `process_row(row: dict, ref: ReferenceSnapshot, enricher: Enricher, cfg: Config, file_id: str) -> Observation | tuple[DropReason, str]`. The tuple is `(reason, host_id)`.
  - `run_map(path: Path, out_dir: Path, ref_dir: Path, workers: int = os.cpu_count(), chunk_lines: int = 200_000, limit: int|None = None) -> MapStats`.
    - Each worker opens the file and skips to its `start_line` with `iter_rows(start_line=...)`. Decompression is sequential per worker, which is acceptable; note it in the write-up as a production change (pre-split files).
    - Writes `out_dir/observations/<file_id>/part-<n>.parquet` and `out_dir/drops/<file_id>.parquet` (`reason, count, sample_host_ids[≤20]`).
    - `MapStats(rows, malformed, kept, drops: dict[str,int], seconds, rows_per_sec)`.
  - CLI: `python -m salesintel.pipeline.map_run --input b2_download_file_by_id --out data/out --ref data/reference/<date> [--limit N]`
- `golden.csv` columns `ip,port,expected` (`expected` = a drop reason, `kept`, or `kept:<account_key>`). Seed rows:
  ```
  1.0.0.1,80,infra · 212.92.83.73,80,consumer · 90.39.144.183,41800,consumer · 2.181.48.4,37777,sanctioned
  85.221.196.190,37777,residential · 139.9.44.223,8029,honeypot · 3.11.68.121,7002,honeypot
  192.236.187.90,8085,hostile · 208.68.191.7,443,kept:newarkohio.net · 162.44.60.14,443,kept:iqvia.com
  186.86.124.125,10443,kept · 63.231.92.59,443,kept · 38.188.186.6,3000,kept
  ```
  (one row per line in the file; `kept:<key>` checks `observation.account_key`)

- [ ] **Step 1: Write failing tests:**
  - `test_golden_pilot_rows`: parametrized over `golden.csv`; `process_row` on the matching pilot row gives the expected outcome
  - `test_run_map_on_fixture`: `run_map(pilot100 as plain JSONL, tmp_path, …)` gives `stats.rows == 100`, `stats.kept + sum(stats.drops.values()) + stats.malformed == 100`, and the observations parquet is readable by DuckDB
  - `test_no_free_text_in_observations` (Global Constraint): no observation column contains the substring `"Samuss"`, and no string column value is longer than 300 chars
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_map_run.py -v` → FAIL
- [ ] **Step 3: Implement.** `account_key` on the observation is the provisional key from clues: strong domain, else strong cert org, else medium domain, else None. Task 11 finalizes it.
- [ ] **Step 4: Run and confirm pass.** `pytest -v` (the whole suite) → PASS
- [ ] **Step 5: Run the full file.** `python -m salesintel.pipeline.map_run --input b2_download_file_by_id --out data/out --ref data/reference/<date>`. Expected: `rows == 16901680`, plus a printed `MapStats`. Record `rows_per_sec` and the drop counts in `docs/WRITEUP.md` (Task 16 draws on them).
- [ ] **Step 6: Commit.** `git commit -am "feat: parallel map stage with golden regression test"`

### Task 11: Account resolution

**Files:** Create `salesintel/accounts/resolve.py`, `tests/test_resolve.py`

**Interfaces:**
- Consumes: the observations parquet (columns from `Observation`)
- Produces `resolve_accounts(con: duckdb.DuckDBPyConnection, obs_glob: str) -> None`. It creates the tables:
  - `accounts(account_key, display_name, attribution_confidence, clues_json, first_seen, last_seen)`
  - `account_hosts(account_key, host_id, …observation columns)`
  - `unattributed_hosts(host_id, …)` for kept rows with no key
- **Confidence:**
  - **high:** ≥2 distinct strong clue kinds agree on the key
  - **medium:** 1 strong, or ≥2 medium
  - **low:** otherwise
- **`display_name`:** strong cert org, else the domain.

- [ ] **Step 1: Write failing tests** over observations built from pilot rows:
  - `test_newark_high`: account `newarkohio.net` has confidence `high`
  - `test_iqvia_high`: `iqvia.com` has confidence `high` (cert_org + cert_domain) and `display_name == "IQVIA Holdings Inc"`
  - `test_fortigate_unattributed`: `186.86.124.125:10443/tcp` is in `unattributed_hosts`
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_resolve.py -v` → FAIL
- [ ] **Step 3: Implement in DuckDB SQL plus small Python helpers.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_resolve.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: account resolution with attribution confidence"`

### Task 12: Scoring, reasons and talking points

**Files:** Create `salesintel/accounts/score.py`, `tests/test_score.py`

**Interfaces:**
- Produces:
  - `score_account(hosts: list[HostView], fit_evidence: FitEvidence, cfg: Config) -> AccountScore`
    - `HostView(host_id, device_class, signals: dict[str, Signal])`
    - `FitEvidence(own_asn, org_ne_isp, ov_ev_cert, business_device, attributed_domain, priority_sector: bool)`
  - `talking_points(score: AccountScore) -> list[str]`: one template sentence per top-3 reason (no LLM)
- **Algorithm (not determined by the signature):**
  ```
  per category: take the max contribution of each signal across hosts, sum within the category, then clamp to caps[category]
  breadth = min(caps.breadth, per_extra_risky_host * (count(hosts with any exploitable/exposure points) - 1))
  need = sum(categories) + breadth          # max 105, clamp to 100
  fit = min(fit.cap, Σ fit points)
  rank_score = round(need * fit, 2)
  ```
  - **Exposure** points come from `device_class` and `exposure_class`.
  - **Crypto** (5) applies if any of `tls_legacy`, `weak_dh`, `ike_aggressive` or `plaintext_auth` is present.
  - **Staleness `fw_gt_3y`/`fw_gt_1_5y`** comes from `firmware_age_years`. **EOL** comes from `eol`.
  - **Exploitable** priority is `ransomware_kev` > `relevant_kev` > `max_relevant_epss >= epss_high` > `kev_family`. Use only the highest one that applies.

- [ ] **Step 1: Write failing tests** (synthetic `HostView`s, no files):
  - `test_newark_like`: one host with `COLLABORATION`, `ransomware_kev=True`, `eol=True`, and fit `org_ne_isp + attributed_domain + business_device` → `need == 60`, `fit == 0.55`, `rank_score == 33.0`
  - `test_caps_hold`: one host with every signal true → `need <= 100`, and each category is within its cap
  - `test_large_company_not_rewarded_for_size`: 30 hosts each with `WEB` and `tls_legacy` → `need == 5` (WEB earns no exposure points, so breadth is 0)
  - `test_breadth_capped`: 30 hosts each with `DATABASE` → `need == 20 + 5`
  - `test_reasons_traceable`: every reason has a non-empty `host_id` and `field`, and `sum(r.points) == need`
  - `test_zero_reason_account` (Review Focus 5): a host with no signals → `need == 0`, `talking_points == []`
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_score.py -v` → FAIL
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_score.py -v` → PASS
- [ ] **Step 5: Commit.** `git commit -am "feat: Need x Fit scoring with traceable reasons"`

### Task 13: LLM namer with ledger and budget cap

**Files:** Create `salesintel/llm/ledger.py`, `salesintel/llm/namer.py`, `tests/test_llm.py`

**Interfaces:**
- Produces:
  - `Ledger(con)`: the table `llm_ledger(call_id, account_key, model, input_tokens, output_tokens, usd, latency_ms, prompt_version, status, output_json, ts)`, with `Ledger.spent_usd() -> float` and `Ledger.record(...)`.
  - `class AccountGuess(BaseModel)`: `name: str`, `sector: Literal[...the cfg sectors list + "other","unknown"]`, `is_business: bool`, `confidence: Literal["high","medium","low"]`, `rationale: str` (≤ 200 chars)
  - `AccountNamer(client, ledger, cfg)`, with `AccountNamer.name(account_key: str, evidence: dict) -> AccountGuess | None`. It returns None without a call when `ledger.spent_usd() + estimated_cost > cfg.llm.budget_usd`, or when the key is already in the cache table `llm_cache(account_key, output_json)`.
  - The call is `client.messages.parse(model=cfg.llm.model, max_tokens=cfg.llm.max_tokens, output_config={"effort": "low"}, messages=[…], output_format=AccountGuess)`. Verify with one live call that `output_config` is accepted together with `output_format`. If it isn't, drop `output_config` and note it in the write-up.
  - **Cost** = `usage.input_tokens * price_in / 1e6 + usage.output_tokens * price_out / 1e6`.
  - **Failures:** catch `anthropic.RateLimitError`, `anthropic.APIStatusError` and `anthropic.APIConnectionError`, plus a `refusal` stop reason, in that order. Each one records a ledger row with a `status` and returns None.
  - **Evidence:** only whitelisted derived fields: domain, cert org, title, city/country, device classes, NetBIOS names. Never the raw `data`.

- [ ] **Step 1: Write failing tests** with a fake client object exposing `messages.parse` (returns an object with `.parsed_output` and `.usage`):
  - `test_cost_recorded`: one call with usage 1,000/200 tokens records `usd == 1000*4/1e6 + 200*20/1e6`
  - `test_budget_blocks_calls`: a ledger pre-filled to $19.999 → `name()` returns None and the fake client's call count is 0
  - `test_cache_hit_no_call`: the second `name()` for the same key gives a call count of 1
  - `test_failure_leaves_rule_name` (Review Focus 4): the fake raises `anthropic.APIConnectionError` → returns None, the ledger `status == "connection_error"`, and no exception propagates
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_llm.py -v` → FAIL
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run and confirm pass.** `pytest tests/test_llm.py -v` → PASS
- [ ] **Step 5: Make one live smoke call** for `63.231.92.59` evidence. Expected: `sector == "healthcare"`, plus a ledger row with `usd > 0`.
- [ ] **Step 6: Commit.** `git commit -am "feat: budget-capped LLM account namer with cost ledger"`

### Task 14: Reduce run, app DB and Streamlit app

**Files:** Create `salesintel/accounts/reduce_run.py`, `app/queries.py`, `app/streamlit_app.py`, `tests/test_app_queries.py`

**Interfaces:**
- Consumes: `resolve_accounts`, `score_account`, `talking_points`, `AccountNamer`, `Ledger`
- Produces:
  - `run_reduce(obs_glob, drops_glob, ref_dir, out_db: Path, llm: bool = True) -> None`. It writes `data/out/app.duckdb` with the tables:
    - `accounts`
    - `account_scores` (with `reasons_json`, `talking_points_json`, `reference_snapshot_date`)
    - `account_hosts`
    - `unattributed_hosts`
    - `funnel` (stage, count)
    - `llm_ledger`
    - `metrics` (filled by Task 15)
  - **LLM order:** (a) the measurement sample, (b) low/medium-confidence accounts with an `html_text` or `netbios` clue, (c) the remaining accounts by `rank_score` descending, until the budget is used up.
  - `app/queries.py`, with each function returning a pandas DataFrame:
    - `list_accounts(con, country=None, sector=None, confidence=None, signal=None, limit=200)`
    - `account_detail(con, key)`
    - `play(con, name)`
    - `funnel(con)`
    - `ledger_summary(con)`
    - `unattributed(con, limit=200)`
  - Plays are defined in `app/queries.py` as `PLAYS = {"Edge device exposed + old firmware": …, "Ransomware-exploited flaw": …, "Building/industrial control exposed": …, "Certificate expiring ≤30 days": …, "EOL server software": …}`.
- **App pages (Streamlit multipage or tabs):**
  1. Accounts: filters + table + CSV download
  2. Account: why-now, reasons, hosts, attribution evidence, talking points
  3. Plays
  4. Method: funnel chart, metrics table, LLM cost
  5. Unattributed

- [ ] **Step 1: Write failing tests** against a tiny DuckDB built from the pilot fixture via `run_map` + `run_reduce(llm=False)`:
  - `test_list_accounts_sorted`: `rank_score` is non-increasing
  - `test_empty_filter_returns_empty_frame` (Review Focus 5): `list_accounts(con, country="ZZ")` returns an empty DataFrame with the expected columns
  - `test_newark_detail`: `account_detail(con, "newarkohio.net")` includes a reason mentioning `CVE-2019-0604`
  - `test_funnel_sums`: the funnel rows-in equals 100
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_app_queries.py -v` → FAIL
- [ ] **Step 3: Implement `run_reduce`, the queries and the app.** Every page handles an empty DataFrame with `st.info(...)`.
- [ ] **Step 4: Run and confirm pass.** `pytest -v` → PASS
- [ ] **Step 5: Build the real DB.** `python -m salesintel.accounts.reduce_run --obs 'data/out/observations/*/*.parquet' --drops 'data/out/drops/*.parquet' --ref data/reference/<date> --out data/out/app.duckdb`. Then run `streamlit run app/streamlit_app.py` and check that the top 10 accounts render and that the Newark detail page shows its reasons.
- [ ] **Step 6: Deploy.**
  - **Size check:** if `app.duckdb` ≤ 100 MB, deploy to Streamlit Community Cloud with the DB committed via Git LFS, or else fetched from a release asset at startup.
  - **Otherwise:** deploy to Render with the DB on a persistent disk.
  - Expected: a public URL loads the Accounts page.
- [ ] **Step 7: Commit.** `git commit -am "feat: reduce stage, app DB and Streamlit app"`

### Task 15: Measurement and agent audit

**Files:** Create `salesintel/eval/sample.py`, `salesintel/eval/metrics.py`, `data/labels/labels.csv` (git-tracked exception in `.gitignore`), `tests/test_metrics.py`; modify `tests/fixtures/golden.csv` (extend to all 100 pilot rows)

**Interfaces:**
- Produces:
  - `random_sample(path, n=200, seed=20261128) -> list[dict]`: reservoir sampling over the full file
  - `metrics.compute(con, labels_csv) -> dict`. It returns:
    - per-class precision/recall for `business, home, infra, honeypot, other`
    - attribution precision/coverage
    - LLM name/sector accuracy on the labelled accounts
    - tokens and $ per 1,000 accounts from the ledger

    It also writes them into the app DB `metrics` table.
- **Labels CSV columns:** `row_id, ip, port, label_class, owner_domain, sector, risky (y/n), labeller, reviewed_by, notes`

- [ ] **Step 1: Write failing tests** with a hand-written 6-row labels CSV: `test_precision_recall_math` (known confusion matrix → exact values) and `test_attribution_precision`.
- [ ] **Step 2: Run and confirm failure.** `pytest tests/test_metrics.py -v` → FAIL
- [ ] **Step 3: Implement `sample.py` and `metrics.py`.** Run `pytest tests/test_metrics.py -v` → PASS.
- [ ] **Step 4: Draft labels blind.** Draw the 200-row sample. Draft labels by reading each slimmed row only, without running the pipeline on those rows. Write `labeller=assistant`.
- [ ] **Step 5: User review checkpoint.** Ask the user to review and correct `data/labels/labels.csv` (~30–45 min), filling `reviewed_by`. **Do not compute final metrics before this is done.**
- [ ] **Step 6: Compute the metrics.** Run `metrics.compute` and store the results in the app DB.
- [ ] **Step 7: Agent audit.** Dispatch an agent with the top 50 accounts (detail JSON only) and ask it to mark each as real+risky / not, with a reason. Turn every false positive into a rule change plus a new `golden.csv` row. Re-run reduce. Record the "% real+risky in top 50" before and after.
- [ ] **Step 8: Extend `golden.csv` to all 100 pilot rows,** using the expected outcomes from `exploration/pilot/reports/batch_*.md`. `pytest -v` → PASS.
- [ ] **Step 9: Commit.** `git commit -am "feat: measurement harness, labels and audit fixes"`

### Task 16: Write-up and README

**Files:** Create `docs/WRITEUP.md`, `README.md`

- [ ] **Step 1: Write `docs/WRITEUP.md`** (≤ 3 pages) with these sections:
  - **Problem:** framed as the sales use cases.
  - **What's really in the data:** the counts from spec §3, plus funnel numbers from the full run.
  - **The dev loop:** pilot agents → counts → rules → golden tests → agent audit, with token costs (pilot ~1.16M tokens/100 rows; why per-row LLM was rejected: ~196B tokens/file).
  - **Signals and why each one predicts need:** cite Liu et al. 2015, CISA KEV, EPSS and endoflife.date.
  - **Scoring:** a table of weights.
  - **How we know it works:** the metrics, the top-50 audit before/after, and LLM accuracy and $.
  - **Scaling to 1,000 files/month:** measured rows/s, the worker count needed, and the production architecture.
  - **Limitations:** single snapshot, the unattributed pool, Shodan coverage.
  - **Next:** passive DNS and CT logs for attribution, Firmable firmographics/contacts join, breach-list validation.
- [ ] **Step 2: Write `README.md`:** setup, `refresh`, `map_run`, `reduce_run`, `streamlit run`, tests, and the hosted URL.
- [ ] **Step 3: Verify.** Run `pytest -v` → all PASS. Then follow the README from a fresh clone of the repo, which must reproduce the app on the fixture data.
- [ ] **Step 4: Commit.** `git commit -am "docs: write-up and README"`
