# Sales Intelligence Platform — Design

Date: 2026-11-28 · Status: builder check done, open questions answered (§11b); awaiting user approval of this doc
Brief: `TASK.md` (Firmable take-home, 5 days, received 2026-11-27, due ~2026-12-02)

## 1. Intent and why

A sales team at a cybersecurity software vendor needs to know **which businesses need security help right now, why, and how confident we are**. The only core input is a Shodan banner export: one 14 GB zstd JSONL file with **16,901,680 rows**, one row per (IP, port, service) seen on 2026-11-27. Hundreds to thousands of such files arrive each month in production.

Reviewers will weigh **how it was built** as much as the app. That means the quality of the signals, how the ranking is shown to work, an AI-native dev loop, and LLM accuracy and cost.

## 2. Goals, non-goals, anti-goals

**Goals**
- A ranked list of **accounts** (companies), not IPs, each with traceable evidence and a confidence level.
- Signals that go beyond Shodan's `product`/`vulns`/`org`: neglect, staleness, exposure class, relevant KEV, urgency.
- Ingestion and scoring that scale to many files per month (stateless per-file map, incremental per-account reduce).
- Measured quality: filter precision/recall, attribution precision/coverage, top-50 audit, LLM accuracy and cost, throughput.
- A hosted app plus a repo plus a short write-up.

**Non-goals**
- Outreach email generation and contact lookup. Contacts are named as the Firmable data integration point.
- A polished UI.
- Real multi-file change detection. It is designed for, but only one file exists, so the demo shows "why now" through certificate expiry.
- ML-trained scoring. There are no outcome labels.

**Anti-goals** (failures even if the app works)
- Honeypots or CDN/cloud infrastructure ranked as top leads.
- Ranking driven by raw CVE counts.
- Showing consumer or personal data (home devices, names in banners) to sales.
- Any active contact with scanned hosts. Everything stays passive.
- An LLM call per row.
- Unverifiable LLM output presented as fact.

## 3. Constraints and facts established during exploration

- The data is Shodan banner JSON. Key fields: `ip_str, port, transport, timestamp, org, isp, asn, hostnames, domains, location, data, product, version, cpe23, os, tags, cloud, http.*, ssl.*, ssh.*, ntlm.*, netbios, snmp, vulns{cve:{cvss,epss,ranking_epss,kev,ransomware_campaign,verified,summary}}, _shodan.*, tcp.*, opts`.
- Counts over the first 500k rows:

  | Field or property | Share |
  |---|---|
  | `org` is cloud/hosting | 68% |
  | `cloud` key | 33% |
  | `http` | 22% |
  | CPE present | 19% |
  | `ssl` | 7% |
  | `vulns` | 2.7% |
  | any KEV | 2.2% (79% of rows with vulns) |
  | cert `subject.O` | 2.3% |
  | `honeypot` tag | 1.9% |
  | `ntlm` | 0.1% |

- Pilot: 10 agents read 100 varied rows exhaustively (reports in `exploration/pilot/reports/`, synthesis in `exploration/pilot/SYNTHESIS.md`). About 12–15 of the 100 were business leads, an agent judgment that has not been measured. The rest were home devices, infrastructure, honeypots (about 10%, mostly untagged) and other noise. Shodan `product`/CPE was wrong in about 30% of cases.
- Rows can be up to ~500 KB because of base64 favicons and HTML.
- A full decompress-and-parse of 2M rows took about 63 s on the dev Mac.
- Shodan already provides useful tags: `eol-os`, `eol-product`, `self-signed`, `open-dir`, `iot`, `honeypot`, `cloud`.
- Reference data, already downloaded to `exploration/vendor/`:

  | Source | Contents |
  |---|---|
  | Rapid7 Recog | 2,663 usable fingerprints |
  | honeydet | 1,691 signatures, 293 usable from the banner alone |
  | CISA KEV | 1,808 entries, 362 ransomware |
  | FIRST EPSS | 413,901 CVEs |
  | endoflife.date | 490 products |

- Recog tested on 1,000 rows (`exploration/scripts/recog_match.py`) identified 41% of rows, with a version in 19.5%. It added OS and device class, for example IIS 7.5 → Windows Server 2008 R2, and caught a fake "Sophos" vs Moxa contradiction.
- Legal and ethical rules: exclude sanctioned countries (at least IR, KP, CU, SY and Crimea-region IPs where identifiable) and consumer and personal data. Use passive analysis only.

## 4. Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **A. Agent/LLM call per row** | Rich judgment, but ~11.6k tokens/row in the pilot means **~196B tokens per file** (~34B even at 2k tokens/row). Slow, non-deterministic and untestable | Rejected |
| **B. Rules only** | Cheap, fast and testable, but can't name companies from free text or classify sector | Rejected as incomplete |
| **C. Funnel: rules for nearly everything, LLM only per new account where rules can't decide, agents for discovery and audit** | Scales and stays testable; the LLM cost is bounded by the number of new accounts and cached | **Chosen** (approved by user) |

## 5. Architecture

```
REFERENCE SNAPSHOT (dated dir, loaded in-memory per worker; refreshed daily)
  Recog · KEV · EPSS · endoflife · NVD CPE→CVE ranges · infra-ASN/org list ·
  honeypot banner sigs · CVE relevance rules · vendor-default-cert list · sanctions list

MAP (per file, chunked, parallel, stateless)
  ① stream+slim → ② filter noise → ③ identify → ④ enrich (cached by product+version)
  → ⑤ extract attribution clues → ⑥ row-level signals
  out: observations/<file_id>/part-*.parquet + drops/<file_id>.parquet (reason counts + sample ids)

REDUCE (per account, incremental)
  resolve clues → accounts (+confidence) · aggregate signals · Need/Fit/Confidence + reasons
  ⑧ LLM for NEW accounts only (name, sector), cached by account key
  out: accounts, account_hosts, account_scores (+ reference_snapshot_date)

APP (hosted, read-only over a precomputed DB file)
```

Scores are recomputed by joining stored observations with today's reference snapshot. The raw files are never re-read.

### 5.1 Stage rules

**① Stream + slim**
- Stream with the zstd decompressor and parse each line. Malformed lines are counted, not fatal.
- Drop favicon/screenshot base64 after computing the favicon MD5 (Recog uses MD5; keep Shodan's mmh3 hash too).
- Truncate HTML to the title plus ~4 KB.
- Keep `tcp.fp`, headers, certificate fields, `ntlm`, `netbios`, `snmp`, `opts` and `vulns` (top fields only).

**② Filter noise.** The order is fixed, and each drop records a reason. *(Amended 2026-11-28 in planning: the honeypot check runs before the infra check, so honeypots hosted on clouds are counted as honeypots.)*
1. Sanctioned country.
2. Infra provider: the ASN/org is on the infra list (CDN, hyperscaler, big SaaS such as Exchange Online, Umbrella, iCloud) **and** there is no customer-owned attribution clue (customer cert O/CN domain, NTLM domain). Customer workloads on a cloud with their own cert are kept.
3. Honeypot or decoy, any of:
   - Shodan `honeypot` tag
   - a honeydet banner-only signature
   - a contradiction: Recog vendor ≠ Shodan product vendor on the same banner; more than N distinct products, titles or CPEs on one port; an OS claimed in a header that conflicts with the `tcp.fp` OS family
   - an implausible software age (e.g. a ~2003 server stack) on a hyperscaler
4. Hostile or non-prospect infrastructure: `open-dir` with offensive-tool filenames, open proxies or proxy farms, scanners.
5. Consumer: Recog/Shodan device class is consumer (smart home, game console, media) or the `iot` tag on a consumer product.
6. Residential line with no business evidence: the ISP product name or reverse-DNS pattern is residential (e.g. `B2C`, `dynamic`, `dsl`, `cable`, `pool`, `abo.wanadoo`) **unless** the device class is business-only (firewall/VPN/UTM, enterprise server software, building or industrial control) or there is a business attribution clue. "Business device overrides residential line" is a deliberate rule (pilot FortiGate case).
7. Personal data: banner free text is never stored in fields shown to sales.

**③ Identify**
- Recog over `http.server`/headers/title/favicon MD5/SSH/FTP/SMTP/SNMP gives vendor, product, version, OS and device class. Fall back to Shodan `product`/`version`/`cpe23`.
- Vendor-specific age extractors:
  - ETag hex timestamp (FortiGate, Dahua family)
  - `Last-Modified`
  - `draytek_vigor.build_time`
  - firmware strings in HTML
  - `snmp.engine_time`
- Device class taxonomy: edge-security (firewall/VPN), remote-access (RDP/VNC/RustDesk/TeamViewer), database/broker, OT/building-control/ICS, CCTV/NVR, mail, collaboration/server-app (SharePoint, Domino, Nextcloud, Grafana, Tableau), web-generic, network-gear, consumer, unknown.

**④ Enrich** (memoized per (vendor, product, version))
- endoflife.date gives EOL status and date.
- The NVD CPE→CVE ranges are matched against **our** product/version. Shodan `vulns` is used as a secondary source.
- KEV gives the in-the-wild and ransomware flags. EPSS gives probability and percentile.
- **Relevance rules** (`cve → condition`) suppress inapplicable CVEs. Seed set from the pilot:
  - HTTP/2-only bugs when no h2 is offered
  - feature-flag-gated Grafana CVEs
  - musl-only bugs on glibc distros
  - CVEs whose product ≠ the identified product

**⑤ Attribution clues** (per row, with strength)

| Clue | Strength |
|---|---|
| Cert `subject.O` (OV/EV) | strong |
| Cert CN/SAN registrable domain, excluding vendor-default certs (Fortinet, DrayTek, SonicWall `192.168.168.168`, `cVuUnit`…) and CDN/shared-hosting certs | strong |
| `ntlm.dns_domain_name`/`dns_forest_name` | strong |
| Non-ISP reverse-DNS registrable domain | medium |
| `org` when `org ≠ isp` and the org is not a hosting reseller; own ASN where `org == isp` and the ASN is not an ISP | medium |
| NetBIOS/computer name | weak |
| HTML title/body org text | weak; goes to the LLM |

**⑥ Row signals** (booleans/values with an evidence pointer)
- exposure class
- relevant_kev, ransomware_kev, max_relevant_epss
- eol, firmware_age_years
- cert_expired, cert_self_signed_or_factory, cert_days_to_expiry
- clock_skew_minutes (`http.headers.date` vs `timestamp`), default_page
- tls_legacy (SSLv3/TLS 1.0/1.1), weak_dh, ike_aggressive, plaintext_auth (SMTP AUTH without STARTTLS, FTP)
- rdp_nla_off, smbv1
- internal_ip_leak (e.g. F5 cookie), uptime_days

### 5.2 Account resolution
- **Account key:** registrable domain (via the Public Suffix List) when available; otherwise a normalized cert O, otherwise an own-ASN org.
- **Confidence:**
  - **high:** ≥2 independent strong clues agree
  - **medium:** one strong, or medium plus LLM
  - **low:** weak only
- Rows that are business-like but have no key go to an **"unattributed business"** pool, keyed by IP. They are shown separately and never mixed into the main ranking.
- An optional **ISP exposure view** aggregates dropped residential exposures per ISP. It is a stretch goal.

### 5.3 Scoring
- **Need (0–100):** a sum of capped category contributions. Starting weights are in the table below and are documented and tunable in one config file.
- **Fit (0–1):** business evidence and sector. Starting points:
  - own ASN/`org == isp` (non-ISP): +0.3
  - `org ≠ isp` customer assignment: +0.15
  - OV/EV cert: +0.2
  - business device class: +0.2
  - attributed domain: +0.2
  - priority sector from the LLM: +0.1
  - capped at 1
- **Rank = Need × Fit.** Confidence is displayed and filterable, and is not multiplied in.
- **Reasons:** every contribution produces a plain-English line with the host, field path and value, e.g. "208.68.191.7:443 — Windows Server 2008 R2 (EOL 2020-01-14), via `http.server: Microsoft-IIS/7.5` + Recog".

| Category | Cap | Starting contributions |
|---|---|---|
| Exploitable | 35 | relevant ransomware KEV 35; relevant KEV 25; relevant EPSS ≥ 0.5: 15; *kev_family* 10 (a product family with KEV history whose version is unknown; amended in planning) |
| Exposure | 25 | OT/building/ICS 25; edge admin/VPN login 20; remote desktop (NLA off +5) 20; database/broker 20; CCTV 15; collaboration server 10 |
| Staleness | 15 | EOL OS/software 15; firmware > 3 y 10; > 1.5 y 5 |
| Neglect | 15 | factory/self-signed cert 5; expired cert 5; clock skew > 15 min 5; default page 5 |
| Crypto | 5 | legacy TLS / weak DH / IKE aggressive / plaintext auth |
| Urgency | 5 | cert expires ≤ 30 days; (multi-file) new exposure |

Multiple hosts per account combine as max per signal plus a small breadth bonus (+1 per extra risky host, capped at 5). This keeps large companies from winning on size alone.

## 6. Data model

```
observations(file_id, ip, port, transport, scan_ts, country, city, asn, org, isp,
             vendor, product, version, os, device_class, fw_build_date,
             signals JSON, attribution_clues JSON, account_key, evidence JSON)
drops(file_id, reason, count, sample_row_ids)
accounts(account_key, display_name, sector, attribution_confidence, clues JSON,
         llm_used bool, first_seen, last_seen)
account_scores(account_key, need, fit, rank_score, confidence, reasons JSON,
               reference_snapshot_date, scored_at)
llm_ledger(call_id, account_key, model, input_tokens, output_tokens, usd, latency_ms,
           prompt_version, output JSON, ts)
labels(row_id, is_business, category, owner, risky, labeller, notes)   -- hand labels
```

Processing uses Parquet + DuckDB. The app reads a single precomputed DuckDB (or SQLite) file containing accounts, account_hosts, account_scores and the drop summary.

## 7. App (hosted, read-only)

1. **Accounts list:** ranked by Need × Fit. Filters: country/state, sector, confidence, device class, signal type (e.g. "relevant ransomware KEV", "edge admin exposed"). Columns: account, sector, Need, Fit, confidence, top 3 reasons, hosts count.
2. **Account page:**
   - why-now (urgency signals)
   - reason lines with evidence
   - hosts table (ip:port, device, version, EOL, KEV)
   - attribution evidence and confidence
   - plain-English talking points built by template from reasons (no LLM)
3. **Plays:** saved signal combinations giving cross-account lists, with CSV export.
4. **Pipeline / method page:** funnel counts from the drop summary (rows in → dropped by reason → accounts), measurement results, LLM cost ledger summary. This shows reviewers the "how".
5. **Unattributed pool** (separate tab), clearly labelled.

## 8. Measurement plan

| What | Method | Output |
|---|---|---|
| Noise filter | ~200 random (not stratified) rows, hand-labelled business/home/infra/honeypot/other | per-class precision/recall |
| Attribution | same set: owner correct? | precision, coverage |
| Golden regression | 100 pilot rows; the expected stage outcome is taken from the agent reports | pytest |
| CVE relevance | pilot counter-examples | unit tests |
| Ranking | agent audit of top 50 accounts plus a human spot-check | % real + risky |
| LLM | name/sector vs labels | accuracy; tokens and $ per 1k accounts |
| Throughput | timed full-file run | rows/s/core; workers for 1,000 files/month (~6.5k rows/s average) |
| Stretch | match accounts to public breach/ransomware victim lists | lift of high-Need accounts |

## 9. AI-native dev loop (documented in the write-up)
1. Agents explore varied rows to find candidate signals (done).
2. Code counts them at scale (done for 500k rows).
3. Rules plus golden tests are built from the agent reports.
4. Agents audit the top-ranked accounts. False positives become rules or tests.
5. A cost ledger records every LLM and agent run. Pilot: ~1.16M tokens for 100 rows, the basis for rejecting approach A.

## 10. Stack (assistant's call; user did not object)
- Python 3.12. Libraries: zstandard, orjson, duckdb, pyarrow, tldextract (PSL), pytest. The LLM is a small Claude model via the Anthropic SDK, with every call logged.
- App: Streamlit, hosted on Streamlit Community Cloud or Render (free tier). The precomputed DB file ships with the app if it is small enough; otherwise it is fetched at startup from object storage.
- Production path (write-up only): object storage for raw files → a queue of file IDs → N stateless map workers (same code) → a warehouse (BigQuery/ClickHouse) → daily reference refresh and re-score → the app.

## 11. Schedule (from 2026-11-28)

| Day | Work |
|---|---|
| D1 | map stage (①–⑥), reference loaders, golden tests; full-file run timed |
| D2 | reduce (accounts, scoring, reasons); hand-label 200 rows; measurements |
| D3 | app + LLM naming with ledger + deploy |
| D4 | agent audit of the top 50, fixes, write-up, buffer; submit by 2026-12-02 |

## 11b. Decisions from the builder check (2026-11-28)
- **Market (user):** a generalist security vendor (exposure management, edge and endpoint) selling to SMB and mid-market **globally**. The §5.3 weights stay balanced, and country is an app filter.
- **Sanctions scope (assistant's call):** exclude comprehensively sanctioned jurisdictions (IR, KP, CU, SY, and occupied Ukrainian regions where geolocation identifies them) **plus RU and BY**, where most Western security vendors don't sell. CN and other countries stay in scope but can be filtered out.
- **Labels (user):** the assistant drafts the ~200 labels **blind**, without looking at pipeline output for those rows. The **user reviews and corrects them on D2** (~30–45 min) in a simple labelling page or CSV. The write-up states this protocol.
- **LLM (user):** an Anthropic API key is available, with a **hard spend cap of $20** for dev plus the final run, enforced in code from the ledger. The LLM runs on (a) low/medium-confidence accounts that have a free-text clue, (b) the top accounts by Need until the budget is used up, and (c) the measurement sample. Results are cached by account key. Accounts without an LLM result keep their rule-based name and sector "unknown".
- **CVE matching v1 (assistant's call):** identified product → KEV `vendorProject`/`product` mapping, plus Shodan `vulns`, both filtered by relevance rules. **Full NVD CPE version-range matching is a stretch goal** and stays out of D1.

## 12. Calls made by the assistant (check these)
- Streamlit plus a free host; Python and DuckDB.
- Starting weights in §5.3 and the Fit points.
- Sanctions list scope.
- "Business device overrides residential line."
- Confidence is shown, not multiplied into rank.
- A 200-row random labelled sample.
- Hand labels done by the assistant, with user review.

## 13. Left to the builder
- Exact infra-ASN list contents, residential hostname regexes, vendor-default-cert list, and the first relevance-rule set (seed from the pilot reports).
- Chunking and parallelism details for the map stage.
- The LLM prompt wording and model choice within "small/cheap", provided the ledger and accuracy check exist.
- UI layout details.
