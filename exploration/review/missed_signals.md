# Missed signals: independent review (2026-11-29)

**Question asked:** what does this Shodan file reveal about need, buying triggers or fit (above all company **size**) that the pipeline does not use?

**How it was measured:**
- **One full pass over all 16,901,680 raw rows.** A read-only scratch extractor (no network) pulled about 90 candidate fields per row, including the 11.97M rows the pipeline drops as infrastructure.
- **Joins.** The extract was joined on `host_id` to the 3,793,606 kept observations and to the 118,519 scored accounts in `data/out/app.duckdb`.
- **Ranking impact** was simulated with the pipeline's own category caps from `score.py` / `scoring.toml`. "Top 1000" means rank_score ≥ 30.6.
- **Size proxies** were validated against the round-3 audit fit labels in `data/audit/top50_audit_round3.csv`: 25 accounts judged too large, 15 good fits, 10 unsure.
- **Passive only.** No host, IP, domain or company was looked up. People's names, usernames and screenshot OCR text are excluded. Company registration numbers are shown only by length.

## Top 10 (ranked)

| # | Signal (field → logic) | Measured prevalence (full file) | Impact | Cost |
|---|---|---|---|---|
| 1 | **Distro release from package versions** (`http.server` "Apache/2.4.6 (CentOS)", SSH `version` "7.6p1 Ubuntu 4ubuntu0.x" …) → correct EOL, plus a fix for the current Ubuntu/nginx false positive | 33,051 kept rows with an EOL release that is not flagged; **2,787 accounts gain their first EOL host**. Separately, **8,079 accounts (29% of all EOL-scored accounts) carry a false "Ubuntu end of life 2024-04-23"** from `nginx/1.24.0 (Ubuntu)` | **Very high**: the biggest recall and precision change to staleness | S–M |
| 2 | **Raw-file domain footprint as size**: distinct FQDNs for the account's domain across *all* rows (hostnames + cert CN/SAN, including CDN- and cloud-dropped rows) | 1,470 accounts ≥ 30 FQDNs and ≤ 30 kept hosts (150 in top 1000). Audit: flags 10/25 too-large vs 2/15 good fits (83% precision); in simulation the top 50 goes from 25→15 too-large while keeping 13/15 good fits | **High (size)**: the only scan-side size proxy that validated | M |
| 3 | **EV certificate = enterprise marker + company registry number** (`ssl.cert.subject.serialNumber`, `jurisdictionC`, `businessCategory`) | 9,873 rows, 7,205 IPs, **1,460 distinct registration numbers, 765 accounts**, 36 in top 1000. About 29 of those 36 are national banks, governments or multinationals by cert O; today they *gain* +0.2 Fit | **High (size + firmographics join key)** | S |
| 4 | **Deterministic sector from cert O** (single-sector keyword match, ≤ 3 cert orgs per account) | **1,480 newly sectored accounts** (1,087 outside edu/gov; 60 in top 1000) vs 3,771 labelled today. About 83% precise (25/30 sample). Today 96.8% of accounts are "unknown" and only edu/gov TLDs earn the sector bonus | **Med–high (fit)** | S |
| 5 | **On-prem Exchange version + patch lag** (`microsoft_exchange.name/build_number/build_date`, `X-OWA-Version`) | 1,454 versioned rows / 985 IPs. **677 IPs unsupported (2007–2019), 581 accounts** (21 in top 1000). Median build age 409 days; 1,052/1,359 are over a year old. Exchange 2016/2019 ESU ended **2026-11-01** | **High (need + why-now)** | S |
| 6 | **FortiGate hardware model and build year** from the factory-cert serial (`ssl.cert.subject.CN` "FGT60F…") or the `fortinet` object | **9,542 IPs** (13,029 kept rows, 96% unattributed). By IP: small desktop 5,263 / mid 2,853 / large 990. 417 legacy D/C/B-series. 333 accounts (43 in top 1000) | **Med (size/fit, mostly the unattributed pool)** | S |
| 7 | **Ransomware-favourite infrastructure exposed**: ESXi/vCenter (port 902 authd), iLO/iDRAC/IPMI, Synology/QNAP NAS, MOVEit/GoAnywhere/CrushFTP, ScreenConnect/SimpleHelp/Kaseya | Kept rows: hypervisor+BMC 2,095, NAS 4,596, MFT 528, RMM 528. Accounts: 116 + 248 + 104 (~450). Need rises for 423 | **Med–high (need)** | S |
| 8 | **Windows remote-management / AD exposure**: WinRM 5985/6, MSRPC 135, SMB 445 (any version), LDAP 389/636/3268, telnet | Kept rows 14,480 / 12,997 / 2,192 / 305 / 7,164. **678 accounts, Need rises for 573 (+16.1 on average)**, 27 enter the top 1000 | **Med (need; leans edu and hosting)** | S |
| 9 | **Data exposure**: anonymous FTP (`ftp.anonymous`), open directory (`open_dir`), unauthenticated DB (`mongodb.authentication=false`, `redis`, Influx/Elastic database names), open rsync | 1,617 / 2,382 / 2,020 / 1,004 rows. **411 accounts, Need rises for 386 (+18.9)**, 14 enter the top 1000 | **Med (need)** | S |
| 10 | **Admin/login form over plain HTTP** (`type=password` in `http.html`, no `ssl`), excluding block and override pages | 167,958 rows / 85,641 kept / 11,771 attributed rows. **756 accounts after the guard** (1,125 before). 16 enter the top 1000 | **Low–med** (crypto cap is 5) | S |

**Combined need effect** (#5, #7–#10, the Windows EOL-map gap in #1, SNMP v1/v2c, and EOL within 120 days):
- Need rises for 2,946 scored accounts, by 12.9 points on average.
- 103 accounts enter the top 1000; 23 of them are edu/gov.
- The size levers (#2–#4) are what move the top of the list away from large institutions.

## Why 25/50 of the top accounts are too large: the Fit formula rewards size

This is not a missed field, but it frames everything below.

| Rank band | own_asn clue | OV/EV cert_org | edu/gov sector | mean Fit |
|---|---|---|---|---|
| top 50 | 88% | 84% | 66% | 0.96 |
| 51–1000 | 77% | 62% | 25% | 0.80 |
| 1001–10k | 53% | 30% | 9% | 0.62 |
| rest | 21% | 9% | 2% | 0.33 |

- **The biggest Fit points go to size correlates.** Owning an ASN (+0.3) and buying an OV/EV certificate (+0.2) are typical of large organisations, and the only rule-based sector bonus (+0.1) comes from .edu/.gov TLDs.
- **None of the current Fit inputs separates too-large from good-fit in the audit.** AUC is fit 0.55, own_asn 0.56, cert_org 0.49, edu/gov 0.38.
- **The footprint penalty is easy to slip under.** It counts kept, attributed services (> 30). In the top 50, 29 accounts have 16–30 hosts and none has more than 30.

---

## Details

### 1. Distro release from package versions (EOL recall and precision)

**Fields and logic:** map the distro-tagged package version to its release, then look up that release in endoflife.date.
- **HTTP server header:** `Apache/2.4.6 (CentOS)` → CentOS 7, `Apache/2.4.25 (Debian)` → 9, `2.4.38 (Debian)` → 10, `2.4.29 (Ubuntu)` / `nginx/1.14.0 (Ubuntu)` → 18.04, `2.4.41 (Ubuntu)` / `nginx/1.18.0 (Ubuntu)` → 20.04.
- **SSH `version`:** `7.6p1 Ubuntu 4ubuntu0.x` → 18.04, `8.2p1 Ubuntu` → 20.04, `+deb9u` / `deb10u` / `deb11u` → Debian 9 / 10 / 11.
- **Where it plugs in:** `enrich._eol_uncached`, before the upstream-product fallback.

**Measured (kept rows with no `eol` signal today / accounts with no EOL host at all):**

| Release | Kept rows not flagged | Accounts with no EOL host today |
|---|---|---|
| CentOS 7 | 3,366 | 779 |
| Debian 9 | 1,498 | 178 |
| Debian 10 | 2,804 | 163 |
| Debian 11 (LTS ended 2026-08) | 5,993 | 256 |
| Ubuntu 16.04 | 475 | 222 |
| Ubuntu 18.04 | 5,954 | 448 |
| Ubuntu 20.04 (standard support ended 2025-05) | 12,961 | 820 |
| **Total** | **33,051** | **2,787** |

**False positive this also fixes:**
- 16,603 of the 16,929 kept `nginx/1.24.0 (Ubuntu)` rows are flagged EOL with the evidence "Ubuntu end of life 2024-04-23".
- **Root cause.** `_eol_uncached` tries the OS "Ubuntu" with no version and finds nothing. It then falls back to the upstream nginx 1.24 branch EOL. `signals.py` labels that "{os} end of life", which produces "Ubuntu end of life".
- **Why it's wrong.** This is the Ubuntu 24.04 package, which Canonical patches until 2029.
- **Scale.** 8,079 of the 27,631 accounts with an EOL reason (29%) carry it, 27 of them in the top 1000. For 7,995 accounts it is the only EOL evidence.
- The round-3 audit saw the symptom ("Ubuntu EOL wrongly applied to 24.04 (nginx 1.24)").

**Same family: Windows strings missing from `config/eol_map.toml`.**
- Missing entries: Windows Server 2008 (non-R2), 2003, 2000, 2012 (non-R2), and build-only OS strings 6.3.9600 / 6.1.7601 / 6.2.9200 / 6.0.x. All return `(None, None)` today.
- **Measured:** 2,248 kept rows, 867 attributed rows, 260 accounts; 213 of them have no other EOL host.
- **Simulated:** Need rises for 211 accounts (+13.4); 14 enter the top 1000.
- endoflife.date already ships `msexchange`, `vmware-esxi`, `vmware-vcenter` and `mssqlserver`, but none is mapped.

**Examples:**
- `195.53.26.170:4443` (rfef.es): `http.server = Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips`, no eol signal. CentOS 7 reached EOL 2024-06-30.
- `61.221.209.208:443` (nani.com.tw): `Apache/2.4.6 (CentOS) … PHP/5.4.16`, no eol signal.
- `130.237.234.107:22` (kth.se): `OpenSSH 7.6p1 Ubuntu 4ubuntu0.5` (Ubuntu 18.04), no eol signal.
- False positive: `195.53.95.2:443` (gobiernodecanarias.org): `nginx/1.24.0 (Ubuntu)` scored "Ubuntu end of life 2024-04-23".
- Windows gap: `204.184.0.1:443` (gideon.k12.mo.us): `os = Windows Server 2008` (IIS 7.0), no eol signal.

**Vendor play:** patch and vulnerability management, EDR for unsupported servers, "upgrade before audit" campaigns. A whole OS release without security updates is the clearest staleness signal there is.

**False-positive risk and guards:**
- **Paid extended support.** Ubuntu ESM/Pro and Debian ELTS are paid extended support. Score these as "standard support ended" at a lower weight (for example 10) unless the package suffix shows `+esm`.
- **Backported builds.** RHEL/Alma/Rocky keep the 2.4.37 Apache version. Only map releases where the distro *and* the package version pin the release.
- **Keep it in a table.** Store the mapping as a reviewed TOML file (about 30 lines covers 95% of rows).

**Cost:** S for the table and lookup. M if SSH `version` strings also need parsing.

### 2. Raw-file domain footprint as a size proxy

**Fields and logic:**
- **Name universe.** Collect hostnames, cert CN and decoded SANs from every row, including rows dropped as infrastructure.
- **Matching.** Group names by their last 2 or 3 labels, matched to the account key.
- **Proxies.** `fqdn_n` is the count of distinct names; `n_certs` is the count of distinct certificate fingerprints naming the domain.
- **Rule.** Set a large-org flag when `fqdn_n ≥ 30` (or `n_certs ≥ 6`, which has higher recall and lower precision), and apply the existing −0.5 `large_footprint_penalty`.
- **Why it beats `n_hosts`.** It sees the CDN-hosted and cloud-hosted estate that the pipeline drops and therefore never counts.

**Validation on the round-3 labels (25 too-large vs 15 good fit):**
- **AUC:** `fqdn_n` 0.63, `n_certs` 0.68, `fqdn_n` + `n_certs` 0.68, versus 0.55 for today's `n_hosts`.
- **`fqdn_n ≥ 30`** flags 10/25 too-large and 2/15 good fits.
- **Simulated with the −0.5 penalty:** too-large accounts left in the top 50 drop from 25 to 15, and 13/15 good fits stay.
- **`n_certs ≥ 6`** flags 17/25 too-large but 5/15 good fits. Too blunt on its own.
- **Population:** 1,470 accounts flagged, 150 of them in the top 1000.
- **Limit:** the accounts that move up are still 58% edu/gov, so this must be combined with #3/#4 and with fixing the Fit components (section above).

**Examples** (account → raw footprint vs what the pipeline counted):
- `agilent.com`: 96 FQDNs on 66 IPs, including `www.agilent.com` on a CDN edge that is dropped as infrastructure. Only 27 kept services (for example `32.189.227.123:443`), so no penalty; rank_score 35.0 is in the top 1000.
- `usiminas.com` (a large steelmaker): 33 FQDNs, 21 kept services (for example `189.53.5.58:10443`); rank_score 45.9.
- `cuhk.edu.hk`: 40 FQDNs (for example `www.sls.cuhk.edu.hk` at `137.189.64.161:443`), 13 kept services; rank_score 46.0.

**Vendor play:** n/a. This is a fit filter that keeps SMB/mid-market reps off national universities and multinationals.

**False-positive risk and guards:**
- **Generic subdomains.** Hosting platforms and SaaS tenants with generic subdomains (`*.myshopify`-style) would trip it. Exclude keys already rejected as providers and keys on `infra_domains`.
- **Mass virtual hosting.** Require that names resolve to at least 2 distinct /24s, to avoid one IP with mass virtual hosting.
- **Shard size.** One daily file is a sample. Accumulate the count across files (it only grows), which makes it more robust in production.

**Cost:** M. The map stage must emit hostnames, CN and SAN for dropped rows too (today only kept rows are written), followed by one reduce-side group-by.

### 3. EV certificate as an enterprise marker and firmographics join key

**Fields:** `ssl.cert.subject.serialNumber` (company registration number) together with `jurisdictionC` / `jurisdictionST` and `businessCategory`. These appear only in EV certificates. All are currently unused.

**Measured:**
- 9,873 rows, 7,205 IPs, 1,460 distinct registration numbers.
- 765 scored accounts (36 in the top 1000), plus 551 keys that are not in the app.
- `businessCategory` splits into Private Organization (645 accounts) and Government Entity (121).
- **Size evidence:** about 29 of the 36 top-1000 EV accounts are national-scale or multinational. Examples include JPMorgan Chase, Banco do Brasil, Bradesco, NEC, Phillips 66, Australia's Department of Defence, Barcelona city council and Mizuho. Today they earn the +0.2 `ov_ev_cert` Fit bonus.
- **Validation limit:** only 2 of the audited 50 have EV (uwi.edu = fit, amdocs.com = too large). This precision comes from reading the certificate O, not from the audit labels.

**Examples:**
- `195.56.141.123:443` (budapestbank.hu): `subject.O = MBH Bank Nyrt.`, `jurisdictionC = HU`, `businessCategory = Private Organization`, `serialNumber` 12 chars.
- `168.140.178.50:443` (iag.com.au): `O = Insurance Australia Group Limited`, `jurisdictionC = AU`, `serialNumber` 11 chars.
- `41.216.94.143:443` (napsa.co.zm): `O = National Pension Scheme Authority`, `businessCategory = Government Entity`.

**Vendor and Firmable play:**
- **Exact join key.** Registration number plus jurisdiction joins directly to company registries and firmographics, which gives a real headcount instead of a guess. This is the cleanest join key in the file.
- **Sector for free.** `businessCategory = Government Entity` gives a sector label at no extra cost.
- **Location.** Related: certificate subject `C`/`L` gives the legal country. On 3,401 of 14,284 accounts (24%; 87 in the top 1000) it differs from the modal host-geo country used in the app's country filter. Examples: maersk.com geolocates to NL, cert says DK; nordea.com SE vs FI. The audit flagged biesse.com's country as wrong for this reason.

**False-positive risk and guards:**
- EV certificates on CDN or shared front doors can name the customer while the host is not theirs. Use EV only as an attribute of an already-attributed account, never to attribute.
- EV alone also does not mean "large" (community banks buy EV). Use it as a demotion only together with a footprint or registry headcount.

**Cost:** S to extract. M to join with firmographics.

### 4. Deterministic sector from certificate O

**Fields and logic:**
- Keyword families over `ssl.cert.subject.O`, using non-self-signed certificates only:
  - healthcare: hospital|clinic|medical|health|dental|pharma|klinik|clínica|salud …
  - finance: bank|credit union|insurance|seguros|versicher …
  - legal: abogad|avocat|rechtsanw|law firm …
  - manufacturing: manufactur|industrial|machinery|steel …
  - education and government term lists.
- Accept only when exactly one sector matches and the account has ≤ 3 distinct cert orgs (rejects multi-tenant front doors).
- EV `businessCategory = Government Entity` maps directly to government.

**Measured:**
- 1,480 accounts newly labelled: finance 630, healthcare 361, education 225, government 168, manufacturing 91, legal 5.
- 1,087 of them are outside edu/gov; 60 are in the top 1000.
- Today 114,748 of 118,519 accounts (96.8%) are "unknown". The LLM named 376.
- **Precision:** 25/30 in a random sample of new labels. Errors were platform keys carrying a customer's certificate (apigee.net, pega.com) and municipal utilities or savings banks labelled government.
- **Rejected wider variants:** adding page titles gives 2,909 new labels but only 18/30 precision. The HTML variant labels 8,978 accounts but is noisier still.

**Examples:**
- `69.85.222.29:443` (springhill.org): `O = SPRINGHILL MEMORIAL HOSPITAL` → healthcare.
- `200.94.138.186:443` (perezllorca.com): `O = PEREZ LLORCA ABOGADOS SLP.` → legal.
- `86.48.220.218:4443` (pipusa.com): `O = Protective Industrial Products, Inc` → manufacturing.

**Vendor play:**
- Sector-specific plays such as HIPAA, PCI, DORA/NIS2 and law-firm data protection.
- It also removes the structural tilt where only TLD-labelled universities and agencies get the priority-sector bonus.

**False-positive risk and guards:**
- The single-sector rule and the ≤ 3 cert-org rule are the guards.
- Banks are often large, so pair this signal with #2/#3. Otherwise it promotes national banks.

**Cost:** S. It is a rule next to `accounts/sector.py`.

### 5. On-prem Exchange version and patch lag

**Fields:**
- `microsoft_exchange.name`, `build_number` and `build_date` (Shodan's parsed object).
- `http.headers.x-owa-version` as a fallback.
- Version from the build when needed: 15.0 = 2013, 15.1 = 2016, 15.2 < 2562 = 2019, 15.2 ≥ 2562 = SE.
- Patch lag = scan date − `build_date`.

**What the pipeline does today:** it calls these hosts "Exchange Server" as collaboration (10 exposure points), with `version = None` and no EOL, across 1,677 kept rows.

**Measured:**
- Versions by IP: 2019: 318, 2016: 268, SE: 306, 2013: 74, 2010: 14, 2007: 3.
- **Unsupported (2007–2019):** 1,108 rows, 677 IPs, 1,044 kept, 911 attributed rows, **581 accounts**, 21 in the top 1000.
- **Simulated (+15 staleness):** Need rises for 442 accounts (+14.7); 18 enter the top 1000.
- **Patch lag:** median 409 days, 90th percentile 2,082 days; 1,052 of 1,359 dated builds are over 365 days old.

**Examples:**
- `92.68.59.181:443` (labwing.com): `Exchange Server 2019 CU15 Oct25SU | 15.2.1748.39 | October 14, 2025`.
- `50.217.10.214:443` (cihealthservices.com): `Exchange Server 2016 CU23 Oct23SU | 15.1.2507.34 | October 10, 2023`, more than 3 years unpatched.
- `93.43.9.187:443` (infosistemi.it): `Exchange Server 2013 CU23 Mar23SU | 15.0.1497.48`.

**Vendor play:**
- **Why now.** Exchange 2016/2019 left extended support on 2025-10-14, and the paid ESU ended on 2026-11-01, 26 days before this scan. That is a dated, emailable trigger.
- **What to sell.** Email security, migration-adjacent services, ProxyShell-class exposure management.
- **Fit.** An on-prem Exchange estate also points to a mid-market Windows shop.

**False-positive risk:**
- Low: the build comes from the server itself.
- Hybrid or edge-only Exchange still has to be patched, so the signal still applies.
- Guard: don't double-count with Shodan `vulns` CVEs (exploitable is a separate category).

**Cost:** S.

### 6. FortiGate hardware model (and age) as an appliance-size tier

**Fields:**
- **Model.** `fortinet.device` / `fortinet.model`, or the factory certificate `ssl.cert.subject.CN` (the serial number), whose first 6 characters are the model.
- **Tier.** FGT/FWF + 2 digits = desktop (SMB); FG1xx–2xx = mid; FG3H0+/F2K/FG4H0F… = large; FGVM/FGTAZR = virtual.
- **Build year.** Characters 9–10 of the serial give the build year. In pilot record 9 this matched the certificate issue date.
- **Precedent.** Earlier pilot work identified "FortiGate-60F = entry-level NGFW" but the pipeline never implemented it. Factory certs are currently only used to *drop* attribution.

**Measured:**
- 13,159 rows / 9,542 IPs, of which 13,029 rows are kept and only 560 attributed.
- By IP: small 5,263, mid 2,853, large 990, virtual 254.
- Top models: FGT60F 1,583, FGT40F 1,119, FG100F 996.
- 417 IPs are legacy D/C/B-series hardware.
- Build years 2018–2026 (2022 is the mode).
- 333 accounts, 43 in the top 1000.

**Examples:**
- `131.161.252.241:10443` (hierropar.com.py): `FortiGate-60F | FGT60F`, small.
- `85.62.90.188:10443` (consorcidetransports.com): `FortiGate-100F`, mid.
- `85.31.17.195:10443` (vaos.com): `FortiGate-400F | FG4H0F`, large.
- Unattributed: `117.208.109.190:443`, `FortiGate-60E`.

**Vendor play:**
- **Size tier.** A desktop FortiGate is a 5–50 seat site, which is the SMB-fit signal the pipeline lacks.
- **Hardware refresh.** Legacy D-series boxes past hardware support are a refresh trigger.
- **Competitive context.** It also tells a rep the incumbent firewall vendor.
- **Unattributed pool.** It is most useful there (12,469 kept, unattributed FortiGates), where it separates real small businesses from noise.

**False-positive risk and guards:**
- Large organisations deploy desktop units at branches. Apply the SMB bonus only when the account has no mid or large unit and passes #2.
- Honeypots imitate FortiGate. The existing contradiction filters still apply.

**Cost:** S, about 20 lines plus a model→tier table.

### 7. Ransomware-favourite infrastructure exposed

**Fields:**
- **Hypervisor:** `product = "VMware Authentication Daemon"` (port 902), `vmware.full_name`, titles containing vSphere / vCenter / ID_EESX.
- **BMC:** `hp_ilo.server_type` / `ilo_type` / `ilo_firmware`, `ipmi`, titles containing iDRAC / MegaRAC.
- **NAS:** title "Synology DiskStation", `qnap.model` / `firmware.build`, `synology_dsm`.
- **MFT:** title matching MOVEit | GoAnywhere | CrushFTP | Cleo.
- **RMM:** `product = ScreenConnect` or title matching ScreenConnect | SimpleHelp | Kaseya | N-able.
- **Today:** port 902 is classed `unknown` (1,531 kept rows, 0 exposure). NAS, BMC, MFT and RMM have no device class or keywords.

**Measured (kept / attributed rows / accounts):**

| Family | Kept rows | Attributed rows | Accounts |
|---|---|---|---|
| ESXi/vCenter | 1,663 | 300 | 84 |
| BMC | 432 | 55 | 33 |
| NAS | 4,596 | 334 | 248 |
| MFT | 528 | 55 | 43 |
| RMM | 528 | 64 | 61 |

**Simulated:**
- Hypervisor/BMC (+25 exposure): Need rises for 97 accounts (+23.0); 6 enter the top 1000.
- NAS (+15): Need rises for 223 (+14.3).
- MFT/RMM (+20): Need rises for 103 (+18.6).

**Examples:**
- `197.255.125.121:902` (ug.edu.gh): `VMware Authentication Daemon`.
- `208.72.58.21:443` (swishmail.com): `hp_ilo` = ProLiant DL380p Gen8, iLO 4, firmware 2.82 (Gen8 is out of support).
- `186.80.0.29:443` (almaviva.com.co): title `GoAnywhere Web Client - Login`.
- `50.231.83.22:80` (avdg.com): `Welcome to SimpleHelp`.
- `5.231.182.132:443` (proclamat.com): `… - Synology DiskStation`.

**Vendor play:**
- **Ransomware history.** These are the mass-exploitation targets of the last few years: ESXiArgs, Cl0p on MOVEit and GoAnywhere, ScreenConnect CVE-2024-1709, the DeadBolt NAS campaign.
- **Fit (BMC/hypervisor).** These also imply an on-prem server room, so a buyer with infrastructure.
- **Channel (RMM).** RMM portals often identify an MSP, which is a channel partner rather than an end customer.

**False-positive risk and guards:**
- **Use titles and protocol objects, not HTML substrings.** Measured: "moveit" in HTML matched JavaScript `moveIt()` on Ubiquiti and Dahua pages.
- **Home NAS on residential lines.** Keep the residential filter, and down-weight consumer NAS models (2-bay `DS2xx`/`TS-2xx`).
- **RMM on MSP accounts.** Route to a separate "MSP" list.

**Cost:** S. It means new keyword lists in `device_classes.toml`, port 902 added to ports, and a new `infra_mgmt` class.

### 8. Windows remote-management and AD exposure (unscored today)

**Fields and logic:**
- **WinRM:** port 5985/5986 with `server ~ Microsoft-HTTPAPI`. The pipeline classes it `web` with no exposure.
- **MSRPC:** `msrpc` object or `module = ms-portmap-tcp` (port 135). Classed `unknown`, 0 exposure.
- **SMB:** `smb.smb_version` of any version. Only v1 is flagged today, and as neglect rather than exposure.
- **LDAP:** `ldap` object (389/636/3268). Confirmed AD when `supportedCapabilities` contains 1.2.840.113556; the parsed fields hold `defaultNamingContext` and `dnsHostName`.
- **Telnet:** `telnet` object or `module = telnet`. There are no telnet keywords or ports today.

**Measured (kept / attributed rows / accounts):**

| Exposure | Kept rows | Attributed rows | Accounts |
|---|---|---|---|
| WinRM | 14,480 | 1,268 | 364 |
| MSRPC | 12,997 | 603 | 245 |
| SMB | 2,192 | 74 | 53 |
| LDAP (AD-confirmed: 95 kept, 8 accounts) | 305 | 58 | 37 |
| Telnet | 7,164 | 148 | 70 |

- **Combined:** 678 accounts.
- **Simulated (+20 exposure):** Need rises for 573 (+16.1); 27 enter the top 1000.
- **Caveat:** 133 of the 678 keys look like hosting providers, and the strongest hits are universities on WinRM. This signal adds need but does nothing for size.

**Examples:**
- `67.58.57.104:5985` (ucsd.edu): `Microsoft-HTTPAPI/2.0`, status 404 (WinRM listener).
- `120.138.28.175:135` (zestit.co.nz): `Microsoft RPC Endpoint Mapper`.
- `195.69.187.58:445` (abc-server.com): `smb_version = 1`, `smb.os = Windows Server 2008 R2 Enterprise 7601 SP1`.

**Vendor play:** internet-facing Windows management protocols are a common entry point for lateral movement and ransomware. Sell attack-surface management, firewall policy work and EDR. An exposed domain controller is an urgent call.

**False-positive risk and guards:**
- Down-weight on accounts with a hosting or telecom sector or provider-like keys.
- The "telnet" module also fires on non-telnet services (for example OpenSSH on 2002). Require the `telnet` option-negotiation object.

**Cost:** S. It means ports and keywords in `device_classes.toml` plus one signal.

### 9. Data exposure

**Fields:** `ftp.anonymous = true`, `open_dir.data` / `extensions`, `mongodb.authentication = false`, `redis.authentication_required = false`, database names from `influxdb.databases` / `elastic.indices` / `couchdb.dbs`, and `rsync.authentication = false`.

**Measured:**

| Exposure | Rows | Kept | Accounts |
|---|---|---|---|
| Anonymous FTP | 1,617 | 519 | 85 |
| Open directory | 2,382 | 1,672 | 315 |
| Open database | 2,020 | 1,739 | 10 (mostly unattributed InfluxDB) |
| Open rsync | 1,004 | 228 | 5 |

- **Simulated (+20 exposure):** 411 accounts; Need rises for 386 (+18.9); 14 enter the top 1000.
- **Sensitive listings are few.** Only 169 kept open-directory rows (19 accounts) list sensitive extensions (sql, bak, zip, xls, csv, pst, conf, env, key, pem).

**Examples:**
- `195.250.26.40:443` (creationnepal.com): open directory with 35 entries, extensions bak, csv, sh, old, php.
- `173.247.248.253:443` (dssupermarket.com): open directory with 44 entries, including zip and php.
- `194.228.61.71:21` (pse.cz, Prague Stock Exchange cert O): `ftp.anonymous = true`, Microsoft ftpd.

**Vendor play:** data loss prevention, cloud and storage posture, attack-surface management. Exposed files are concrete evidence for the first email.

**False-positive risk and guards:**
- Many open directories and anonymous FTP servers are deliberate public mirrors (for example a national lab's FTP).
- **Weighting:** use +20 only when sensitive extensions are present; otherwise neglect +5.
- **Decoys:** 389 accounts keyed by random 8-hex domains (for example `7ddabebf.com`), with self-signed certificates where O = issuer = "Networks" / "Cloud" / "Hosting" on ports 2121/143, are a decoy fleet. Add that pattern to the honeypot filter; none is in the top 1000 today (best rank 4,546).

**Cost:** S.

### 10. Admin or login form over plain HTTP

**Field and logic:** `http.html` matches `type="password"` and the row has no `ssl` (not used today).

**Measured:**
- 167,958 rows, 67,201 IPs, 85,641 kept, 11,771 attributed rows, 1,125 accounts.
- **Biggest false-positive source:** 8,914 attributed rows (321 accounts) are FortiGuard "Web Filter Block Override" pages, plus WAF "Attack Detected" pages.
- **After excluding** those titles and the edge_security class: 756 accounts.
- **Simulated (+5 crypto):** Need rises for 842 accounts; 16 enter the top 1000.

**Examples:**
- `207.58.149.156:80` (bayfoodmarket.com): title `Webmail Login`.
- `104.249.84.203:80` (pylusd.org): title `Aeries Login` (a student information system).
- `91.238.23.10:8083` (stikonet.od.ua): `phpMyAdmin` behind `nginx/1.18.0 (Ubuntu)`.

**Vendor play:** credential theft over cleartext. Sells to web-app security and identity, and is easy to explain to a non-technical buyer.

**False-positive risk:** guard as above. The crypto cap of 5 limits the impact.

**Cost:** S.

---

## Also measured: worth adding, smaller impact

**Timing and hygiene signals**

| Signal | Fields | Measured | Note |
|---|---|---|---|
| EOL within 120 days (urgency) | EolIndex date − scan date | 2,364 kept rows, 490 attributed, **286 accounts**, mostly Windows Server 2016 (EOL 2027-01-12, 46 days after the scan). Simulated +5 urgency: Need rises for 160 | A real "why now", in addition to cert expiry |
| SNMP v1/v2c answering (community string) and engine uptime | `snmp.versions`, `snmp.engine_time` | 6,656 rows, 6,242 kept, but only 141 attributed rows (76 accounts). In a 2M-row sample, 22.6% of SNMP rows report `engine_time` over 365 days | Flagged in the pilot, never built. Mostly ISP gear, so it suits the unattributed pool |

**Technographics and stack**

| Signal | Fields | Measured | Note |
|---|---|---|---|
| Existing security spend / maturity (technographic) | `http.waf`, `http.securitytxt`, security headers | WAF/ADC on 5,907 accounts (299 in top 1000): F5 BIG-IP ASM 1,059, Akamai Kona 658, NetScaler 418, FortiWeb 219. security.txt on 738 accounts | "Already buys security" and incumbent vendor. Not a size proxy (AUC 0.55) |
| Exchange on port 25 without a gateway vs secure email gateway vendor | SMTP banner, first line | "Microsoft ESMTP MAIL Service" directly exposed: 1,394 kept rows, **296 accounts**. Gateway banners (Barracuda, Proofpoint, Mimecast, Sophos, FortiMail …): 1,084 kept, 108 accounts | Email-security whitespace vs competitor install base |
| E-commerce (PCI scope) | components: Magento, WooCommerce, PrestaShop, "Ecommerce", "Payment processors" | 7,998 kept rows, 866 accounts | Compliance driver |
| Databases not classed as database | `module = oracle-tns` (1521), `mssql_ssrp` (1434/udp) | 2,745 kept / 41 accounts; 1,478 kept / 120 accounts | Add the ports to `database` |

**Attribution linking**

| Signal | Fields | Measured | Note |
|---|---|---|---|
| Attribution by shared keys | `ssl.cert.fingerprint`, `ssh.fingerprint`, `http.identifiers.google_analytics` | Shared cert links 2,066 unattributed kept hosts to 929 accounts; SSH host key 930 → 223; GA ID 182 → 116. Groups limited to 2–20 IPs and exactly one account | Modest gain for the unattributed pool |

## Tested and rejected

| Idea | Measured | Why rejected |
|---|---|---|
| ASN size (distinct IPs per ASN) as a size proxy | AUC 0.50 (all IPs), 0.54 (org = isp) | One daily shard sees too few IPs per network to separate a 500-person university from a 50,000-person one |
| Org-assignment size (distinct IPs per `org`) | AUC 0.56 | Same |
| Countries per account, max SAN count, wildcard certs, paid vs free CA, enterprise ADC present | AUC 0.50 / 0.54 / 0.45 / 0.46 / 0.55 | No separation on the audit labels |
| EV presence as a *validated* size proxy | 2 of 50 audited accounts have EV | Can't be validated on the labels. Kept only as a demotion with corroboration (see #3) |
| Shodan TCP `uptime` > 365 days | 7,224 of 2.03M kept rows that have uptime (0.36%) | Rare, and Shodan's TCP-timestamp uptime is unreliable. The pipeline already computes `uptime_days` and rightly doesn't score it. Use `snmp.engine_time` instead |
| p0f-style OS guesses for EOL ("Windows 7 or 8", "Windows XP") | 51,814 / 7,250 kept rows | TCP-fingerprint guesses, not banners |
| Shodan `eol-product` / `eol-os` tags as-is | 16,871 kept rows not flagged by the pipeline, 2,990 accounts with no EOL | Rests on Shodan's own product/version guess (wrong about 30% of the time in the pilot). The package→release table (#1) recovers the same rows from evidence that can be checked |
| Sector keywords over page title or HTML | Title+O: 2,909 new labels, 18/30 precise. HTML: 8,978 accounts, worse | Hosted third-party sites and multi-tenant certificates. Use cert O only (#4) |
| L2TP/PPTP router identity (`l2tp.hostname`, `pptp.hostname`) as an attribution clue | 22,025 kept unattributed rows carry one; 8,814 non-default | The sample is mostly WISP/ISP core-router labels (CGNAT, border, core) and some personal names. Personal-data risk and low precision. Possibly useful later to *detect* WISPs |
| RDP/VNC screenshots with OCR text | 2,325 rows, 150 attributed | OCR text contains usernames (personal data) |
| Ransom notes / defacement in HTML or database names | 70 rows, 0 attributed | Too rare to matter |
| Shodan `compromised` / `malware` / `c2` tags | 157 rows, 4 attributed | Too rare |
| DICOM / PACS (`module = dicom`) | 58,256 rows but 2,855 kept, 37 attributed | The probe-port responders are mostly not DICOM. Would need protocol validation |
| DrayTek `wannum` (multi-WAN = bigger business), flagged in the pilot | 75 rows in a 2M-row sample | Too rare |
| Exposed X11 / git / container APIs | 1,378 kept / 11 attributed; 215 / 1; 552 kept / 23 accounts | Real, but too few attributed to move rankings (container APIs can be folded into #7) |
| Family matching by HTML substring (moveit, goanywhere) | "moveit" matched JS `moveIt()` on Ubiquiti and Dahua pages | Replaced with title/protocol-object predicates |

## Reproducing

- **Scripts.** They sit in the session scratchpad, which may be cleared, but the logic above is complete.
  - `extract.py`: one full pass with 6 workers, about 21 minutes at 8–13k rows/s on the loaded laptop.
  - `size.py`: size proxies and audit AUC.
  - `prev2.py`: prevalence and examples for 50 predicates.
  - `spec.py`: Exchange, FortiGate, EV, cert country, sector.
  - `sim.py`: cap-aware ranking simulation.
- **Join key.** `host_id = ip:port/transport` against `data/out/observations/*/*.parquet`. Accounts and ranks come from `data/out/app.duckdb`.
- **"Attributed"** means `observations.account_key ∈ account_scores` (need > 0).
