# Logic review: sales-intel pipeline (independent, 2026-11-29)

**Method.** I read every module in scope. Then I ran **one read-only pass over all 16,901,007 rows**, re-running `slim → identify → clues → classify_noise → enrich → signals` with a counter on every sub-rule. The pass reproduces the shipped funnel exactly: infra 11,970,849 · honeypot 940,905 · residential 111,719 · sanctioned 61,098 · consumer 22,827 · kept 3,793,606.

To measure ranking effects I built a re-scoring harness on the raw rows of every host in the top-1000 accounts (18,453 services).
- Recomputed Fit matches the stored Fit for 118,475 of 118,519 accounts.
- Recomputed Need matches the stored Need for 895 of 1,000 accounts. The other 105 differ (median 7 points) because duplicate rows carry different content (see F2).
- Recomputing the unattributed pool gives exactly the funnel's 790,426.

"Leave top 500" means: apply only that fix, re-rank all 118,519 accounts, and count accounts that drop out of the current top 500. Rank throughout is `rank_score desc, need desc`. Examples are redacted: organisation names and IPs only, no personal data.

Scripts (throwaway) are in `/private/tmp/claude-501/-Users-sid-sales-platform/81f910f1-e0d2-4b55-9443-e0534fa50cf5/scratchpad/`: `diag_pass.py`, `rescore.py` + `scen_*.py`, `fit_recalc.py`, `unattr.py`, `rdns_reject.py`.

## Ranked findings

| # | Sev | Where | Defect | Measured impact |
|---|---|---|---|---|
| F1 | **high** | `pipeline/clues.py:124-128`, `accounts/reduce_run.py:49-50` | ISP, telco, NREN, hosting and CDN names are accepted as `own_asn` / `org_assignment` "customer" clues. `ISP_WORDS` misses most ISPs, and `org_assignment` doesn't check ISP words at all | **161/500** top accounts get Fit +0.3/+0.15 only from ISP-like orgs; **125 leave the top 500** without it (99 at a stricter threshold). 116,199 residential-looking rows escape the residential filter. 128,946 unattributed-pool rows exist only because of these clues |
| F2 | **high** | `accounts/reduce_run.py:55`, `accounts/resolve.py:75`, no dedup in `pipeline/map_run.py` | The same `ip:port/transport` is stored up to hundreds of times (790,291 duplicate kept rows). `large_footprint` counts rows, not hosts | **584** accounts lose 0.5 Fit on duplicates alone; **63 would enter the top 500, 21 the top 100** (eurecom.fr #138→#2, cemex.com #178→#3). The unattributed pool of 790,426 is really **410,807** services. `account_hosts` is 34% duplicates |
| F3 | **high** | `pipeline/identify.py:41-46` → `signals.py:81-83` → `score.py:65-69` | A web page's `Last-Modified` date is scored as "device firmware looks old" | 222,280 of 260,188 firmware_age signals are web-content dates (93,274 score +5/+10). 105 of 135 inspected top-500 firmware reasons are web pages. **58 leave the top 500, 12 the top 100** |
| F4 | **high** | `pipeline/enrich.py:106-112`, `config/relevance_rules.toml` | Non-KEV CVEs skip every relevance check. That includes client-side jQuery (CVE-2020-11022, sibling of the already-suppressed 11023) and version-matched CVEs on distro builds with backported fixes | 100,090 kept rows score "EPSS ≥ 0.5"; **58%** come from 3 CVEs (15473: 23,113 · 11022: 21,557 · 44790: 13,514). 11022 is the exploit reason for **57** top-500 accounts and 44790 for **52**. jQuery suppression alone: 17 leave the top 500; with a distro-backport rule: **53 leave the top 500, 16 the top 100** |
| F5 | **high** | `pipeline/filters.py:31-36`, `:46-49` | The honeypot "vendor contradiction" compares *names* (OpenSSH vs OpenBSD, Apache vs PHP, Pure-FTPd vs pureftpd). ">10 products" fires on ordinary CMS sites | 77,633 rows that would otherwise be kept are dropped as honeypot: 12,054 real servers plus 65,579 CloudFront/AWS edges dropped for the wrong reason. Another **16,349** rows (16,325 with an account key) are dropped for having >10 web components. This rule causes **all 4** honeypot false positives in the blind labels (precision 0.43 → 1.00 if fixed) |
| F6 | medium | `config/eol_map.toml:31`, `reference/feeds.py:90-111`, `signals.py:80` | (a) endoflife.date upstream cycles mark distro-packaged nginx/Apache EOL. (b) The EOL talking point names the **OS**, but the date belongs to the web server | 32,327 nginx EOL flags are on distro builds (nginx 1.24.0 (Ubuntu) alone: 16,582). 36,285 EOL signals carry the wrong software name. 83 of 203 top-500 EOL talking points say "Ubuntu/Linux 3.x/Windows 7 end of life". **23 leave the top 500, 7 the top 100** |
| F7 | medium | `pipeline/enrich.py:11, 95-99` | `kev_family` matches by token overlap with no vendor or generic-word stop-list (`cisco`, `ip`, `net`, `stack`, `media`). It also fires for client-side families (jquery, jre) and a consumer product (Plex) | 28,361 clearly false kev_family rows (jquery 15,882 · jre 6,218 · Cisco IP SLA 3,287 · Plex 1,820 · asp.net 1,154). 9 leave the top 500. Adding the F5 cookie-only "BIG-IP LTM" (41,401 rows) gives 33 |
| F8 | medium | `config/lists/cdn_asns.txt`, `infra_asns.txt`, `filters.py:76-79`, `resolve.py:70` | CDN, WAF and SaaS endpoints outside the short ASN lists are kept and attributed to customers, against the stated "CDN edge is never the customer" rule | 141,859 kept services sit on unlisted CDN/SaaS ASNs (2nd Incapsula ASN, Bunny, CDN77, Zscaler, ServiceNow, Salesforce, Sucuri…), plus 4,759 AWS-managed S3/ELB/CloudFront services. 13 + 15 top-500 accounts (sets may overlap) score points from them. 161 accounts are displayed as **"Salesforce, Inc."** (5 in the top 500) |
| F9 | medium | `pipeline/identify.py:59-69, 112-117`, `config/device_classes.toml:9-12, 23-24` | Substring keywords (`plc`, `pix`, `firewall`) and port-only classes give the maximum exposure points (OT 25, edge 20) and business-only status (bypasses the residential filter) with no protocol evidence | **4,449 of 10,358 OT rows (43%)** are port-only with no OT protocol identified (Usermin, SHOUTcast, "Lego Server"…). There are `plc`, `pix` and Sucuri `firewall` false positives. Top-500 effect is small |
| F10 | medium | `config/lists/consumer_markers.txt`, `filters.py:85-89` | TR-069/CWMP home-gateway management (port 7547) isn't treated as consumer, and residential detection depends on ISP naming | 150,792 kept services on 7547 (4% of all kept). 4 of the 7 labelled home rows predicted as "other" are TR-069 (home recall 0.36 → 0.73 if fixed). Almost none reach sales lists (388 pool services) |
| F11 | low | `pipeline/map_run.py:50-58` | The multi-SAN account key breaks ties alphabetically instead of preferring the cert CN | 28,430 rows (15,196 services) are keyed to a non-CN SAN with a different stem: 2,518 accounts with need, 24 in the top 500. Mostly sister-brand fragmentation (pvh.com #86 vs ck.com #215), plus some multi-tenant mail certs |
| F12 | low | `signals.py:97-103`, `score.py:77-78` | Clock skew is counted on cached responses, where `Date + Age` = now | 8,864 of 61,367 skew signals carry cache headers. Upper bound: 7 leave the top 500 |
| F13 | low | `signals.py:93-95`, `score.py:86-88` | "Expires ≤ 30 days" fires on short-lived ACME certs in their normal renewal window | 24,369 of 44,273 (55%) cert_expiring signals are certs with ≤ 100-day lifetimes (3,081 have ≤ 10-day lifetimes, so they always fire). 36 of 129 inspected top-500 cases |
| F14 | low | `accounts/resolve.py:43-48` | The rdns provider test is `≥25 rows OR providerish ≥ 0.5`. It rejects one-host businesses on ISP lines, yet passes ISP PTR zones whose names lack ISP words | 33,682 small keys are rejected (10,017 with need, 13 would rank in the top 500). Mostly correct, but some real organisations are lost (choicehotels.com, nao.go.tz), while ISP zone ask4.co.uk ranks **#45** |
| F15 | low | `config/device_classes.toml:23`, `config/scoring.toml [exposure]` | A bare IKE responder (UDP 500/4500) scores the same 20 points as an exposed VPN/admin portal | 29 of 346 top-500 edge-exposure accounts have only an IKE responder (uni-stuttgart.de #14, uni-rostock.de #21, kfa-juelich.de #25) |

---

## Details

### F1 (high): ISP, telco, NREN, hosting and CDN names become "customer" clues
**Defect.**
- `clues.py:125-126` emits `org_assignment` whenever `org != isp` and the org isn't generic or hosting-like. It never tests `ISP_WORDS`, so "British Telecommunications Limited", "Sky UK Limited" and "Cogent Communications, LLC" qualify.
- `clues.py:127-128` emits `own_asn` when `org == isp` and no `ISP_WORDS`/`HOSTING_WORDS` match. That regex misses most operators: "Viettel Group", "Proximus NV", "Videotron Ltee", "IONOS SE", "netcup GmbH", "GoDaddy.com, LLC", "Zenlayer Inc", "NTT America", and the NRENs "AMRES" and "RNP".
- Both clues are `medium`, so they (a) add Fit (+0.3 / +0.15, `reduce_run.py:49-50`), (b) count as `has_customer_clue`, which bypasses the residential filter (`filters.py:87`), and (c) admit rows into the unattributed pool (`resolve.py:91-93`). The spec says "own ASN where … the ASN is not an ISP" and "org is not a hosting reseller". The implementation doesn't enforce either.

**Measured.**
- 441 `own_asn` values and 604 `org_assignment` values each appear on hosts of ≥ 20 *different* account keys, i.e. they are networks, not owners. They cover 328,086 and 815,928 hosts.
- Removing only those values from Fit (exact Fit recompute): 161/500 top Fit values change, **125 accounts leave the top 500 and 8 leave the top 100**, and 32,272 accounts lose Fit overall. With a ≥ 50-key threshold: 122 change, 99 leave.
- 116,199 kept rows match a residential pattern and survive *only* because of these clues. The biggest sources: "Viettel Group" 6,354 · "China Unicom Henan" 4,868 · "Bell Canada" 2,390 · "Hong Kong Cable Television" 2,143 · "Optimum Online" 1,711.
- 128,946 unattributed-pool rows (99,499 services) are there solely because of such a clue. The largest single value is "Internet Rimon", a consumer ISP the labels call *home*, on 157,555 hosts.

**Examples.**
- `147.91.26.211:53/udp`: bg.ac.rs (#2) gets own_asn "Akademska mreza Republike Srbije – AMRES" (the Serbian NREN, spread over 20 keys). Without it: #2 → #10.
- `200.33.74.130:443`: sat.gob.mx (#8) gets own_asn "Operbes, S.A. de C.V." (a telecom, 24 keys). → #95.
- `104.156.77.2:443`: madrigallcanada.ca (#70) gets own_asn "Videotron Ltee" (a cable ISP, 146 keys / 1,757 hosts). → #708. ctci.com (#50) gets its Fit from three Chunghwa Telecom org strings plus "Zenlayer Inc". → #227.

**Fix.** Decide provider-ness by spread, not by vocabulary. In REDUCE, treat an org/ASN value as a provider when it appears across ≥ N distinct account keys (or ≥ M /16s). Drop its own_asn/org_assignment from Fit and from `has_customer_clue`. Feed the resulting list back into MAP as `config/lists/provider_orgs.txt`. Also apply `ISP_WORDS` to `org_assignment`.

**Test.**
- `test_resolve.py::test_org_shared_by_many_accounts_is_not_fit_evidence`: 25 observations with distinct cert_domain keys, all carrying `own_asn` "Videotron Ltee". Assert `FitEvidence.own_asn is False` for each.
- `test_clues.py`: org "British Telecommunications Limited" ≠ isp "BT" yields no `org_assignment`.

### F2 (high): duplicate service rows are never collapsed
**Defect.** Shodan re-scans the same service many times inside one file. Of 3,793,606 kept rows, only 3,003,315 `host_id`s are distinct: UDP/500 has 299,775 rows for 7,675 hosts, and one Azure service has 588 rows. Nothing dedups them:
- `reduce_run.py:55` sets `large_footprint = len(rows) > 30`, so it counts rows rather than hosts or services. The write-up and spec say "footprints over 30 hosts".
- `resolve.py:75` uses `n_hosts = len(rows)`.
- `resolve.py:70` takes the display name from the most common cert O *including duplicates*. That's how umc.edu (#20) shows as "JAMF Software": one Jamf host repeated 3×.

**Measured.**
- 584 accounts with need have > 30 rows but ≤ 30 distinct services and still take the −0.5 Fit penalty. Correcting this moves **63 into the top 500 and 21 into the top 100**. Counting distinct IPs instead: 86 and 29.
- The app's `account_hosts` has 484,977 rows for 320,107 services. The "unattributed risky hosts" figure of 790,426 in the write-up is **410,807** distinct services.

**Examples.**
- `172.167.31.187:443/tcp`: 588 rows for one service. salford.ac.uk has 734 rows, 18 services and 14 IPs, gets Fit 0.5, and sits at #712. Corrected: #25.
- cemex.com: 67 rows / 16 services → #178 → #3. eurecom.fr: 38 rows / 23 services → #138 → #2.
- `153.92.93.8:4500/udp`: 5 identical rows within 41 seconds.

**Fix.** Dedup on `host_id` in REDUCE before grouping: keep the latest `scan_ts`, and possibly union signals. Base `n_hosts` and `large_footprint` on `nunique(ip)`. Optionally dedup in MAP per batch.

**Test.** `test_reduce::test_duplicate_rows_do_not_trigger_large_footprint`: 31 identical observations of `1.2.3.4:500/udp` for key `acme.com`. Assert `large_footprint is False`, `n_hosts == 1` and Fit is unchanged against one row.

### F3 (high): web-page Last-Modified scored as firmware age
**Defect.**
- `_build_date` (`identify.py:32-56`) falls back to `Last-Modified` for **every** row.
- `signals.py:81-83` then emits `firmware_age_years`, and `score.py:65-69` awards +5/+10 staleness with the talking point "Device firmware looks old".
- For a web server, `Last-Modified` is the date someone last edited that file (or the IIS install image date for `iisstart.htm`). The spec scopes this extractor to device firmware (FortiGate/Dahua ETags).

**Measured.**
- Of 260,188 firmware_age signals in kept rows, 222,280 are `Last-Modified` on `web` class rows, and 93,274 of those web rows are > 1.5 years old. Real device classes (cctv, edge, ot) account for about 37k.
- In the top 500, 105 of 135 inspected firmware reasons come from web-class `Last-Modified`.
- Restricting the signal to non-web classes (or to ETag/DrayTek sources): **58 leave the top 500, 12 the top 100** (oregonstate.edu #54 → #119, cs.cz #58 → #127, falun.se #62 → #146).

**Examples.**
- `194.50.205.4:443`: cs.cz (#58). "IIS Windows Server" default page, `Last-Modified 2020-04-09` → "firmware 6.6 y".
- `195.200.71.152:443`: bayern.de (#140). A static page titled "Freistaat Bayern", `Last-Modified 2016-01-25` → "firmware 10.8 y".
- `192.24.1.162:443`: dscga.com (#433). `Apache/2.4.6`, `Last-Modified 2019-10-08`.

**Fix.** Emit `firmware_age_years` only when the class is a device class (edge_security/cctv/ot/network) or the source is ETag/DrayTek. Optionally keep a separate, low-weight "stale website content" neglect signal.

**Test.** `test_signals::test_last_modified_on_web_page_is_not_firmware_age`: an IIS row with title "IIS Windows Server" and `Last-Modified 2016` has no `firmware_age_years`. A FortiGate ETag row keeps it.

### F4 (high): client-side and backported CVEs counted as "high chance of exploitation"
**Defect.**
- `_finding` (`enrich.py:106-112`) applies the generic product check only to KEV CVEs (`elif kev_entry …`), and the rule file covers a handful of IDs. Every **non-KEV** CVE that Shodan version-matches is therefore relevant, and any with EPSS ≥ 0.5 gives +15 ("A server has a flaw with a high chance of being exploited soon").
- CVE-2020-11023 (jQuery) was suppressed as "client-side XSS", but its twin **CVE-2020-11022** (EPSS 0.992) and CVE-2019-11358 (0.868) were not.
- CVE-2016-0742 (nginx resolver, 932 rows) has the same precondition as the suppressed CVE-2021-23017.
- The `no_distro_backport` guard exists but is applied only to CVE-2021-40438.

**Measured.**
- 100,090 kept rows score EPSS ≥ 0.5. The top non-KEV IDs: CVE-2018-15473 (OpenSSH user enumeration) 23,113 · CVE-2020-11022 (jQuery) 21,557 · CVE-2021-44790 (Apache mod_lua) 13,514 · CVE-2019-9513 (HTTP/2 DoS) 4,793 · CVE-2019-6111 (scp *client*) 1,405 · CVE-2014-3566 (POODLE) 1,388 · CVE-2010-3972 (IIS **FTP** flaw on HTTP banners) 1,098.
- In the top 500, 11022 is the exploit reason for 57 accounts, 44790 for 52 and 15473 for 12. In the inspected top-1000 rows, the 44790 hosts are overwhelmingly distro builds: `Apache/2.4.37 (Red Hat Enterprise Linux)`, `2.4.41 (Ubuntu)`, `2.4.6 (CentOS)`.
- Re-scored:
  - jQuery CVEs suppressed: 17 leave the top 500, 5 the top 100 (mtrfoods.com #65 → #294).
  - jQuery plus "non-KEV CVEs ignored on distro-tagged Apache/nginx/OpenSSH builds": **53 leave the top 500, 16 the top 100** (su.se #22 → #111, uni-lj.si #24 → #151, montreal.ca #30 → #128).
  - Suppressing 44790 alone changes nothing, because sibling version-matched CVEs fill the slot. So the fix must be the class rule, not more single IDs.

**Examples.**
- `186.125.202.54:80`: `Microsoft-IIS/7.5` with cpe `jquery:1.8.3` → CVE-2020-11022 → +15.
- `131.170.0.175:443`: `Apache/2.4.37 (Red Hat Enterprise Linux)` → CVE-2021-44790 (mod_lua, fixed by backport).
- `67.58.57.216:22`: `SSH-2.0-OpenSSH_7.4` (RHEL 7 build) → CVE-2018-15473.

**Fix.**
- Add `never` rules for client-side library CVEs (the jQuery set 11022/11358/9251/7656/6708, scp client CVE-2019-6111) and for unverifiable feature-gated ones (CVE-2016-0742 like 23017; mod_lua CVE-2021-44790).
- Generalise the relevance step: for **non-KEV** CVEs, apply `no_distro_backport` whenever the server/SSH banner carries a distro tag, and require product overlap as for KEV.
- Optionally exclude DoS-only CVEs from "exploitable".

**Test.**
- `test_enrich::test_jquery_11022_not_relevant`: a row with `cpe:2.3:a:jquery:jquery:1.8.3` and CVE-2020-11022 gives `relevant is False` and no `max_relevant_epss`.
- `test_enrich::test_non_kev_cve_suppressed_on_distro_build`: `Apache/2.4.37 (Red Hat Enterprise Linux)` with CVE-2021-44790 gives `relevant is False`.

### F5 (high): honeypot rules drop real customer servers
**Defect.**
- `_vendor_contradiction` (`filters.py:31-36`) flags a cloud row when Shodan's first product word isn't one of Recog's *vendor* names. That compares a product to a vendor and fails on normal naming: `openssh` vs `openbsd`, `cloudfront` vs `amazon`, `apache` vs `php` (Recog matched X-Powered-By), `nginx` vs `php`, `pure-ftpd` vs `pureftpd`, `whm` vs `cpanel`, `tengine` vs `taobao`, `kestrel` vs `microsoft`.
- `filters.py:46-49` flags `|cpe23 ∪ http.components| > 10`, which any WordPress site with a few plugins exceeds.
- Both run before the infra check, so cloud rows that carry a customer certificate never reach the "customer workload on cloud → keep" branch.

**Measured.**
- 576,999 honeypot drops come from vendor contradiction. With the honeypot step skipped, **77,633** of them would be kept (75,161 with an account key): 65,579 are CloudFront/AWS edge rows (CDN, which should be infra anyway), and **12,054 are real servers**.
- `products>10`: 16,349 kept-otherwise rows (16,325 with a key).
- All 4 labelled honeypot false positives are this rule: `35.221.196.215:22` ("OpenSSH" vs recog "openbsd") and `65.8.54.86:80`, `52.84.150.39:80`, `2600:9000:…:80` ("CloudFront httpd" vs "amazon"). This is the cause behind the reported honeypot precision of 0.43.

**Examples.**
- `5.9.31.47:443` (Hetzner, key unipromos.com): "Apache httpd" vs recog {php} → honeypot.
- `159.198.44.116:21` (Namecheap, key silver-recruitment.com): "Pure-FTPd" vs {pureftpd}.
- `134.209.108.226:443` (DigitalOcean, key indonarasi.com): a WordPress site with 12 components (Contact Form 7, GA, GTM, Lightbox, MySQL, PHP…) → honeypot.

**Fix.** Compare canonical product families: an alias table (OpenSSH→openbsd, CloudFront→amazon, Pure-FTPd→pureftpd…), or Recog `service.product` against Shodan product. Only flag when *two distinct product families* claim the same banner. Count only server-side products for the N-products rule (exclude JS/CSS/analytics components), or raise N to about 30.

**Test.**
- `test_filters::test_openssh_on_gcp_is_not_honeypot`: the labelled row 11821396 gives `classify_noise != HONEYPOT`.
- `test_filters::test_wordpress_with_12_components_with_customer_cert_is_kept`.

### F6 (medium): EOL on distro-packaged builds, with a mislabelled talking point
**Defect.**
- (a) `eol_map.toml:31` maps `^nginx$` to endoflife.date's upstream cycles, where every non-latest nginx branch is EOL. Distro packages (Ubuntu 24.04 ships 1.24.0, 20.04 ships 1.18.0, Debian 12 ships 1.22.1) receive security fixes for years.
- (b) `signals.py:80` writes `f"{ident.os or ident.product} end of life {eol_date}"`. When the OS is known, the sentence names the OS but the date is the web server's. A rep reads "Ubuntu end of life 2021-04-20" for a supported Ubuntu.

**Measured.**
- 83,863 EOL signals; nginx is 69,762 of them, and 32,327 of those carry a distro tag (`nginx/1.24.0 (Ubuntu)` 16,582, `1.18.0` 10,921).
- 36,285 EOL signals sit on rows with both an OS and a web-server product, so the evidence names the wrong software.
- In the top 500, 83 of 203 EOL talking points start "Ubuntu", "Linux 3.x", "Linux 2.6.x" or "Windows 7 or 8".
- Suppressing EOL for distro-tagged server builds: **23 leave the top 500, 7 the top 100** (montreal.ca #30 → #125, uq.edu.au #37 → #142, uni-freiburg.de #84 → #327).

**Examples.**
- `130.102.179.13:443`: uq.edu.au. `nginx/1.18.0 (Ubuntu)` → "Ubuntu end of life 2021-04-20".
- `132.230.103.47:80`: uni-freiburg.de, same evidence.
- `128.120.232.45:443`: ucdavis.edu. `nginx/1.14.0 (Ubuntu)` → "Ubuntu end of life 2019-04-23".

**Fix.** Skip product-cycle EOL when the server string carries a distro tag. Instead derive the distro release, where it's visible, and look that up. Have `Enricher._eol` return which text matched, and print that text in the evidence.

**Test.**
- `test_enrich::test_distro_nginx_not_eol`: product nginx 1.24.0 with server `nginx/1.24.0 (Ubuntu)` gives `eol is not True`.
- `test_signals::test_eol_evidence_names_matched_product`: os "Ubuntu" with product nginx gives evidence starting with "nginx".

### F7 (medium): kev_family token-overlap false matches
**Defect.** `_kev_family` (`enrich.py:95-99`) fires when *any* token of the identified product overlaps *any* KEV product of the same vendor. `STOP` (`:11`) lacks vendor names and generic words. Resulting matches:
- "Cisco IP SLA" matches "Cisco IP Phones" and "IOS … and Cisco IOS XE" via `cisco`/`ip`.
- "Azure App Service on Azure Stack" matches "HTTP Protocol Stack" via `stack`.
- "asp.net" matches ".NET Framework" via `net`.
- "Plex Media Server", a consumer product missing from `consumer_markers`, matches KEV Plex.
- Client-side families match too: `jquery` (produced when `identify.py:88` takes the first cpe23 entry, a JS library, as the host's product) and Oracle `jre`.

**Measured.**
- 129,635 kev_family rows. Clearly false: jquery 15,882 · jre 6,218 · Cisco IP SLA 3,287 · Plex 1,820 (1,833 Plex hosts kept, mostly on residential ISPs) · asp.net 1,154, which is 28,361 in total, plus 396 Azure Stack.
- Removing those: 9 leave the top 500 (2 the top 100). Also removing F5 "BIG-IP LTM" detected only from the `BIGipServer` cookie (38,248 + 3,153 rows: the data plane, not the TMUI the KEVs need): 33 leave the top 500, 6 the top 100.

**Examples.**
- `85.248.5.237:1967/udp`: Cisco IP SLA responder → "product line regularly targeted".
- `212.79.202.40:443`: identity "jquery jquery" (taken from cpe23) → kev_family.
- `149.143.99.17:443`: Plex Media Server → kept, +10.

**Fix.** Strip the vendor's own name and tokens shorter than 3 characters from both sides. Require a family match, not one shared token. Never take a JS library cpe as the host product (skip `a:jquery`, `getbootstrap`, `prototypejs`… in `_cpe_vendor_product`). Add `plex` to consumer markers. Optionally require a management-plane signal before giving F5 kev_family.

**Test.** `test_enrich::test_kev_family_not_from_shared_vendor_token`: vendor cisco with product "Cisco IP SLA" gives `kev_family is False`. Vendor jquery gives False.

### F8 (medium): CDN, WAF and SaaS endpoints kept and attributed to customers
**Defect.** The infra/CDN decision is a 7-entry and a 42-entry ASN list.
- Endpoints run by an unlisted provider are kept whenever they serve a customer cert. That includes a second Incapsula ASN, Bunny CDN, CDN77/DataCamp, Sucuri WAF, Zscaler, ServiceNow, Salesforce, Squarespace and Automattic.
- AWS-managed edges (CloudFront, S3, ELB/ALB) on AS16509 are kept too, although Cloudflare edges are always dropped. So their TLS policy, cached `Date` and S3 `Last-Modified` are scored as the customer's posture.
- `resolve.py:70` then displays the provider's cert O.

**Measured.**
- 141,859 kept services on unlisted CDN/SaaS ASNs: AS62571 Incapsula 13,460 · Bunny 24,561 · Zscaler 24,406 · ServiceNow 11,543 · Salesforce 10,204 · CDN77 10,899.
- 4,759 AWS-managed edge services are attributed to 2,437 accounts.
- 13 + 15 top-500 accounts score points from these hosts. graybar.com gets 45 of its 46 need points this way, sycuan.com 35 of 42.
- 161 accounts carry display name "Salesforce, Inc." (5 in the top 500: tufts.edu #51, cuhk.edu.hk #158, nd.edu #220, comfandi.com.co #313, gwu.edu #335).

**Examples.**
- `13.111.89.208:443` (AS14340, cert O "Salesforce, Inc.", CN pages.communications.tufts.edu): tufts.edu is shown as "Salesforce, Inc.".
- `192.124.249.76:80` (AS30148 Sucuri, title "Sucuri Website Firewall – Access Denied"): edge_security +20 for sycuan.com.
- `3.169.173.35:443` (`AmazonS3`, `x-amz-cf-id`): ep.com (#41) gets clock_skew (408 min, equal to its `Age`) and firmware_age (S3 object date).

**Fix.**
- Add these ASNs to `cdn_asns`/`infra_asns`.
- Treat banners that identify a managed edge (server `CloudFront`/`AmazonS3`/`awselb`, `x-amz-cf-id`, `Sucuri/Cloudproxy`, Incapsula `X-CDN`) as CDN regardless of ASN.
- Pick the display name from cert O values that are *not* also the host's ASN org.

**Test.**
- `test_filters::test_sucuri_waf_page_is_infra`: AS30148 with "Sucuri/Cloudproxy" gives INFRA.
- `test_resolve::test_display_name_ignores_provider_cert_org`: one Salesforce-hosted host plus own hosts gives a display name that is not "Salesforce, Inc.".

### F9 (medium): device class from substrings and bare ports
**Defect.**
- `_device_class` (`identify.py:59-69`) does substring search over title, product, cpe and header names, so `plc` matches "Pace Micro Technology **plc**" and company titles, `pix` matches "**PIX**O VR" and "digi**pix**", and `firewall` matches Sucuri WAF block pages.
- The port fallback assigns OT/edge to *any* service on 20000/9600/102/44818/4500.
- The HTTP guard (`identify.py:112-115`) covers only DATABASE and REMOTE_ACCESS, so an HTTP server on an OT port stays OT.
- OT and edge are `business_only`, so they also bypass the residential filter.

**Measured.**
- 4,449 of 10,358 OT rows (43%) are port-only with Shodan module `auto`/`https`/`http`, i.e. no OT protocol spoken. They sit on ports 20000 (2,202 hosts), 44818, 102 and 9600.
- 69 OT rows come from `plc`, including 42 Pace cable-modem SNMP rows.
- 91 FoundationDB/TCP rows on port 4500 are edge_security (the edge port list ignores transport).
- 144 Sucuri WAF services across 122 accounts are edge_security.
- Top-500 effect is small: exposure:ot appears in 6 accounts, at least 2 of them false in the top 1000 (SHOUTcast on 9600, a "PLC Connections" Squarespace site).

**Examples.**
- `109.205.33.205:20000`: Webmin "Login to Usermin" (MiniServ) → OT, 25 points.
- `208.70.93.34:161/udp`: "Pace Micro Technology plc" (cable modem) → OT.
- `34.149.144.20:443`: title "PIXO VR" → edge_security.

**Fix.** Use word-boundary or token matches (`\bplc\b` only with OT context, `cisco pix` rather than `pix`). Make port-only OT/edge require the matching Shodan module or protocol key (`dnp3`, `s7`, `modbus`, `ethernetip`, `isakmp`…). Extend the HTTP guard to OT/CCTV/edge. Match ports on `(port, transport)`.

**Test.**
- `test_identify::test_http_on_ot_port_is_web`: a Usermin HTTP row on 20000 gives WEB.
- `test_identify::test_plc_company_suffix_not_ot`: product "Pace Micro Technology plc" gives not OT.

### F10 (medium): TR-069 home gateways kept
**Defect.** Port 7547 (CWMP) and its server strings (`TR069 client TCP connection request Server`, `Cisco-CcspCwmpTcpCR`, `gSOAP/2.7`, `CPE-SERVER/1.0`) identify ISP-managed home routers. They aren't consumer markers. The residential filter only fires on ISP names or PTRs that contain words like `dsl`, `cable` or `pool`, and it misses So-net, NURO, Optus, Korea Telecom, and the Telekom `dip0` PTRs.

**Measured.** 150,792 kept services on 7547, 4% of all kept rows. 4 of the 7 labelled *home* rows predicted "other" are TR-069 on 7547, so home recall goes from 0.36 to 0.73 with this rule alone. Little reaches sales: 601 are attributed and 388 are in the pool.

**Examples.**
- `106.70.115.116:7547` (Optus)
- `160.86.20.65:7547` (NURO)
- `189.122.17.9:7547` (Claro). All three are labelled home and predicted other.

**Fix.** Treat port 7547 / CWMP server banners as consumer-gateway unless a business-class device or clue is present.

**Test.** `test_filters::test_tr069_cwmp_is_consumer`: the labelled row 2263659 gives CONSUMER or RESIDENTIAL.

### F11 (low): multi-SAN key chosen alphabetically
**Defect.** `provisional_account_key` (`map_run.py:50-58`) counts strong domains on one row. The registrable domains from one certificate are a set, so every count is 1, and `sorted(…, (-count, key))` returns the **alphabetically first** SAN rather than the CN's domain.

**Measured.** 58,787 kept rows have ≥ 2 cert domains. The key equals the CN's domain in only 19,628 of them. 28,430 rows (15,196 services) are keyed to a SAN with a different stem: 5,921 keys, 2,518 accounts with need, 24 in the top 500. Most are sister brands, which fragments accounts (pvh.com #86 and ck.com #215 are one company). Some are multi-tenant certs.

**Examples.**
- `141.52.67.239:443`: CN `*.kit.edu`, key `isapp-schools.org`.
- `184.174.33.53:25`: shared mail cert with CN keil-connect.com and 3 unrelated tenant SANs, key `foxnook.app`.
- anticorruption.gov.za (#65): CN is dpme.gov.za.

**Fix.** Prefer the registrable domain of the subject CN. Otherwise prefer the SAN shared with the most other rows, and only then break ties alphabetically.

**Test.** `test_map_run::test_key_prefers_cn_domain`: CN `www.zebra.com`, SAN {zebra.com, acme-partner.com} gives `zebra.com`.

### F12 (low): clock skew on cached responses
**Defect.** `signals.py:97-103` compares `Date` with the scan time. Caches (CloudFront, Varnish, Squarespace) return the origin's `Date` plus an `Age` header, so the "skew" is just cache age.

**Measured.** 8,864 of 61,367 skew signals come with Age/Via/X-Cache headers. 5 top-500 hosts are explained by `Age` to the minute. Ignoring skew whenever a cache header is present (an upper bound): 7 leave the top 500.

**Examples.**
- `198.185.159.145:443`: Squarespace, skew 219.9 min, Age 13,187 s (219.8 min). mackayco.com.
- `3.169.173.35:443`: S3/CloudFront, skew 408.3 min, Age 408.3 min. ep.com.

**Fix.** Subtract `Age`, and skip skew when `Via`/`X-Cache` is present.

**Test.** `test_signals::test_age_header_explains_skew`.

### F13 (low): "cert expiring" on short-lived ACME certs
**Defect.** A fixed 30-day window flags 45–90-day ACME certificates during their normal renewal window. Certs with ≤ 10-day lifetimes always fire.

**Measured.** 24,369 of 44,273 signals (55%) are on certs with ≤ 100-day lifetimes, and 3,081 of those have ≤ 10-day lifetimes. 36 of 129 inspected top-500 cases.

**Examples.**
- `136.67.113.249:443` (GTS, 45-day lifetime, 21 days left)
- `217.160.176.195:465` (Let's Encrypt, 89-day lifetime, 30 days left)
- `211.76.170.210:443` (TAIWAN-CA, 52-day lifetime)

**Fix.** Use a threshold relative to lifetime (e.g. < 15% remaining and lifetime > 100 days), or flag only when the cert is past its expected renewal point.

**Test.** `test_score::test_short_lived_cert_in_renewal_window_not_urgent`.

### F14 (low): rdns provider rejection uses OR, and ISP vocabulary misses
**Defect.** `resolve.py:47` rejects rdns-only keys when `len ≥ 25 OR providerish ≥ 0.5`. A single business host with its own PTR on an ISP line is rejected. Meanwhile ISP PTR zones whose org strings lack ISP words survive.

**Measured.** 33,682 rdns keys are rejected through the providerish branch (10,017 with need, 13 would make the top 500). Most are genuinely ISP zones (gulfnet.com.kw, claro.com.gt, druknet.bt), but real organisations go too: choicehotels.com (on Cogent), nao.go.tz (on TTCL), gamecold-jp.net. Conversely ask4.co.uk ranks **#45**: its hosts are "Ask4 customers in London/Sheffield/Bristol (site…)" with different tenants' CCTV, MikroTik and PaperCut devices.

**Fix.** Reuse the F1 spread signal (a key whose hosts span many distinct `org` values, or whose PTR domain equals the ASN owner's domain, is a provider zone). Drop the single-host providerish rejection.

**Test.** `test_resolve::test_isp_ptr_zone_with_many_tenant_orgs_rejected` (ask4-like) and `test_single_business_ptr_on_isp_line_kept`.

### F15 (low): a bare IKE responder scores like an exposed portal
**Defect.** Ports 500 and 4500 are classed edge_security, and edge_security gets the full 20 exposure points. An IKE responder is a normal site-to-site VPN listener, not an exposed admin or login page.

**Measured.** 29 of 346 top-500 edge-exposure accounts have only IKE hosts, among them uni-stuttgart.de (#14), uni-rostock.de (#21) and kfa-juelich.de (#25).

**Fix.** Give IKE-only edge 5–10 points (or count it only together with a vendor ID or aggressive mode).

**Test.** `test_score::test_ike_only_edge_scores_below_portal`.

---

## Unconfirmed or checked-and-cleared
- **Cleared:** HTML truncation (4 KB) never hid a `page_contains`/`html_contains` match. 0 of 12,643 rows matched even in the full HTML.
- **Cleared:** `plaintext_auth` on SMTP after STARTTLS. All 8,910 flagged rows have no TLS.
- **Cleared:** `rdp_nla_off`. The flagged protocol lists all accept non-CredSSP security, so the signal is correct.
- **Cleared:** the ETag regex matches only FortiGate-style masked servers. No nginx/Apache mis-decode seen.
- **Unconfirmed:** the LLM ledger has 2,119 `api_error_400` calls (11:19–11:21) that did not trip the stop-on-billing guard (`namer.py:85-87`). They look like credit exhaustion with a message the guard didn't match, but I didn't see the message text.
- **Unconfirmed (policy, not ranking):** `reduce_run._llm_evidence` sends raw HTTP titles and NetBIOS names to the LLM (49 of 381 named accounts had NetBIOS clues), although `namer.py` says "never raw banner text".
- **Unconfirmed:** confidence "high" can come from `cert_domain` plus `cert_org` on the **same** certificate (`resolve.py:31`). That is two strong kinds from one source. Not measured.
- **Unconfirmed:** the residential `home` pattern matches hosting orgs (e.g. "home.pl webhosting farm"). It affects 1,439 rows, mostly hosting that would be dropped anyway.
