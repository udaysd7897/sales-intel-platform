# Exposure-led prospecting: write-up

**What it does:** turns one raw internet-scan file (Shodan banners, 16,901,680 rows, 14 GB zstd) into a ranked list
of organisations that need security help now. Every point in an account's score traces back to a field in the
data, and the list is aimed at an SMB/mid-market cybersecurity vendor selling globally.

## 1. The sales problem
A rep's questions are *who do I call this week, why them, and what do I say?* So the unit is an **account** (an
organisation), not an IP. The app gives:
- a ranked list with filters (country, sector, attribution confidence, signal)
- an account page with talking points, "why this rank" lines and hosts
- **plays**, i.e. signal-based lists such as "ransomware-exploited flaw" or "edge device + old firmware", with CSV export
- an honest **unattributed** pool

## 2. What is really in the data (understood before automating)
- I read rows by hand first. A **pilot** then had 10 agents each read 10 varied rows exhaustively: every key,
  decoded favicons, certificates and TCP headers (`exploration/pilot/`). Code then counted the candidate patterns
  over 500k rows.
- **`org` is almost never the buyer.** 68% of rows sit on cloud/CDN/hosting networks.
- **Shodan's `vulns` is wrong in both directions.**
  - The riskiest devices (CCTV recorders, firewalls, PLCs) have no versioned product ID, so they get *no* CVEs.
  - Elsewhere CVEs are version-matched guesses. 79% of rows with vulns carry a "known exploited" CVE.
- **About 10% of interesting-looking rows are honeypots,** mostly untagged. Naive scoring would rank them first.
- **The best signals hide in odd places:**
  - firmware build dates inside ETags
  - device clocks that are wrong (nobody manages them)
  - factory certificates
  - certificates about to expire
  - VPN crypto settings
  - RDP without NLA
  - internal IPs leaking through load-balancer cookies

## 3. Approach: a funnel, rules first, LLMs only where rules can't decide
| Approach | Verdict |
|---|---|
| LLM/agent per row | Rejected. The pilot cost ~11.6k tokens/row, which is **~196B tokens per file** and untestable |
| Rules only | Fast, but can't name organisations from free text |
| **Funnel (chosen)** | Deterministic map/reduce for 16.9M rows. The LLM runs once **per account**, is cached and budget-capped |

```
MAP (per file, stateless, parallel): slim → identify → filter noise → enrich → attribution clues → signals
REDUCE (per account):                resolve accounts (+provider rejection) → Need × Fit + reasons → LLM naming
```
- **Identify:** Rapid7 Recog fingerprints re-derive product, OS and device class from raw banners instead of
  trusting Shodan's labels. Examples: IIS 7.5 → Windows Server 2008 R2, and a fake "Sophos" on a Moxa server.
  Firmware age comes from ETag and Last-Modified headers.
- **Filter:** sanctioned countries, honeypots, infrastructure (CDNs always; clouds unless a customer certificate is
  present), hostile infrastructure, consumer devices, and residential lines.
  - Honeypots are caught by *contradictions*, e.g. two vendors on one port, or a 2003-era stack on AWS.
  - A business-only device class, such as a firewall, overrides a residential-looking line.
- **Enrich:** endoflife.date gives EOL status. CISA KEV and FIRST EPSS give exploitation. **CVE relevance rules**
  suppress CVEs whose preconditions the host visibly lacks: HTTP/2 bugs without h2, Apache 40438 on 2.2/distro
  builds, Windows-only PHP-CGI, and others.
- **Attribution:** an account is a **registrable domain** (or organisation) built from these clues:
  - certificate O/CN/SAN (DER SAN decoded)
  - NTLM domain
  - non-provider reverse DNS (ISP PTR patterns such as zero-padded or hex-encoded IPs are rejected)
  - `org ≠ isp`, and the company's own ASN

  Keys spread over more than 5 ASNs, or ISP PTR zones, are rejected as providers.
- **Score:** **Need (0–100)** is a sum of capped categories:

  | Category | Cap | What counts |
  |---|---|---|
  | exploitable | 35 | relevant ransomware KEV > KEV > EPSS ≥ 0.5 > KEV-family product with hidden version |
  | exposure | 25 | OT, edge admin/VPN, remote desktop, database, CCTV, collaboration |
  | staleness | 15 | EOL, old firmware |
  | neglect | 15 | factory/expired certificate, clock skew, default page |
  | crypto | 5 | legacy TLS, weak DH, IKE aggressive mode, plaintext auth |
  | urgency | 5 | certificate expiring within 30 days |

  - Breadth adds at most +5, so size alone doesn't win.
  - **Fit (0–1)** = own ASN, customer IP assignment, OV/EV certificate, business device, attributed domain and
    priority sector, minus penalties for footprints over 30 hosts and for hosting/telecom providers.
  - **Rank = Need × Fit.** Attribution confidence is shown next to it, never multiplied in.
  - All weights live in `config/scoring.toml`.

## 4. Results on the real file
| Stage | Count |
|---|---|
| Rows in | 16,901,680 (673 unparseable) |
| Dropped: infrastructure / honeypot / consumer / residential / sanctioned | 12.48M / 358k / 188k / 171k / 61k |
| Kept rows → distinct services (Shodan re-scans the same service many times) | 3.65M → 2.81M |
| Attributed services → accounts | 493k → 232,535 |
| Accounts with a security need | 99,828 |
| Unattributed business-like risky services | 231,667 |

- **Throughput:** 20–52k rows/s on an 8-core laptop (5.5–14 minutes per file for the map stage, depending on machine load; the reduce stage takes about 12 minutes).
- **At 1,000 files a month:** that's ~6.5k rows/s on average, so one 8-core worker has 3–7× headroom.
- **In production,** files sit in object storage and a queue feeds N stateless map workers running this code.
  Observations land in a warehouse, the reference snapshot refreshes daily, and scores are recomputed from
  observations rather than re-reading raw files.

## 5. How I know it works
- **Tests:** 232 tests, including a **golden regression set built from real pilot rows**. Each is an exact
  expected outcome: e.g. "Cloudflare → infra", "fake Sophos → honeypot", "FortiGate on cable → kept", "Newark Fire
  Dept → newarkohio.net with a ransomware KEV".
- **Independent agent audit of the top 50, iterated.** Each audit is a fresh agent that sees only the evidence.
  Its false positives became rules, each with a failing test first.

  | Round | Good / 50 | Good / top 20 | Main fixes from that audit |
  |---|---|---|---|
  | 1 | 28 | 14 | CVE-2021-40438 was in 34/50 top accounts; it is now limited to vanilla Apache 2.4.7–2.4.48. Unverifiable and client-side CVEs are dropped |
  | 2 | 31 | 14 | Exposure needs protocol evidence; more CVE preconditions |
  | 3 | 32 | 13 | Plateau on rule tweaks, so I commissioned an independent review instead (next bullet) |
  | 4 | 34 | 15 | After the independent review fixes (next bullet) |
  | 5 | **38** | **17** | Providers (ISP-named domains, research networks, "customers" netnames) demoted; DoS-only and user-enumeration CVEs and KEVs on firmware built after the CISA listing no longer count; bare ports and version-hidden runtimes earn no points |

  - **Remaining rules from round 5:**
    - **Providers attributed only by reverse DNS.** Hosting firms and datacentres attributed this way still
      appear (7 of the top 50). The fix is to require a certificate or NTLM match on every scoring host.
    - **KEV on a front-end appliance.** CVEs for SharePoint still score on F5 and NetScaler front ends. I kept
      this on purpose: a load balancer may really be serving SharePoint.
    - **Low-severity-only accounts.** Some accounts have no single high-severity finding and still rank (3).
  - **Size is still the main weakness.** The auditors' "clear SMB/mid-market fit" count moved 15 → 18 → 13 across
    rounds 3–5. It is a judgement call that varies between fresh auditors, and many good accounts are
    universities, the UN or large enterprises. The scan cannot see headcount, so the firmographics join in §7
    remains the real fix.
- **Independent review (round between audits 3 and 4).** Two fresh agents ran at maximum reasoning effort. Each
  had to measure every claim over all 16.9M rows and show real examples. One looked for wrong logic, the other for
  unused signals (`exploration/review/`). I fixed the high-impact findings test-first and reran the full file:
  - **Logic fixes:**
    - Network operators' names were counted as "owns its network", and duplicate scans inflated host counts.
    - Web-page edit dates were read as device firmware age.
    - Browser-side jQuery CVEs and distro-patched CVEs were scored as exploitable.
    - The honeypot rule compared vendor names with product names (OpenSSH vs OpenBSD).
    - Home routers on the ISP-management port (TR-069) were kept.
  - **New signals:**
    - End-of-life OS releases read from package versions ("Apache/2.4.6 (CentOS)" means CentOS 7). This also
      removed a false "Ubuntu end of life" flag on about 8,000 accounts.
    - Exchange server version and its end-of-support date, and older Windows Server releases.
    - Ransomware-target infrastructure (VMware hosts, server management boards, MOVEit/GoAnywhere, remote-support
      tools, NAS boxes).
    - Sector from the certificate's organisation name.
    - **A size measure:** the count of distinct DNS names a domain has across *all* rows, including CDN and cloud
      rows the pipeline otherwise drops.
  - **Effect:** the median top-50 account fell from 18 hosts to 10, and 23 of the top 50 changed.
- **Blind labels:** a uniform random sample of 200 rows from the full file (`data/labels/labels.csv`). It was
  labelled by agents that never saw pipeline code or output. The project owner approved the labels as a set
  without editing individual rows, so treat them as agent labels with a light human check.

  | Class | Precision before → after review | Recall before → after review | Rows |
  |---|---|---|---|
  | infra (dropped as noise) | 0.91 → 0.91 | 0.92 → 0.95 | 146 |
  | business | 0.77 → 0.77 | 0.40 → 0.40 | 25 |
  | home | 0.80 → 0.89 | 0.36 → 0.73 | 11 |
  | honeypot | 0.43 → **1.00** | 1.00 → 1.00 | 3 |
  | other | 0.32 → 0.38 | 0.60 → 0.60 | 15 |
  | **Overall accuracy** | | **0.80 → 0.84** | 200 |

  - **Owner attribution:** whenever the pipeline names an owner, it is correct (precision 1.00 on the 15 rows with
    a known owner), but it names one for only a third of them (coverage 0.33).
  - **Missed businesses (15 of 25):**
    - **8 are sites behind a CDN or accelerator** (Cloudflare, Akamai, AWS Global Accelerator). The IP and its
      security posture belong to the CDN edge, not the company, so dropping them is deliberate. The company's own
      origin server isn't in the scan.
    - **2 are large enterprises on their own network** (Apple, Fiserv). They are not SMB/mid-market targets.
    - **5 were kept but not attributed** (marked "other"). Examples are business fibre lines with SSH or no banner.
      They sit in the unattributed pool, which is where the next steps in §7 (certificate transparency, passive
      DNS) would help.
  - **Honeypots:** before the review, 4 infra rows were flagged as honeypots. The cause was the vendor-vs-product
    comparison. After the fix, all 3 true honeypots are caught with no false alarms.
  - **Small numbers:** business figures rest on 25 rows. The next measurement step is a larger labelled sample
    drawn from the rows the pipeline kept.
- **LLM accuracy and cost:**
  - **Model and budget:** `claude-opus-5-5`, once per account, cached, with a hard $20 cap enforced from the ledger.
  - **Cost:** about **$0.006 per account** (≈ $6 per 1,000 accounts); measured spend is $2.31 for 381 names.
  - **Credit:** the API account ran out of credit mid-run. The pipeline stops calling on billing errors and keeps
    rule-based names.
  - **Quality checks:** names were spot-checked in the audits. The LLM also flagged junk identities the rules had
    missed (DDNS domains, vendor defaults, OpenSSL's "Internet Widgits Pty Ltd"); those became deterministic rules.
    That's the AI-native loop: **the LLM discovers a pattern, a rule encodes it, and a test pins it.**

## 6. Limitations
- **One snapshot.** "Right now" urgency comes from certificate expiry. File-to-file diffs (new exposures) are
  designed in but need a second file.
- **Coverage bias.** Organisations with their own IP space and certificates (universities, government) are easy to
  attribute, while companies behind CDNs are invisible to any internet scan. Filter by sector to target SMBs.
- **Version-matched CVEs.** Even with relevance rules, distro backports can't be fully known from banners.
- **Not yet handled:**
  - Hosting and datacentre providers attributed by reverse DNS alone (7 of the round-5 top 50).
  - The certificate registration number in extended-validation (EV) certificates, which would be an exact
    firmographics join key.
  - The FortiGate model as a size tier.

  All are measured in `exploration/review/`.

## 7. Next steps
- Attribution for the unattributed pool via certificate-transparency logs and passive DNS.
- Join with firmographics and contacts (Firmable's own data) for size, industry and who to call.
- Validate against public breach and ransomware-victim lists: do high-Need accounts appear more often later?
