# Batch 07 — exhaustive record analysis (10 Shodan banners)

Source: `exploration/pilot/batches/batch_07.jsonl`. All analysis is passive (file contents + background knowledge only).
Helper scripts: `exploration/pilot/dump07.py` (recursive key dump), `tcpdec07.py` (tcp.raw decoder), `fav07.py` (favicon extraction).
Decoded artefacts: `exploration/pilot/decoded/b07_r{4,5,6}_favicon.{ico,png}` (+ `_big.png` upscales).

Scan window: all `timestamp` values fall within 2026-11-27 01:00–01:04 UTC.

## Conventions that apply to every record (stated once, referenced below)

| Key | Meaning |
|---|---|
| `ip` | IPv4 as unsigned 32-bit integer (verified: 52.96.173.178 → 878751154). Redundant with `ip_str`. |
| `ip_str` | Dotted-quad IP. |
| `port`, `transport` | Port and L4 protocol scanned. |
| `timestamp` | Shodan collection time (UTC, no tz suffix). |
| `hash` | Shodan's MurmurHash3 (signed 32-bit) of the `data` banner. Identical banners → identical hash; used to cluster identical devices/configs or detect change between scans. |
| `asn`, `org`, `isp` | Routing/registration owner of the IP block (WHOIS/BGP), **not** the business running the service unless the business owns its own IP space. |
| `location.*` | GeoIP (city/region/country/lat/long). `area_code` is a legacy US-only field and is `null` in all 10 records. |
| `hostnames` / `domains` | Reverse DNS (PTR) names and their registrable domains — or, for TLS services, sometimes names taken from the certificate SAN. Empty list = no PTR found. |
| `os` | Shodan OS guess (from banner or TCP fingerprint). `null` = no guess. |
| `link` | Link-type guess derived from TCP MSS (1460=Ethernet/modem, 1412/1452=DSL/PPPoE, 1420=tunnel/VPN, 8960=jumbo). |
| `tcp.fp` | Shodan's compact SYN-ACK fingerprint: `t1_<initial TTL guess>_<window or tN = N×MSS>_<window-scale>_<option order M/S/T/N/W>_<flags: df, id0 (IP ID=0), tosXX>`. |
| `tcp.raw` | Hex of the SYN-ACK: 20-byte IPv4 header with src/dst addresses **and** TCP ports/seq/ack stripped, followed by TCP offset/flags (`a012` = 40-byte header, SYN+ACK), window, checksum, urgent pointer, options. Decoded per record. |
| `_shodan.id` | Unique banner ID (UUID). |
| `_shodan.crawler` | SHA-1 ID of the Shodan scanner node that collected it. |
| `_shodan.module` | Shodan probe/parser used (tells you *how* the service was identified). |
| `_shodan.region` | Crawler region (`na`, `eu`). |
| `_shodan.ptr` | `true` = a PTR lookup was performed for this IP. |
| `_shodan.options` | Extra scan options (`{}` = none; `hostname` = virtual-host used for the HTTP request). |
| `opts` | Module-specific extras; `{}` = none; `opts.raw` = raw protocol bytes (hex) for binary protocols. |
| `uptime` | Shodan uptime estimate derived from TCP timestamps; appears to be in **minutes** (values 40,970–61,287 ≈ 28–43 days). Only present when TS-based estimate succeeded. |
| `http.*_hash` | MurmurHash3 fingerprints of the title / HTML body / DOM structure / response header set / detected tech components / Server header / robots / sitemap / security.txt. `null` = artefact absent. Used for clustering identical web apps at scale (e.g. `http.html_hash:X` returns every device with the same page; `http.favicon.hash` is the classic "find all instances of product X" pivot). |
| `http.robots`, `http.sitemap`, `http.securitytxt` (+ `_hash`) | Contents of `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`. `null` everywhere in this batch → no robots/sitemap/security.txt on any HTTP service (security.txt absence is a weak maturity signal). |
| `http.redirects` | Redirect chain followed. `[]` = none. |
| `http.host`, `http.location` | Host header used and path fetched (`/`). |
| `cpe` / `cpe23` / `cpe23_hash` | Shodan's product CPEs (2.2 and 2.3 syntax) + hash of the CPE list. These drive `vulns` matching. |
| `vulns.<CVE>.verified` | `false` everywhere = version-matched from CPE, **not** tested. |

---

## Record 1 — 52.96.173.178:25 — Microsoft Exchange Online (Office 365) front-end SMTP server BN9P223CA0020, Boydton VA (Azure) — cloud infra, noise

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `220 BN9P223CA0020.outlook.office365.com Microsoft ESMTP MAIL Service ready at Fri, 27 Nov 2026 01:01:26 +0000 [08DF4ACE8CBBB3B5]` then EHLO reply `250-…Hello [224.115.30.52]`, `SIZE 157286400`, `PIPELINING`, `DSN`, `ENHANCEDSTATUSCODES`, `STARTTLS`, `8BITMIME`, `BINARYMIME`, `CHUNKING`, `SMTPUTF8` | Exchange Online front-door. Server name decodes to BN9 (Boydton datacenter) / P223 (pod) / CA (client-access role) / 0020. `[08DF…]` is a session/correlation ID. SIZE 150 MiB is the EXO max message size. **The EHLO echo `[224.115.30.52]` is a multicast address – impossible as a real client IP, so the dataset has the scanner IP masked/synthetic (data-quality note).** No AUTH offered pre-TLS (good). |
| `opts` | `{}` | nothing extra. |
| `port`/`transport` | 25 / tcp | SMTP MX. |
| `hostnames` | 13 names: attachment.outlook.office.net, attachment.outlook.live.net, attachments.office.net, hotmail.com, substrate.office.com, outlook.office.com, outlook.com, attachment.outlook.officeppe.net, office365.com, attachments-sdf.office.net, mail.services.live.com, substrate-sdf.office.com, ccs.login.microsoftonline.com | These are clearly from the certificate SAN, not PTR — Shodan pulls SAN names into `hostnames`, inflating them. |
| `domains` | office.net, live.net, hotmail.com, office.com, outlook.com, officeppe.net, office365.com, live.com, microsoftonline.com | Registrable domains of the above; all Microsoft. |
| `timestamp` | 2026-11-27T01:01:30.604748 | Matches banner time (01:01:26) – good clock. |
| `location.*` | Boydton, VA, US (36.67,-78.39); area_code null | Microsoft's Boydton (Mecklenburg County) Azure region (US East 2-ish). |
| `org`/`isp`/`asn` | Microsoft Corporation / Microsoft Corporation / AS8075 | Microsoft's global network. |
| `os` | Windows | Inferred from "Microsoft ESMTP" banner. TCP fingerprint contradicts it (see below) – a load balancer answers the SYN. |
| `hash` | -111847727 | banner hash; will be identical across thousands of EXO front-ends except the server name/time, so low reuse value. |
| `tags` | `["starttls"]` | Shodan tag: STARTTLS supported. |
| `ip` | 878751154 | integer IP. |
| `tcp.fp` | `t1_255_65535_8_MNWST_df,tos28` | Initial TTL 255, window 65535, wscale 8, option order MSS,NOP,WS,SACK,TS. |
| `tcp.raw` | decoded: TOS 0x28, IP ID 0xb420 (non-zero), DF, TTL 236, window 65535, options MSS 1460, NOP, WS=8, SACK-OK, TS | TTL 236 ⇒ initial 255 (~19 hops). Windows uses initial TTL 128 and option order M,N,W,N,N,S — so this SYN-ACK comes from Azure's network load balancer/SYN-proxy, not the Exchange host. |
| `_shodan.ptr` | true | PTR attempted. |
| `_shodan.options` | {} | none. |
| `_shodan.module` | smtp | SMTP probe. |
| `_shodan.id` | 20ff9e81-… | banner ID. |
| `_shodan.crawler` | e69d8d67… | crawler node. |
| `_shodan.region` | na | |
| `ssl.chain_sha256` | [7bfdc8d7…(leaf), c8025f9f…(DigiCert intermediate)] | SHA-256 of each chain cert; leaf hash is a pivot to every IP serving this exact cert (huge for EXO). |
| `ssl.tlsext` | supported_versions(43), key_share(51) ×2 each, signature_algorithms(13), status_request(5) | TLS extensions the server echoed; duplicates indicate Shodan merged two handshakes (data-quality). status_request = OCSP stapling. |
| `ssl.chain` | two PEM certs (4.8 KB) | full chain; leaf parsed below. |
| `ssl.versions` | `[]` | Version enumeration not run/recorded for this SMTP STARTTLS probe — empty ≠ "no TLS". |
| `ssl.acceptable_cas` | `[]` | Server didn't request client certs. |
| `ssl.ja3s` | 4c4b3145df02865975a35030d3f81b8f | JA3S server-hello fingerprint (TLS stack + chosen cipher); clusters same TLS stacks. |
| `ssl.cert.issued` / `expires` | 2026-10-13 → 2027-04-29 | ~6.5-month cert, valid at scan (45 days old, 153 days left). |
| `ssl.cert.expired` | false | |
| `ssl.cert.fingerprint.sha256`/`sha1` | 7bfdc8d7… / 1285c76b… | cert fingerprints. |
| `ssl.cert.serial` | `2.0198966093667504e+37` | **Serial stored as a float — precision lost** (true serial is 0x0F322DEAD5B9B95E12395D0DAB81AACB per OCSP block). Data-quality issue: never join on this field. |
| `ssl.cert.subject` | CN=outlook.com, O=Microsoft Corporation, L=Redmond, ST=Washington, C=US | OV cert, Microsoft. |
| `ssl.cert.issuer` | DigiCert Global G2 TLS RSA SHA256 2020 CA1, DigiCert Inc, US | Public CA; not self-signed. |
| `ssl.cert.sig_alg` | sha256WithRSAEncryption | modern. |
| `ssl.cert.version` | 2 | = X.509 v3 (0-indexed). |
| `ssl.cert.extensions[0..9]` | authorityKeyIdentifier; subjectKeyIdentifier; subjectAltName (outlook.com, *.hotmail.com, *.internal.outlook.com, *.live.com, *.office.com, *.office365.com, *.outlook.com, *.outlook.office365.com, attachment.* …); certificatePolicies (2.23.140.1.2.2 = OV, DigiCert CPS); keyUsage critical (digitalSignature+keyEncipherment); extendedKeyUsage (serverAuth); crlDistributionPoints (crl3/crl4.digicert.com); authorityInfoAccess (ocsp.digicert.com, cacerts.digicert.com); basicConstraints critical CA:FALSE; ct_precert_scts (embedded CT SCTs) | Standard well-formed public OV cert. |
| `ssl.cert.pubkey` | rsa 2048 | adequate. |
| `ssl.cipher` | TLSv1.3, TLS_AES_256_GCM_SHA384, 256 bits | strong. |
| `ssl.trust.revoked` | false | |
| `ssl.trust.browser` | null | Shodan didn't compute browser trust here. |
| `ssl.handshake_states` | `[]` | not recorded for STARTTLS module. |
| `ssl.alpn` | `[]` | no ALPN on SMTP (expected). |
| `ssl.ocsp.*` | version 1, response_status successful, cert_status good, responder_id 748580C0… (= issuer key ID), produced_at 2026-11-21 22:42:48, this_update 2026-11-21 22:27, next_update 2026-11-28 21:27, signature sha256WithRSA, certificate_id (sha1 hash alg, issuer_name_hash A7C4…, issuer_name_key 7485…, serial 0F322DEA…) | Stapled OCSP response: cert not revoked. Gives the exact serial (fixes the float problem). |
| `link` | Ethernet or modem | MSS 1460. |
| `product` | Microsoft Exchange smtpd | correct family; more precisely "Exchange Online". |
| `cpe`/`cpe23` | microsoft:exchange_server; microsoft:windows (no version) | Versionless CPE → no vulns matched (correct: on-prem Exchange CVEs don't apply to EXO). Dangerous if a naive pipeline matched "exchange_server" to ProxyShell etc. |

### Analyst inference
1. **What:** Exchange Online Protection / Exchange Online front-end MX in Microsoft's Boydton datacenter (`data` server name `*.outlook.office365.com`, cert SAN, AS8075). Shodan's product is right in family but implies on-prem Exchange; cpe "exchange_server" is misleading.
2. **Owner:** Microsoft (high confidence). This IP serves thousands of tenants; no customer can be attributed from it.
3. **Business type:** hyperscale SaaS.
4. **Posture:** excellent — TLS 1.3, valid OV cert, OCSP stapling, no pre-TLS AUTH.
5. **Sales signals:** none. The only (indirect) value: if a *prospect's* MX record points here they are an M365 shop (useful for pitch tailoring) — but that comes from DNS, not from this banner.
6. **Fit:** noise / shared cloud infra. Rule: drop when `asn ∈ {AS8075}` and `data` matches `outlook.office365.com`, or `org` is in a hyperscaler list.

---

## Record 2 — 57.140.209.231:4000 — Menlo Security cloud browser-isolation node on Google Cloud (Frankfurt), TLS service answering a NoMachine probe with a TLS alert — vendor infra, noise

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `\x15\x03\x01\x00\x02\x02\n` | 7-byte TLS record: type 0x15 = Alert, record version 0x0301 (TLS 1.0 framing), length 2, level 2 = **fatal**, description 10 = **unexpected_message**. The server speaks TLS and rejected Shodan's NoMachine (NX) plaintext probe. |
| `opts.raw` | 1503010002020a | Same bytes as hex. |
| `port`/`transport` | 4000/tcp | 4000 is NoMachine's default; here it's a TLS listener (Menlo's proxy/isolation endpoints commonly listen on non-standard TLS ports). |
| `hostnames`/`domains` | [] / [] | No PTR (GCP IPs often lack PTR). |
| `timestamp` | 2026-11-27T01:00:34 | |
| `location.*` | Frankfurt am Main, HE, DE; area_code null | GCP europe-west3. |
| `org` | MENLO SECURITY, INC. | **Customer-reassigned block**: Google (`isp`, AS15169) has SWIP'd this range to Menlo Security. A rare case where `org` ≠ ISP and names the actual operator. |
| `isp`/`asn` | Google LLC / AS15169 | GCP. |
| `os` | null | no banner OS. |
| `product`/`version` | TLS / 1.0 | **Misleading:** "1.0" is just the alert's record-layer version (0x0301), not negotiated TLS 1.0 support. |
| `hash` | 1335601783 | hash of the 7-byte alert — shared by millions of TLS services, useless for clustering. |
| `ip` | 965530087 | |
| `tcp.fp` | `t1_64_t30_9_MSTNW_df,id0` | Linux (TTL 64, MSS-multiple window 30×1448=43440, wscale 9). |
| `tcp.raw` | TTL 61 (3 hops from 64), IP ID 0, DF, window 43440, MSS 1460, SACK, TS, NOP, WS 9 | Modern Linux kernel (wscale 9, IP ID 0) — consistent with a GCP VM/GFE. |
| `link` | Ethernet or modem | |
| `_shodan.ptr` true, `options` {}, `module` **nomachine**, `id` a4e8dfb5…, `crawler` 78039f81…, `region` eu | Probe type explains the odd banner. |

No `ssl`, `http`, `cpe`, `vulns`, `tags` keys: Shodan never completed a TLS handshake (the nomachine module doesn't), so no cert was captured — a missed opportunity for attribution.

### Analyst inference
1. **What:** A Menlo Security (browser/email isolation SSE vendor) cloud node; TLS service on 4000. Shodan's "TLS 1.0" product/version is an artefact of the alert record.
2. **Owner:** Menlo Security (high confidence via `org` SWIP).
3. **Type:** security vendor, enterprise SaaS infrastructure.
4. **Posture:** nothing exposed beyond a TLS port that rejects garbage — fine.
5. **Sales signals:** none. (Menlo is a competitor/partner, not a prospect.)
6. **Fit:** noise. Rule: maintain a list of security-vendor/CDN/SSE orgs (`org` regex `MENLO|ZSCALER|NETSKOPE|CLOUDFLARE|AKAMAI|OPENDNS|…`) to exclude; also treat `product=="TLS"` with a 7-byte `data` starting `\x15\x03` as "unidentified TLS service".

---

## Record 3 — 186.83.56.30:37777 — Dahua DHI-XVR4108HS-S2 8-channel hybrid DVR (CCTV), ~2019-era firmware 3.218, on Claro/Telmex Colombia cable (Cali) — small shop/home CCTV

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `Dahua DHI-XVR4108HS-S2:\n Firmware Version: 3.218.0000001.4\n Serial Number: 3L067DBPAZ8EA2B` | Shodan's parsed rendering of the Dahua DVRIP binary response on 37777 — model, firmware, **device serial** leaked without authentication. |
| `opts.raw` | `b4000068 10000000 08 … 332e3231382e303030303030312e34 00` (48 bytes) | Raw Dahua DVRIP ("DHIP"/private protocol) reply: 0xb4 = response command header, length fields, then ASCII "3.218.0000001.4". |
| `port`/`transport` | 37777/tcp | Dahua's proprietary TCP service port (client/SmartPSS/DMSS app). Exposed via router port-forward / UPnP. |
| `hostnames`/`domains` | dynamic-ip-186835630.cable.net.co / cable.net.co | **Dynamic residential/SOHO cable** PTR (Claro Colombia). |
| `timestamp` | 2026-11-27T01:02:24 | |
| `location.*` | Cali, Valle del Cauca (VAC), CO; area_code null | |
| `org`/`isp`/`asn` | Telmex Colombia S.A. ×2 / AS10620 | Claro's ISP network — not the owner. |
| `os` | Linux 3.x | from TCP fingerprint; consistent with HiSilicon-based embedded Linux. |
| `product`/`version` | Dahua DHI-XVR4108HS-S2 / 3.218.0000001.4 | Correct and specific. "DHI-" = Dahua-branded (not OEM). XVR4108HS-S2 = 8-ch penta-brid 1080p-lite, 1 HDD, entry-level. |
| `hash` | -237767022 | banner hash — includes the serial so unique per device. |
| `ip` | 3126016030 | |
| `dahua.serial_number` | 3L067DBPAZ8EA2B | Structured serial. Serial alone has been abused in Dahua P2P/cloud and older password-reset flows. Also a durable device identifier that survives IP changes (dynamic IP!) — great for tracking a device across scans. |
| `tcp.fp` | `t1_64_t10_5_MSTNW_df,id0` | Old Linux: small initial window 10×1448=14480 and wscale 5 → Linux 2.6/3.x era kernel. |
| `tcp.raw` | TTL 50 (14 hops), IP ID 0, DF, win 14480, MSS 1460, SACK, TS, NOP, WS 5 | Confirms older embedded kernel. |
| `_shodan.*` | ptr true; options {}; module **dahua-dvr**; id 93517c5e…; crawler 1fbfdc1b…; region na | Dedicated Dahua parser. |
| `link` | Ethernet or modem | |

Missing keys: no `cpe`, `vulns`, `tags`, `http`. **Shodan did not attach any CVEs** although this firmware family (3.218.x, ~2018-2020 builds) predates fixes for Dahua's authentication bypass CVE-2021-33044/33045 (both in CISA KEV) and the 2025 buffer-overflow pair CVE-2025-31700/31701. "No vulns" here means "no CPE mapping", not "safe".

### Analyst inference
1. **What:** Dahua XVR4108HS-S2 hybrid DVR for analog/HD-CVI CCTV cameras, firmware 3.218.0000001.4 (old). Evidence: `data`, `opts.raw`, `dahua.serial_number`, module dahua-dvr.
2. **Owner:** unknown subscriber of Claro residential/SOHO cable in Cali. Attribution confidence: **low** (no name anywhere).
3. **Type:** home or micro-business (8-channel entry DVR = small shop, house, small warehouse).
4. **Posture:** poor — proprietary admin protocol on the internet, unauthenticated info leak (model/firmware/serial), old firmware with known KEV-listed auth bypasses; such DVRs are prime Mirai/botnet recruits.
5. **Sales signals:** strong *technical* risk, weak *commercial* signal. Rule: `port==37777 OR _shodan.module=="dahua-dvr"` + `version` older than a vendor-fixed baseline → "exposed CCTV with legacy firmware". Combine with `hostnames` containing `dynamic|cable|dsl|pool` → residential.
6. **Fit:** low as a direct B2B buyer (home/micro). Better as aggregate market evidence (e.g. "N exposed DVRs in Cali") or a lead for MSP/installer partners.

---

## Record 4 — 69.160.116.153:12154 — Dahua-made 16-ch "NV4416E-AI" AI NVR (Amcrest-style OEM model name), web UI 3.2.7 built Jul-2022, on Digicel Jamaica DSL (Kingston) — small business/home CCTV

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP 200 headers (`CONNECTION: keep-alive`, `Date: Thu, 26 Nov 2026 20:03:17 GMT`, `Last-Modified: Thu, 14 Jul 2022 05:58:50 GMT`, `Etag: "1657778330:d5b"`, `P3P: CP=CAO PSA OUR`, XFO, X-XSS, CSP, nosniff) + Shodan-appended block `Dahua NV4416E-AI: Web Version 3.2.7.145309; Plugin Version 4.1.511.1073448; Mac Version 4.1.0.0; ClassID 9A21544E-…; Name WebActiveX.Plugin.4.1.511.0` | Upper-case `CONNECTION`/`CONTENT-LENGTH` headers, the `P3P: CP=CAO PSA OUR` header and `"<epoch>:<hex size>"` ETag are the classic **Dahua web-server fingerprint**. ETag epoch 1657778330 = 2022-07-14 = firmware build date. **Date header is 5 h behind the scan clock** → the device clock is set to Jamaica local time (UTC-5) but labelled GMT — misconfigured time, typical of unmanaged NVRs (and it corroborates the geo). |
| `opts` | {} | |
| `port` | 12154/tcp | Non-standard port → manual port-forward on the customer router ("security by obscurity"). |
| `hostnames`/`domains` | digijmres-153-116-160-69.digicelbroadband.com / digicelbroadband.com | "**jmres**" = Jamaica **residential** pool. |
| `location.*` | Kingston, region 01, JM | |
| `org`/`isp`/`asn` | Digicel Jamaica / AS40786 | ISP. |
| `os` | null | |
| `uptime` | 40970 | ≈28.5 days since last reboot (minutes). |
| `http.status` | 200 | page served unauthenticated (login SPA shell). |
| `http.robots`/`robots_hash`, `sitemap`/`sitemap_hash`, `securitytxt`/`securitytxt_hash` | null | none present. |
| `http.redirects` | [] | |
| `http.title` / `title_hash` | WEB SERVICE / -1256615573 | Generic Dahua title (the JS later replaces it with `data.Constants.TITLE`). |
| `http.dom_hash` | -734492760 | DOM fingerprint. |
| `http.components_hash` | 1390957538 | |
| `http.headers_hash` | 1504877750 | |
| `http.host` | 69.160.116.153 | IP-based request. |
| `http.favicon.hash` | 1653394551 | mmh3 of the favicon — pivot to all devices with this Dahua/OEM UI. |
| `http.favicon.data` | base64 ICO (1,150 bytes, 16×16 32-bpp) | Decoded → `decoded/b07_r4_favicon.png`: a grey-ringed glossy **blue/purple sphere — a camera lens icon**, the generic Dahua/OEM NVR favicon (no brand text). |
| `http.favicon.location` | http://69.160.116.153:12154/baseProj/images/favicon.ico | `baseProj/` path = Dahua "baseline project" web framework. |
| `http.html` / `html_hash` | 3,419-byte ExtJS + RequireJS loader / 142594833 | Loads `ext/ext-all.js`, `projectPath.js`, `/app/libs/require.js`, modules `libs/aes`, `libs/rsa`, `libs/md5`, `h5Player`, `timeaxes/TimeAxes`, `FileSaver`, then `pluginVersion.js`, `webVersion.js`, `cap.js`. **Chinese developer comments**: "启用缓存" (enable caching), "配置基础项目的文件路径" (configure baseline project path), "**cp版本需求 修改页面title**" (*"CP-version requirement: modify page title"* → this codebase is shared with the **CP Plus** OEM build), "清除cookie,防止存在ipc独有的session" (clear cookies to avoid IPC-specific session), "自验问题修改：设备初始化界面，密码输入框…" (self-test fix: init screen password box JS error). Confirms Dahua OEM web stack. |
| `http.location` | / | |
| `http.components.RequireJS.categories` | JavaScript frameworks | ExtJS not detected by Shodan's Wappalyzer-like engine (gap). |
| `http.server` / `server_hash` | null / null | no Server header (Dahua strips it). |
| `http.headers.*` | content-length 3419; x-xss-protection `1;mode=block`; x-content-type-options nosniff; content-security-policy `script-src 'self' 'unsafe-inline' 'unsafe-eval'`; last-modified 2022-07-14; connection keep-alive; etag; date; p3p; content-type text/html; x-frame-options SAMEORIGIN | Security headers present but the CSP allows unsafe-inline/eval → cosmetic. |
| `hash` | 1737229963 | banner hash. |
| `ip` | 1168143513 | |
| `product` | Dahua NV4416E-AI | Shodan's attribution. "NV4416E-AI" is not a DHI- (Dahua-branded) part number; the "NV4xxxE" pattern matches **Amcrest** (US Dahua OEM) NVR naming — so Shodan's "Dahua" is the ODM, not the brand on the box. |
| `tcp.fp` | `t1_64_65160_-_MST_df,id0` | **No window scaling**, raw window 65160, option order M,S,T — unusual for a modern Linux; suggests a CPE/NAT router proxying the port-forward. |
| `tcp.raw` | TTL 51, IP ID 0, DF, window 65160, MSS **1412**, SACK, TS, no WS | MSS 1412 → PPPoE/DSL encapsulation; matches `link`. |
| `_shodan.*` | ptr true; options {}; module **auto** (generic HTTP on unusual port); id 6a12b99f…; crawler 3124f652…; region na | |
| `link` | DSL | |
| `dahua_dvr_web.web_version` | 3.2.7.145309 | Web UI build. |
| `dahua_dvr_web.plugin.version` / `mac_version` / `classid` / `name` | 4.1.511.1073448 / 4.1.0.0 / 9A21544E-8A2C-49aa-856E-5C9D3EB8055A / WebActiveX.Plugin.4.1.511.0 | Legacy ActiveX/NPAPI video plugin — the UI still expects IE ActiveX → old design generation. ClassID is a stable product fingerprint. |
| `transport`, `ip_str`, `asn` | tcp, 69.160.116.153, AS40786 | |

No `cpe`/`vulns`/`tags`. Again **no CVEs attached** though Dahua NVRs with 2022 builds are in scope of CVE-2025-31700/31701 (fixed in builds after Apr 2025) and possibly earlier web CVEs.

### Analyst inference
1. **What:** 16-channel 4K AI NVR (Dahua ODM; Amcrest-style "NV4416E-AI" SKU), web UI 3.2.7 from a July-2022 firmware. Evidence: `dahua_dvr_web.*`, ETag epoch, P3P header, `baseProj` favicon path, Chinese comments.
2. **Owner:** a Digicel residential DSL subscriber in Kingston (`jmres` PTR). Attribution **low**.
3. **Type:** 16-ch NVR + "AI" analytics suggests a small business (retail shop, small warehouse, gated home) — more serious than record 3, still SMB/home.
4. **Posture:** NVR admin UI exposed on a forwarded port; firmware 4+ years old; misconfigured clock (log timestamps wrong — forensic hygiene issue); legacy ActiveX plugin; weak CSP. Good: security headers exist, login required.
5. **Sales signals:** "unmanaged CCTV on internet + stale firmware" = moderate need; commercial strength low. Detect: `dahua_dvr_web` present OR `http.headers.p3p=="CP=CAO PSA OUR"`; staleness from `http.headers.last-modified` / ETag epoch (age > 2 years); residential via `hostnames` regex `res|dyn|dsl|cable`. **Clock skew** rule: `abs(parse(http.headers.date) - timestamp) > 15 min` → unmanaged device.
6. **Fit:** low–medium (SMB at best). Not a honeypot (coherent firmware/plugin/etag details).

---

## Record 5 — 115.241.110.48:92 — CP Plus (Dahua-OEM) NVR web viewer, firmware UI dated Jul-2024, on Reliance Jio (Panipat, Haryana, India) — small business CCTV

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP 200 headers: `CONNECTION`, `Date: Fri, 27 Nov 2026 06:32:45 GMT`, `Last-Modified: Mon, 01 Jul 2024 06:15:35 GMT`, `Etag: "1719814535:2566"`, `CACHE-CONTROL: no-store`, `P3P: CP=CAO PSA OUR`, XFO, **HSTS** `max-age=604800; includeSubDomains`, X-XSS, long hash-based CSP, nosniff | Same Dahua web-server DNA (P3P, uppercase headers, epoch ETag). ETag epoch 1719814535 = 2024-07-01 build. **Date header is +5:30 vs scan time (01:02 UTC)** → device clock is IST labelled as GMT. HSTS sent over plain HTTP (browsers ignore it) — template header, no real effect. |
| `opts` | {} | |
| `port` | 92/tcp | Non-standard HTTP port (port-forward). |
| `hostnames`/`domains` | [] / [] | No PTR (Jio). |
| `location.*` | Panipat, HR, IN | Industrial/textile town. |
| `org`/`isp`/`asn` | Reliance Jio Infocomm Limited / AS55836 | Jio — mobile + JioFiber/AirFiber broadband. |
| `os` | null | |
| `cpe23_hash` | 542590871 | hash of cpe list. |
| `uptime` | 43683 | ≈30 days. |
| `http.status` | 200 | |
| `http.robots*`, `sitemap*`, `securitytxt*` | null | absent. |
| `http.redirects` | [] | |
| `http.title` / `title_hash` | CPPLUS NVR - Web View / 364112709 | Brand + device class explicit. |
| `http.dom_hash` | 187770040 | |
| `http.components_hash` | -2029566845 | |
| `http.headers_hash` | 1911696988 | |
| `http.host` | 115.241.110.48 | |
| `http.favicon.hash` | 2041528389 | Pivot for all CP Plus web UIs. |
| `http.favicon.data` | base64 ICO 1,150 bytes | Decoded → `decoded/b07_r5_favicon.png`: **red ring with white interior and black pupil over a black base — the CP Plus "eye/camera" logo**. |
| `http.favicon.location` | http://115.241.110.48:92/favicon.ico | |
| `http.html` / `html_hash` | 9,574-byte React/webpack SPA shell / 349760252 | Title "CPPLUS NVR - Web View"; scripts `/IEpolyfill.min.js`, `/browserJudge.js`, `/qrcode.js`, 19 `style/color.8960881.N.less` theme files, `less.min.js`, webpack runtime with ~230 chunks, `common.732b9f2e.chunk.js`, `vendors~babelPolyfill`, `project.78d89ebb.chunk.js`; `sessionStorage tempToken`. No comments, no model number. Newer-generation Dahua "web 5.0" UI (React) vs record 4's ExtJS UI. |
| `http.location` | / | |
| `http.components` | HSTS (Security), Prototype (JS frameworks), Less (Misc) | **"Prototype" is a false positive** — triggered by the `setPrototypeOf` chunk name. |
| `http.server`/`server_hash` | null | |
| `http.headers.*` | content-length 9574; x-xss 1;mode=block; nosniff; CSP `script-src 'self' 'sha256-…'×4 'nonce-2726c7f26c' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: base64; connect-src 'self' ws://127.0.0.1:23420/; default-src 'self'; media-src 'self' blob:; frame-Ancestors 'self'`; HSTS; last-modified; connection; etag; cache-control no-store; date; p3p; content-type; XFO SAMEORIGIN | CSP `connect-src ws://127.0.0.1:23420` = talks to a locally installed video plugin/helper on the viewer's PC. Static nonce in the header is a weakness (nonce should be per-response). |
| `ip` | 1945202224 | |
| `cpe` / `cpe23` | prototypejs:prototype | **Wrong** — derived from the false-positive component; would generate bogus Prototype.js CVEs. |
| `tcp.fp` | `t1_64_t45_7_MSTNW_df,id0,tos28` | Linux, window 45×1448=65160, wscale 7 — modern Linux 4.x/5.x kernel (newer than record 3). |
| `tcp.raw` | TOS 0x28, TTL 51, IP ID 0, DF, win 65160, MSS 1460, SACK, TS, NOP, WS 7 | |
| `_shodan.options` {}; `module` auto; `id` f89c5f3d…; `crawler` b35f2b67…; `region` na | **`_shodan.ptr` is absent** in this record (present in the other 9) — schema inconsistency. |
| `product` | CP Plus DVR | Title says **NVR**; Shodan says DVR — minor misclassification. No model/firmware version captured. |
| `link`, `hash`, `transport`, `ip_str`, `asn` | Ethernet or modem; -353194702; tcp; 115.241.110.48; AS55836 | |

No `vulns`/`tags`.

### Analyst inference
1. **What:** CP Plus (Aditya Infotech, India; Dahua OEM) NVR web viewer, firmware UI built 2024-07-01. Evidence: title, favicon, P3P/ETag Dahua DNA.
2. **Owner:** unknown Jio broadband subscriber in Panipat. Attribution **low**.
3. **Type:** CP Plus is India's mass-market CCTV brand; NVR on Jio in an industrial town → small shop/factory/office or home.
4. **Posture:** admin UI internet-exposed on port 92; firmware ~2.4 years old (better than records 3/4); decent headers; clock misconfigured; static CSP nonce.
5. **Sales signals:** same "exposed CCTV" pattern; weak commercial. Rules: `http.title` contains `CPPLUS|CP PLUS`, `http.favicon.hash==2041528389`, staleness from ETag epoch/`last-modified`.
6. **Fit:** low (SMB/home); useful for regional market sizing or MSP/installer channel.

---

## Record 6 — 159.195.123.238:443 — Self-hosted n8n 2.48.7 workflow-automation editor, deployed via Elestio managed hosting on a netcup VPS — unidentified SMB/startup tenant

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP 200: `server: Elestio`, `Cache-Control: no-cache, no-store…`, COOP `same-origin-allow-popups`, CORP `same-origin`, `Origin-Agent-Cluster: ?1`, `Referrer-Policy: no-referrer`, nosniff, XFO SAMEORIGIN, `X-Permitted-Cross-Domain-Policies: none`, `X-XSS-Protection: 0`, weak ETag, **`Content-Security-Policy-Report-Only`**, duplicate `Vary` | Helmet-style headers (n8n's Express app) behind Elestio's reverse proxy (`server: Elestio`). CSP is report-only (not enforced). |
| `opts` | {} | |
| `port` | 443/tcp | |
| `hostnames`/`domains` | [] / [] | No PTR. |
| `location.*` | Copenhagen, 84 (Capital Region), DK | netcup's main DCs are Nuremberg/Vienna/Amsterdam/Manassas — Copenhagen geolocation is questionable (GeoIP lag on new netcup ranges). |
| `org`/`isp`/`asn` | netcup GmbH / AS197540 | German budget VPS host. |
| `os` | null | |
| `product` | n8n | Correct. |
| `http.status` | 200 | |
| `http.robots*`, `sitemap*`, `securitytxt*` | null | absent. |
| `http.redirects` | [] | |
| `http.title` / `title_hash` | n8n.io - Workflow Automation / 1298465722 | Default n8n title. |
| `http.dom_hash` | 1342023864 | |
| `http.components_hash` | 848120523 | |
| `http.headers_hash` | -1401890818 | |
| `http.host` | 159.195.123.238 | |
| `http.favicon.hash` | -1355481944 | n8n's default favicon hash — standard pivot to enumerate exposed n8n. |
| `http.favicon.data` | base64 ICO 15,086 bytes (3 sizes incl. 48×48) | Decoded → `decoded/b07_r6_favicon.png`: **coral-pink chain of connected nodes — the n8n logo**. |
| `http.favicon.location` | https://159.195.123.238:443/favicon.ico | |
| `http.html` / `html_hash` | 1,708 bytes / -1186869273 | Vite build (`/assets/index-B0jrSxoa.js`, `rolldown-runtime`, `vendor`, `app` chunks), `posthog.init.js` (n8n product telemetry on), `base-path.js`. Meta tags: `n8n:config:rest-endpoint` = base64 **"rest"**; `n8n:config:sentry` = base64 **`{"dsn":"","environment":"development","release":"n8n@2.48.7"}`** → **exact version n8n 2.48.7** leaked in HTML (Shodan didn't parse it — no version in `product`/cpe). |
| `http.location` | / | |
| `http.components` | Node.js (Programming languages), n8n (Development) | |
| `http.server` / `server_hash` | Elestio / 318727594 | Managed-hosting proxy. |
| `http.headers.*` | as in `data` (content-length 1708, x-xss-protection 0, nosniff, origin-agent-cluster, CORP, vary ×2, server, CSP-Report-Only, connection, etag, x-permitted-cross-domain-policies, cache-control, date, XFO, referrer-policy, content-type, COOP) | Generally good modern header hygiene. |
| `ip` | 2680388590 | |
| `cpe` / `cpe23` / `cpe23_hash` | n8n:n8n; nodejs:node.js; nodejs:nodejs (versionless) / 1518895202 | No versions → no `vulns`. |
| `tcp.fp` | `t1_64_t45_9_MSTNW_df,id0,tos20` | Modern Linux (wscale 9). |
| `tcp.raw` | TOS 0x20, TTL 57, IP ID 0, DF, win 65160, MSS 1460, SACK, TS, NOP, WS 9 | KVM VPS Linux. |
| `tcp.mptcp.supported` | false | Multipath TCP not offered. |
| `_shodan.*` | ptr true; options {}; module https; id fb5d6377…; crawler 3ef1c9c3…; region eu | |
| `ssl.chain_sha256` | [99da9727… leaf, 13949634… YR1 intermediate, 072639d0… root/cross] | |
| `ssl.jarm` | 29d29d00029d29d00042d42d0000002059a3b916699461c5923779b77cf06b | Active TLS fingerprint of the server stack (Elestio's proxy); clusters all Elestio-fronted instances. |
| `ssl.tlsext` | supported_versions, key_share, server_name | |
| `ssl.versions` | -SSLv2, -SSLv3, -TLSv1, -TLSv1.1, TLSv1.2, TLSv1.3 | Only TLS 1.2/1.3 — good. |
| `ssl.kex_groups` | [] | not enumerated. |
| `ssl.dhparams` | null | no finite-field DHE (ECDHE only) — good. |
| `ssl.acceptable_cas` | [] | no client-cert auth. |
| `ssl.ja3s` | 574866101f64002c6421cc329e4d5458 | |
| `ssl.cert.issued` / `expires` | 2026-11-21 23:16:38 → 2027-02-19 23:16:37 | 90-day Let's Encrypt cert, issued 5 days before scan (auto-renewal working). |
| `ssl.cert.expired` | false | |
| `ssl.cert.fingerprint` | sha256 99da9727…, sha1 29c1dccc… | |
| `ssl.cert.serial` | 591177688309279209978650184946542024683826 | stored as big int here (vs float in record 1 — inconsistent typing). |
| `ssl.cert.subject.CN` | *.elestio.app | **Platform wildcard, not the customer's domain** — the tenant uses an `<app>.vm.elestio.app` hostname; Shodan hit the bare IP so got the default cert. |
| `ssl.cert.sig_alg` / `version` | sha256WithRSAEncryption / 2 (v3) | |
| `ssl.cert.extensions` | keyUsage (critical), extendedKeyUsage serverAuth, basicConstraints critical CA:FALSE, SKI, AKI, AIA `http://yr1.i.lencr.org/`, SAN `*.elestio.app, *.vm.elestio.app`, certificatePolicies 2.23.140.1.2.1 (DV), CRL `http://yr1.c.lencr.org/51.crl`, ct_precert_scts | Standard LE DV cert (new "YR1" intermediate, CRL-based — no OCSP, consistent with LE's 2025 OCSP shutdown → `ssl.ocsp` = {}). |
| `ssl.cert.issuer` | C=US, O=Let's Encrypt, CN=YR1 | |
| `ssl.cert.pubkey` | rsa 2048 | |
| `ssl.cipher` | TLSv1.3 TLS_AES_256_GCM_SHA384 256 | |
| `ssl.trust.revoked` / `browser` | false / null | |
| `ssl.handshake_states` | 10 OpenSSL client states ending "SSL negotiation finished successfully" | full TLS 1.3 handshake. |
| `ssl.alpn` | [] | no ALPN advertised/recorded. |
| `ssl.ocsp` | {} | no stapled OCSP (expected with LE now). |
| `link`, `hash`, `transport`, `ip_str`, `asn` | Ethernet or modem; 1939780657; tcp; 159.195.123.238; AS197540 | |

### Analyst inference
1. **What:** n8n 2.48.7 (workflow automation, Node.js) editor/login page, installed through Elestio's one-click managed service on a netcup VM. Evidence: title, favicon, sentry meta (base64), `server: Elestio`, `*.elestio.app` cert. Shodan lacks the version.
2. **Owner:** an Elestio customer — identity not in the record (attribution **low**). The real hostname would be `<something>.vm.elestio.app`; a cert-transparency or vhost lookup could reveal it (not done — passive only).
3. **Type:** n8n self-hosters are typically startups, agencies, SMB ops/automation teams, increasingly AI-agent builders. Using a managed PaaS on a budget VPS → small team, cost-conscious, technically literate.
4. **Posture:** Good: TLS 1.2/1.3 only, fresh cert, modern headers, current-ish n8n (2.x is past the critical 2025–26 n8n RCEs such as CVE-2025-68613 / CVE-2026-21858). Risky: the n8n editor is internet-exposed — n8n stores **credentials for every connected system** (CRM, DBs, email, cloud APIs), so it is a crown-jewel target; brute-force/credential stuffing, and any future n8n RCE immediately exposes all integrations. CSP report-only; "environment: development" label; PostHog telemetry on.
5. **Sales signals:** moderate. "Business is running automation/AI-agent tooling with stored API secrets on the open internet" is a strong conversation opener (secrets management, SSO/MFA, WAF). Detection: `product=="n8n"` or `http.favicon.hash==-1355481944` or `http.title` contains `n8n`; version from base64-decoding `n8n:config:sentry` in `http.html`; hosting from `http.server=="Elestio"` / `ssl.cert.subject.CN=="*.elestio.app"`. Same pattern for Flowise, Langflow, Dify, Open WebUI.
6. **Fit:** plausible SMB buyer **if** it can be attributed — attribution is the blocker. Not a honeypot (coherent hosting chain).

---

## Record 7 — 192.236.187.90:8085 — Python 3.12 `http.server` open directory on a HostPapa VPS (Dallas) exposing what looks like web-exploitation / webshell staging scripts — threat-actor or pentester infrastructure, not a buyer

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.0 200 OK`, `Server: SimpleHTTP/0.6 Python/3.12.3`, Date, `Content-type: text/html; charset=utf-8`, Content-Length 1910 | `python3 -m http.server` — an ad-hoc file server, usually launched by hand. Python 3.12.3 is the stock interpreter on **Ubuntu 24.04 LTS**. |
| `opts` | {} | |
| `port` | 8085/tcp | ad-hoc port. |
| `hostnames`/`domains` | [] | |
| `location.*` | Dallas, TX, US | |
| `org`/`isp`/`asn` | HostPapa / AS36352 | AS36352 is ColoCrossing space (HostPapa resells it) — budget VPS block frequently seen in abuse. |
| `os` | null | |
| `uptime` | 61287 | ≈42.6 days. |
| `http.status` | 200 | |
| `http.robots*`, `sitemap*`, `securitytxt*` | null | |
| `http.redirects` | [] | |
| `http.title` / `title_hash` | Directory listing for / / 857364624 | |
| `http.dom_hash`, `components_hash`, `headers_hash` | -1829594501, 1016289049, 2069739423 | |
| `http.host` | 192.236.187.90 | |
| `http.server` / `server_hash` | SimpleHTTP/0.6 Python/3.12.3 / -165162380 | |
| `http.headers.*` | date, content-length 1910, content-type, server | No security headers at all. |
| `http.html` / `html_hash` | full listing (37 entries) | `__pycache__/`, `ar.html`, `del_old.out/.py`, `delete_old.log`, `h1/h2/h3.html` (56,611 B each — identical captures of one page), `http_verify_ws.log`, `httpd.log`, `mg1–mg6.html`, `og1–og3.html` (~270 B each), `out.txt` (7 B), **`Photos.aspx`** (3,178 B), **`run_cmd.py`**, `urlvar.py`, `verify_http.py`, **`views_webconfig.txt`**, **`waf_bisect.py`**, `write_all.py`, `write_matrix*.log`, `write_mgmt.py/.out`, **`write_ws.py/.out`**, `ws1–ws3.html`. |
| `http.location` | / | |
| `http.components` | Python 3.12.3 (Programming languages); SimpleHTTP 0.6 (Web servers) | |
| `open_dir.extensions` | aspx, html, log, out, py, txt | |
| `open_dir.data.<file>.{timestamp,type,size}` | 36 entries, **every file mtime "Thu, 12 Nov 2026 11:58:08 GMT"**, `__pycache__/` type folder size 280 timestamp null | Identical mtimes → the whole set was unpacked/copied in one operation (tar/scp) 15 days before scan. **`http_verify_ws.log` and `httpd.log` are in the HTML but missing from `open_dir.data`** — Shodan's parsed structure is incomplete. |
| `open_dir.hash` | 1760698690 | hash of the listing — can detect the same toolkit dropped on other servers. |
| `tags` | ["open-dir"] | |
| `ip` | 3236739930 | |
| `cpe`/`cpe23`/`cpe23_hash` | python:python:3.12.3 / -1165284736 | |
| `tcp.fp` | `t1_64_t22_7_MSTNW_df,id0,tos28` | Linux (window 22×1448=31856, wscale 7). |
| `tcp.raw` | TOS 0x28, TTL 45 (19 hops), IP ID 0, DF, win 31856, MSS 1460, SACK, TS, NOP, WS 7 | |
| `_shodan.*` | ptr true; options {}; module https-simple-new; id a5a79922…; crawler cfbaa5b5…; region na | |
| `link`, `hash`, `transport` | Ethernet or modem; 1046271208; tcp | |
| `product` / `version` / `info` | SimpleHTTPServer / 0.6 / Python 3.12.3 | correct. |
| `vulns` | 20 CVEs, all `verified:false` | see below. |

**vulns summary:** 20 entries; CVSS 2.0 → 9.9 (1 critical ≥9, 5 high 7–8.9, 10 medium, 4 low); max EPSS 0.279 (CVE-2009-3720, expat 2.0.1 — ancient, irrelevant to 3.12.3); no `kev` or `ransomware_campaign` keys present on any entry. **Several are blatant CPE over-matches**: CVE-2020-29396 (Odoo sandbox, CVSS 9.9 — the "critical"!), CVE-2021-32052 (Django), CVE-2009-2940 (PyGreSQL), CVE-2009-3720 (expat 2.0.1). The genuine ones are CPython stdlib issues (HTMLParser DoS CVE-2026-15308 8.7, tarfile ReDoS CVE-2024-6232, http.cookies CVE-2024-7592, webbrowser CVE-2026-4519, base64/minidom/configparser/plistlib etc.) — mostly DoS/library-misuse, not remotely exploitable against `http.server`. Each entry carries `cvss`, `cvss_version` (2.0/3.0/4.0), `cvss_v2` (null for newer), `epss`, `ranking_epss` (percentile), `references`, `summary`, `verified`.

### Analyst inference
1. **What:** A hand-run Python file server exposing a working directory. File names read like an **exploitation workflow against an IIS/ASP.NET target**: `write_ws.py` (write web shell), `write_mgmt.py`, `write_matrix*` (test matrix of write attempts), `waf_bisect.py` (bisecting payloads to find what the WAF blocks), `views_webconfig.txt` (dumped `web.config` — machine keys/connection strings), `Photos.aspx` (likely the ASPX shell or a target page copy), `run_cmd.py`, `verify_http.py`, `urlvar.py`, `del_old.py`/`delete_old.log` (cleanup). `h*/mg*/og*/ws*` HTML = captured responses. Shodan's product (SimpleHTTPServer) is right but says nothing about this.
2. **Owner:** the VPS renter — either an attacker or a pentester/bug-bounty hunter. Attribution: **none** (and the *victim* org is not named in the record).
3. **Type:** individual operator on a cheap VPS.
4. **Posture:** catastrophic opsec for whoever runs it (artefacts — possibly a victim's web.config — world-readable).
5. **Sales signals:** not a prospect; but a **threat-intel signal**: the victim of this toolkit needs help. Detect toolkits with `tags contains "open-dir"` + `open_dir.data` filenames matching `(shell|ws|webshell|cmd|exploit|payload|waf|bypass|web\.?config|\.aspx|\.jsp|\.php)`. The `vulns` list here is **noise** — a naive "20 CVEs incl. 9.9" scorer would rank this as a hot lead, wrongly.
6. **Fit:** noise as a buyer (attacker/researcher infra). Flag and exclude; optionally route to threat-intel.

---

## Record 8 — 67.188.120.67:41794/udp — Crestron MC4-R (4-Series home control processor, HW v2, firmware 2.8000.00056 Apr-2024) exposing CIP discovery on Comcast residential cable (Vallejo, CA) — smart-home, not B2B

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `Crestron\nHostname: MC4-R-C442685D05FC\nModel: MC4-R (HW Ver 2)\nFirmware: 2.8000.00056\nBuild Date: Apr  3 2024` | Reply to a Crestron CIP discovery probe. Default hostname = model + **MAC C4:42:68:5D:05:FC** (C4:42:68 is a Crestron Electronics OUI) — the owner never renamed it. |
| `opts.raw` | 394-byte hex: `15 0000 0001 8400 0100 00` + "MC4-R-C442685D05FC" + zero padding + "MC4-R (HW Ver 2)  [v2.8000.00056 (Apr  3 2024), #9A52244E] @E-c442685d05fc" | Raw CIP discovery response (type 0x15). `#9A52244E` = build/device ID, `@E-…` = Ethernet MAC tag. |
| `port`/`transport` | 41794/udp | Crestron CIP discovery/control port. UDP 41794 is a **documented DDoS reflection/amplification vector** (small spoofed request → much larger reply), and has historically also allowed unauthenticated device commands on misconfigured units. |
| `hostnames`/`domains` | c-67-188-120-67.hsd1.ca.comcast.net / comcast.net | `hsd1` = Comcast residential high-speed data. |
| `location.*` | Vallejo, CA, US | |
| `org`/`isp`/`asn` | Comcast Cable Communications, LLC / AS33651 | ISP. |
| `os` | null | (4-Series runs Linux, not stated.) |
| `product`/`version` | MC4-R / 2.8000.00056 | accurate. MC4-R = Crestron's residential 4-Series control system ("R" = residential/Home). |
| `hash` | 181393343 | banner hash (unique per device because of MAC). |
| `tags` | ["iot"] | |
| `ip` | 1136425027 | |
| `udp.fp` | u1_64_- | UDP fingerprint: initial TTL 64 (Linux). |
| `udp.raw` | 450001a6bc6600002f112d07019226b4 | IPv4: len 422, ID 0xbc66, no DF, **TTL 47**, proto 17 (UDP), checksum 0x2d07; trailing 4 bytes `019226b4` are a truncated fragment (addresses stripped). 394-byte payload + 8 UDP + 20 IP = 422 ✓. |
| `_shodan.*` | ptr true; options {}; module crestron; id bc0507e9…; crawler 36f536cc…; region na | |
| `ip_str`, `asn` | 67.188.120.67, AS33651 | |

No `tcp`, `link`, `location.area_code` (null), `cpe`, `vulns`. No `link` key at all for UDP (MSS-based). No CVEs attached although Crestron firmware has had several (none listed because no CPE).

### Analyst inference
1. **What:** Crestron MC4-R home-automation controller (lighting/AV/shades/HVAC), firmware April 2024. Evidence: `data`, `opts.raw`, module crestron, MAC OUI.
2. **Owner:** Comcast residential subscriber in Vallejo — almost certainly a high-end smart home installed by a Crestron dealer/integrator. Attribution: **low** (individual).
3. **Type:** affluent homeowner (Crestron residential systems cost tens of thousands of dollars). Possibly a home office.
4. **Posture:** CIP exposed to the internet = reflection-DDoS participant and remote-control attack surface; default hostname shows "installed and forgotten"; firmware 2.5 years old.
5. **Sales signals:** weak for the target customer (B2B). Real opportunity is the **integrator channel** (AV/Crestron dealers manage hundreds of these). Detect: `_shodan.module=="crestron"` or `port==41794`; residential via `hostnames` regex; default hostname regex `^[A-Z0-9-]+-[0-9A-F]{12}$` in `data` = never customised.
6. **Fit:** noise for direct B2B (home user) — unless the `hostnames` were a business. Not a honeypot (consistent MAC OUI / build data).

---

## Record 9 — 146.112.40.183:80 — Cisco Umbrella / Cisco Secure Access secure-web-gateway proxy node, Tokyo (NRT) — vendor infra, noise

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.1 401 Unauthorized`, `Server: Cisco Umbrella`, Date, `Content-Type: text/html`, `Content-Length: 1108`, keep-alive, `ETag: "6b025148-454"` | ETag format `"<hex mtime>-<hex size>"` is **nginx** (0x454 = 1108 bytes; 0x6b025148 = a static error page mtime). |
| `opts` | {} | |
| `port` | 80/tcp | |
| `hostnames`/`domains` | [] | |
| `location.*` | Tokyo, 13, JP | |
| `org`/`isp`/`asn` | Cisco OpenDNS, LLC / AS36692 | Umbrella's own network (146.112.0.0/16). |
| `os` | null | |
| `uptime` | 47155 | ≈32.7 days. |
| `http.status` | 401 | auth required — proxy requires the user's identity. |
| `http.robots*`, `sitemap*`, `securitytxt*` | null | |
| `http.redirects` | [] | |
| `http.title` / `title_hash` | Error 401 / -1895779718 | |
| `http.dom_hash` / `headers_hash` / `components_hash` | -574549518 / -633698749 / 0 | components_hash 0 = no components. |
| `http.host` | 146.112.40.183 | |
| `http.html` / `html_hash` | 1,108-byte Umbrella block page / 130003441 | CSS from `shared.opendns.com/css/intelligent-proxy/`, link to umbrella.com (`id="cisco-secure-access-logo"`), "401 Authorization Required", "contact your network administrator", "This page is served by **Cisco Secure Access**", "Server: **swg-nginx-proxy-https-5ce49ab34bcb.signginx.nrt**" → SWG (secure web gateway) nginx proxy, Kubernetes-style pod ID, NRT = Narita/Tokyo DC. |
| `http.location` | / | |
| `http.components` | {} | none detected. |
| `http.server` / `server_hash` | Cisco Umbrella / -1634771629 | |
| `http.headers.*` | content-length, server, connection, etag, date, content-type | no security headers (it's an error page). |
| `ip` | 2456823991 | |
| `tcp.fp` | `t1_64_t31_9_MSTNW_df,id0` | Linux; window 31×1408=43648. |
| `tcp.raw` | TTL 59, IP ID 0, DF, win 43648, **MSS 1420**, SACK, TS, NOP, WS 9 | MSS 1420 → tunnelled/encapsulated path (anycast/GRE/IPsec). |
| `_shodan.*` | ptr true; options {}; module http; id 643caba3…; crawler 240a12b6…; region eu | |
| `link` | generic tunnel or VPN | derived from MSS 1420 — it's the vendor's tunnel encapsulation, not a customer VPN. |
| `hash`, `transport`, `product`, `ip_str`, `asn` | 1912377098; tcp; Cisco Umbrella; 146.112.40.183; AS36692 | product correct. |

### Analyst inference
1. **What:** Cisco Umbrella / Secure Access SWG proxy in Tokyo (nginx-based "signginx"). Product field correct.
2. **Owner:** Cisco (high).
3. **Type:** security vendor cloud.
4. **Posture:** n/a — designed exposure.
5. **Sales signals:** none for this IP. (An organisation whose *traffic* egresses via Umbrella is already a Cisco SSE customer — competitive intel, but not derivable here.)
6. **Fit:** noise. Exclude via `asn==AS36692` / `org` contains OpenDNS / `http.server=="Cisco Umbrella"`.

---

## Record 10 — 17.156.106.28:80 — Apple iCloud blob-storage node (store-032-ci.blobstore.apple.com) behind Apple's internal "dlb" load balancer, Portland OR — hyperscaler infra, noise; Shodan's product label is wrong

### Keys
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.1 403 Forbidden`, `Server: dlb/1.0.2`, Date, `Content-Type: application/xml`, Content-Length 162, keep-alive, `X-Apple-Request-UUID: 7zZSwVlkSqem_m8Jus7ytw`, HSTS 1 yr includeSubDomains | `X-Apple-Request-UUID` = Apple. `dlb` = Apple's in-house load balancer. |
| `opts` | {} | |
| `port` | 80/tcp | |
| `hostnames`/`domains` | store-032-ci.blobstore.apple.com / apple.com | iCloud "blobstore" (object storage for iCloud Photos/Backup), shard 032, "ci" cluster. |
| `location.*` | Portland, OR, US | Apple's Prineville/Hillsboro region. |
| `org`/`isp`/`asn` | Apple Inc. / AS714 | Apple's own /8 (17.0.0.0/8). |
| `os` | Linux 2.6.x | TCP-fingerprint guess; window 4×8948 + wscale 9 is actually a modern kernel → "2.6.x" label is stale. |
| `http.status` | 403 | |
| `http.robots*`, `sitemap*`, `securitytxt*` | null | |
| `http.redirects` | [] | |
| `http.title` / `title_hash` | null / null | XML, no title. |
| `http.dom_hash` / `components_hash` / `headers_hash` | -1341126528 / -1458108667 / -2133394633 | |
| `http.host` | store-032-ci.blobstore.apple.com | Shodan used the hostname as Host header (see `_shodan.options.hostname`). |
| `http.html` / `html_hash` | `<Error><Code>403</Code><Message>Access Denied</Message><RequestId>7zZSwVlkSqem_m8Jus7ytw</RequestId></Error>` / 2032105372 | S3-style XML error. |
| `http.location` | / | |
| `http.components` | HSTS (Security) | |
| `http.server` / `server_hash` | dlb/1.0.2 / -1932529403 | |
| `http.headers.*` | content-length, HSTS, server, connection, date, x-apple-request-uuid, content-type | |
| `ip` | 295463452 | |
| `tcp.fp` | `t1_64_t4_9_MSTNW_df,id0` | |
| `tcp.raw` | TTL 51, IP ID 0, DF, win 35792, **MSS 8960**, SACK, TS, NOP, WS 9 | Jumbo frames → datacenter-internal MTU 9000. |
| `_shodan.ptr` / `options.hostname` | true / store-032-ci.blobstore.apple.com | vhost scan. |
| `_shodan.module` / `id` / `crawler` / `region` | http / 7d27c63d… / 61b5e845… / na | |
| `link` | jumbo Ethernet | |
| `hash` / `transport` | -33783311 / tcp | |
| `product` / `version` | **CloudHub Dedicated Load Balancers** / 1.0.2 | **Wrong**: Shodan's signature maps `Server: dlb/x` to MuleSoft CloudHub DLB. This is Apple, not MuleSoft. |

### Analyst inference
1. **What:** iCloud object-storage frontend behind Apple's DLB. Shodan product mislabel.
2. **Owner:** Apple (high; PTR + AS714 + X-Apple header).
3. **Type:** hyperscaler.
4. **Posture:** properly locked (403, HSTS).
5. **Sales signals:** none.
6. **Fit:** noise. Exclude `asn ∈ {AS714, AS8075, AS15169-unless-reassigned, AS16509, …}` with `org` = provider.

---

## Batch-level section

### (a) Recurring patterns
- **4 of 10 are hyperscaler/security-vendor infrastructure** (Microsoft EXO, Menlo on GCP, Cisco Umbrella, Apple iCloud) — zero sales value and should be filtered first, by ASN/org list.
- **3 of 10 are Dahua-family CCTV recorders** (Dahua DHI XVR, Dahua-ODM "NV4416E-AI", CP Plus NVR) on residential/SOHO ISP lines in Latin America/Caribbean/India, all on forwarded/non-standard ports (37777, 12154, 92). Same web-server DNA (`P3P: CP=CAO PSA OUR`, uppercase headers, `"<epoch>:<hex>"` ETag).
- **1 smart-home controller** (Crestron) on residential cable.
- **Only 1 record (n8n) is plausibly an SMB/startup business asset**, and it is unattributable without CT/vhost data.
- **1 record is attacker/pentester infrastructure** (open-dir webshell toolkit).
- `org` names the real operator only when the operator owns or has SWIP'd the IP space (Microsoft, Apple, Cisco, Menlo). For every candidate prospect, `org` is an ISP or VPS host.

### (b) Hidden signals a naive reader would miss
1. **ETag epoch = firmware build date** on Dahua/CP Plus (`"1657778330:d5b"` → 2022-07-14; `"1719814535:2566"` → 2024-07-01); also `Last-Modified`. A free firmware-age metric when no version is parsed.
2. **Clock skew** between `http.headers.date` and `timestamp` (−5 h Jamaica, +5:30 India) → device set to local time but labelled GMT = unmanaged appliance; also corroborates geolocation.
3. **Base64 config in HTML meta** (n8n `n8n:config:sentry`) leaks the exact version (2.48.7) Shodan didn't parse.
4. **Open-dir filenames** (`write_ws.py`, `waf_bisect.py`, `views_webconfig.txt`, `Photos.aspx`) reveal an attack toolkit — while the record's `vulns` (20 CVEs, one "9.9") would make a naive scorer rank it a top lead.
5. **Missing vulns ≠ safe**: Dahua/Crestron records have no `cpe` → no `vulns`, despite old firmware in KEV-listed CVE families. Conversely, present vulns can be pure CPE noise (Odoo/Django/PyGreSQL on a Python file server).
6. **Default hostnames embed MACs** (Crestron `MC4-R-C442685D05FC`; OUI → vendor) and Dahua serials are durable device IDs across dynamic IP changes.
7. **PTR keywords** (`jmres`, `dynamic-ip`, `hsd1`, `cable`) classify residential vs business lines better than `org`.
8. **TCP MSS/`link`** distinguishes DSL/PPPoE (1412), tunnels (1420) and datacenter jumbo (8960); TTL/option order shows Shodan's `os: Windows` on record 1 actually came from a load balancer.
9. **Chinese dev comments** in the Dahua HTML ("cp版本需求" = CP Plus build requirement) prove the OEM relationship between Dahua, CP Plus and Amcrest-style SKUs → one vulnerability family covers several "brands".
10. **Wildcard platform certs** (`*.elestio.app`) mean the tenant hostname is one CT-log lookup away; scanning by IP alone hides the customer.

### (c) Key usefulness
**(i) Company attribution**
- Most useful: `ssl.cert.subject.CN/O` + SAN extension (when not a platform wildcard), `hostnames` (PTR or SAN), `http.title`/`http.html` (brand/company strings), `org` *only* when it differs from `isp` (SWIP reassignment, e.g. Menlo).
- Useful as negative filters: `asn`, `org`, `isp` (hyperscaler/ISP/VPS lists), `hostnames` residential keywords.
- Least useful: `location.*` (city-level, sometimes wrong — Copenhagen for netcup), all `*_hash` fields, `_shodan.*`, `tcp.*`, `ip`, `cpe`.
- In this batch, **no record yields a nameable prospect company** — attribution is the bottleneck.

**(ii) Need-for-security**
- Most useful: `product` + `port` + `_shodan.module` (exposure class: CCTV/IoT/automation), firmware/web version (`version`, `dahua_dvr_web.web_version`, ETag/Last-Modified dates), `tags` (`open-dir`, `iot`), `http.status` (200 admin UI vs 401/403), `ssl.versions`/cert validity.
- Use with heavy caution: `vulns` (unverified, CPE over-matching; check `kev`/EPSS; none here had KEV); `cpe` (false positives like `prototypejs:prototype`).
- Least useful: `http.headers` security headers on appliances (present but cosmetic), `hash`, `uptime` (mildly useful for "never patched/rebooted").

### (d) Data-quality issues observed
- `ssl.cert.serial` stored as a **float** in record 1 (`2.0198966093667504e+37`, precision lost) vs big int in record 6.
- `ssl.tlsext` contains duplicates (record 1).
- `_shodan.ptr` missing in record 5 only — inconsistent schema.
- `open_dir.data` omits 2 files present in the HTML listing (record 7).
- **Product mislabels**: Apple `dlb` → "CloudHub Dedicated Load Balancers" (MuleSoft); CP Plus NVR → "DVR"; "TLS 1.0" from an alert record version (record 2); "Dahua NV4416E-AI" names the ODM, not the box brand.
- **CPE errors**: `prototypejs:prototype` from a webpack chunk name; generic `python` CPE pulls in Odoo/Django/PyGreSQL CVEs.
- `os` contradictions: "Windows" from banner vs TTL-255 LB SYN-ACK (record 1); "Linux 2.6.x" on a modern datacenter host (record 10).
- `hostnames` mixes PTR and certificate SAN names (record 1 has 13 Microsoft names that aren't PTRs).
- EHLO echo shows client `[224.115.30.52]` — a multicast address, so scanner IPs appear masked/synthetic in this dataset.
- GeoIP doubtful for netcup (Copenhagen).
- Device `Date` headers can't be trusted as UTC.
- Field presence varies by module (no `ssl` on record 2 because the nomachine module doesn't complete TLS; no `link` on UDP).
