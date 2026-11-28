# Batch 02: exhaustive read of 10 Shodan banners

Source: `exploration/pilot/batches/batch_02.jsonl` (10 records, scan window 2026-11-27 00:59–01:06 UTC).
Helper scripts: `exploration/pilot/scripts/b02_dump.py` (recursive key walk), `b02_vulns.py` (vuln stats), `b02_decode.py` (tcp.raw and favicon decode).
Decoded artefacts: `exploration/pilot/decoded/b02_r{1,7,10}_favicon.{ico,png,_big.png}`, `b02_r1.html`, `b02_r4_cert{0,1}.pem`.
Method was passive only. Nothing was contacted. All banner and HTML text is treated as untrusted data.

---

## 0. Glossary of keys that recur in every record

To keep the per-record tables readable, this section explains the generic keys once. Each record then lists its own value for every key and anything specific to it.

| Key | Meaning / how to use |
|---|---|
| `ip` / `ip_str` | The IPv4 address as an integer and as dotted text. They are the same value. |
| `port`, `transport` | The service port and L4 protocol (all `tcp` here). |
| `timestamp` | When Shodan collected the banner (UTC, no tz suffix). Use it to measure cert age, firmware age, and clock skew. |
| `hash` | Signed 32-bit MurmurHash3 of the `data` banner. Use it to cluster identical banners (same firmware or config) across IPs. |
| `cpe23_hash` | A hash of the cpe23 list. It clusters records that share a software stack. |
| `data` | The raw banner text the module received (HTTP response headers, FTP dialogue, VNC handshake, etc.). |
| `opts` | Module options and extra data. `{}` means nothing extra. `opts.raw` is a hex dump of the raw bytes when the banner was binary or was parsed by a protocol-specific module. |
| `hostnames` / `domains` | Reverse-DNS (PTR) names and their registrable domains. `[]` means there was no PTR record or it was not resolvable. These are usually ISP-generated, not the customer's names. |
| `location.*` | GeoIP: `city`, `region_code`, `country_code`/`country_name`, `latitude`/`longitude`. `area_code` is US telephone area code and is always null here (a legacy field that is effectively unpopulated). GeoIP for cloud/CDN ranges gives the DC or registration location, not the business. |
| `org` / `isp` / `asn` | The WHOIS org of the netblock, the ISP name, and the origin AS. If `org` equals the ISP or a cloud provider, it says nothing about the actual customer. |
| `os` | Shodan's OS guess. Null means unknown. It is often derived from the TCP fingerprint or the banner. |
| `product` / `version` / `info` / `cpe` / `cpe23` | Shodan's product identification and its CPE 2.2/2.3 strings. Vulns are matched against these strings. A missing CPE means no vulns are computed. |
| `tags` | Shodan classification labels (e.g. `eol-product`, `open-dir`). They are absent when there are none. |
| `link` | A p0f-style link-type guess from the MSS (1460 → "Ethernet or modem", 1400 → "generic tunnel or VPN"). It is absent when the SYN-ACK carried no MSS. |
| `uptime` | Undocumented in this export. Values range from 23k to 36k and appear only on some records, not correlated with the TCP timestamp option. Treat it as unreliable. It is possibly minutes (16–25 days) or seconds (6–10 h). |
| `tcp.fp` | Shodan's compact SYN-ACK fingerprint, laid out as `t1_<initial TTL>_<window>_<wscale>_<option order>_<flags>`. The window is either literal or `tN`/`mN`: N × (MSS − 12 for timestamps) or N × MSS. Option letters: M=MSS, S=SACK, T=timestamp, N=NOP, W=wscale, E=EOL. `df` = Don't-Fragment, `id0` = IP ID zero, `tosXX` = TOS byte. |
| `tcp.raw` | Hex of the SYN-ACK. Shodan stores 12 bytes of IP header (version, IHL, TOS, total length, ID, flags, TTL, proto, checksum) with the **src/dst IP, ports, seq and ack stripped**, followed by the TCP header from data-offset onward (data offset/flags, window, checksum, urgent, options). I decoded all ten below. |
| `_shodan.id` | A UUID for this banner record. |
| `_shodan.crawler` | The SHA1 ID of the scanning node. Two records here share crawler `a519a67d…` (recs 5 and 7) and two share `1fbfdc1b…` (recs 4 and 8). |
| `_shodan.region` | Crawler region (`eu`, `na`, or empty). |
| `_shodan.module` | The probe module that produced the banner (`http`, `ftp`, `auto`, `dahua-dvr`, `http-simple-new`…). `auto` means protocol auto-detect on a non-standard port. |
| `_shodan.ptr` | True means a PTR lookup was attempted. |
| `_shodan.options` | Scan options (`{}` = defaults). |
| `http.*_hash` | Signed 32-bit MurmurHash3 of the corresponding field: `html_hash` (body), `title_hash`, `headers_hash` (header-name set/ordering), `server_hash`, `components_hash`, `dom_hash` (DOM structure, robust to dynamic tokens), `robots_hash`, `sitemap_hash`, `securitytxt_hash`. Null means the field was empty. These are fleet-clustering keys: the same product/config gives the same hash. |
| `http.favicon.hash` | MurmurHash3 of the base64 favicon (Shodan's `http.favicon.hash:` search). It is the single best key for "same product / same company branding" across IPs. |
| `http.components` | Wappalyzer-style technology detection, with categories and versions. |
| `http.host` / `http.location` / `http.redirects` | The Host header used (the IP here, meaning no SNI or vhost), the path fetched, and the redirect chain (empty = none). |
| `http.securitytxt`, `http.sitemap`, `http.robots` | The fetched files. Null means not present / 404. |
| `vulns.<CVE>` | `cvss`, `cvss_version` (2/3/4), `cvss_v2`, `epss` (probability of exploitation in 30 days), `ranking_epss` (percentile), `summary`, `references`, `verified`, and optionally `kev` (CISA KEV listed) and `ransomware_campaign`. In this batch **every** vuln has `verified:false`: they are inferred from CPE/version strings, not tested. |

### TCP SYN-ACK decode (all records)

| Rec | TTL obs → initial | DF | IP ID | TOS | Win | Options (order) | OS hint |
|---|---|---|---|---|---|---|---|
| 1 | 57 → 64 (7 hops) | yes | 0 | 0x00 | 65160 (45×1448) | MSS1460,SACK,TS,NOP,WS7 | Modern Linux (≥4.x), matches AlmaLinux banner |
| 2 | 50 → 64 | yes | 0 | 0x00 | 28640 | MSS1400,SACK,TS,NOP,WS5 | Older Linux (3.x embedded). MSS 1400 suggests PPPoE/tunnel (ADSL) |
| 3 | 55 → 64 | yes | 0 | 0x20 | 65535 | MSS,NOP,WS6,NOP,NOP,TS,SACK,EOL | **macOS/BSD signature**. Consistent with Apple VNC |
| 4 | 36 → 64 | yes | 0 | 0x28 | 28960 (20×1448) | MSS,SACK,TS,NOP,WS7 | Linux. Very low TTL (28 hops) may indicate a load balancer or long path |
| 5 | 52 → 64 | yes | 0 | 0x00 | 64240 | MSS1424,NOP,NOP,SACK,NOP,WS7 (**no TS**) | Linux behind cloud LB/NAT (Tencent CLB strips TS). MSS 1424 means encapsulation |
| 6 | 81 → 128 | **no** | 1536 | 0x14 | 8192 | **none** | Not a real OpenSSH/Linux stack. See rec 6 |
| 7 | 107 → 128 | yes | 11774 | 0x00 | 65535 | MSS,NOP,WS8,SACK,TS | **Windows Server**. Domino on Windows |
| 8 | 49 → 64 | yes | 0 | 0x00 | 28960 | MSS,SACK,TS,NOP,WS6 | Embedded Linux 3.x/4.x (Dahua) |
| 9 | 57 → 64 | yes | 0 | 0x20 | 43440 (30×1448) | MSS,SACK,TS,NOP,WS9 | Modern Linux (WS9 is typical of large-RAM VPS) |
| 10 | 48 → 64 | yes | 0 | 0x28 | 14600 (10×1460) | MSS,NOP,NOP,SACK,NOP,WS7 (no TS) | Linux 3.x embedded (Dahua-OEM NVR). Shodan `os` = "Linux 3.x" |

---

## Record 1 — 205.159.150.64:80 — Nextcloud 31.0.4 file-sharing/collab server of MediaScalers.com (cloud.mediascalers.com), AlmaLinux + Apache + PHP 8.2.29

### Key-by-key

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.1 400 Bad Request … Server: Apache/2.4.62 (AlmaLinux) OpenSSL/3.2.2 mod_fcgid/2.3.9, X-Powered-By: PHP/8.2.29`, CSP with nonce, 4 Set-Cookies (1273 B) | Nextcloud returns 400 when it is reached via a Host header that is not in `trusted_domains` (here the bare IP). The full stack is disclosed. |
| `opts` | `{}` | No extra module data. |
| `port` | 80 | Plain HTTP. The app is also reachable via HTTPS on its hostname (see capabilities). |
| `hostnames`, `domains` | `[]`, `[]` | No PTR. The company is not visible through DNS fields. |
| `timestamp` | 2026-11-27T01:04:51 | Scan time. The response `Date` was 01:05:04, so the server clock is OK. |
| `location.*` | Boca Raton, FL, US (26.36, −80.08). `area_code` null | DC/registration location of the hosting netblock. |
| `org` / `isp` | Juno Networks / Juno Networks | Small hosting/colo network (AS62607). It is **not** the customer. |
| `asn` | AS62607 | Same. |
| `os` | null | Shodan did not set an OS, although the banner says AlmaLinux. |
| `hash` | 297790089 | Banner hash. Varies per request because of nonces and cookies, so it is useless for clustering here. |
| `cpe23_hash` | 404825106 | Hash of the Apache/OpenSSL/PHP CPE set. |
| `uptime` | 31936 | Undocumented. See the glossary. |
| `http.status` | 400 | Untrusted-domain error page. |
| `http.robots` / `robots_hash` | `User-agent: * Disallow: /` / −1022729730 | Nextcloud's default robots. |
| `http.redirects` | `[]` | None. |
| `http.title` / `title_hash` | "Nextcloud" (tab-padded) / −1181849058 | Product title. |
| `http.dom_hash`, `components_hash`, `headers_hash`, `server_hash`, `html_hash` | 1713955586, 1754304394, −419530817, −1295907672, 148490090 | Clustering keys. `dom_hash` would group all Nextcloud "untrusted domain" pages. |
| `http.host` | 205.159.150.64 | Fetched by IP, which triggered the trusted-domain error. |
| `http.favicon.hash` | 167837543 | Nextcloud default favicon. Searching for it would find Nextcloud instances. |
| `http.favicon.data` | 3262-byte ICO, 32×32 24-bit | **Decoded**: the blue (#0082C9) Nextcloud "three circles" logo, i.e. the stock favicon (no custom favicon served on the error path, even though theming has one). |
| `http.favicon.location` | `/core/img/favicon.ico` | Nextcloud core path. |
| `http.securitytxt`, `securitytxt_hash`, `sitemap`, `sitemap_hash` | null | No security.txt and no sitemap. There is no vulnerability-disclosure contact. |
| `http.server` | Apache/2.4.62 (AlmaLinux) OpenSSL/3.2.2 mod_fcgid/2.3.9 | RHEL-family (AlmaLinux 9.x) vendor build. Vendor backports make version-to-CVE matching unreliable. |
| `http.headers.*` | x-xss-protection `1; mode=block`. CSP strict with nonce, but `frame-src *`, `connect-src *`, `img-src *`. nosniff. `x-powered-by: PHP/8.2.29`. Chunked. Set-Cookie `oc_sessionPassphrase` (HttpOnly, SameSite=Lax, **no Secure flag**), `nc_sameSiteCookielax/strict`, `oci4y21e9mkd` (Nextcloud session cookie, named `oc` + instance id `i4y21e9mkd`). `connection: close`. `x-permitted-cross-domain-policies: none`. `date`. `x-frame-options: SAMEORIGIN`. `referrer-policy: no-referrer`. content-type html. `x-robots-tag: noindex, nofollow` | These are Nextcloud's standard hardening headers (good). The cookies lack `Secure` because the session is on HTTP. **The instance id `i4y21e9mkd` is a stable unique identifier for this Nextcloud install**, so it can link the same instance across IPs. |
| `http.html` | 25,850 B | **Decoded the base64 `initial-state-*` inputs**: `core-config` → `"version":"31.0.4.1"`, loglevel 2, session_lifetime 1440. `core-capabilities` → theming `"name":"MediaScalers.com","url":"https://www.mediascalers.com"`, colour #102E7E. OCM endpoint and password_policy API at `http://cloud.mediascalers.com`. Nextcloud Office/richdocuments 8.6.4 with **built-in Collabora Online *Development* Edition 24.04.13.3** (richdocumentscode proxy). app_api 5.0.2 with AI text-processing tasks. Public link shares: **password not enforced, expiry not enforced**. Federation in/out enabled. Password policy min 10 + HIBP check. `core-versionHash` 400a844e. The visible text reads "Access through untrusted domain … edit trusted_domains in config/config.php". |
| `http.location` | `/` | Path fetched. |
| `http.components` | AlmaLinux (OS), PHP 8.2.29, Apache 2.4.62, OpenSSL 3.2.2 | Wappalyzer did **not** detect Nextcloud itself. |
| `ip` | 3449787968 | Integer IP. |
| `cpe` / `cpe23` | apache http_server 2.4.62, openssl 3.2.2, php 8.2.29 | **Nextcloud has no CPE**, so no Nextcloud CVEs were computed. |
| `tcp.fp` / `tcp.raw` | `t1_64_t45_7_MSTNW_df,id0` | Modern Linux. See the table. |
| `_shodan.*` | ptr True, options {}, module http, id 56a4c34f…, crawler 240a12b6…, region eu | Standard HTTP probe. |
| `product` | Nextcloud | Correct, taken from the title. |
| `link` | Ethernet or modem | MSS 1460. |
| `transport` | tcp | |
| `vulns` | 100 CVEs (the cap): 12 critical, 49 high, 34 medium, 5 low. Max CVSS 9.8. CVSS versions v4 12 / v3 70 / v2 18. **Max EPSS 0.99999 on CVE-2026-109619 ("PHP2Shell" PHP global-state UAF → RCE), `kev:true`, `ransomware_campaign:"Unknown"`.** Other high-EPSS entries are OpenSSL CVE-2025-15467 (0.75), CVE-2024-6119 (0.67), and CVE-2019-0190 (0.60, a 2019 mod_ssl bug that cannot apply to 2.4.62, which is noise). All `verified:false`. | **Large noise component.** About 20 of the 100 are clearly wrong-product matches pulled in by the "apache"/"openssl" CPEs: mutt (CVE-2009-3765/6/1390), OpenLDAP, EMC RSA agent, mod_pagespeed, mod_rpaf, Ragnarok Online CP, Hyperguard WAF, mpm-itk, ModSecurity, mod_fcgid 2013. Many Apache 2026 CVEs ("through 2.4.67/2.4.68") likely do apply, because 2.4.62 is behind. The PHP2Shell KEV is version-plausible (8.2.29 < 8.2.31 fixed). |

### Analyst inference
1. **What it is:** a self-hosted Nextcloud 31.0.4 server used as a company file-sharing/collaboration hub with Nextcloud Office (built-in Collabora CODE), federation, and AI text-processing. The stack is AlmaLinux 9 + Apache 2.4.62 + PHP-FPM/fcgid 8.2.29. Shodan's `product` is right, but there is no version and no CPE for Nextcloud. The version only appears after decoding `initial-state-core-config`.
2. **Owner:** **MediaScalers.com** (hostname cloud.mediascalers.com, site www.mediascalers.com), taken from theming, OCM, and WOPI URLs. `org` (Juno Networks) is the hosting provider. Attribution confidence is **high** (several independent first-party strings).
3. **Business type/size:** a small or mid-size company (the name suggests a digital media/marketing or hosting-services firm) that self-hosts collaboration rather than using M365/Google. It uses a single server with the built-in CODE (the non-production Collabora edition), which is typical of SMBs without dedicated IT. It is likely an SMB of 10–100 staff (estimate).
4. **Posture:** *Good*: Nextcloud is current-ish (31.0.4), with HIBP password checks, strict CSP/nonce, and the security headers set. *Risky*: it serves on HTTP port 80 and the capabilities advertise `http://` endpoints (no overwriteprotocol, cookies without Secure). It discloses PHP and Apache versions. PHP 8.2.29 is exposed to the KEV-listed PHP2Shell RCE (EPSS ≈1.0). Public shares do not enforce passwords or expiry, so data-leak risk is high. It runs Collabora *Development* Edition in production. There is no security.txt. Apache 2.4.62 is behind 2.4.68.
5. **Sales signals (strong):** a KEV/EPSS≈1 RCE on an internet-facing file server that holds company documents, plus weak sharing policy. Rule ideas: `vulns.*.kev==true AND http.title contains "Nextcloud"`. Decode `http.html` `initial-state-core-capabilities` → `files_sharing.public.password.enforced==false`. `http.headers.set-cookie` without `Secure` on port 80. Attribution: parse `theming.url`/`theming.name`/`ocm.endPoint` from base64 initial-state.
6. **Fit:** **good B2B prospect** (a real, named SMB with sensitive data). Nothing suggests a honeypot.

---

## Record 2 — 182.113.195.212:21 — vsftpd-style "virtual FTP" server on a China Unicom Henan ADSL line (likely a home/SOHO router or NAS)

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `220 Welcome to virtual FTP service.` → `530 Login incorrect.` → `530 Please login with USER and PASS.` → `211-Features: EPRT EPSV MDTM PASV REST STREAM SIZE TVFS UTF8` | Shodan tried anonymous login and was rejected. The FEAT list, in exactly this order, is **vsftpd's** feature set. The custom 220 banner hides the version. |
| `opts` | `{}` | |
| `port` | 21 | FTP, cleartext. |
| `hostnames` / `domains` | `hn.kd.ny.adsl` / `adsl` | A China Unicom generic PTR. Decoding it gives hn = Henan, kd = 宽带 *kuandai* (broadband), ny = likely Nanyang, adsl = an access line. This is a residential/SOHO broadband subscriber. `adsl` as a "domain" is a parsing artefact. |
| `timestamp` | 2026-11-27T01:00:49 | |
| `location.*` | Zhengzhou, HA (Henan), CN. area_code null | The province-level geo is consistent with the PTR. The city may be the ISP hub rather than the subscriber. |
| `org` / `isp` / `asn` | China Unicom Henan province network / CHINA169-Backbone / AS4837 | A consumer/SMB access ISP. Not the customer. |
| `os` | null | |
| `ftp.anonymous` | False | Anonymous login is disabled (good). |
| `ftp.features.{UTF8,REST[STREAM],PASV,EPSV,TVFS,EPRT,MDTM,SIZE}.parameters` | `[]` except REST → `["STREAM"]` | Parsed FEAT. There is **no AUTH TLS**, so credentials travel in cleartext. |
| `ftp.features_hash` | −1926310108 | Clusters identical FTP feature sets (all vsftpd builds without TLS share it). |
| `uptime` | 35989 | Undocumented. |
| `hash` | −288171128 | Banner hash. Clusters the same custom-banner devices. "virtual FTP service" may be a vendor default on some router/NAS firmware. |
| `ip` | 3060909012 | |
| `tcp.fp` / `tcp.raw` | `t1_64_28640_5_MSTNW_df,id0` | Linux 3.x-era embedded stack. MSS 1400 is consistent with a PPPoE/tunnel path. |
| `_shodan.*` | ptr True, options {}, module ftp, id 9423db1c…, crawler 91597136…, region "" (empty = unknown or unlabelled crawler region) | |
| `link` | generic tunnel or VPN | From MSS 1400 (PPPoE/ADSL), not an actual VPN. |
| `transport` | tcp | |
| *absent* | product, version, cpe, vulns, tags | Shodan did not identify vsftpd, so it has **no CPE and no vulns**, which is a silent miss. |

### Analyst inference
1. **What it is:** a vsftpd server with a custom banner ("virtual FTP service" suggests virtual users are configured). It is most likely a router/NAS/IP-cam storage share or a hobby server on a broadband line. Shodan's product is missing, but the FEAT order is the fingerprint.
2. **Owner:** an unknown China Unicom Henan broadband subscriber. Attribution is **none/low**.
3. **Business type:** home user or micro-business (ADSL PTR, dynamic-looking address).
4. **Posture:** anonymous login is off (good). Cleartext FTP without TLS is exposed to the internet and open to brute force. The version is hidden.
5. **Sales signals:** weak. FTP without TLS is a hygiene issue, but there is no reachable company. Rule: `port==21 AND NOT ftp.features.AUTH` gives "cleartext FTP". `hostnames` matching `adsl|dyn|pool|dsl|subs` signals residential, so the record should be down-weighted.
6. **Fit:** **noise** for B2B (residential, CN). Not a honeypot.

---

## Record 3 — 212.98.191.35:5900 — macOS Screen Sharing / Apple Remote Desktop VNC exposed on a Belarusian business ISP line

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `RFB 003.889` + parsed "Security Types: 2: VNC Authentication" | RFB version 3.889 is **unique to Apple's Screen Sharing/ARD server**. |
| `opts` | `{}` | |
| `port` | 5900 | Standard VNC. |
| `hostnames` / `domains` | `[]` | No PTR. |
| `timestamp` | 2026-11-27T01:02:09 | |
| `location.*` | Minsk, HM, BY. area_code null | |
| `org` / `isp` / `asn` | Business network LTD / Business Network Ltd / AS12406 | A Belarusian business-oriented ISP. It is the ISP, not the customer. |
| `os` | Mac OS X | Correct. It is **corroborated independently by the TCP fingerprint** (65535 window, WS6, option order M,N,W,N,N,T,S,E). |
| `hash` | 2117757202 | Identical for all Macs with the same RFB/security offer. Not unique. |
| `tcp.fp` / `tcp.raw` | `t1_64_65535_6_MNWNNTSE_df,id0,tos20` | macOS/BSD stack. TOS 0x20 is DSCP CS1, set by the ISP path. |
| `link` | Ethernet or modem | |
| `vnc.protocol_version` | 3.889 | Apple. |
| `vnc.security_types.2` | VNC Authentication | **Only classic VNC auth** is offered (DES challenge, 8-char password max). It is brute-forceable and has no lockout by default. Type 30 (Apple DH/macOS account auth) is **not** offered, which means "VNC viewers may control screen with password" is enabled in Screen Sharing settings. |
| `transport` | tcp | |
| `ip` | 3563241251 | |
| `_shodan.*` | ptr True, options {}, **module http-simple-new**, id 188a65c1…, crawler 78039f81…, region eu | The module name does not match the content (the HTTP probe got an RFB greeting). The module is not a reliable protocol label. |
| `product` | Apple remote desktop vnc | Correct. |
| `cpe` / `cpe23` | `cpe:/o:apple:mac_os_x` (no version) | Versionless, so no vulns are computed. |
| *absent* | version, vulns, tags, uptime | |

### Analyst inference
1. **What it is:** a Mac with Screen Sharing enabled and legacy VNC password auth, directly exposed or port-forwarded.
2. **Owner:** unknown. There is no name in any field. Attribution is **none**.
3. **Business type:** a small office, creative studio, or individual on a business ISP line (a single Mac directly exposed). Likely a micro-SMB.
4. **Posture:** **poor**. Full remote desktop control is reachable from the internet and protected only by a VNC password of at most 8 characters. Exposed VNC is a classic initial-access vector (brute force, then ransomware or data theft). There is no VPN.
5. **Sales signals:** strong *exposure* signal but no reachable buyer. Rule: `vnc.protocol_version=="3.889"` or `product contains "Apple remote desktop"`, combined with `vnc.security_types` lacking types other than 2, gives "exposed Mac remote control with legacy auth". In general `port in (5900-5910) AND vnc.security_types has 1 (None)` is critical.
6. **Fit:** low. The record is not attributable, and Belarus means sanctions/export-control constraints for many vendors. It is useful only for aggregate stats or ISP-level outreach.

---

## Record 4 — 159.20.30.51:2443 — nginx 1.22.1 reverse proxy (502, backend down) for TAIN Malta Ltd (*.tain.com, an iGaming platform vendor)

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.1 502 Bad Gateway`, `Server: nginx/1.22.1`, `Strict-Transport-Security: max-age=63072000`, `X-Clacks-Overhead: GNU Terry Pratchett`, `X-OBEY: ALL GLORY TO THE HYPNOTOAD` | A reverse proxy whose upstream was down or not routed for an IP-only Host. The joke headers (Pratchett tribute, Futurama) are a **hand-crafted config by an in-house engineering team**, and the same headers on other IPs would fingerprint the same org's infrastructure. |
| `opts` | `{}` | |
| `port` | 2443 | An alternate HTTPS port, probably an internal or partner-facing service. |
| `hostnames` / `domains` | `[]` | |
| `timestamp` | 2026-11-27T01:05:44 | |
| `location.*` | San Pawl il-Baħar, region 51, MT. area_code null | Malta, consistent with the cert subject. |
| `org` / `isp` / `asn` | Epic Communications Limited / same / AS33874 | A Maltese telco/DC provider. Not the customer. |
| `os` | null | |
| `cpe23_hash` | 1346937322 | |
| `uptime` | 28933 | |
| `http.status` / `title` / `title_hash` | 502 / "502 Bad Gateway" / 1433208809 | A generic nginx error page. |
| `http.robots`, `robots_hash`, `sitemap`, `sitemap_hash`, `securitytxt`, `securitytxt_hash` | all null | Not served (the backend is down). |
| `http.redirects` | `[]` | |
| `http.dom_hash`, `components_hash`, `headers_hash`, `html_hash`, `server_hash` | 1239617585, −519852216, 1389054812, −1615940694, 1727046647 | `headers_hash` is the interesting one: it includes the custom X-OBEY/X-Clacks header names, so it would cluster this org's proxies. |
| `http.host` | 159.20.30.51 | IP only. No SNI vhost was matched, hence the 502. |
| `http.server` | nginx/1.22.1 | 1.22.1 is the **Debian 12 (bookworm) packaged version**. Debian backports fixes, so "EOL" is overstated. |
| `http.headers.*` | content-length 559, HSTS 2y, server, keep-alive, x-obey, date, x-clacks-overhead, content-type | HSTS is good. There is no CSP or XFO because this is an error page. |
| `http.html` | nginx 502 page + MSIE padding comments | Stock. |
| `http.location` | `/` | |
| `http.components` | HSTS (Security), Nginx 1.22.1 (web server, reverse proxy), X-Clacks-Overhead (misc) | |
| `version` | 1.22.1 | |
| `tags` | `["eol-product"]` | Shodan flags nginx 1.22 as end of life upstream. This is partly a false alarm on Debian. |
| `ip` | 2668895795 | |
| `cpe` / `cpe23` | `f5:nginx:1.22.1` | |
| `tcp.fp` / `tcp.raw` | `t1_64_t20_7_MSTNW_df,id0,tos28` | Linux. Observed TTL 36 (28 hops from the crawler). |
| `_shodan.*` | ptr True, options {}, module auto, id 144719b8…, crawler 1fbfdc1b…, region na | Auto-detected TLS + HTTP on a non-standard port. |
| `product` | nginx | Correct but generic. Shodan misses the owner. |
| `ssl.chain_sha256` | [58524b12… (leaf), c06e307f… (GeoTrust TLS RSA CA G1)] | Use it to find every IP that serves the same leaf. This is a strong org-wide pivot. |
| `ssl.jarm` | `21d10d00021d21d21c21d10d21d21db061409456cee13201f4ca6ca3413288` | TLS server-stack fingerprint (nginx/OpenSSL family). Clusters identical TLS configs. |
| `ssl.ja3s` | d53e4608f956df65bb2b8a8c4d3b025d | Server-hello fingerprint for Shodan's client hello. |
| `ssl.tlsext` | server_name, renegotiation_info, ec_point_formats, session_ticket, status_request | OCSP stapling (status_request) is enabled, which is good. |
| `ssl.versions` / `ssl.acceptable_cas` / `ssl.alpn` | `[]` / `[]` / `[]` | Versions were not enumerated in this banner (empty means **not tested**, not "none"). No client-cert CA list, so mTLS is not required. **ALPN is empty, so no h2 was advertised.** |
| `ssl.chain[0..1]` | PEM leaf + intermediate | **Decoded with openssl**: leaf `C=MT, L=SLIEMA, O=TAIN MALTA LIMITED, CN=*.tain.com`, SAN `*.tain.com`, RSA 2048, sha256WithRSA. Intermediate GeoTrust TLS RSA CA G1, issued by DigiCert Global Root G2, valid 2017-11-02 → 2027-11-02. |
| `ssl.cert.issued` / `expires` / `expired` | 2026-10-28 / 2027-05-14 / False | Issued 30 days before the scan, with about 168 days left. The ~199-day lifetime matches the 2026 CA/B Forum maximum validity, so the cert management is current. |
| `ssl.cert.fingerprint.sha256/sha1` | 58524b12… / e9ba29df… | Pivot keys. |
| `ssl.cert.serial` | 12147692557323120070635669023784583187 (0x09238F7B…) | Matches the OCSP serial. |
| `ssl.cert.subject.{C,L,O,CN}` | MT, SLIEMA, TAIN MALTA LIMITED, *.tain.com | An **OV certificate** with a legal entity name. This is the best attribution data in the batch. |
| `ssl.cert.issuer.{C,OU,O,CN}` | US, www.digicert.com, DigiCert Inc, GeoTrust TLS RSA CA G1 | A paid commercial OV CA, i.e. a budget for PKI. |
| `ssl.cert.sig_alg` / `version` | sha256WithRSAEncryption / 2 (= X.509 v3) | |
| `ssl.cert.pubkey.type/bits` | rsa / 2048 | Adequate. |
| `ssl.cert.extensions[0..9]` | AKI, SKI, SAN `*.tain.com`, certificatePolicies (2.23.140.1.2.2 = **OV** policy OID, DigiCert CPS), keyUsage critical (digitalSignature + keyEncipherment), EKU serverAuth, CRL DP geotrust, AIA (OCSP status.geotrust.com, caIssuers), basicConstraints critical CA:false, CT precert SCTs | A standard, well-formed public cert with CT logging. |
| `ssl.cipher` | TLSv1.2, ECDHE-RSA-AES256-GCM-SHA384, 256 bits | Strong. Shodan's client may not have offered TLS 1.3, so it does not mean 1.3 is absent. |
| `ssl.trust.revoked` / `browser` | False / null | Not revoked. Browser-trust evaluation was not populated. |
| `ssl.handshake_states` | 13-step full handshake incl. session ticket | Normal TLS 1.2 handshake. |
| `ssl.ocsp.*` | v1, successful, responder 944FD45D…, cert_status **good**, produced 2026-11-26, this_update 2026-11-26, next_update 2026-12-03, sha1 cert-ID | A fresh stapled OCSP response. Healthy PKI operations. |
| `link` | Ethernet or modem | |
| `hash` | 2080304224 | |
| `transport` | tcp | |
| `vulns` | 2: **CVE-2023-44487 HTTP/2 Rapid Reset (7.5, EPSS ≈1.0, `kev:true`, ransomware "Unknown")** and CVE-2025-23419 (5.3, TLS session-resumption cross-vhost bypass, EPSS 0.027). Both `verified:false`. | Rapid Reset only matters if HTTP/2 is enabled. **ALPN shows no h2 on this port**, so the KEV is very likely a false positive here. CVE-2025-23419 needs multiple server blocks sharing certs or tickets, which is plausible with a wildcard cert. |

### Analyst inference
1. **What it is:** an nginx (Debian 12) TLS reverse proxy on port 2443 fronting an internal or partner service. The backend was down or no vhost matched an IP-only request. `product=nginx` is correct but tells you nothing about the owner. The value is in `ssl.cert.subject`.
2. **Owner:** **TAIN Malta Limited (tain.com)**, a B2B iGaming platform/software provider (gaming, sportsbook, and lottery software). The OV cert O= field, the Sliema address, and the Malta GeoIP agree. Attribution confidence is **high**.
3. **Business type/size:** a mid-size regulated tech company (MGA-regulated iGaming B2B). It has an in-house DevOps team (custom headers, current OV cert, OCSP stapling, HSTS). Likely 100–500 staff (estimate).
4. **Posture:** *Good*: strong TLS, current OV cert, HSTS 2y, OCSP stapling. *Weak*: the version is disclosed, the product is upstream-EOL (the Debian package may be patched), a non-standard admin/partner port is exposed, the 502 means an orphaned or misrouted service, and the joke headers fingerprint their whole fleet. The two "vulns" are low real risk.
5. **Sales signals:** moderate. A regulated industry (gaming licences require security audits, PCI and AML) with visible exposure of non-standard ports plus a broken/orphaned endpoint is a good "attack-surface management / external pentest" pitch, not an emergency. Rules: `ssl.cert.subject.O` present gives the org name. `ssl.cert.extensions` policy OID 2.23.140.1.2.2 marks OV, meaning a real registered company. `http.status in (502,503,504)` on a TLS port flags an orphaned service. `tags contains eol-product`, but cross-check the distro version. Treat a KEV CVE-2023-44487 match as invalid when `ssl.alpn` lacks `h2`.
6. **Fit:** **good B2B prospect** (named mid-market company in a high-risk, regulated vertical). Not a honeypot.

---

## Record 5 — 43.159.159.217:80 — Ancient Jetty 8.1.17 (2015) JSON API ("welcome to grc") on Tencent Cloud US-West; owner unknown, likely a Chinese company's overseas app backend

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.1 200 OK`, chunked, keep-alive, `Server: Jetty(8.1.17.v20150415)` | Jetty 8.1.17 was released April 2015. Jetty 8 has been EOL since 2014–15. |
| `opts` | `{}` | |
| `port` | 80 | Plain HTTP. |
| `hostnames` / `domains` | `[]` | |
| `timestamp` | 2026-11-27T01:00:11 | |
| `location.*` | Santa Clara, CA, US. area_code null | Tencent Cloud Silicon Valley region. |
| `org` / `isp` / `asn` | "Tencent Building, Kejizhongyi Avenue" / same / AS132203 | Tencent Cloud. The WHOIS org is the street address of Tencent HQ (a data-quality quirk). It is not the customer. |
| `os` | null | |
| `product` / `version` | Jetty / 8.1.17.v20150415 | Correct. |
| `http.status` | 200 | |
| `http.robots*`, `title*`, `sitemap*`, `securitytxt*` | null | An API endpoint, not a website. |
| `http.redirects` | `[]` | |
| `http.dom_hash`, `components_hash`, `headers_hash`, `html_hash`, `server_hash` | −2006505642, 543832845, −610952728, 445724072, −556669857 | `html_hash` of the exact JSON string would find every sibling node of the same app fleet. |
| `http.host` | 43.159.159.217 | |
| `http.server` | Jetty(8.1.17.v20150415) | |
| `http.headers.*` | date, transfer-encoding, connection, server | **No security headers at all.** |
| `http.html` | `{"ret":0,"msg":"success","data":"welcome to grc"}` | The `ret/msg/data` envelope is a very common Chinese backend convention. "grc" is the service's internal name. It could be "governance, risk and compliance", a game "GRC" service, or an internal acronym. It is ambiguous. |
| `http.location` | `/` | |
| `http.components` | Java, Jetty 8.1.17 | |
| `ip` | 731881433 | |
| `cpe` / `cpe23` | eclipse:jetty:8.1.17, oracle:jre (versionless) | |
| `tcp.fp` / `tcp.raw` | `t1_64_64240_7_MNNSNW_df,id0` | Linux. MSS 1424 and no TCP timestamps are typical of a Tencent CLB/NAT gateway in front. |
| `_shodan.*` | ptr True, options {}, module http, id 01ef8d85…, crawler a519a67d…, region eu | |
| `cpe23_hash`, `hash` | −1916263615, 666859102 | |
| `transport` | tcp | |
| *absent* | link (the MSS 1424 had no p0f mapping), tags (Shodan did **not** tag Jetty 8 as eol-product, which is inconsistent with rec 4) | |
| `vulns` | 15: 2 critical (CVE-2017-7657/7658 request smuggling, 9.8), 6 high, 3 medium, 4 low. All CVSS v3. **Max EPSS 0.99999 on CVE-2023-44487 (HTTP/2 Rapid Reset, KEV, ransomware "Unknown")**. Then CVE-2021-28169 (0.78, ConcatServlet info disclosure) and CVE-2021-28165 (0.54, TLS CPU DoS). All `verified:false`. | **Jetty 8 has no HTTP/2 support** (added in 9.3) and this is plain port 80, so the KEV match is a false positive. The same goes for CVE-2022-2048 (HTTP/2) and 28165 (TLS). The smuggling and timing CVEs are plausible. The real issue is a 10-year-old unpatched Java stack. |

### Analyst inference
1. **What it is:** a Java application backend (API health or root endpoint) on Jetty 8.1.17, which is 11 years old, deployed on a Tencent Cloud VM, probably behind CLB. It is likely an app or game server for overseas users, run by a Chinese firm (Tencent Cloud overseas plus the ret/msg JSON convention).
2. **Owner:** unknown. There are no certs, hostnames, or names. Attribution is **low**. The only lead is the "grc" string, which can be clustered by `html_hash`.
3. **Business type:** a software/online-services company (possibly gaming or a mobile app). The size cannot be told.
4. **Posture:** poor. The software is unmaintained (Jetty 8 EOL), served over plain HTTP, has no security headers, and discloses its version. That suggests the whole app stack (Java libs, Struts/Spring-era deps) may be similarly stale.
5. **Sales signals:** medium "neglected legacy" signal but no buyer identity. Rules: `http.server ~ Jetty\(([0-8])\.` combined with the timestamp gives a release age over 5 years. `http.headers` lacking all security headers. Discard HTTP/2 CVEs when `ssl` is absent or `ssl.alpn` lacks h2.
6. **Fit:** low to medium. It is a plausible business, but it is unattributable from this record alone. Pivot via `http.html_hash` and Tencent hostnames before it can be used.

---

## Record 6 — 47.117.135.192:502 — "SSH-2.0-OpenSSH_7.4" (CentOS 7-era) on the Modbus port of an Alibaba Cloud Shanghai IP; the TCP stack does not match, so it is suspected to be a middlebox/honeypot/port-spoof

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `SSH-2.0-OpenSSH_7.4` | Only the identification string. **There is no `ssh.*` block** (no host key, kex, ciphers, or HASSH), so the key exchange never completed or was not attempted. |
| `opts.raw` | `5353482d322e302d4f70656e5353485f372e34` | Hex of "SSH-2.0-OpenSSH_7.4" with no CRLF and nothing more. |
| `port` | 502 | **Modbus/TCP (ICS)**. SSH here is either deliberate obscurity, a port-forward, or deception. |
| `hostnames` / `domains` | `[]` | |
| `timestamp` | 2026-11-27T00:59:14 | |
| `location.*` | Shanghai, SH, CN. area_code null | Alibaba Cloud cn-shanghai. |
| `org` / `isp` / `asn` | Aliyun Computing Co., LTD / Hangzhou Alibaba Advertising Co., Ltd. / AS37963 | Alibaba Cloud. Not the customer. |
| `os` | null | |
| `hash` | 819727972 | Identical for every bare "SSH-2.0-OpenSSH_7.4" banner. |
| `tcp.fp` | `t1_128_8192_-_-_tos14` | Initial TTL 128, window 8192, **no TCP options at all**, no DF, non-zero IP ID (1536), TOS 0x14. |
| `tcp.raw` | `451400280600000051060eaa 5012 2000 1595 0000` | A 40-byte SYN-ACK with no options. Real Linux sshd (TTL 64, MSS/SACK/TS/WS) never looks like this. This is the signature of a **SYN-proxy/anti-DDoS scrubber, a port-spoofing tarpit (e.g. portspoof-style tools answering on all ports), or a stateless honeypot**. |
| `transport` | tcp | |
| `ip` | 796231616 | |
| `_shodan.*` | ptr True, options {}, module auto, id 69306293…, crawler cdd92e2d…, region eu | |
| `product` / `version` / `info` | OpenSSH / 7.4 / protocol 2.0 | Taken from the banner only. |
| `cpe` / `cpe23` | openbsd:openssh:7.4 | |
| *absent* | link (no MSS), uptime, tags, ssh.* | |
| `vulns` | 45: 2 critical, 6 high, 24 medium, 13 low (CVSS v3 43 / v2 2). Max EPSS 0.987 (CVE-2018-15473 user enum), then CVE-2023-48795 Terrapin (0.94). **KEV: CVE-2026-123158 (8.1, EPSS 0.88, ransomware "Unknown")**, "sshd before 10.6p2 on Linux **when musl libc is used without PAM**". CVE-2023-38408 (ssh-agent PKCS#11, client-side). All `verified:false`. | CentOS 7's OpenSSH 7.4 is glibc+PAM, so **the KEV entry almost certainly does not apply**. Many entries are client-side (scp/ssh/ssh-agent) and are irrelevant to an exposed server. RHEL backports also invalidate version matching. The real issue is that CentOS 7 has been EOL since June 2024. |

### Analyst inference
1. **What it is:** ambiguous. Either (a) a CentOS 7 VM whose admin moved SSH to port 502, behind Alibaba's anti-DDoS SYN proxy (which explains the option-less SYN-ACK), or (b) a deception or port-spoof host that emits fake banners on many ports. The lack of any `ssh.*` kex data and the ICS port make (b) quite possible. Shodan's product (OpenSSH 7.4) should be considered **unverified**.
2. **Owner:** unknown Alibaba Cloud tenant. Attribution is **none**.
3. **Business type:** cannot be determined.
4. **Posture:** if real, it is an EOL OS (CentOS 7) with SSH on the internet, possibly password auth. If fake, there is no posture to judge.
5. **Sales signals:** do not trust them. A naive scorer would rate this record highly (45 vulns, KEV, EPSS 0.99), and that would be wrong. Rules to *suppress*: `tcp.fp` with no options (`_-_-_`) on a cloud ASN combined with a protocol/port mismatch (`port==502` but `product==OpenSSH`), plus `data` with no `ssh.kex`, should give a low-confidence flag. Validate the KEV `summary` preconditions (musl, Windows-only, HTTP/2) against observed facts.
6. **Fit:** **noise / possible honeypot**. Exclude it from lead scoring.

---

## Record 7 — 47.111.15.121:80 — IBM/HCL Domino web server on Windows (Alibaba Cloud Hangzhou), exposing the domcfg.nsf "Web Server Configuration" database at its root; Chinese enterprise with an "运营" (operations) favicon

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.1 200 OK`, `Server: Lotus-Domino`, Last-Modified 2026-11-07, `Cache-control: private`, `ETag: W/"MTAtODA4NS00ODI1OEU5QTAwMDgxQjY0LTAtMA=="` | **ETag decoded (base64)** → `10-8085-48258E9A00081B64-0-0`. That is a Domino note identifier: NoteID 0x8085 (hex) plus a Notes TIMEDATE `48258E9A:00081B64`. The TIMEDATE decodes to Julian day 2461338 ≈ **2026-10-24 01:28 UTC**, and the high byte 0x48 encodes **east of GMT, +8 h (China time)**. The server's notes are timezone-stamped UTC+8, which confirms a China-based Domino domain. |
| `opts` | `{}` | |
| `port` | 80 | Cleartext HTTP. Domino logins here would be in cleartext. |
| `hostnames` / `domains` | `[]` | |
| `timestamp` | 2026-11-27T00:59:48 | |
| `location.*` | Hangzhou, ZJ, CN. area_code null | Alibaba Cloud cn-hangzhou. |
| `org` / `isp` / `asn` | Aliyun Computing Co., LTD / Hangzhou Alibaba Advertising / AS37963 | Cloud. Not the customer. |
| `os` | null | The TCP fingerprint says **Windows** (TTL 128, 65535, WS8). Shodan left it blank. |
| `uptime` | 26504 | |
| `http.status` | 200 | |
| `http.robots*`, `title`, `title_hash`, `sitemap*`, `securitytxt*` | null | No title (it is a frameset). |
| `http.redirects` | `[]` | |
| `http.dom_hash`, `components_hash`, `headers_hash`, `html_hash`, `server_hash` | −1991001805, 1312791406, −1564963123, −329296920, −1589961445 | `html_hash` for the stock domcfg frameset would find every Domino exposing this. |
| `http.host` | 47.111.15.121 | |
| `http.favicon.hash` | −1036377894 | A **custom** favicon, so it can serve as a company-specific pivot. |
| `http.favicon.data` | 4286-byte ICO, 32×32 32-bit | **Decoded and viewed**: an orange (#EE7228) square with the white Chinese characters **"运营"** ("operations"), cropped as if taken from a wider "XX运营…" logo. It is a home-made icon for an internal operations platform, not a vendor logo. |
| `http.favicon.location` | `/favicon.ico` | |
| `http.server` | Lotus-Domino | No version. The Domino family string is used through 9.x–12.x. |
| `http.headers.*` | content-length 840, server, last-modified, etag, cache-control private, date, content-type text/html US-ASCII | **No security headers** (no HSTS, XFO, CSP, or nosniff). |
| `http.html` | An HTML 4.01 frameset titled `"Web Server Configuration"` with frames `/domcfg.nsf/Top`, `/domcfg.nsf/Outline`, `/domcfg.nsf/Bottom`, and `NotesView → /domcfg.nsf/LoginMappings?OpenView` | The **Domino Web Server Configuration database (domcfg.nsf) is browsable anonymously from the site root**, showing the Login Form Mappings view. That is an ACL misconfiguration. Default/Anonymous should have No Access, and the server home URL should not point here. It reveals config design and invites further enumeration (names.nsf, webadmin.nsf, log.nsf are the classic follow-on targets). |
| `http.location` | `/` | |
| `http.components` | Java, HCL Domino (web servers) | |
| `ip` | 795807609 | |
| `cpe` / `cpe23` | ibm:lotus_domino (versionless), oracle:jre (versionless) | Versionless, so **no vulns are computed even though Domino has many historical RCEs**. A silent miss. |
| `tcp.fp` / `tcp.raw` | `t1_128_65535_8_MNWST_df`, IP ID 11774 | Windows Server 2012+ stack. |
| `_shodan.*` | ptr True, options {}, module http, id 0f430a8d…, crawler a519a67d…, region eu | |
| `cpe23_hash`, `hash` | 203849501, 504528163 | |
| `link` | Ethernet or modem | |
| `transport` | tcp | |
| `product` | Lotus Domino httpd | Correct but versionless. |
| *absent* | version, tags, vulns | Shodan applied **no** `eol-product` tag although Lotus-branded Domino is likely old. |

### Analyst inference
1. **What it is:** an HCL/IBM Domino server (mail, workflow, or OA apps) on Windows Server in Alibaba Cloud. Its web root serves the domcfg.nsf configuration database. The custom "运营" favicon suggests it hosts an internal **operations management/OA system** built on Notes.
2. **Owner:** an unknown Chinese enterprise (UTC+8 TIMEDATE, Chinese favicon, Hangzhou region). Attribution is **low**. Leads: `favicon.hash −1036377894` and any HTTPS/SMTP banner from the same IP would likely leak the Domino server name or org (`CN=server/O=Org`).
3. **Business type:** a traditional mid/large enterprise. Domino in China is typical of manufacturing, SOEs, finance, and long-established firms with legacy OA. It is lifted-and-shifted to cloud.
4. **Posture:** **poor**. It runs plain HTTP, has an anonymously readable config DB, no security headers, an unknown (likely old) Domino version, and runs on Windows. Domino servers often also expose names.nsf (password hashes) when ACLs are lax.
5. **Sales signals:** strong *misconfiguration* signal. Rules: `http.html contains "domcfg.nsf"` or `http.headers.server=="Lotus-Domino" AND http.status==200 AND port==80 AND no ssl` gives "exposed Domino admin DB". Pair it with `http.favicon.hash` (non-stock) for company clustering. Decode `http.headers.etag` (base64) to TIMEDATE for timezone and activity recency.
6. **Fit:** a plausible B2B buyer (an enterprise with legacy collaboration), but it **needs enrichment** to get a name. It suits a vendor selling in China/APAC.

---

## Record 8 — 78.193.250.75:37777 — Dahua DH-XVR5104HS-4KL-X 4-channel CCTV DVR (penta-brid XVR) on a Free (France) residential/SOHO line, serial exposed

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `Dahua DH-XVR5104HS-4KL-X: Firmware Version: 4.000.0000001.9, Serial Number: 4L08B3EPAZ1D74F` | Rendered from the DVRIP binary response. The **model, firmware, and serial number are disclosed without authentication**. |
| `opts.raw` | `b4000068 10000000 08000000 … 342e3030302e303030303030312e3900` | Decoded: DVRIP header (0xB4 response opcode) followed by the ASCII string `4.000.0000001.9`. That is the raw source of the version. |
| `port` | 37777 | Dahua proprietary TCP control/streaming port, port-forwarded from the home router. |
| `hostnames` / `domains` | `78-193-250-75.subs.proxad.net` / `proxad.net` | The "subs" PTR is **Free's subscriber (consumer/SOHO) range**. |
| `timestamp` | 2026-11-27T01:06:43 | |
| `location.*` | Fontenay-sous-Bois, IDF, FR. area_code null | Paris suburbs. |
| `org` / `isp` / `asn` | Proxad / Free SAS / Free SAS / AS12322 | Consumer ISP. Not the customer. |
| `os` | null | |
| `product` / `version` | Dahua DH-XVR5104HS-4KL-X / 4.000.0000001.9 | Correct. **There is no CPE**, so no vulns. |
| `hash` | −923762985 | Unique per device here, because the serial is in the banner. |
| `ip` | 1321335371 | |
| `dahua.serial_number` | 4L08B3EPAZ1D74F | Device serial. It is used by Dahua's P2P cloud (DMSS/Easy4IP), so a leaked serial plus a weak password can allow P2P access even without port-forwarding. It is also a stable device identity across IP changes. |
| `tcp.fp` / `tcp.raw` | `t1_64_t20_6_MSTNW_df,id0` | Embedded Linux. |
| `_shodan.*` | ptr True, options {}, module dahua-dvr, id 4584b975…, crawler 1fbfdc1b…, region na | |
| `link` | Ethernet or modem | |
| `transport` | tcp | |
| *absent* | cpe, vulns, tags, uptime, http | |

### Analyst inference
1. **What it is:** a 4-channel, 4K-Lite "XVR" (hybrid analog HD-CVI/IP DVR) for a small CCTV install. Its proprietary port 37777 is exposed. The firmware string `4.000.0000001.9` is unusual (a placeholder/generic build) and likely old.
2. **Owner:** an unknown Free subscriber in Fontenay-sous-Bois. Attribution is **none**.
3. **Business type:** a home or very small shop (4 cameras, consumer ISP).
4. **Posture:** **poor**. The Dahua 37777 service has a history of KEV-listed auth bypasses (e.g. CVE-2021-33044/33045 login bypass, which affects many 2019–2021 builds) and is a top Mirai-family target. The serial is leaked, and the device is directly port-forwarded. Shodan lists **0 vulns only because there is no CPE**, which hides the risk.
5. **Sales signals:** real risk but **no B2B buyer**. Rules: `_shodan.module=="dahua-dvr"` or `port==37777` combined with `dahua.serial_number` present gives "exposed DVR". `hostnames ~ subs|dsl|dyn|pool|cust` gives residential (down-weight). Maintain an internal product→known-CVE map for devices where Shodan lacks CPEs.
6. **Fit:** **noise** for B2B sales (home/micro). Possibly useful for an MSP or ISP channel. Not a honeypot (the real serial and module-specific parsing look genuine).

---

## Record 9 — 70.39.196.60:8080 — Python http.server (3.12.3, Ubuntu 24.04) open directory with a single random-hex folder on NetLab Global VPS: likely ad-hoc file staging / malware drop, not a business

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | `HTTP/1.0 200 OK`, `Server: SimpleHTTP/0.6 Python/3.12.3`, content-length 286 | `python3 -m http.server`. Python 3.12.3 is the exact **Ubuntu 24.04 LTS** system Python. |
| `opts` | `{}` | |
| `port` | 8080 | |
| `hostnames` / `domains` | `[]` | |
| `timestamp` | 2026-11-27T01:00:00 | |
| `location.*` | Los Angeles, CA, US. area_code null | |
| `org` / `isp` / `asn` | NetLab Global / GTT Communications / AS3257 | NetLab Global is a small VPS/dedicated host reselling on GTT IP space. It is **not** a business customer. Such hosts are frequently used for disposable infrastructure. |
| `os` | null | |
| `uptime` | 23091 | |
| `http.status` | 200 | |
| `http.robots*`, `sitemap*`, `securitytxt*` | null | |
| `http.redirects` | `[]` | |
| `http.title` / `title_hash` | "Directory listing for /" / 857364624 | The stock http.server title. |
| `http.dom_hash`, `components_hash`, `headers_hash`, `html_hash`, `server_hash` | 903624695, 1016289049, 2069739423, 1567090399, −165162380 | `html_hash` is specific to this exact listing. |
| `http.host` | 70.39.196.60 | |
| `http.server` | SimpleHTTP/0.6 Python/3.12.3 | |
| `http.headers.*` | date, content-length, content-type, server | No security headers. HTTP/1.0. |
| `http.html` | A listing with a single entry `6f70ff0d75a6e39043330a719b4c20f86270/` | A **36-hex-char random folder name** is a typical pattern for payload staging, exfil drops, or tooling that generates random paths (also a CI artifact or a quick share). |
| `http.location` | `/` | |
| `http.components` | Python 3.12.3, SimpleHTTP 0.6 | |
| `open_dir.extensions` | `[]` | No files at root, so no extensions. |
| `open_dir.data.<folder>/.{timestamp,type,size}` | null / folder / 306 | The subfolder's listing is 306 bytes, so it is small (a handful of files). The timestamp is not shown by http.server. |
| `open_dir.hash` | −716912588 | Hash of the listing contents. It clusters identical drops across IPs. |
| `tags` | `["open-dir"]` | Correct. |
| `ip` | 1177011260 | |
| `cpe` / `cpe23` | python:python:3.12.3 | |
| `tcp.fp` / `tcp.raw` | `t1_64_t30_9_MSTNW_df,id0,tos20` | Modern Linux VPS. |
| `_shodan.*` | ptr True, options {}, module http-simple-new, id f577f801…, crawler 7f43fd5d…, region eu | |
| `cpe23_hash`, `hash` | −1165284736, −1845077163 | |
| `link` | Ethernet or modem | |
| `transport` | tcp | |
| `product` / `version` / `info` | SimpleHTTPServer / 0.6 / Python 3.12.3 | Correct. |
| `vulns` | 20: 1 critical, 5 high, 11 medium, 3 low. Max CVSS 9.9, **CVE-2020-29396 = Odoo sandbox escape**. Max EPSS 0.28 (CVE-2009-3720, expat). No KEV. All `verified:false`. | **Mostly mismatches.** The python CPE pulls in Odoo, Django (CVE-2021-32052), PyGreSQL (2009), and expat 2009. The remaining CPython stdlib CVEs (cookies, tarfile, base64, HTMLParser) are library-level, and Ubuntu backports them. The 9.9 "critical" is pure noise. |

### Analyst inference
1. **What it is:** a throwaway `python -m http.server` on an Ubuntu 24.04 VPS serving a single random-named folder. It is consistent with attacker or red-team staging, a malware payload host, or a developer's temporary file share.
2. **Owner:** unknown VPS tenant. Attribution is **none**.
3. **Business type:** none. This is not a company asset in any normal sense.
4. **Posture:** an unauthenticated open directory. If it belongs to a legitimate user, any data in it is public.
5. **Sales signals:** none for selling. It is useful for **threat-intel** (indicator of attack infrastructure). Rules for exclusion: `product=="SimpleHTTPServer"` combined with `tags contains "open-dir"`, a hosting ASN, and `open_dir.data` keys matching `^[0-9a-f]{32,}/$` should be classified as "ephemeral/suspicious infra", not a prospect.
6. **Fit:** **noise** (possibly malicious infrastructure). Exclude it.

---

## Record 10 — 136.232.147.86:92 — CP Plus CP-UNR-4K564R8-V2 64-channel 4K NVR (Dahua OEM) on a Reliance Jio business line in Gurugram; web build from Dec 2021

### Key-by-key
| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP 200 headers (`CONNECTION`/`CONTENT-LENGTH` upper-case = Dahua web server quirk). `Last-Modified: Wed, 08 Dec 2021`. `Etag "1638969337:dee"` (epoch 1638969337 = 2021-12-08 13:15:37 UTC, size 0xdee=3566). `P3P: CP=CAO PSA OUR`. XFO SAMEORIGIN. XSS-Protection. CSP `script-src 'self' 'unsafe-inline' 'unsafe-eval'`. nosniff. Followed by a parsed block: `CP Plus CP-UNR-4K564R8-V2: Web Version 3.2.7.83177, Plugin 4.1.511.1024236, Mac 4.1.0.0, ClassID 9A21544E-…, WebActiveX.Plugin.4.1.511.0` | **The web UI files have not changed since Dec 2021**, so the firmware is ≈5 years old. The `Date:` header reads **06:31:46 "GMT" while the scan was at 01:01:42 UTC, exactly +5:30**. The device clock is set to IST but is labelled GMT (a misconfigured time zone). That also matters for log integrity. |
| `opts` | `{}` | |
| `port` | 92 | A non-standard port-forward of the NVR web UI (obscurity). |
| `hostnames` / `domains` | `[]` | |
| `timestamp` | 2026-11-27T01:01:42 | |
| `location.*` | Gurugram, HR, IN. area_code null | NCR business hub. |
| `org` / `isp` / `asn` | Reliance Jio Infocomm / same / AS55836 | The ISP. 136.232.x is Jio fixed-line/static (JioFiber/business) space, which is more likely a business connection than mobile. |
| `os` | Linux 3.x | Plausible (Hi3536-class SoC Linux). |
| `product` | CP Plus CP-UNR-4K564R8-V2 | Correct. **There is no CPE and no version field**, so no vulns. |
| `http.status` | 200 | |
| `http.robots*`, `sitemap*`, `securitytxt*`, `server`, `server_hash` | null | There is no Server header. |
| `http.redirects` | `[]` | |
| `http.title` / `title_hash` | "WEB SERVICE" / −1256615573 | The Dahua-family default title. |
| `http.dom_hash`, `components_hash`, `headers_hash`, `html_hash` | −734492760, 1390957538, 1504877750, −1965023249 | `html_hash` identifies this Dahua web build. |
| `http.host` | 136.232.147.86 | |
| `http.favicon.hash` | 2041528389 | Fingerprints this CP Plus/Dahua web UI family. |
| `http.favicon.data` | 1150-byte ICO, 16×16 32-bit | **Decoded and viewed**: a red-and-black webcam/eye icon (a CP Plus-style camera glyph), not the Dahua logo. |
| `http.favicon.location` | `/baseProj/images/favicon.ico` | `baseProj` is the Dahua web-framework path. |
| `http.headers.*` | content-length, x-xss-protection, nosniff, CSP (weak: unsafe-inline/eval), last-modified, connection, etag, date, p3p, content-type, x-frame-options | It has some headers, but the CSP is ineffective. |
| `http.html` | ExtJS + RequireJS SPA loader. Comments in Chinese: "启用缓存" (enable caching), "配置基础项目的文件路径" (base project path), "cp版本需求 修改页面title" (**"CP version requirement: change page title"**), "自验问题修改：设备初始化界面，密码输入框输入时，报js错误" (self-test fix: JS error in the password box on the device-initialisation screen). It loads libs md5/aes/rsa/xss and h5Player, and a `nvr` module path. | Source-level proof that this is a **Dahua firmware codebase OEM-customised for CP Plus** (CP Plus is an Indian brand that rebadges Dahua). The "设备初始化" path implies the device-initialisation flow exists. |
| `http.location` | `/` | |
| `http.components` | RequireJS | Missed ExtJS. |
| `ip` | 2296943446 | |
| `tcp.fp` / `tcp.raw` | `t1_64_m10_7_MNNSNW_df,id0,tos28` | Linux 3.x embedded, no timestamps. |
| `_shodan.*` | ptr True, options {}, module auto, id ead14a87…, crawler 5e070e08…, region na | |
| `link` | Ethernet or modem | |
| `dahua_dvr_web.web_version` | 3.2.7.83177 | Dahua web-UI build. |
| `dahua_dvr_web.plugin.{version,mac_version,classid,name}` | 4.1.511.1024236 / 4.1.0.0 / 9A21544E-8A2C-49aa-856E-5C9D3EB8055A / WebActiveX.Plugin.4.1.511.0 | A legacy **ActiveX** viewer plugin, which pushes users to IE-mode browsers. The ClassID is the Dahua WebActiveX CLSID, which confirms Dahua lineage. |
| `hash` | −984742630 | |
| `transport` | tcp | |
| *absent* | cpe, version, vulns, tags, uptime, ssl | There is no HTTPS, so NVR credentials travel over plain HTTP. |

### Analyst inference
1. **What it is:** a CP Plus UNR-series **64-channel 4K NVR** (the model code reads as 4K, 64-channel, 8 HDD bays) running Dahua-OEM firmware with a web build from Dec 2021. It is the recording server of a sizeable CCTV deployment. Shodan's `product` is correct. The Dahua lineage is visible only through `dahua_dvr_web.*` and the HTML comments.
2. **Owner:** an unknown Jio business-line customer in Gurugram. Attribution is **low**. 64 channels points to a factory, warehouse, hospital, school/campus, hotel, or office park, not a home.
3. **Business type:** a mid-size organisation with physical premises. The CCTV is likely installed and maintained by a local integrator.
4. **Posture:** **poor**. The NVR admin UI is exposed over HTTP on port-forward 92, the firmware is around 5 years old (Dahua had multiple KEV-listed auth bypasses in 2021, e.g. CVE-2021-33044/33045, plus later 2022–2025 Dahua CVEs), it depends on ActiveX, its CSP is weak, and its clock is mis-set. A compromised NVR gives a foothold on the LAN and access to camera feeds (privacy and physical-security impact).
5. **Sales signals:** medium-strong *exposure* signal and a likely real business, but the identity is missing. Rules: `dahua_dvr_web.*` present or `product ~ /^(Dahua|CP Plus|Amcrest|Lorex)/` gives "Dahua-family NVR". Parse `http.headers.last-modified` or the ETag epoch for **firmware age**. Use the channel count from the model string (`\d{2}` after "4K5") as an **org-size proxy**. Compare `http.headers.date` with `timestamp` for clock skew.
6. **Fit:** a moderate B2B prospect (a real organisation, India), but it needs enrichment (reverse IP and neighbouring services on the same IP) to name the company. It also suits an MSP/integrator channel. Not a honeypot.

---

## Batch-level section

### (a) Recurring patterns
- **Cloud/ISP `org` dominates:** 10/10 `org` values are an ISP, cloud, or hosting provider (Juno, China Unicom, Business Network, Epic, Tencent, Aliyun ×2, Free, NetLab/GTT, Jio). **None** is the actual user. Attribution came only from **content**: Nextcloud theming/OCM URLs (rec 1) and the OV cert `subject.O` (rec 4).
- **CCTV/NVR and remote-access devices are common:** 2 Dahua-family recorders (recs 8 and 10), 1 VNC (rec 3), 1 FTP (rec 2). All are "exposed management plane" devices with no CPE.
- **Non-standard ports are used as "obscurity":** 2443, 502 (SSH), 92 (NVR), 8080, 37777.
- **Old software is everywhere:** Jetty 8 (2015), CP Plus web build from 2021, CentOS 7 OpenSSH 7.4, Lotus-branded Domino, Dahua firmware 4.000.
- **KEV flags are inflated by version-only matching:** all 4 KEV hits in the batch (PHP2Shell, HTTP/2 Rapid Reset ×2, the musl-sshd one) are `verified:false`, and **3 of the 4 are very likely not applicable** (no h2 on recs 4 and 5, Jetty 8 has no HTTP/2, CentOS uses glibc+PAM).

### (b) Hidden signals a naive reader (product/vulns/org only) would miss
1. **Base64 `initial-state` blobs in Nextcloud HTML** give the exact version (31.0.4), the company name and domain (MediaScalers.com), and the sharing policy (public links have no password or expiry enforced).
2. **The cert `subject.O` plus the OV policy OID** names a legal entity (TAIN MALTA LIMITED) even on a 502 error page.
3. **Custom joke headers** (`X-OBEY`, `X-Clacks-Overhead`) and `headers_hash` fingerprint one org's whole fleet.
4. **The TCP SYN-ACK** (`tcp.raw`) exposes a fake or proxied service (rec 6: no options, TTL 128, on an "OpenSSH" banner) and confirms the OS (macOS for rec 3, Windows for rec 7) when `os` is null.
5. **ETag decoding**: Domino's base64 ETag gives a Notes TIMEDATE with a UTC+8 zone. The Dahua ETag epoch gives a firmware/web build date (2021-12-08).
6. **`Date` header versus `timestamp`** reveals clock/timezone misconfiguration (+5:30 on rec 10).
7. **HTML comments in Chinese** prove Dahua OEM lineage for a "CP Plus" product. The model string encodes channel count (64), which can serve as an org-size proxy.
8. **"0 vulns" does not mean safe**: Dahua, Domino, vsftpd, and Apple VNC records have no CPE or version, so no vulns are computed. Meanwhile **rec 7 (exposed domcfg.nsf) and rec 8 (Dahua 37777)** are among the riskiest in the batch.
9. **The ALPN list** (`ssl.alpn` lacking h2) disproves HTTP/2 CVEs.
10. **PTR patterns** (`subs.proxad.net`, `hn.kd.ny.adsl`) cleanly separate residential lines from business ones.
11. **The Nextcloud instance-id cookie name** (`oci4y21e9mkd`) is a durable per-install identifier.

### (c) Usefulness of keys
**(i) Company attribution:**
- *Most useful:* `ssl.cert.subject.O`/`CN` plus SAN (rec 4); `http.html`, including decoded embedded data such as theming, OCM, and WOPI URLs (rec 1); `http.favicon.hash` and `data` when custom (rec 7 is a pivot, not a name); `hostnames` when not ISP-generic; `ssl.chain_sha256` and `ssl.jarm` for pivoting.
- *Least useful:* `org`/`isp`/`asn` (always the provider here), `location.*` (DC location), `_shodan.*`, `hash`, `ip`, `uptime`, `cpe23_hash`.

**(ii) Need-for-security:**
- *Most useful:* `product`+`version` combined with release age; `http.html` (misconfig such as domcfg.nsf, untrusted-domain pages, open dirs); `tags` (`open-dir`, `eol-product`, though validated against the distro); `vnc.security_types`; `ftp.anonymous`/`ftp.features` (TLS absence); `http.headers` (security headers, Secure cookies, version disclosure); `ssl.*` (cert validity, protocol); `dahua.*` and `dahua_dvr_web.*`; `vulns.*.kev`/`epss`, **but only after an applicability check**.
- *Least useful / misleading:* raw `vulns` count and max CVSS (rec 9's "9.9 critical" is Odoo noise; rec 1's 100 includes mutt and Ragnarok); `_shodan.module`; `link`.

### (d) Data-quality issues
- `vulns` is CPE over-matching: wrong products are attached to generic CPEs (python→Odoo/Django/PyGreSQL, apache/openssl→mutt/OpenLDAP/EMC RSA/Ragnarok). Rec 1 is capped at exactly 100. Distro backports are ignored (AlmaLinux, Debian, CentOS, Ubuntu). Client-side-only CVEs are listed for servers (ssh-agent, scp).
- KEV preconditions in `summary` (musl, HTTP/2, Windows-only) are not checked.
- `product`/`cpe` are missing for vsftpd (rec 2). There is no Nextcloud CPE or version (rec 1). Domino, Apple, and Oracle JRE CPEs are versionless. Dahua and CP Plus have no CPE at all, so the vulns field silently reads 0.
- `os` is null where the TCP fingerprint is unambiguous (Windows, rec 7; AlmaLinux from the banner, rec 1).
- `_shodan.module` does not match content (`http-simple-new` produced a VNC banner in rec 3). `_shodan.region` is sometimes empty (rec 2).
- `tags` is inconsistent: `eol-product` is set on Debian nginx 1.22.1 but **not** on Jetty 8.1.17 or Lotus Domino.
- `org` is a street address for Tencent ("Tencent Building, Kejizhongyi Avenue").
- `domains` contains the non-domain `adsl` (rec 2).
- `uptime` is undocumented and present on only 5/10 records.
- `location.area_code` is always null.
- `ssl.versions` and `ssl.alpn` are empty `[]`, which is ambiguous between "not tested" and "none".
- `ssl.trust.browser` is null even for a publicly trusted DigiCert chain.
- `tcp.raw` is truncated (addresses, ports, seq, ack stripped). It must be parsed from offset 12, not as a full IP header.
- Some banners (`hash`) include per-request nonces or cookies (rec 1), which makes them useless for clustering.
- `http.components` misses Nextcloud and ExtJS.
