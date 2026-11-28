# Batch 03: deep read of 10 Shodan banners

Source: `exploration/pilot/batches/batch_03.jsonl`. The work was passive only: nothing was fetched from the hosts. Scan window: 2026-11-27 00:59–01:06 UTC.
Helper scripts are in `exploration/pilot/`: `dump03.py` (recursive key dump), `vulnsum03.py` (vuln stats), `tcpdec03.py` (tcp.raw decoder) and `fav03.py` (favicon extraction). Decoded artefacts are in `exploration/pilot/decoded/b03_*`.

## Conventions used throughout (keys common to every record)

To avoid repeating myself 10 times, these generic keys mean the same thing in every record. Each record section still lists its own values.

| Key | Meaning |
|---|---|
| `ip` / `ip_str` | The IPv4 address as a 32-bit integer and as a dotted string. They are the same thing. |
| `port`, `transport` | The service port and L4 protocol that Shodan probed. |
| `timestamp` | When Shodan's crawler grabbed the banner (UTC). Use it as the "as of" date for cert validity, uptime and so on. |
| `hash` | A Shodan 32-bit hash of `data` (the raw banner). Identical banners share it, so it is good for clustering identical devices or firmware. It says nothing about identity. |
| `data` | The raw banner text, which is the ground truth. Every parsed field is derived from it. |
| `opts` | Module-specific extras. It is `{}` when the module stored nothing. For binary protocols, `opts.raw` holds the hex reply. |
| `org` / `isp` / `asn` | Who the IP block is registered or announced to (WHOIS/RIR + BGP). This is almost never the end customer unless the business owns its own block. |
| `location.*` | GeoIP: city, region, country and lat/long. `area_code` is a US-only legacy field and is null everywhere here. |
| `hostnames` / `domains` | Reverse-DNS (PTR) names and their registrable domains. `[]` means there is no PTR. |
| `os` | Shodan's OS guess. null means no guess. |
| `product` / `version` / `info` / `cpe` / `cpe23` | Shodan's own fingerprint and its CPE translation (cpe = CPE 2.2 URI, cpe23 = CPE 2.3). `cpe23_hash` is a hash of that list, used for grouping. |
| `tags` | Shodan classifier labels (eol-os, self-signed, vpn, cloud, mptcp, ...). |
| `link` | The link type inferred from TCP MSS/MTU (e.g. 1460 = "Ethernet or modem"). This is a heuristic. |
| `uptime` | Uptime in minutes, derived from the TCP timestamp option. I checked it: uptime = TSval / Hz / 60, with Hz guessed at 100 or 1000. Absent when TS is absent or the transport is UDP. |
| `tcp.fp` | Shodan's p0f-style SYN-ACK signature: `t1_<initialTTL>_<window>_<wscale>_<option order>_<quirks>`. M=MSS, S=SACK, T=timestamp, N=NOP, W=wscale. |
| `tcp.raw` | The truncated SYN-ACK. Bytes 0-11 are the IP header without addresses (ver/IHL, TOS, total length, IP-ID, flags, TTL, proto, checksum). Bytes 12-19 are the TCP tail (data-offset+flags, window, checksum, urgent). After that come the TCP options. Ports, seq/ack and IPs are stripped. I decoded every one with `tcpdec03.py`. |
| `tcp.mptcp.*` | Whether the SYN-ACK carried an MP_CAPABLE (Multipath TCP) option. |
| `udp.fp` / `udp.raw` | The UDP analogue: 12 bytes of IP header plus UDP length and checksum. |
| `_shodan.id` | Unique banner ID. |
| `_shodan.crawler` | ID of the crawler node. |
| `_shodan.module` | The probe module used (https, http, ike, dahua-dvr, ...). `auto` means protocol auto-detect on a non-standard port. |
| `_shodan.region` | Crawler region (eu/na/""). |
| `_shodan.ptr` | Whether a PTR lookup was done. |
| `_shodan.options` | Probe options. `referrer` means the scan was triggered by another banner. |
| `http.*_hash` | Murmur3 hashes of specific parts of the page: `html_hash` (body), `title_hash`, `headers_hash` (header names/order, which fingerprints the server stack), `server_hash`, `components_hash` (detected tech set), `dom_hash` (DOM structure, robust to dynamic text), `robots_hash`, `sitemap_hash`, `securitytxt_hash`. 0 or null means empty or absent. Use them to pivot: "find every IP with the same login page". |
| `http.favicon.hash` | The famous Shodan favicon hash: mmh3 of the base64 favicon. It is the single best product-pivot hash (`http.favicon.hash:<n>`). |
| `http.components.*` | Wappalyzer-style technology detection, with categories and versions. |
| `http.host` / `http.location` / `http.redirects` | The Host header used, the final path fetched, and the redirect chain. |
| `http.robots`, `http.sitemap`, `http.securitytxt` | The bodies of those files. null means not present or not fetched. A missing security.txt is the norm. |
| `ssl.chain` / `ssl.chain_sha256` | PEM certificates as served and their SHA-256 fingerprints, which can be pivoted on across the internet. |
| `ssl.jarm` | Active TLS server fingerprint (10 crafted ClientHellos). It clusters TLS stacks such as "SonicOS", "IIS 7.5" or "Tengine". |
| `ssl.ja3s` | Passive fingerprint of the ServerHello for Shodan's specific ClientHello. |
| `ssl.versions` | Protocol support. A `-` prefix means not supported. `[]` means it was not enumerated. |
| `ssl.tlsext` | Extensions the server returned. |
| `ssl.cipher` | The cipher negotiated with Shodan's client. |
| `ssl.handshake_states` | The OpenSSL state machine trace. |
| `ssl.alpn` | Negotiated ALPN protocols. |
| `ssl.acceptable_cas` | CA names sent in a CertificateRequest (client-cert auth). `[]` means no client auth was requested. |
| `ssl.trust.revoked` / `ssl.trust.browser` | Revocation and browser-trust results. `browser` is null in all records, so Shodan did not populate it. |
| `ssl.ocsp` | A stapled OCSP response. `{}` means none was stapled. |
| `ssl.dhparams` | Classic DHE parameters. null or absent means no DHE suite was negotiated. |
| `ssl.cert.*` | The parsed leaf: subject, issuer, validity (`issued`/`expires`, `expired`), serial, sig_alg, pubkey, `version` (2 = X.509 v3, 0 = v1), `extensions` (raw DER bytes per extension) and fingerprints. |
| `vulns.<CVE>.*` | CVEs that Shodan matched from the CPE and version. Each has `cvss` (v3 where available), `cvss_version`, `cvss_v2`, `references` (duplicated lists: see data quality), `summary`, `verified` (always false here, meaning version-matched and not tested), `epss` (probability of exploitation in 30 days), `ranking_epss` (percentile), and only when the CVE is on CISA KEV, `kev: true` plus `ransomware_campaign` ("Known"/"Unknown"). |

---

## Record 1 — 208.68.191.7:443 — City of Newark (Ohio) Fire Dept SharePoint 2010 RTM on Windows Server 2008 R2 / IIS 7.5, exposing NTLM

### Keys
- **data**: An HTTP 401 response. The headers are `Server: Microsoft-IIS/7.5`, `SPRequestGuid` (SharePoint request correlation ID), `WWW-Authenticate: Negotiate` + `NTLM`, `X-Powered-By: ASP.NET`, `MicrosoftSharePointTeamServices: 14.0.0.4762` and `Content-Length: 0`. Shodan then appended an "HTTP NTLM Info" block, obtained by sending an NTLMSSP Type-1 message and parsing the Type-2 challenge. That block is the source of the `ntlm.*` fields.
- **ntlm.os** `["Windows 7","Windows Server 2008 R2"]` and **ntlm.os_build** `6.1.7601`: NT 6.1 SP1 (both client and server share that build). Given IIS and SharePoint, it is Server 2008 R2 SP1, which went EOL in January 2020 (ESU ended in January 2023).
- **ntlm.target_realm / netbios_domain_name** `NRK_CITY`: the internal AD NetBIOS domain. "NRK" = Newark, "CITY" = the municipality.
- **ntlm.netbios_computer_name** `NFDSP2010`: hostname, decoded as **N**ewark **F**ire **D**ept **S**hare**P**oint **2010**.
- **ntlm.dns_domain_name / dns_forest_name** `newarkohio.net`, and **ntlm.fqdn** `NFDSP2010.newarkohio.net`: the internal AD forest equals the public domain.
- **ntlm.timestamp** `134402150020964034`: a Windows FILETIME that decodes to 2026-11-27 01:03:22 UTC. The server clock is about 10 s ahead of Shodan's clock. It is roughly in sync, so NTP is working.
- **opts** `{}`.
- **port** 443, **transport** tcp, **_shodan.module** `https`.
- **hostnames** `["nfd.newarkohio.net","newarkohio.net"]` and **domains** `["newarkohio.net"]`. The PTR is `nfd.` = Newark Fire Department. This confirms the NTLM reading and comes from an independent source.
- **timestamp** 2026-11-27T01:03:12.
- **location**: Newark, OH, US (40.058, -82.401). `area_code` is null.
- **org** `AlphaLink Technologies Inc`, **isp** `Charter Communications Inc`, **asn** AS10796 (Charter/Spectrum). AlphaLink is the reassigned customer-of-record on a Charter block, probably a local IT/telecom provider. It is not the end user.
- **os** `Windows (build 6.1.7601)`, taken from NTLM.
- **ip** 3494166279, **ip_str** 208.68.191.7.
- **tcp.fp** `t1_128_8192_8_MNWST_df` (decoded raw: TTL 117, so initial 128 and 11 hops away; DF; window 8192; options MSS1460, NOP, WS=8, SACK, TS). This is the classic Windows Vista/7/2008R2 SYN-ACK and it agrees with NTLM. **tcp.mptcp.supported** false.
- **hash** 1831209679.
- **uptime** 215225 min ≈ **149.5 days**. TSval 1291350574 at 100 Hz gives the same figure, so the server has not rebooted since about late June 2026 and has missed roughly 5 Patch Tuesdays (it is EOL anyway).
- **product** `Microsoft IIS httpd`, **version** `7.5`. This is correct but shallow: Shodan's product hides SharePoint.
- **cpe/cpe23**: asp.net, IIS, IIS 7.5, `sharepoint_server:2010`, windows. **cpe23_hash** -1157520539.
- **http.status** 401.
- **http.html** `''`, **http.html_hash** 0, **http.dom_hash** 0, **http.title** and **title_hash** null: there is no body because of the 401.
- **http.robots / robots_hash / sitemap / sitemap_hash / securitytxt / securitytxt_hash** are all null.
- **http.redirects** `[]`. **http.host** is the IP; **http.location** `/`.
- **http.server** `Microsoft-IIS/7.5`, **server_hash** -1390970405.
- **http.headers.*** mirror `data`. `www-authenticate` collapses to `Negotiate, NTLM`. `date` is Fri 27 Nov 2026 01:03:11 GMT, so the clock is correct. **headers_hash** 51032698.
- **http.components**: Microsoft SharePoint (CMS) 14.0.0.4762, ASP.NET, NTLM (Security), Windows Server, IIS 7.5. **components_hash** 1380425381.
- **tags** `["eol-os"]`. This is correct and is a strong flag.
- **ssl.chain**: 2 certs.
  - Leaf: CN=`*.newarkohio.net`, SAN `*.newarkohio.net` + `newarkohio.net`. Issued by RapidSSL TLS RSA CA G1 (DigiCert), 2026-01-05 → 2027-01-04. **That is valid at scan time, with 38 days left.** It is RSA-2048 with sha256WithRSA, X.509 v3, serial 0160BC53...A72A. Extensions: AKI, SKI, SAN, certificatePolicies (2.23.140.1.2.1 = DV), keyUsage critical (digitalSignature + keyEncipherment), EKU serverAuth, CRL DP cdp.rapidssl.com, AIA (OCSP status.rapidssl.com + caIssuers), basicConstraints CA:FALSE critical, and CT SCTs. It is a DV wildcard, so the domain is controlled by the city IT.
  - Intermediate: RapidSSL TLS RSA CA G1, issued by DigiCert Global Root G2 and valid until 2027-11-02.
  - **chain_sha256** gives both fingerprints. **cert.fingerprint.sha1/sha256** are for the leaf. **cert.expired** false. **cert.serial** is the decimal form of the serial above.
- **ssl.versions** `-SSLv2 -SSLv3 TLSv1 TLSv1.1 TLSv1.2 -TLSv1.3`. Legacy TLS 1.0/1.1 is enabled and there is no TLS 1.3, which is typical of Schannel on 2008 R2.
- **ssl.cipher** ECDHE-RSA-AES256-SHA384 TLS1.2, 256 bits. It is fine.
- **ssl.tlsext**: status_request (it staples OCSP), extended_master_secret, renegotiation_info.
- **ssl.jarm** `26d26d00026d26d22c26d26d26d26dd3b67dd3674d9af9dd91c1955a35d0e9`, which is consistent with Windows Schannel (no TLS 1.3). **ssl.ja3s** 15381d64ba148f31a70eb87b53085230.
- **ssl.handshake_states**: a full TLS 1.2 ECDHE handshake that succeeded.
- **ssl.alpn** `[]`: no h2 (IIS 7.5 predates HTTP/2).
- **ssl.acceptable_cas** `[]`: no client-cert auth.
- **ssl.trust.revoked** false, **trust.browser** null.
- **ssl.ocsp**: a stapled response, status `good`, produced 2026-11-23, next_update 2026-11-29. The responder ID equals the RapidSSL CA key ID, and certificate_id is SHA-1 hashed with the serial matching the leaf. Stapling works, which is one of the few good hygiene points.
- **link** `Ethernet or modem` (MSS 1460).
- **_shodan**: id b1469c24..., crawler 487814a7..., region `eu`, ptr true, options {}.
- **vulns**: **138 CVEs**, all `verified:false`.
  - CVSS bands: 28 critical (9.0 and above), 53 high, 53 medium, 4 low. Max CVSS is 10.0.
  - Max EPSS is **0.99913 (CVE-2019-0604, SharePoint RCE)**.
  - **6 are on KEV**: CVE-2019-0604 (ransomware **Known**), CVE-2020-1147 (.NET/SharePoint DataSet RCE), CVE-2017-11826, CVE-2015-1641, CVE-2014-1761 and CVE-2012-2539. The last four are ransomware "Unknown".
  - By component: 106 SharePoint, 26 Word/Office (Word Automation Services / Office Web Apps share code with SharePoint 2010, so these are plausible but weaker), 3 IIS, 1 .NET and 2 other.
  - The CVE years run from 2008 to 2021 with nothing newer. That is not because the box is safe: SharePoint 2010 left support in April 2021, so later bugs are simply not assessed for it.

### Analyst inference
1. **What it is**: an on-prem **Microsoft SharePoint Server 2010 at RTM build 14.0.4762 (no service pack!)** on Windows Server 2008 R2 SP1 / IIS 7.5. It is an intranet or document portal for the fire department, published straight to the internet on 443 with Windows Integrated Auth. Shodan's `product` says only "IIS". SharePoint appears only in the headers, `http.components` and `cpe`.
2. **Who owns it**: the **City of Newark, Ohio, specifically the Newark Fire Department**. The evidence is the PTR `nfd.newarkohio.net`, the NTLM domain `NRK_CITY`, the host `NFDSP2010`, the AD forest `newarkohio.net` and the wildcard cert for newarkohio.net. `org` (AlphaLink, Charter) is the access provider. **Confidence: high.**
3. **Type and size**: a US municipal government (Newark, OH, population about 50k). It likely has a small IT department or an outsourced MSP, possibly AlphaLink itself. Public sector or SLED.
4. **Posture**:
   - Bad:
     - The OS has been EOL for nearly 7 years, and SharePoint has been EOL since 2021 at RTM, so it lacks even SP1/SP2.
     - KEV-listed SharePoint RCE CVE-2019-0604 has known ransomware use.
     - NTLM is exposed to the internet. That enables password spraying, NTLM relay and similar attacks, and it leaks the internal AD names.
     - TLS 1.0/1.1 are enabled.
     - Uptime is about 150 days, so there is no patch cadence.
   - Good: a valid publicly trusted cert, OCSP stapling, ECDHE cipher, and a correct clock.
5. **Sales signals (strong)**:
   - `tags` contains `eol-os`.
   - `http.headers.microsoftsharepointteamservices` starts with `14.`.
   - `vulns.*.kev==true` with `ransomware_campaign=="Known"`.
   - `ntlm.dns_domain_name` is present on port 443 (internet-exposed Windows auth).
   - `ntlm.os_build` < 6.3.
   - `uptime` > 60 days.

   As a rule: `eol-os in tags OR ntlm.os_build in EOL_builds` → priority. Then join `ntlm.dns_domain_name` / `ssl.cert.subject.CN` / `hostnames` to a company.
6. **Fit**: **a strong buyer**, though public sector means a procurement cycle (state contracts, cyber grants such as the US State and Local Cybersecurity Grant Program). Not a honeypot: everything is internally consistent (NTLM, TTL 128, IIS headers, real CA cert, real PTR).

---

## Record 2 — 96.232.118.154:8443 — SonicWall Gen7 firewall (SonicOS 7.x) with its HTTPS management login exposed on WAN, factory self-signed cert, host "omngateway.net"

### Keys
- **data**: HTTP 200 with `Server: SonicWALL` and modern security headers (CSP restricted to self + *.sonicwall.com, HSTS 1 year includeSubDomains, X-Frame-Options SAMEORIGIN, nosniff, XSS-Protection, Referrer-Policy, Permissions-Policy microphone=()). The body is gzipped.
- **http.redirects[0]**: `/` → a 302 to `https://96.232.118.154:8443/sonicui/7/login/`. `/sonicui/7/` is the **SonicOS 7 (Gen7: TZ270/370/470/570/670, NSa 2700, ...) UI path**, which Gen6 does not have.
- **http.title** `SonicWall Network Security Login`, **title_hash** 1096892135.
- **http.html**: a SPA loader. It has an inline SVG clipPath of the SonicWall swoosh, CSS animating the logo through orange/green/blue, "Loading Login App ...", and webpack bundles `vendors~login.4d92b1e1….js`, `login.21d872f3….js` and CSS chunks for login/otp/tfa. The chunk names suggest TOTP/2FA support exists in this firmware. The bundle hashes are firmware-build specific and are a potential version oracle. **html_hash** 1746709739, **dom_hash** 1584965723.
- **http.favicon.data**: a 32×32 PNG (Adobe ImageReady/XMP metadata). Decoded to `decoded/b03_r2_favicon.png`; viewed, it is the **orange SonicWall swoosh**. **favicon.hash** 631108382 is the pivot for "all SonicWall management UIs". **favicon.location** is /favicon.ico.
- **http.waf** `SonicWall (Dell)`: Shodan's WAF detector labels it after the old Dell SonicWall era. It is the device itself, not a WAF in front.
- **http.server** `SonicWALL`, **server_hash** -417932513.
- **http.headers.*** mirror `data`. **headers_hash** -2107901508.
- **http.components** has only HSTS. **components_hash** -1458108667.
- **http.host** is the IP. **http.location** `/sonicui/7/login/`. **http.status** 200.
- **robots / sitemap / securitytxt** and their hashes are null.
- **opts** `{}`.
- **port** 8443 (SonicWall's default HTTPS-management port when SSL-VPN uses 443 or 4433), **transport** tcp.
- **hostnames / domains** `omngateway.net`, a custom PTR set by the customer on a Verizon static IP. "OMN gateway" is very likely the company's own gateway domain (OMN = company initials?). It is the best attribution lead.
- **timestamp** 2026-11-27T01:00:10.
- **location**: Mount Vernon, NY (Westchester).
- **org/isp** Verizon Business, **asn** AS701. The block is a business static IP (FiOS Business).
- **os** null: Shodan did not map SonicOS to `os`, although cpe says sonicos.
- **cpe/cpe23** `sonicwall:sonicos` with no version. **cpe23_hash** -233651129.
- **product** `SonicWall`, with no version key.
- **tags** `["self-signed"]`.
- **tcp.fp** `t1_64_t20_10_MSTNW_df,id0` (decoded: TTL 54 from an initial 64, which is 10 hops; window 28960; MSS1460, SACK, TS, NOP, WS=10; IP-ID 0). This is a Linux-style stack, which fits SonicOS 7 (Linux-based). The `t20` quirk refers to the window being 20×MSS.
- **uptime** 32042 min ≈ **22.2 days**. TSval at 1000 Hz matches. The firewall was rebooted around 5 Nov 2026, which may mean a firmware update. That is a good sign.
- **ssl.chain**: 1 cert, self-signed. Subject and issuer are both `C=US, ST=California, L=Sunnyvale, O/OU="HTTPS Management Certificate for SonicWALL (self-signed)", CN=192.168.168.168`. **192.168.168.168 is SonicWall's factory-default LAN IP.** Validity is 1970-01-01 → 2038-01-19 (the 32-bit epoch max). RSA-2048 with sha256WithRSA, `version` 2, `extensions` `[]` (no SAN, no basicConstraints). Serial 4D355870…. `expired` false. In short, this is the untouched default management cert.
- **ssl.versions** `[]`: not enumerated (a data gap).
- **ssl.cipher** TLS_AES_256_GCM_SHA384 TLSv1.3. **tlsext** supported_versions + key_share (TLS 1.3). **handshake_states** is a TLS 1.3 flow.
- **ssl.jarm** `2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb`, a SonicOS-specific JARM. **ja3s** 6c2811f7….
- **ssl.alpn** `[]`, **acceptable_cas** `[]`, **ocsp** `{}` (none, as expected for a self-signed cert), **trust.revoked** false, **trust.browser** null. **chain_sha256** gives the single fingerprint. The leaf fingerprint is in `cert.fingerprint.*`.
- **link** Ethernet or modem.
- **_shodan**: module https, region eu, ptr true. **options.referrer** `654bb03c-…` means this 8443 scan was triggered by another banner on this IP (Shodan follow-up), so other ports (probably 443 SSL-VPN) are likely open too.
- **hash** -1419475726. **ip** 1625847450.
- **vulns**: absent. Because there is no version, Shodan cannot match CVEs. That does **not** mean it is safe.

### Analyst inference
1. **What it is**: the **SonicWall Gen7 next-gen firewall** management web UI (SonicOS 7.x), reachable from the internet on 8443. Shodan's product "SonicWall" is right but has no version. The Gen7 identification comes from the `/sonicui/7/` path.
2. **Who owns it**: the company behind **omngateway.net**, a Verizon Business static IP in Mount Vernon, NY. `org` is the ISP. Confidence that "omngateway.net" = the customer: **medium**. Mapping it to a legal entity needs WHOIS or website enrichment, which is out of scope here.
3. **Type and size**: SMB to lower mid-market. A TZ-class or NSa Gen7 firewall on a single static FiOS Business line suggests a 10–250-employee single site, probably managed by an MSP.
4. **Posture**:
   - Bad:
     - **Management interface exposed to WAN.** SonicWall itself advises against this. Gen7 management/SSLVPN was hit by CVE-2024-40766 (KEV, used by the Akira/Fog ransomware groups), CVE-2024-53704 (SSLVPN auth bypass, KEV) and CVE-2025-23006 (SMA). Without the version we cannot tell whether it is patched.
     - The factory cert (CN 192.168.168.168) was never replaced, which suggests a "set and forget" deployment.
   - Good: TLS 1.3, strong headers, 2FA bundles present, rebooted about 3 weeks ago (likely patched recently).
5. **Sales signals (strong)**:
   - `http.title=="SonicWall Network Security Login"` or `http.favicon.hash==631108382` on a WAN IP (management exposed).
   - `ssl.cert.subject.CN=="192.168.168.168"` or `ssl.cert.subject.O` contains "self-signed": a default config.

   Combine these with the threat-intel fact "SonicWall Gen7 + exposed management = the Akira playbook". This is a very good "call now" signal for an MDR or firewall-management offer. Attribution comes from `hostnames` (a non-ISP PTR).
6. **Fit**: a plausible B2B buyer (an SMB running enterprise-ish gear). Not a honeypot: consistent Linux TTL 64, JARM and live uptime.

---

## Record 3 — 47.113.22.249:443 — Alibaba Cloud WAF / Anti-DDoS ("gaofang") edge node returning its default "410 site not configured" page

### Keys
- **data**: `HTTP/1.1 410 Gone`, `Server: Tengine` (Alibaba's nginx fork), chunked, `cache-control: no-cache, no-store`, `Pragma: no-cache`.
- **http.status** 410.
- **http.title** `阿里云 Web应用防火墙` ("Alibaba Cloud Web Application Firewall"), **title_hash** 2112695968.
- **http.html** (10.9 KB): a bilingual EN/ZH error page. The English config text is: "Alibaba Cloud Web Application Firewall (WAF) … The website is temporarily inaccessible… The protocol and port for the website are not added to Web Application Firewall… If you are a website administrator log on to the WAF console…". It links to `yundun.console.aliyun.com/?p=waf`. An inline base64 PNG (372×254) is decoded to `decoded/b03_r3_htmlimg.png`; viewed, it is an orange browser-window illustration with an "i" info icon, i.e. generic Alibaba Cloud error artwork. **html_hash** -1228868710, **dom_hash** -431224993.
- **http.server** Tengine, **server_hash** 1673621694. **components** Tengine (Web servers), **components_hash** 1673621694. **headers_hash** 2001189244.
- **http.headers.*** as in `data`; the date is correct.
- **http.host** is the IP, **location** `/`, **redirects** `[]`. robots/sitemap/securitytxt are null. There is no favicon key, because Shodan fetched none.
- **opts** `{}`, **port** 443, **transport** tcp, **_shodan.module** https.
- **hostnames/domains** `[]`.
- **location**: Shenzhen, Guangdong, CN.
- **org** Aliyun Computing Co., LTD, **isp** Hangzhou Alibaba Advertising Co.,Ltd., **asn** AS37963.
- **os** null. **product** Tengine, with no version and no cpe key.
- **tags** `["mptcp"]`.
- **tcp.fp** `t1_64_2880_-_MSNNNNNNNNNNNNNN_-`. Decoded raw: TTL 44, **DF not set**, IP-ID 0xb0ff, window **2880**, options MSS 1452, SACK, then **14 NOPs**, with no timestamp and no window scale.
- **tcp.mptcp** supported true, flags 1, version 1. The raw I decoded shows no MP_CAPABLE option, so Shodan probably detected MPTCP in a separate probe.

  This odd SYN-ACK (tiny window, NOP padding, no TS/WS) is the signature of a **SYN-proxy / anti-DDoS scrubbing front end**. It is not a normal Linux stack, and it explains the "gaofang" cert below.
- **link** `DSL`. This is wrong: MSS 1452 tricked the heuristic, but it is a cloud anti-DDoS node.
- **ssl.cert**:
  - Subject CN=`www.notexist.com`, issuer CN=`gaofang`. 高防 (gāofáng) is Chinese for "high-defence", i.e. Alibaba's Anti-DDoS Pro/Premium product.
  - Self-signed-style placeholder, **sha1WithRSAEncryption**, **X.509 v1** (`version` 0, `extensions` `[]`), RSA-2048.
  - Valid 2015-12-01 → 2029-08-09, `expired` false. Serial 14336929055109278564.
  - This is the default cert served when there is no SNI match.
- **ssl.versions** TLSv1, 1.1, 1.2 with no 1.3.
- **ssl.cipher** ECDHE-RSA-AES128-GCM-SHA256.
- **tlsext**: renegotiation_info, server_name (it acknowledged SNI), ec_point_formats, session_ticket, extended_master_secret.
- **handshake_states** includes "read server session ticket".
- **alpn** `["http/1.1"]`.
- **dhparams** null (ECDHE was used).
- **jarm** 29d29d00029d29d21c29d29d29d29dc2ddcfd203d071c45b4b0ffe3d7b4b89, **ja3s** 098e26e2….
- **ocsp** {}, **acceptable_cas** [], **trust.revoked** false, browser null. **chain_sha256** has a single fingerprint.
- **_shodan**: region eu, ptr true. **hash** 179391486. **ip** 795940601.
- **uptime**: absent (no TCP timestamp).
- **vulns**: absent.

### Analyst inference
1. **What it is**: shared **Alibaba Cloud WAF / Anti-DDoS ("gaofang") reverse-proxy infrastructure**. This IP is a protection VIP. The bare-IP request on 443 didn't match a configured domain, so the WAF returned its "not configured" 410. Shodan's `product: Tengine` is technically true but misleading.
2. **Who owns it**: Alibaba Cloud. Some tenant has bought WAF/anti-DDoS behind this VIP, but nothing identifies the tenant: there is no SNI host, the cert is generic and there is no PTR. **Attribution confidence: none or low.**
3. **Type and size**: cloud provider infrastructure.
4. **Posture**: not applicable to a customer. The node itself offers TLS 1.0 and a SHA-1 v1 placeholder cert, which is cosmetic.
5. **Sales signals**: none. If anything, a tenant using Alibaba WAF already buys security. The rule should be to *exclude* `http.title` matching "Web应用防火墙", `ssl.cert.issuer.CN=="gaofang"` and `ssl.cert.subject.CN=="www.notexist.com"`. The signature `tcp.fp` `_2880_-_MSNNNN…` identifies anti-DDoS proxy IPs generally.
6. **Fit**: **noise**: CDN/WAF infrastructure, and also China. Not a honeypot.

---

## Record 4 — 178.242.138.22:81 — Unidentified embedded device (lighttpd) on Turkcell mobile, port 81 redirecting to HTTPS; RTC clock not set (1955); likely LTE CPE, NVR or IoT

### Keys
- **data**: `HTTP/1.1 307 Temporary Redirect`, `Location: https://178.242.138.22/`, `Content-Length: 0`, **`Date: Wed, 24 Aug 1955 01:21:58 GMT`**, `Server: lighttpd`.
- **http.headers.date** 1955: the device clock is wildly wrong. That points to an embedded box without an RTC or NTP, or with a corrupt time base. The time of day is near-correct, but the date is ~71 years off.
- **http.status** 307. **http.location** `/`, **redirects** `[]`: Shodan did not follow the redirect to 443, so no TLS data was collected.
- **http.html** '' and **html_hash** 0, **dom_hash** 0. **title/title_hash** null. robots/sitemap/securitytxt are null.
- **http.server** lighttpd, **server_hash** 817171142. **components** lighttpd, **components_hash** 817171142. **headers_hash** -1181491476.
- **http.host** is the IP.
- **product** lighttpd, with no version. **cpe/cpe23** `lighttpd:lighttpd` (no version), **cpe23_hash** -1916898241. **os** null.
- **opts** {}. **port** 81 (a typical alternate admin/camera port). **transport** tcp.
- **_shodan.module** `http-simple-new`. **_shodan.region** `''`: empty, a data quality quirk.
- **hostnames/domains** `[]`.
- **location**: Istanbul, TR. **org** TURKCELL INTERNET, **isp** TURKCELL ILETISIM HIZMETLERI A.S., **asn** AS16135 (Turkcell mobile data).
- **tcp.raw** decoded: TOS 0x48, **TTL 30**, DF, IP-ID 0, window 28960, MSS **1420**, SACK, TS, NOP, WS=5. **tcp.fp** says `t1_32_…`, inferring an initial TTL of 32, which is unusual. More likely it is an initial TTL of 64 with a long mobile-core path, or TTL rewriting by Turkcell's mobile gateway. Window 28960 with WS 5 is a Linux 3.x/4.x stack.
- **link** `generic tunnel or VPN` (MSS 1420): the traffic goes through a tunnel, which fits LTE GTP/PPP or a VPN.
- **uptime** 61408 min ≈ 42.6 days (TS at 100 Hz). That is a long-running appliance.
- **hash** -476017673. **ip** 3002239510.
- No `tags`, `vulns`, `ssl` or `hostnames`.

### Analyst inference
1. **What it is**: a Linux embedded device running lighttpd whose port-81 listener only redirects to HTTPS. This pattern fits an **LTE router or CPE, an NVR/IP camera, or a solar/IoT gateway** with a mobile SIM. The product cannot be identified from this banner, and Shodan's "lighttpd" is just the web server.
2. **Who owns it**: unknown. Turkcell mobile pools are dynamic and CGNAT-like. **Confidence: none.**
3. **Type and size**: likely a small-business or home IoT device behind a SIM.
4. **Posture**: it redirects to HTTPS, which is good, but exposing an admin port on mobile WAN is bad. The broken clock means certificate and log timestamps are untrustworthy.
5. **Sales signals**: weak. Possibly "exposed IoT on a cellular link" if enrichment of 443 gives a product. A useful generic data-quality rule: `abs(parse(http.headers.date) - timestamp) > 1 year` → embedded / unmanaged device.
6. **Fit**: **noise** for B2B targeting unless it is joined with other ports.

---

## Record 5 — 85.51.97.19:500/udp — IKEv1 VPN responder (ipsec-tools/racoon) on an Orange Spain static "home client" IP, accepting PSK main mode with DH group 2

### Keys
- **data**: Shodan's rendering of the ISAKMP reply: "VPN (IKE)", initiator SPI c62205b9ed3c5c57, responder SPI b0105e81aa54fe0d, next payload SA, version 1.0, exchange **Identity Protection (Main Mode)**, flags all false, msg ID 0, length 128.
- **opts.raw**: the full 128-byte ISAKMP response. My decode:
  - **SA payload**: DOI 1 (IPsec), situation 1, proposal #1 proto ISAKMP, with 1 transform (KEY_IKE).
  - **Chosen transform attributes**: Encryption = **AES-CBC** (7), Key length = **256**, Hash = **SHA2-384** (5), Auth = **Pre-Shared Key** (1), Group = **2 (MODP-1024)**, Life = 28800 s.
  - **VID 1** `afcad71368a1f1c96b8696fc77570100` = **RFC 3706 Dead Peer Detection**.
  - **VID 2** `7003cbc1097dbe9c2600ba6983bc8b35` = **KAME/racoon (ipsec-tools)**. This is where the `product` value comes from.
- **isakmp.***: the parsed header. initiator_spi / responder_spi as above, next_payload 1 (SA), version 1.0, exchange_type 2 (Identity Protection), flags.encryption/commit/authentication all false, msg_id 00000000, length 128, vendor_ids as above.
- **product** `KAME/racoon/IPsec Tools`. **tags** `["vpn"]`.
- **port** 500, **transport** udp, **_shodan.module** `ike`.
- **hostnames** `19.pool85-51-97.static.orange.es`, **domains** orange.es. This is an ISP-generated PTR, but the "static" pool means a fixed IP.
- **location**: San Lorenzo de El Escorial, Madrid, ES.
- **org** `Addresses IP for Home clients`, **isp** Orange Espagne SA, **asn** AS12479.
- **os** null.
- **udp.fp** `u1_64_df,id0`. **udp.raw** decoded: IP total length 156, DF, IP-ID 0, TTL **50** (initial 64, which is Linux/BSD), UDP length 136, checksum 0x217c.
- **hash** 1956098655. **ip** 1429430547.
- No `tcp`, `uptime`, `cpe`, `vulns` or `version`.

### Analyst inference
1. **What it is**: an **IPsec IKEv1 VPN endpoint** running ipsec-tools/racoon. Racoon has been unmaintained since about 2014 and was removed from most distros. Candidates are older Linux/BSD-based appliances that ship racoon: older pfSense (before 2.2), some Synology/QNAP NAS VPN servers, older Zyxel/Netgear/TP-Link SOHO routers, or a DIY Linux box. It accepts **main mode with PSK and offers DH group 2 (1024-bit)**.
2. **Who owns it**: an Orange Spain residential static IP in El Escorial. **Confidence: very low.** It could be a home office or a micro-business running site-to-site VPN.
3. **Type and size**: home or micro-SMB.
4. **Posture**:
   - Bad: unmaintained IKE daemon (ipsec-tools CVE-2015-4047 / CVE-2016-10396 DoS), IKEv1 only, and DH group 2 is deprecated (Logjam-class weakness).
   - Good: main mode rather than aggressive mode, so there is no PSK hash leak. AES-256/SHA-384 was chosen.
5. **Sales signals**: weak.
   - `isakmp.vendor_ids` contains the racoon VID → legacy VPN.
   - A future rule could parse `opts.raw` for Group=1/2 or DES/3DES.
   - Low value here because of the `org` "Home clients".
6. **Fit**: **mostly noise** (consumer ISP pool). Not a honeypot.

---

## Record 6 — 221.162.30.36:7777/udp — Satisfactory (Coffee Stain) dedicated game server, idle, on a Korea Telecom consumer line

### Keys
- **data**: `Satisfactory Server: Status: idle, Version: 513885, Flags: 0, Name: ` (an empty server name).
- **product** Satisfactory, **version** 513885: the game's build/changelist number from the server's Lightweight Query API, a UDP status ping. Status "idle" means no players or session loaded.
- **port** 7777 (Satisfactory's default game and query port), **transport** udp, **_shodan.module** `satisfactory-udp`, **_shodan.region** `na`.
- **opts** {}. **hostnames/domains** [].
- **location**: Jeju City, KR. **org/isp** Korea Telecom, **asn** AS4766.
- **os** null.
- **udp.fp** `u1_64_df`. **udp.raw** decoded: total length 69, IP-ID 0x0e3c (non-zero, so the IP-ID is randomised or incrementing), DF, TTL **49** (initial 64), UDP length 49.
- **hash** -1389293081. **ip** 3718389284.
- No `tags`, `cpe`, `vulns` or `tcp`.

### Analyst inference
1. **What it is**: a **Satisfactory dedicated game server**, probably a gamer's PC or home server.
2. **Who owns it**: an individual on KT residential broadband. **Confidence: none.**
3. **Type and size**: a home user.
4. **Posture**: a game server is harmless by itself. The 1.0 server API on 7777/TCP has admin endpoints, but that is out of scope.
5. **Sales signals**: none. Rule: exclude `_shodan.module` in {game protocol modules} or `product` in a gaming list.
6. **Fit**: **noise**.

---

## Record 7 — 77.242.142.164:80 — TP-Link ISP-edition home gateway (Aginet/Tether firmware) with its login page exposed over plain HTTP on an Italian WISP (HAL Service / "WiC")

### Keys
- **data**: HTTP 200 with no Server header. Headers: `X-Frame-Options: SAMEORIGIN` (sent **twice**), `Content-Security-Policy: frame-ancestors 'none'`, `Set-Cookie: JSESSIONID=deleted; Expires=1970…; HttpOnly` (a logout-style cookie clear), `Content-Length: 84136`.
- **http.html** (90 KB, saved to `decoded/b03_r7_html.html`): a TP-Link-style login page. Evidence:
  - CSS/JS: `jquery.tpInput.css/js`, `tpEncrypt.js`, `encrypt.js`, `cryptoJS.min.js`, `oid_str.js` and `gdprProxy.js`. The client-side RSA/AES login encryption is TP-Link's "GDPR" scheme.
  - Footer: "TP-Link Corporation Limited, All rights reserved".
  - App links: **TP-Link Aginet** (`com.tplink.aginet`, the app for TP-Link's *ISP-supplied* xDSL/xPON/LTE gateways) and **TP-Link Tether**.
  - Feature flags: `INCLUDE_AGINET_APP_V`, `INCLUDE_CLOUD`, `INCLUDE_CHGINIT_PWD` (force change of initial password), `INCLUDE_FORBID_LOGIN_TIME` (lockout), `INCLUDE_MIN_PASSWD_LEN`, `INCLUDE_SSL`, `INCLUDE_USER_RESTRICTION`, `INCLUDE_WEB_PWD_CHECK_CONTROL`, `INCLUDE_DIGI`.
  - Chinese developer comments (`//控制普通登录是否有用户名`, "controls whether normal login has username").
  - The model name is injected at runtime (`modelName`), so it is not in the static HTML.
- **http.html_hash** 462567201, **dom_hash** -1985815525. **title/title_hash** null, because the title is set by JS.
- **http.components** jQuery 1.8.3, **components_hash** 1758676852. **headers_hash** -642319169. **server/server_hash** null.
- **http.headers.***: `x-frame-options` merged as "SAMEORIGIN, SAMEORIGIN", CSP, set-cookie, connection keep-alive, content-type.
- **http.status** 200, **host** is the IP, **location** /, **redirects** []. robots/sitemap/securitytxt are null.
- There is no favicon key, although the HTML references `../img/favicon.ico`. Shodan did not fetch it, which is a gap.
- **cpe/cpe23** `jquery:jquery:1.8.3` and **`oracle:jre`**. The JRE CPE is a **false inference from the JSESSIONID cookie**: it is a C-based embedded httpd, not Java. **cpe23_hash** 1168537117.
- **product**: **absent**, so Shodan failed to identify TP-Link. **os** null.
- **opts** {}. **port** 80, **transport** tcp, **_shodan.module** http.
- **hostnames** `host-77-242-142-164.mywic.eu`, **domains** mywic.eu. This is an ISP-generated PTR; "WiC" is HAL Service's retail brand.
- **location**: Milan, IT. **org/isp** HAL Service SpA, **asn** AS44092.
- **tcp.raw** decoded: TTL 57 (initial 64, 7 hops), DF, IP-ID 0, window 28560, MSS **1440**, SACK, TS, NOP, WS=5. That is an embedded Linux stack.
- **link** `IPIP or SIT` (MSS 1440): the CPE traffic is tunnelled, which fits a WISP or FWA backhaul.
- **uptime** 2452 min ≈ **1.7 days** (100 Hz). A recent reboot is typical of consumer CPE (power cycles, ISP pushes).
- **hash** -495361404. **ip** 1307741860.
- **vulns**: 6 CVEs, all **jQuery 1.8.3 XSS** (CVE-2020-11022/11023, 2019-11358, 2015-9251, 2012-6708, 2020-7656).
  - All are medium, CVSS 6.1–6.9, max 6.9.
  - Max EPSS is 0.992 (CVE-2020-11022).
  - **KEV**: CVE-2020-11023 (ransomware "Unknown").
  - All are `verified:false`. They are client-side library CVEs that matter little on a router login page. The **real risk is the router firmware itself, which Shodan does not assess**.

### Analyst inference
1. **What it is**: a **TP-Link ISP-variant home gateway** (Aginet-family: Archer VR/VX/XC/EX series xDSL/GPON/FWA) with its **web admin login on WAN port 80 over HTTP**. Shodan's `product` is missing and the `cpe` (oracle:jre) is wrong.
2. **Who owns it**: a HAL Service/WiC subscriber. The ISP probably enables remote management deliberately. **Confidence: none** for the end user.
3. **Type and size**: home or SOHO broadband.
4. **Posture**:
   - Bad: admin UI on WAN over plaintext HTTP. TP-Link CPEs have a steady stream of KEV-class bugs and are botnet targets (Mirai variants, CVE-2023-1389 class). jQuery 2012-era.
   - Good: forced initial-password change, lockout and min-length flags, and client-side encryption.
5. **Sales signals**: weak for the end user. This is an *ISP-level* finding: "ISP X exposes N thousand CPE admin panels". That could be a sale to the **ISP**, but it is not a per-customer lead. Detect it with `http.html` contains `tpEncrypt.js` / `com.tplink.aginet`, plus `port in (80,8080)`, plus `org` being an ISP.
6. **Fit**: **noise** as an SMB lead, but useful as an ISP-aggregation insight.

---

## Record 8 — 76.135.27.129:8443 — ASUS ZenWiFi XT8 home mesh router (ASUSWRT) with WAN-side web admin on 8443, Comcast residential, Sammamish WA

### Keys
- **data**: `HTTP/1.0 200 OK`, `Server: httpd/3.0` (the ASUSWRT httpd), X-Frame-Options, X-XSS-Protection, `Connection: close`.
- **http.html**: `<script>window.top.location.href='/Main_Login.asp';</script>`. `Main_Login.asp` is the ASUSWRT signature. **html_hash** -1161513703, **dom_hash** -1830446565.
- **http.title/title_hash** null. **status** 200. **location** /, **redirects** [], **host** is the IP.
- **http.server** `httpd/3.0`, **server_hash** 1214839680. **headers_hash** -1233481120.
- **http.components** "Apache HTTP Server". This is **wrong**: Wappalyzer mis-matched "httpd". **components_hash** -2135087714.
- **cpe/cpe23** `apache:http_server`, which inherits the same false positive. **cpe23_hash** -1804754774.
- robots/sitemap/securitytxt are null, and there is no favicon key.
- **product** `ASUS Wireless Router ZenWiFi AX`. It is correct in family, and the cert names the exact model XT8. **os** `ASUSWRT`.
- **ssl.cert**: a per-device CA. Subject `C=US, CN=ZenWiFi_XT8-2C50 Server Certificate, O=ZenWiFi_XT8-2C50`. Issuer `CN=ZenWiFi_XT8-2C50 Root Certificate 20231231160036, O=ZenWiFi_XT8-2C50_CA`.
  - "2C50" is the last 2 bytes of the router's MAC, used as the default SSID suffix.
  - Valid 2026-05-17 → **2046**-05-18 (20 years). RSA-2048 with sha256. X.509 v3, CA:FALSE, EKU serverAuth, SKI/AKI. Serial 17C2D16B….
  - **SAN**: IP 192.168.50.1 (ASUS default LAN), IP 76.135.27.129 (the WAN IP itself), **`BEA25A31D2258DF9C1A8F1DB7E681FA58.asuscomm.com`** (the ASUS DDNS name, a hashed form), plus router.asus.com, asusrouter.com, zenwifi.net, expertwifi.net and other ASUS local names.
  - The cert was regenerated on 2026-05-17, probably after a firmware update or reset. The root was created 2023-12-31 16:00:36.
- **mac** `{"20:23:12:31:16:00": null}`. **This is a parser artefact**: Shodan extracted "20231231160036" from the issuer CN (the root-cert timestamp) and formatted it as a MAC. It is not a real MAC and should be discarded.
- **ssl.versions** `[]` (not enumerated).
- **ssl.tlsext** lists supported_versions and key_share **twice**, and **handshake_states** shows two ClientHello/ServerHello rounds. That is a TLS 1.3 **HelloRetryRequest**: the server wanted a different key-share group.
- **cipher** TLS_AES_256_GCM_SHA384 / TLSv1.3. **jarm** 3fd3fd0003fd3fd00042d42d000000020120996177a65431cde640fa58d2e8, **ja3s** 1769b01a….
- **alpn** [], **acceptable_cas** [], **ocsp** {}, **trust.revoked** false, browser null. **chain_sha256** has one entry.
- **opts** {}. **port** 8443 (ASUSWRT's default "Web Access from WAN" HTTPS port), transport tcp, **_shodan.module** https.
- **hostnames/domains** [].
- **location**: Sammamish, WA. **org/isp** Comcast Cable Communications, **asn** AS7922.
- **tcp.raw** decoded: TTL 54 (initial 64), DF, IP-ID 0, window 28960, MSS 1460, SACK, TS, NOP, WS=6. That is a Linux stack.
- **uptime** 8129 min ≈ 5.6 days (1000 Hz).
- **link** Ethernet or modem.
- **hash** -1784109558. **ip** 1283922817.
- No `vulns` (no firmware version), and no `tags` (the cert is not flagged self-signed because it is issued by a device CA).

### Analyst inference
1. **What it is**: an **ASUS ZenWiFi AX (XT8) mesh router** with "Web access from WAN" enabled on 8443.
2. **Who owns it**: a residential Comcast subscriber in Sammamish, WA (an affluent Seattle suburb, home of many tech workers). **Confidence: none** for a business. It could be a work-from-home exec, but nothing ties it to a company.
3. **Type and size**: a home user or prosumer.
4. **Posture**: remote admin exposed. ASUS routers had KEV-listed issues and the 2025 "AyySSHush" botnet campaign that backdoored thousands of ASUS routers via exposed admin. TLS 1.3 and a recent cert regeneration suggest someone updates it.
5. **Sales signals**: none for B2B, though a consumer or home-office security product could use them. Exclude via `os=="ASUSWRT"` plus a residential `org`.
6. **Fit**: **noise**. Not a honeypot.

---

## Record 9 — 2.181.48.4:37777 — Dahua DHI-XVR5216AN-S2 16-channel XVR (CCTV DVR), firmware 3.218, exposed DVRIP port, Iran (TCI ADSL)

### Keys
- **data**: `Dahua DHI-XVR5216AN-S2: Firmware Version: 3.218.0000001.4, Serial Number: 3L0805EPAZ53D97`.
- **opts.raw**: `b4 00 00 68 10 00 00 00 08 …` followed by ASCII `3.218.0000001.4\0`. This is the Dahua **DVRIP** binary response header (0xb4 = reply to a system-info request) with the firmware version string. The serial comes from a second query.
- **dahua.serial_number** `3L0805EPAZ53D97`: the device serial, which is unauthenticated info disclosure. Dahua serials are also used for P2P cloud ("Easy4ip") pairing.
- **product** `Dahua DHI-XVR5216AN-S2`: a 16-channel penta-brid (HDCVI/AHD/TVI/CVBS/IP) 1U XVR. **version** 3.218.0000001.4.
- **port** 37777 (Dahua's private TCP service port), transport tcp, **_shodan.module** `dahua-dvr`, **_shodan.region** na.
- **os** `Linux 3.x`.
- **hostnames/domains** []. **location**: Shiraz, IR.
- **org** `Internet Provider for ADSL users`, **isp** Iran Telecommunication Company PJS, **asn** AS58224.
- **tcp.raw** decoded: TTL 45 (initial 64, about 19 hops), DF, IP-ID 0, window 14480, MSS **1404** (PPPoE/ADSL), SACK, TS, NOP, WS=6. It is Linux, consistent with `os`.
- **uptime**: absent, even though TS is present (TSval 9347795 → about 26 h at 100 Hz). Shodan did not compute it for this module.
- **hash** -1045017871. **ip** 45428740.
- No `tags`, `cpe`, `vulns` or `http`.

### Analyst inference
1. **What it is**: a **Dahua 16-channel CCTV XVR**, a mid-range unit used by shops, offices and small sites. The 3.218 firmware family (around 2019–2021) is in the range affected by **CVE-2021-33044/33045 (auth bypass, both CISA KEV)**. Shodan attaches **no vulns** because it has no CPE mapping for Dahua, so a naive vuln filter misses this entirely.
2. **Who owns it**: a small business or property in Shiraz using TCI ADSL. **Confidence: none.**
3. **Type and size**: a small business (16 cameras: a shop, warehouse or apartment block).
4. **Posture**: bad. DVRIP is exposed to the internet, the serial is disclosed, the firmware is old, and the device belongs to a product line heavily targeted by botnets.
5. **Sales signals**: in general, "exposed DVR/NVR with known-KEV firmware" is a strong physical-security and IoT signal (`product` starts "Dahua", `version` < patched, `port==37777`). Detect via `_shodan.module=="dahua-dvr"` and `dahua.serial_number` present, then map `version` to the KEV list yourself.
6. **Fit**: **not sellable**. Iran is under US/EU/UK sanctions, so geography must be a hard filter (`location.country_code in SANCTIONED`). Otherwise this would be a decent SMB signal. Not a honeypot.

---

## Record 10 — 3.11.68.121:7002 — Probable honeypot/decoy on AWS EC2 London: a cloned "Opengear Management Console" login (Huntsman banner) behind a fake IBM HTTP Server 2.0.47/Win32/PHP 5.0.4 header

### Keys
- **data**:
  - `HTTP/1.1 200 OK`.
  - `Server: IBM_HTTP_Server/2.0.47.1-PK01070 Apache/2.0.47 (Win32) PHP/5.0.4` (2003–2005 era software).
  - `Last-Modified: Mon, 09 Oct 2017 13:02:42 GMT`.
  - `Content-Length: 6218`, `Content-Type: text/html`.
- **http.title** `Opengear Management Console`, **title_hash** 431885090.
- **http.html** (6.4 KB): an Opengear (serial console server / out-of-band management appliance) login page.
  - The MOTD is a corporate legal banner: "This system is restricted solely to **Huntsman** authorized users… Huntsman may provide the evidence… All users must comply with Huntsman company policies regarding the protection of Huntsman information assets". Huntsman Corporation is a NYSE-listed chemicals manufacturer.
  - The form has username plus "Password/Passcode" (passcode suggests RSA SecurID/RADIUS), with `csrf_token` = "init". The footer reads "© Opengear 2021".
  - **Every internal link is URL-encoded as a filename**: `css/management.css%3Fv=2841595935.css` and `index.html%3Fform=login&action=logout.html`. That is the artefact of a **website mirroring tool** (wget `--adjust-extension` / HTTrack), which saves `?query` as a literal `%3F…` filename. The page is a static copy of a real Opengear UI, not the live CGI.
  - **html_hash** 827167093, **dom_hash** 318196464.
- **http.favicon**: a 16×16 32-bit ICO from `/pixmaps/fav.ico`, decoded to `decoded/b03_r10_favicon.ico` and `.png`. Viewed, it is a dark-grey and light-grey rounded shape with a small blue-violet accent, consistent with Opengear's logo mark. **favicon.hash** 1012948051. Pivoting on it plus the title would separate genuine Opengear devices (ARM Linux, lighttpd/own httpd) from clones.
- **http.server** as above, **server_hash** -713208789. **headers_hash** -369474000.
- **http.components**: IBM HTTP Server 2.0.47.1, Windows Server, PHP 5.0.4, Apache 2.0.47. **components_hash** -436227716.
- **http.status** 200, **location** /, **redirects** [], **host** is the IP. robots/sitemap/securitytxt are null.
- **product** `IBM HTTP Server`, **version** `2.0.47.1-PK01070`, **info** `Derived from Apache/2.0.47 (Win32) PHP/5.0.4`. **cpe/cpe23** Apache 2.0.47, IBM HTTP Server 2.0.47.1(-PK01070), PHP 5.0.4. **cpe23_hash** 1479332985.
- **tags** `["cloud","eol-product"]`. **cloud.provider** Amazon, **cloud.service** EC2, **cloud.region** eu-west-2.
- **port** 7002 (WebLogic's default SSL/admin port, served here as plain HTTP). **_shodan.module** `auto`: the protocol was auto-detected on a non-standard port.
- **hostnames** `ec2-3-11-68-121.eu-west-2.compute.amazonaws.com`, **domains** amazonaws.com (a generic AWS PTR).
- **location**: London, GB. **org** Amazon Data Services UK, **isp** Amazon.com, Inc., **asn** AS16509.
- **os** null.
- **tcp.raw** decoded: TOS 0x20, **TTL 248 (initial 255)**, DF, IP-ID 0, window **62643**, MSS 1460, SACK, TS, NOP, **WS=7**. **tcp.fp** `t1_255_62643_7_MSTNW_df,id0,tos20`. An initial TTL of 255 is **not Windows** (128): it points to Solaris/AIX, some network appliances, or a userspace/tuned honeypot stack. That flatly contradicts the "(Win32)" Server header.
- **uptime** 14375 min ≈ 10 days (1000 Hz).
- **link** Ethernet or modem.
- **hash** -698270137. **ip** 51070073.
- **opts** {}.
- **vulns**: **496 CVEs**, all `verified:false`.
  - Bands: 93 critical, 169 high, 214 medium, 20 low. Max CVSS 10.0.
  - By component: about 382 PHP and about 110 Apache.
  - Max EPSS is 0.99999 (CVE-2021-40438, Apache mod_proxy SSRF, **KEV, ransomware Known**).
  - Other KEV: CVE-2012-1823 (PHP-CGI argument injection, EPSS 0.99998).
  - The CVE years span 2001–2026, including 2024–2026 Apache 2.4.x-only bugs (e.g. CVE-2026-28780 mod_proxy_ajp, CVE-2025-58098, CVE-2024-40898) and CVE-2024-3566 (BatBadBut).
  - Several are **impossible on 2.0.47**. CVE-2021-40438 affects 2.4.x mod_proxy UDS, so Shodan's version-range matching is sloppy for very old versions ("through 2.4.66" is treated as including 2.0.x).
  - CVE-2026-93546 has an unusually high sequence number. Treat it with caution.

### Analyst inference
1. **What it is**: most likely a **honeypot or deception decoy**, either a researcher's or threat-intel sensor or a corporate deception-tech lure. The contradictions:
   - a Win32 IBM HTTP Server from 2003 serving a 2021 Opengear UI (Opengear runs embedded Linux);
   - a TTL-255 stack that is not Windows;
   - links in mirror-tool format, which means a static scrape;
   - a `Last-Modified` of 2017 for a page footered 2021;
   - a WebLogic port with plain HTTP;
   - an AWS EC2 host;
   - a server string engineered to "light up" ~500 CVEs including KEV items. That is classic bait.

   Real Opengear appliances are not EC2 instances (Opengear has a virtual Lighthouse, but not the console-server UI on Windows). Shodan's `product` (IBM HTTP Server) is literally what the banner says, but almost certainly fake.
2. **Who owns it**: the Huntsman text is **copied content, not proof of ownership**. The cloned page names Huntsman, which means either (a) Huntsman's own deception program is impersonating its OOB gear (possible: large enterprises do deploy decoys), or (b) a third party scraped a real Huntsman Opengear page (which itself implies that one was once internet-exposed). **Attribution confidence for Huntsman: low.** For "AWS-hosted decoy": medium-high.
3. **Type and size**: if it is Huntsman's, it is a large enterprise (more than 6k employees) with a mature security program. That makes it a poor "needs help" lead.
4. **Posture**: not meaningful, since the 496 vulns are an artefact of a fake header.
5. **Sales signals**: **this is a trap for naive scoring**. Rule: down-rank when the `http.server` OS claim conflicts with `tcp.fp` initial TTL (Win32 vs 255/64), when `cloud.provider` is set together with an appliance title (Opengear, console server, firewall), when `len(vulns)` > 300 on an "eol-product" in the cloud, or when `http.html` contains `%3F` in href/src (a mirrored page). Also never put customer names scraped from banner text into outreach without corroboration from cert, PTR or NTLM.
6. **Fit**: **noise or honeypot** (exclude). The Huntsman mention could at most seed a separate, verified-enrichment lead.

---

## Batch-level analysis

### (a) Recurring patterns
- **ISP/cloud `org` dominates.** In 10 of 10 records `org` is an access or cloud provider: Charter reseller, Verizon, Alibaba, Turkcell, Orange, KT, HAL, Comcast, TCI and AWS. The real customer only surfaced in R1 (from NTLM, PTR and cert) and partly in R2 (PTR).
- **Exposed management planes** are the most common risk class: SonicWall admin (R2), TP-Link router admin (R7), ASUS admin (R8), Dahua DVRIP (R9), a lighttpd admin redirect (R4), and the cloned Opengear console (R10).
- **Linux embedded stacks.** Most devices show initial TTL 64, window 28960 / 14480, the option order MSTNW and IP-ID 0. The only Windows (TTL 128) is R1. R3 and R10 have odd stacks (anti-DDoS SYN proxy; TTL 255).
- **Vendor-default certificates.** SonicWall factory cert CN 192.168.168.168 (R2), the ASUS per-device CA (R8), and the Alibaba "gaofang"/"www.notexist.com" placeholder (R3). Only R1 has a real public CA cert, and it is the only record with high attribution.
- **Shodan `vulns` appears only for web stacks with clean CPE versions** (R1, R7, R10). The devices with the most real-world exploitable risk (SonicWall R2, Dahua R9, TP-Link R7 firmware, ASUS R8) have **zero or irrelevant** vulns.

### (b) Hidden signals a naive reader would miss
1. **NTLM leakage = free company attribution.** `ntlm.dns_domain_name`, `netbios_computer_name` and `fqdn` named the City of Newark Fire Department, while `org` said "AlphaLink Technologies".
2. **`uptime` reveals patch hygiene.** A 149-day uptime on a Windows server means no monthly patching. Conversely, the SonicWall's 22-day uptime hints at a recent update.
3. **Default-cert CN values are configuration-maturity tells**: `192.168.168.168` (SonicWall) and `192.168.50.1` (ASUS) in the SAN.
4. **Honeypot tells live in cross-field contradictions**: `http.server` "Win32" vs `tcp.fp` TTL 255, appliance title on `cloud.provider=Amazon`, mirror-style `%3F` URLs, and `Last-Modified` older than the footer year. The 496 "vulns" and 2 KEVs on R10 would make it the #1 lead under naive scoring, and it is the worst lead.
5. **Missing vulns ≠ safe.** R9's Dahua 3.218 firmware is in KEV-listed CVE-2021-33044 territory, and R2 is Gen7 SonicOS (Akira's favourite), yet both have no `vulns` key. A product/version → KEV mapping of our own is needed.
6. **Wrong Shodan fields**: `cpe oracle:jre` from a JSESSIONID cookie (R7), "Apache HTTP Server" for ASUS `httpd/3.0` (R8), `link: DSL` for an Alibaba anti-DDoS node (R3), `mac` fabricated from a cert timestamp (R8), and `product: IBM HTTP Server` on a decoy (R10).
7. **`_shodan.options.referrer`** (R2) shows the record was a follow-up scan, so other ports on the host are open and worth joining.
8. **The device clock** (`http.headers.date` = 1955 in R4) is an unmanaged-embedded-device tell.
9. **The TCP SYN-ACK option layout** identifies scrubbing and anti-DDoS front ends (R3: window 2880 + 14 NOPs, no TS), so those records can be dropped as infrastructure.

### (c) Key usefulness
**(i) Company attribution**
- Most useful: `ntlm.*` (R1); `ssl.cert.subject.CN`/SAN when publicly issued (R1); `hostnames` when the PTR is customer-set rather than ISP-pattern (R1 `nfd.newarkohio.net`, R2 `omngateway.net`); `http.html` banners and titles (R10, though they can be faked).
- Least useful: `org`/`isp`/`asn` (always the ISP here), `location` (city only), ISP-pattern PTRs (`*.static.orange.es`, `host-*.mywic.eu`, `ec2-*`), `ip`, `hash`, `_shodan.*`.

**(ii) Need for security**
- Most useful: `tags` (eol-os, eol-product, self-signed); `vulns[*].kev` + `ransomware_campaign` + `epss` (only when the version match is credible); `product`/`http.title`/`favicon.hash` identifying an exposed management UI; `ssl.versions` (legacy TLS); `ntlm` presence on the internet; `uptime`; `ssl.cert.subject.CN` defaults; `isakmp` transform (weak DH).
- Least useful: `http.components` jQuery CVEs, `vulns` count alone (inflated by R10's decoy, or by Office CVEs on SharePoint in R1), `ssl.jarm`/`ja3s` alone (good for clustering, not for need), `link`, `os` (often null).

### (d) Data-quality issues
- `vulns.*.references` lists are **duplicated** (each URL appears twice), which bloats records to 140 KB–1.4 MB. Strip them when ingesting.
- Version-range CVE matching is over-inclusive: Apache 2.4-only CVEs are attached to 2.0.47, and Word CVEs to SharePoint. `verified` is always false.
- `mac` was fabricated from a cert CN timestamp (R8).
- `cpe` false positives (oracle:jre in R7, apache in R8). `product` is missing on R7 even though the HTML is clearly TP-Link.
- `ssl.versions` is empty (not enumerated) on R2 and R8, so absence of a legacy-TLS flag ≠ secure.
- `ssl.tlsext` contains duplicate entries after a HelloRetryRequest (R8).
- `ssl.trust.browser` is null everywhere.
- `link` is heuristic and was wrong for R3.
- `uptime` is missing for R9 despite a TCP timestamp. `uptime` depends on Shodan's Hz guess.
- `_shodan.region` is an empty string on R4.
- `tcp.mptcp` claims support while the stored SYN-ACK shows no MPTCP option (R3).
- `http.headers` merges repeated headers (`x-frame-options: SAMEORIGIN, SAMEORIGIN`, `www-authenticate`).
- `location.area_code` is always null.
- Favicons were not fetched for R7 even though one is referenced.
- One suspicious CVE ID (CVE-2026-93546) should be validated against NVD before use.
- The scrubbed `tcp.raw` format (IPs, ports and seq removed) is undocumented, and I had to reverse-engineer it: 12 B IP header + 8 B TCP tail + options.
