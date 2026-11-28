# Batch 09: exhaustive record analysis (10 Shodan banners)

Source: `exploration/pilot/batches/batch_09.jsonl`. Scan window is 2026-11-27 00:59 to 01:06 UTC.
Helper scripts: `pilot/dump09.py` (recursive key dump) and `pilot/tcpdec09.py` (tcp.raw decoder).
Decoded artifacts are in `pilot/decoded/`: `b09_r5_favicon.{ico,png,_big.png}`, `b09_r8_favicon.*`, `b09_r9_favicon*.png` and `b09_r3_cert{0,1,2}.pem`.
Everything here is passive. Nothing was fetched from any host.

## Common-field glossary (applies to every record; per-record sections give values plus anything record-specific)

| Key | Meaning |
|---|---|
| `ip` / `ip_str` | The IPv4 address as a 32-bit int and as a dotted string. They are redundant. |
| `port`, `transport` | The listening port and L4 protocol. Every record in this batch is TCP. |
| `timestamp` | When the Shodan crawler collected the banner (UTC, no tz suffix). |
| `hash` | A Shodan 32-bit hash of the `data` field. Use it to dedupe and detect change: the same hash across scans means the banner is unchanged. It is not a security indicator. |
| `data` | The raw banner text. For HTTP it holds the response headers, and some modules append a parsed summary. |
| `opts` / `opts.raw` | Module-specific extras. `raw` is the hex of the raw protocol reply. `{}` means nothing extra was kept. |
| `org` / `isp` / `asn` | Registry (WHOIS/RIR) data for the netblock. `org` is the most specific registered holder and is often just an ISP customer-block label. |
| `hostnames` / `domains` | Reverse-DNS (PTR) names and their registrable domains. Some come from cert names (see R3). `[]` means no PTR record. |
| `location.*` | IP geolocation: city, country, region, lat/long and `area_code` (US-only phone area code, null elsewhere). It is ISP-level and often snaps to a capital or PoP. |
| `os` | Shodan's OS guess. It was null in 9 of 10 records and wrong in the remaining one. |
| `product` / `version` / `info` / `devicetype` / `cpe` / `cpe23` / `cpe23_hash` | Shodan's fingerprint output. The CPEs drive `vulns` matching, and `cpe23_hash` hashes the CPE list. |
| `tags` | Shodan classifications (`ics`, `honeypot`, `cloud`, `eol-product`, ...). |
| `link` | The link type, inferred from MSS/MTU (for example MSS 1452/1412 gives "DSL", since PPPoE overhead shrinks it). It is a heuristic, not the physical medium. |
| `uptime` | Minutes since boot, estimated from TCP timestamps. It is unreliable on modern Linux, which randomises TS offsets per connection. |
| `tcp.fp` | Shodan's passive TCP fingerprint: `t1_<initTTL>_<window>_<wscale>_<option order>_<flags>`. In the option order M=MSS, S=SACK, T=TS, N=NOP, W=WS, E=EOL. |
| `tcp.raw` | Hex of the SYN-ACK. The observed layout is the first 12 bytes of the IPv4 header (addresses stripped), then the TCP header from the data-offset byte (ports/seq/ack stripped), then options. `tcpdec09.py` decodes it. |
| `_shodan.id` | A unique banner ID. |
| `_shodan.crawler` | The crawler node hash. R3 and R10 share one. |
| `_shodan.module` | The probe used (`auto` means protocol autodetected on a non-standard port). |
| `_shodan.region` | Crawler region (`na` / `eu` / empty). |
| `_shodan.ptr` | Present when a PTR lookup was done. |
| `_shodan.options` | Scan options, empty `{}` everywhere here. |
| `http.*_hash` | `title_hash`, `html_hash`, `dom_hash`, `headers_hash`, `server_hash`, `components_hash`, `robots_hash`, `sitemap_hash`, `securitytxt_hash` and `favicon.hash` are Shodan hashes (mmh3 for favicon) used to cluster identical pages, products and templates across the internet. A value of 0 means an empty input, and null means the resource was absent. |
| `http.robots` / `sitemap` / `securitytxt` | Contents of /robots.txt, /sitemap.xml and /.well-known/security.txt. null means not found. security.txt was absent on every web host in this batch. |
| `http.redirects` | The redirect chain followed. `http.location` is the final path. |
| `http.components` | Wappalyzer-style technology detection. |
| `http.waf` | The detected WAF/CDN. |
| `vulns.<CVE>.*` | Fields are `cvss`, `cvss_version`, `cvss_v2`, `epss`, `ranking_epss` (percentile), `summary`, `references` and `verified`. They are matched from the CPE/version, not tested (`verified:false` everywhere). No record in this batch has `kev` or `ransomware_campaign` keys. |

---

## Record 1 — 117.56.152.145:9600 — Omron CJ2M-CPU31 PLC (FINS/TCP), exposed on Taiwan's Government Service Network

### Keys
- `data`: the parsed FINS "Controller Data Read" reply. It contains Response Code Success(0), Controller Model CJ2M-CPU31, Controller Version 02.00, Program Area Size 10 (10K steps), IOM Size 23, DM Words 32768, Timer/Counter 8, Expansion DM 1 bank, Steps/Transitions 0 (no SFC program) and No memory card. The PLC answered an unauthenticated read of its identity, which FINS has no authentication to prevent.
- `opts.raw` = `46494e53 00000010 00000001 00000000 000000ef 0000000b`. Decoded, this is the "FINS" magic, length 16, command 1 (node-address-data send, server to client), error 0, client node 0xEF (239, assigned to Shodan) and server node 0x0B (11). The PLC's FINS node number is 11.
- `port` 9600 is the standard Omron FINS/TCP port. `transport` is tcp.
- `hostnames` = `117-56-152-145.hinet-ip.hinet.net`, `domains` = `hinet.net`. This is a generic Chunghwa Telecom HiNet PTR record and says nothing about the customer.
- `timestamp` is 2026-11-27T01:00:00.
- `location`: Taipei, TW, region 04, 25.05306/121.52639. `area_code` is null (non-US). The coordinates are city-centre and ISP-level.
- `org` = "Government Service Network (GSN)". This is the actual registered customer label. GSN is Taiwan's government backbone, operated by Chunghwa Telecom.
- `isp` = "Data Communication Business Group" (Chunghwa Telecom's data division). `asn` is AS4782, which I believe is the GSN ASN.
- `os` = "Linux 2.4-2.6". This is almost certainly wrong. The TCP fingerprint below is a tiny RTOS stack, not Linux. The Omron EtherNet/IP port on a CJ2M is not Linux.
- `product` = CJ2M-CPU31 and `version` = 02.00. Both are correct and come straight from the FINS reply. CJ2M "unit version 2.0" is a roughly 2011–2013 era CPU. There is no `cpe` field, so Shodan matched no vulns at all.
- `hash` = 97958265.
- `tags` = [`ics`]. This is a reliable, high-value tag.
- `ip` = 1966643345.
- `tcp.fp` = `t1_32_m4_-_M_tos28`. Decoded `tcp.raw`: TTL 14 (initial 32, so about 18 hops), no DF, IP-ID 13057 (not zero), window 4096, only option MSS=1024, ToS 0x28. A 32 initial TTL, 4 KB window and 1024 MSS together are the signature of a small embedded RTOS stack, consistent with a PLC Ethernet port.
- `_shodan`: module `omron-tcp` (a dedicated ICS probe), region `na`, crawler 3c3e…, options {}, id 1fc1b0b7…. There is no `ptr` key even though a hostname exists, which is a small inconsistency.
- `transport` tcp. `ip_str` 117.56.152.145. Absent keys: `http`, `uptime`, `link`, `cpe`, `vulns`.

### Analyst inference
1. **What it is:** an Omron CJ2M-CPU31 programmable logic controller, an industrial controller running a physical process (pumps, HVAC, building automation, water, lab or plant equipment). It is reachable directly over FINS/TCP 9600 with no VPN in front. Evidence: `_shodan.module`, `data`, `opts.raw`, `tags`, `tcp.fp`. Shodan's `os` is wrong, and the missing `cpe` hides known Omron advisories. I recall, for example, CJ2M cleartext-password advisories (ICS-CERT 2015), and FINS itself is unauthenticated read/write by design.
2. **Owner:** some Taiwanese government body or government-connected facility on GSN. `org` is the real network customer, not just an ISP, but the specific agency is unknown. Attribution confidence: **high for sector (public sector, Taiwan); low for the specific entity**.
3. **Type/size:** public-sector or utility-style operator. A single small PLC suggests a site-level installation, such as a building, pumping station or campus facility.
4. **Posture:** critical. Anyone can read memory or areas, change PLC mode (RUN/PROGRAM) and write DM words via FINS. It runs legacy firmware. Nothing good is visible.
5. **Sales signal:** very strong need (OT exposure is a top-tier finding). Rule: `tags contains "ics"` OR `_shodan.module in {omron-tcp, s7, modbus, bacnet, dnp3, ethernetip}` OR `port in {9600, 502, 102, 44818, 47808, 20000}`. Boost when `org` is not a generic ISP label. The buyer, however, is a government entity, which is a public-sector / OT-specialist sale.
6. **Fit:** a real operational asset, not a honeypot (no honeypot tag, coherent fingerprint, RTOS TCP stack). It is a plausible buyer but a gov/OT-procurement motion, and you can't name the entity without further enrichment.

---

## Record 2 — 8.215.12.103:9758 — Multi-fingerprint HONEYPOT on Alibaba Cloud Jakarta (fake "TR-069 / SDT-CW3B1 router")

### Keys
- `data`: `HTTP/1.1 200 OK`, `Content-Length: 148255`, `Server: CPE-SERVER/1.0 Supports only GET`. The server string mimics a TR-069 CPE connection-request server.
- `opts` {}. `port` 9758 is non-standard, which matches honeypots that listen on many ports.
- `hostnames`/`domains` are [] (no PTR record).
- `timestamp` is 2026-11-27T01:01:43.
- `location`: Jakarta, ID, region JK, -6.21/106.85. `area_code` is null. This matches Alibaba Cloud's Jakarta region (8.215.0.0/16).
- `org` = Alibaba Cloud (Singapore) Private Limited, `isp` = Alibaba (US) Technology Co., Ltd., `asn` = AS45102. These describe the cloud provider, not the tenant.
- `cloud.provider` = Alibaba Cloud. `cloud.region` and `cloud.service` are null, meaning Shodan could not map the IP to a specific region or service.
- `os` null.
- `ip` 148311143. `hash` 1041251288.
- `tcp.fp` `t1_64_t45_7_MSTNW_df,id0,tos20`. Decoded: TTL 45 (initial 64), DF, IP-ID 0, window 65160, MSS 1460, SACK, TS, WS=7. This is a modern Linux (≥4.x) VM.
- `uptime` 18981 minutes (about 13 days).
- `product` = "TR-069 Connection Request Server", `info` = "CPE-SERVER/1.0", `devicetype` = "broadband router". All three come from the fake Server header.
- `http.status` 200, `redirects` [], `location` "/", `host` 8.215.12.103. `robots`, `sitemap` and `securitytxt` are null, and so are their hashes.
- `http.title` = "Login to SDT-CW3B1". This is just the first of **23 `<title>` tags** in one page.
- `http.html` (146,607 chars, 1,450 lines) is a stitched collection of login-page fragments from dozens of products. It includes BigAnt Admin, Laravel Telescope, "SSL VPN Service", RabbitMQ Management, phpinfo, D-Link DIR-842, Zimbra, ConnectWise, Mitel MiVoice, Huawei cloud bastion (云堡垒机), HuaweiCloudWAF, DirectAdmin, CyberPanel, Discuz!, JEECMS, Magento templates, Nomad UI, Wekan, MobSF, Ghost, EPiServer, Sitecom, a Pakedge LuCI favicon path, BMC, Sony Bravia signage and a "SATATYA DVR" installer name. These are the exact strings scanner fingerprint rules (nuclei/Wappalyzer/Shodan) look for.
- `http.components` lists 22 technologies at once: jQuery, ASP.NET, n8n, BEM, CFML, ColdFusion, Django, Rails, Perl, Node.js, Python, Bugzilla 5.0.1, UmiJs, WordPress, jsDelivr, AngularJS, MySQL, PHP, Ruby and Liveinternet. That is impossible on one real server.
- `http.waf` = FortiWeb (Fortinet), also a fake match.
- `http.server` and `headers.*` are as in `data`. The hashes `title_hash`, `html_hash`, `dom_hash`, `headers_hash`, `components_hash` and `server_hash` are useful as a **honeypot cluster signature**: identical html_hash across many IPs means a honeypot fleet.
- `cpe`/`cpe23` hold 15 entries (ColdFusion, AngularJS, Django, FortiWeb, jQuery, ASP.NET, Bugzilla 5.0.1, MySQL, Node.js, Perl, PHP, Python, Ruby, Rails, WordPress). `cpe23_hash` is -1031150141.
- `tags` = [`cloud`, `honeypot`]. Shodan itself flagged it.
- `vulns`: 6 CVEs, CVSS 3.5–10.0. Max EPSS is 0.0915, for CVE-2004-0769 (LHA buffer overflow, CVSS 10). The others are the Bugzilla XSS/info leaks CVE-2015-8508, CVE-2015-8509 and CVE-2016-2803, plus the YUI SWF XSS issues CVE-2010-4207 and CVE-2010-4208. All have `verified:false`, and there are no kev or ransomware fields. The LHA CVE does not even correspond to any listed CPE, which shows how noisy version-matching is. The `references` lists are duplicated (each URL appears twice), which is a data-quality issue.
- `link` "Ethernet or modem".
- `_shodan`: module `auto`, ptr True, region `na`, crawler c2390ff8…, id f42b153d….

### Analyst inference
1. **What it is:** a deception honeypot that serves a page built to trigger as many product fingerprints as possible. Evidence: `tags`, 23 titles, 22 components, 15 CPEs, a cloud VM TCP stack and a random high port. Shodan's product/devicetype ("broadband router") is entirely wrong.
2. **Owner:** an unknown researcher or threat-intel operator renting Alibaba Cloud. Attribution: none.
3. **Type/size:** not applicable.
4. **Posture:** not applicable. The vulns are artifacts.
5. **Sales signal:** none. This record is a trap for naive rules: by vuln count and CVSS 10 it would rank highly. Exclusion rule: `"honeypot" in tags`, OR `len(http.components) > ~10`, OR `len(cpe) > ~8`, OR count of `<title>` in `http.html` > 1, OR `http.html_hash` in a known-honeypot hash list.
6. **Fit:** noise. Must be filtered.

---

## Record 3 — 45.61.137.118:8443 — TLS relay / SNI proxy forwarding to Cloudflare-fronted jsDelivr, on BL Networks (Cloudzy-family) VPS

### Keys
- `data`: `HTTP/1.1 403 Forbidden`, `Server: cloudflare`, `CF-RAY: a60d3668ecc4d5a5-AMS`. The response was generated by Cloudflare's Amsterdam edge, yet the IP 45.61.137.118 is not Cloudflare address space. So this host is relaying the connection to Cloudflare.
- `opts` {}. `port` 8443 (alternate HTTPS).
- `hostnames`/`domains` = `jsdelivr.net`. This is **derived from the certificate, not PTR**, so it is a misattribution: jsDelivr does not own this IP.
- `timestamp` 2026-11-27T01:03:20.
- `location`: Amsterdam NL, NH, 52.37/4.89. `area_code` null.
- `org` "BL Networks NL", `isp` "BL Networks", `asn` AS399629. From my knowledge, BL Networks (AS399629) is the network behind Cloudzy (formerly RouterHosting), a VPS provider that has been publicly reported as heavily used by threat actors and VPN/proxy operators. See R10 (RouterHosting LLC, 45.61.152.1 router-ID, same 45.61.128.0/18 region). Medium confidence on that link.
- `os` null. `uptime` 3928 minutes (about 2.7 days).
- `http.status` 403. `title` "403 Forbidden". `html` is Cloudflare's stock 403 page with the "padding to disable MSIE and Chrome friendly error page" comments. `waf` is Cloudflare. `server` is cloudflare. `components.Cloudflare` is CDN. `location` "/". `redirects` []. `host` is the IP, which is why Cloudflare returned 403: the Host header is an IP, not a zone. `robots`, `sitemap` and `securitytxt` are null. Hashes: title -1030444411, html 1471629837, dom 1239617585, headers -2088197660, server 958142897, components -2130033940.
- `cpe` = cloudflare:cloudflare and `product` = CloudFlare. These are technically what answered, but the misleading part is that Cloudflare is not the host.
- `ip` 759007606. `hash` 727600266. `link` Ethernet or modem. `transport` tcp.
- `tcp.fp` `t1_64_t45_7_MSTNW_df,id0`, TTL 60. This is modern Linux, the relay VM itself. The fingerprint reflects the local TCP stack, while the TLS/HTTP behaviour comes from upstream. That mismatch is itself a proxy indicator.
- `ssl.chain[0..2]` were decoded to `b09_r3_cert*.pem`:
  - Leaf: CN `*.jsdelivr.net`, SAN {`*.jsdelivr.net`, `jsdelivr.net`}. Issued by Sectigo Public Server Authentication CA DV R36. Valid 2026-10-16 to 2027-05-02 (198 days, within the 200-day max lifetime in force since March 2026). The scan falls 42 days into validity, so the cert is not expired (`expired:false`). It uses RSA 2048 (`pubkey.bits` 2048, `type` rsa) and sha256WithRSA, and it is not self-signed.
  - Intermediate: Sectigo DV R36, RSA 3072, sha384, valid 2021–2036.
  - Root: Sectigo Public Server Authentication Root R46, cross-signed by USERTrust RSA, RSA 4096, valid 2021–2038.
- `ssl.chain_sha256` holds 3 fingerprints. [0] equals `cert.fingerprint.sha256` (4191f864…). `fingerprint.sha1` is 81568ff2….
- `ssl.cert.serial` = 5.734629003735419e+37, a **float, so precision is lost**. The exact serial is in `ssl.ocsp.certificate_id.serial_number` = 2B247E6451A6395F281C0E8BB90E5123.
- `ssl.cert.version` 2 means X.509 v3. `issued`/`expires` are as above. `sig_alg` sha256WithRSAEncryption. `issuer.{C,O,CN}` = GB / Sectigo Limited / DV R36. `subject.CN` is the wildcard.
- `ssl.cert.extensions` (all decoded):
  - AKI 68C01216…
  - SKI 6FA1221C…
  - keyUsage (critical) = digitalSignature + keyEncipherment
  - basicConstraints (critical) = CA:FALSE
  - EKU = serverAuth + clientAuth
  - certificatePolicies = Sectigo 1.3.6.1.4.1.6449.1.2.2.7 + CA/B DV 2.23.140.1.2.1, so the cert is **DV** and carries no organisation name
  - AIA = crt.sectigo.com / ocsp.sectigo.com
  - SAN as above
  - ct_precert_scts = embedded CT SCTs
- `ssl.cipher` TLSv1.3 / TLS_AES_256_GCM_SHA384 / 256 bits.
- `ssl.versions` [] means Shodan did not enumerate supported versions, so this is unknown, not "none".
- `ssl.tlsext`: key_share(51), supported_versions(43), server_name(0), status_request(5).
- `ssl.alpn` [] means no ALPN negotiated. `ssl.acceptable_cas` [] means no client-certificate request.
- `ssl.ja3s` e5a41a0f… is the ServerHello fingerprint and `ssl.jarm` 29d3fd00029d29d21c42d43d00041d44609a5a9a88e797f466e878a82e8365 is the active TLS stack fingerprint. Both cluster identical TLS stacks, and here they reflect the upstream CDN.
- `ssl.handshake_states` show a normal 10-step OpenSSL TLS1.3 client trace.
- `ssl.trust.revoked` false. `ssl.trust.browser` null (not evaluated).
- `ssl.ocsp`: version 1, successful, cert_status good, produced/this_update 2026-11-22, next_update 2026-11-29, sha256WithRSA, responder ID = issuer key hash, certificate_id with sha1 hash algorithm. The certificate is fully valid and stapled.
- `_shodan`: module `https`, ptr True, region `eu`, crawler cdd92e2d… (same as R10), id a33f36d7….

### Analyst inference
1. **What it is:** a TCP/TLS pass-through (SNI proxy, HAProxy or gost/v2ray-style relay) on a Linux VPS that forwards :8443 to a Cloudflare edge serving jsDelivr. This pattern is typical of censorship-circumvention relays, CDN-fronting, or traffic laundering/C2 fronting. Shodan's `product=CloudFlare` and `hostnames=jsdelivr.net` both mislead.
2. **Owner:** an anonymous VPS tenant of BL Networks/Cloudzy. It is not jsDelivr. Attribution: none (confidence that it is *not* jsDelivr: high).
3. **Type/size:** individual or small operator running a proxy.
4. **Posture:** the cert is excellent, but it is borrowed. The relay itself reveals nothing.
5. **Sales signal:** none for the vendor. As a threat-intel signal it is mildly suspicious infrastructure. Detection: `http.headers.server == "cloudflare"` or a `cf-ray` header present while the `asn` is not Cloudflare's (AS13335/AS209242) means a proxy/relay. Also, any hostname taken from a cert CN/SAN must not be treated as ownership unless PTR or forward DNS agrees.
6. **Fit:** noise. It could poison company attribution by appearing to be "jsDelivr".

---

## Record 4 — 62.38.249.89:8080 — Embedded Boa 0.94.14rc21 web UI (likely a DVR/IP camera or router) on a static Vodafone Greece DSL line

### Keys
- `data`: `HTTP/1.1 200 OK`, `Server: Boa/0.94.14rc21`, keep-alive timeout 10/max 1000, Content-Length 963, `Last-Modified` equal to `Date`, so the page is dynamic or the device clock is in sync (it is: 00:59:34 matches the scan).
- `opts` {}. `port` 8080.
- `hostnames` `static062038249089.dsl.hol.gr` and `domains` `hol.gr`. "static" means a **static-IP DSL subscription**, often business-grade, from HOL (Hellas OnLine, now part of Vodafone Greece).
- `timestamp` 2026-11-27T00:59:34.
- `location`: "Irákleio", GR, region I, 38.05/23.77. Those coordinates are **Irakleio in Attica (a north-Athens suburb)**, not Heraklion on Crete, so the city name is ambiguous. `area_code` null.
- `org` "CIDR Block for Customers" is a generic ISP customer label and useless for attribution. `isp` is Vodafone-Panafon. `asn` AS3329.
- `os` null. `uptime` 455897 minutes (about 316 days, assuming it is valid). An embedded device that has not rebooted in nearly a year has also not been updated.
- `version` "" (empty) while the banner shows 0.94.14rc21. Shodan failed to parse the version.
- `product` "Boa Web Server".
- `http.status` 200. `title` "\n" (whitespace only, `title_hash` -662270525). `location` "/". `redirects` []. `host` is the IP.
- `http.html` (1,019 chars) is an XHTML stub with a JS `msieversion()` sniffer that redirects to `ie.htm` (Internet Explorer) or `wap.htm` (everything else). There is no product name, but this pattern (an IE-specific ActiveX path plus a "wap" lightweight UI) is characteristic of Chinese OEM embedded firmwares, such as low-end DVR/NVR, IP camera and some SOHO router/ONT web UIs, from around 2008–2015.
- `http.components` {} (`components_hash` 0). `server` and `headers.*` are as above. `robots`, `sitemap` and `securitytxt` are null. Hashes: html -1595685076, dom 143981844, headers 1456272369, server 794826279.
- `http.favicon` is absent.
- `ip` 1042741593. `hash` -1801829611.
- `tcp.fp` `t1_64_28960_5_MSTNW_df,id0,tos48`. Decoded: TTL 43, window 28960, WS=5, **MSS 1452 (PPPoE)**, ToS 0x48. This is an older Linux 2.6/3.x embedded stack, consistent with a Boa device and DSL.
- `link` DSL, correct here (from MSS 1452).
- `_shodan`: module `http-simple-new`, ptr True, region "" (empty, a data-quality gap), crawler 91597136…, id ee33cb40….
- There is no `cpe` and no `vulns`, even though Boa 0.94.14rc21 is unmaintained since 2005 and is widely associated with embedded-device CVEs (path traversal, auth bypass and the like in specific OEM firmwares).

### Analyst inference
1. **What it is:** the web admin of an embedded Linux appliance running Boa 0.94.14rc21. Most likely a CCTV DVR or IP camera (the IE/WAP split is a hallmark), possibly a SOHO router. It is exposed on 8080 via port-forward. Shodan's product is only the web server, and its `version` is empty although the banner has it.
2. **Owner:** the subscriber of a static DSL line in the Athens area. `org` is an ISP label. Attribution: **low** (no business name anywhere).
3. **Type/size:** a static IP plus a likely DVR suggests a small business (shop, office) or prosumer home.
4. **Posture:** poor. It runs an end-of-life web server, has about 316 days of uptime, uses no TLS, and exposes its admin UI to the internet.
5. **Sales signal:** moderate need, weak buyer identity. Rule: `http.server` or `data` matches `Boa/0\.9` (EOL server), plus `hostnames` containing "static" (static business line), plus a high `uptime`.
6. **Fit:** a plausible micro-SMB at best. It is not a honeypot (coherent stack), but it is a low-value lead unless enriched (reverse lookup of other services on the IP).

---

## Record 5 — 201.203.187.54:14104 — Hikvision DVR/NVR web UI (firmware V4.1.50, build 200402), port-forwarded, Ciudad Quesada, Costa Rica

### Keys
- `data`: HTTP 200, `Server: Webs` (GoAhead-Webs, Hikvision's embedded server), `X-Frame-Options: SAMEORIGIN`, ETag, `Last-Modified: Thu, 02 Apr 2020`, which equals the firmware build date (200402). The Shodan appendix reads: Web Version 4.0.1 build 200402, Plugin Version 3.0.7.51, Device Version 4.1.50, and the list of ActiveX files.
- **`Date: Thu, 26 Nov 2026 18:19:03 GMT`** while the scan was at 01:01 UTC on Nov 27. The device clock runs **exactly 6 h behind, which is Costa Rica local time (UTC-6) mislabelled as GMT**. This is a hidden geo confirmation and also shows NTP/timezone misconfiguration.
- `opts` {}. `port` 14104 is non-standard, so a router port-forward was set up by an installer.
- `hostnames`/`domains` [].
- `timestamp` 2026-11-27T01:01:03.
- `location`: San José CR, 9.93/-84.08. This is the country-capital fallback. `area_code` null.
- `org` "CIUDAD QUESADA" is an ICE customer-block label naming a town in San Carlos, Alajuela. That gives a better location than the geo field, but it is not a company. `isp` ICE (Instituto Costarricense de Electricidad). `asn` AS11830.
- `os` null. `uptime` 96 minutes (recent reboot or power cut, if valid).
- `hikvision.web_version` 4.0.1 build 200402, `plugin_version` 3.0.7.51, `device_version` 4.1.50, and `activex_files`: AudioIntercom.dll 1.4.0.6, NetStream.dll 1.0.5.57, PlayCtrl.dll 7.3.5.0, StreamTransClient.dll 1.1.3.17, SystemTransform.dll 2.5.1.8, WebVideoActiveX.ocx 3.0.7.51. The device still ships the legacy IE ActiveX player. Firmware is from April 2020.
- `version` 4.1.50. `product` "Hikvision IP Camera". A V4.x device firmware line is Hikvision's **DVR/NVR (Turbo HD / NVR) family**, while IP cameras run V5.x. So this is most likely a DVR/NVR, and Shodan's "IP Camera" label is generic and likely wrong. Medium confidence.
- `http.status` 200. `title` "" (`title_hash` 0). The html is a stub that JS-redirects to `/doc/page/login.asp?_<timestamp>`, the classic Hikvision login path. `components` {}. `location` "/". `redirects` []. `host` is the IP. `server` Webs. `robots`, `sitemap` and `securitytxt` are null. Hashes: html 1400196417, dom 1684361402, headers 545693877, server -550171701.
- `http.favicon.hash` **999357577** is the well-known Hikvision favicon hash, a standard Shodan query for Hikvision. `favicon.location` is /favicon.ico. The decoded data (`b09_r5_favicon.png`) is a 16×16 grey rounded square with a dark camera lens and blue/red reflections, i.e. the Hikvision web-UI camera-lens icon.
- `ip` 3385572150. `hash` -188026951.
- `tcp.fp` `t1_64_28960_5_MSTNW_df,id0,tos48`. TTL 52, window 28960, WS 5, **MSS 1412** (tunnelled/PPPoE path). This is embedded Linux 3.x.
- `link` DSL.
- `_shodan`: module `auto` (autodetected on a random port), region `na`, crawler 573d97bf…, id 415a39c5…, no ptr key.
- There is no `cpe` and no `vulns`. Shodan attached no CVEs, but Hikvision devices of this vintage are in scope of well-known Hikvision advisories, notably CVE-2021-36260 (unauthenticated command injection, on CISA KEV) for many models with pre-2021 firmware. Applicability to this exact DVR model can't be confirmed passively.

### Analyst inference
1. **What it is:** a Hikvision CCTV recorder (most likely a DVR/NVR on V4.1.50) web interface exposed via port-forward on 14104. Evidence: `hikvision.*`, the favicon hash, the login.asp redirect, and `Server: Webs`.
2. **Owner:** an ICE subscriber in or near Ciudad Quesada, Costa Rica. Attribution: **low**, with town-level location only.
3. **Type/size:** a CCTV DVR behind a consumer/SMB line, typically a shop, farm/agri business (San Carlos is agricultural), small hotel or home.
4. **Posture:** poor. Firmware is about 6.5 years old, it depends on legacy ActiveX, the admin UI is internet-exposed, there is no TLS, and the clock/NTP is wrong. Good point: it sends X-Frame-Options.
5. **Sales signal:** strong *need*, weak *identity*. Rules: `hikvision.device_version` or `http.headers.last-modified` older than N years; `http.favicon.hash == 999357577` on a non-80/443 port means a port-forwarded CCTV; `vulns` empty is **not** evidence of safety when `cpe` is missing. Camera exposure plus old firmware is a classic MSP/SMB-security upsell.
6. **Fit:** a plausible micro/SMB, but low-value without enrichment. It is not a honeypot (old firmware, consistent stack, realistic clock skew).

---

## Record 6 — 90.39.144.183:41800 — Sony PlayStation 5 Spotify Connect endpoint on an Orange France home line (consumer, noise)

### Keys
- `data` (parsed Spotify Connect ZeroConf `getInfo`): Version 2.7.1, Remote Name "Samuss's Ps5" (**a personal first name, which is PII and should be redacted downstream**), Brand Display Name sony_tv, Model Display Name ps5, Device Type GAMECONSOLE, Scope umbrella-tv, plus a Client ID and Device ID (stable device identifiers).
- `spotify_connect.{version, remote_name, brand_display_name, model_display_name, device_type, scope, client_id, device_id}` duplicate the banner as structured fields. `client_id` 9b181018… is the Spotify app/client ID for the PS5 Spotify app, shared by all PS5s. `device_id` e423c48e… is unique to this console and allows tracking it across IP changes.
- `opts` {}. `port` 41800 is the ephemeral ZeroConf HTTP port, reachable from the internet, so it is UPnP-forwarded or the console is in the router's DMZ.
- `hostnames` `anancy-654-1-89-183.w90-39.abo.wanadoo.fr`. `abo` = *abonnés* (residential subscribers). The prefix "anancy" points to the Annecy aggregation node. `domains` wanadoo.fr.
- `timestamp` 2026-11-27T01:01:56.
- `location`: Aubenas (Ardèche), FR, ARA, 44.62/4.39, while the PTR record says Annecy. Both are in Auvergne-Rhône-Alpes, so the geo is only accurate to region level. `area_code` null.
- `org` "POP LYO" (Orange's Lyon point of presence), `isp` Orange S.A., `asn` AS3215. Pure ISP data.
- `os` null.
- `product` Spotify Connect, `version` 2.7.1.
- `ip` 1512542391. `hash` -451392787.
- `tcp.fp` `t1_64_65535_7_MNWST_df,id0`. Decoded: TTL 57, window 65535, option order MSS, NOP, WS=7, SACK, TS. That is **FreeBSD-style option ordering**, and the PS5 OS is FreeBSD-derived, which corroborates the banner.
- `link` Ethernet or modem.
- `_shodan`: module `spotify-connect`, ptr True, region `eu`, crawler 487814a7…, id 3b69938c….
- No http, cpe, vulns, tags or uptime.

### Analyst inference
1. **What it is:** the Spotify app on a Sony PS5, exposing its Connect ZeroConf API.
2. **Owner:** a residential Orange customer named "Samuss" (first name or nickname). Attribution: home user, high confidence.
3. **Type/size:** consumer household.
4. **Posture:** minor privacy leak (name, device ID). The UPnP/DMZ exposure hints that other home devices are exposed too.
5. **Sales signal:** none.
6. **Fit:** **noise**. Rule: drop when `_shodan.module in {spotify-connect, ...consumer modules}`, OR `devicetype`/`spotify_connect.device_type` is GAMECONSOLE/TV, OR `hostnames` matches residential PTR patterns (`abo.wanadoo.fr`, `dsl`, `dynamic`, `pool`, `cust`, …).

---

## Record 7 — 47.110.177.49:3341 — Bogus "Ingrian SSH" banner (SSH-58) on Alibaba Cloud Hangzhou: likely a port-spoofing deception host or tarpit

### Keys
- `data` `SSH-58-Ingrian_SSH\r\n`. `opts.raw` hex `5353482d35382d496e677269616e5f5353480d0a` decodes to "SSH-58-Ingrian_SSH" plus CRLF. The `data` field shows the CRLF as escaped literal text.
  - "58" is not a valid SSH protocol version (RFC 4253 allows only 2.0, or 1.99 for compatibility).
  - Ingrian Networks (DataSecure encryption appliances) was acquired by SafeNet in 2008, so a live Ingrian appliance on Alibaba Cloud on port 3341 is implausible.
- `port` 3341 is random. `transport` tcp.
- `hostnames`/`domains` [].
- `timestamp` 2026-11-27T01:06:46.
- `location`: Hangzhou CN, ZJ, 30.29/120.16 (Alibaba's home region). `area_code` null.
- `org` Aliyun Computing Co., LTD, `isp` Hangzhou Alibaba Advertising Co., Ltd., `asn` AS37963. These describe the cloud provider.
- `os` null. `hash` 2121220663. `ip` 795783473.
- `product` "Ingrian SSH", `info` "protocol 58", `devicetype` "security-misc". All three are Shodan's literal parse of the bogus banner. The record has no `cloud` key, unlike R2, even though it is Alibaba Cloud. That is inconsistent cloud tagging.
- `tcp.fp` `t1_128_8192_-_-_tos28`. Decoded: TTL 83 (initial 128), window 8192, **no TCP options at all**, no DF, IP-ID 1536. A real Linux ECS VM would send MSS/SACK/TS/WS. A SYN-ACK with no options points to a crafted/stateless responder or a middlebox (SYN-proxy/anti-DDoS) answering on the host's behalf.
- `_shodan`: module `auto`, region `na`, crawler ece74baf…, id 89a5902c…, no ptr.
- No http, cpe, vulns, tags, uptime or link.

### Analyst inference
1. **What it is:** not a real Ingrian appliance. An invalid protocol version, an obsolete vendor, a random port and an abnormal TCP stack together are consistent with **port-spoofing deception** (e.g. Portspoof-style tools that answer every port with banners generated from nmap service-probe signatures, often with random version fills like "58"), a tarpit, or an anti-scan middlebox. Shodan's `product`/`devicetype` are wrong, and Shodan did **not** tag it honeypot.
2. **Owner:** an unknown Alibaba Cloud tenant. Attribution: none.
3. **Type/size:** not applicable.
4. **Posture:** not applicable.
5. **Sales signal:** none. Detection of this class of noise: `data` matches `^SSH-(?!2\.0|1\.99|1\.5)` (an invalid SSH version), OR `product` names a defunct vendor on a random high port in cloud ASNs, OR `tcp.raw` shows no TCP options. Cross-checking how many ports on the same IP return different "products" would confirm a port-spoofer.
6. **Fit:** noise (an unflagged honeypot/deception host).

---

## Record 8 — 123.198.20.100:6700 — Dahua DHI-NVR4116HS-4KS2 16-channel 4K NVR web UI on NURO fibre, Miyako (Fukuoka), Japan

### Keys
- `data`: HTTP 200 with headers in odd uppercase (`CONNECTION`, `CONTENT-LENGTH`, `CONTENT-TYPE`, a Dahua quirk).
  - `Last-Modified: Fri, 24 Dec 2021 07:47:59 GMT` ≈ the firmware/web build date.
  - ETag `"1640332079:c1e"` is that same epoch (1640332079 = 2021-12-24 07:47:59) plus the size hex (0xc1e = 3102 = Content-Length).
  - Security headers: `P3P: CP=CAO PSA OUR`, `X-Frame-Options: SAMEORIGIN`, `X-XSS-Protection: 1;mode=block`, `X-Content-Type-Options: nosniff`, and a `Content-Security-Policy: script-src 'self' 'unsafe-inline' 'unsafe-eval'`, which is weak.
  - **`Date: Fri, 27 Nov 2026 10:00:01 GMT`** while the scan was at 00:59:59 UTC. That is +9 h, i.e. **JST local time mislabelled GMT**, which confirms a Japanese clock and shows a timezone misconfiguration.
  - Appendix: Web Version 3.2.7.135788, Plugin 4.1.511.961041, Mac Version 4.1.0.0, ClassID 9A21544E-…, Name WebActiveX.Plugin.4.1.511.0.
- `dahua_dvr_web.web_version`, `.plugin.{version, mac_version, classid, name}` are the structured copy.
- `opts` {}. `port` 6700 is non-standard, so it was port-forwarded.
- `hostnames` `fp7bc61464.ap.nuro.jp`, `domains` nuro.jp. NURO Hikari is So-net's 2 Gbps FTTH, sold to both homes and businesses. The hex in the PTR record (7b.c6.14.64) is the IP.
- `timestamp` 2026-11-27T00:59:59.
- `location`: Miyako, JP, region 40 (Fukuoka), 33.70/130.92, i.e. Miyako-machi in Fukuoka Prefecture. `area_code` null.
- `org` "So-net Service", `isp` So-net – Sony Network Communications, `asn` AS2527. All ISP labels.
- `os` null. `uptime` 30943 minutes (about 21.5 days).
- `product` "Dahua DHI-NVR4116HS-4KS2". This is correct and specific: a Dahua Lite-series 16-channel 1U NVR with 4K/H.265 and 1 HDD. There is no `version`, no `cpe` and no `vulns`. Dahua firmware of this generation is in scope of several well-known Dahua issues (e.g. the CVE-2021-33044/33045 authentication bypasses, both on KEV). A Dec-2021 build may postdate those fixes, so applicability is uncertain and no CVE should be asserted without a CPE mapping.
- `http.status` 200. `title` "WEB SERVICE" (the generic Dahua title). `html` (2,936 chars) is an ExtJS + RequireJS SPA loader with paths baseProj/app/jsCore, modules for `libs/md5`, `libs/aes`, `libs/rsa`, `h5Player` and `timeaxes`, and **Chinese developer comments**: "启用缓存" (enable caching), "配置基础项目的文件路径" (configure base project path), and "自验问题修改：设备初始化界面，密码输入框输入时，报js错误" (self-test fix: JS error in the password box on the device-init page). These confirm the Dahua OEM web codebase.
- `components` = RequireJS. `location` "/". `redirects` []. `host` is the IP. `server` null (no Server header). `robots`, `sitemap` and `securitytxt` are null. Hashes: title -1256615573, html -367237444, dom -734492760, headers 1504877750, components 1390957538.
- `http.favicon.hash` 1653394551, location `/baseProj/images/favicon.ico`. Decoded (`b09_r8_favicon.png`), it is a 16×16 glossy round blue/purple lens orb on a light grey ring, Dahua's NVR web-UI icon. The hash is a good cluster key for this Dahua web generation.
- `ip` 2076578916. `hash` -64828116.
- `tcp.fp` `t1_64_28960_-_MST_df,id0`. Decoded: TTL 45, window 28960, MSS 1412, SACK, TS, **no window scaling**. This is embedded Linux.
- `link` "DSL". This is **wrong for FTTH**: it is MSS-derived (1412, from PPPoE/IPv4-over-IPv6 overhead).
- `_shodan`: module `auto`, ptr True, region `na`, crawler 61b5e845…, id 43238abb….

### Analyst inference
1. **What it is:** a Dahua DHI-NVR4116HS-4KS2 network video recorder (CCTV) with its web admin exposed on 6700. Evidence: `product`, `dahua_dvr_web`, the favicon, the HTML and the ETag.
2. **Owner:** a NURO customer in Miyako, Fukuoka. Attribution: **low** (no name).
3. **Type/size:** a 16-channel NVR suggests a **business or multi-unit site** (retail, factory/warehouse, apartment building, clinic) rather than a typical home, so SMB is likely.
4. **Posture:** mixed. Bad: admin UI on the internet, firmware nearly 5 years old, a weak CSP, legacy ActiveX plugin references, plain HTTP and a mis-set clock. Good: it sends several security headers.
5. **Sales signal:** moderate–strong need. Rules: `product`/`dahua_dvr_web` present, OR `http.title == "WEB SERVICE"` + favicon hash, plus `http.headers.last-modified` older than 3 years, plus a non-standard port. The firmware age can be computed from `last-modified` or the ETag epoch.
6. **Fit:** a plausible SMB, but it needs enrichment (other ports, local business directories) to be actionable. Not a honeypot.

---

## Record 9 — 38.188.186.6:3000 — Grafana 11.0.0 (Enterprise binary, unlicensed, default config) login page, Multicable de Honduras block, San Pedro Sula

### Keys
- `data`: 200 OK, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: deny`, `X-Xss-Protection: 1; mode=block`, chunked. These are standard Grafana security headers.
- `http.redirects[0]`: `/` returned 302 → `/login` (with the same headers and Content-Length 29). `http.location` is `/login`, so the final page is the login form. Anonymous access is off.
- `opts` {}. `port` 3000 is the Grafana default.
- `hostnames`/`domains` [].
- `timestamp` 2026-11-27T01:00:20.
- `location`: San Pedro Sula HN, region CR (Cortés), 15.50/-88.03. `area_code` null.
- `org` "Cogent Communications, LLC", `asn` AS263725, **`isp` "MULTICABLE DE HONDURAS"**. This 38.x block is Cogent-registered (legacy space) but routed by a Honduran cable ISP. `org` is misleading here, and `isp` plus `asn` carry the real network operator.
- `os` null. `uptime` 21118 minutes (about 14.7 days).
- `http.status` 200, `title` "Grafana", `server` null.
- `http.html` (39,601 chars) contains `window.grafanaBootData`, from which I extracted:
  - `buildInfo`: version 11.0.0, versionString "Grafana v11.0.0 (277ef258d4)", commit 277ef258d4b9…, `edition: "Enterprise"`, **`latestVersion: "13.3.2"`, `hasUpdate: true`**, `env: production`, `hideVersion: false` (the version is disclosed to unauthenticated users).
  - `buildstamp` 1793411403 = 2026-10-31 01:50 UTC. That is odd for a May-2024 release. It is either a custom/source build (Grafana falls back to the current time when no build stamp is injected) or something synthetic. It conflicts with the 14.7-day `uptime`, so treat both values as unreliable.
  - `licenseInfo`: `stateInfo "Free & unlicensed"`, expiry 0, trialExpiry 0, enabledFeatures {}. This is the default Enterprise binary (the grafana-enterprise image) running without a licence, i.e. effectively OSS. **It is not a paying Grafana Enterprise customer.**
  - **`appUrl: "http://localhost:3000/"`** means `root_url` was never configured, which points to a default/quick Docker deployment.
  - Auth: `disableLoginForm: false`, `disableUserSignUp: true`, `anonymousEnabled: false`, `ldapEnabled`/`samlEnabled`/`authProxyEnabled`/`azureAuthEnabled`/`jwtUrlLogin` all false, `oauth: {}`, `verifyEmailEnabled: false`, `basicAuthStrongPasswordPolicy: false`. That leaves **local username/password only, with no SSO and no strong-password policy**, so admin:admin brute-force/credential-stuffing exposure.
  - The boot `datasources` list holds only the built-ins (-- Dashboard --, -- Grafana --, -- Mixed --), as expected when unauthenticated.
  - `featureToggles` include publicDashboards, dashgpt, managedPluginsInstall and nestedFolders. **`sqlExpressions` is absent.**
  - `rbacEnabled` true. Theme dark. Scripts are the stock `public/build/*.js`. There are no HTML comments.
- `http.favicon.hash` 2123863676, location `/public/img/fav32.png`. Decoded (`b09_r9_favicon.png`, a 32×32 PNG), it is the orange/yellow Grafana spiral-gear logo.
- `http.components` {} (`components_hash` 0). Wappalyzer missed Grafana, which is a data-quality gap. `robots`, `sitemap` and `securitytxt` are null. Hashes: title -1035334129, html 1136916360, dom 1968413247, headers 10664252.
- `version` 11.0.0. `product` "Grafana (Enterprise)". The cpe is `grafana:grafana:11.0.0`, with `cpe23_hash` -821262752.
- `tags` = [`eol-product`]. Correct: two-plus major versions behind.
- `vulns`: **18 CVEs**, with CVSS from 1.3 to 9.4.
  - CVE-2024-9264 (DuckDB SQL Expressions to RCE/LFI) has CVSS 9.4 and **EPSS 0.9755**, the batch maximum. But it requires the `sqlExpressions` feature toggle and a duckdb binary, and the toggle is absent from bootData. So it is very likely **not exploitable here**: version-matched, not real.
  - CVE-2026-27876 (SQL Expressions + Enterprise plugin chained RCE, CVSS 9.1) has the same precondition.
  - The other 16 are 2026 CVEs, mostly DoS/authz bugs (CVE-2026-21721 dashboard-permission scope, 8.1; CVE-2026-42127 unauthenticated public-dashboard body-size DoS, 7.5; and others in the 2.6–7.5 range) plus CVE-2025-12141 (1.3).
  - All have `verified:false`, and there are no kev or ransomware fields.
- `ip` 649902598. `hash` -1541807152.
- `tcp.fp` `t1_64_t45_7_MSTNW_df,id0`, TTL 53. Modern Linux.
- `link` Ethernet or modem.
- `_shodan`: module `http-simple-new`, ptr True, region `eu`, crawler 78039f81…, id f8c9b66b….

### Analyst inference
1. **What it is:** a self-hosted Grafana 11.0.0 observability dashboard (Enterprise build, unlicensed), installed with defaults and exposed on 3000 with local-only auth. It is an internal monitoring tool (network/infra/IoT metrics) sitting on the public internet.
2. **Owner:** an organisation on Multicable de Honduras' network in San Pedro Sula. Grafana usage implies a technical team, so it could be a business, or Multicable's own NOC. Attribution: **low** (the `org` "Cogent" is a red herring).
3. **Type/size:** SMB-to-mid enterprise with some in-house IT/DevOps capability, Honduras.
4. **Posture:** risky. Internet-exposed admin tooling, about 2.5 years and two major versions behind, version disclosure, no SSO/MFA, no strong-password policy, default `root_url`. Good: anonymous access off, sign-up off, security headers present, and the highest-EPSS CVE's prerequisite is not enabled.
5. **Sales signal:** **the strongest buyer signal in the batch** (a real B2B tech stack with an exposed management plane and EOL software). Rules:
   - `tags contains "eol-product"`
   - `product` in an admin/observability list (Grafana, Kibana, Jenkins, …) on a public IP
   - parse `http.html` bootData: `hasUpdate:true`, `latestVersion` vs `version` gap, `licenseInfo.stateInfo`, `ldapEnabled/samlEnabled/oauth == false`, `appUrl` contains localhost
   - weight CVEs by precondition (feature toggles) rather than raw EPSS
6. **Fit:** a plausible B2B buyer (Central-America SMB/ISP). Not a honeypot: a coherent, very detailed bootData would be expensive to fake. The only oddity is the buildstamp.

---

## Record 10 — 104.194.147.1:179 — Publicly reachable BGP speaker (likely Juniper/JunOS) of RouterHosting/Cloudzy in London (ISP/hosting infra)

### Keys
- `data`: a BGP OPEN message: Type OPEN, Length 37, Version 4, Hold Time 90, ASN 23456, BGP Identifier 45.61.152.1.
- `opts.raw` `ffff…ff 0025 01 04 5ba0 005a 2d3d9801 08 02 02 80…` decodes to the 16-byte marker, len 37, type 1 OPEN, version 4, My-AS 0x5BA0 = 23456, hold 0x005A = 90, router-id 0x2D3D9801 = 45.61.152.1, opt-param len 8, capability param… (truncated).
- `bgp.messages[0].{type, length, version, hold_time, asn, bgp_identifier}` is the structured copy.
- **ASN 23456 = AS_TRANS**: the speaker has a 4-byte ASN and carries the real one in the capability. That is consistent with the record's `asn` AS198983 (>65535).
- **Hold time 90 s is the Juniper JunOS default** (Cisco's is 180).
- The router ID 45.61.152.1 belongs to another block (45.61.128.0/18) than the probed IP, so it is a loopback/other interface. It is the same /18 as R3's 45.61.137.118, which suggests the same operator.
- `port` 179, `version` "4", `product` "BGP".
- `hostnames`/`domains` [].
- `timestamp` 2026-11-27T01:05:53.
- `location`: London GB, ENG, 51.51/-0.09 (City of London, i.e. datacentre). `area_code` null.
- `org` "RouterHosting LLC" (the former name of Cloudzy, a US-registered VPS provider). `isp` "TornadoDatacenter Joseph Hofmann trading as 'Tornado Datacenter GmbH & Co. KG'" (a German hosting/transit entity). `asn` AS198983.
- `os` null. `uptime` 1002 minutes (about 16.7 h).
- `ip` 1757582081. `hash` 1097503348.
- `tcp.fp` `t1_255_16384_0_MNWNNTSE_df,tosa0`. Decoded: **TTL 250 (initial 255)**, window 16384, WS=0, options MSS, NOP, WS, NOP, NOP, TS, SACK, EOL, ToS 0xA0 (CS5/network-control-ish), IP-ID non-zero. An initial TTL of 255 with a BSD-style option layout and a 16384 window is a classic network-OS signature (JunOS is FreeBSD-based). Together with hold time 90, this points to a Juniper router.
- `link` Ethernet or modem.
- `_shodan`: module `bgp`, ptr True, region `eu`, crawler cdd92e2d… (same as R3), id 2edba1b7….

### Analyst inference
1. **What it is:** an edge/border router (very likely Juniper, given the TTL 255, BSD TCP stack and hold time 90) that answers BGP OPEN to arbitrary sources on TCP/179.
2. **Owner:** RouterHosting/Cloudzy (or its upstream, Tornado Datacenter). It is hosting-provider infrastructure. Attribution: **medium** (provider level).
3. **Type/size:** hosting provider. This provider has been publicly reported as popular with abuse/threat actors.
4. **Posture:** there is no control-plane ACL on TCP/179 (best practice is to accept BGP only from configured peers, e.g. GTSM and filters). That exposes the router to TCP-level DoS and fingerprinting. Peering itself still requires configuration, so this is not a takeover.
5. **Sales signal:** low for an SMB-security vendor. Detection of the infra class: `port == 179` / `_shodan.module == "bgp"` → classify as network-infrastructure. Use it to *label the ASN as a hosting provider* rather than as a lead.
6. **Fit:** noise for B2B lead generation (ISP/hosting infrastructure). Useful context: the same 45.61.0.0/16 provider hosts R3's relay.

---

## Batch-level analysis

### (a) Recurring patterns
- **There are only 2–3 real organisational leads in 10 records.** The rest are home or consumer devices (R6), honeypots and deception hosts (R2, R7), proxy relays (R3), ISP or hosting infrastructure (R10), and anonymous CCTV (R4, R5, R8).
- **CCTV/NVR exposed via port-forward** appears in 3 records: Hikvision on 14104, Dahua on 6700, and a likely Boa DVR on 8080. Each has years-old firmware, no TLS, residential-type ISP blocks, and no name.
- **`org` is almost never the business.** It shows ISP customer-block labels ("CIDR Block for Customers", "CIUDAD QUESADA", "POP LYO", "So-net Service"), cloud providers (Alibaba ×2), a legacy registrant (Cogent for a Honduran ISP) and a hosting provider. GSN (R1) is the only `org` that says something real, and even then only the sector.
- **Non-standard ports with `_shodan.module=auto`** go with port-forwarded consumer or SMB gear (14104, 6700, 9758, 3341).
- **The `vulns` field is present only where a CPE exists** (R2 honeypot, R9 Grafana). The riskiest devices (the PLC and the CCTV units) have no vulns at all.
- **Cloudzy / BL Networks / RouterHosting infrastructure** shows up twice (R3 and R10, both 45.61.x and on the same crawler).

### (b) Hidden signals a naive reader would miss
1. **The HTTP `Date` header vs. `timestamp` reveals the device timezone:**
   - In R5 the clock is UTC-6, which confirms Costa Rica.
   - In R8 the clock is UTC+9, which confirms Japan.
   - In both cases the device clock is mislabelled as GMT, which means no NTP or a misconfiguration.

   This gives cheap, programmatic geo validation plus a hygiene signal.
2. **The firmware build date can be read from `Last-Modified`/ETag** (R5: 2020-04-02; R8: the ETag epoch 1640332079 is 2021-12-24). That yields firmware age even when there is no version or CPE.
3. **Grafana bootData in `http.html`** exposes `latestVersion`, `hasUpdate`, licence state, auth providers, `appUrl=localhost` and feature toggles. That lets you (i) quantify patch lag, (ii) detect a default deployment and missing SSO, and (iii) discount CVE-2024-9264 (EPSS 0.976) because `sqlExpressions` is off. A naive EPSS-sorted ranking would over-weight it.
4. **The TCP fingerprint corroborates or refutes the product.** The PLC's RTOS stack (TTL 32, MSS 1024) contradicts Shodan's `os: Linux`. The PS5 shows FreeBSD option order. The BGP router shows TTL 255 and BSD options (Juniper). A record with no TCP options at all (R7) gives away a fake service, and a Linux stack on a "Cloudflare" response (R3) gives away a proxy.
5. **Honeypot detection beyond `tags`.** R2 is tagged. R7 is not, and is caught by its invalid SSH version, a defunct vendor and an abnormal SYN-ACK.
6. **A cert-derived hostname is not ownership.** R3's `hostnames=jsdelivr.net` would attribute a Cloudzy relay to jsDelivr. The CF-RAY header plus a non-Cloudflare ASN reveals that it is a relay.
7. **PTR keywords.** "static" in R4 suggests a business line, and "abo" in R6 is a residential subscriber. `isp` beats `org` when the block is legacy-allocated (R9: Cogent vs Multicable).
8. **AS_TRANS 23456 plus hold time 90** in the BGP OPEN identifies the router vendor and a 4-byte ASN without any active probing.

### (c) Usefulness of keys
- **(i) Company attribution.**
  - Most useful: `ssl.cert.subject`/SAN (when the record is not a proxy and the cert is OV/EV), `hostnames` (when the PTR is custom rather than ISP-generic), `org` (only when it is not an ISP or cloud label, e.g. GSN), `http.title`/`http.html` (bootData `appUrl`, and company names when present), and `isp` (when `org` is a legacy registrant).
  - Least useful: `location.*` (snaps to capitals or PoPs: Aubenas vs Annecy, San José vs Ciudad Quesada, Irákleio ambiguity), `asn` on cloud or consumer ISPs, `hash`, `_shodan.*` and `tcp.*`.
  - In this batch **no record yielded a confidently named company**, which is a sobering base rate.
- **(ii) Need for security.**
  - Most useful: `tags` (`ics`, `eol-product`, `honeypot` as a negative), `_shodan.module`/`port` (ICS, CCTV, admin panels), vendor-specific parsed blocks (`hikvision.*`, `dahua_dvr_web.*`) plus `http.headers.last-modified` (firmware age), `http.html` (version, `hasUpdate`, auth config), `http.server` (EOL servers like Boa) and `http.favicon.hash` (product ID).
  - Moderately useful: `vulns`. It is a good signal when a CPE exists, but it is version-matched, blind where there is no CPE, and inflated on honeypots.
  - Least useful: `uptime` (unreliable), `link`, `cpe23_hash` and `ssl.versions` (empty, i.e. not collected).

### (d) Data-quality issues
- `os` is wrong for R1 (Linux vs an RTOS stack) and null everywhere else.
- `product`/`devicetype` are wrong in three records:
  - R2's "broadband router" is a honeypot.
  - R7's "Ingrian SSH" is fake.
  - R5's "IP Camera" is likely a DVR/NVR.
- R3's `product` "CloudFlare" and cert-derived `hostnames` mislead about ownership.
- R4's `version` is "" although the banner contains 0.94.14rc21.
- `ssl.cert.serial` is stored as a float with precision loss (the exact value is only in `ocsp.certificate_id`).
- `vulns.*.references` URLs are duplicated, and the R2 honeypot carries an unrelated LHA CVE (CVSS 10) with no matching CPE.
- `kev` and `ransomware_campaign` keys are absent from every vuln in the batch. Their absence must be treated as "unknown", not "false".
- R9's `buildstamp` (2026-10-31) is inconsistent with Shodan's `uptime` (14.7 days) and with the release date of 11.0.0. TCP-timestamp uptime is not trustworthy on modern Linux.
- `link: DSL` is reported for NURO FTTH (R8) because it is inferred from MSS.
- `_shodan.ptr` is missing on R1 although `hostnames` is populated. `_shodan.region` is an empty string on R4.
- The `cloud` block appears on R2 (Alibaba) but not on R7 (also Alibaba Cloud).
- `http.components` missed Grafana on R9 but listed 22 frameworks on the R2 honeypot.
- The `location.city` for R4 ("Irákleio") is ambiguous: the coordinates are Attica, not Crete.
- Records contain PII (R6 "Samuss's Ps5" plus a stable `device_id`), which a sales tool should redact or never surface.
