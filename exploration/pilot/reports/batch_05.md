# Batch 05 — exhaustive record analysis (10 Shodan banners)

Source: `exploration/pilot/batches/batch_05.jsonl`. Everything here is passive: only the file and prior knowledge were used. Helper scripts: `pilot/dump05.py` (recursive key dump), `pilot/tcpraw05.py` (IP/TCP header decoder), `pilot/mmh3_05.py` (re-implements Shodan's MurmurHash3 and checks every hash field). Decoded favicons: `pilot/decoded/b05_r{1,2,7}_favicon.{ico,png}`.

**Batch-wide absences.** No record has `vulns`, `ssl`, `ssh`, `screenshot`, `cloud`, or `http.waf`. So there are no CVE/EPSS/KEV data, certificates, or SSH keys to analyse in this batch. Every security judgement below comes from product/version strings, protocol behaviour, and context. That is itself a finding: on this kind of sample, a pipeline that keys only on `vulns` would score all 10 records as zero risk.

**Hash verification (all records).** I recomputed every hash with MurmurHash3-32 (seed 0, signed). All of them match:
- `hash` = mmh3(`data`)
- `http.html_hash` = mmh3(`http.html`)
- `http.title_hash` = mmh3(raw `http.title`, entities **not** decoded)
- `http.server_hash` = mmh3(`http.server`)
- `http.favicon.hash` = mmh3(the base64 string **including its `\n` line breaks**)

An empty string hashes to `0`, which explains `title_hash = 0` and `components_hash = 0` on record 1. `headers_hash`, `dom_hash`, `components_hash` and `cpe23_hash` use inputs Shodan normalises internally, so I couldn't reproduce them. They are clustering keys: equal values mean an identical header set, DOM skeleton, tech stack or CPE list.

**Common keys, defined once (these meanings hold in every record below):**
- `ip`: the uint32 form of `ip_str`.
- `_shodan.id`: a per-banner UUID.
- `_shodan.crawler`: the SHA1-like ID of the scanning node.
- `_shodan.region`: the crawler's region (`na`/`eu`), not the target's.
- `_shodan.module`: the probe that produced the banner.
- `_shodan.options`: probe options, `{}` meaning a default probe.
- `_shodan.ptr`: a reverse-DNS lookup was done. A missing key means no PTR attempt was recorded.
- `opts`: extra module output. `opts.raw` is the hex of the raw reply bytes on non-HTTP modules; `{}` means nothing extra.
- `tcp.fp`: a p0f-style SYN-ACK signature, `t1_<initTTL>_<window>_<wscale>_<options>_<quirks>`. In the window field `tN` means window = N×(MSS−12) and `mN` means N×MSS.
- `tcp.raw`: the IP header (addresses stripped) followed by the TCP header (ports and seq/ack stripped).
- `link`: p0f's guess of the link type from MSS (1460 → Ethernet, 1452 → DSL/PPPoE, 1440 → "IPIP or SIT").
- `uptime`: minutes, derived from the TCP timestamp option.
- `location.*`: GeoIP data. `area_code` is null outside NANP and is null even here for Canada.
- `hash`: mmh3 of `data`.
- `timestamp`: UTC scan time.
- `transport`: tcp or udp.

---

## Record 1 — 209.121.160.19:80 — Hikvision IP camera (web UI 4.0.1 build 230906) on a TELUS residential/SMB DSL line, Ladner BC

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3514408979 / 209.121.160.19 | |
| port / transport | 80 / tcp | Plain HTTP admin UI exposed. |
| asn / org / isp | AS852 / TELUS Communications Inc. ×2 | Access ISP, **not** the owner. |
| hostnames[0] | s209-121-160-19.bc.hsia.telus.net | Generic PTR. "hsia" = TELUS High-Speed Internet Access (DSL/fibre access), "bc" = British Columbia. Not a business/static naming scheme. |
| domains[0] | telus.net | ISP domain, not useful for attribution. |
| location.* | Ladner (Delta), BC, CA; 49.089,-123.082; region_code BC; area_code null | City-level geolocation. Ladner is a suburban/agricultural town. |
| os | null | No OS guess (the TCP stack is Linux; see below). |
| product | Hikvision IP Camera | Correct. No `version`/`cpe` keys, so a CPE-based CVE match is impossible. |
| hikvision.web_version | 4.0.1 build 230906 | Web component built 6 Sep 2023. Newer than the 2021 fixes for CVE-2021-36260 (unauthenticated command injection, KEV), so that CVE likely does not apply. |
| hikvision.plugin_version | 3.0.7.500 | WebComponents/ActiveX plugin version. |
| hikvision.activex_files.* | AudioIntercom.dll 1.4.0.6, localServiceControl 1.0.0.11, NetStream.dll 1.0.5.57, PlayCtrl.dll 7.3.5.0, StreamTransClient.dll 1.1.3.8, SystemTransform.dll 2.5.3.4, WebVideoActiveX.ocx 3.0.7.500 | Versions of the browser plug-in bundle. Shodan parses these from `/doc/page/login.asp`. AudioIntercom implies a two-way-audio model. The exact set works as a firmware-family fingerprint. |
| data | HTTP 200 headers + Shodan's parsed "Hikvision IP Camera" block | Headers: X-Frame-Options SAMEORIGIN, nosniff, X-XSS-Protection, ETag 1791089309, Last-Modified 12 Oct 2023 (firmware file timestamp), **no Server header**. |
| http.status | 200 | |
| http.title / title_hash | "" / 0 | Empty title. Hash 0 = mmh3(""). |
| http.html / html_hash | 523-byte stub, -370724244 | Only a JavaScript redirect to `./doc/page/login.asp?_<ts>`, which is the classic Hikvision login path. The hash is a strong Hikvision firmware-family fingerprint. |
| http.favicon.data / hash / location | ICO 16×16, 999357577, /favicon.ico | Decoded: a grey rounded square with a black camera lens and blue/red highlights (the Hikvision camera icon). **999357577 is the well-known Hikvision favicon hash**, and searching `http.favicon.hash:999357577` finds this whole device class. |
| http.server / server_hash | null / null | No Server header (the Hikvision webs server suppresses it). |
| http.headers.* | content-length 481, x-xss-protection, x-content-type-options, accept-ranges, vary, last-modified, connection Keep-Alive, etag, date, x-frame-options, content-type text/html | **Date header = 26 Nov 17:04:59 "GMT", but the scan time is 27 Nov 01:05:00 UTC**, exactly 8 h behind. The camera clock is set to Pacific local time but labelled GMT. That confirms a West Coast install with sloppy configuration. |
| http.headers_hash / dom_hash / components_hash | 558740298 / 1684361402 / 0 | Clustering keys. No technology components were detected. |
| http.robots, robots_hash, sitemap, sitemap_hash, securitytxt, securitytxt_hash | all null | Files not present. A missing security.txt is normal for an IoT device. |
| http.redirects | [] | No HTTP redirect (the redirect is done in JavaScript). |
| http.host / http.location | 209.121.160.19 / "/" | Requested by IP, so there's no virtual host. |
| http.components | {} | |
| tcp.fp | t1_64_t45_6_MSTNW_df,id0,tos28 | Linux. |
| tcp.raw | 4528003c…01030306 | Decoded: TOS 0x28, DF, IP-ID 0, **TTL 49** (initial 64 → ~15 hops), SYN-ACK, window 64260 = 45×1428, MSS **1440**, SACK, timestamps, wscale 6. A Linux 4.x+ kernel in the camera. MSS 1440 comes from TELUS clamping, hence `link` = "IPIP or SIT", which is probably a mis-guess. |
| link | IPIP or SIT | p0f MSS heuristic. Unreliable. |
| uptime | 54063 | ≈ 37.5 days since the last reboot. |
| _shodan.* | module http, region na, ptr true, options {}, id/crawler | Standard HTTP probe. |
| hash | 1430662821 | mmh3(data), verified. |
| timestamp | 2026-11-27T01:05:00 | |
| opts | {} | |

**Analysis**
1. **What it is.** A Hikvision network camera (or a Hikvision-family NVR web UI) with web component 4.0.1 (Sept 2023) and two-way audio. Shodan's product field is right, but there's no model number and no CPE, so a vulnerability feed can't match it.
2. **Owner.** TELUS is the ISP. The hostname is generic. The owner is unknown: a household or small business in Ladner, BC. Attribution confidence: **low**.
3. **Type/size.** A single camera on a consumer-grade line. The most likely owner is a home user or micro-business (a farm, shop or small office).
4. **Posture.** Risky: the camera admin login is on the Internet over cleartext HTTP (credentials in the clear), with no TLS, and its clock is misconfigured. Exposed Hikvision devices are a constant target of brute-force attacks and botnets (Mirai variants). Good: firmware from 2023 (past the 2021 critical RCE) and modern security headers.
5. **Sales signal.** Weak-to-moderate: "IoT/CCTV management UI exposed". Rule: `http.favicon.hash == 999357577 OR product ~ /Hikvision/ OR 'hikvision' in record`, combined with `port in (80,8080,443)`. Age from `hikvision.web_version` build date (`build YYMMDD`) gives firmware age. The signal is only actionable if the owner is identifiable.
6. **Fit.** Mostly noise for B2B. It's on a residential access network and has no identity. If a hostname or certificate tied it to a business, it would be a "physical-security hygiene" lead.

---

## Record 2 — 182.191.5.184:80 — ZTE ZXHN H168N V3.5 VDSL/home gateway (PTCL-issued CPE), Jamshoro, Pakistan

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3065972152 / 182.191.5.184 | |
| port / transport | 80 / tcp | The router's WAN-side web admin is reachable. |
| asn / org / isp | AS17557 / "Pakistan Telecommuication company limited" (sic) / Pakistan Telecommunication Company Limited | PTCL, the national incumbent ISP. The org name is misspelled: `org` and `isp` come from different registries. |
| hostnames / domains | [] / [] | No PTR found even though `_shodan.ptr` is true. |
| location.* | Jamshoro, Sindh (SD), PK; 25.436,68.280; area_code null | A university town near Hyderabad. |
| os | Linux 3.x | From the TCP fingerprint. Plausible for a ZTE SoC. |
| product | "ZTE web server 1.0 ZTE corp 2015" | **Shodan names the HTTP server, not the device.** The real model is only in the entity-encoded title. |
| cpe / cpe23 / cpe23_hash | cpe:/a:jquery:jquery (no version) / same 2.3 / -1522322275 | **Misleading**: the only CPE is jQuery with no version. No ZTE hardware CPE. |
| data | HTTP 200 + headers | Server "ZTE web server 1.0 ZTE corp 2015.", **Set-Cookie SID=<64-hex>** (a session ID issued before login, HttpOnly), _TESTCOOKIESUPPORT=1, CSP frame-ancestors, nosniff, XSS-Protection, Content-Length 147118. |
| http.title | `&#90;&#88;&#72;&#78;&#32;&#72;&#49;&#54;&#56;&#78;&#32;&#86;&#51;&#46;&#53;` | Decodes to **"ZXHN H168N V3.5"**. The model is hidden behind HTML entities, so a naive `title:"ZXHN"` search fails. The title_hash (1795994010) is computed over the encoded form. |
| http.html / html_hash | 154 KB login page / 139863171 | Contents: CSS, the ZTE logo plus an **alternate `logo3BB.gif` class** (a variant for Thai ISP 3BB, so this is a multi-ISP firmware template), embedded js-sha256 v0.5.0, jQuery, jquery.validate, crypto-js, **jsencrypt with a hard-coded RSA public key**. The login does `sha256(password + token)`. `_sessionTmpToken` is hex-escaped and decodes to "320133345134276862013706". There's a lock-out countdown after failed logins (`login_error_waittime`), a menu skeleton ("Device Info", "Management"), and IPv6 validators. No ISP name, serial number or MAC appears in clear. |
| http.favicon.* | hash 459900502, /img/favicon.ico, 16×16 | Decoded: the blue **"ZTE" wordmark**. The hash fingerprints ZTE home gateways. |
| http.components | crypto-js, jQuery (JavaScript libraries) | No versions given. |
| http.server / server_hash | ZTE web server 1.0 ZTE corp 2015. / 940101992 | |
| http.headers.* | content-length, x-xss-protection, CSP, nosniff, set-cookie, accept-ranges, server, connection close, cache-control no-store, x-frame-options, content-type | No Date header, so there's no clock evidence. |
| http.status / redirects / host / location | 200 / [] / IP / "/" | |
| robots/sitemap/securitytxt (+hashes) | null | |
| headers_hash / dom_hash / components_hash | -428669149 / -1794052627 / -192857654 | Clustering keys for the "ZTE ZXHN family". |
| tcp.fp / tcp.raw | t1_64_t10_3_MSTNW / TTL 56, window 14400 = 10×1440, MSS 1452, wscale 3 | An old Linux 2.6/3.x stack (the initial window is 10×MSS). MSS 1452 means PPPoE, which matches `link` = DSL. |
| uptime | 2097 | ≈ 35 h. Home routers reboot often. |
| _shodan.* | module http, region eu, ptr true | |
| hash / timestamp | 2143279810 / 2026-11-27T00:59:25 | |
| opts | {} | |

**Analysis**
1. **What it is.** A ZTE ZXHN H168N V3.5 VDSL2/ADSL home gateway, typically ISP-supplied (PTCL distributes ZTE units). Shodan's `product` names only the web server, and its CPE (jQuery) is wrong for risk purposes.
2. **Owner.** A PTCL subscriber. No identity at all. Attribution: **none/low**.
3. **Type.** A home or very small office broadband line.
4. **Posture.** Bad: remote management on the WAN over plain HTTP, and a device class with a long history of default/backdoor credentials and command injection in ZTE ZXHN firmware. Mitigating factors: the client-side password is hashed with a token, there's a lock-out, and modern headers are set.
5. **Sales signal.** Not useful for B2B. As an aggregate, "ISP CPE exposing WAN admin" is a signal for selling to the **ISP** (PTCL), not to its subscriber. Rule: `http.server startswith 'ZTE web server'` or `http.favicon.hash == 459900502`, then decode `http.title` entities to get the model.
6. **Fit.** Noise (a residential CPE).

---

## Record 3 — 189.244.194.207:37777 — Dahua DHI-XVR4116HS 16-channel hybrid DVR (firmware 3.218.0000001.2), Telmex DSL, Torreón MX

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3186934479 / 189.244.194.207 | |
| port / transport | 37777 / tcp | Dahua's proprietary DVRIP/"private protocol" port, used by SmartPSS/DMSS apps. |
| asn / org / isp | AS8151 / Uninet S.A. de C.V. / UNINET | Telmex backbone, i.e. the ISP. |
| hostnames / domains | acceso-189-244-194-207.prod-infinitum.com.mx / prod-infinitum.com.mx | Telmex **Infinitum**, its consumer/SMB broadband product. Generic PTR. |
| location.* | Torreón, Coahuila (COA), MX; 25.544,-103.419; area_code null | |
| os | Linux 3.x | |
| product / version | Dahua DHI-XVR4116HS / 3.218.0000001.2 | Correct. "DHI-" is Dahua's international/branded prefix. XVR4116HS = a 16-channel 1U penta-brid (analog HD + IP) recorder. Firmware train 3.218 dates from about 2018–2019. |
| dahua.serial_number | 3J02EC5PBQX8JDJ | **The device serial is leaked without authentication.** It's useful for warranty/cloud (P2P) lookups, and for attackers: Dahua's P2P cloud ID equals the serial. |
| data | "Dahua DHI-XVR4116HS:\n Firmware Version…\n Serial Number…" | Shodan's own summary. |
| opts.raw | b4 00 00 68 10 … "3.218.0000001.2\0" | Decoded: a DVRIP response packet (0xB4 = reply to the 0xA4 system-info request) carrying the firmware string. **The device answers system-info queries before authentication.** |
| tcp.fp / raw | t1_64_14480_6 / TTL 52, window 14480 = 10×1448, MSS 1452, wscale 6 | An old Linux 3.x embedded kernel over PPPoE, which matches `link` DSL. |
| uptime | 24659 | ≈ 17 days. |
| _shodan.* | module dahua-dvr, region eu, ptr true | |
| hash / timestamp | -1227515738 / 2026-11-27T00:59:55 | |
| cpe / vulns / http | absent | **No CPE, so there's no CVE matching**, although this firmware is old. |

**Analysis**
1. **What it is.** A 16-channel Dahua XVR (CCTV DVR/NVR hybrid) with the DVRIP control port on the Internet. Firmware 3.218 predates the 2021 Dahua fixes, so it is likely exposed to **CVE-2021-33044/33045** (authentication bypass, CISA KEV) and the older DVRIP issues. That is inferred from the version, not tested.
2. **Owner.** Unknown. It's on a Telmex Infinitum line. Attribution: **low**.
3. **Type/size.** 16 channels points to a **small business** (a store, warehouse, workshop, school or ranch) rather than a home, which typically has 4–8 channels.
4. **Posture.** Poor: unauthenticated info leak (serial and firmware), aged firmware, a proprietary control port exposed directly (port-forwarded), and likely default or weak credentials. Exposed Dahua recorders are widely botnet-recruited.
5. **Sales signal.** Moderate for physical-security/MSSP outreach, but it can't be attributed. Rules: `_shodan.module == 'dahua-dvr'`; `port == 37777`; channel count parsed from `product` (`XVR41(16)` → 16); firmware age from the `version` prefix (`3.218` < `4.x`).
6. **Fit.** A plausible SMB but anonymous. As a lead, it is only usable via geography plus a second identity source.

---

## Record 4 — 106.15.34.124:12537 — Honeypot imitating "ArGoSoft News Server" (NNTP) on Alibaba Cloud Shanghai

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1779376764 / 106.15.34.124 | |
| port / transport | 12537 / tcp | NNTP normally runs on 119/563. A random high port is implausible. |
| asn / org / isp | AS37963 / Aliyun Computing Co., LTD / Hangzhou Alibaba Advertising Co.,Ltd. | Alibaba Cloud ECS: cloud hosting, not the tenant. |
| hostnames / domains | [] / [] | No PTR, and the `_shodan.ptr` key itself is missing. |
| location.* | Shanghai, CN; 31.222,121.458 | Alibaba's cn-shanghai region. |
| os | Windows | Inferred from the banner text, not from the stack (see tcp). |
| product / version | ArGoSoft nntpd / **59869648** | The "version" is a random 8-digit integer. Real ArGoSoft versions look like 1.x. |
| cpe / cpe23 | cpe:/o:microsoft:windows | Derived only from "WinNT/2000/XP" in the banner. |
| tags | ["honeypot"] | **Shodan itself flags this as a honeypot.** |
| data | `200 ArGoSoft News Server for WinNT/2000/XP v 59869648 ready\\r\\n` | Note the **literal backslash-r-backslash-n** in `data` (double-escaped), while `opts.raw` holds a real 0x0d0a. |
| opts.raw | hex of the same banner | |
| tcp.fp | t1_128_8192_-_-_tos28 | TTL class 128 (Windows-like), window 8192, **no TCP options at all**. |
| tcp.raw | 45280028 0600 0000 4e06… | Decoded: total length 40 (a bare 20-byte TCP header), **IP-ID 1536 (non-zero), DF not set, TTL 78**, window 8192, no MSS/SACK/TS/WS. A real Windows SYN-ACK always carries MSS (and usually WS/SACK). A SYN-ACK with no options is the mark of a userland/raw-socket emulator or a middlebox. That supports the honeypot verdict. |
| _shodan.* | module auto, region na | Shodan didn't know what to expect on this port. |
| hash / timestamp | -339084706 / 2026-11-27T01:05:24 | |
| uptime, link, http, vulns | absent | |

**Analysis**
1. **What it is.** A honeypot (or a port-spoofing deception service) emitting a fake ArGoSoft NNTP banner for Windows 2000/XP with a randomised version. Shodan's `product`/`cpe` take the bait.
2. **Owner.** An Alibaba Cloud tenant, likely a researcher or a security company. Attribution: **none**.
3. **Type.** Not a business asset.
4. **Posture.** N/A.
5. **Sales signal.** **Negative**. It must be filtered. Rules: `'honeypot' in tags`, plus heuristics: `version` is a long pure-digit string for a product that uses dotted versions; a service on a non-standard port while `_shodan.module == 'auto'`; legacy-OS banners (WinNT/2000/XP) on a 2026 cloud host; `tcp.fp` showing no options (`_-_-_`).
6. **Fit.** Noise (a honeypot).

---

## Record 5 — 212.92.83.73:80 — Philips Hue Bridge v2 (BSB002) smart-lighting hub on a DELTA Fiber home connection, Middelburg NL

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3562820425 / 212.92.83.73 | |
| port / transport | 80 / tcp | The bridge's local HTTP API/landing page, exposed through port-forwarding/UPnP/DMZ. |
| asn / org / isp | AS15435 / DELTA Fiber Nederland B.V. ×2 | A Dutch consumer fibre/cable ISP. |
| hostnames / domains | host-5q.mdb1-a.v4.dfn.nl / dfn.nl | Generic PTR ("mdb" = Middelburg POP). |
| location.* | Middelburg, Zeeland (ZE), NL; 51.5,3.614 | |
| os | null | |
| product / version | Philips Hue Bridge v2 (BSB002) / 1978753000 | Correct. The version is the bridge `swversion`. |
| cpe / cpe23 / cpe23_hash | cpe:/a:f5:nginx; cpe:/h:philips:hue_bridge_v2 / 2.3 equivalents / -241787187 | The nginx CPE comes from the Server header (no version). The hardware CPE is correct. |
| tags | ["iot"] | |
| philips_hue.name | Hue Bridge | The default friendly name was never changed. |
| philips_hue.model_id | BSB002 | Square v2 bridge. |
| philips_hue.sw_version | 1978753000 | A recent firmware build, well past the CVE-2020-6007 Zigbee fix (1935144040). |
| philips_hue.api_version | 1.78.0 | A recent API. |
| philips_hue.data_store_version | 199 | Internal config schema version. |
| philips_hue.mac | EC:B5:FA:16:A4:D9 | The LAN MAC, leaked via `/api/config` without authentication. |
| philips_hue.bridge_id | ECB5FAFFFE16A4D9 | The MAC with FFFE inserted (EUI-64). A unique, stable device identifier. |
| philips_hue.factory_new | False | It has been set up and is in use. |
| mac.EC:B5:FA:16:A4:D9.{oui,org,assignment,date} | EC:B5:FA / Philips Lighting BV / MA-L / 2017-07-26 | IEEE OUI registry enrichment. It confirms the vendor independently of the banner. |
| data | HTTP 200 headers + parsed Hue block | Server nginx, Last-Modified 29 Jul 2021 (static page), strict headers: CSP `default-src 'self'`, no-store, Referrer-Policy no-referrer. |
| http.title / title_hash | hue personal wireless lighting / -1770174766 | A stock Hue landing page. |
| http.html / html_hash | 1.9 KB / -2147287683 | Welcome text, a link to philips-hue.com, an open-source notice naming **Signify B.V.** (open.source.lighting@signify.com, Eindhoven address) and a /licenses/packages.json link. All of it is vendor boilerplate; nothing identifies the owner. |
| http.server / server_hash | nginx / -1340961475 | |
| http.components | Nginx (Web servers, Reverse proxies) | |
| http.headers.* | content-length 1854, XSS, CSP, nosniff, accept-ranges, server, last-modified, connection close, etag "61030684-73e" (hex mtime 0x61030684 = 2021-07-29, size 0x73e = 1854), pragma, cache-control, date (matches scan time), x-frame-options, referrer-policy, content-type | The device clock is correct (NTP). |
| http.status/redirects/host/location | 200 / [] / IP / "/" | |
| robots/sitemap/securitytxt (+hashes) | null | |
| headers_hash / dom_hash / components_hash | -310995153 / 1631519321 / 1840820445 | |
| http.favicon | absent | The bridge has no favicon. |
| tcp.fp / raw | t1_64_m20_3_MNNSNW / TTL 60, window 29200 = 20×1460, MSS 1460, NOP NOP SACK NOP WS3, **no timestamps** | An embedded Linux with TCP timestamps disabled, so there's no `uptime` key. |
| link | Ethernet or modem | |
| _shodan.* | module http, region eu, ptr true | |
| hash / timestamp | 215102528 / 2026-11-27T01:00:40 | |
| opts | {} | |

**Analysis**
1. **What it is.** A consumer Philips Hue smart-lighting bridge v2 with current firmware.
2. **Owner.** A household in Middelburg. Attribution: none (no business).
3. **Type.** A home user.
4. **Posture.** The exposure leaks the MAC and bridge ID, and invites abuse of the local API (pairing still needs a physical button press). The firmware is current and the headers are strong. Low real risk.
5. **Sales signal.** None for B2B.
6. **Fit.** Noise. Rule to suppress: `'iot' in tags AND product ~ /Hue|Chromecast|Sonos/` on a residential ISP (hostname has a generic `host-`/`pool-`/IP-embedded PTR).

---

## Record 6 — 157.173.19.44:5201 — Public/idle iperf3 bandwidth-test server (Shodan mislabels it "JD-GUI Java decompiler 0.3.3"), small hosting/ISP network, London

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 2645365548 / 157.173.19.44 | |
| port / transport | 5201 / tcp | **iperf3's default port**. |
| asn / org / isp | AS197384 / Evolus IT Solutions GmbH / MN-Consult MN CONSULTANCY AND MANAGEMENT LLC | `org` and `isp` disagree: Evolus (a German IT services company) holds or sub-leases the block, MN-Consult/"mnfibre" announces or uses it. A typical sub-allocated IP range traded between small LIRs. |
| hostnames / domains | 157.173.19.44.static.fibre-customer.mnfibre.com / mnfibre.com | "static fibre-customer": a static business-fibre customer of MN Fibre. A generic PTR. |
| location.* | London, ENG, GB; 51.509,-0.126 | Central-London default coordinates (low precision, probably a city default). |
| os | null | |
| product / version | **JD-GUI Java decompiler / 0.3.3** | **Wrong.** The module is `iperf3` and the reply is a single byte. JD-GUI is a desktop GUI application, not a network service. This is a fingerprint-rule collision in Shodan's product mapping. |
| data | `\\t` | The literal two characters backslash-t (escaped). |
| opts.raw | 09 | The real reply byte 0x09 = iperf3 state **PARAM_EXCHANGE (9)**. The server accepted the probe's cookie and is waiting for test parameters. A live, **unauthenticated** iperf3 server. |
| tcp.fp / raw | t1_64_t45_7 / TTL 50, window 65160 = 45×1448, MSS 1460, SACK, TS, WS 7 | A modern Linux (5.x+) server. |
| link | Ethernet or modem | |
| uptime | absent | Modern Linux randomises the timestamp offset. |
| _shodan.* | module iperf3, region na, ptr true | |
| hash / timestamp | 624004002 / 2026-11-27T01:03:18 | |

**Analysis**
1. **What it is.** An iperf3 network-performance test server. It's commonly run by ISPs and hosters as a public speed-test endpoint, or left behind by network engineers. Shodan's `product`/`version` are wrong. Trust `_shodan.module` and `opts.raw` instead.
2. **Owner.** Either MN Fibre (an ISP/hosting provider) or a static-IP business customer of it. Evolus IT Solutions GmbH is the address-space holder. Attribution: **low** (to network operator level only).
3. **Type.** ISP/hosting infrastructure or an engineering test box.
4. **Posture.** Low-to-moderate risk: an unauthenticated iperf3 server can be abused for bandwidth amplification/consumption, and old iperf3 versions had CVE-2016-4303 (a JSON parser heap overflow) and later DoS bugs. The version is unknown here.
5. **Sales signal.** Weak. Rule: `_shodan.module == 'iperf3'` means infrastructure, so down-weight it unless other ports show a business.
6. **Fit.** Mostly noise (ISP/test infrastructure). The `org`≠`isp` pair here is a useful "IP broker / sub-allocation" pattern to recognise.

---

## Record 7 — 77.42.30.31:80 — Self-hosted n8n 2.25.6 workflow-automation editor (environment "development") behind nginx 1.29.5, over plain HTTP, on a Hetzner VM (Helsinki region)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1294605855 / 77.42.30.31 | |
| port / transport | 80 / tcp | **No TLS.** |
| asn / org / isp | AS24940 / Hetzner Online GmbH ×2 | A cloud/VPS provider, not the owner. |
| hostnames / domains | static.31.30.42.77.clients.your-server.de / your-server.de | Hetzner's default PTR. **The owner never set a custom rDNS.** |
| location.* | Vaala, region 05, FI; 64.574,-26.767 | Hetzner Finland. "Vaala" is a geolocation-DB artefact; Hetzner's Finnish DC is in Tuusula/Helsinki. |
| os | null | |
| product | n8n | Correct. No `version` key, although the HTML gives one (below). |
| cpe / cpe23 / cpe23_hash | nginx:1.29.5, n8n:n8n, nodejs:node.js, nodejs:nodejs / -1063360179 | Duplicate Node.js CPEs (two spellings). The n8n CPE has **no version**. |
| tags | ["eol-product"] | **Questionable.** nginx 1.29.x is the current mainline branch and n8n 2.x is current, so the tag is probably triggered by the unversioned Node.js CPE or a stale rule. Don't trust it without checking. |
| data | HTTP 200 headers | Server nginx/1.29.5. A strong Helmet-style header set: COOP/CORP same-origin, Origin-Agent-Cluster, Referrer-Policy no-referrer, nosniff, X-Frame-Options, X-Permitted-Cross-Domain-Policies none, X-XSS-Protection 0. No HSTS, which doesn't matter because there's no TLS. |
| http.title / title_hash | n8n.io - Workflow Automation / 1298465722 | The stock n8n editor title. |
| http.html / html_hash | 19.7 KB SPA shell / -1606548455 | **Base64 meta tags decoded:** `n8n:config:rest-endpoint` = "rest", and `n8n:config:sentry` = `{"dsn":"","environment":"development","release":"n8n@2.25.6"}`. That gives the **exact version 2.25.6** and shows `NODE_ENV`/environment left at "development". It loads `/static/posthog.init.js` (product telemetry). The module preload list names stores such as `externalSecrets.ee.store`, `assistant.store`, `chatPanel.store`, `collaboration.store`, `CredentialsDropdown`, `cloudPlan.store` and `CreditWarningBanner`, which shows a modern 2.x build with the AI-assistant features. No company name, comments or owner domain. |
| http.favicon.* | hash -831756631, /favicon.ico, 3-size ICO (48/32/16) | Decoded: the **pink n8n node-graph logo**. The hash fingerprints n8n instances. |
| http.server / server_hash | nginx/1.29.5 / -1243633804 | A reverse proxy in front of Node.js on port 5678. |
| http.components | Node.js, Nginx (versions [1.29.5]), n8n (Development) | |
| http.headers.* | content-length 18978, x-xss-protection 0, nosniff, origin-agent-cluster, accept-ranges, CORP, vary, server, connection keep-alive, etag W/"4a22-1a2049d9031", x-permitted-cross-domain-policies, cache-control, date (matches the scan), x-frame-options, referrer-policy, content-type, COOP | The ETag suffix 0x1a2049d9031 is an mtime in ms ≈ 2026-11 (a recently deployed build). |
| http.status/redirects/host/location | 200 / [] / IP / "/" | Reached by bare IP. No redirect to HTTPS. |
| robots/sitemap/securitytxt (+hashes) | null | |
| headers_hash / dom_hash / components_hash | 1199725670 / -1284980988 / 1334926064 | |
| tcp.fp / raw | t1_64_t45_7 / TTL 39, window 65160, MSS 1460, SACK, TS, WS7 | A modern Linux VM. |
| link | Ethernet or modem | |
| uptime | 60771 | ≈ 42 days. |
| _shodan.* | module http, region na, ptr true | |
| hash / timestamp | -387876622 / 2026-11-27T01:00:08 | |
| opts | {} | |

**Analysis**
1. **What it is.** A self-hosted n8n automation server (editor UI and REST API, plus the webhooks that n8n typically shares on the same host), version 2.25.6, running in "development" mode, reverse-proxied by nginx on port 80 with no HTTPS. Shodan's `product` is right but it misses the version that's sitting in the base64 meta tag.
2. **Owner.** A Hetzner customer with default rDNS. No domain anywhere. Attribution: **low**. A pivot (passive DNS/CT logs for 77.42.30.31, or other ports on the same host) would be needed.
3. **Type/size.** The profile of a startup, a digital/automation agency, or a technically minded SMB/solo developer. n8n self-hosting on Hetzner is very common among small teams. "development" suggests a dev/staging instance, or a team without ops maturity.
4. **Posture.** Risky, and in a way a naive reader misses. n8n stores **credentials for every integrated system** (CRM, email, databases, cloud APIs, LLM keys). Here the login and session cookies cross plain HTTP, the instance is internet-facing with no access-control layer, and it's in development mode. n8n has had several critical CVEs since late 2025 (e.g. expression-injection RCE CVE-2025-68613 and the unauthenticated form-webhook RCE "Ni8mare" CVE-2026-21858), all fixed in versions older than 2.25.6. So the version looks current, but the deployment hygiene is poor. Good: a current version and Helmet headers.
5. **Sales signal.** **Moderate-to-strong for the right ICP** (SMB/startups): "crown-jewel integration hub exposed over cleartext HTTP". Rules: `product == 'n8n'` or `http.favicon.hash == -831756631` or `http.title ~ 'n8n'`; plus `ssl` absent and `port in (80,5678)`; plus decoding `meta[name='n8n:config:sentry']` to get `release` and `environment`. Apply the same pattern to other automation/AI tools (Flowise, Langflow, Dify, Node-RED).
6. **Fit.** A plausible B2B buyer (small tech company), but it needs attribution enrichment.

---

## Record 8 — 41.66.212.34:18264 — Check Point Security Gateway/Management exposing its ICA certificate service (port 18264), Ghana Telecom business line, Tema GH

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 692245538 / 41.66.212.34 | |
| port / transport | 18264 / tcp | Check Point **Internal CA (ICA) web service** (CRL/certificate retrieval, used for SIC/VPN). Check Point advises restricting it, but it's often reachable on gateways that terminate site-to-site VPNs. |
| asn / org / isp | AS29614 / "Ghana Telecommunications Company Limited - …" ×2 (duplicated string) | The incumbent ISP (Vodafone Ghana, rebranded Telecel Ghana), not the owner. The org string is duplicated: a data-quality issue. |
| hostnames / domains | [] / [] | No PTR. The `_shodan.ptr` key is absent too. |
| location.* | Tema, Greater Accra (AA), GH; 5.670,-0.017 | Tema is Ghana's main port and industrial city. |
| os | null | It's Gaia (Linux-based) in reality. |
| product | Check Point SVN foundation httpd | Correct vendor. The "SVN foundation" (Secure Virtual Network) web server is Check Point's internal httpd. |
| devicetype | firewall | Correct. |
| data | HTTP/1.0 404 headers | Server Check Point SVN foundation, X-UA-Compatible IE=EmulateIE7 (legacy), X-Frame-Options, **HSTS max-age 1y + includeSubDomains** (served over plain HTTP, where browsers ignore it), Last-Modified **9 Apr 2025**. |
| http.status / title / title_hash | 404 / " 404 File Not Found " / 714506455 | The root path isn't served. ICA paths like /ICA_CRL… would be. |
| http.html / html_hash | 204-byte stock 404 page / 1121888723 | A fingerprint of the Check Point SVN 404 page. |
| http.server / server_hash | Check Point SVN foundation / 1031902555 | |
| http.components | HSTS (Security) | |
| http.headers.* | content-length 204, HSTS, server, last-modified, connection close, x-ua-compatible, date (9 s before the scan timestamp, so the clock is fine), x-frame-options, content-type | The Last-Modified date of Apr 2025 is likely the date of a Jumbo Hotfix/upgrade, which suggests the box was patched within the last ~19 months. |
| http.status/redirects/host/location | 404 / [] / IP / "/" | |
| robots/sitemap/securitytxt (+hashes) | null | |
| headers_hash / dom_hash / components_hash | 566171464 / -220894803 / -1458108667 | |
| http.favicon | absent | |
| tcp.fp / raw | t1_64_28960_10, tos28 / TTL 37 (initial 64, ~27 hops: an intercontinental path), window 28960 = 20×1448, **MSS 1290**, SACK, TS, WS 10 | Linux (Gaia, kernel 3.10). **An unusual MSS of 1290** points to MSS clamping for a tunnel/VPN overhead or a constrained upstream link, consistent with a VPN-terminating gateway. |
| uptime | 4666 | ≈ 3.2 days: a recent reboot (possibly maintenance or patching). |
| _shodan.* | module auto, region na | Shodan didn't know the port. It auto-detected HTTP. |
| hash / timestamp | -547652431 / 2026-11-27T01:00:04 | |
| link | absent | |
| opts | {} | |

**Analysis**
1. **What it is.** A Check Point Quantum Security Gateway (or a combined gateway and management server) running Gaia, with the ICA service exposed. Other ports on the same IP (443 SSL VPN/portal, 264 topology, 500 IKE) would very likely be open. **CVE-2024-24919** (the Quantum gateway arbitrary file read, KEV, widely exploited by ransomware groups) is on the 443 portal, and this record can't confirm or rule it out.
2. **Owner.** A business customer of Ghana Telecom/Telecel in Tema. Check Point gear means an organisation, not a home. The ICA certificate fetched from this port usually contains the **management server's object name** (`O=<mgmt-name>..`), which often embeds the company name. Shodan didn't capture it. Attribution: **low** from this record, though potentially high with an ICA-certificate pivot.
3. **Type/size.** **Mid-market to enterprise.** Check Point licensing plus a static business line in a port and industrial hub suggests a logistics, manufacturing, bank-branch or government-adjacent organisation.
4. **Posture.** Mixed. Good: an enterprise NGFW, evidence of patching in 2025, a recent reboot. Risky: management-plane and ICA services reachable from the Internet, and the history of Check Point gateway exploitation (CVE-2024-24919).
5. **Sales signal.** **Moderate.** The company already spends on security, so it's a mature buyer, and it's a candidate for MDR, firewall audit or exposure-management upsell. Rules: `devicetype == 'firewall'`, `http.server == 'Check Point SVN foundation'`, `port in (18264, 264, 18210, 19009)`, which means "management plane exposed". Then pivot the same `ip_str` for port 443 and the ICA cert subject.
6. **Fit.** A plausible B2B buyer, but unattributed.

---

## Record 9 — 64.27.67.79:500/udp — Cisco ASA/PIX-family IKEv1 VPN head-end answering Aggressive Mode (PSK + XAUTH, 3DES/SHA1/DH2) in a DataPipe (now Rackspace) managed-hosting range, NYC

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1075528527 / 64.27.67.79 | |
| port / transport | 500 / **udp** | IKE/ISAKMP. |
| asn / org / isp | AS14492 / DataPipe, Inc. ×2 | DataPipe was a managed-hosting provider, **acquired by Rackspace in 2017**, so the WHOIS org name is stale. The IP is a managed-hosting tenant's firewall. |
| hostnames / domains | [] / [] | No PTR, even though `_shodan.ptr` is true. |
| location.* | New York City, NY, US; 40.714,-74.006 | A city default (DataPipe's DCs were in Jersey City/NYC). |
| os | PIX OS 7.0.x | Shodan's guess from the IKE vendor-ID set. The real device is more likely a **Cisco ASA** (ASA code descends from PIX 7.0) or IOS EzVPN. A genuine PIX 7.0 (EOL around 2009–2013) would be extreme. |
| product | Cisco | The vendor only. |
| cpe / cpe23 / cpe23_hash | cpe:/o:cisco:pix:7.0.x / 1238926098 | A CPE derived from the OS guess. Matching CVEs against it would be noisy. |
| tags | ["vpn"] | |
| data | Shodan's parsed Main Mode response | Initiator SPI dfb1a1f8a5bd6f6d, Responder SPI accf3eeac1e0903f, Next Payload SA, v1.0, Identity Protection (Main Mode), no flags, msg id 0, length 104. |
| opts.raw | the 104-byte ISAKMP reply | **Decoded SA payload:** proposal #1, protocol ISAKMP, transform #14 KEY_IKE with **ENC=3DES (5), HASH=SHA1 (2), DH group 2 (MODP-1024), AUTH=pre-shared key (1), lifetime 28800 s**. Then a Vendor-ID payload 4048b7d56ebce88525e7de7f00d6c2d3c0000000. Of the transforms Shodan offered, the responder chose 3DES/SHA1/DH2/PSK, so **it accepts deprecated crypto** (3DES is SWEET32-era; DH group 2 is Logjam-weak). |
| isakmp.initiator_spi / responder_spi / next_payload / version / exchange_type / flags.* / msg_id / length | dfb1…, accf…, 1 (SA), 1.0, 2 (Main Mode), all False, 00000000, 104 | Main Mode handshake fields. |
| isakmp.vendor_ids[0] | 4048b7d56ebce88525e7de7f00d6c2d3c0000000 | The Cisco "IKE Fragmentation" VID. |
| isakmp.aggressive.* | initiator_spi a6517b6a97dca862, responder_spi d45b1b8f3f66be38, exchange_type 4 (**Aggressive Mode**), version 1.0, flags False, msg_id 0, next_payload 1, length 368 | **The device completed an Aggressive Mode response (368 bytes).** In IKEv1 Aggressive Mode with PSK, the responder sends its identity and a hash derived from the PSK in cleartext, so an attacker who guesses the group name can capture the hash and crack it offline (ike-scan/psk-crack; the classic CVE-2002-1623-style weakness). |
| isakmp.aggressive.vendor_ids[0..4] | 12f5f28c457168a9702d9fe274cc0100 (**Cisco Unity**), 09002689dfd6b712 (**XAUTH**), afcad71368a1f1c96b8696fc77570100 (**RFC 3706 Dead Peer Detection**), 4048b7d5…c0000000 (IKE Fragmentation), 1f07f70eaa6514d3b0fa96542a500100 (Cisco VPN-Concentrator/ASA-family VID) | Unity + XAUTH means a **Cisco remote-access VPN** (legacy Cisco VPN Client / EzVPN group with PSK plus user XAUTH). |
| udp.fp / udp.raw | u1_255_tos28 / IP total length 132 (20+8+104), IP-ID 18353, no DF, **TTL 239** (initial 255) | An initial TTL of 255 is typical of Cisco IOS/ASA. That's consistent. |
| _shodan.* | module ike, region na, ptr true | |
| hash / timestamp | 1417166211 / 2026-11-27T01:03:32 | |
| tcp, link, uptime, http | absent | It's UDP. |

**Analysis**
1. **What it is.** A Cisco ASA (Shodan says PIX 7.0) IKEv1 VPN concentrator offering remote-access VPN with group PSK plus XAUTH, **Aggressive Mode enabled**, and 3DES/SHA1/DH-group-2 accepted.
2. **Owner.** The tenant of a DataPipe/Rackspace managed-hosting environment. The `org` is the hosting provider (stale name). Attribution: **low**. Rackspace allocation records or other services on adjacent IPs would be needed.
3. **Type/size.** A firm that buys managed hosting with a dedicated Cisco firewall in NYC: a **mid-market or enterprise** company (finance, media, e-commerce were DataPipe's typical customers). The IKEv1 configuration suggests a legacy environment that hasn't been modernised in about 10+ years.
4. **Posture.** Poor: IKEv1 Aggressive Mode (offline PSK cracking is possible), legacy ciphers, possibly EOL PIX/ASA software. The edge VPN is the #1 ransomware initial-access vector. Good: it's a dedicated firewall at all, and DPD/fragmentation are enabled.
5. **Sales signal.** **Strong in substance** ("legacy VPN with crackable PSK, on a business-hosted range"). Rules:
   - `'isakmp.aggressive' in record AND isakmp.aggressive.length > 0` means Aggressive Mode is enabled.
   - Decode the SA attributes in `opts.raw`: `80010005` (3DES), `80010001` (DES), `80040002`/`80040001` (DH1/2), `80030001` (PSK).
   - `os ~ 'PIX'` or `cpe ~ 'cisco:pix'` means an EOL platform.
   - `isakmp.aggressive.vendor_ids` contains `09002689dfd6b712` (XAUTH), meaning remote-access users.
6. **Fit.** A plausible B2B buyer, but it needs attribution. It is not noise.

---

## Record 10 — 181.122.34.156:37777 — Dahua DH-XVR1A08 8-channel entry-level XVR (firmware 3.218.0000002.4), Tigo/Telecel Paraguay, San Lorenzo

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3044680348 / 181.122.34.156 | |
| port / transport | 37777 / tcp | The Dahua DVRIP port. |
| asn / org / isp | AS23201 / Telecel S.A. ×2 | Tigo Paraguay (Millicom), the ISP. |
| hostnames / domains | pool-156-34-122-181.telecel.com.py / telecel.com.py | A dynamic "pool-" PTR, so it's residential/dynamic. |
| location.* | San Lorenzo, region 11 (Central), PY; -25.340,-57.509 | A suburb of Asunción. |
| os | Linux 3.x | |
| product / version | Dahua DH-XVR1A08 / 3.218.0000002.4 | Correct. XVR1A08 = budget "Cooper" 8-channel 1080N/720p XVR. Same 3.218 firmware train as record 3. |
| dahua.serial_number | 5E04BFEPBQAB2F2 | The serial (and P2P ID) is leaked without authentication. |
| data | Shodan summary | |
| opts.raw | DVRIP 0xB4 reply with "3.218.0000002.4" | Same protocol behaviour as record 3. |
| tcp.fp / raw | t1_64_t10_5, **tos48** / TTL 42, window 14480, MSS 1460, SACK, TS, WS 5 | An old Linux 3.x stack. TOS 0x48 is DSCP/AF21-type marking, probably set by the ISP, not the host. |
| link | Ethernet or modem | |
| uptime | absent | The TCP timestamps were present, but Shodan omitted the field (inconsistent with record 3). |
| _shodan.* | module dahua-dvr, region na, ptr true | |
| hash / timestamp | 1259689841 / 2026-11-27T01:05:33 | |
| cpe / vulns / http | absent | |

**Analysis**
1. **What it is.** A low-end 8-channel Dahua XVR CCTV recorder. Its firmware likely predates the 2021 authentication-bypass fixes (CVE-2021-33044/33045). That's inferred from the version.
2. **Owner.** A dynamic-pool subscriber. Attribution: none.
3. **Type.** A home or micro-business (a small shop). 8 channels at the budget tier.
4. **Posture.** Poor (same as record 3): serial leak, old firmware, exposed DVRIP port.
5. **Sales signal.** Weak (can't be attributed, and it's a low-budget owner).
6. **Fit.** Noise for B2B. It could feed an aggregate "national CCTV exposure" statistic.

---

## Batch-level synthesis

### (a) Recurring patterns
- **5 of 10 are consumer or residential-access devices** (Hikvision camera, ZTE CPE, two Dahua XVRs, Hue bridge) on access-ISP ranges (TELUS, PTCL, Telmex, Telecel PY, DELTA). For all of them `org` = ISP, and hostnames are generic patterns: `s<ip>.bc.hsia`, `acceso-<ip>.prod-infinitum`, `pool-<ip>`, `host-xx.dfn.nl`. None of them can be attributed.
- **CCTV is overrepresented** (3/10). Both Dahua recorders run the same 2018–19 firmware train (3.218) and leak their serials over DVRIP before authentication.
- **The 3 most valuable B2B records are network edge/security devices** (Check Point gateway, Cisco IKE VPN) plus one SaaS-style self-hosted application (n8n). Each sits on an ISP or hosting range with **no hostname, no cert and no domain**, so the leads look strong but have no name attached.
- **Hosting/cloud ranges** (Alibaba, Hetzner, DataPipe/Rackspace, Evolus/MN-Consult) have `org` = the provider. The tenant is invisible.
- No `vulns`, `ssl` or `ssh` data in any record.

### (b) Hidden signals a naive reader would miss
1. **Versions hidden in encoded fields.** n8n's exact version (2.25.6) and its "development" environment are only in a **base64 `<meta name="n8n:config:sentry">`**, not in `version`/`cpe`. The ZTE model ("ZXHN H168N V3.5") is only in an **HTML-entity-encoded title**.
2. **IKE behaviour beats the product field.** `isakmp.aggressive` being present means Aggressive Mode is enabled (offline PSK cracking). The SA attributes in `opts.raw` show 3DES/SHA1/DH2. `product` just says "Cisco".
3. **Port semantics.** Port 18264 = Check Point ICA, which means "management plane exposed" and implies the presence of an enterprise firewall. Port 5201 = iperf3, which means infrastructure, even though `product` claims JD-GUI.
4. **Pre-authentication information leaks** sit in structured sub-objects: `dahua.serial_number`, `philips_hue.mac`/`bridge_id`.
5. **TCP/IP fingerprint sanity checks.** The honeypot's SYN-ACK has **no TCP options, a non-zero IP-ID and no DF bit**, which is impossible for real Windows. Initial TTL 255 on the IKE reply corroborates Cisco. MSS 1290 on the Check Point suggests VPN clamping.
6. **Clock skew in the HTTP `Date` header** (Hikvision: exactly −8 h) reveals the local timezone and sloppy configuration.
7. **`Last-Modified`/ETag mtimes** are a proxy for firmware age or patching (Check Point Apr 2025, Hue page 2021, Hikvision firmware 2023, n8n build Nov 2026).
8. **`org`≠`isp`** (record 6) shows sub-allocated address space. A stale `org` (DataPipe, which is now Rackspace) shows WHOIS lag.
9. **Uptime** from TCP timestamps (3 days on the Check Point) can hint at recent maintenance.

### (c) Usefulness of keys
- **(i) Company attribution.** In this batch, nothing gave a company name. The best candidates would have been `ssl.cert.subject`/SAN (absent), `hostnames`/`domains` (only ISP PTRs here), and `http.html`/`title` (only vendor boilerplate). `org`/`isp`/`asn` are most useful **negatively**, to classify an IP as ISP, cloud or hosting. `hostnames` patterns (`pool-`, `acceso-`, `hsia`, `static.*.clients.your-server.de`) reliably flag residential or unnamed cloud. `location` gives only a city. A useful lesson: attribution needs **pivots outside the single banner** (other ports on the same IP, CT logs, passive DNS, the Check Point ICA cert).
- **(ii) Need for security.**
  - Most useful: `_shodan.module`, `devicetype`, `isakmp.*`, `opts.raw`, decoded `http.html` meta tags, the vendor sub-objects (`hikvision.*`, `dahua.*`, `philips_hue.*`), `version`, `port` semantics, and `ssl` absent combined with a sensitive application.
  - Least useful in this batch: `cpe` (wrong or unversioned: jQuery, Windows-from-banner, PIX), `product` (wrong on 2 of 10), `tags.eol-product` (doubtful), and the various hashes (only good for clustering or fingerprinting, not for risk).

### (d) Data-quality issues
- **Wrong `product`:** "JD-GUI Java decompiler 0.3.3" on an iperf3 reply. ZTE `product` names the web server, not the device.
- **Fake or meaningless `version`:** "59869648" (honeypot).
- **Misleading CPEs:** `jquery:jquery` as the only CPE for a router. `microsoft:windows` taken from a fake banner. `cisco:pix:7.0.x` from a heuristic guess. Duplicate `nodejs:node.js` and `nodejs:nodejs`. Unversioned CPEs make CVE matching impossible.
- **Questionable tag:** `eol-product` on a current n8n/nginx stack.
- **Escaping inconsistency:** `data` holds literal `\\r\\n` / `\\t` for raw-TCP modules, while `opts.raw` has the true bytes. Always parse `opts.raw` for binary protocols.
- **Field presence is inconsistent:** `uptime` is missing on record 10 despite TCP timestamps. `_shodan.ptr` is absent on some records. `link` is absent on others. `org` strings are misspelled ("Telecommuication") or duplicated ("… - …").
- **Stale WHOIS:** DataPipe (now Rackspace). Geolocation artefacts: Hetzner → "Vaala", NYC and London city defaults.
- **`link` from MSS is unreliable:** "IPIP or SIT" for an ordinary TELUS line.
- **Hashes are computed on raw (encoded) text,** so the same visible title can hash differently if the encoding differs. Normalise before clustering.
