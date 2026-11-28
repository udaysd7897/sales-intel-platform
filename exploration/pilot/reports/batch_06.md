# Batch 06 — exhaustive read of 10 Shodan banners

Source: `exploration/pilot/batches/batch_06.jsonl` (10 records, scanned 2026-11-26/27 UTC).
Helper scripts: `pilot/b06_dump.py` (recursive key dump, output `pilot/b06_dump.txt`), `pilot/b06_decode.py` (tcp.raw decoder), `pilot/b06_certs.py` (PEM parse with LibreSSL).
Decoded artefacts: `pilot/decoded/b06_r10_favicon.{ico,png}`, `b06_r10_favicon_big.png`, `b06_r1_htmlimg.png` (inline image from the record 1 HTML).
Analysis was passive only. Nothing in the data was contacted.

---

## 0. Glossary of keys that appear in every record (so per-record tables can stay short)

| Key | Meaning / how to use it |
|---|---|
| `ip` | IPv4 as a 32-bit integer (e.g. 804931521 = 47.250.71.193). Redundant with `ip_str`, but useful for range joins. |
| `ip_str` | Dotted IP. |
| `port`, `transport` | Service port and L4 protocol (all `tcp` here). |
| `timestamp` | Shodan's banner collection time (UTC, no TZ suffix). This is the baseline for cert-expiry and "Date:" header skew. |
| `hash` | Shodan's 32-bit hash of the `data` banner. It changes whenever the banner text changes, so it can be used to dedupe identical banners or to diff a host between scans. |
| `data` | Raw banner text, the most authoritative field. Shodan's parsed fields come from it. |
| `opts` | Module options or extras. `{}` means nothing extra. `opts.raw` (records 7 and 9) is the raw bytes, hex-encoded. |
| `hostnames` | Reverse-DNS (PTR) names. `[]` means no PTR. |
| `domains` | Registrable domain(s) derived from `hostnames` (or certs). It can be wrong (see record 4). |
| `location.*` | GeoIP: city, country_code/name, region_code (ISO-3166-2 subdivision), lat/long, area_code (US-only legacy field, null everywhere here). This is the location of the IP block, not of the business. For cloud IPs it is the DC region. |
| `org` | The organisation the IP is registered to (WHOIS/RIR). Usually an ISP or cloud provider, rarely the real end user. |
| `isp` | Upstream ISP name. Usually ≈ org. |
| `asn` | Origin autonomous system. |
| `os` | Shodan's OS guess. Null means no guess. |
| `link` | Link-type guess derived from the TCP MSS (1460 → "Ethernet or modem", 1452 → "DSL" because of PPPoE overhead). It is absent when the SYN-ACK carried no MSS (records 6 and 9). |
| `uptime` | Derived from the TCP timestamp option (most likely minutes since boot). It is absent when there was no TS option (records 1, 6, 8, 9). |
| `tcp.fp` | Shodan's compact TCP fingerprint: `t1_<initialTTL>_<window or t<N> = N×MSS>_<wscale>_<option order M=MSS S=SACK T=TS N=NOP W=WS>_<flags: df, id0, tosXX>`. |
| `tcp.raw` | Hex of the target's SYN-ACK with the IP addresses, ports, seq and ack removed: 12 bytes of IP header (ver/IHL, TOS, len, IP-ID, flags/frag, TTL, proto, checksum), then TCP from the data-offset byte (offset/flags, window, checksum, urgent, options). I decoded all ten (table below). |
| `tcp.mptcp.supported` | Whether MultiPath TCP was offered. Present only in record 2 (false). |
| `_shodan.id` | UUID of this banner in Shodan. |
| `_shodan.crawler` | SHA1 identifying the scanning node. |
| `_shodan.region` | Scanner region (`eu` / `na`). |
| `_shodan.module` | The probe that produced the banner (`http`, `https`, `http-simple-new`, `ftp`, `smtp`, `amqp`, `auto`). This tells you how the port was spoken to. |
| `_shodan.options` | Module options. `{}` everywhere. |
| `_shodan.ptr` | Whether a PTR lookup was done (true everywhere). |
| `product` / `version` / `cpe` / `cpe23` / `cpe23_hash` | Shodan's product identification and CPE (2.2 and 2.3 forms). `cpe23_hash` is a hash of the CPE list, used to group identical stacks. |
| `vulns.<CVE>.*` | CVEs matched to `cpe` by version string. Each has `cvss`, `cvss_version`, `cvss_v2`, `references`, `summary`, `verified` (always **false**, i.e. inferred from the version and never tested), `epss` (probability of exploitation in the next 30 days), `ranking_epss` (percentile), and optionally `kev` (on CISA's Known Exploited Vulnerabilities list) and `ransomware_campaign`. |
| `tags` | Shodan labels such as `cloud`, `honeypot`, `self-signed`, `starttls`, `eol-product`. |
| `cloud.provider/region/service` | Cloud attribution. Region and service are null here, meaning Shodan knows the provider but not the product. |

### HTTP sub-keys (records 1, 2, 5, 10)
`http.status`, `http.title`, `http.server` (Server header), `http.host` (the Host value Shodan sent; it is the bare IP here, so no SNI/vhost was used and name-based vhosts are missed), `http.location` (path fetched, "/"), `http.redirects` (redirect chain followed, `[]` = none), `http.headers.*` (each response header, lower-cased), `http.html` (body), `http.robots`, `http.sitemap`, `http.securitytxt` (contents, null when not found), `http.components.<name>.categories/versions` (Wappalyzer-style tech detection), `http.favicon.{data,hash,location}`.

Hashes, and what each one fingerprints:
- `title_hash`: the title string
- `html_hash`: the full body (byte-identical pages)
- `dom_hash`: the DOM structure, which tolerates text changes and is good for clustering one product family
- `headers_hash`: the header-name set and order (a server-stack fingerprint)
- `server_hash`: the Server header
- `components_hash`: the detected tech set
- `robots_hash`, `sitemap_hash`, `securitytxt_hash`: those files
- `favicon.hash`: MurmurHash3 of the base64 favicon. This is the standard Shodan `http.favicon.hash:` pivot for identifying an appliance family across the internet.

All of these are exact-match pivots: "find every host with the same X".

### Decoded tcp.raw (SYN-ACK from the target)

| # | TTL (→initial) | DF | IP-ID | TOS | Window | Options | Reading |
|---|---|---|---|---|---|---|---|
| 1 | 46 (64) | 0 | 0xa945 | 0 | 2880 | MSS 1452, SACK, 14×NOP | Not a normal host stack. SYN-proxy / anti-DDoS / LVS front end (Alibaba WAF). The MSS of 1452 is what made Shodan label it "DSL". |
| 2 | 49 (64) | 1 | 0 | 0 | 28960 (20×1448) | MSS1460,SACK,TS,NOP,WS6 | Linux 3.x/4.x embedded |
| 3 | 55 (64) | 1 | 0 | 0 | 5792 (4×1448) | MSS1460,SACK,TS,NOP,WS7 | **Old Linux 2.6 kernel** (5792 is the 2.6-era initial window). Agrees with `os=Linux 2.6.x`. |
| 4 | 58 (64) | 1 | 0 | 0 | 28960 | …WS7 | Linux 3.x–4.x |
| 5 | 53 (64) | 1 | 0 | 0 | 28960 | …WS7 | Linux 3.10 (CentOS 7 kernel fits) |
| 6 | 86 (128) | 0 | 0x0600 | 0x04 | 8192 | **none** | Identical to record 9. A synthetic responder or SYN proxy, not a real nginx/Linux stack. |
| 7 | 56 (64) | 1 | 0 | 0 | 65160 (45×1448) | …WS7 | Modern Linux ≥4.19/5.x |
| 8 | 106 (128) | 1 | 0xdf27 | 0x28 | 65535 | MSS,NOP,WS8,NOP,NOP,SACK | **Windows** (Server 2012+), consistent with MailEnable |
| 9 | 86 (128) | 0 | 0x0600 | 0 | 8192 | **none** | Same synthetic responder as record 6. A "Linux/OpenSSH" banner sitting on a Windows-like optionless stack is implausible. |
| 10 | 49 (64) | 1 | 0 | 0 | 28960 | …WS5 | Embedded Linux (Dahua DVR) |

---

## Record 1 — 47.250.71.193:8080 — Alibaba Cloud WAF "site not onboarded" block page (shared WAF cluster IP, Kuala Lumpur)

| Key | Value | Meaning / inference |
|---|---|---|
| data | `HTTP/1.1 410 Gone`, `Server: Tengine`, `cache-control: no-cache, no-store`, `Pragma: no-cache`, chunked | Tengine is Alibaba's nginx fork. A 410 from a WAF means "this host/port is not configured". |
| opts | {} | none |
| port | 8080 | Alt-HTTP. The WAF listens on many ports. |
| hostnames / domains | [] / [] | No PTR, which is normal for Alibaba WAF VIPs. |
| timestamp | 2026-11-27T01:01:58 | — |
| location.* | Kuala Lumpur, MY, region 14, 3.14/101.69, area_code null | Alibaba ap-southeast-3 (Malaysia) region |
| org / isp | Alibaba Cloud LLC / Alibaba (US) Technology Co. | Cloud provider, not an end user |
| os | null | Not fingerprinted |
| http.status | 410 | Block response |
| http.title | 阿里云 Web应用防火墙 ("Alibaba Cloud Web Application Firewall") | A product page, not a customer site |
| http.server | Tengine | — |
| http.host | 47.250.71.193 | Fetched by IP, so the WAF has no vhost for it, which is exactly why it returns the block page |
| http.location / redirects | "/" / [] | — |
| http.headers.* | transfer-encoding chunked, server Tengine, connection keep-alive, pragma no-cache, cache-control no-cache no-store, date (matches timestamp), content-type text/html utf-8 | Standard Tengine. Server clock is correct. |
| http.html | 10.7 KB bilingual page. The JS config says "The protocol and port for the website are not added to Web Application Firewall… log on to the WAF console", and there is a link to `yundun.console.aliyun.com/?p=waf`. It embeds a 6 KB PNG (decoded: an orange browser window with an "i" info icon, Alibaba's error illustration). | Generic Alibaba WAF template. It contains no customer name. The same image was seen in batch 03 record 3, so this is a recurring template across batches. |
| http.robots / sitemap / securitytxt (+_hash) | null | Not present |
| http.title_hash 2112695968, html_hash -1228868710, dom_hash -431224993, headers_hash 2001189244, components_hash 1673621694, server_hash 1673621694 | — | All exact-match pivots for this WAF template. components_hash equals server_hash because the only component is Tengine. html_hash is ideal for an "Alibaba WAF error page → drop" filter rule. |
| http.components.Tengine.categories | Web servers | — |
| tags | ["cloud"] | — |
| ip | 804931521 | int form |
| tcp.fp / tcp.raw | t1_64_2880_-_MSNNNNNNNNNNNNNN_- | Anti-DDoS/SYN-proxy signature (see the tcp table) |
| _shodan.* | ptr true, options {}, module http-simple-new, id fa319a79…, crawler 7f43fd5d…, region eu | — |
| cloud.provider / region / service | Alibaba Cloud / null / null | Shodan doesn't tag it as the WAF service. That is a gap. |
| link | DSL | **Wrong.** It is a MSS-1452 artefact of the WAF's SYN proxy, not a DSL line. |
| hash | -2014078478 | banner hash |
| transport / product / ip_str / asn | tcp / Tengine / 47.250.71.193 / AS45102 (Alibaba) | — |
| version, cpe, vulns, uptime | absent | No version, so no CVE match. No TS option, so no uptime. |

1. **What it is:** a shared Alibaba Cloud WAF edge node (Tengine) answering on a port with no configured site. Shodan's `product=Tengine` is technically right but misses the role.
2. **Owner:** Alibaba itself. The protected customer is unknowable from this banner. Attribution: none / low.
3. **Business type:** cloud infrastructure.
4. **Posture:** n/a. This is the provider's hardened edge. Seeing it only means some Alibaba customer bought WAF.
5. **Sales signals:** none. A suppression rule should drop it: `http.title` contains "Web应用防火墙" OR `http.html_hash == -1228868710` OR (`org` ~ Alibaba AND `http.status==410` AND `http.server=="Tengine"`).
6. **Fit:** noise (provider infrastructure).

---

## Record 2 — 59.16.0.1:443 — Korean CCTV DVR/NVR "CMS Web Viewer" on lighttpd 1.4.54, default OpenSSL cert (KT broadband, Incheon)

| Key | Value | Meaning / inference |
|---|---|---|
| data | 200 OK, `Server: lighttpd/1.4.54`, Last-Modified **Fri 18 Dec 2020**, ETag "892704584", Content-Length 1360 | The Last-Modified date dates the firmware/web bundle build (Dec 2020). It has not been updated in about 6 years. |
| opts | {} | — |
| port | 443 | HTTPS web viewer exposed to the internet |
| hostnames / domains | [] / [] | No PTR. KT residential/SOHO lines often have none. |
| location.* | Incheon, KR, region 28, area_code null | — |
| org / isp | Korea Telecom / Korea Telecom | ISP, not the owner |
| os | null | — |
| uptime | 121164 | ≈84 days if the unit is minutes |
| http.status / title | 200 / "CMS Web Viewer" | — |
| http.server | lighttpd/1.4.54 | 2019-era lighttpd |
| http.host | 59.16.0.1 | — |
| http.headers.* | content-length 1360, accept-ranges bytes, server, last-modified, etag, date (matches scan), content-type | No security headers at all (no HSTS, X-Frame-Options or CSP) |
| http.html | Login form (`txtUid`, `txtPw`, CONNECT button, "Device is not connected"). Hidden download links `CMSPluginInstaller64.msi`, `CMSPluginInstaller32.msi`, `CMSPluginInstallerOSX.pkg`. `<object type="application/x-cmsplugin">`. `X-UA-Compatible IE=9` | A classic Korean OEM DVR/NVR web client that needs a browser plugin (NPAPI/ActiveX era). "CMS" here means Central Monitoring System, i.e. video surveillance. |
| http.robots/sitemap/securitytxt (+hashes) | null | — |
| http.redirects / location | [] / "/" | — |
| http.components.lighttpd | categories Web servers, versions ["1.4.54"] | — |
| hashes | title 1659421245, dom 1291642178, components 817171142, headers -1271825058, html 1901075043, server -1477767370 | `html_hash` / `title_hash` would cluster every device of this OEM family |
| ip | 990904321 | — |
| cpe / cpe23 / cpe23_hash | lighttpd 1.4.54 / 1274653529 | Shodan identifies only the web server, **not the DVR**. The product is missing. |
| tcp.fp / raw | t1_64_t20_6_MSTNW_df,id0 | Embedded Linux |
| tcp.mptcp.supported | false | — |
| _shodan.* | ptr true, options {}, module https, id 9d4d3386…, crawler f0a69a80…, region eu | — |
| ssl.chain_sha256 | [10f5e7b6…] | Single cert, so no chain |
| ssl.jarm | 2ad2ad16d2ad2ad22c2ad2ad2ad2adf500…6112 | TLS-server fingerprint. Clusters the same OEM firmware. |
| ssl.ja3s | 758945630046fd37070521b8544d1fe8 | Server-hello fingerprint |
| ssl.tlsext | server_name, renegotiation_info, ec_point_formats, session_ticket | — |
| ssl.versions | -SSLv2, -SSLv3, **TLSv1, TLSv1.1**, TLSv1.2, -TLSv1.3 | Deprecated TLS 1.0/1.1 enabled, no TLS 1.3 |
| ssl.dhparams | 1024-bit, fingerprint "RFC5114/1024-bit MODP Group with 160-bit Prime Order Subgroup", prime/generator/public_key hex | **Weak 1024-bit DH** (Logjam class) using the controversial RFC 5114 group |
| ssl.acceptable_cas / alpn / ocsp | [] / [] / {} | No client-cert auth, no ALPN (no HTTP/2), no OCSP stapling |
| ssl.cert.issued / expires / expired | 2019-05-06 / 2020-05-05 / **true** | Expired 6.5 years before the scan. Generated once at the factory or first boot. |
| ssl.cert.subject / issuer | C=KR, ST=Some-State, O=**Internet Widgits Pty Ltd** (identical) | The OpenSSL default DN, **self-signed** (Shodan didn't add a `self-signed` tag here, which is inconsistent with record 3) |
| ssl.cert.fingerprint sha256/sha1, serial | 10f5e7b6… / 4a1e4dbf… / 12437404113968793907 | A shared-firmware cert would recur across devices. Pivot on the sha256. |
| ssl.cert.sig_alg / version / pubkey | sha256WithRSA / v3 (value 2) / RSA-2048 | Acceptable crypto, but a bad cert |
| ssl.cert.extensions | SKI, AKI, basicConstraints CA:TRUE | Leaf marked as a CA, which is typical of `openssl req -x509` defaults |
| ssl.cipher | TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384, 256 bits | The negotiated cipher is fine |
| ssl.trust.revoked / browser | false / null | null = not browser-trusted (self-signed) |
| ssl.handshake_states | full OpenSSL client state trace, ending "SSL negotiation finished successfully" | The handshake completed |
| link | Ethernet or modem | MSS 1460 |
| hash | 2007975549 | — |
| product / version | lighttpd / 1.4.54 | — |
| ip_str / asn | 59.16.0.1 / AS4766 (KT) | A `.0.1` address. This is the first host of a /16, which is unusual for a CPE. It may be KT business static space. |
| vulns | 1: CVE-2022-22707 (CVSS 5.9, v2 4.3, EPSS 0.097, 95.6th pct; mod_extforward DoS in a non-default config); verified false; no KEV | Low real impact. The real risk is the exposed DVR login, not this CVE. |

1. **What it is:** the web login of a Korean-OEM CCTV DVR/NVR (plugin-based "CMS Web Viewer"), firmware web bundle from Dec 2020. Shodan's `product=lighttpd` misses the device class entirely, and there is no `devicetype`.
2. **Owner:** unknown. KT is the ISP. Attribution: low. There is no name in the cert, HTML or PTR.
3. **Business type:** a small physical business (shop, restaurant, small factory or apartment block) with a CCTV installer-provided recorder, or a home user. Probably SMB.
4. **Posture (risky):** internet-exposed camera recorder login, expired self-signed default cert, TLS 1.0/1.1, 1024-bit DH, 6-year-old web bundle, plugin-era client (users told to install MSI plugins). **Good:** nothing beyond TLS 1.2 being available.
5. **Sales signals:** medium-strength "physical-security device on the internet" signal for an MSP or CCTV-security offering. Detect with `http.title=="CMS Web Viewer"`, `http.html` containing `CMSPluginInstaller`, `ssl.cert.subject.O=="Internet Widgits Pty Ltd"`, `ssl.cert.expired==true`, `ssl.dhparams.bits<2048`, `"TLSv1"` in `ssl.versions`, and an old `http.headers.last-modified`.
6. **Fit:** a weak B2B lead. It is unattributable without an IP-to-business enrichment step and could be residential. It is useful in aggregate (e.g. "N exposed DVRs in Incheon ISP space").

---

## Record 3 — 87.106.250.85:21 — ProFTPD 1.3.5a on a ~16-year-old IONOS (1&1) dedicated root server, SSLv3 + 1024-bit SHA1 self-signed cert

| Key | Value | Meaning / inference |
|---|---|---|
| data | `220 ProFTPD 1.3.5a Server (ProFTPD) [87.106.250.85]`; `530 Login incorrect.` (Shodan's anonymous attempt failed); HELP list (SITE, MLSD and others; `*` = unimplemented); `214 Direct comments to root@82.165.47.29`; FEAT list | **Hidden detail:** the admin contact points to a *different* IONOS IP (82.165.47.29). This suggests the server was cloned or migrated from another 1&1 box, or the ServerAdmin was never changed. `SITE` is enabled, which matters for the mod_copy (SITE CPFR/CPTO) exploits. |
| opts | {} | — |
| port | 21 | Plain FTP with AUTH TLS optional |
| hostnames | s15363112.onlinehome-server.info | **The default PTR for a 1&1/IONOS dedicated root server.** The customer never set their own rDNS. |
| domains | onlinehome-server.info | IONOS's own domain, not the customer's |
| timestamp | 2026-11-27T01:02:55 | — |
| location.* | Stuttgart, DE, BW | Geo of the IONOS block. The DC is probably Karlsruhe or Baden. |
| org / isp | IONOS SE | Hosting provider |
| os | Linux 2.6.x | Corroborated by the TCP window 5792. **Kernel 2.6 is EOL since 2016.** |
| ftp.anonymous | false | Anonymous login refused (good) |
| ftp.features.* | EPSV, MLST(modify,perm,size,type,unique,UNIX.group/mode/owner), MFF(modify,UNIX.group,UNIX.mode), PROT, AUTH [TLS], EPRT, PBSZ, CCC, REST [STREAM], MFMT, TVFS, SSCN, MDTM, SIZE | Parsed FEAT output. It confirms mod_tls (AUTH TLS/PBSZ/PROT/CCC/SSCN). |
| ftp.features_hash | -1328412511 | Groups servers with the same feature set (same build and config) |
| uptime | 62817 | ≈43 days |
| hash | 1269228505 | — |
| tags | starttls, self-signed | — |
| ip | 1466628693 | — |
| tcp.fp / raw | t1_64_t4_7_MSTNW_df,id0, window 5792 | Old Linux |
| _shodan.* | ptr true, options {}, module ftp, id cfdc81cb…, crawler 240a12b6…, region eu | — |
| ssl.chain_sha256 | [7ac317d5…] | Single self-signed cert |
| ssl.tlsext | renegotiation_info only | A very old OpenSSL |
| ssl.versions | [] | Not enumerated for FTP-STARTTLS. Empty means not tested, **not** "no TLS". |
| ssl.acceptable_cas / alpn / ocsp | [] / [] / {} | — |
| ssl.ja3s | e1691a31bfe345d2692da75636ddfb00 | — |
| ssl.jarm | absent | JARM was not run over STARTTLS |
| ssl.cert.issued / expires | **2010-05-20 → 2010-07-19** (60-day validity) | Generated at the original install in May 2010. **Expired 16 years ago.** The server image dates to 2010. |
| ssl.cert.expired | true | — |
| ssl.cert.subject / issuer | C=DE, ST=Germany, CN=s15363112.onlinehome-server.info, emailAddress=webmaster@s15363112… (identical) | Self-signed and auto-generated by the 1&1 image (Plesk/Parallels style) |
| ssl.cert.fingerprint / serial | sha256 7ac317d5…, sha1 d528dc15…, serial 14903021241117532195 | — |
| ssl.cert.sig_alg | **sha1WithRSAEncryption** | Deprecated |
| ssl.cert.pubkey | **RSA 1024** | Below every modern minimum |
| ssl.cert.version / extensions | v3 / SKI, AKI (with full issuer DN), basicConstraints CA:TRUE | — |
| ssl.cipher | **SSLv3**, DHE-RSA-AES256-SHA, 256 | **The server negotiated SSLv3** (POODLE). It is ancient OpenSSL 0.9.8/1.0.0. |
| ssl.trust.revoked / browser | false / null | Untrusted |
| ssl.handshake_states | [] | Not recorded for the STARTTLS path |
| link | Ethernet or modem | — |
| transport / product / version | tcp / ProFTPD / 1.3.5a | Released 2015 |
| cpe / cpe23 | proftpd 1.3.5a | Correct |
| ip_str / asn | 87.106.250.85 / AS8560 (IONOS) | — |
| vulns | **13 CVEs**: CVSS 4.9–9.8 (one 9.8, eight 7.1–8.7, three 4.9–5.9 range incl. Terrapin 5.9). Max EPSS **0.935** (CVE-2023-48795 Terrapin, 99.8th pct). CVE-2019-12815 (mod_copy, unauth RCE / file copy, CVSS 9.8, EPSS 0.573, 99.1 pct). CVE-2026-42167 (mod_sql RCE via username, public PoC from ZeroPath, EPSS 0.074). Five 2026 mod_sftp/ACL CVEs (CVSS-v4 7.1–8.7). No `kev` and no `ransomware_campaign` fields on any of them. All verified:false. | The version match is credible: 1.3.5a really is in all these ranges. **Caveats:** Terrapin is an SSH-transport bug. It applies to ProFTPD only if mod_sftp is enabled, and this port 21 is FTP, so the top-EPSS CVE is probably irrelevant to this service. Likewise mod_sql, mod_radius and mod_sftp CVEs depend on optional modules. CVE-2019-12815 needs mod_copy (which is enabled by default in many builds) and is the realistic one. Note that CVE-2015-3306 (KEV-listed mod_copy) is correctly *not* listed, because it was fixed in 1.3.5a. |

1. **What it is:** the FTP service of a 1&1/IONOS dedicated root server provisioned around May 2010. It still runs a 2.6 kernel, ancient OpenSSL (SSLv3) and ProFTPD 1.3.5a. It is likely a Plesk/Confixx-era web-hosting box (FTP for website uploads).
2. **Owner:** an IONOS customer whose name does not appear. The hostname is the IONOS default, and the admin email is `root@<another IONOS IP>`. Attribution: low (the customer could be found via IONOS abuse/WHOIS or by passive-DNS of domains pointing at this IP, outside this data).
3. **Business type:** an SMB or small web agency running its own legacy server. It is possibly a small reseller hosting several sites. A 16-year-old untouched box means no dedicated IT.
4. **Posture:** severe neglect. Cleartext FTP credentials (TLS optional), SSLv3, a 1024-bit SHA1 cert expired since 2010, an EOL kernel, and a 2015 FTP daemon with a 9.8 RCE-class CVE. Good: anonymous login disabled.
5. **Sales signals:** **strong**. "Legacy server, never maintained" is a perfect managed-hosting, migration or security-audit pitch. Rules: `ssl.cert.expires < timestamp - 5y`; `ssl.cert.pubkey.bits < 2048`; `ssl.cert.sig_alg` contains sha1; `ssl.cipher.version=="SSLv3"`; `os` ~ "Linux 2.6"; `tcp.fp` window `t4` (5792); `hostnames` matching `^s\d+\.onlinehome-server\.info$` (default provider PTR = unmanaged rDNS); any vuln with CVSS ≥ 9 and EPSS ≥ 0.5; `data` containing "Direct comments to root@".
6. **Fit:** a plausible SMB buyer, but it needs owner enrichment. Not a honeypot (the details are consistent and the crypto is far too old to be staged).

---

## Record 4 — 193.3.21.24:25 — Postfix MTA of SAB SYSTEM SASU (small French IT/hosting company with its own ASN), VRFY enabled, broken PTR

| Key | Value | Meaning / inference |
|---|---|---|
| data | `220 sabsystem.com ESMTP Postfix (Ubuntu)`; EHLO reply: PIPELINING, SIZE 10240000 (10 MB), **VRFY**, ETRN, STARTTLS, ENHANCEDSTATUSCODES, 8BITMIME, DSN | myhostname = sabsystem.com. Ubuntu package. **VRFY enabled** (user enumeration). STARTTLS offered (good). ETRN suggests it may act as a backup MX or relay for customers. |
| opts | {} | — |
| port | 25 | Public MX/SMTP |
| hostnames | `000026.magiclegendre.fr.21.3.193.in-addr.arpa` | **A misconfigured PTR:** the record value was written without a trailing dot, so the zone origin got appended. It reveals that the IP was meant to PTR to `000026.magiclegendre.fr`, likely a customer or another brand. |
| domains | ["193.in-addr.arpa"] | **Shodan derived a nonsense domain** from that broken PTR (data-quality issue) |
| location.* | Chatou, FR, IDF | Paris western suburbs |
| org / isp | SAB SYSTEM SASU / SAB_SYSTEM SAB SYSTEM SASU | **The org is the real business**, not an ISP. A SASU is a French single-shareholder company. |
| asn | AS210684 | A small, recent (210xxx range, roughly 2019+) ASN owned by SAB System, i.e. it runs its own IP space |
| os | null | — |
| uptime | 202938 | ≈141 days, so no reboot (kernel patching) for ~4.7 months |
| hash | -2025847727 | — |
| tcp.fp / raw | t1_64_t20_7_MSTNW_df,id0 | Linux |
| link / transport | Ethernet or modem / tcp | — |
| ip | 3238204696 | — |
| _shodan.* | ptr true, options {}, module smtp, id ff263704…, crawler 487814a7…, region eu | — |
| product | Postfix smtpd | — |
| cpe / cpe23 | cpe:/a:postfix:postfix (no version) | Postfix doesn't disclose its version, so **no CVEs can be matched**, and the `vulns` key is absent. Absence of vulns ≠ secure. |
| ip_str | 193.3.21.24 | — |
| version, ssl, tags | absent | Shodan's SMTP module didn't record a STARTTLS cert here (no `ssl` key), although STARTTLS is advertised |

1. **What it is:** the Postfix mail server (Ubuntu) for sabsystem.com, probably also handling mail for hosted customers (ETRN, the magiclegendre.fr PTR).
2. **Owner:** **SAB SYSTEM SASU**, domain sabsystem.com. Attribution: **high** (org, ASN, banner hostname and domain all agree).
3. **Business type:** a small French IT services / hosting / MSP company (owns an ASN, hosts other domains). Size: micro to small (a SASU, a single PTR-misconfigured /24).
4. **Posture:** VRFY on (user enumeration, helps password spraying), sloppy DNS (broken PTR, which hurts mail deliverability and suggests operational immaturity), 141 days without a reboot. Good: STARTTLS, no version disclosure, sensible 10 MB limit.
5. **Sales signals:** moderate. Mail hygiene issues suggest an email-security or DNS-hygiene offering, and because they are an MSP they are also a **channel/partner** prospect. Rules: `"VRFY"` in `data` on smtp module; `hostnames` matching `\.in-addr\.arpa$` (broken PTR); `org` not in a known ISP/cloud list AND `asn` small, which flags "self-hosted company network"; `uptime` > 90 days.
6. **Fit:** good. A real, named B2B entity, the cleanest attribution in the batch.

---

## Record 5 — 50.244.26.81:8443 — "internal.watchmegrow.com" Apache on CentOS 7 (EOL), default test page, cert expiring in 6 days (Comcast Business, Orland Park IL)

| Key | Value | Meaning / inference |
|---|---|---|
| data | 403 Forbidden, `Server: Apache` (ServerTokens Prod), Last-Modified **Thu 16 Oct 2014**, ETag "1321-5058a1e728280", 4897 bytes | 403 + this exact 4897-byte page = the CentOS 7 `welcome.conf` "noindex" page (httpd-2.4.6 package, built Oct 2014). This identifies the OS as **CentOS 7, EOL 30 June 2024**. |
| opts | {} | — |
| port | 8443 | Secondary HTTPS, probably an admin/internal app |
| hostnames | internal.watchmegrow.com | **Real company domain via PTR.** The PTR was set by the customer on a static Comcast Business IP. |
| domains | watchmegrow.com | — |
| location.* | Orland Park, IL, US | Chicago SW suburbs |
| org / isp | Comcast Cable Communications, LLC | ISP. 50.244.0.0/14 is Comcast Business static space. |
| os | null | — |
| uptime | 2454 | ≈1.7 days, a recent reboot |
| http.status / title | 403 / "Apache HTTP Server Test Page powered by CentOS" | Default page. The real app was not served by IP. |
| http.server | Apache | Version hidden |
| http.host | 50.244.26.81 | Fetched by IP, so the vhost for internal.watchmegrow.com was not hit |
| http.robots | `User-agent: *` (twice), Allow `/index.php*`, `/calendar.php*`, `/programs.php*`, `/help.php*`, `/menu.php*`; Disallow `/index.php?op1*` | **Hidden signal:** robots.txt exposes the real PHP application (calendar, programs, menu, which looks like a childcare/education center portal). The duplicated UA line shows it was hand-edited. |
| http.robots_hash | 1691217111 | — |
| http.sitemap / securitytxt (+hash) | null | No security.txt |
| http.headers.* | content-length, accept-ranges, server, last-modified, etag, date (matches), content-type | No HSTS or other security headers |
| http.html | Stock CentOS "Testing 123.." page, references /var/www/html and /etc/httpd/conf.d/welcome.conf | — |
| http.components | Bootstrap (UI frameworks), Apache HTTP Server (web servers) | Bootstrap comes from the test page itself |
| hashes | title 1301633858, dom -1560891734, components -921400643, headers 1119926580, html 423226475, server 869690771 | `html_hash 423226475` = "CentOS 7 default page", a great EOL-OS detector |
| ip | 854858321 | — |
| cpe / cpe23 / cpe23_hash | apache http_server (no version), getbootstrap bootstrap / -109827094 | Without a version, **no vulns** were matched, even though CentOS 7 httpd 2.4.6 is EOL and unpatched since mid-2024 |
| tcp.fp / raw | t1_64_t20_7_MSTNW_df,id0 | Linux 3.10 |
| _shodan.* | ptr true, options {}, module https, id 0287a43a…, crawler 78039f81…, region eu | — |
| ssl.chain_sha256 | 3 certs: leaf feec6909…, GoDaddy G2 intermediate 973a4127…, GoDaddy Root G2 45140b32… | Sends the root too (harmless misconfig) |
| ssl.jarm | 05d02d20d21d20d05c05d02d05d20d74fcf65…a827 | — |
| ssl.ja3s | e35df3e00ca4ef31d42b34bebaa2f86e | — |
| ssl.tlsext | renegotiation_info, ec_point_formats, session_ticket | — |
| ssl.versions | [] | Not enumerated on this scan |
| ssl.acceptable_cas / alpn / ocsp | [] / [] / {} | No HTTP/2, no OCSP stapling |
| ssl.cert.issued / expires | 2025-12-03 → **2026-12-03** | **Expires 6 days after the scan** (2026-11-27). A renewal is imminent and could lapse. |
| ssl.cert.expired | false | — |
| ssl.cert.subject.CN | *.internal.watchmegrow.com | Wildcard for an "internal" subdomain served on the public internet. That points to internal tooling exposed. |
| ssl.cert.extensions | basicConstraints CA:FALSE (critical), EKU serverAuth+clientAuth, keyUsage digitalSignature+keyEncipherment (critical), CRL `crl.godaddy.com/gdig2s1-70468.crl`, certificatePolicies (2.23.140.1.2.1 = **DV**, GoDaddy CPS), AIA OCSP `ocsp.godaddy.com` + caIssuers gdig2.crt, AKI, SAN `*.internal.watchmegrow.com`, `internal.watchmegrow.com`, SKI, CT SCTs | A paid GoDaddy DV wildcard, 1-year manual-renew style (not ACME/Let's Encrypt). Manual renewal raises the lapse risk. |
| ssl.cert.issuer | GoDaddy Secure CA G2, Scottsdale AZ | — |
| ssl.cert.fingerprint / serial / sig_alg / version | feec6909… / 8147111f… / 18372613092841125446 / sha256RSA / v3 | — |
| ssl.cert.pubkey | RSA 2048 | Fine |
| ssl.cipher | TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384 | Fine. No TLS 1.3 negotiated (OpenSSL 1.0.2 on CentOS 7 has no TLS 1.3). |
| ssl.trust.browser | mozilla/apple/microsoft true; revoked false | Publicly trusted |
| ssl.handshake_states | full successful trace | — |
| link / hash / transport | Ethernet or modem / 630853492 / tcp | — |
| product | Apache httpd | No version |
| ip_str / asn | 50.244.26.81 / AS33491 (Comcast) | — |

1. **What it is:** an on-premises CentOS 7 Apache server for watchmegrow.com's internal/portal app on 8443, reached by IP so it shows the default page. The robots.txt shows a PHP app with calendar, programs and menu routes. Shodan's product is right but has no version or OS. The EOL OS is only inferable from html_hash/title.
2. **Owner:** **WatchMeGrow** (watchmegrow.com). From my background knowledge this appears to be a provider of live-video webcams for childcare centers. The calendar/programs/menu routes fit a childcare portal. Attribution: **high** for the domain (PTR + cert SAN agree), medium for the business description.
3. **Business type:** a US SMB (childcare tech, or a daycare using it) self-hosting on a Comcast Business static line in suburban Chicago. Small IT footprint.
4. **Posture:** EOL CentOS 7 (no security updates since 2024-06), "internal" app exposed to the internet, default welcome page leaking the OS, cert expiring in 6 days with manual renewal, no HSTS or security headers, no TLS 1.3. Good: trusted cert, version banner suppressed, strong cipher. The **data sensitivity is high** (children's video/PII), which raises regulatory and reputational stakes.
5. **Sales signals:** **strong and timely.** Rules:
   - `0 < ssl.cert.expires - timestamp < 30d`: cert expiry imminent, which gives a natural outreach hook.
   - `http.title` == "Apache HTTP Server Test Page powered by CentOS", or `http.html_hash == 423226475`: EOL OS.
   - `hostnames` or `ssl.cert.subject.CN` containing `internal|intranet|admin|dev|staging`: internal asset exposed.
   - `http.robots` revealing application paths.
   - `org` = residential/business ISP + a company domain in PTR/cert: on-prem SMB.
6. **Fit:** an excellent B2B lead. A named US SMB, sensitive data, concrete and fixable issues.

---

## Record 6 — 8.149.165.238:8443 — nginx 1.22.1 HTTP→HTTPS redirect on Alibaba Cloud Hangzhou, tagged honeypot (synthetic TCP stack)

| Key | Value | Meaning / inference |
|---|---|---|
| data | `302 Moved Temporarily`, `Server: nginx/1.22.1`, `Location: https://8.149.165.238:443/`, Connection close, 145-byte default nginx 302 body | Port 8443 answers plain HTTP and bounces to 443. There is no `http.*` parsed block, even though the module is `https`. The module/parse mismatch looks like a data-quality issue. |
| opts | {} | — |
| port | 8443 | — |
| hostnames / domains | [] | — |
| location.* | Hangzhou, CN, ZJ | Alibaba cn-hangzhou |
| org / isp | Aliyun Computing Co.LTD / Hangzhou Alibaba Advertising Co.,Ltd. | Cloud |
| os | null | — |
| product / version | nginx / 1.22.1 | Debian 12's stock nginx version |
| hash | 1943998398 | — |
| tags | **cloud, honeypot** | Shodan's honeypot classifier fired |
| tcp.fp / raw | t1_128_8192_-_-_tos04: TTL 86 (128-initial), win 8192, **no TCP options**, IP-ID 0x0600, TOS 0x04 | A Windows-like, option-less SYN-ACK in front of a "Linux nginx" contradicts the banner. It is byte-identical to record 9 (another Alibaba IP in another city), so this is a synthetic/deception responder or a cloud SYN-proxy. That explains the missing `link` and `uptime`. |
| cloud.provider / region / service | Alibaba Cloud / null / null | — |
| cpe / cpe23 / cpe23_hash | cpe:2.3:a:f5:nginx:1.22.1 / 1346937322 | — |
| transport / ip / ip_str / asn | tcp / 144025070 / 8.149.165.238 / AS37963 | — |
| _shodan.* | ptr true, options {}, module https, id 7f693fa7…, crawler cdd92e2d…, region eu | — |
| vulns | 2: CVE-2025-23419 (CVSS-v4 5.3, EPSS 0.027; TLS session-resumption bypass of client-cert auth, which needs a specific multi-vhost mTLS config) and **CVE-2023-44487 HTTP/2 Rapid Reset** (CVSS 7.5, EPSS 0.99999, **kev:true, ransomware_campaign "Unknown"**). verified:false. | **Caution:** the only KEV is a protocol-level DoS that applies to almost every HTTP/2 server version. It is KEV-listed because it was used for DDoS, not intrusion. A naive "kev==true → hot lead" rule would fire on most nginx hosts on earth, and this host isn't even shown to speak HTTP/2. |

1. **What it is:** claims to be nginx 1.22.1 redirecting to 443. The TCP evidence and the honeypot tag say it is likely a deception sensor or shared front end. Low trust.
2. **Owner:** an unknown Alibaba Cloud tenant (or a honeypot operator). Attribution: none.
3. **Business type:** unknown.
4. **Posture:** nothing assessable. The CVEs are version-inferred and generic.
5. **Sales signals:** none. It is an exclusion example. Rules: drop `"honeypot" in tags`. Also drop the option-less fingerprint `tcp.fp` matching `^t1_128_8192_-_-_` on cloud ASNs, and down-weight CVE-2023-44487 (and similar protocol-DoS KEVs) in scoring.
6. **Fit:** noise / honeypot.

---

## Record 7 — 164.68.103.102:5672 — RabbitMQ 3.11.13 (EOL) AMQP broker exposed on a Contabo VPS, node "rabbit@univa", PLAIN auth without TLS

| Key | Value | Meaning / inference |
|---|---|---|
| data | Shodan's pretty-print of AMQP Connection.Start: protocol 0-9, RabbitMQ 3.11.13, Erlang/OTP 25.0.4, capability list | — |
| opts.raw | hex of the AMQP `Connection.Start` frame (decoded: capabilities table, `cluster_name S "rabbit@univa"`, copyright, information, platform, product, version, mechanisms `AMQPLAIN PLAIN`, locales `en_US`, frame-end 0xCE) | The decoded bytes match the parsed fields exactly, so the parsing is trustworthy |
| port | 5672 | Non-TLS AMQP (TLS would be 5671) |
| hostnames / domains | vmi541858.contaboserver.net / contaboserver.net | **The default Contabo VPS PTR** (`vmi` + 6-digit VM id). The customer never set rDNS. |
| timestamp | 2026-11-27T00:59:42 | — |
| location.* | Frankfurt am Main, DE, HE | Contabo DE DC (Nuremberg/Munich in reality, geo says Frankfurt) |
| org / isp | Contabo GmbH | Budget VPS host |
| os | null | — |
| product / version / platform | RabbitMQ / 3.11.13 / Erlang/OTP 25.0.4 | 3.11.13 was released April 2023. **The 3.11 series is EOL** (community support ended 2023/24). |
| amqp.server_properties.* | information "Licensed under the MPL 2.0…", product RabbitMQ, copyright "2007-2023 VMware", capabilities {exchange_exchange_bindings, connection.blocked, authentication_failure_close, direct_reply_to, basic.nack, per_consumer_qos, consumer_priorities, consumer_cancel_notify, publisher_confirms: all true}, **cluster_name rabbit@univa**, platform, version | `cluster_name` defaults to `rabbit@<hostname>`, which **leaks the internal hostname "univa"**. That is likely a project or company name (e.g. a university-related app or a product called "Univa"). The capabilities are standard defaults. |
| amqp.version_major / minor | 0 / 9 | AMQP 0-9-1 |
| amqp.mechanisms | AMQPLAIN PLAIN | **Password auth in cleartext** over non-TLS 5672 |
| amqp.locales | en_US | — |
| tags | eol-product | Shodan already flags the EOL version |
| ip | 2755946342 | — |
| uptime | 11237 | ≈7.8 days |
| cpe / cpe23 / cpe23_hash | broadcom:rabbitmq_server:3.11.13 / -1425001164 | The vendor appears as Broadcom (post-VMware acquisition) |
| tcp.fp / raw | t1_64_t45_7_MSTNW_df,id0, win 65160 | Modern Linux (Ubuntu 22.04-class) |
| _shodan.* | ptr true, options {}, module amqp, id 7b1bb93d…, crawler cdd92e2d… (same crawler as record 6), region eu | — |
| link / hash / transport / ip_str / asn | Ethernet or modem / -1782692422 / tcp / 164.68.103.102 / AS51167 | — |
| vulns | 2: CVE-2026-44839 (CVSS-v4 5.6, EPSS 0.0018; summary text is truncated/placeholder in the source), CVE-2025-50200 (CVSS-v4 6.7, EPSS 0.0023; logs base64 Basic-auth headers in plaintext). No KEV. verified:false. | Low exploit likelihood. **The real risk is exposure plus EOL, not these CVEs.** |

1. **What it is:** a RabbitMQ message broker, i.e. application backend plumbing, reachable from the internet on the plaintext port. Shodan's identification is accurate.
2. **Owner:** an unknown Contabo customer. The node name "univa" is the only clue. Attribution: low (it could be pivoted by searching other hosts with `amqp.server_properties.cluster_name:"rabbit@univa"` or the same PTR pattern).
3. **Business type:** a startup or small dev team running an app backend on a cheap VPS. The EOL broker and default PTR suggest no ops function.
4. **Posture:** a message broker should never face the internet. It runs plaintext AMQP with PLAIN credentials, an EOL version, and leaks a hostname. Unknown: whether guest/guest works (since 3.3 the guest user is localhost-only by default). Good: auth-failure-close is enabled. Nothing else is good.
5. **Sales signals:** medium-strong for a dev-heavy SMB (cloud-posture / attack-surface management pitch). Rules: `_shodan.module in {amqp, redis, mongodb, elastic, kafka, mqtt}` on a public IP means "internal datastore exposed"; `"eol-product" in tags`; `amqp.mechanisms` containing PLAIN and `port==5672`; and `amqp.server_properties.cluster_name` as an attribution pivot.
6. **Fit:** plausible small B2B. Attribution is the bottleneck.

---

## Record 8 — 94.228.126.224:587 — MailEnable 10.62 mail server on Windows (Timeweb, St Petersburg), j7.optio.link, AUTH LOGIN offered with no STARTTLS

| Key | Value | Meaning / inference |
|---|---|---|
| data | `220 j7.optio.link ESMTP MailEnable Service, Version: 10.62-- ready at 11/27/26 04:04:35`; EHLO: `250-j7.optio.link [224.119.173.226], this server offers 4 extensions`, AUTH LOGIN, SIZE 40960000 (40 MB), HELP, AUTH=LOGIN | **No STARTTLS advertised on the submission port while AUTH LOGIN is offered**, so credentials go in base64 cleartext. The server time 04:04 versus the scan at 01:04 UTC means a UTC+3 (Moscow) clock, consistent with the geo. The echoed client IP `224.119.173.226` is a **multicast address**, impossible as a real client. Most likely Shodan obfuscates or rewrites its scanner IP in banners. Treat it as an artefact. |
| opts | {} | — |
| port | 587 | Mail submission |
| hostnames / domains | j7.optio.link / optio.link | The customer set a PTR. "j7" suggests numbered nodes (j1…jN), so possibly a fleet of mail hosts. |
| location.* | Saint Petersburg, RU, SPE | — |
| org / isp | JSC "TIMEWEB" | Russian hosting/VPS provider |
| os | Windows | Correct (TTL 128 stack, MailEnable is Windows-only) |
| hash | -288666495 | — |
| tcp.fp / raw | t1_128_65535_8_MNWNNS_df,tos28 | Windows Server stack, TOS 0x28 (DSCP AF11) |
| link / transport | Ethernet or modem / tcp | — |
| ip | 1592032992 | — |
| _shodan.* | ptr true, options {}, module smtp, id 86506361…, crawler 1de044e9…, region **na** | — |
| product | "MailEnable smptd" | **Typo in Shodan's product string** ("smptd"). Fuzzy matching is needed. |
| version | "10.62--" | Trailing dashes were parsed from the banner, so it needs cleaning |
| cpe / cpe23 | only `microsoft:windows` | **No MailEnable CPE, so no vulns are matched** even though MailEnable has had CVEs. A coverage gap. |
| ip_str / asn | 94.228.126.224 / AS9123 (Timeweb) | — |
| uptime, ssl, vulns | absent | No TS option. No TLS. No CPE match. |

1. **What it is:** a MailEnable (Windows) mail server, submission port, for optio.link. The "j7" naming hints at a multi-node setup. This kind of profile is also common for **bulk/cold-email sending infrastructure** (cheap Windows VPS, .link TLD, numbered hosts), which is a fit concern.
2. **Owner:** whoever runs optio.link. Attribution: medium for the domain, low for the actual business.
3. **Business type:** unclear. Either a small business mail server or a sending/marketing operation. Russian hosting adds sanctions and compliance friction for a Western vendor.
4. **Posture:** credentials accepted without TLS, Windows mail server exposed, version disclosed. Good: no open relay visible (Shodan doesn't test it).
5. **Sales signals:** technically strong ("plaintext AUTH on 587"), commercially weak. Rules: `_shodan.module=="smtp"` and `data` contains "AUTH" and does not contain "STARTTLS" (and `ssl` absent). Fuzzy-match `product` against MailEnable.
6. **Fit:** low to medium. Possibly a spam/bulk sender, and a geography likely outside the vendor's market.

---

## Record 9 — 8.135.209.192:502 — "OpenSSH 8.2p1 Ubuntu" on the Modbus port, Alibaba Cloud Shenzhen, tagged honeypot

| Key | Value | Meaning / inference |
|---|---|---|
| data | `SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3` | Ubuntu 20.04 build from around early 2021. Only the identification string was captured, with no `ssh.*` block (no kex/hostkey/algorithms). The `auto` module grabbed just the first line. |
| opts.raw | hex = the same banner string | — |
| port | **502** | The Modbus/TCP (ICS) port. Real SSH here is very unusual. |
| hostnames / domains | [] | — |
| location.* | Shenzhen, CN, GD | — |
| org / isp | Aliyun Computing / Hangzhou Alibaba Advertising | Cloud |
| os | Linux | From the banner, not the TCP stack |
| hash | -441419608 | — |
| tags | **cloud, honeypot** | — |
| tcp.fp / raw | t1_128_8192_-_-_- (identical to record 6: TTL 86, win 8192, no options, IP-ID 0x0600) | A synthetic responder. It contradicts "Linux". |
| cloud.* | Alibaba Cloud / null / null | — |
| transport / ip / ip_str / asn | tcp / 143118784 / 8.135.209.192 / AS37963 | — |
| _shodan.* | ptr true, options {}, module **auto** (protocol guessed), id 7f97d113…, crawler e69d8d67…, region na | — |
| product / version / info | OpenSSH / 8.2p1 Ubuntu 4ubuntu0.3 / protocol 2.0 | — |
| cpe / cpe23 | openbsd:openssh:8.2p1, canonical:ubuntu_linux | — |
| vulns | **absent** | Inconsistent: other OpenSSH 8.2p1 records normally carry CVEs (e.g. Terrapin CVE-2023-48795, which record 3 even got for FTP). Shodan appears to suppress vulns for honeypot-tagged hosts, or the `auto` module skips CVE matching. |
| link / uptime | absent | No TCP options |

1. **What it is:** almost certainly a honeypot / port-everything deception host: SSH on an ICS port, an option-less fake stack shared with record 6, and Shodan's tag.
2. **Owner:** an Alibaba tenant, probably a research or threat-intel sensor. Attribution: none.
3. **Business type:** n/a.
4. **Posture:** n/a.
5. **Sales signals:** none. Exclusion rules: `tags` contains honeypot. A service on an unexpected well-known port (e.g. `port==502` with `product` ≠ Modbus). The shared synthetic `tcp.fp`.
6. **Fit:** noise.

---

## Record 10 — 189.179.0.1:80 — Dahua-OEM DVR/NVR web UI ("WEB" title, Dahua lens favicon) on Telmex residential ADSL, Zamora MX

| Key | Value | Meaning / inference |
|---|---|---|
| data | 200 OK, upper-case `CONNECTION`/`CONTENT-LENGTH`/`CACHE-CONTROL` headers, `P3P: CP=CAO PSA OUR`, X-Frame-Options SAMEORIGIN, X-XSS-Protection, CSP `script-src 'self' 'unsafe-inline' 'unsafe-eval'`, nosniff, **no Server header**, Date **Thu 26 Nov 2026 19:06:36 GMT** | The header style (upper-case, P3P, no Server) is a Dahua embedded web server signature. The **Date is 6 h behind the scan (01:05 UTC)**, meaning the device clock is set to local Mexico time (UTC-6) but labelled GMT, a typical consumer-installed DVR. Last-Modified 2024-08-06 = firmware web build date (ETag epoch 1722917735 = the same date). |
| opts | {} | — |
| port | 80 | Plain HTTP login, no TLS |
| hostnames / domains | iadsl-mex-estrella-16-l167.uninet.net.mx / uninet.net.mx | Telmex (Uninet) **residential/SOHO ADSL (iadsl)** PTR |
| location.* | Zamora, MX, MIC (Michoacán) | — |
| org / isp | Gestión de direccionamiento UniNet / UNINET | ISP |
| os | null | — |
| cpe23_hash | 542590871 | — |
| uptime | 4674 | ≈3.2 days |
| http.status / title | 200 / "WEB" | The generic Dahua "WEB" title |
| http.server | null | No Server header. `http.server_hash` is null too. |
| http.host | 189.179.0.1 | Another `.0.1` address (compare record 2) |
| http.headers.* | content-length 8194, x-xss-protection, x-content-type-options, content-security-policy, last-modified, connection, etag, cache-control, date, p3p, content-type, x-frame-options | Some hardening headers are present. The CSP is weak (unsafe-inline/eval). |
| http.html | React/webpack SPA: `IEpolyfill.min.js`, `browserJudge.js`, `qrcode.js` (QR for the P2P mobile-app pairing typical of Dahua), `report.js`, 33 `style/color.6636804.N.less` theme files, less.js, `sessionStorage tempToken`, ~138 webpack chunks | Matches the Dahua "WEB 5.0" UI (2023+ firmware). No brand string. OEM/white-label firmware (sold under many brands) strips "Dahua". |
| http.favicon.data / hash / location | 1150-byte ICO (16×16, 32-bit). Decoded to `decoded/b06_r10_favicon.png`: **a glossy blue/purple circular camera-lens orb** / 1653394551 / http://189.179.0.1:80/favicon.ico | The Dahua web-UI lens icon. The same 1150-byte favicon (same decoded size, 903-byte PNG) appears in batch 07 r4 and batch 09 r8, a recurring device family. `http.favicon.hash:1653394551` is the internet-wide pivot for this family. |
| http.robots / sitemap / securitytxt (+hashes) | null | — |
| http.redirects / location | [] / "/" | — |
| http.components | Prototype (JS frameworks), Less (misc) | "Prototype" is a **false positive**, triggered by `setPrototypeOf` chunk names. Hence `cpe:prototypejs:prototype` is bogus. |
| hashes | title -247174460, dom -2080179697, components -558252043, headers -1197708745, html 35693753 | The html hash will change per firmware build. dom_hash and favicon hash are more stable. |
| ip | 3182624769 | — |
| cpe / cpe23 | prototypejs:prototype | **Wrong and misleading.** No Dahua CPE, so no Dahua CVEs are matched (Dahua has several critical auth-bypass CVEs, some on KEV). |
| tcp.fp / raw | t1_64_t20_5_MSTNW_df,id0 | Embedded Linux |
| _shodan.* | ptr true, options {}, module http, id d2607ad9…, crawler 3236b3c0…, region na | — |
| product | "Dahua-based DVR" | Correct, from Shodan's HTML/favicon rule, but without a version |
| link / hash / transport / ip_str / asn | Ethernet or modem / 1132731479 / tcp / 189.179.0.1 / AS8151 (Telmex/Uninet) | — |
| vulns | absent | Because the CPE is wrong. This is a **false negative**. |

1. **What it is:** the web login of a Dahua (or Dahua-OEM) CCTV DVR/NVR, firmware web build Aug 2024, served over plain HTTP.
2. **Owner:** a Telmex ADSL subscriber in Zamora, Michoacán. Attribution: low (no name).
3. **Business type:** home user or a very small business (shop/ranch/restaurant) with installer-provided CCTV.
4. **Posture:** an internet-exposed camera recorder login over HTTP (cleartext credentials), and a device clock misconfiguration. It is a frequent botnet target (Mirai variants). Good: the 2024 firmware is relatively recent and some security headers are present.
5. **Sales signals:** weak for B2B (consumer line). Useful only in aggregate or for an ISP/MSP channel. Rules: `product` contains "DVR" OR `http.favicon.hash in {known camera favicon list}`, `port in (80,8080)` without `ssl`, `hostnames` matching residential patterns (`iadsl|dsl|dyn|pool|cable|static-ip`).
6. **Fit:** mostly noise (residential).

---

## Batch-level synthesis

### (a) Recurring patterns
- **The org is almost never the customer.** 8/10 orgs are ISPs or clouds (Alibaba ×3, KT, IONOS, Comcast, Contabo, Timeweb, Telmex). Only record 4 (SAB SYSTEM SASU, own ASN) names the business in `org`. Record 5 names it through PTR + cert SAN.
- **Provider-default identities** are everywhere: IONOS `sNNNNNNNN.onlinehome-server.info`, Contabo `vmiNNNNNN.contaboserver.net`, OpenSSL "Internet Widgits Pty Ltd", the CentOS test page, the RabbitMQ `rabbit@<host>` cluster name. Defaults mean either no attribution, or "unmanaged" as a signal in itself.
- **Embedded CCTV recorders** (records 2 and 10): no brand in HTML, Shodan's CPE points at the web server or a JS lib rather than the device, so CVE matching misses the device.
- **Alibaba Cloud** appears 3 times. All three are noise (WAF block page, two honeypot-tagged hosts sharing an identical synthetic TCP fingerprint).
- **Legacy crypto clusters with legacy software:** expired self-signed certs (2010 and 2020 expiry), SHA1/1024-bit, SSLv3, TLS 1.0/1.1 and 1024-bit DH all sit on the oldest stacks.

### (b) Hidden signals a naive reader (product/vulns/org only) would miss
1. **Cert-expiry runway** (record 5: 6 days left) is a timely outreach trigger, only visible by comparing `ssl.cert.expires` to `timestamp`.
2. **The default-page html_hash/title reveals the EOL OS** (CentOS 7) when `Server` is version-stripped and `vulns` is empty.
3. **robots.txt exposes the real application** behind a 403 default page (record 5).
4. **Banner side-channels:** "Direct comments to root@82.165.47.29" (record 3, a second IP/cloned server), `cluster_name rabbit@univa` (record 7, internal hostname), the broken PTR leaking `magiclegendre.fr` (record 4), and device clock skew in `Date` showing local-time-as-GMT (record 10).
5. **tcp.raw/tcp.fp give OS age and authenticity:** a window of 5792 means a 2.6 kernel (record 3). An option-less TTL-128 SYN-ACK behind a Linux banner means a synthetic honeypot (records 6 and 9). The 14×NOP MSS-1452 pattern means a cloud SYN proxy, which also produced the bogus `link=DSL`.
6. **Missing STARTTLS + AUTH** in an SMTP EHLO (record 8) means cleartext credentials, with no vuln entry for it.
7. **Empty vulns ≠ safe:** records 4, 5, 8 and 10 have no vulns only because the version or CPE is missing or wrong.
8. **The KEV flag can mislead:** the only KEV in the batch (CVE-2023-44487, EPSS 0.99999) is an HTTP/2 DoS on a honeypot. Record 3's top-EPSS CVE (Terrapin) doesn't apply to an FTP port.

### (c) Key usefulness
- **(i) Company attribution, most useful:** `hostnames` (when not provider-default), `ssl.cert.subject.CN` + the subjectAltName extension, `org` only when it isn't an ISP/cloud (check with an ISP/cloud list or with `asn` size), the SMTP banner hostname in `data`, `amqp.server_properties.cluster_name`, and `http.title`/`http.html` (when not a default page).
  **Least useful:** `location.*` (the IP block, not the business), `isp`, `cloud.*`, `ip`, all `_shodan.*`, `hash`, and `domains` (sometimes garbage).
- **(ii) Need for security, most useful:** `ssl.cert.expired`/`expires` vs `timestamp`, `ssl.cert.pubkey.bits`, `ssl.cert.sig_alg`, `ssl.cipher.version`, `ssl.versions`, `ssl.dhparams.bits`, `tags` (eol-product, self-signed, honeypot as a negative), `http.title`/`html_hash` default-page detection, `_shodan.module`+`port` (exposed broker/DVR/FTP), raw `data` (VRFY, AUTH without STARTTLS, versions), `vulns[*].epss` (filtered to CVEs that apply to the service), and `os` + `tcp.fp` for OS age.
  **Least useful:** `vulns[*].cvss` alone, `kev` without context, `cpe` for embedded devices, `link`, `uptime` (ambiguous), and `http.components` (false positives such as Prototype).

### (d) Data-quality issues
- `link=DSL` on a cloud WAF (an MSS heuristic). `link` and `uptime` are missing whenever TCP options are absent.
- The `domains` value "193.in-addr.arpa" was derived from a broken PTR (record 4).
- Wrong or missing CPEs: `prototypejs` on a Dahua DVR (record 10), `lighttpd` only for a DVR (record 2), no MailEnable CPE (record 8). Each produces false negatives in `vulns`.
- Product typo "MailEnable smptd" and version "10.62--" need normalisation.
- Inconsistent tagging: record 2 is self-signed but not tagged `self-signed` (record 3 is).
- `vulns` is attached to the wrong service context (Terrapin SSH CVE on port 21 FTP). Some CVE summaries are truncated (CVE-2026-44839). Vulns are absent on a honeypot-tagged OpenSSH host.
- `_shodan.module=https` with no `ssl` or `http` block (record 6). `ssl.versions=[]` and `ssl.handshake_states=[]` mean "not tested", not "none".
- `http.host` is always the bare IP, so vhost content is missed (record 5's real app is invisible).
- The scanner's own IP is masked in echoed banners (record 8 shows a multicast 224.x address).
- `timestamp` has no timezone suffix. `uptime` has an undocumented unit.
- Two `.0.1` IPs (records 2 and 10) in a sample of ten is unusual. This may be a sampling artefact of how the pilot batch was drawn (worth checking across batches).
