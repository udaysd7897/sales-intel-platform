# Batch 01: exhaustive read of 10 Shodan banners

Source: `exploration/pilot/batches/batch_01.jsonl` (10 records, 956 B to 34 KB each; none of them have the 100 KB+ screenshot payloads).
All scan timestamps fall between 2026-11-27 00:59 and 01:06 UTC.
Helper scripts are in `exploration/pilot/scripts/` (`dump_b01.py`, `detail_b01.py`, `certs2_b01.py`). The full flattened key dump is `scripts/b01_dump.txt`.
Decoded artefacts are in `exploration/pilot/decoded/` (`b01_r1_favicon.png`, `b01_r6_favicon.ico/.png`, plus `_big` upscales).

**Batch-wide facts before the per-record detail:**
- **No vulns:** none of the 10 records has a `vulns` key, so there is no CVSS, EPSS, KEV or ransomware data in this batch. Vulnerability exposure has to be inferred from product and version (see each record).
- **No screenshots:** none has `screenshot`.
- **Tags are rare:** only 3 of 10 have `tags` (`vpn` ×2, `self-signed` ×1).

## Common-key glossary (applies to every record; per-record tables give only the values and anything unusual)

| Key | Meaning |
|---|---|
| `ip` / `ip_str` | The IPv4 address as a 32-bit integer and as a dotted string. They are redundant. |
| `port`, `transport` | Port number and `tcp`/`udp`. |
| `timestamp` | When the crawler grabbed this banner, in UTC. Use it as "observed at", and compare cert dates against it. |
| `hash` | Shodan's 32-bit hash of the `data` banner string. It changes whenever the banner changes, so it works for change detection and dedup. It does **not** identify a product. |
| `data` | The raw banner text the module received. It is the most trustworthy field, because Shodan's `product`/`version` fields are derived from it. |
| `opts` | Module-specific extras. `{}` means none. `opts.raw` holds the hex of the raw response for binary protocols (IKE, Dahua, auto). |
| `org` / `isp` / `asn` | The WHOIS/RIR organisation of the netblock, the access provider, and the AS number. When `org` equals `isp` and both are a telco, the actual user is a customer of that telco and is unknown. When `org` differs from `isp`, the block is sub-allocated to the named org (a strong attribution signal). |
| `hostnames` / `domains` | Reverse-DNS (PTR) names, and sometimes names taken from certificates, plus their registrable domains. `[]` means no PTR. |
| `location.*` | GeoIP city/region/country and coordinates. `area_code` is a US-only legacy field and is always null here. City-level geo describes the ISP's point of presence, not a street address. |
| `os` | Shodan's OS guess, from the banner or the TCP fingerprint. `null` means it could not guess. |
| `product` / `version` / `cpe` / `cpe23` | Shodan's parsed product identification and CPE (2.2 and 2.3 forms). These are used for CVE matching. A CPE without a version cannot drive version-matched vulns. |
| `cpe23_hash` | A hash of the cpe23 list, used for grouping. |
| `link` | Link type inferred from the TCP MSS (1460 means "Ethernet or modem", 1452 or less means PPPoE/DSL, around 1436 means "IPSec or GRE"). It is a heuristic and can be wrong (see R6). |
| `uptime` | Present only on some TCP records. Derived from the TCP timestamp option and apparently in **minutes** (values here equal 5–21 days). It is approximate, and an uptime reset suggests a recent reboot, possibly for patching. |
| `tcp.fp` / `udp.fp` | Shodan's compact SYN-ACK fingerprint: `t1_<initialTTL>_<window or tN = N×MSS>_<wscale>_<option order M S T N W>_<df>,id0 (IP-ID zero),tosXX`. |
| `tcp.raw` / `udp.raw` | Hex of the reply header with addresses, ports, seq and ack **stripped**. It is the first 12 bytes of the IPv4 header (version through checksum) followed by TCP bytes 12 onwards (offset/flags, window, checksum, urgent pointer, options) or the UDP length and checksum. I decoded these myself. Observed TTL is lower than the initial TTL by the hop count. |
| `tcp.mptcp.supported` | Whether MultiPath TCP was offered. |
| `_shodan.module` | The probe that produced the banner (http, https, ftp, ike-nat-t, netbios, dahua-dvr, auto, http-simple-new). |
| `_shodan.id` | Banner UUID. |
| `_shodan.crawler` | SHA-1 of the crawler node. The same crawler appears in several records (e.g. `a519a67…` in R1 and R6, `cdd92e2…` in R5 and R10). |
| `_shodan.region` | Crawler region (eu/na). |
| `_shodan.ptr` | true when a PTR lookup was done. It is true even when `hostnames` is empty. |
| `_shodan.options` | Scan options, `{}` everywhere. |
| `http.*_hash` (`title_hash`, `dom_hash`, `headers_hash`, `server_hash`, `html_hash`, `components_hash`, `robots_hash`, `sitemap_hash`, `securitytxt_hash`) | 32-bit MurmurHash3-style fingerprints of each HTTP part. They can pivot on identical pages or products across the internet (e.g. `http.html_hash:X` finds every identical default page). `null` means the part was absent. `components_hash` = 0 means no components were detected. |
| `http.favicon.hash` | MMH3 of the base64 favicon, the classic Shodan pivot (`http.favicon.hash:…`). Strong product identification. |
| `http.robots`, `http.sitemap`, `http.securitytxt` | Contents of those files, or null when absent. A null `securitytxt` everywhere means no vulnerability-disclosure contact was published. |
| `http.redirects` | Redirect chain that Shodan followed. `[]` means none was followed. |
| `http.location` | Path that was fetched. |
| `http.host` | Host header Shodan used (the bare IP here, so name-based vhosts are not seen). |
| `http.components` | Wappalyzer-style technology detection. |
| `http.waf` | WAF or ADC detected from headers or cookies. |
| `ssl.*` | TLS handshake results; detailed in R4 and R6. |

---

## Record 1: 70.67.192.241:80 is a SonicWall Gen7 (SonicOS 7.x) firewall with its management UI reachable from the internet, on a Shaw cable line in Nanaimo, BC

| Key | Value | Meaning and inference |
|---|---|---|
| data | `HTTP/1.0 302 Found / Server: SonicWALL / X-Frame-Options: SAMEORIGIN / Location: https://70.67.192.241/sonicui/7/login/` | The redirect to **`/sonicui/7/login/`** is the SonicOS **7.x** web UI path (Gen7 TZ/NSa). Older Gen6 firewalls use `/auth.html`. This is the WAN-side management login. |
| opts | {} | Nothing extra. |
| port / transport | 80 / tcp | Plain-HTTP management that redirects to HTTPS 443. That implies "HTTPS management on WAN" is enabled too. |
| hostnames | `S010618c24161ace1.no.shawcable.net` | A Shaw residential/SMB cable PTR. The name embeds the CPE MAC **18:c2:41:61:ac:e1**. I believe the OUI 18:C2:41 belongs to SonicWall (verify against the IEEE list), which would mean the firewall itself is the cable-modem client. |
| domains | shawcable.net | The ISP domain, not the owner's. |
| timestamp | 2026-11-27T01:03:08 | |
| location.* | Nanaimo, BC, CA (49.17, -123.94); area_code null | Vancouver Island. |
| org / isp / asn | Shaw Communications / same / AS6327 | A telco. The owner is a Shaw customer and is unknown. |
| os | null | Not guessed. The TCP fingerprint looks like Linux (SonicOS 7 is Linux-based). |
| cpe23_hash | -233651129 | Groups records by CPE list. |
| uptime | 10850 | About 7.5 days since the TCP-timestamp reset (if the unit is minutes): a reboot about a week before the scan, possibly a firmware update. |
| http.status | 302 | Redirect. |
| http.robots / robots_hash | null / null | No robots.txt. |
| http.redirects | [] | Shodan did not follow the redirect, so the actual login page and its firmware hints are **not** captured. That is a data gap. |
| http.title / title_hash | "Page Redirecting" / -1480888261 | The SonicWall-specific redirect stub. |
| http.dom_hash | -696090315 | Fingerprint of the redirect stub DOM. It pivots to every SonicWall that serves this stub. |
| http.components / components_hash | {} / 0 | Nothing detected. |
| http.headers_hash | -786295974 | |
| http.host | 70.67.192.241 | |
| http.favicon.data | 1,507-byte PNG, 32×32 | Decoded to `decoded/b01_r1_favicon.png`. It shows an **orange swoosh**, the SonicWall logo. Its embedded Adobe XMP metadata has `dc:title = "SonicWall_logo_swoosh_orange"`, made in Illustrator CC 2015 (Mac). |
| http.favicon.hash | 631108382 | Pivot hash for the SonicWall favicon. |
| http.favicon.location | http://70.67.192.241:80/favicon.ico | |
| http.html / html_hash | Meta-refresh stub "This page is redirecting! Click here" / -822807067 | No version string. |
| http.securitytxt / hash, sitemap / hash | all null | Absent. |
| http.waf | "SonicWall (Dell)" | This is not a WAF in front of a site. The device itself is a SonicWall (the "Dell" label is from the 2012–2016 Dell ownership era). |
| http.server / server_hash | SonicWALL / -417932513 | |
| http.headers.* | x-frame-options SAMEORIGIN, content-type, location, server | Minimal header set. There is no HSTS on port 80 (expected there). |
| http.location | / | |
| ip | 1178845425 | |
| cpe23 / cpe | `cpe:2.3:o:sonicwall:sonicos` (no version) | The CPE is correct but has no version, so it cannot drive CVE matching, which explains why `vulns` is absent. |
| tcp.fp | `t1_64_t20_10_MSTNW_df,id0` | Initial TTL 64, window 20×MSS, wscale 10, options in the order MSS-SACK-TS-NOP-WS, DF set, IP-ID 0. This is a Linux stack. |
| tcp.raw | My decode: TTL 54 (about 10 hops), SYN-ACK, window 28960, MSS 1460, SACK, TS, NOP, WS 10 | Matches the fingerprint. |
| _shodan.* | module http, region eu, crawler a519a67…, ptr true | |
| product | SonicWall | Correct. Shodan has no version, although the UI path tells us it is the 7.x branch. |
| link | Ethernet or modem | MSS 1460. |
| hash | 1830054317 | Banner hash. |

1. **What it is:** a SonicWall Gen7 next-generation firewall (most likely a TZ270/370/470-class SMB box given the cable line) running SonicOS 7.x, with HTTP and HTTPS management exposed on the WAN. The evidence is the `Location` path `/sonicui/7/`, the favicon XMP title, the Server header, and the MAC in the PTR. Shodan's `product` is right but its CPE carries no version.
2. **Owner:** unknown Shaw business or home-office customer in Nanaimo. Attribution confidence is **low**. A reverse lookup on the SSL cert from the matching :443 banner (not in this batch) might reveal a name.
3. **Business type:** an SMB (1–50 staff). People do not usually buy a SonicWall for home use; it is typically installed by a local MSP for a small office on business cable.
4. **Posture:**
   - **Risky:** management UI open to the internet. SonicWall management and SSL-VPN have repeatedly carried KEV, ransomware-linked bugs: CVE-2024-40766 (improper access control, exploited by Akira and Fog ransomware), CVE-2024-53704 (SSLVPN auth bypass, Gen7) and CVE-2025-23006 (SMA). The firmware version is unknown.
   - **Good:** HTTP redirects to HTTPS, X-Frame-Options is set, and the roughly 7-day uptime may mean a recent update.
5. **Sales signals:**
   - **Strong:** an edge firewall's admin UI on the WAN is a "fix this today" finding and a classic ransomware initial-access vector. Rule: `product ~ /SonicWall|FortiGate|Palo Alto|Cisco ASA/` AND (`http.headers.location` OR `http.html` contains a known admin path such as `/sonicui/`, `/auth.html`, `/remote/login`), OR `http.favicon.hash ∈ {vendor admin favicons}`.
   - **Moderate:** "Has a security product but manages it poorly" suggests an MSP or a self-managed SMB that would buy managed security.
6. **Fit:** a real SMB buyer. The obstacle is attribution behind the ISP PTR; enrich it via the cert on 443 or WHOIS lookups on other ports of the same IP. No honeypot indicators.

---

## Record 2: 90.208.137.166:4500/udp is an IPsec IKEv1 responder running an ancient strongSwan 4.3.6 (from 2010) on Sky UK broadband in Cumbernauld, Scotland

| Key | Value | Meaning and inference |
|---|---|---|
| data | "VPN (IKE NAT-T)… Exchange Type: Identity Protection… Length: 136" | An IKEv1 **Main Mode** response on the NAT-T port. |
| opts.raw | Hex of the full ISAKMP reply | My decode: the SA payload carries 1 proposal and 1 transform, with **Enc=AES-CBC (7), KeyLen=256, Hash=SHA1 (2), DH Group 2 (MODP-1024), Auth=Pre-Shared Key (1), Life=28800 s**. These are the parameters the responder *selected* from Shodan's offer, so it accepts **DH group 2 and SHA-1**, both legacy and weak. |
| port / transport | 4500 / udp | NAT-Traversal port. |
| hostnames / domains | [] / [] | No PTR. Sky leaves consumer and SOHO addresses without PTR. |
| timestamp | 2026-11-27T01:02:10 | |
| location.* | Cumbernauld, SCT, GB | |
| org / isp / asn | Sky UK Limited / same / AS5607 | A consumer and small-business broadband ISP. |
| os | null | |
| product | strongSwan | Derived from the vendor ID. |
| version | 4.3.6 | The strongSwan VID is the MD5 of "strongSwan <ver>", so the version is reliable. 4.3.6 was released in **2010** and is end-of-life. It usually appears inside old embedded router or NAS firmware. |
| hash | -1054165768 | |
| tags | ["vpn"] | |
| ip | 1523616166 | |
| udp.fp | u1_64_df | Initial TTL 64 (Linux), DF set. |
| udp.raw | TTL 59, IP-ID 0x7f6f, UDP length 148 | About 5 hops away. Linux embedded. |
| _shodan.* | module ike-nat-t, region eu, ptr true | |
| isakmp.vendor_ids | `882fe56d6fd20dbc2251613b2ebe5beb` (strongSwan 4.3.6), `09002689dfd6b712` (XAUTH), `afcad71368a1f1c96b8696fc77570100` (Dead Peer Detection v1.0) | XAUTH implies a remote-access, user/password-plus-PSK style VPN. |
| isakmp.length / version | 136 / 1.0 | IKEv1. |
| isakmp.flags.* | encryption, authentication, commit all false | Normal for the first Main Mode packet. |
| isakmp.initiator_spi / responder_spi | d3eb…/a3c3… | Per-session random values. They are useless for intelligence. |
| isakmp.next_payload | 1 | The next payload is SA. |
| isakmp.msg_id | 00000000 | Phase 1. |
| isakmp.exchange_type | 2 | Identity Protection, i.e. Main Mode. |

1. **What it is:** an IKEv1 VPN endpoint with XAUTH and PSK, running strongSwan 4.3.6, most likely inside an old embedded router or firewall (vendors that shipped strongSwan 4.x include older Sophos/Astaro, Ubiquiti EdgeOS 1.x, and various SOHO routers). The evidence is the VID set plus the TTL of 64. Shodan's product and version are correct, but there is **no CPE**, so no vuln matching was done, although strongSwan below 5.9.4 has several CVEs (e.g. CVE-2021-41991 integer overflow and CVE-2018-16151 RSA padding).
2. **Owner:** unknown Sky UK customer. Attribution is **low**: no PTR, no cert, no name.
3. **Business type:** a small business or home-worker setup that needs a site VPN. It could also be a hobbyist.
4. **Posture:** risky on several counts:
   - The VPN stack is 16 years old and unpatched.
   - It accepts MODP-1024 and SHA-1.
   - IKEv1 with PSK and XAUTH Main Mode is open to offline PSK cracking when aggressive mode is also enabled (untested).
   - It suggests the whole device firmware is abandoned.
5. **Sales signals:** medium. The rule is `isakmp.vendor_ids` maps to a known product and an old version. Another rule is to decode `opts.raw` transforms and flag DH group ∈ {1, 2, 5} or hash = MD5/SHA1, using the `vpn` tag plus `product`/`version` < threshold. This is a hidden signal: the weak-crypto choice is **only** in `opts.raw`, not in any parsed field.
6. **Fit:** a weak buyer, since the owner is unattributable consumer broadband. It is still useful as a "VPN on obsolete stack" pattern for attributable IPs. No honeypot hints.

---

## Record 3: 190.145.194.74:137/udp is a Windows file server named "SERVIDOR_TERPEL" (Dell hardware) leaking NetBIOS to the internet, on Claro/Telmex in Bogotá, probably a Terpel fuel-station franchise back office

| Key | Value | Meaning and inference |
|---|---|---|
| data | NetBIOS response: Server Name SERVIDOR_TERPEL, MAC 4C:D7:17:86:01:E0, names, additional interface 192.168.1.100 | A full NBSTAT reply. It leaks the hostname, the MAC and the **internal IP**. |
| opts | {} | |
| port / transport | 137 / udp | NetBIOS Name Service, which should never be reachable from the internet. Its presence implies 139/445 (SMB) are probably reachable too (not in this batch). |
| hostnames / domains | [] | No PTR. |
| timestamp | 2026-11-27T01:05:35 | |
| location.* | Bogotá, DC, CO | |
| org / isp / asn | Telmex Colombia S.A. / same / AS14080 | Claro Colombia, a telco. |
| os | null | Shodan did not set it, but the TTL says Windows (below). |
| udp.fp | `u1_128_-` | Initial TTL 128 means **Windows**. DF is not set. |
| udp.raw | TTL 115 (13 hops), IP-ID 41940, UDP length 165 | |
| hash | 1942658000 | |
| ip | 3197223498 | |
| _shodan.* | module netbios, region na | |
| mac.4C:D7:17:86:01:E0.org / oui / assignment / date | Dell Inc. / 4C:D7:17 / MA-L / 2023-04-19 | Shodan's OUI enrichment. The OUI block was registered in **April 2023**, so this is a **recent Dell machine (2023 or later)**, likely a PowerEdge tower or OptiPlex used as a server. |
| netbios.server_name | SERVIDOR_TERPEL | Spanish for "server" plus **Terpel**, Colombia's largest fuel-station brand (Organización Terpel). |
| netbios.mac | 4C:D7:17:86:01:E0 | The real NIC MAC. It is a unique device identifier usable to track the device across IP changes. |
| netbios.names[0] | SERVIDOR_TERPEL, suffix 0x00, flags 1024 (0x0400 = unique, active) | Workstation service. |
| netbios.names[1] | WORKGROUP, suffix 0x00, flags 33792 (0x8400 = group, active) | The **default workgroup**, so this is not domain-joined (no AD). That points to an unmanaged small-business IT setup. |
| netbios.names[2] | SERVIDOR_TERPEL, suffix 0x20 | **File Server service**, meaning SMB shares are active. |
| netbios.networks | ["192.168.1.100"] | Internal LAN IP. 192.168.1.x is a default consumer-router subnet, so the router is port-forwarding to this machine or has it in the DMZ. |
| netbios.raw | Two hex packets | My decode: packet 1 is an NBSTAT reply to the wildcard name `*` (encoded `CKAAAA…`). Packet 2 is a name-query reply for the encoded name `FDEFFCFG…` = "SERVIDOR_TERPEL " that returns 0xc0a80164 = 192.168.1.100. |

1. **What it is:** a Windows file server on a 2023+ Dell, in a workgroup (no AD), sharing files over SMB. It is exposed through a consumer-style router (192.168.1.0/24) via DMZ or port forwarding. Shodan has **no product, os or cpe at all**, so the entire identification comes from the raw names, the TTL and the OUI.
2. **Owner:** "TERPEL" in the hostname. Terpel corporate would run AD, a proper domain and its own netblock, so this is more likely an **independent fuel-station operator (franchisee) running a Terpel-branded station** in Bogotá, or an accounting firm or vendor serving Terpel. Attribution confidence is **medium-low**: the brand is identified, the legal entity is not.
3. **Business type:** an SMB (a single site with a server and a few POS or office PCs). Fuel retail is cash- and POS-heavy and attractive to ransomware.
4. **Posture:** poor.
   - NetBIOS is open to the WAN.
   - SMB is probably exposed.
   - The internal IP, MAC and hostname are leaked.
   - There is no domain, so local accounts are likely shared.
   - This is a textbook ransomware or wormable-SMB entry point.
   - The hardware is new (2023+), so the OS is likely supported; that is the only positive.
5. **Sales signals:** strong for an SMB MSSP pitch ("your file server is on the internet").
   - Rule: `_shodan.module == "netbios"` or `port ∈ {137, 139, 445}` triggers.
   - Extract `netbios.server_name` and `netbios.names[].name` for brand or company keywords.
   - Use `netbios.names[].suffix == 0x20` for a file server and `name == "WORKGROUP"` for unmanaged.
   - Use `mac.*.org` for hardware class.
6. **Fit:** a plausible B2B buyer (small retail business). Hostname-keyword matching against a company or brand dictionary is the attribution path. No honeypot signs, since the MAC, OUI date and TTL are all consistent.

---

## Record 4: 210.61.15.29:443 is a Windows Server 2022/2025 IIS 10 default page with an expired self-signed cert (CN=BV55021393001D) and TLS 1.0/1.1 still enabled, on a HiNet (Chunghwa Telecom) static IP in Taipei

| Key | Value | Meaning and inference |
|---|---|---|
| data | `HTTP/1.1 200 OK… Last-Modified: Wed, 14 Aug 2024 13:20:35 GMT… Server: Microsoft-IIS/10.0, X-Powered-By: ASP.NET` | `Last-Modified` is the install date of `iisstart.htm`, so IIS was installed on **2024-08-14** and the default page was never replaced. |
| opts | {} | |
| port / transport | 443 / tcp | |
| hostnames / domains | `210-61-15-29.hinet-ip.hinet.net` / hinet.net | A generic HiNet static-IP PTR, which is typical for a Taiwanese business fixed line. |
| timestamp | 2026-11-27T01:00:44 | |
| location.* | Taipei, region 04, TW | |
| org / isp / asn | "Data Communication Business Group," / same / AS3462 | The Chunghwa Telecom HiNet division. The trailing comma in `org` is a WHOIS parsing artefact. |
| os | Windows | Correct. |
| ip | 3527216925 | |
| tcp.fp | `t1_128_65535_8_MNWST_df` | Initial TTL 128, window 65535, WS 8, option order M-N-W-S-T. That is a **Windows** stack. |
| tcp.raw | TTL 116 (12 hops), IP-ID non-zero (56409), MSS 1460, WS 8 | Consistent with Windows. |
| tcp.mptcp.supported | false | |
| hash | -1877061195 | |
| uptime | 23279 | About 16 days. |
| cpe23_hash | -122204142 | |
| version / product | 10.0 / Microsoft IIS httpd | Correct. IIS 10 covers Server 2016 through 2025. |
| http.status | 200 | |
| http.robots / robots_hash, sitemap / hash, securitytxt / hash | null | Absent. |
| http.redirects | [] | |
| http.title / title_hash | "IIS Windows Server" / -1871926727 | The **default IIS start page**. Pivoting on title_hash finds millions of forgotten IIS boxes. |
| http.dom_hash / html_hash | -1389411298 / 703707298 | Fingerprints of the stock iisstart.htm. |
| http.components / hash | Microsoft ASP.NET, Windows Server, IIS 10.0 / -1816538933 | |
| http.headers_hash / server_hash | 1261185403 / 608434861 | |
| http.host | 210.61.15.29 | |
| http.html | The stock IIS10 page, with a link to `go.microsoft.com/fwlink/?linkid=66138` and `iisstart.png` | No company content. |
| http.server | Microsoft-IIS/10.0 | |
| http.headers.* | content-length 703, x-powered-by ASP.NET, accept-ranges, server, last-modified, etag `"1ada8fbf4ceeda1:0"`, date, content-type | There are **no HSTS, CSP or X-Frame-Options headers**. X-Powered-By leaks the framework. The ETag is IIS's hex FILETIME, consistent with the Last-Modified date. |
| http.location | / | |
| tags | ["self-signed"] | |
| ssl.chain / chain_sha256 | A single cert (c550d2f8…) | |
| ssl.cert.subject.CN = issuer.CN | BV55021393001D | **Self-signed.** The CN is the Windows computer name (IIS generates the self-signed binding with CN equal to the hostname). "BV55021393001D" looks like an asset-tag or serial-based naming scheme, which hints at an organisation with an asset-numbering convention. Its meaning is unknown. |
| ssl.cert.issued / expires / expired | 2024-08-15 → 2025-08-15 / **true** | The cert expired **469 days before the scan** and was issued the day after IIS was installed. A one-year self-signed cert was never renewed. |
| ssl.cert.serial, fingerprint.sha1 / sha256 | … | Unique identifiers for pivoting to the same cert on other IPs. |
| ssl.cert.sig_alg / pubkey | sha256WithRSA / RSA 2048 | Fine. |
| ssl.cert.version | 2 | That means X.509 v3 (zero-indexed). |
| ssl.cert.extensions | keyUsage (digitalSignature + keyEncipherment + dataEncipherment = 0xb0), EKU serverAuth, SAN = DNS:BV55021393001D | |
| ssl.versions | -SSLv2, -SSLv3, **TLSv1, TLSv1.1**, TLSv1.2, TLSv1.3 | TLS 1.3 support plus IIS 10 points to **Windows Server 2022 or 2025** (Server 2019 has no TLS 1.3). TLS 1.0/1.1 left enabled is a deprecated-protocol finding. |
| ssl.tlsext | supported_versions (43), key_share (51) | TLS 1.3 extensions. |
| ssl.cipher | TLS_AES_256_GCM_SHA384, TLSv1.3, 256 bits | Negotiated cipher. Good. |
| ssl.dhparams.prime / generator / bits / public_key | The prime starts `ffffffffffffffffadf85458…`, which is the **RFC 7919 ffdhe2048** group; g=2 (zero-padded to 514 hex), 2048 bits | It supports DHE with a standard safe group. Fine. |
| ssl.kex_groups | [] | Not enumerated. |
| ssl.acceptable_cas | [] | No client-cert CA list was requested. |
| ssl.ja3s | 6c2811f7… | Server TLS fingerprint. It clusters identical TLS stacks (Windows SChannel). |
| ssl.jarm | 2ad2ad16d00000022c42d00000042d8c… | Active TLS fingerprint, typical of SChannel. Useful for clustering and for C2 detection. |
| ssl.trust.revoked / browser | false / null | `browser: null` means it is not chained to any root store, which is consistent with self-signed. |
| ssl.handshake_states | Full TLS 1.3 handshake | |
| ssl.alpn | [] | **No h2 advertised.** |
| ssl.ocsp | {} | No stapling. |
| mac.55:02:13:93:00:1D | null | A **Shodan parsing bug**. It extracted the "MAC" `55:02:13:93:00:1D` from the cert CN "BV**5502139300 1D**". 0x55 has the multicast bit set, so this is not a real NIC MAC. |
| link | Ethernet or modem | |
| cpe / cpe23 | asp.net, IIS, IIS 10.0, windows | Version-less except IIS. That is why no vulns appear even though Windows/IIS have many. |
| _shodan.* | module https, region eu | |

1. **What it is:** a freshly installed (Aug 2024) Windows Server 2022/2025 with the IIS role, showing the default page on 443 and an expired self-signed binding. It is either a staging or forgotten server, or one whose real application sits on a host-header vhost that Shodan did not request (`http.host` was the IP). Shodan's IIS 10 identification is correct. The spurious MAC is a data-quality artefact.
2. **Owner:** unknown Taiwanese HiNet business customer. Attribution is **low**. The computer name "BV55021393001D" is the only identifier, and you could search for it in CT logs or other scan records.
3. **Business type:** an SMB or mid-size Taiwanese company. A static business line and Windows Server licensing point away from a home user.
4. **Posture:**
   - **Risky:** forgotten or default server on the internet, expired self-signed TLS, TLS 1.0/1.1 enabled, the X-Powered-By leak, and no security headers. It is a Windows host directly exposed, and RDP or SMB may also be open on the same IP.
   - **Good:** a modern OS (2022+) with TLS 1.3 and a standard DH group.
5. **Sales signals:** medium. These indicate hygiene neglect (an unmanaged asset):
   - `ssl.cert.expired == true` AND (`tags` contains self-signed, or issuer == subject).
   - `http.title == "IIS Windows Server"`, or `http.html_hash` in the default-page hash set.
   - `ssl.versions` contains "TLSv1" without "-".
   - The age of the neglect is `timestamp - ssl.cert.expires`.
6. **Fit:** a plausible SMB buyer, but it is hard to attribute. No honeypot signals; TTL, window and IIS are all consistent.

---

## Record 5: 95.129.200.75:21 is a FreeBSD 9.x (EOL 2016) stock ftpd download server "download_pov" at pov.akis.at, on A.K.I.S. GmbH's own netblock in Perchtoldsdorf, Austria

| Key | Value | Meaning and inference |
|---|---|---|
| data | `220 download_pov FTP server (Version 6.00LS) ready.` / `530 User anonymous unknown.` / HELP command list / `214 Direct comments to ftp-bugs@download_pov.` / FEAT: MDTM, REST STREAM, SIZE | **6.00LS** is FreeBSD's base-system ftpd. The internal hostname is "download_pov". FEAT offers **no AUTH TLS**, so there is no FTPS and credentials travel in cleartext. Anonymous login is rejected. |
| opts | {} | |
| port / transport | 21 / tcp | |
| hostnames / domains | pov.akis.at / akis.at | The company's own forward-named host. "POV" might mean "proof of value", "point of view" or a customer or project code; it is unknown. |
| timestamp | 2026-11-27T01:01:02 | |
| location.* | Perchtoldsdorf (just south of Vienna), region 3 (Lower Austria), AT | |
| org / isp / asn | **A.K.I.S. GmbH** / AtNOC GmbH / AS35339 | **org differs from isp**, so the netblock is registered to the company itself. That is strong attribution. |
| os | FreeBSD 9.x | Consistent with the banner (Shodan probably inferred it from the ftpd version plus TCP). FreeBSD 9 reached **end of life in Dec 2016**, about 10 years before the scan. |
| ftp.anonymous | false | Good. |
| ftp.features.REST.parameters | ["STREAM"] | |
| ftp.features.MDTM / SIZE.parameters | [] | Supported, with no parameters. |
| ftp.features_hash | 519806534 | Fingerprint of the FEAT set. It pivots to identical ftpd builds. |
| hash | 1625313135 | |
| ip | 1602340939 | |
| tcp.fp | `t1_64_65535_6_MNWST_df,id0` | TTL 64, window 65535, WS 6, M-N-W-S-T. That is a classic **FreeBSD** stack. |
| tcp.raw | TTL 52 (12 hops), MSS 1460 | |
| _shodan.* | module ftp, region eu, crawler cdd92e2… | |
| link | Ethernet or modem | |
| product / version | FreeBSD ftpd / 6.00LS | Correct. |
| cpe / cpe23 | `cpe:/o:freebsd:freebsd` (no version) | The OS CPE has no version, so the EOL status is not machine-visible unless you parse `os`. |

1. **What it is:** a FreeBSD 9.x server running base-system ftpd as an authenticated download server ("download_pov"), probably distributing files to customers or partners. Shodan's product and OS are correct. The **EOL status is invisible in cpe/vulns**.
2. **Owner:** **A.K.I.S. GmbH**, an Austrian company with its own RIPE allocation and the domain akis.at. Attribution confidence is **high** (org ≠ ISP, plus matching PTR domain). I cannot confirm what A.K.I.S. does from the data alone. A small GmbH with its own netblock is often an IT or engineering services firm.
3. **Business type:** an SMB (a GmbH with its own small allocation, behind a regional ISP, AtNOC).
4. **Posture:**
   - **Risky:** the OS has been unsupported for about 10 years (FreeBSD 9 had kernel and OpenSSL/OpenSSH issues fixed only in later releases). Plaintext FTP with password authentication exposes credentials to sniffing and brute force. The HELP and banner leak the internal hostname.
   - **Good:** anonymous access is disabled and the command set is minimal.
5. **Sales signals:** strong and attributable.
   - Rules: `os` matches an EOL list (FreeBSD < 13, CentOS 6/7, Windows 2008/2012, etc.), `port == 21 AND ftp.anonymous == false AND "AUTH TLS" not in ftp.features` (cleartext auth), and `org != isp` (owned netblock means the company is identifiable).
   - `hostnames`/`domains` give the company website for outreach.
6. **Fit:** a good B2B prospect (named SMB with legacy infrastructure). No honeypot signs; the stack and banner are coherent.

---

## Record 6: 162.44.60.14:443 is IQVIA's Tableau Server 2024.2 ("tableau-valuetrak.iqvia.com") behind an F5 BIG-IP LTM in Atlanta, and its BIG-IP persistence cookie leaks the internal pool member 172.22.96.27:443

| Key | Value | Meaning and inference |
|---|---|---|
| data | Full HTTP headers: `Server: Tableau`, `X-Tableau: Tableau Server`, Last-Modified 2025-04-05, ETag, cache-control no-store, P3P, X-UA-Compatible, nosniff, XSS-Protection, Referrer-Policy, **CSP-Report-Only**, X-Frame-Options, **Set-Cookie: `BIGipServertableau-valuetrak.iqvia.com_prod_https_pool=459282092.47873.0000`** | The cookie name reveals the **internal virtual-server and pool name** ("tableau-valuetrak", "prod"). The value is the classic unencrypted BIG-IP persistence encoding. I decoded it: 459282092 in little-endian is **172.22.96.27**, and 47873 byte-swapped is **443**. That is an internal RFC1918 address leaked to the internet. |
| opts | {} | |
| port / transport | 443 / tcp | |
| hostnames / domains | iqvia.com / iqvia.com | The PTR or cert-derived name. |
| timestamp | 2026-11-27T00:59:15 | |
| location.* | Atlanta, GA, US | A data centre. |
| org / isp / asn | IQVIA Holdings Inc / same / AS63185 | **The company's own ASN.** That gives high attribution. |
| os | null | |
| cpe23_hash | -1263722760 | |
| uptime | 7413 | About 5 days. This is the uptime of the BIG-IP, not of Tableau. |
| http.status | 200 | |
| http.title / title_hash | null | The Tableau SPA shell has no `<title>`. |
| http.robots / sitemap / securitytxt (+ hashes) | null | **No security.txt** even at a large enterprise, at least on this host. |
| http.redirects | [] | |
| http.dom_hash / html_hash / headers_hash / server_hash / components_hash | 1912233556 / -1512123388 / 1957626441 / -1581593991 / 1337553127 | Pivots for "Tableau Server login shell". |
| http.host | 162.44.60.14 | |
| http.favicon.data | 10,134-byte ICO with 6 images | Decoded and converted to `decoded/b01_r6_favicon.png`. It is the **Tableau multicoloured "plus" cross logo**. |
| http.favicon.hash / location | -1441956789 / https://162.44.60.14:443/favicon.ico | Pivot hash for every Tableau Server instance. |
| http.waf | BIG-IP Local Traffic Manager (F5 Networks) | Detected from the BIGipServer cookie. It is an ADC or load balancer, not necessarily a WAF (ASM). |
| http.server | Tableau | |
| http.headers.* | All of the above | **Good:** nosniff, XFO SAMEORIGIN, no-store, and a cookie with HttpOnly and Secure. **Weak:** the CSP is **Report-Only** and full of wildcards (`script-src *`, `style-src 'unsafe-inline'`), so it enforces nothing. X-XSS-Protection is deprecated. P3P is legacy. |
| http.html | The Vizportal SPA bootstrap: `vizportal-config data-buildid="2024_2_34_r1mntdwo95"`, plus tableau-2.min.js, jquery, rsa.js, underscore, q, js.cookie, mousetrap, vizportal.js | The build ID **2024_2_34** maps to **Tableau Server 2024.2.x**. rsa.js is Tableau's client-side login-credential encryption. This is the public login page. |
| http.components | jQuery, Underscore.js | No versions. |
| http.location | / | |
| ip | 2720807950 | |
| cpe23 / cpe | `f5:big-ip_local_traffic_manager`, `jquery:jquery` | **There is no Tableau CPE** even though `product` = "Tableau Server". The CPE describes the ADC instead of the application. |
| tcp.fp | `t1_255_4380_-_MST_df` | Initial TTL **255**, window 4380, no window scale, MSS 1436. That is the F5 BIG-IP TMM stack signature. |
| tcp.raw | TTL 238 (17 hops), MSS 1436, SACK, TS, no WS | |
| tcp.mptcp.supported | false | |
| _shodan.* | module https, region eu, crawler a519a67… | |
| product | Tableau Server | Correct, but no version was parsed even though it sits in the HTML. |
| ssl.chain / chain_sha256 | 4 certs: leaf, then Sectigo OV R36, then Sectigo Root R46, then USERTrust RSA root (cross-signed) | A complete chain. |
| ssl.cert.subject | C=US, ST=North Carolina, **O=IQVIA Holdings Inc**, CN=*.iqvia.com | An OV cert with a verified organisation. North Carolina is IQVIA's HQ (Durham). |
| ssl.cert.issuer | Sectigo Public Server Authentication CA OV R36 (GB) | |
| ssl.cert.issued / expires / expired | 2026-06-09 → **2026-12-24** / false | A 198-day validity, consistent with the CA/B Forum 200-day maximum from 2026. It **expires 27 days after the scan**, which is a useful renewal-window trigger. |
| ssl.cert.extensions | AKI, SKI, keyUsage (critical; digitalSignature + keyEncipherment), basicConstraints CA:FALSE (critical), EKU serverAuth and clientAuth, certificatePolicies (Sectigo CPS + OV OID 2.23.140.1.2.2), CRL DP, AIA (crt and OCSP), CT precert SCTs, **SAN** | The SAN list is a **wildcard estate map**: `*.iqvia.com, *.apac.solutions, *.careers, *.constellation, *.cs, *.customerservice, *.eim, *.emea.solutions, *.ime4, *.irp, *.learningacademy.solutions, *.marketing, *.onekey, *.pmi, *.sfe, *.solutions, *.spn, *.video, *.work` (.iqvia.com), plus `iqvia.com`. These reveal business units and apps (OneKey, SFE, Constellation, etc.). |
| ssl.cert.serial / fingerprints | … | |
| ssl.cert.sig_alg / pubkey / version | sha256WithRSA / RSA 2048 / v3 | |
| ssl.versions | **TLSv1.2 only** (SSLv2/3, TLS1.0/1.1 and **TLS1.3** all disabled) | Good on legacy protocols. The missing TLS 1.3 is a minor gap. |
| ssl.tlsext | renegotiation_info, ec_point_formats, extended_master_secret | |
| ssl.cipher | ECDHE-RSA-AES256-GCM-SHA384, TLS1.2 | Strong. |
| ssl.dhparams | null | DHE is not offered (ECDHE only). That is good. |
| ssl.acceptable_cas / alpn / ocsp | [] / [] / {} | No client certs, no ALPN, no OCSP stapling. |
| ssl.ja3s / jarm | e54965894d6b45ecb4323c7ea3d6c115 / 2ad2ad0002ad2ad0002ad2ad2ad2ad2b78c08… | BIG-IP TLS fingerprints. |
| ssl.trust.revoked / browser.* | false / Mozilla, Apple and Microsoft all true | Publicly trusted. |
| ssl.handshake_states | A full TLS 1.2 ECDHE handshake | |
| link | "IPSec or GRE" | **Wrong.** It is inferred from MSS 1436, but the real cause is the F5's default MSS. |
| hash | 1242024671 | |

1. **What it is:** the Tableau Server 2024.2.x Vizportal login page for the "ValueTrak" app, published through an F5 BIG-IP LTM. The evidence is X-Tableau, the favicon, the buildid and the cookie name. Shodan's `product` is right, but its **CPEs list F5 and jQuery and miss Tableau**, and it misses the version too.
2. **Owner:** **IQVIA Holdings Inc.** (healthcare data and CRO, NYSE: IQV). Confidence is **high**: own ASN, OV cert O=, and hostnames.
3. **Business type:** a large enterprise (about 85k employees) with a mature, defended perimeter (F5, OV wildcard, TLS1.2-only).
4. **Posture:**
   - **Risky:**
     - The internal IP and pool name are leaked through the unencrypted BIG-IP cookie (a well-known finding; F5 recommends cookie encryption).
     - The Tableau login is internet-facing, and Tableau Server had multiple 2025 advisories, so 2024.2 should be checked against the current maintenance release.
     - The CSP is report-only and permissive.
     - One wildcard key covers 20 business-unit namespaces, so a key compromise anywhere means impersonation everywhere.
     - The cert expires within about 4 weeks.
   - **Good:** TLS hygiene, a trusted chain, Secure and HttpOnly cookies, and nosniff/XFO.
5. **Sales signals:** weak to medium for an SMB-focused vendor. For an enterprise ASM or pen-test vendor the cookie leak is a nice conversation-opener.
   - Rule for the leak: `http.headers.set-cookie =~ /BIGipServer[^=]+=\d+\.\d+\.0000/` (unencrypted).
   - Rule for the expiry: `ssl.cert.expires - timestamp < 30d`.
   - Rules for Tableau: `http.html` contains `data-buildid="(\d{4})_(\d)_` → version, or `http.favicon.hash == -1441956789`.
6. **Fit:** an enterprise, so not an SMB target and with a likely in-house SOC. It is a good example of **high-confidence attribution with low urgency**. Not a honeypot.

---

## Record 7: 72.57.79.175:44336 shows a fake or garbled "Web.de smtpd" banner on a random high port at B2 Net Solutions (ServerMania) hosting; almost certainly a portspoof/honeypot-style decoy (noise)

| Key | Value | Meaning and inference |
|---|---|---|
| data | `220 S+ ESMTP WEBaDE V{\x93P\n` | This is not a real web.de banner (real ones read like "220 web.de (mrweb…) Nemesis ESMTP Service ready"). The string looks like it was **generated from the nmap service-probe regex** for web.de smtpd: `S+` and `WEBaDE` (the regex `.` filled with "a") are regex fragments, and the "version" is random bytes. That is the signature of **portspoof**-type tools, which answer every port with a random nmap-matching banner. |
| opts.raw | `32323020532b2045534d54502057454261444520567b93500a` | Hex of the banner: "220 S+ ESMTP WEBaDE V{" followed by bytes 0x93 0x50 0x0a. It confirms non-ASCII garbage. |
| port / transport | 44336 / tcp | An arbitrary high port with no reason to run SMTP. |
| hostnames / domains | [] | |
| timestamp | 2026-11-27T01:00:13 | |
| location.* | Bellevue, WA, US | |
| org / isp / asn | B2 Net Solutions Inc. / same / AS55286 | A dedicated-server and VPS host (the ServerMania brand). The customer is unknown. |
| os | null | |
| hash | -1806511954 | |
| tcp.fp | `t1_64_t30_11_MSTNW_df,id0,tos28` | Linux (TTL 64, window 30×MSS, WS 11), TOS 0x28. |
| tcp.raw | TTL 45 (19 hops), win 43440, WS 11 | A Linux VPS. |
| link | Ethernet or modem | |
| ip | 1211715503 | |
| _shodan.* | module **auto** | Shodan's generic protocol-auto-detect on an unassigned port. |
| product | "Web.de smtpd" | **Wrong.** It is a misidentification caused by the decoy. |
| version | `{\x93P\n` | **Garbage** binary in the version field. It needs to be sanitised downstream. |
| (missing) | no cpe, cpe23, uptime, tags | |

1. **What it is:** a Linux VPS running a port-spoofing deception tool or a honeypot (or a broken tarpit). Shodan's product and version are artefacts.
2. **Owner:** an unknown hosting customer. Attribution is **none**.
3. **Business type:** possibly a security-aware individual or researcher.
4. **Posture:** N/A. It is deliberately deceptive.
5. **Sales signals:** none. It is a **negative** signal to filter. Rules: `product`/`version` containing non-printable bytes; a well-known service on a high port with `_shodan.module == "auto"` and a banner that fails a protocol sanity check; or the same IP answering many ports with different products (requires host-level aggregation).
6. **Fit:** **noise**, a honeypot or decoy. Exclude it.

---

## Record 8: 23.252.62.162:4500/udp is a Fortinet FortiGate IPsec VPN gateway (IKEv1, AES-256/SHA-256/DH14) on Wave Broadband in Seattle

| Key | Value | Meaning and inference |
|---|---|---|
| data | IKE NAT-T Main Mode response, length 140 | |
| opts.raw | Full ISAKMP hex | My decode: the selected transform is **AES-CBC 256, SHA2-256 (hash 4), DH group 14 (MODP-2048), PSK auth, 28800 s**. That is reasonable modern-ish IKEv1 crypto, better than R2. |
| port / transport | 4500 / udp | |
| hostnames / domains | [] | No PTR. |
| timestamp | 2026-11-27T01:06:09 | |
| location.* | Seattle, WA, US | |
| org / isp / asn | Wave Broadband / same / AS54858 | A cable ISP (now Astound), with residential and business tiers. |
| os | "Fortigate v5" | Derived from the vendor ID. It is **probably unreliable**: Fortinet's VID prefix `8299031757a36082c6a621de` is followed by version bytes, which here are `00000000` (zeroed), so "v5" is Shodan's mapping rather than a proven FortiOS 5. Treat it as unknown. If it really were FortiOS 5.x, it would be about 8 years EOL. |
| product | Fortinet FortiGate | Correct (Fortinet VID). |
| version | v5 | Same caveat as `os`. |
| udp.fp / raw | u1_64_- / TTL 49, IP-ID 9991, DF not set, UDP length 152 | Initial TTL 64. FortiOS is Linux-derived, so this is consistent. |
| hash | 5876010 | |
| tags | ["vpn"] | |
| ip | 402407074 | |
| cpe / cpe23 | `fortinet:fortigate` (hardware, no version) | |
| cpe23_hash | -1770755382 | |
| _shodan.* | module ike-nat-t, region eu | |
| isakmp.vendor_ids | DPD v1.0, XAUTH, `8299031757a36082c6a621de00000000` (Fortinet) | XAUTH means remote-access VPN users. |
| isakmp.* | length 140, v1.0, flags false, SPIs, next_payload 1 (SA), msg_id 0, exchange_type 2 (Main Mode) | |

1. **What it is:** a FortiGate firewall with IPsec dial-up VPN on a cable line, i.e. a small-office edge. The FortiOS version is unknown (the "v5" label is untrustworthy).
2. **Owner:** an unknown Wave Broadband customer in Seattle. Attribution is **low**.
3. **Business type:** an SMB (a FortiGate 40F/60F class device on business cable).
4. **Posture:** an internet-facing FortiGate is a top ransomware and nation-state target. Many KEV and ransomware-linked CVEs exist (CVE-2024-21762 SSL-VPN RCE, CVE-2022-40684 admin auth bypass, CVE-2023-27997, CVE-2018-13379), but they depend on the version. The IKE crypto is acceptable (DH14/SHA-256). IKEv1 with PSK and XAUTH is legacy compared with IKEv2 and certificates.
5. **Sales signals:** medium. "Runs a FortiGate" is a high-prior risk class if version or patch status could be learned from other ports (SSL-VPN on 443/10443 gives a favicon and version hints). Rules: `isakmp.vendor_ids` prefix `8299031757a36082c6a621de` → Fortinet; `tags` contains vpn; then enrich the same IP for `http.favicon.hash` of the FortiGate login.
6. **Fit:** a plausible SMB buyer if it can be attributed. Not a honeypot.

---

## Record 9: 181.177.185.190:37777 is a Dahua DH-XVR4108HS-X 8-channel hybrid CCTV DVR (firmware 4.000.0000001.5) exposing its proprietary service and leaking its serial number, on Comteco DSL in Cochabamba, Bolivia

| Key | Value | Meaning and inference |
|---|---|---|
| data | `Dahua DH-XVR4108HS-X: Firmware Version: 4.000.0000001.5 Serial Number: 5H0938BPAZB786B` | The XVR4108HS-X is an 8-channel Penta-brid (HDCVI/AHD/TVI/CVBS/IP) 1080N/720p DVR, a budget unit. Firmware "4.000.0000001.5" is a generic or OEM-looking build string. |
| opts.raw | `b4000068 10000000 08…` + ASCII "4.000.0000001.5" | The Dahua DVRIP binary reply (0xb4 response header). The `08` probably encodes the channel count (8). It contains the firmware string. |
| port / transport | 37777 / tcp | The Dahua private TCP SDK/DVRIP service, used by apps (DMSS/SmartPSS) for remote viewing. |
| hostnames / domains | host-181-177-185-190.supernet.com.bo / supernet.com.bo | A generic ISP PTR. |
| timestamp | 2026-11-27T01:02:15 | |
| location.* | Cochabamba, region C, Bolivia | |
| org / isp / asn | Comteco Ltda / same / AS27839 | A telephone cooperative ISP. |
| os | null | Embedded Linux by TTL. |
| product | Dahua DH-XVR4108HS-X | Correct and specific. |
| version | 4.000.0000001.5 | |
| dahua.serial_number | 5H0938BPAZB786B | The device serial. It is used for Dahua P2P cloud IDs (the serial is the P2P ID), so a leak means it can be added remotely via P2P if the password is weak. |
| hash | 1752650034 | |
| ip | 3048323518 | |
| tcp.fp | `t1_64_28960_5_MSTNW_df,id0,tos48` | Linux 3.x embedded (window 28960, WS 5), TOS 0x48. |
| tcp.raw | TTL 44 (20 hops), **MSS 1412** | The reduced MSS fits PPPoE/DSL encapsulation. |
| link | DSL | Consistent. |
| _shodan.* | module dahua-dvr, region na | |
| (missing) | no cpe, cpe23, tags, vulns | **No CPE, so no vuln matching**, although Dahua 37777 has known pre-auth issues: CVE-2021-33044/33045 (auth bypass, **KEV**), CVE-2013-6117 (information disclosure on 37777), CVE-2017-7925 (password hash disclosure), and CVE-2017-7927. |

1. **What it is:** a budget Dahua 8-channel hybrid CCTV DVR, port-forwarded for mobile-app viewing. Shodan's product and version are good, but it has **no CPE and no vulns** despite KEV-listed Dahua bugs.
2. **Owner:** unknown Comteco DSL subscriber. Attribution is **none or low**.
3. **Business type:** a small shop, a home, or a small premises with CCTV. Eight cameras suggests a small business (shop, warehouse, residence).
4. **Posture:** poor. A pre-auth-vulnerable proprietary service is internet-exposed, the serial is leaked, the firmware looks old, and IoT-botnet (Mirai/Gafgyt variants) recruitment is likely.
5. **Sales signals:** weak for B2B sales (a tiny buyer in a small market), though it is a real risk. Rules: `_shodan.module == "dahua-dvr"` or `port == 37777`; `product` matches `/Dahua|Hikvision|XVR|NVR|DVR/`; exposure of `dahua.serial_number`.
6. **Fit:** low. It is likely a micro-business or a home. It is useful as a supplementary risk signal only if the IP can be tied to a business. Not a honeypot (the model, serial and DSL MSS are coherent).

---

## Record 10: 85.215.237.33:8080 is an Apache HTTPS-only listener on 8080 ("webserver-i-01.viakom.cloud") on IONOS Cloud in Berlin, probably a managed-hosting web server operated by Viakom

| Key | Value | Meaning and inference |
|---|---|---|
| data | `HTTP/1.1 400 Bad Request… Server: Apache, Content-Length: 126, Connection: close` | Shodan spoke plain HTTP to a TLS port. |
| opts | {} | |
| port / transport | 8080 / tcp | |
| hostnames / domains | **webserver-i-01.viakom.cloud** / viakom.cloud | A custom PTR set by the tenant, which is rare on cloud IPs and a strong attribution clue. The "-i-01" naming suggests a fleet of numbered servers, i.e. a hosting or MSP operation. |
| timestamp | 2026-11-27T00:59:30 | |
| location.* | Berlin, BE, DE | |
| org / isp / asn | IONOS SE / same / AS8560 | A cloud host, so it is not the owner. |
| os | null | |
| uptime | 30694 | About 21 days. |
| http.status | 400 | |
| http.title / title_hash | null | |
| http.html / html_hash | `<script>document.location.href='https://'+location.hostname+':'+location.port;</script><h1>Error 400 - trying to redirect</h1>` / 1864151577 | A **custom ErrorDocument 400** that bounces plain-HTTP visitors to HTTPS on the same port. It is a deliberate admin choice, the typical pattern on control-panel ports (this snippet is used by some hosting panels and appliance UIs on 8080/8443), so it hints at an **admin panel or app on 8080 over TLS**. |
| http.dom_hash / components_hash / headers_hash / server_hash | 528069846 / -2135087714 / 902080187 / 869690771 | html_hash and dom_hash pivot to every server using this redirect snippet, which helps identify the panel software across the internet. |
| http.robots / sitemap / securitytxt (+hashes) / redirects | null / [] | |
| http.host | 85.215.237.33 | |
| http.server | Apache | **ServerTokens Prod** (no version), which is good hygiene. |
| http.headers.* | date, content-length 126, content-type iso-8859-1, connection close, server | |
| http.location | / | |
| http.components | Apache HTTP Server | |
| ip | 1440214305 | |
| cpe23 / cpe | `apache:http_server` (no version) | So there are no vulns. |
| cpe23_hash | -1804754774 | |
| tcp.fp | `t1_64_t45_7_MSTNW_df,id0` | A modern Linux (window 45×MSS = 65160, WS 7), which is the default on kernel 5.x and later. |
| tcp.raw | TTL 54 (10 hops), MSS 1460 | |
| _shodan.* | module **http-simple-new** (a plain-HTTP probe, so **no TLS data was captured**) | |
| link | Ethernet or modem | |
| hash | 940528767 | |
| product | Apache httpd | Correct, with no version. |

1. **What it is:** an Apache web server on an IONOS cloud VM where port 8080 is TLS-only (probably an admin panel or app backend). The name "webserver-i-01" suggests a hosting fleet. Shodan's product is fine, but because the probe was plain HTTP, we are missing the certificate, which would have given the strongest attribution.
2. **Owner:** **Viakom** (the viakom.cloud domain), likely a German IT-services, hosting or telecom-services SMB running its own customer web servers on IONOS. Confidence is **medium**: the PTR is tenant-set, but the legal entity cannot be confirmed from this record.
3. **Business type:** an SMB IT service provider or MSP-like hoster, i.e. **a reseller or hoster whose own customers sit behind it**.
4. **Posture:**
   - **Good:** version hiding and TLS enforcement.
   - **Unknown:** what runs on 8080/TLS. If it is a hosting control panel, an internet-exposed admin panel is a risk.
   - **Neutral:** a 21-day uptime.
5. **Sales signals:** weak on their own. The opportunity is the **channel or partner** angle (an MSP or hoster that could resell security services). Rules: `org` ∈ cloud/hosting ASNs AND `hostnames` not matching the provider's default pattern, which yields a tenant-set PTR and gives the domain. A `http.html_hash` match against a known admin-panel redirect snippet gives an admin-port exposure.
6. **Fit:** a plausible B2B prospect (a small hoster or MSP) or partner. Not a honeypot.

---

## Batch-level analysis

### (a) Recurring patterns
- **Telco or cloud `org` dominates (7 of 10):** Shaw, Sky, Telmex/Claro, HiNet, B2 Net/ServerMania, Wave, Comteco and IONOS. Only **R5 (A.K.I.S. GmbH)** and **R6 (IQVIA)** have `org` equal to the actual business. R5 shows it through `org ≠ isp`; R6 through an own ASN.
- **SMB perimeter devices are the commonest class:** SonicWall (R1), strongSwan VPN router (R2), FortiGate (R8), and arguably Dahua DVR (R9). Edge gear on business cable or DSL is the archetypal SMB-with-risk profile.
- **Legacy or EOL software is common but never flagged:** strongSwan 4.3.6 from 2010 (R2), FreeBSD 9 (R5), TLS 1.0/1.1 plus an expired cert (R4), and possibly FortiOS 5 (R8). **Zero records have `vulns`**, because CPEs are either missing (R2, R3, R7, R9) or version-less (R1, R4, R5, R6, R8, R10).
- **Default or unfinished deployments:** the IIS default page (R4), the "WORKGROUP" default workgroup and 192.168.1.x LAN (R3).
- **Internal information leaks:** internal IP via NetBIOS (R3) and via the BIG-IP cookie (R6), internal hostname in the FTP banner (R5), serial number (R9), and computer name in the cert CN (R4).

### (b) Hidden signals that a naive reader (product, vulns, org only) would miss
1. **R3's company or brand clue is only in `netbios.server_name` and `netbios.names`.** Shodan left `product`, `os` and `cpe` empty, so a product/vulns/org reader sees "Telmex, nothing".
2. **The BIG-IP cookie in R6** (`http.headers.set-cookie`) decodes to internal IP 172.22.96.27 and names the app "tableau-valuetrak (prod)".
3. **The IKE crypto policy (DH group 2, SHA-1 in R2) lives only in `opts.raw`.** Only parsing the ISAKMP transform reveals weak-crypto acceptance.
4. **R1's management-plane exposure** is shown only by `http.headers.location` (`/sonicui/7/login/`), not by product.
5. **Install and neglect dating:** in R4, `http.headers.last-modified` (2024-08-14) plus `ssl.cert.expires` (2025-08-15) give "installed and abandoned 15 months ago". In R6, `ssl.cert.expires` is 27 days out (a renewal trigger).
6. **OS from the TCP fingerprint and TTL:** TTL 128 identifies Windows for R3 even though `os` is null. TTL 255 with window 4380 identifies F5 for R6.
7. **Honeypot or decoy detection** in R7 needs a banner sanity check (non-printable `version`, a regex-shaped banner, high port, `module=auto`).
8. **Hardware age from `mac.*.date`** (R3: a 2023 Dell OUI).
9. **Versions present in HTML but not parsed:** Tableau `data-buildid` (R6). SonicOS major version is in the redirect path (R1).
10. **Tenant-set PTRs on cloud IPs** (R10: viakom.cloud) give attribution even when `org` = IONOS.

### (c) Usefulness of keys
- **(i) Company attribution:**
  - **Most useful:** `ssl.cert.subject.O`/`CN` and the SAN list (R6); `org` when it differs from `isp`, or the ASN is the company's own (R5, R6); `hostnames` when not ISP-generic (R5, R10); `netbios.server_name` (R3); `http.headers.set-cookie` app names (R6).
  - **Least useful:** `location.*` (ISP PoP), `ip`/`hash`/`_shodan.*`, ISP-generic `hostnames` (R1, R4, R9), `org` for telcos and clouds.
- **(ii) Need for security:**
  - **Most useful:** `product` combined with banner-derived version (R2, R5, R9); `os` (EOL); `ssl.cert.expired`, `ssl.versions`, `tags`; `http.headers.location`/`http.title`/`http.favicon.hash` (admin-panel and default-page detection); `_shodan.module`/`port` for inherently dangerous services (netbios, 37777, ftp); `opts.raw` for IKE crypto; `ftp.anonymous` and `ftp.features`.
  - **Least useful in this batch:** `vulns` (absent everywhere), `cpe` (versionless), `uptime` (ambiguous), the `http.*_hash` fields (useful for clustering, not for need), `link`.

### (d) Data-quality issues
- **Spurious MAC (R4):** `mac.55:02:13:93:00:1D` was extracted from the cert CN and has the multicast bit set, so it is not a real MAC.
- **Garbage `version` (R7):** binary bytes `{\x93P\n`, with `product` "Web.de smtpd" set by a decoy.
- **Wrong `link` (R6):** "IPSec or GRE" was inferred from F5's MSS 1436.
- **Questionable `os`/`version` "Fortigate v5" (R8):** taken from a VID with a zeroed version field.
- **CPE gaps:** R6's CPE lists F5 and jQuery but not Tableau; R2 and R9 have no CPE despite precise product and version; most CPEs are versionless. The consequence is **no `vulns` in any record**, so the `vulns` field cannot be the primary risk signal.
- **Unfollowed redirects:** R1's redirect was not followed (no login page or version captured).
- **No TLS capture on the TLS-only port:** R10's port 8080 was probed with a plain-HTTP module.
- **Trailing comma in `org` (R4):** "Data Communication Business Group,".
- **Inconsistent key presence:** `opts` is `{}` versus `{raw:…}`; `uptime`, `cpe23_hash`, `tags` and `link` are only sometimes present; `os` is null when the TTL clearly indicates it. The schema must treat every key as optional.
- **`_shodan.ptr` is true even with `hostnames: []`.**
- **`http.host` is the bare IP everywhere,** so name-based virtual hosts are never seen.
- **Unit and meaning of `uptime` are undocumented** (the values look like minutes).
