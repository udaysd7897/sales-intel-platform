# Batch 08 — exhaustive record analysis (10 Shodan banners)

Source: `exploration/pilot/batches/batch_08.jsonl` (scan window 2026-11-27 00:59–01:06 UTC). Passive analysis only; nothing was contacted.
Decoded artefacts: `exploration/pilot/decoded/b08_r*` (favicons, PNG renders, RDP screenshot, PEM certs). Generator scripts: `exploration/pilot/b08/` and `exploration/pilot/b08_*.py`.

**How to read the key tables.** Every key of every record is listed, flattened recursively (`a.b.c`, list-of-object items as `[i]`). Column 3 gives the record-specific inference first; the italic bracket is the generic meaning of that key. Long values are cut, with the full length shown.

**Batch-wide facts (stated once):**
- **No record in this batch has a `vulns` key.** So there are no CVSS, EPSS, KEV or ransomware values to summarise. That does not mean the hosts are safe. Shodan only attaches vulns when it can match a CPE plus version. Records 1 (DrayTek, 2018 firmware) and 3 (Dahua XVR) are very likely vulnerable to known KEV-listed bugs but got no `vulns` because Shodan emitted no versioned CPE for them. Where I name CVEs below, they come from my own knowledge, are version-inferred, and were not tested (the same idea as Shodan's `verified:false`).
- `tcp.raw` format, worked out from the bytes: Shodan stores the IPv4 header **without the source/destination addresses** (12 bytes), then the TCP header **without ports/seq/ack** (it starts at data-offset/flags), then the options. Every record decodes as a SYN-ACK (flags 0x012).
- In `tcp.fp`, `tNN` means the window equals NN × (MSS − 12 bytes of timestamp), the Linux "multiple of MSS" style. I checked this: 45×1448 = 65160 and 45×1440 = 64800.
- `uptime` is in minutes.

---

## Record 1 — 79.132.128.87:8480 — DrayTek Vigor router (SSL-VPN-capable 2860/2925/2926/3900-class) with 2018 firmware, admin web UI exposed over plain HTTP on a moved port

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP/1.1 200 OK⏎Pragma: no-cache⏎Content-type: text/html⏎Expires: 0⏎X-Frame-Options: SAMEORIGIN⏎Content-length: 11891⏎Connection: close⏎⏎ | Plain-HTTP 200 for /weblogin.htm; no Server header (DrayTek DrayOS httpd hides it); X-Frame-Options SAMEORIGIN only security header. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing extra. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 8480 | 8480 - non-default remote-management port. Admin moved WAN mgmt off 80/443 (security-by-obscurity) but left it on the internet. _[TCP port the service answered on.]_ |
| `hostnames` | [] | No PTR - IP not named by the provider/customer. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:00:04.597473 | 2026-11-27 01:00 UTC. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | [] | None. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null - non-US. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Rotterdam | Rotterdam (servinga range geolocated to NL). _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | NL | NL _[GeoIP ISO country.]_ |
| `location.country_name` | Netherlands | Netherlands _[GeoIP country name.]_ |
| `location.latitude` | 51.9225 | Rotterdam centroid _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | 4.47917 | Rotterdam centroid _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | ZH | ZH = Zuid-Holland _[GeoIP region/state code.]_ |
| `org` | servinga GmbH | servinga GmbH - German hosting/IaaS provider, NOT the end user. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | servinga GmbH | Same as org. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null - Shodan made no OS guess (DrayOS is proprietary). _[Shodan OS guess; null = no OS inference made.]_ |
| `uptime` | 9819 | 9819 min = 6.8 days since last reboot. _[Host uptime in MINUTES, estimated from TCP timestamps.]_ |
| `http.status` | 200 | 200 after redirect. _[HTTP status code of the final response.]_ |
| `http.robots_hash` | null | null - no robots.txt. _[Hash of robots.txt; null = no robots.txt fetched.]_ |
| `http.redirects[0].host` | 79.132.128.87 | Redirect hop host = bare IP. _[Redirect chain followed before the final response; [] = none.]_ |
| `http.redirects[0].data` | HTTP/1.1 302 Found⏎Pragma: no-cache⏎Location: /weblogin.htm⏎… (85 chars) | 302 Found -> Location: /weblogin.htm (DrayTek login path). _[Redirect chain followed before the final response; [] = none.]_ |
| `http.redirects[0].location` | / | Original requested path "/". _[Redirect chain followed before the final response; [] = none.]_ |
| `http.title_hash` | -1486103398 | Hash of "Vigor Login Page" - pivot to all DrayTek Vigor web UIs. _[Hash of <title> - cluster identical login pages across the internet.]_ |
| `http.robots` | null | null. _[robots.txt content; null = none.]_ |
| `http.dom_hash` | -934546481 | DOM fingerprint of this DrayOS login template (firmware-family specific). |
| `http.components_hash` | 0 | 0 - nothing detected. _[Hash of the detected tech-component set; 0 = none detected.]_ |
| `http.headers_hash` | 931277028 | Header-set fingerprint of DrayOS httpd. _[Hash of header names/order - fingerprints the server software build.]_ |
| `http.host` | 79.132.128.87 | Scanned by IP. _[Host header Shodan sent (bare IP here = scanned by IP, no vhost).]_ |
| `http.favicon.hash` | 601536689 | 601536689 - DrayTek favicon MMH3; pivot http.favicon.hash:601536689 finds Vigor routers (note: computed on a TRUNCATED icon - see below, so it may only match other truncated captures). |
| `http.favicon.data` | AAABAAEAEBAAAAEACABoBQAAFgAAACgAAAAQAAAAIAAAAAEACAAAAAAAAAAA… (864 chars) | 864 b64 chars -> 639 bytes; ICO header declares a 16x16 8-bit image of 1384 bytes, so the capture is TRUNCATED (header+partial palette, zero pixel rows). Saved decoded/b08_r1_favicon.ico; could not be rendered to a meaningful image (renders black). Logo cannot be visually identified; attribution rests on title/HTML. _[Base64 favicon bytes (decoded below).]_ |
| `http.favicon.location` | http://79.132.128.87:8480/images/favicon.ico | /images/favicon.ico on port 8480. _[URL the favicon was fetched from.]_ |
| `http.html_hash` | 595447317 | Exact-page hash of this firmware build's login page. |
| `http.securitytxt` | null | null. _[/.well-known/security.txt content; null = none (no vuln-disclosure contact published).]_ |
| `http.title` | Vigor Login Page | "Vigor Login Page" = DrayTek Vigor router login. _[HTML <title>; null = no title.]_ |
| `http.sitemap_hash` | null | null. _[Hash of sitemap; null = none.]_ |
| `http.server` | null | null - no Server header. _[Server header value; null = header absent.]_ |
| `http.headers.content-length` | 11891 | 11891 bytes. _[Response header.]_ |
| `http.headers.expires` | 0 | 0 - no caching. _[Response header.]_ |
| `http.headers.connection` | close | close. _[Response header.]_ |
| `http.headers.pragma` | no-cache | no-cache. _[Response header.]_ |
| `http.headers.x-frame-options` | SAMEORIGIN | SAMEORIGIN - clickjacking protection (only hardening header; no HSTS because no TLS). _[Response header.]_ |
| `http.headers.content-type` | text/html | text/html. _[Response header.]_ |
| `http.html` | <html><head><title>Vigor Login Page</title><LINK / href=../i… (11858 chars) | DrayTek login: "Copyright (c) 2000-<year from buildtime> DrayTek Corp."; var buildtime="Jul 16 2018 17:49:46"; form posts to cgi-bin/wlogin.cgi with username/password only BASE64-encoded client-side (fields aa/ab) over plain HTTP = cleartext creds; SSL-VPN group selector & admin LDAP vars (ssl_group, admin_ldap_en) => model with SSL VPN (Vigor 2860/2925/2926/2952/3900 class); default "Welcome Message" placeholder text untouched; validation-code (CAPTCHA) disabled (sValidatedCode=""). _[Response body.]_ |
| `http.location` | /weblogin.htm | /weblogin.htm final page. _[Path of the final page fetched.]_ |
| `http.components` | {} | {} - Wappalyzer found no framework (custom DrayOS JS). _[Wappalyzer-style tech detection; {} = nothing detected.]_ |
| `http.securitytxt_hash` | null | null. _[Hash of security.txt; null = none.]_ |
| `http.sitemap` | null | null. _[sitemap.xml content; null = none.]_ |
| `http.server_hash` | null | null. _[Hash of Server header; null = absent.]_ |
| `ip` | 1334083671 | = 79.132.128.87 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `product` | DrayTek Vigor Router | DrayTek Vigor Router - correct; but no version/cpe emitted, so no vulns matched. _[Shodan-parsed product name.]_ |
| `tcp.fp` | t1_64_65160_8_MSTNW_df,id0,tos28 | Initial TTL 64 (Linux-based DrayOS), win 65160, WS 8, TOS 0x28. |
| `tcp.raw` | 4528003c000040003006b751a012fe88a9f700000204051c0402080a231dc2afabe871c101030308 | Decoded: TOS 0x28, len 60, IPID 0, DF, TTL 48 (64-16 hops), SYN-ACK, win 65160, MSS 1308 (!), SACK, TS, NOP, WS 8. MSS 1308 is unusually low => encapsulation (VPN/tunnel or nested PPPoE) on the router's WAN path. |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | auto | auto - generic auto-detect module on an odd port. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | c481b868-09ee-4687-acd9-6016d41071ee | Banner UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | c4a1c68a139ae1a35b7fac13d0f8d67ac84192ff | Crawler node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na crawler. _[Region of the crawler (na/eu).]_ |
| `draytek_vigor.build_time` | Jul 16 2018 17:49:46 | Jul 16 2018 17:49:46 - firmware compile date parsed by Shodan's DrayTek module. ~8.4 years old at scan => predates CVE-2022-32548 (wlogin.cgi pre-auth overflow, CVSS 10), 2024 "DrayBreak" CVEs and CVE-2025-10547. THE key vulnerability signal - yet no vulns key. |
| `hash` | -1543494523 | Banner hash. |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `ip_str` | 79.132.128.87 | 79.132.128.87 _[IPv4 dotted string.]_ |
| `asn` | AS58329 | AS58329 (servinga). _[Autonomous system announcing the IP.]_ |


**Decoding notes.** Favicon: 639 bytes, but the ICO directory says the image is 1384 bytes. **The favicon is truncated** (header plus part of the palette, no pixel rows), so the render (`decoded/b08_r1_favicon.png`) comes out black and the logo can't be identified visually. The hash 601536689 was computed on this truncated blob. The TCP SYN-ACK has TTL 48 (starting value 64), window 65160, MSS **1308** (the WAN goes through some encapsulation), WS 8 and TOS 0x28. The HTML contains the build string `Jul 16 2018 17:49:46` and the DrayTek copyright. The login form only base64-"encodes" the credentials (`encode()` → fields `aa`/`ab` → `cgi-bin/wlogin.cgi`) and sends them over plain HTTP.

1. **What it is.** A DrayTek Vigor router/firewall's web management login (`http.title` "Vigor Login Page", HTML copyright "DrayTek Corp.", `draytek_vigor.build_time`). The SSL-VPN group selector and admin-LDAP variables point to a business Vigor model with SSL VPN (2860/2925/2926/2952/3900 family). Shodan's `product` is right, but it has no `version` and no `cpe`, so no vulns were matched. The build date is the only version proxy.
2. **Owner.** `org`/`isp` = servinga GmbH, a German hosting company, so this is not the business. There is no hostname, cert or custom text (the welcome message is still the default placeholder). Attribution: **low**. The router is probably a customer's edge device on servinga address space (office uplink or colo). The org is unknown.
3. **Business type/size.** SMB. DrayTek Vigor is a classic SMB/branch-office router in Europe (UK, NL, DE). SSL-VPN plus LDAP admin points to a 10–200-seat office with remote workers.
4. **Posture.** *Bad:* the WAN admin UI is internet-exposed; the firmware build is about 8.4 years old, which predates CVE-2022-32548 (unauthenticated buffer overflow in `wlogin.cgi`, CVSS 10, the exact endpoint this page posts to), the 2024 "DrayBreak" set and CVE-2025-10547. DrayTek bugs are regularly on CISA KEV and used by botnets and APTs. Credentials travel over HTTP with only base64. The CAPTCHA is off. The admin moved the port to 8480 (obscurity, not security). The router rebooted 6.8 days ago. *Good:* X-Frame-Options is set. Nothing else.
5. **Sales signals.** **Strong**: an edge device of a known-exploited vendor, with old firmware and its management plane exposed. Rules:
   - `product ~ "DrayTek"` OR `http.title == "Vigor Login Page"` OR `http.favicon.hash` in the DrayTek set;
   - firmware age = `timestamp − parse(draytek_vigor.build_time)` > 2 years, which maps to a vuln class even when `vulns` is absent;
   - `http.html` contains `wlogin.cgi` and the port has no `ssl` (credentials in cleartext);
   - a non-standard `port` for an admin UI.
   The blocker is attribution: the ISP must be resolved, or the host joined with other services on the same IP.
6. **Fit.** A plausible B2B buyer (an SMB with an unmanaged edge router) but not attributable from this record alone. No honeypot hints: the template is real, the build date is plausible and the uptime is consistent.

---

## Record 2 — 63.231.92.59:443 — Carrier/Automated Logic i-Vu building-automation (HVAC BMS) server for "St Anthony's MOB II" (a medical office building, Denver area), directly on the internet

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP/1.1 200 OK⏎Server: CJServer/1.1⏎Set-Cookie: JSESSIONID=F31AD6E5DA899B9886C0789C5D050021; Path=/; Secure; HttpOnly⏎Cache-Control: no-cac… (306 chars) | HTTPS 200; Server: CJServer/1.1 (Carrier/ALC Java web server); JSESSIONID cookie Secure+HttpOnly (Java servlet); Expires 2003 (anti-cache idiom); Date header 00:04:44 GMT vs scan 01:00:49 => device clock ~56 min slow (no NTP - common on OT/BAS controllers). _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing extra. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 443 | 443 - management UI directly on standard HTTPS. _[TCP port the service answered on.]_ |
| `hostnames` | [] | None (PTR attempted, none). _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:00:49.656960 | 2026-11-27 01:00:49 UTC. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | [] | None. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null even though US - field not populated by Shodan any more. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Denver | Denver _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | US | US _[GeoIP ISO country.]_ |
| `location.country_name` | United States | United States _[GeoIP country name.]_ |
| `location.latitude` | 39.73915 | Denver centroid _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -104.9847 | Denver centroid _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | CO | CO _[GeoIP region/state code.]_ |
| `org` | CenturyLink Communications, LLC | CenturyLink (Lumen) - ISP, not the owner. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | CenturyLink Communications, LLC | Same. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | Linux 3.x | Linux 3.x - Shodan TCP-stack guess (the i-Vu server/appliance runs Linux/Java). _[Shodan OS guess; null = no OS inference made.]_ |
| `uptime` | 159857 | 159857 min = 111 days. _[Host uptime in MINUTES, estimated from TCP timestamps.]_ |
| `http.status` | 200 | 200. _[HTTP status code of the final response.]_ |
| `http.robots_hash` | -1022729730 | Hash of the robots.txt below. _[Hash of robots.txt; null = no robots.txt fetched.]_ |
| `http.redirects` | [] | [] none. _[Redirect chain followed before the final response; [] = none.]_ |
| `http.title_hash` | -598721059 | Hash of generic "Login Page". _[Hash of <title> - cluster identical login pages across the internet.]_ |
| `http.robots` | User-agent: *⏎Disallow: /⏎ | "Disallow: /" - vendor default. _[robots.txt content; null = none.]_ |
| `http.dom_hash` | 1022509728 | i-Vu login DOM fingerprint. |
| `http.components_hash` | 0 | 0. _[Hash of the detected tech-component set; 0 = none detected.]_ |
| `http.headers_hash` | -306907172 | CJServer header fingerprint. _[Hash of header names/order - fingerprints the server software build.]_ |
| `http.host` | 63.231.92.59 | Scanned by IP. _[Host header Shodan sent (bare IP here = scanned by IP, no vhost).]_ |
| `http.favicon.hash` | -563462974 | -563462974 - i-Vu favicon; pivot finds all internet-exposed Carrier i-Vu systems. |
| `http.favicon.data` | AAABAAIAEBAAAAEAIABoBAAAJgAAACAgAAABACAAqBAAAI4EAAAoAAAAEAAA… (7336 chars) | 5430 bytes ICO with 16x16 and 32x32 32-bit icons -> decoded/b08_r2_favicon.png. VIEWED: black rounded square with white "i-Vu" text = Carrier/Automated Logic i-Vu building-automation logo. _[Base64 favicon bytes (decoded below).]_ |
| `http.favicon.location` | https://63.231.92.59:443/favicon.ico | /favicon.ico. _[URL the favicon was fetched from.]_ |
| `http.html_hash` | -1524822700 | Exact page hash (includes the site name, so unique to this site). |
| `http.securitytxt` | null | null. _[/.well-known/security.txt content; null = none (no vuln-disclosure contact published).]_ |
| `http.title` | Login Page | "Login Page" - generic, uninformative alone. _[HTML <title>; null = no title.]_ |
| `http.sitemap_hash` | null | null. _[Hash of sitemap; null = none.]_ |
| `http.server` | CJServer/1.1 | CJServer/1.1. _[Server header value; null = header absent.]_ |
| `http.headers.transfer-encoding` | chunked | chunked. _[Response header.]_ |
| `http.headers.set-cookie` | JSESSIONID=F31AD6E5DA899B9886C0789C5D050021; Path=/; Secure; HttpOnly | JSESSIONID, Secure; HttpOnly (good), no SameSite. _[Response header.]_ |
| `http.headers.expires` | Wed, 01 Jan 2003 12:00:00 GMT | 2003 date = never cache. _[Response header.]_ |
| `http.headers.vary` | Accept-Encoding | Accept-Encoding. _[Response header.]_ |
| `http.headers.server` | CJServer/1.1 | CJServer/1.1. _[Response header.]_ |
| `http.headers.cache-control` | no-cache | no-cache. _[Response header.]_ |
| `http.headers.date` | Fri, 27 Nov 2026 00:04:44 GMT | 00:04:44 GMT - ~56 min behind scan clock. _[Response header.]_ |
| `http.headers.content-type` | text/html;charset=UTF-8 | text/html UTF-8. _[Response header.]_ |
| `http.html` | <!DOCTYPE html>⏎<meta http-equiv="X-UA-Compatible" content="… (8326 chars) | Paths /_common/lvl5/... (ALC WebCTRL/i-Vu UI framework "lvl5"), cjmaker.js (CJMaker.makeString obfuscates the password before POST), EULA link /_common/lvl5/about/eula.jsp, image cache incl. equip_templates/setpt_graphics/setpointtempindicator.gif (HVAC setpoint widgets), schedule graphics. Site banner: <span class="bigText">St Anthony's MOB II</span> = "St Anthony's Medical Office Building II" - the real site name. _[Response body.]_ |
| `http.location` | / | / _[Path of the final page fetched.]_ |
| `http.components` | {} | {} - nothing detected. _[Wappalyzer-style tech detection; {} = nothing detected.]_ |
| `http.securitytxt_hash` | null | null. _[Hash of security.txt; null = none.]_ |
| `http.sitemap` | null | null. _[sitemap.xml content; null = none.]_ |
| `http.server_hash` | -1848501724 | Hash of CJServer/1.1 - pivot for Carrier/ALC servers. _[Hash of Server header; null = absent.]_ |
| `tags` | ["self-signed"] | self-signed - cert issued by itself. _[Shodan classification tags.]_ |
| `ip` | 1072127035 | = 63.231.92.59 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `tcp.fp` | t1_64_14480_7_MSTNW_df,id0 | TTL64 Linux, win 14480 (=10 x 1448, old Linux 2.6/3.x default), WS 7. |
| `tcp.raw` | 4500003c0000400033063642a01238909ede0000020405ac0402080a8eec7fe3659dced801030307 | Decoded: TOS 0, IPID 0, DF, TTL 51 (13 hops), SYN-ACK win 14480, MSS 1452 (PPPoE/DSL - matches link=DSL), SACK, TS, WS 7 => old Linux kernel (14480 initial window = pre-3.x-ish default) on a DSL line. |
| `tcp.mptcp.supported` | false | false. _[Whether the host advertised Multipath TCP; false = no.]_ |
| `_shodan.ptr` | true | PTR done, none. _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | https | https. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 7adf9608-3c34-4fce-88df-905a6b51701c | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 7f43fd5d79803cb945bdded9cda35381c22ebcc3 | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | eu | eu crawler. _[Region of the crawler (na/eu).]_ |
| `ssl.chain_sha256` | ["73112370976ffbfc8ee8cf17236dda56dfd75f54cd6b969f84f38cd2522d20bb"] | Single cert (no chain) = self-signed. _[SHA-256 of each cert in the served chain.]_ |
| `ssl.jarm` | 29d29d00029d29d21c29d29d29d29d2bb1101b28b790bf5d9d4dcad463fdc2 | 29d29d00029d29d21c... - typical Java JSSE TLS stack JARM (TLS1.2 max). _[JARM active TLS-server fingerprint (TLS stack config); clusters same software/appliance.]_ |
| `ssl.tlsext[0].id` | 65281 | 65281 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[0].name` | renegotiation_info | renegotiation_info (secure reneg). _[TLS extensions the server returned.]_ |
| `ssl.chain` | ["-----BEGIN CERTIFICATE-----\nMIID0zCCArugAwIBAgIEAqa29jANB… (1414 chars) | Decoded: Subject = Issuer = C=cVuCountry, ST=cVuState, L=cVuCity, O=cVuUnit, OU=cVuOrg, CN=205.171.3.65, CN=63.231.92.59, CN=ivu. THREE CNs - Shodan kept only the last ("ivu"). 205.171.3.65 is a Qwest/CenturyLink DNS resolver IP and 63.231.92.59 is the scanned IP => the i-Vu cert generator embedded the box's own public IP => the controller sits directly on a public IP (no NAT/firewall in front). _[PEM certs served (decoded below).]_ |
| `ssl.versions` | ["-SSLv2", "-SSLv3", "-TLSv1", "TLSv1.1", "TLSv1.2", "-TLSv1.3"] | TLS1.1 + TLS1.2 enabled; TLS1.0/SSL off; TLS1.3 NOT supported. TLS1.1 deprecated (RFC 8996). _[TLS versions probed; "-X" = NOT supported, "X" = supported; [] = not enumerated.]_ |
| `ssl.dhparams` | null | null - ECDHE used. _[DH parameters if a DHE suite was used; null = no DHE negotiated.]_ |
| `ssl.acceptable_cas` | [] | [] no mTLS. _[CAs the server would accept for client-cert auth; [] = no client-cert request (no mTLS).]_ |
| `ssl.ja3s` | fbe78c619e7ea20046131294ad087f05 | JSSE-style ServerHello fingerprint. _[JA3S fingerprint of the ServerHello for Shodan's ClientHello.]_ |
| `ssl.cert.issued` | 20181118063848Z | 2018-11-18 - likely the i-Vu install/commission date (~8 years before scan). _[notBefore.]_ |
| `ssl.cert.expires` | 20281117063848Z | 2028-11-17 - 10-year self-signed validity. _[notAfter.]_ |
| `ssl.cert.fingerprint.sha256` | 73112370976ffbfc8ee8cf17236dda56dfd75f54cd6b969f84f38cd2522d20bb | Unique; pivot to see if same default cert reused elsewhere. _[Cert SHA-256 (pivot: same cert on other IPs = same owner/firmware default).]_ |
| `ssl.cert.fingerprint.sha1` | 5de4549ac5f26c43c4c98c4ab5323e0fa7bdbb44 | SHA-1 fp. _[Cert SHA-1.]_ |
| `ssl.cert.serial` | 44480246 | 44480246 (small random int, self-generated). _[Serial number (large serials shown as float - precision LOST, data-quality issue).]_ |
| `ssl.cert.expired` | false | false. _[Expired at scan time?]_ |
| `ssl.cert.subject.C` | cVuCountry | cVuCountry - placeholder (i-Vu default, never customised). _[Cert DN attribute.]_ |
| `ssl.cert.subject.CN` | ivu | ivu (last of three CNs). _[Cert DN attribute.]_ |
| `ssl.cert.subject.L` | cVuCity | cVuCity placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.subject.O` | cVuUnit | cVuUnit placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.subject.ST` | cVuState | cVuState placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.subject.OU` | cVuOrg | cVuOrg placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.sig_alg` | sha256WithRSAEncryption | sha256WithRSAEncryption - fine. _[Signature algorithm.]_ |
| `ssl.cert.version` | 2 | v3. _[X.509 version field (2 = v3).]_ |
| `ssl.cert.extensions[0].data` | \x04\x14\x1c\xceQ[y\x91\xe7zC\x0e\xae\'\xf3\x03\x84\xcd-\xa4… (65 chars) | SKI bytes. _[X.509 extension.]_ |
| `ssl.cert.extensions[0].name` | subjectKeyIdentifier | subjectKeyIdentifier - only extension: no SAN, no basicConstraints, no keyUsage => minimal home-grown cert. _[X.509 extension.]_ |
| `ssl.cert.issuer.C` | cVuCountry | = subject (self-signed). _[Cert DN attribute.]_ |
| `ssl.cert.issuer.CN` | ivu | ivu. _[Cert DN attribute.]_ |
| `ssl.cert.issuer.L` | cVuCity | placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.issuer.O` | cVuUnit | placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.issuer.ST` | cVuState | placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.issuer.OU` | cVuOrg | placeholder. _[Cert DN attribute.]_ |
| `ssl.cert.pubkey.type` | rsa | rsa. _[Public key algorithm (as labelled by Shodan).]_ |
| `ssl.cert.pubkey.bits` | 2048 | 2048 - adequate. _[Key size.]_ |
| `ssl.cipher.version` | TLSv1.2 | TLSv1.2. _[Protocol negotiated with Shodan.]_ |
| `ssl.cipher.bits` | 128 | 128. _[Symmetric key bits of negotiated suite.]_ |
| `ssl.cipher.name` | ECDHE-RSA-AES128-GCM-SHA256 | ECDHE-RSA-AES128-GCM-SHA256 - strong suite. _[Negotiated cipher suite.]_ |
| `ssl.trust.revoked` | false | false. _[Revocation status per Shodan; false = not revoked/not checked.]_ |
| `ssl.trust.browser` | null | null (would be untrusted - self-signed). |
| `ssl.handshake_states` | ["before SSL initialization", "SSLv3/TLS write client hello", "SSLv3/TLS read server hello", "SSLv3/TLS read server certificate", "SSLv3/TLS… (407 chars) | Full TLS1.2 RSA/ECDHE handshake completed successfully. _[OpenSSL state-machine trace of the handshake; [] = not recorded.]_ |
| `ssl.alpn` | [] | [] - no HTTP/2. _[ALPN protocols offered (h2/http1.1); [] = none advertised.]_ |
| `ssl.ocsp` | {} | {}. _[Stapled OCSP response; {} = no stapling.]_ |
| `link` | DSL | DSL (MSS 1452) - a business DSL circuit, typical of a contractor-installed BAS internet line. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `hash` | -936605910 | Banner hash. |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `product` | CJServer | CJServer (correct but shallow: true product = Carrier i-Vu BAS). _[Shodan-parsed product name.]_ |
| `version` | 1.1 | 1.1 = CJServer version, not i-Vu version. _[Shodan-parsed version string.]_ |
| `cpe` | ["cpe:/a:oracle:jre"] | cpe:/a:oracle:jre - Shodan inferred Java runtime; misleading as the CPE of the product (should be carrier:i-vu). _[CPE 2.2 identifiers Shodan derived (drives vuln matching).]_ |
| `cpe23` | ["cpe:2.3:a:oracle:jre"] | Same, CPE2.3. _[CPE 2.3 identifiers (same as cpe, newer format).]_ |
| `ip_str` | 63.231.92.59 | 63.231.92.59 _[IPv4 dotted string.]_ |
| `asn` | AS209 | AS209 Lumen/Qwest. _[Autonomous system announcing the IP.]_ |


**Decoding notes.** Favicon (5430 bytes, 16×16 and 32×32) rendered to `decoded/b08_r2_favicon.png` / `_fav256.jpg`. **Viewed: a black glossy square with white "i-Vu" lettering**, Carrier's i-Vu BAS logo. Cert (`decoded/b08_r2_cert0.pem`): self-signed RSA-2048, valid 2018-11-18 to 2028-11-17. The DN is made of placeholders `cVuCountry/cVuState/cVuCity/cVuUnit/cVuOrg` plus three CNs: `205.171.3.65`, `63.231.92.59` and `ivu`. Shodan's parsed `subject.CN` keeps only "ivu". The SYN-ACK has window 14480 and MSS 1452, which is an old Linux kernel on PPPoE/DSL.

1. **What it is.** A Carrier i-Vu (Automated Logic WebCTRL-family) building automation system web server, used to control and schedule HVAC and setpoints. Evidence: the favicon logo, cert CN "ivu" with "cVu*" defaults, the `/_common/lvl5/` UI framework (shared by ALC WebCTRL and i-Vu), `cjmaker.js`, the `equip_templates/setpt_graphics/setpointtempindicator.gif` assets, `Server: CJServer/1.1` and the EULA link. Shodan's `product` = CJServer and `cpe` = `oracle:jre` are **misleading**: the real product is Carrier i-Vu and should be `cpe:/a:carrier:i-vu`. The i-Vu version isn't visible.
2. **Owner.** The page names the site "**St Anthony's MOB II**", meaning St. Anthony's **Medical Office Building II**. Together with the Denver geolocation, this very likely belongs to the St. Anthony Hospital campus (Lakewood/Westminster, CO), part of a large health system. It could also be the building's property manager or the HVAC controls contractor that installed it. Attribution: **medium** for "healthcare facility in the Denver area", **low-medium** for which legal entity runs it. CenturyLink is only the DSL carrier.
3. **Business type/size.** Healthcare real estate: an enterprise health system or a medical-office REIT/property manager. The BAS was probably put on its own business DSL line by a controls contractor in about Nov 2018 (the cert issue date is effectively the commissioning date).
4. **Posture.** *Bad:* OT/BMS reachable from the internet (CISA explicitly warns against this). The device holds its public IP itself, since its own cert embeds 63.231.92.59 and the ISP DNS IP, so there is no NAT or firewall in front. The cert is self-signed with untouched vendor placeholders. TLS 1.1 is enabled and TLS 1.3 is missing. The clock is about 56 minutes off (no NTP). The install is roughly 8 years old. There are past advisories for WebCTRL/i-Vu (e.g. ICSA-17-234-01, and 2024 open-redirect/XSS issues; from my knowledge and version-dependent). The page leaks the site name. *Good:* HTTPS only, a strong negotiated cipher, Secure+HttpOnly session cookie, password obfuscated client-side, robots "Disallow: /".
5. **Sales signals.** **Very strong and urgent**: exposed building-control OT in a **healthcare** facility, which is regulated and ransomware-targeted. Rules:
   - `http.favicon.hash == -563462974` OR `http.server ~ "CJServer"` OR `http.html ~ "/_common/lvl5/"` → class = BAS/OT;
   - parse the site name from `http.html` (`<span class="bigText">…</span>`);
   - `ssl.cert.subject.*` contains placeholder "cVu" → vendor-default cert;
   - clock skew = `http.headers.date − timestamp` beyond a few minutes → unmanaged device;
   - `ssl.versions` contains "TLSv1.1".
   Feed the extracted site name to an entity resolver (hospital / property manager).
6. **Fit.** **High.** A real organisation with a real, specific weakness. No honeypot hints: the cert dates back to 2018, uptime is 111 days and the clock drift is organic.

---

## Record 3 — 200.59.112.193:37777 — Dahua DH-XVR4104HS-X 4-channel CCTV XVR/DVR, DVRIP port forwarded on a residential cable modem (Rawson, Argentina)

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | Dahua DH-XVR4104HS-X:⏎  Firmware Version: 4.000.0000001.6⏎  Serial Number: 4E06CA9PAZF64CF | Parsed Dahua DVRIP response: model DH-XVR4104HS-X, firmware 4.000.0000001.6, serial 4E06CA9PAZF64CF - all given to an UNAUTHENTICATED probe. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts.raw` | b400006810000000080000000000000000000000000000000000000000000000342e3030302e303030303030312e3600 | b4 00 00 68 ... "4.000.0000001.6": Dahua DVRIP binary reply (0xb4 = version/info response) carrying the firmware string. _[Hex of the raw binary protocol response (non-text protocols).]_ |
| `port` | 37777 | 37777 - Dahua proprietary DVRIP/"TCP port" for the client app (SmartPSS/DMSS) - exposed via port-forward. _[TCP port the service answered on.]_ |
| `hostnames` | ["cablemodem-200-59-112-193.rawson.sinectis.com.ar"] | cablemodem-200-59-112-193.rawson.sinectis.com.ar - ISP generic PTR: a cable-modem subscriber. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:03:52.543868 | 2026-11-27 01:03:52. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | ["sinectis.com.ar"] | sinectis.com.ar (ISP). _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Rawson | Rawson (Chubut, Patagonia) _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | AR | AR _[GeoIP ISO country.]_ |
| `location.country_name` | Argentina | Argentina _[GeoIP country name.]_ |
| `location.latitude` | -43.30016 | Rawson _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -65.10228 | Rawson _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | U | U = Chubut _[GeoIP region/state code.]_ |
| `org` | Sinectis S.A. | Sinectis S.A. - Argentine ISP. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | SION S.A | SION S.A - ISP (parent/brand); differs from org = WHOIS vs GeoIP source mismatch. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null (embedded Linux, not inferred). _[Shodan OS guess; null = no OS inference made.]_ |
| `product` | Dahua DH-XVR4104HS-X | Dahua DH-XVR4104HS-X - 4-channel penta-brid XVR (analog HD-CVI + IP) DVR for CCTV, entry-level ("Cooper"/HS line). _[Shodan-parsed product name.]_ |
| `hash` | 1358742580 | Banner hash. |
| `ip` | 3359338689 | = 200.59.112.193 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `dahua.serial_number` | 4E06CA9PAZF64CF | Device serial - unique hardware ID; leaked pre-auth (lets an attacker do serial-based password-reset/cloud P2P lookups on some Dahua firmwares). |
| `tcp.fp` | t1_64_t20_5_MSTNW_df,id0 | TTL64 Linux, window = 20 x 1448, WS5. |
| `tcp.raw` | 4500003c000040002d067923a01271204fe40000020405b40402080a0b5fd4a16bd3040b01030305 | Decoded: IPID 0, DF, TTL 45 (19 hops), win 28960, MSS 1460, SACK, TS, WS 5 => embedded Linux 3.x/4.x (Dahua HiSilicon). |
| `_shodan.ptr` | true | PTR resolved (hostnames). _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | dahua-dvr | dahua-dvr - dedicated Dahua module. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 684272a9-aa6a-4737-af31-af9e27ff4b19 | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 1fbfdc1b0315df33fa363e4b960720395dff69c6 | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na. _[Region of the crawler (na/eu).]_ |
| `version` | 4.000.0000001.6 | 4.000.0000001.6 - generic "4.000.0000001.x" build string; does not reveal build date, but this V4 baseline lineage was affected by CVE-2021-33044/33045 (auth bypass, CISA KEV) unless patched; Shodan did NOT attach vulns. _[Shodan-parsed version string.]_ |
| `link` | Ethernet or modem | Ethernet or modem (MSS 1460). _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `ip_str` | 200.59.112.193 | 200.59.112.193 _[IPv4 dotted string.]_ |
| `asn` | AS10617 | AS10617 (SION/Sinectis). _[Autonomous system announcing the IP.]_ |


**Decoding notes.** `opts.raw` is a Dahua DVRIP binary reply (first byte 0xb4) whose payload holds the ASCII firmware "4.000.0000001.6". There is no HTTP, favicon or cert. The SYN-ACK has TTL 45, window 28960, MSS 1460 and WS 5, which fits embedded Linux.

1. **What it is.** An entry-level Dahua 4-channel penta-brid digital video recorder for CCTV. The proprietary SDK port 37777 is open to the internet, usually for the DMSS phone app. Shodan's product and version fields are right. There is no `cpe`, and therefore no vulns.
2. **Owner.** The PTR `cablemodem-…rawson.sinectis.com.ar` is a residential/SOHO cable subscriber of Sinectis/SION. No name. Attribution: **low**. It could be a home or a small shop in Rawson, Chubut.
3. **Business type/size.** A home user or micro-business (4 cameras, consumer cable line).
4. **Posture.** *Bad:* the DVR protocol is exposed; the model, firmware and serial are leaked pre-auth; the generic V4 firmware lineage is in scope of CVE-2021-33044/33045 (auth bypass, KEV) unless patched; Dahua DVRs are a staple of Mirai-type botnets. *Good:* nothing visible.
5. **Sales signals.** Weak for B2B because of who owns it. Detection is easy: `_shodan.module == "dahua-dvr"` or `port == 37777`, `dahua.serial_number` present, `hostnames` matching `cablemodem|dsl|dynamic|pool`. Better used as an **ISP-level** signal (Sinectis customers with exposed DVRs) or as a negative filter.
6. **Fit.** **Noise for direct sales** (consumer/micro). Not a honeypot: it's a real Dahua response with a plausible serial format.

---

## Record 4 — 46.23.90.224:587 — OpenSMTPD mail-submission server "hermes.mbp.kg" on an OpenBSD VM at OpenBSD Amsterdam, owned by whoever runs mbp.kg (Kyrgyzstan)

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | 220 hermes.mbp.kg ESMTP OpenSMTPD⏎250-hermes.mbp.kg Hello 0lozgaih2tpjn.org [224.112.45.20], pleased to meet you⏎250-8BITMIME⏎250-ENHANCEDST… (198 chars) | OpenSMTPD on submission port: "220 hermes.mbp.kg ESMTP OpenSMTPD"; EHLO reply echoes Shodan's random EHLO name 0lozgaih2tpjn.org and a client IP 224.112.45.20 - a multicast address that cannot be a real TCP source => scanner IP appears masked/rewritten in this dataset. Extensions: 8BITMIME, ENHANCEDSTATUSCODES, SIZE 36700160 (35 MiB), DSN, STARTTLS, HELP; no AUTH before STARTTLS (correct - AUTH only offered after TLS). _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 587 | 587 - mail submission (clients send mail here). _[TCP port the service answered on.]_ |
| `hostnames` | ["hermes.mbp.kg"] | hermes.mbp.kg - real hostname ("hermes" = mail server naming). _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:00:53.023123 | 2026-11-27 01:00:53. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | ["mbp.kg"] | mbp.kg - Kyrgyzstan ccTLD domain; the actual owner's domain. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Amsterdam | Amsterdam _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | NL | NL _[GeoIP ISO country.]_ |
| `location.country_name` | Netherlands | Netherlands _[GeoIP country name.]_ |
| `location.latitude` | 52.37403 | Amsterdam _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | 4.88969 | Amsterdam _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | NH | NH _[GeoIP region/state code.]_ |
| `org` | OpenBSD Amsterdam (s8) | OpenBSD Amsterdam (s8) - niche VPS host running OpenBSD vmm VMs; "s8" = host server 8. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | High5! B.V. | High5! B.V. - upstream provider of OpenBSD Amsterdam. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null - but TCP fingerprint is unmistakably OpenBSD. _[Shodan OS guess; null = no OS inference made.]_ |
| `hash` | 662197445 | Banner hash. |
| `tags` | ["starttls"] | starttls. _[Shodan classification tags.]_ |
| `ip` | 773282528 | = 46.23.90.224 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `tcp.fp` | t1_64_16384_6_MNNSNWNNT_df,tos28 | TTL64, win 16384, WS 6, option order M,N,N,S,N,W,N,N,T, non-zero IPID - classic OpenBSD pf/stack signature. |
| `tcp.raw` | 4528004071fd40002f068d2fb0124000904e00000204059c01010402010303060101080a65acf45794e6175a | Decoded: TOS 0x28, len 64, IPID 29181 (random - OpenBSD randomises IP IDs), DF, TTL 47, SYN-ACK win 16384, MSS 1436, NOP NOP SACK NOP WS6 NOP NOP TS => OpenBSD. MSS 1436 hints at a tunnel/overlay (hence link "IPSec or GRE"). |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | smtp | smtp. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 5582d122-05a9-48e9-a390-8a5094af51d7 | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | fdaad882f8a471cb097e14103f21131c697292fd | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na. _[Region of the crawler (na/eu).]_ |
| `ssl.chain_sha256` | ["371a924c99d6e072d06c82c592525f1bdf0110e49b28a6e0a25d9507428902fc", "238b85a0099c65b970477d5724f1a1d475ce5058cffe4efa8733899bdb863c47", "07… (204 chars) | 3 certs: leaf, LE YR2 intermediate, Root YR cross-signed by ISRG Root X1. _[SHA-256 of each cert in the served chain.]_ |
| `ssl.tlsext[0].id` | 51 | 51 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[0].name` | key_share | key_share (TLS1.3). _[TLS extensions the server returned.]_ |
| `ssl.tlsext[1].id` | 43 | 43 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[1].name` | supported_versions | supported_versions (TLS1.3). _[TLS extensions the server returned.]_ |
| `ssl.chain` | ["-----BEGIN CERTIFICATE-----\nMIIE9DCCA9ygAwIBAgISBuIQ2ZIpm… (5750 chars) | Decoded: leaf CN/SAN hermes.mbp.kg, LE YR2, 2026-11-12 -> 2027-02-10 (90 d), RSA2048; intermediates YR2 (ISRG Root YR) and Root YR cross-signed by ISRG Root X1 (Let's Encrypt 2025+ "Gen Y" hierarchy). _[PEM certs served (decoded below).]_ |
| `ssl.versions` | [] | [] - not enumerated for STARTTLS service. _[TLS versions probed; "-X" = NOT supported, "X" = supported; [] = not enumerated.]_ |
| `ssl.acceptable_cas` | [] | [] no client certs. _[CAs the server would accept for client-cert auth; [] = no client-cert request (no mTLS).]_ |
| `ssl.ja3s` | 66e33336e3e99f75410126f42d44cc81 | LibreSSL TLS1.3 ServerHello fingerprint. _[JA3S fingerprint of the ServerHello for Shodan's ClientHello.]_ |
| `ssl.cert.issued` | 20261112023731Z | 2026-11-12 - 15 days before scan (fresh renewal => automated, e.g. acme-client). _[notBefore.]_ |
| `ssl.cert.expires` | 20270210023730Z | 2027-02-10 - 75 days left. _[notAfter.]_ |
| `ssl.cert.fingerprint.sha256` | 371a924c99d6e072d06c82c592525f1bdf0110e49b28a6e0a25d9507428902fc | Leaf fp. _[Cert SHA-256 (pivot: same cert on other IPs = same owner/firmware default).]_ |
| `ssl.cert.fingerprint.sha1` | d7912bd7bf8d151c9d2814ff196119b1b51a38af | SHA-1. _[Cert SHA-1.]_ |
| `ssl.cert.serial` | 5.9959992785557256e+41 | 5.99e+41 - float; real 144-bit serial lost. _[Serial number (large serials shown as float - precision LOST, data-quality issue).]_ |
| `ssl.cert.expired` | false | false. _[Expired at scan time?]_ |
| `ssl.cert.subject.CN` | hermes.mbp.kg | hermes.mbp.kg. _[Cert DN attribute.]_ |
| `ssl.cert.sig_alg` | sha256WithRSAEncryption | sha256WithRSA. _[Signature algorithm.]_ |
| `ssl.cert.version` | 2 | v3. _[X.509 version field (2 = v3).]_ |
| `ssl.cert.extensions[0].critical` | true | true _[X.509 extension.]_ |
| `ssl.cert.extensions[0].data` | \x03\x02\x05\xa0 | 03 02 05 a0 = digitalSignature+keyEncipherment. _[X.509 extension.]_ |
| `ssl.cert.extensions[0].name` | keyUsage | keyUsage. _[X.509 extension.]_ |
| `ssl.cert.extensions[1].data` | 0\n\x06\x08+\x06\x01\x05\x05\x07\x03\x01 | OID 1.3.6.1.5.5.7.3.1 = serverAuth. _[X.509 extension.]_ |
| `ssl.cert.extensions[1].name` | extendedKeyUsage | extendedKeyUsage. _[X.509 extension.]_ |
| `ssl.cert.extensions[2].critical` | true | true _[X.509 extension.]_ |
| `ssl.cert.extensions[2].data` | 0\x00 | empty SEQUENCE = CA:FALSE. _[X.509 extension.]_ |
| `ssl.cert.extensions[2].name` | basicConstraints | basicConstraints. _[X.509 extension.]_ |
| `ssl.cert.extensions[3].data` | \x04\x14\xdb\x0b<\xb7\xf9\x83\xbb\xd5\x86\xec\x84\xfc\xe32?)… (70 chars) | SKI. _[X.509 extension.]_ |
| `ssl.cert.extensions[3].name` | subjectKeyIdentifier | subjectKeyIdentifier. _[X.509 extension.]_ |
| `ssl.cert.extensions[4].data` | 0\x16\x80\x14@\x15-&y\xed2 \x9e\xdf\x9ar\x1d\xd62\x1f\x81\x0… (69 chars) | AKI of YR2. _[X.509 extension.]_ |
| `ssl.cert.extensions[4].name` | authorityKeyIdentifier | authorityKeyIdentifier. _[X.509 extension.]_ |
| `ssl.cert.extensions[5].data` | 0%0#\x06\x08+\x06\x01\x05\x05\x070\x02\x86\x17http://yr2.i.l… (69 chars) | caIssuers http://yr2.i.lencr.org/ (no OCSP URL - LE dropped OCSP in 2025). _[X.509 extension.]_ |
| `ssl.cert.extensions[5].name` | authorityInfoAccess | authorityInfoAccess. _[X.509 extension.]_ |
| `ssl.cert.extensions[6].data` | 0\x0f\x82\rhermes.mbp.kg | DNS:hermes.mbp.kg only. _[X.509 extension.]_ |
| `ssl.cert.extensions[6].name` | subjectAltName | subjectAltName. _[X.509 extension.]_ |
| `ssl.cert.extensions[7].data` | 0\n0\x08\x06\x06g\x81\x0c\x01\x02\x01 | 2.23.140.1.2.1 = Domain Validated. _[X.509 extension.]_ |
| `ssl.cert.extensions[7].name` | certificatePolicies | certificatePolicies. _[X.509 extension.]_ |
| `ssl.cert.extensions[8].data` | 0%0#\xa0!\xa0\x1f\x86\x1dhttp://yr2.c.lencr.org/34.crl | http://yr2.c.lencr.org/34.crl. _[X.509 extension.]_ |
| `ssl.cert.extensions[8].name` | crlDistributionPoints | crlDistributionPoints. _[X.509 extension.]_ |
| `ssl.cert.extensions[9].data` | \x04\x81\xfa\x00\xf8\x00~\x00\x8e\xcaG\x0b\xac\xdej\xf3\xa2\… (770 chars) | Embedded SCTs (Certificate Transparency) - so mbp.kg hostnames are discoverable in CT logs. _[X.509 extension.]_ |
| `ssl.cert.extensions[9].name` | ct_precert_scts | ct_precert_scts. _[X.509 extension.]_ |
| `ssl.cert.issuer.C` | US | US _[Cert DN attribute.]_ |
| `ssl.cert.issuer.CN` | YR2 | YR2 _[Cert DN attribute.]_ |
| `ssl.cert.issuer.O` | Let's Encrypt | Let's Encrypt _[Cert DN attribute.]_ |
| `ssl.cert.pubkey.type` | rsa | rsa _[Public key algorithm (as labelled by Shodan).]_ |
| `ssl.cert.pubkey.bits` | 2048 | 2048 _[Key size.]_ |
| `ssl.cipher.version` | TLSv1.3 | TLSv1.3 _[Protocol negotiated with Shodan.]_ |
| `ssl.cipher.bits` | 256 | 256 _[Symmetric key bits of negotiated suite.]_ |
| `ssl.cipher.name` | TLS_AES_256_GCM_SHA384 | TLS_AES_256_GCM_SHA384 - strongest common suite. _[Negotiated cipher suite.]_ |
| `ssl.trust.revoked` | false | false. _[Revocation status per Shodan; false = not revoked/not checked.]_ |
| `ssl.trust.browser` | null | null. |
| `ssl.handshake_states` | [] | [] - not recorded for STARTTLS. _[OpenSSL state-machine trace of the handshake; [] = not recorded.]_ |
| `ssl.alpn` | [] | [] _[ALPN protocols offered (h2/http1.1); [] = none advertised.]_ |
| `ssl.ocsp` | {} | {} _[Stapled OCSP response; {} = no stapling.]_ |
| `link` | IPSec or GRE | IPSec or GRE (MSS 1436) - overlay network at the VPS host. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `product` | OpenSMTPD | OpenSMTPD (correct; no version - OpenSMTPD does not print one). _[Shodan-parsed product name.]_ |
| `ip_str` | 46.23.90.224 | 46.23.90.224 _[IPv4 dotted string.]_ |
| `asn` | AS60131 | AS60131 (High5!/OpenBSD Amsterdam). _[Autonomous system announcing the IP.]_ |


**Decoding notes.** Chain (`decoded/b08_r4_cert{0,1,2}.pem`): leaf `hermes.mbp.kg` (RSA-2048, LE YR2, 2026-11-12 to 2027-02-10), then YR2, then Root YR (cross-signed by ISRG Root X1). The SYN-ACK has window 16384, options M,N,N,S,N,W6,N,N,T and a random IP ID, which is a textbook OpenBSD fingerprint and matches the `org`. The EHLO line echoes client IP 224.112.45.20, a multicast address, so the scanner's address has been masked.

1. **What it is.** OpenSMTPD (OpenBSD's MTA) on submission port 587 with STARTTLS. It's the outbound/client mail server for the domain mbp.kg. Shodan's product is right. `os` is null even though the TCP fingerprint clearly says OpenBSD.
2. **Owner.** `hostnames`/cert SAN `hermes.mbp.kg`, so the owner is whoever holds **mbp.kg** (a Kyrgyz ccTLD). OpenBSD Amsterdam is only the VM host. Attribution: **medium** to the domain, **low** to the real-world entity (it could be a small org or a personal domain made of initials).
3. **Business type/size.** A self-hosted small org or individual with technical skill. OpenBSD plus OpenSMTPD on a niche VPS host is a deliberate choice by a skilled admin.
4. **Posture.** *Good:* TLS 1.3 with AES-256-GCM, a fresh automated LE certificate, CT-logged, AUTH not offered before STARTTLS, a security-focused OS, a sensible size limit. *Risk:* SMTP is a public brute-force target (normal for 587). No real findings.
5. **Sales signals.** Very weak: a well-run host. Useful only for **attribution**: `hostnames`, `domains` and `ssl.cert.subject.CN` give the owner's domain. It's also a mail-infrastructure fact (the org self-hosts mail, so look at SPF/DMARC later).
6. **Fit.** Low. Small, technically capable, sits outside a typical vendor's market. Not a honeypot.

---

## Record 5 — 177.3.252.148:22 — Debian 12 Linux VPS running patched OpenSSH 9.2p1 (deb12u10) on leased IP space of a tiny hosting reseller (UPHOST)

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10⏎Key type: ecdsa-sha2-nistp256⏎Key: AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBD/rP6hORwUOa… (1145 chars) | SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10 + host key (ECDSA P-256) + full KEXINIT algorithm lists. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 22 | 22 default. _[TCP port the service answered on.]_ |
| `hostnames` | [] | None (PTR attempted). _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:04:10.595869 | 2026-11-27 01:04:10. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | [] | None. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Brasília | Brasilia _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | BR | BR _[GeoIP ISO country.]_ |
| `location.country_name` | Brazil | Brazil _[GeoIP country name.]_ |
| `location.latitude` | -15.77972 | Brasilia _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -47.92972 | Brasilia _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | DF | DF _[GeoIP region/state code.]_ |
| `org` | UPHOST SOLUTIONS LIMITED | UPHOST SOLUTIONS LIMITED - small (UK-style "LIMITED") hosting reseller. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | Kochedykov Egor Aleksandrovich | "Kochedykov Egor Aleksandrovich" - an individual's name as ISP => IP space leased via a one-person LIR; LACNIC 177.x block announced by a RIPE-range ASN (AS219357) => leased/brokered IPs, geolocation unreliable. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | Linux | Linux (from Debian banner). _[Shodan OS guess; null = no OS inference made.]_ |
| `uptime` | 15438 | 15438 min = 10.7 days. _[Host uptime in MINUTES, estimated from TCP timestamps.]_ |
| `hash` | -238581942 | Banner hash. |
| `ip` | 2969828500 | = 177.3.252.148 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `tcp.fp` | t1_64_t45_7_MSTNW_df,id0,tos28 | TTL64 Linux, window 45 x 1448, WS7 - modern Linux kernel (Debian 12, 6.1). |
| `tcp.raw` | 4528003c000040002806c814a012fe88fc580000020405b40402080a372fd19b2058048c01030307 | Decoded: TOS 0x28, IPID 0, DF, TTL 40 (24 hops - far away), win 65160, MSS 1460, SACK, TS, WS 7 => Linux 5.x/6.x. |
| `_shodan.ptr` | true | PTR none. _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | ssh | ssh. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 96baac3e-e511-416b-a16a-a4f9d4385d67 | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 8c108d59c81b65bba32b3225a760bb40705b85da | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na. _[Region of the crawler (na/eu).]_ |
| `link` | Ethernet or modem | Ethernet. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `ssh.hassh` | 425d29fe50d8e4f5e37efb6e24bcf660 | 425d29fe50d8e4f5e37efb6e24bcf660 - HASSH server fingerprint of algorithm lists = stock OpenSSH 9.x defaults (unmodified config). |
| `ssh.fingerprint` | b0:31:dd:7e:2e:72:ce:51:3e:d7:59:c1:ab:b0:e4:64 | MD5 fp of host key - pivot: same host key on other IPs = cloned VM image / same server. |
| `ssh.mac` | hmac-sha2-256 | hmac-sha2-256 - MAC negotiated with Shodan. |
| `ssh.cipher` | aes128-ctr | aes128-ctr - cipher negotiated with Shodan. |
| `ssh.key` | AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBD/rP6hORwUOaHkIrvKnAT4p⏎F1+EaEAkdtCdbuBw/ATSG+l2ogGMhI3AeeEddcGhMwsU7zFBOSGCerV/HVJ0XSo… (142 chars) | Base64 SSH public key blob (ecdsa-sha2-nistp256). |
| `ssh.kex.languages` | [""] | [""] - none (always). |
| `ssh.kex.unused` | 0 | 0 - reserved field. |
| `ssh.kex.kex_algorithms` | ["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", … (354 chars) | Includes sntrup761x25519 (post-quantum hybrid), curve25519, and kex-strict-s-v00@openssh.com => Terrapin (CVE-2023-48795) strict-KEX mitigation present. Legacy DH group14-sha256 still offered (acceptable). |
| `ssh.kex.server_host_key_algorithms` | ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"] | rsa-sha2-512/256, ecdsa, ed25519 - no ssh-rsa (SHA-1) => good. |
| `ssh.kex.compression_algorithms` | ["none", "zlib@openssh.com"] | none, zlib@openssh.com (post-auth only) - default. |
| `ssh.kex.kex_follows` | false | false. |
| `ssh.kex.encryption_algorithms` | ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"] | chacha20-poly1305, aes-ctr, aes-gcm - no CBC/3DES/arcfour => good. |
| `ssh.kex.mac_algorithms` | ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@ope… (244 chars) | Includes hmac-sha1 and umac-64 (weak-ish but OpenSSH default) - minor finding only. |
| `ssh.type` | ecdsa-sha2-nistp256 | ecdsa-sha2-nistp256 host key type. |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `product` | OpenSSH | OpenSSH _[Shodan-parsed product name.]_ |
| `version` | 9.2p1 Debian 2+deb12u10 | 9.2p1 Debian 2+deb12u10 - Debian 12 security-patched build (deb12u3 fixed regreSSHion CVE-2024-6387; u10 is later) => patched host. _[Shodan-parsed version string.]_ |
| `info` | protocol 2.0 | protocol 2.0 _[Free-text extra product info.]_ |
| `cpe` | ["cpe:/a:openbsd:openssh:9.2p1", "cpe:/o:debian:debian_linux", "cpe:/o:linux:linux_kernel"] | openssh 9.2p1 + debian + linux kernel. _[CPE 2.2 identifiers Shodan derived (drives vuln matching).]_ |
| `cpe23` | ["cpe:2.3:a:openbsd:openssh:9.2p1", "cpe:2.3:o:debian:debian_linux", "cpe:2.3:o:linux:linux_kernel"] | Same in 2.3. _[CPE 2.3 identifiers (same as cpe, newer format).]_ |
| `ip_str` | 177.3.252.148 | 177.3.252.148 _[IPv4 dotted string.]_ |
| `asn` | AS219357 | AS219357 (UPHOST). _[Autonomous system announcing the IP.]_ |


**Decoding notes.** The host key is ECDSA P-256. The SYN-ACK has TTL 40 (24 hops), window 65160 and WS 7, which fits Linux 6.x. HASSH 425d29fe… is stock OpenSSH 9.x.

1. **What it is.** A generic Debian 12 server with SSH open. Shodan's product, version and cpe are correct.
2. **Owner.** UPHOST SOLUTIONS LIMITED (a reseller), and `isp` is a private person's name, so this is a one-person LIR leasing IPs. A LACNIC Brazilian block announced by a RIPE-range ASN means the geolocation (Brasília) is probably wrong. No hostname or cert. Attribution: **none/low**.
3. **Business type/size.** An unknown VPS tenant. Hosts like this are often used for VPN exits, bots or proxies.
4. **Posture.** *Good:* a current Debian security build (after the regreSSHion fix), strict-KEX (Terrapin mitigated), a post-quantum hybrid KEX, no CBC or ssh-rsa/SHA-1 host-key signatures. *Minor:* hmac-sha1 and umac-64 are still offered (defaults). Password authentication can't be determined from the banner.
5. **Sales signals.** None. The rule-level takeaway is that a patched `version` plus `kex-strict-s-v00` in `ssh.kex.kex_algorithms` gives a **positive hygiene** score. `isp` that looks like a person's name, or an `asn` registry that doesn't match the IP block, flags low-value leased space.
6. **Fit.** Noise (anonymous VPS). Not a honeypot as far as I can see (a honeypot would more often fake an older OpenSSH).

---

## Record 6 — 1.0.0.1:80 — Cloudflare's public DNS resolver anycast address (one.one.one.one), HTTP 301 to HTTPS

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP/1.1 301 Moved Permanently⏎Server: cloudflare⏎Date: Fri, 27 Nov 2026 01:06:07 GMT⏎Content-Type: text/html⏎Content-Length: 167⏎Connection… (210 chars) | Cloudflare 301 -> https://1.0.0.1/; CF-RAY a60d3a7b8e71aaa0-YYZ = served by Cloudflare Toronto POP (nearest to Shodan crawler), proving anycast. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 80 | 80. _[TCP port the service answered on.]_ |
| `hostnames` | ["one.one.one.one"] | one.one.one.one - Cloudflare public DNS resolver name. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:06:07.491569 | 2026-11-27 01:06:07. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | ["one.one"] | one.one. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Brisbane | Brisbane - APNIC HQ (registrant), NOT where it answered from (YYZ). _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | AU | AU _[GeoIP ISO country.]_ |
| `location.country_name` | Australia | Australia _[GeoIP country name.]_ |
| `location.latitude` | -27.48159 | Brisbane _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | 153.0175 | Brisbane _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | QLD | QLD _[GeoIP region/state code.]_ |
| `org` | APNIC Research and Development | APNIC Research and Development - owner of 1.0.0.0/24 (APNIC-Cloudflare research agreement). _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | Cloudflare, Inc. | Cloudflare, Inc. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null. _[Shodan OS guess; null = no OS inference made.]_ |
| `http.status` | 301 | 301. _[HTTP status code of the final response.]_ |
| `http.robots_hash` | null | null. _[Hash of robots.txt; null = no robots.txt fetched.]_ |
| `http.redirects` | [] | [] (Shodan did not follow to https). _[Redirect chain followed before the final response; [] = none.]_ |
| `http.title_hash` | 1522695184 | Generic "301 Moved Permanently". _[Hash of <title> - cluster identical login pages across the internet.]_ |
| `http.robots` | null | null. _[robots.txt content; null = none.]_ |
| `http.dom_hash` | 1239617585 | Cloudflare error-page DOM. |
| `http.components_hash` | -2130033940 | Hash of {Cloudflare}. _[Hash of the detected tech-component set; 0 = none detected.]_ |
| `http.headers_hash` | 1774840268 | Cloudflare header set. _[Hash of header names/order - fingerprints the server software build.]_ |
| `http.host` | 1.0.0.1 | 1.0.0.1. _[Host header Shodan sent (bare IP here = scanned by IP, no vhost).]_ |
| `http.html_hash` | -1903558660 | Cloudflare 301 page - shared by millions of hosts. |
| `http.securitytxt` | null | null (not fetched on redirect). _[/.well-known/security.txt content; null = none (no vuln-disclosure contact published).]_ |
| `http.title` | 301 Moved Permanently | Generic. _[HTML <title>; null = no title.]_ |
| `http.sitemap_hash` | null | null. _[Hash of sitemap; null = none.]_ |
| `http.waf` | Cloudflare (Cloudflare Inc.) | Cloudflare. _[WAF/CDN detected in front of the host.]_ |
| `http.server` | cloudflare | cloudflare. _[Server header value; null = header absent.]_ |
| `http.headers.content-length` | 167 | 167. _[Response header.]_ |
| `http.headers.server` | cloudflare | cloudflare. _[Response header.]_ |
| `http.headers.connection` | keep-alive | keep-alive. _[Response header.]_ |
| `http.headers.location` | https://1.0.0.1/ | https://1.0.0.1/. _[Response header.]_ |
| `http.headers.date` | Fri, 27 Nov 2026 01:06:07 GMT | Matches scan time. _[Response header.]_ |
| `http.headers.cf-ray` | a60d3a7b8e71aaa0-YYZ | Ray ID + POP code YYZ (Toronto). _[Response header.]_ |
| `http.headers.content-type` | text/html | text/html. _[Response header.]_ |
| `http.html` | <html>⏎<head><title>301 Moved Permanently</title></head>⏎<bo… (160 chars) | Standard Cloudflare 301 body. _[Response body.]_ |
| `http.location` | / | / _[Path of the final page fetched.]_ |
| `http.components.Cloudflare.categories` | ["CDN"] | ["CDN"]. |
| `http.securitytxt_hash` | null | null. _[Hash of security.txt; null = none.]_ |
| `http.sitemap` | null | null. _[sitemap.xml content; null = none.]_ |
| `http.server_hash` | 958142897 | Hash of "cloudflare". _[Hash of Server header; null = absent.]_ |
| `ip` | 16777217 | = 1.0.0.1 (16777217). _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `cpe23` | ["cpe:2.3:a:cloudflare:cloudflare"] | cloudflare:cloudflare. _[CPE 2.3 identifiers (same as cpe, newer format).]_ |
| `cpe` | ["cpe:/a:cloudflare:cloudflare"] | Same. _[CPE 2.2 identifiers Shodan derived (drives vuln matching).]_ |
| `tcp.fp` | t1_64_65535_13_MSTNW_df,id0 | TTL64, win 65535, WS 13 - Cloudflare-tuned Linux edge. |
| `tcp.raw` | 4500003c000040003a0623f2a012ffffd45a0000020405b40402080aa66c90d9fb6689670103030d | Decoded: IPID 0, DF, TTL 58 (6 hops - very close: anycast), win 65535, MSS 1460, SACK, TS, WS 13 (very large scaling = high-BDP tuned edge). |
| `_shodan.ptr` | true | PTR resolved. _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | http | http. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 82a3aa43-665f-46fc-82e9-06d00302e2ff | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | aae39d1b094d4d9c7d50b03c9430f8947d98e661 | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na. _[Region of the crawler (na/eu).]_ |
| `cpe23_hash` | 1167526951 | Hash of cpe list. _[Hash of the cpe23 list (for grouping identical stacks).]_ |
| `link` | Ethernet or modem | Ethernet. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `hash` | -1190577009 | Banner hash. |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `product` | CloudFlare | CloudFlare. _[Shodan-parsed product name.]_ |
| `ip_str` | 1.0.0.1 | 1.0.0.1 _[IPv4 dotted string.]_ |
| `asn` | AS13335 | AS13335 Cloudflare. _[Autonomous system announcing the IP.]_ |


**Decoding notes.** No favicon or cert, because this is port 80. CF-RAY POP `YYZ` (Toronto) against the geolocation Brisbane shows the geolocation is just the registrant's address. The SYN-ACK has TTL 58 and WS 13, which is a tuned edge stack.

1. **What it is.** Cloudflare's 1.1.1.1 resolver service (secondary IP 1.0.0.1), whose web front end redirects to HTTPS. Shodan's fields are correct.
2. **Owner.** Cloudflare, operating it on APNIC-owned address space. Attribution: **high**, but it's infrastructure, not a prospect.
3. **Business type/size.** Global infrastructure provider.
4. **Posture.** Irrelevant; it's well run.
5. **Sales signals.** None. Rules should **exclude** it: `asn == AS13335`, `http.waf` set, `hostnames` contains `one.one.one.one`, or `isp ~ Cloudflare`.
6. **Fit.** Noise (CDN/DNS infrastructure).

---

## Record 7 — 47.110.0.1:443 — Alibaba Cloud edge (SLB / anti-DDoS SYN-proxy) answering with an empty Tengine 404; no tenant behind it

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP/1.1 404 Not Found⏎Server: Tengine⏎Date: Fri, 27 Nov 2026 01:06:01 GMT⏎Content-Length: 0⏎Connection: close⏎⏎ | Bare 404, Server: Tengine (Alibaba's nginx fork), empty body. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 443 | 443 - but no ssl object present although module=https => TLS details missing (Shodan either got plain HTTP on 443 or dropped TLS data). _[TCP port the service answered on.]_ |
| `hostnames` | [] | None. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:06:01.362752 | 2026-11-27 01:06:01. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | [] | None. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Hangzhou | Hangzhou (Alibaba HQ) _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | CN | CN _[GeoIP ISO country.]_ |
| `location.country_name` | China | China _[GeoIP country name.]_ |
| `location.latitude` | 30.29365 | Hangzhou _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | 120.16142 | Hangzhou _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | ZJ | ZJ Zhejiang _[GeoIP region/state code.]_ |
| `org` | Aliyun Computing Co., LTD | Aliyun Computing (Alibaba Cloud). _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | Hangzhou Alibaba Advertising Co.,Ltd. | Hangzhou Alibaba Advertising - Alibaba netblock holder. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null. _[Shodan OS guess; null = no OS inference made.]_ |
| `http.status` | 404 | 404 - no default site. _[HTTP status code of the final response.]_ |
| `http.robots_hash` | null | null. _[Hash of robots.txt; null = no robots.txt fetched.]_ |
| `http.redirects` | [] | [] _[Redirect chain followed before the final response; [] = none.]_ |
| `http.title_hash` | null | null - no title. _[Hash of <title> - cluster identical login pages across the internet.]_ |
| `http.robots` | null | null. _[robots.txt content; null = none.]_ |
| `http.dom_hash` | 0 | 0 = empty. |
| `http.components_hash` | 1673621694 | = Tengine. _[Hash of the detected tech-component set; 0 = none detected.]_ |
| `http.headers_hash` | 1384108051 | Tengine header set. _[Hash of header names/order - fingerprints the server software build.]_ |
| `http.host` | 47.110.0.1 | 47.110.0.1. _[Host header Shodan sent (bare IP here = scanned by IP, no vhost).]_ |
| `http.html_hash` | 0 | 0 empty body. |
| `http.securitytxt` | null | null. _[/.well-known/security.txt content; null = none (no vuln-disclosure contact published).]_ |
| `http.title` | null | null. _[HTML <title>; null = no title.]_ |
| `http.sitemap_hash` | null | null. _[Hash of sitemap; null = none.]_ |
| `http.server` | Tengine | Tengine (no version). _[Server header value; null = header absent.]_ |
| `http.headers.date` | Fri, 27 Nov 2026 01:06:01 GMT | Matches scan. _[Response header.]_ |
| `http.headers.content-length` | 0 | 0. _[Response header.]_ |
| `http.headers.connection` | close | close. _[Response header.]_ |
| `http.headers.server` | Tengine | Tengine. _[Response header.]_ |
| `http.html` |  | Empty. _[Response body.]_ |
| `http.location` | / | / _[Path of the final page fetched.]_ |
| `http.components.Tengine.categories` | ["Web servers"] | ["Web servers"]. |
| `http.securitytxt_hash` | null | null. _[Hash of security.txt; null = none.]_ |
| `http.sitemap` | null | null. _[sitemap.xml content; null = none.]_ |
| `http.server_hash` | 1673621694 | Hash of "Tengine". _[Hash of Server header; null = absent.]_ |
| `ip` | 795738113 | = 47.110.0.1 - the .1 of a /16-ish Alibaba block: typically a gateway / SLB VIP, not a customer server. _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `tcp.fp` | t1_128_11520_-_MSNNNNNNNNNNNNNN_- | "t1_128" = Shodan read initial TTL 128 (Windows-like) - misleading; win 11520, no WS, 14 NOPs padding, DF off. |
| `tcp.raw` | 4500003c440200005106782da0122d002a330000020405a404020101010101010101010101010101 | Decoded: IPID 17410 (non-zero), DF NOT set, TTL 81, SYN-ACK win 11520, MSS 1444, SACK_OK followed by 14 NOP padding, no timestamps/no window scaling => synthetic SYN-ACK from a SYN-proxy / anti-DDoS / load-balancer middlebox (Alibaba Cloud SLB/Anti-DDoS), not a real host stack. |
| `_shodan.ptr` | true | PTR none. _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | https | https. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 15f1add1-fd3b-4838-a0c8-c44937224eeb | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 6d5195c331613d103027c23dc52e6d32fd2a74af | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na. _[Region of the crawler (na/eu).]_ |
| `hash` | -1167570984 | Banner hash. |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `product` | Tengine | Tengine. _[Shodan-parsed product name.]_ |
| `ip_str` | 47.110.0.1 | 47.110.0.1 _[IPv4 dotted string.]_ |
| `asn` | AS37963 | AS37963 Alibaba. _[Autonomous system announcing the IP.]_ |


**Decoding notes.** The SYN-ACK is synthetic: DF off, a non-zero IP ID, no timestamps or window scaling, SACK_OK followed by 14 NOP padding bytes, window 11520, TTL 81. That pattern comes from a SYN-cookie proxy or load balancer, not an end host. Shodan's `tcp.fp` "t1_128" implies a Windows-like TTL, which is misleading. The record has `_shodan.module` = https but **no `ssl` object**.

1. **What it is.** An Alibaba Cloud ingress (Tengine is Alibaba's nginx fork) with no virtual host configured for bare-IP requests. The `.1` address suggests a gateway or SLB VIP.
2. **Owner.** Alibaba Cloud. Attribution of any tenant: **none**.
3. **Business type/size.** Cloud provider infrastructure.
4. **Posture.** Nothing to assess.
5. **Sales signals.** None. Exclude with: `http.status == 404` AND `http.html_hash == 0` AND `org ~ Aliyun` AND no hostnames.
6. **Fit.** Noise (cloud infrastructure).

---

## Record 8 — 50.116.20.198:443 — ASP.NET Core (Kestrel) JWT-protected DEV API "api-cuanticus-dev.koud.cloud" on a Linode VM (Dallas)

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP/1.1 401 Unauthorized⏎Date: Fri, 27 Nov 2026 00:59:42 GMT⏎Server: Kestrel⏎Content-Length: 0⏎WWW-Authenticate: Bearer⏎⏎ | 401 with WWW-Authenticate: Bearer from Kestrel (ASP.NET Core) - a JWT/OAuth-protected API; empty body. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 443 | 443 - Kestrel exposed directly (no reverse proxy header like nginx/IIS). _[TCP port the service answered on.]_ |
| `hostnames` | ["api-cuanticus-dev.koud.cloud", "50-116-20-198.ip.linodeusercontent.com"] | api-cuanticus-dev.koud.cloud (from forward/cert) + Linode default PTR. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T00:59:43.774256 | 2026-11-27 00:59:43. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | ["koud.cloud", "linodeusercontent.com"] | koud.cloud (owner) + linodeusercontent.com (cloud default). _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Richardson | Richardson (Dallas DC) _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | US | US _[GeoIP ISO country.]_ |
| `location.country_name` | United States | United States _[GeoIP country name.]_ |
| `location.latitude` | 32.94818 | Richardson _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -96.72972 | Richardson _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | TX | TX _[GeoIP region/state code.]_ |
| `org` | Linode | Linode (cloud). _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | Akamai Connected Cloud | Akamai Connected Cloud (Linode's owner). _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null. _[Shodan OS guess; null = no OS inference made.]_ |
| `uptime` | 31437 | 31437 min = 21.8 days. _[Host uptime in MINUTES, estimated from TCP timestamps.]_ |
| `http.status` | 401 | 401. _[HTTP status code of the final response.]_ |
| `http.robots_hash` | null | null. _[Hash of robots.txt; null = no robots.txt fetched.]_ |
| `http.redirects` | [] | [] _[Redirect chain followed before the final response; [] = none.]_ |
| `http.title_hash` | null | null. _[Hash of <title> - cluster identical login pages across the internet.]_ |
| `http.robots` | null | null. _[robots.txt content; null = none.]_ |
| `http.dom_hash` | 0 | 0 empty. |
| `http.components_hash` | -1023889162 | {Kestrel, ASP.NET}. _[Hash of the detected tech-component set; 0 = none detected.]_ |
| `http.headers_hash` | -1832196196 | Kestrel header set. _[Hash of header names/order - fingerprints the server software build.]_ |
| `http.host` | 50.116.20.198 | Scanned by IP - yet Kestrel served the koud.cloud cert (single-cert default binding). _[Host header Shodan sent (bare IP here = scanned by IP, no vhost).]_ |
| `http.html_hash` | 0 | 0 empty. |
| `http.securitytxt` | null | null. _[/.well-known/security.txt content; null = none (no vuln-disclosure contact published).]_ |
| `http.title` | null | null. _[HTML <title>; null = no title.]_ |
| `http.sitemap_hash` | null | null. _[Hash of sitemap; null = none.]_ |
| `http.server` | Kestrel | Kestrel (Server header not suppressed - minor info leak). _[Server header value; null = header absent.]_ |
| `http.headers.date` | Fri, 27 Nov 2026 00:59:42 GMT | Matches scan (NTP OK). _[Response header.]_ |
| `http.headers.content-length` | 0 | 0. _[Response header.]_ |
| `http.headers.www-authenticate` | Bearer | Bearer - token auth required (good). _[Response header.]_ |
| `http.headers.server` | Kestrel | Kestrel. _[Response header.]_ |
| `http.html` |  | Empty. _[Response body.]_ |
| `http.location` | / | / _[Path of the final page fetched.]_ |
| `http.components.Kestrel.categories` | ["Web servers"] | ["Web servers"]. |
| `http.components.Microsoft ASP.NET.categories` | ["Web frameworks"] | ["Web frameworks"]. |
| `http.securitytxt_hash` | null | null. _[Hash of security.txt; null = none.]_ |
| `http.sitemap` | null | null. _[sitemap.xml content; null = none.]_ |
| `http.server_hash` | -1734924932 | Hash of "Kestrel". _[Hash of Server header; null = absent.]_ |
| `tags` | ["cloud"] | cloud. _[Shodan classification tags.]_ |
| `ip` | 846468294 | = 50.116.20.198 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `cpe23` | ["cpe:2.3:a:microsoft:asp.net"] | microsoft:asp.net (no version => no vulns). _[CPE 2.3 identifiers (same as cpe, newer format).]_ |
| `cpe` | ["cpe:/a:microsoft:asp.net"] | Same. _[CPE 2.2 identifiers Shodan derived (drives vuln matching).]_ |
| `tcp.fp` | t1_64_t22_7_MSTNW_df,id0 | TTL64 Linux, win 22 x 1448, WS7. |
| `tcp.raw` | 4500003c000040003006735ea0127c70544a0000020405b40402080a7060fadac7ce3c6f01030307 | Decoded: IPID 0, DF, TTL 48, win 31856, MSS 1460, SACK, TS, WS7 => Linux VM (Docker host likely). |
| `tcp.mptcp.supported` | false | false. _[Whether the host advertised Multipath TCP; false = no.]_ |
| `_shodan.ptr` | true | PTR resolved (Linode default). _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | https | https. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 1bf27538-6371-47c8-89f8-58a1194d8498 | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 3ef1c9c3e19275ff8681372c71e65f4535fc5760 | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | eu | eu. _[Region of the crawler (na/eu).]_ |
| `cpe23_hash` | -435933792 | Hash. _[Hash of the cpe23 list (for grouping identical stacks).]_ |
| `ssl.chain_sha256` | ["abc7728e3b22b517eb220411a2f2d4d532aca1ce871dd7a8c3a639c7720e0ab7", "97658de8c68dfa98ace1e5028a63d54a1aae911b3e21471076c6850cd08cbab4", "0f… (272 chars) | 4 certs: leaf, LE YE2, Root YE, ISRG Root X2 (cross-signed by X1). _[SHA-256 of each cert in the served chain.]_ |
| `ssl.jarm` | 27d40d40d00040d00042d43d000000b5ce48eb9aaa95d750e8df42b900e12b | 27d40d40d0... - typical .NET/OpenSSL-on-Linux Kestrel JARM. _[JARM active TLS-server fingerprint (TLS stack config); clusters same software/appliance.]_ |
| `ssl.tlsext[0].id` | 43 | 43 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[0].name` | supported_versions | supported_versions _[TLS extensions the server returned.]_ |
| `ssl.tlsext[1].id` | 51 | 51 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[1].name` | key_share | key_share _[TLS extensions the server returned.]_ |
| `ssl.chain` | ["-----BEGIN CERTIFICATE-----\nMIIDpjCCAy2gAwIBAgISBnXd4UXtY… (4946 chars) | Decoded: leaf CN/SAN api-cuanticus-dev.koud.cloud, LE YE2, 2026-10-17 -> 2027-01-15, ECDSA P-256 key, sig ecdsa-with-SHA384; chain YE2 <- Root YE <- ISRG Root X2 <- ISRG Root X1. _[PEM certs served (decoded below).]_ |
| `ssl.versions` | ["-SSLv2", "-SSLv3", "-TLSv1", "-TLSv1.1", "TLSv1.2", "TLSv1.3"] | TLS1.2 + TLS1.3 only - modern (good). _[TLS versions probed; "-X" = NOT supported, "X" = supported; [] = not enumerated.]_ |
| `ssl.kex_groups` | [] | [] not enumerated. _[Key-exchange groups enumerated; [] = not enumerated.]_ |
| `ssl.dhparams` | null | null. _[DH parameters if a DHE suite was used; null = no DHE negotiated.]_ |
| `ssl.acceptable_cas` | [] | [] no mTLS. _[CAs the server would accept for client-cert auth; [] = no client-cert request (no mTLS).]_ |
| `ssl.ja3s` | 6c2811f7ba8e88604ea41a2bf9fa5ad7 | ServerHello fp. _[JA3S fingerprint of the ServerHello for Shodan's ClientHello.]_ |
| `ssl.cert.issued` | 20261017030819Z | 2026-10-17 (41 days before scan). _[notBefore.]_ |
| `ssl.cert.expires` | 20270115030818Z | 2027-01-15 (49 days left) - automated renewal expected. _[notAfter.]_ |
| `ssl.cert.fingerprint.sha256` | abc7728e3b22b517eb220411a2f2d4d532aca1ce871dd7a8c3a639c7720e0ab7 | Leaf fp. _[Cert SHA-256 (pivot: same cert on other IPs = same owner/firmware default).]_ |
| `ssl.cert.fingerprint.sha1` | 3c82bccbb7a8f5f3f2a55de0b39f4b19fd6c1cae | SHA-1. _[Cert SHA-1.]_ |
| `ssl.cert.serial` | 5.627816815924669e+41 | 5.63e+41 float - precision lost. _[Serial number (large serials shown as float - precision LOST, data-quality issue).]_ |
| `ssl.cert.expired` | false | false. _[Expired at scan time?]_ |
| `ssl.cert.subject.CN` | api-cuanticus-dev.koud.cloud | api-cuanticus-dev.koud.cloud - "dev" API for product/client "Cuanticus" under koud.cloud. _[Cert DN attribute.]_ |
| `ssl.cert.sig_alg` | ecdsa-with-SHA384 | ecdsa-with-SHA384. _[Signature algorithm.]_ |
| `ssl.cert.version` | 2 | v3. _[X.509 version field (2 = v3).]_ |
| `ssl.cert.extensions[0].critical` | true | true _[X.509 extension.]_ |
| `ssl.cert.extensions[0].data` | \x03\x02\x07\x80 | 03 02 07 80 = digitalSignature (ECDSA leaf). _[X.509 extension.]_ |
| `ssl.cert.extensions[0].name` | keyUsage | keyUsage. _[X.509 extension.]_ |
| `ssl.cert.extensions[1].data` | 0\n\x06\x08+\x06\x01\x05\x05\x07\x03\x01 | serverAuth. _[X.509 extension.]_ |
| `ssl.cert.extensions[1].name` | extendedKeyUsage | extendedKeyUsage. _[X.509 extension.]_ |
| `ssl.cert.extensions[2].critical` | true | true _[X.509 extension.]_ |
| `ssl.cert.extensions[2].data` | 0\x00 | CA:FALSE. _[X.509 extension.]_ |
| `ssl.cert.extensions[2].name` | basicConstraints | basicConstraints. _[X.509 extension.]_ |
| `ssl.cert.extensions[3].data` | \x04\x14~\x96\t\x93\xfb\x7f$=\xe0\xd7\xac\xbd\xf7\x17J\xcc[\… (68 chars) | SKI. _[X.509 extension.]_ |
| `ssl.cert.extensions[3].name` | subjectKeyIdentifier | subjectKeyIdentifier. _[X.509 extension.]_ |
| `ssl.cert.extensions[4].data` | 0\x16\x80\x14\xb9Y\xf2\x8e\xcf"\xf0\x86\xd37H\xffv\x14\x18\x… (75 chars) | AKI (YE2). _[X.509 extension.]_ |
| `ssl.cert.extensions[4].name` | authorityKeyIdentifier | authorityKeyIdentifier. _[X.509 extension.]_ |
| `ssl.cert.extensions[5].data` | 0%0#\x06\x08+\x06\x01\x05\x05\x070\x02\x86\x17http://ye2.i.l… (69 chars) | http://ye2.i.lencr.org/. _[X.509 extension.]_ |
| `ssl.cert.extensions[5].name` | authorityInfoAccess | authorityInfoAccess. _[X.509 extension.]_ |
| `ssl.cert.extensions[6].data` | 0\x1e\x82\x1capi-cuanticus-dev.koud.cloud | DNS:api-cuanticus-dev.koud.cloud. _[X.509 extension.]_ |
| `ssl.cert.extensions[6].name` | subjectAltName | subjectAltName. _[X.509 extension.]_ |
| `ssl.cert.extensions[7].data` | 0\n0\x08\x06\x06g\x81\x0c\x01\x02\x01 | DV policy. _[X.509 extension.]_ |
| `ssl.cert.extensions[7].name` | certificatePolicies | certificatePolicies. _[X.509 extension.]_ |
| `ssl.cert.extensions[8].data` | 0%0#\xa0!\xa0\x1f\x86\x1dhttp://ye2.c.lencr.org/67.crl | http://ye2.c.lencr.org/67.crl. _[X.509 extension.]_ |
| `ssl.cert.extensions[8].name` | crlDistributionPoints | crlDistributionPoints. _[X.509 extension.]_ |
| `ssl.cert.extensions[9].data` | \x04\x81\xfb\x00\xf9\x00w\x00\x1c\x9fh,\xe9\xfa\xf0EiP\xf8\x… (759 chars) | SCTs - hostname is public in CT logs (crt.sh would list sibling koud.cloud subdomains). _[X.509 extension.]_ |
| `ssl.cert.extensions[9].name` | ct_precert_scts | ct_precert_scts. _[X.509 extension.]_ |
| `ssl.cert.issuer.C` | US | US _[Cert DN attribute.]_ |
| `ssl.cert.issuer.CN` | YE2 | YE2 _[Cert DN attribute.]_ |
| `ssl.cert.issuer.O` | Let's Encrypt | Let's Encrypt _[Cert DN attribute.]_ |
| `ssl.cert.pubkey.type` | dsa | "dsa" - WRONG: openssl shows an EC P-256 key (ECDSA). Shodan mislabels EC keys. _[Public key algorithm (as labelled by Shodan).]_ |
| `ssl.cert.pubkey.bits` | 256 | 256 (EC P-256). _[Key size.]_ |
| `ssl.cipher.version` | TLSv1.3 | TLSv1.3 _[Protocol negotiated with Shodan.]_ |
| `ssl.cipher.bits` | 256 | 256 _[Symmetric key bits of negotiated suite.]_ |
| `ssl.cipher.name` | TLS_AES_256_GCM_SHA384 | TLS_AES_256_GCM_SHA384. _[Negotiated cipher suite.]_ |
| `ssl.trust.revoked` | false | false. _[Revocation status per Shodan; false = not revoked/not checked.]_ |
| `ssl.trust.browser` | null | null. |
| `ssl.handshake_states` | ["before SSL initialization", "SSLv3/TLS write client hello", "SSLv3/TLS read server hello", "TLSv1.3 read encrypted extensions", "SSLv3/TLS… (342 chars) | TLS1.3 handshake, success. _[OpenSSL state-machine trace of the handshake; [] = not recorded.]_ |
| `ssl.alpn` | [] | [] - no h2 advertised. _[ALPN protocols offered (h2/http1.1); [] = none advertised.]_ |
| `ssl.ocsp` | {} | {}. _[Stapled OCSP response; {} = no stapling.]_ |
| `cloud.region` | us-tx | us-tx (Linode Dallas). |
| `cloud.service` | null | null - plain VM (Linode compute), not a managed service. |
| `cloud.provider` | Linode | Linode. |
| `link` | Ethernet or modem | Ethernet. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `hash` | 1367016076 | Banner hash. |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `product` | Kestrel | Kestrel. _[Shodan-parsed product name.]_ |
| `ip_str` | 50.116.20.198 | 50.116.20.198 _[IPv4 dotted string.]_ |
| `asn` | AS63949 | AS63949 Linode/Akamai. _[Autonomous system announcing the IP.]_ |


**Decoding notes.** Chain (`decoded/b08_r8_cert{0..3}.pem`): leaf ECDSA P-256 (LE YE2, 2026-10-17 to 2027-01-15), then YE2, then Root YE, then ISRG Root X2, cross-signed by X1. **Shodan's `ssl.cert.pubkey.type` = "dsa" is wrong; the key is EC P-256.** The SYN-ACK shows a Linux VM.

1. **What it is.** The development environment of a backend REST API, built with ASP.NET Core and served directly by Kestrel (no reverse proxy). Bearer (JWT/OAuth) auth is required on `/`. Shodan's product (Kestrel) and cpe (asp.net, no version) are right but shallow.
2. **Owner.** **koud.cloud**, probably a small software or cloud consultancy. The name "koud" is Dutch for "cold" (a play on "cloud"), and "Cuanticus" (Spanish-flavoured, "cuántico") reads like a client or product name, which hints at a Latin-American or Spanish-speaking dev shop. Attribution: **medium-high** to the domain koud.cloud, **low** to the legal entity without a WHOIS/website lookup.
3. **Business type/size.** A small dev agency or startup (Linode, a single VM, a dev API on the public internet).
4. **Posture.** *Good:* only TLS 1.2/1.3, a modern ECDSA cert with automated renewal, auth enforced (401 Bearer). *Risk:* a non-production environment is public (dev environments often have weaker auth, debug endpoints or Swagger — check `/swagger` in the future, not here); the Server header discloses Kestrel; Kestrel faces the internet directly with no WAF; the CT log exposes the naming scheme `api-<client>-dev`, so the other client environments are discoverable.
5. **Sales signals.** **Moderate.** A tech SMB with sprawling environments is a fit for AppSec, attack-surface management or cloud posture services. Rules:
   - `hostnames`/`ssl.cert.subject.CN` match `(dev|test|staging|uat|qa)` → exposed non-prod;
   - `http.server == "Kestrel"` with no `http.waf` → app server on the edge;
   - `cloud.provider` set → cloud tenant;
   - then pivot on the domain from `domains` (minus cloud-default domains like `linodeusercontent.com`).
6. **Fit.** **Plausible B2B (SMB tech).** Not a honeypot.

---

## Record 9 — 5.252.167.204:3389 — Freshly provisioned Windows Server 2019 (build 17763) Hyonix VPS "HY-08258" with RDP open, NLA not enforced, Administrator logon screen exposed

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | Remote Desktop Protocol⏎\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x02\x1f\x08\x00\x02\x00\x00\x00⏎Remote Desktop Protocol NTLM Info:⏎  OS: W… (392 chars) | "Remote Desktop Protocol" + X.224 hex + NTLM info (OS, build, names) + OCR text of screenshot ("; Administrator / SES"). _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts.raw` | 030000130ed00000123400021f080002000000 | 03 00 00 13 0e d0 ... 02 1f 08 00 02 00 00 00 = TPKT/X.224 Connection Confirm with RDP_NEG_RSP: flags 0x1f (extended client data, GFX, restricted-admin + redirected-auth supported), selectedProtocol=0x2 = HYBRID (CredSSP) for Shodan's request. _[Hex of the raw binary protocol response (non-text protocols).]_ |
| `port` | 3389 | 3389 default RDP. _[TCP port the service answered on.]_ |
| `hostnames` | [] | None. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:02:55.310239 | 2026-11-27 01:02:55. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | [] | None. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | London | London _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | GB | GB _[GeoIP ISO country.]_ |
| `location.country_name` | United Kingdom | United Kingdom _[GeoIP country name.]_ |
| `location.latitude` | 51.50853 | London _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -0.12574 | London _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | ENG | ENG _[GeoIP region/state code.]_ |
| `org` | Hyonix | Hyonix - budget VPS/dedicated host (popular for cheap Windows "RDP VPS"). _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | Hyonix | Hyonix. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | Windows (build 10.0.17763) | Windows (build 10.0.17763) = Server 2019/1809. _[Shodan OS guess; null = no OS inference made.]_ |
| `product` | Remote Desktop Protocol | Remote Desktop Protocol. _[Shodan-parsed product name.]_ |
| `hash` | 1015365614 | Banner hash. |
| `screenshot.mime` | image/jpeg | image/jpeg. |
| `screenshot.data` | /9j/4AAQSkZJRgABAQIAJwAnAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJ… (84287 chars) | 84 KB b64 -> 62 KB 1024x800 JPEG (decoded/b08_r9_screenshot.jpg). VIEWED: Windows 10/2019 logon screen with the default Windows Spotlight sea-cave/beach wallpaper, user tile "Administrator", password box. Shodan could render this only because the server allows non-NLA (TLS-only) RDP sessions. |
| `screenshot.hash` | -1707820265 | Hash of the image - clusters identical default logon screens (many fresh VPSes share it). |
| `screenshot.text` | ; Administrator⏎SES | OCR: "; Administrator / SES" - last/only logon user name = built-in Administrator. |
| `screenshot.labels` | ["windows", "desktop", "login"] | ["windows","desktop","login"] - image classifier labels. |
| `tags` | ["self-signed"] | self-signed (RDP default cert). _[Shodan classification tags.]_ |
| `ip` | 100444108 | = 5.252.167.204 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `ntlm.os` | ["Windows 10 (version 1809)", "Windows Server 2019 (version 1809)"] | Win10 1809 / Server 2019 1809 (ambiguous by build; Hyonix => Server 2019). |
| `ntlm.os_build` | 10.0.17763 | 10.0.17763 (no UBR revision => patch level unknown). |
| `ntlm.target_realm` | HY-08258 | HY-08258 - workgroup (not AD-joined). |
| `ntlm.netbios_domain_name` | HY-08258 | HY-08258 = computer name => standalone, no domain. |
| `ntlm.netbios_computer_name` | HY-08258 | HY-08258 - Hyonix provisioning naming scheme ("HY-" + server number). |
| `ntlm.dns_domain_name` | HY-08258.317797 | HY-08258.317797 - odd numeric suffix, likely Hyonix customer/order ID used as DNS suffix. |
| `ntlm.fqdn` | HY-08258.317797 | HY-08258.317797. |
| `ntlm.timestamp` | 134402149753039475 | 134402149753039475 FILETIME = 2026-11-27 01:02:55.30 UTC - host clock in sync with scan. |
| `tcp.fp` | t1_128_64000_0_MNWNNS_df,tosa0 | Initial TTL 128 = Windows, win 64000, WS0. |
| `tcp.raw` | 45a000343f4d4000790683e78012fa0025770000020405b40103030001010402 | Decoded: TOS 0xa0, IPID 16205 (Windows increments), DF, TTL 121 (7 hops), win 64000, MSS 1460, NOP, WS 0, NOP NOP SACK, no timestamps => Windows Server stack. |
| `_shodan.ptr` | true | PTR none. _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | rdp | rdp. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 3dcf378a-ee54-4f66-96bd-3c0907e98d56 | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | bf213bc419cc8491376c12af31e32623c1b6f467 | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | eu | eu. _[Region of the crawler (na/eu).]_ |
| `rdp_encryption.rdp_version` | 10.6 | 10.6 - RDP protocol version (Win10/2019 era). |
| `rdp_encryption.levels` | [] | [] - no legacy RDP Standard Security levels (good). |
| `rdp_encryption.methods` | [] | [] - no legacy RC4 methods. |
| `rdp_encryption.protocols` | ["Hybrid (TLS + CredSSP EX) Security", "TLS 1.0, 1.1 or 1.2 Security", "Hybrid (TLS + CredSSP) Security"] | HYBRID_EX, TLS-only, HYBRID: "TLS 1.0, 1.1 or 1.2 Security" accepted => NLA NOT ENFORCED (pre-auth logon screen exposed; brute force/BlueKeep-class attack surface larger). |
| `ssl.chain_sha256` | ["70d593a46b8588e20b195b4052fb632cd23c395ce510edd5468f78e59ac423ab"] | Single self-signed RDP cert. _[SHA-256 of each cert in the served chain.]_ |
| `ssl.jarm` | 2ad2ad16d2ad2ad22c2ad2ad2ad2adfd9c9d14e4f4f67f94f0359f8b28f532 | 2ad2ad16d2ad2ad22c... - Windows SChannel JARM. _[JARM active TLS-server fingerprint (TLS stack config); clusters same software/appliance.]_ |
| `ssl.tlsext[0].id` | 23 | 23 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[0].name` | extended_master_secret | extended_master_secret. _[TLS extensions the server returned.]_ |
| `ssl.tlsext[1].id` | 65281 | 65281 _[TLS extensions the server returned.]_ |
| `ssl.tlsext[1].name` | renegotiation_info | renegotiation_info. _[TLS extensions the server returned.]_ |
| `ssl.chain` | ["-----BEGIN CERTIFICATE-----\nMIIC4jCCAcqgAwIBAgIQEWd7ND7sI… (1084 chars) | Decoded: CN=HY-08258.317797 self-issued, 2026-11-10 -> 2027-05-12 (Windows auto-generated 6-month RDP cert). _[PEM certs served (decoded below).]_ |
| `ssl.versions` | [] | [] not enumerated for RDP. _[TLS versions probed; "-X" = NOT supported, "X" = supported; [] = not enumerated.]_ |
| `ssl.acceptable_cas` | [] | [] _[CAs the server would accept for client-cert auth; [] = no client-cert request (no mTLS).]_ |
| `ssl.ja3s` | ae4edc6faf64d08308082ad26be60767 | SChannel fp. _[JA3S fingerprint of the ServerHello for Shodan's ClientHello.]_ |
| `ssl.cert.issued` | 20261110051740Z | 2026-11-10 - RDP cert created 17 days before scan => OS freshly installed/provisioned ~Nov 10 (new VPS). _[notBefore.]_ |
| `ssl.cert.expires` | 20270512051740Z | 2027-05-12 (6-month default). _[notAfter.]_ |
| `ssl.cert.fingerprint.sha256` | 70d593a46b8588e20b195b4052fb632cd23c395ce510edd5468f78e59ac423ab | fp. _[Cert SHA-256 (pivot: same cert on other IPs = same owner/firmware default).]_ |
| `ssl.cert.fingerprint.sha1` | 374c9a47c0076b84e202332f44a2de29f9e8f1fb | fp. _[Cert SHA-1.]_ |
| `ssl.cert.serial` | 23134181380491902895464421385384814524 | Random 128-bit int (kept as int here). _[Serial number (large serials shown as float - precision LOST, data-quality issue).]_ |
| `ssl.cert.expired` | false | false. _[Expired at scan time?]_ |
| `ssl.cert.subject.CN` | HY-08258.317797 | HY-08258.317797. _[Cert DN attribute.]_ |
| `ssl.cert.sig_alg` | sha256WithRSAEncryption | sha256WithRSA. _[Signature algorithm.]_ |
| `ssl.cert.version` | 2 | v3. _[X.509 version field (2 = v3).]_ |
| `ssl.cert.extensions[0].data` | 0\n\x06\x08+\x06\x01\x05\x05\x07\x03\x01 | serverAuth. _[X.509 extension.]_ |
| `ssl.cert.extensions[0].name` | extendedKeyUsage | extendedKeyUsage. _[X.509 extension.]_ |
| `ssl.cert.extensions[1].data` | \x03\x02\x040 | 03 02 04 30 = keyEncipherment+dataEncipherment. _[X.509 extension.]_ |
| `ssl.cert.extensions[1].name` | keyUsage | keyUsage. _[X.509 extension.]_ |
| `ssl.cert.issuer.CN` | HY-08258.317797 | = subject (self-signed). _[Cert DN attribute.]_ |
| `ssl.cert.pubkey.type` | rsa | rsa _[Public key algorithm (as labelled by Shodan).]_ |
| `ssl.cert.pubkey.bits` | 2048 | 2048 _[Key size.]_ |
| `ssl.cipher.version` | TLSv1.2 | TLSv1.2 (SChannel on 2019 has no TLS1.3). _[Protocol negotiated with Shodan.]_ |
| `ssl.cipher.bits` | 256 | 256 _[Symmetric key bits of negotiated suite.]_ |
| `ssl.cipher.name` | ECDHE-RSA-AES256-GCM-SHA384 | ECDHE-RSA-AES256-GCM-SHA384. _[Negotiated cipher suite.]_ |
| `ssl.trust.revoked` | false | false. _[Revocation status per Shodan; false = not revoked/not checked.]_ |
| `ssl.trust.browser` | null | null. |
| `ssl.handshake_states` | ["before SSL initialization", "SSLv3/TLS write client hello", "SSLv3/TLS read server hello", "SSLv3/TLS read server certificate", "SSLv3/TLS… (407 chars) | TLS1.2 success. _[OpenSSL state-machine trace of the handshake; [] = not recorded.]_ |
| `ssl.alpn` | [] | [] _[ALPN protocols offered (h2/http1.1); [] = none advertised.]_ |
| `ssl.ocsp` | {} | {} _[Stapled OCSP response; {} = no stapling.]_ |
| `version` | 10.0.17763 | 10.0.17763 (OS build). _[Shodan-parsed version string.]_ |
| `link` | Ethernet or modem | Ethernet. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `ip_str` | 5.252.167.204 | 5.252.167.204 _[IPv4 dotted string.]_ |
| `asn` | AS931 | AS931 (Hyonix). _[Autonomous system announcing the IP.]_ |


**Decoding notes.** Screenshot (`decoded/b08_r9_screenshot.jpg`, 1024×800). **Viewed: the Windows logon screen with the default sea-cave/beach Spotlight image and an "Administrator" user tile with a password box.** The X.224 response (`opts.raw`) selected protocol 0x2 (CredSSP) with flags 0x1f. The cert is self-signed `HY-08258.317797`, issued 2026-11-10, i.e. the OS is about 17 days old. The NTLM FILETIME decodes to 2026-11-27 01:02:55, matching the scan. The SYN-ACK has TTL 121 (starting value 128), window 64000, no timestamps, which is a Windows stack.

1. **What it is.** A standalone (workgroup) Windows Server 2019 VPS with RDP. Shodan's product and OS are right.
2. **Owner.** Hyonix (a budget host). The hostname follows Hyonix's default `HY-<id>` scheme, with suffix `.317797`, probably a customer or order ID. There's no company name. Attribution: **none**.
3. **Business type/size.** A rented Windows "RDP VPS", typically used by individuals for bots, trading, scraping or proxies, and sometimes by very small firms.
4. **Posture.** *Bad:* RDP is on the internet, the built-in **Administrator** account is the logon user (the usual brute-force target), NLA isn't required (the screen is visible before authentication), and there's no domain. Patch level is unknown (no UBR). *Good:* no legacy RDP Standard Security/RC4, TLS 1.2 with ECDHE-AES256-GCM, a supported OS (extended support to 2029).
5. **Sales signals.** Technically strong (`port == 3389`, `rdp_encryption.protocols` contains "TLS 1.0, 1.1 or 1.2 Security" = NLA off, `screenshot.text ~ "Administrator"`) but **no buyer**. Score it as risk and drop it at attribution because `org` is a VPS host and `ntlm.netbios_domain_name == ntlm.netbios_computer_name` (workgroup).
6. **Fit.** Noise for B2B. Possibly a short-lived box. It could be a deliberate lure, though nothing indicates a honeypot (real Windows NTLM, a real screenshot).

---

## Record 10 — 102.53.189.170:31337 — 3proxy HTTP proxy with Basic auth on port 31337, residential Maroc Telecom DSL (likely a proxy-farm or compromised/rented home node)

| Key | Value | Meaning / inference |
|---|---|---|
| `data` | HTTP/1.0 407 Proxy Authentication Required⏎Proxy-Authenticate: Basic realm="proxy"⏎Connection: close⏎Content-type: text/html; charset=utf-8⏎… (394 chars) | HTTP/1.0 407 Proxy Authentication Required, Proxy-Authenticate: Basic realm="proxy", body text "Access to requested resource disallowed by administrator or you need valid username/password to use this resource" - verbatim 3proxy default error page. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts` | {} | Nothing. _[Module-specific extra options; {} = nothing extra recorded.]_ |
| `port` | 31337 | 31337 ("eleet") - hacker-culture port; typical of proxy-farm / backdoor-style proxy deployments, not corporate. _[TCP port the service answered on.]_ |
| `hostnames` | [] | None. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:00:01.789010 | 2026-11-27 01:00:01. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | [] | None. _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Casablanca | Casablanca _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | MA | MA _[GeoIP ISO country.]_ |
| `location.country_name` | Morocco | Morocco _[GeoIP country name.]_ |
| `location.latitude` | 33.58831 | Casablanca _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -7.61138 | Casablanca _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | 06 | 06 _[GeoIP region/state code.]_ |
| `org` | Office National des Postes et Telecommunications ONPT (Maroc Telecom) / IAM - Office National des Postes et Telecommunications ONPT (Maroc T… (153 chars) | Maroc Telecom (IAM) - national incumbent ISP; the duplicated "X / X" string is a WHOIS formatting artefact. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | Office National des Postes et Telecommunications ONPT (Maroc Telecom) / IAM - Office National des Postes et Telecommunications ONPT (Maroc T… (153 chars) | Same (duplicated). _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null. _[Shodan OS guess; null = no OS inference made.]_ |
| `hash` | 179249877 | Banner hash. |
| `tags` | ["proxy"] | proxy. _[Shodan classification tags.]_ |
| `tcp.fp` | t1_64_t45_10_MSTNW_df,id0 | TTL64 Linux, win 45 x 1440, WS 10. |
| `tcp.raw` | 4500003c0000400039068069a012fd20e66d0000020405ac0402080aa070e715282658b10103030a | Decoded: IPID 0, DF, TTL 57 (7 hops), win 64800, MSS 1452 (PPPoE/DSL), SACK, TS, WS 10 => modern Linux (Raspberry Pi/router/VPS-like) behind DSL. |
| `link` | DSL | DSL (MSS 1452) => residential/SOHO DSL line. _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `ip` | 1714797994 | = 102.53.189.170 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `_shodan.ptr` | true | PTR none. _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | https-simple-new | https-simple-new - Shodan tried HTTPS but got plain HTTP/1.0 (3proxy). _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 2d81739f-6ea2-418a-b9c1-ea8cb433cb6d | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 78039f81a0245caa8ab71c98182f0eff0ce52aab | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | eu | eu. _[Region of the crawler (na/eu).]_ |
| `product` | 3Proxy http proxy | 3Proxy http proxy - correct (identified from the error text). _[Shodan-parsed product name.]_ |
| `ip_str` | 102.53.189.170 | 102.53.189.170 _[IPv4 dotted string.]_ |
| `asn` | AS36903 | AS36903 Maroc Telecom. _[Autonomous system announcing the IP.]_ |


**Decoding notes.** The body is 3proxy's verbatim default 407 text. The SYN-ACK has MSS 1452 (PPPoE DSL), window 64800 and WS 10, which is modern Linux.

1. **What it is.** A 3proxy forward proxy that requires credentials, on the "eleet" port 31337. Shodan's product and the `proxy` tag are right.
2. **Owner.** A Maroc Telecom DSL subscriber, with no hostname. Attribution: **none**.
3. **Business type/size.** A home line. This pattern (3proxy, odd high port, auth realm "proxy") is typical of residential-proxy reselling or malware-installed proxies.
4. **Posture.** The proxy itself is protected by authentication. The *existence* of a proxy on a home DSL line on 31337 suggests the device may be compromised or monetised.
5. **Sales signals.** None for B2B. Exclude with: `tags` contains "proxy", or `product ~ 3proxy`, or `port == 31337` on `link == DSL`. Possibly useful for threat-intelligence products.
6. **Fit.** Noise (residential and possibly malicious infrastructure).

---

## Batch-level synthesis

### (a) Recurring patterns
- **Only 2 of the 10 are real business prospects** (R2 healthcare BMS, R8 dev-shop API), plus one unattributable SMB (R1 DrayTek). The other 7 are infrastructure (R6 Cloudflare, R7 Alibaba), anonymous VPSes (R5, R9), consumer or residential devices (R3 DVR, R10 proxy), or a well-run personal or small-org server (R4).
- **`org` is almost never the customer.** It was an ISP, cloud or hosting company in 10 of 10 records. Real identities came only from **HTML text (R2)**, **cert CN/SAN plus hostnames (R4, R8)** and nowhere else.
- **Old management planes on the internet** (R1 router UI, R2 BMS UI, R9 RDP) carry the highest risk, and **none has a `vulns` entry**.
- **Firmware/install age can be inferred without a version string**: `draytek_vigor.build_time` (2018), self-signed cert `issued` (2018 for i-Vu, which acts as the commissioning date), and the RDP cert `issued` (17 days ago, so a fresh VPS).
- **Self-signed certs mark appliances and Windows** (R2, R9). Let's Encrypt marks self-managed modern stacks (R4, R8).

### (b) Hidden signals a naive reader (product/vulns/org) would miss
1. **R2 is a hospital-campus HVAC controller.** Product says "CJServer", cpe says "oracle:jre", org says "CenturyLink". Only the favicon (the i-Vu logo), the `/_common/lvl5/` paths and `<span class="bigText">St Anthony's MOB II</span>` show that it's healthcare OT.
2. **The cert shows the device sits on a bare public IP** (R2 cert CNs include its own WAN IP). Nothing is in front of it.
3. **Clock skew** from `http.headers.date` versus `timestamp` (R2 is about 56 minutes off) signals an unmanaged device with no NTP.
4. **Firmware age** from `draytek_vigor.build_time` (R1) is a vuln proxy when `vulns` is empty.
5. **Credentials in cleartext**: R1's login posts base64 credentials over HTTP on port 8480. You only see this by reading the JavaScript in `http.html`.
6. **NLA off and the Administrator account name leaked** through `rdp_encryption.protocols` plus `screenshot.text` (R9).
7. **Exposed non-production environments**: "dev" in the cert CN (R8), and CT-logged naming schemes enumerate the other client environments.
8. **TCP fingerprint truths**: R4 is OpenBSD although `os` is null; R7 is a middlebox SYN-proxy although `tcp.fp` says TTL 128; MSS 1308/1436 reveal tunnels; MSS 1452 means DSL (`link`).
9. **ISP field holding a person's name, plus a registry mismatch** (R5) marks leased, low-reputation IP space.

### (c) Key usefulness
| Purpose | Most useful | Least useful |
|---|---|---|
| (i) Company attribution | `http.html` (site name, R2), `ssl.cert.subject.CN` / SAN extension / raw `ssl.chain` (R4, R8; the raw chain also holds CNs that Shodan dropped, R2), `hostnames`/`domains` (after removing ISP and cloud default PTRs), `ntlm.*` (useful when AD-joined; here only showed a workgroup) | `org`/`isp` (always the carrier), `location.*` (wrong for anycast R6 and leased space R5), `asn`, `_shodan.*`, `hash`, `ip` |
| (ii) Need for security | Exposed-service class via `port` + `_shodan.module` + `http.title` + `http.favicon.hash`; age proxies (`draytek_vigor.build_time`, `ssl.cert.issued`); `ssl.versions`; `rdp_encryption.protocols`; `screenshot.*`; `http.headers.date` skew; `tags` (self-signed/proxy/cloud) | `vulns` (absent in 10/10, so not usable alone); `ssl.trust.browser` (always null); `ssl.trust.revoked` (always false); `location.area_code` (always null); `http.components` (empty on appliances); `cpe` (wrong for R2) |

### (d) Data-quality issues
- **`vulns` missing everywhere**, including where versioned products are known-vulnerable, because CPE/version extraction is missing (R1 has no cpe, R3 has no cpe).
- **Wrong or shallow product/CPE:** R2 is labelled `CJServer` + `oracle:jre` but is really Carrier i-Vu.
- **Multi-valued DN fields collapsed:** R2's cert has 3 CNs but `ssl.cert.subject.CN` keeps only the last. Parse `ssl.chain` yourself.
- **Wrong key type:** R8 `ssl.cert.pubkey.type` = "dsa" for an ECDSA P-256 key.
- **Cert serials stored as floats** (R4, R8: `5.99e+41`). Precision is lost, so they can't be used as join keys.
- **Truncated favicon** (R1: 639 of 1384 bytes). The favicon hash may differ from hashes of complete captures.
- **Missing TLS block:** R7 module "https" on 443 has no `ssl`. R4 and R9 have `ssl.versions` = [] (not enumerated for STARTTLS/RDP), so "[]" must not be read as "no TLS".
- **The scanner IP is masked or rewritten** (R4 EHLO echo shows multicast 224.112.45.20).
- **GeoIP is unreliable** for anycast (R6 Brisbane vs Toronto POP) and leased blocks (R5).
- **Formatting issues:** duplicated `org`/`isp` strings (R10); `org` and `isp` disagree (R3).
- **Fields that are always empty:** `location.area_code` and `ssl.trust.browser` are always null; `uptime` appears only on some records.
- **Schema varies by module:** for example `tcp.mptcp`, `cloud.*`, `cpe23_hash`, `ssl.kex_groups`, `ssl.jarm` and `ssl.dhparams` appear on only some records. A parser must treat every key as optional.
