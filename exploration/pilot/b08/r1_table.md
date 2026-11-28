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
