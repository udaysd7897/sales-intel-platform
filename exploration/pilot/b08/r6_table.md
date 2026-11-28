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
