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
