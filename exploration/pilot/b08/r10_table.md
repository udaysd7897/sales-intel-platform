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
