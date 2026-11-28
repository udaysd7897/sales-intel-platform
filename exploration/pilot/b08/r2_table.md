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
