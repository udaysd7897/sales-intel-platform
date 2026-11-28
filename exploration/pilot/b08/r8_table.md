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
