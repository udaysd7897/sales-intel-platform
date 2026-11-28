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
