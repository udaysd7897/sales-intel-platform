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
