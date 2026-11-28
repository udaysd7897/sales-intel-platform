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
