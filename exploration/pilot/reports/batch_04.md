# Batch 04 — exhaustive read of 10 Shodan banners

Source: `exploration/pilot/batches/batch_04.jsonl` (10 records, all scanned 2026-11-27 01:00–01:04 UTC).
Method: loaded with `python3 -I`, walked every key recursively (`exploration/pilot/dump_b04.py`), decoded `tcp.raw`/`udp.raw` (`exploration/pilot/tcpdec_b04.py`), SMB NTLMSSP blobs, SNMP BER, the MySQL greeting, the SSH host key, the X.509 cert (`decoded/b04_r6_cert.pem`), and the favicons (`decoded/b04_r6_favicon*.png`, `decoded/b04_r8_favicon*.png`). No host was contacted.

## Glossary: keys that mean the same thing in every record

These keys turn up in every record. Each record table below still gives its value, and adds a note only where something can be inferred from it.

| Key | Meaning |
|---|---|
| `ip` / `ip_str` | The IPv4 address as a 32-bit integer and as dotted text (they always matched). |
| `port`, `transport` | The service port and L4 protocol. |
| `timestamp` | When Shodan collected the banner, in UTC with no zone suffix. It is the reference point for checking certificate validity and device clock skew. |
| `hash` | Shodan's 32-bit MurmurHash3 of `data`. Identical banners give identical hashes, so it is useful for clustering clones, default installs and honeypot fleets. `0` means `data` was empty. |
| `org` / `isp` / `asn` | Who holds the IP block, according to WHOIS/RIR. Most of the time this is the network operator, not the business using the IP. |
| `location.*` | GeoIP of the IP. City-level is approximate, and for cloud ranges it is the datacentre. `area_code` is null for every record because it is only filled for US IPs. |
| `hostnames` / `domains` | Reverse DNS (PTR) **plus names Shodan took from TLS cert SANs/CN**. `domains` is the registered domain of each hostname. `[]` means no PTR and no cert names. |
| `os` | The OS Shodan inferred. `null` means it could not tell, which is not the same as "no OS". |
| `link` | Link type guessed from the MSS (p0f style): 1460 → "Ethernet or modem", 1400/1380 → "generic tunnel or VPN", 1440 → "IPIP or SIT". |
| `tcp.fp` | Shodan's compact SYN-ACK fingerprint: `t1_<initialTTL>_<window>_<wscale>_<option order>_<quirks>`. M=MSS, N=NOP, S=SACK, W=wscale, T=timestamp. `m44` means window = 44×MSS. |
| `tcp.raw` / `udp.raw` | The IP header without the address fields (12 bytes), then the TCP header without ports/seq/ack (offset, flags, window, checksum, urgent, options). For UDP the IP header is followed by the UDP length and checksum. I decoded all of them. |
| `_shodan.module` | The probe that produced the banner. `auto` means Shodan detected the protocol on a non-standard port. |
| `_shodan.id` | Unique banner ID. |
| `_shodan.crawler` | ID of the crawler node. The same crawler appears more than once in this batch. |
| `_shodan.region` | Region of the scanner (eu/na). |
| `_shodan.ptr` | Whether a PTR lookup was attempted. It was `true` everywhere, even where `hostnames=[]`. |
| `_shodan.options` | Probe options. `{}` means none. `referrer` means the banner came from a follow-up scan triggered by another banner. |
| `opts` | Module side-channel data. `opts.raw` is the raw response in hex and `opts.vulns` lists CVEs found by a module-level check. `{}` means nothing was captured. |
| `cpe` / `cpe23` / `cpe23_hash` | CPE identifiers Shodan inferred, plus a hash of the cpe23 list. These drive the version-matched `vulns`. |
| `product` / `version` / `info` / `devicetype` / `tags` | Shodan's classification. As shown below, these fields are often wrong or missing. |

---

## Record 1 — 43.175.128.41:1883 — Open MQTT port on a small Asian hosting/transit AS that returned no MQTT reply (likely a proxy or filter; noise)

| Key | Value | Meaning / inference |
|---|---|---|
| data | `''` | The MQTT probe got **no CONNACK**. The port accepted TCP but never spoke MQTT. |
| hash | 0 | Hash of an empty string. Many records will share it, so it is useless for clustering. |
| opts | `{}` | No raw data was captured. |
| port / transport | 1883 / tcp | The standard *plaintext* MQTT port. |
| hostnames / domains | [] / [] | No PTR record. |
| timestamp | 2026-11-27T01:03:21 | |
| location | Asagaya-minami (Suginami, Tokyo), JP 13, 35.70,139.64; area_code null | GeoIP. A Tokyo-ward centroid is typical of hosting blocks. |
| org / isp | "ACE" / "ACE" | A tiny holder name with no company suffix. |
| asn | AS139341 | A small APNIC AS. The 43.x space is APNIC space that is often leased to APAC VPS/proxy operators. I am not certain who runs it. |
| os | null | Unknown. |
| tcp.fp | t1_64_65535_8_MNNSNW_df,id0 | |
| tcp.raw | decoded: TTL 58 (initial 64), DF, IP-ID 0, SYN-ACK, window 65535, MSS **1400**, SACK, WS=8 | MSS 1400 points to a tunnel/VPN or a cloud load balancer. A 65535 window with WS 8 is not the stock Linux 64240, which suggests a proxy or LB front end. |
| link | "generic tunnel or VPN" | Derived from MSS 1400. |
| ip | 732921897 | = 43.175.128.41 |
| _shodan | module mqtt, region eu, ptr true, options {}, id c5171627…, crawler 78039f81… | |
| Absent keys | product, cpe, mqtt.* | Shodan could not identify anything. |

**Identification:** The port is open but the service is silent. It is probably a TCP proxy/LB, a firewall that completes the handshake, or a broker that drops unauthenticated or non-TLS clients without replying. There is no evidence that MQTT is actually running.
**Owner:** The hosting AS "ACE". No end customer can be identified. Attribution confidence: **none/low**.
**Business type:** Hosting/VPS space. The tenant is unknown.
**Posture:** Nothing observable. An open 1883 port is mildly risky only if MQTT really runs behind it.
**Sales signals:** None. A rule should drop records where `data == ''` and `hash == 0` and there is no protocol sub-object.
**Fit:** Noise.

---

## Record 2 — 78.46.2.54:3306 — MariaDB 10.11.19 exposed to the Internet on a Hetzner *managed* dedicated server (dedi5925.your-server.de)

| Key | Value | Meaning / inference |
|---|---|---|
| data | MariaDB protocol 10, version 10.11.19-MariaDB-0+deb12u1+0hetzner1, caps 65534, lang 33, status 2, ext caps 33279, auth mysql_native_password | The full server greeting. The DB accepts TCP connections from anywhere. |
| opts.raw | decoded: length 0x6e, seq 0, proto 0x0a, version string **"5.5.5-10.11.19-MariaDB-0+deb12u1+0hetzner1"**, connection id 0x0019ca24 = **1,690,148**, 20-byte scramble, auth plugin name | The `5.5.5-` prefix is MariaDB's replication-compatibility hack. The connection-ID counter shows about 1.69 M connections since the last restart, which points to a busy server and/or constant brute-force traffic. |
| port | 3306 | Default MySQL port, open to the world. |
| hostnames | dedi5925.your-server.de | **This is Hetzner's naming for its *Managed Server* product (dediNNNN).** |
| domains | your-server.de | Hetzner's customer-hosting domain. |
| timestamp | 2026-11-27T01:00:37 | |
| location | Nürnberg, BY, DE; area_code null | Hetzner's Nürnberg datacentre. |
| org / isp | Hetzner Online GmbH | The hosting provider, not the business. |
| asn | AS24940 | Hetzner. |
| os | null | (The Debian 12 base is visible in the version string anyway.) |
| product / version | MariaDB / 10.11.19-MariaDB-0+deb12u1+0hetzner1 | Correct. **`+0hetzner1`** shows Hetzner rebuilt the package, which confirms a Hetzner-managed stack (konsoleH). |
| tags | ["database"] | |
| cpe / cpe23 / cpe23_hash | cpe:/a:mariadb:mariadb:10.11.19-MariaDB-0%2bdeb12u1%2b0hetzner1 (the cpe23 equivalent); 2088980597 | The CPE version string is polluted with the distro suffix, so CPE→CVE matching will probably fail. That explains why there is no `vulns` key. |
| hash | 1455789932 | It will collide with every identical Hetzner managed-server greeting except for the salt. Salt is not in `data`, so the hash clusters this Hetzner fleet. |
| tcp.fp / raw | t1_64_m44_7_MNNSNW_df,id0,tos20: TTL 58 (64), TOS 0x20, window 64240, MSS 1460, SACK, WS 7 | Modern Linux 5.x/6.x on Ethernet. |
| link | Ethernet or modem | |
| mysql.protocol_version | 10 | |
| mysql.version | same as above | |
| mysql.capabilities | 65534 (0xFFFE) | Every low capability bit set except bit 0. MariaDB clears bit 0 to identify itself. Bit 0x0800 CLIENT_SSL is set, so **TLS is offered but not enforced**. |
| mysql.server_language | 33 | utf8(mb3)_general_ci |
| mysql.server_status | 2 | SERVER_STATUS_AUTOCOMMIT |
| mysql.extended_server_capabilities | 33279 (0x81FF) | Plugin auth, connect attrs, session tracking, deprecate-EOF, and the MariaDB-specific high bit. |
| mysql.authentication_plugin | mysql_native_password | A SHA1-based challenge. It is legacy and weaker than ed25519/caching_sha2. |
| _shodan | module mysql, region eu, crawler 7f43fd5d… (also used for Record 9), ptr true, id 929b0a18… | |
| ip | 1311638070 | |

**Identification:** MariaDB 10.11 (an LTS branch) on Debian 12 under Hetzner's *Managed Server* offering, with the database port open to the Internet.
**Owner:** A Hetzner managed-hosting customer. The PTR is Hetzner's, so the customer's domain is not visible. Attribution **low**. It could be resolved with passive DNS (which domains point to 78.46.2.54) or by finding other ports on the same IP (an HTTPS cert would name the sites).
**Business type:** Managed servers are bought by German/EU SMBs, web agencies and e-commerce shops that do not run their own ops, often hosting several customer sites on one box. The likely profile is an SMB or agency (a hosting reseller is possible).
**Posture:** Risky: the DB is reachable from the whole Internet; it uses `mysql_native_password`; TLS is optional; and about 1.7 M connection IDs suggest heavy credential-stuffing exposure. Good: the version is a current-ish LTS with distro patches, and Hetzner patches the stack.
**Sales signals:** **Medium.** "Database port exposed to the Internet" is a classic, easily explained finding. Rule: `port in {3306,5432,1433,27017,6379,9200}` AND `product` matches a DB AND `org` is a hosting provider AND `mysql.authentication_plugin == 'mysql_native_password'` → "exposed database" signal. Add `opts.raw` connection-id parsing as a brute-force-pressure proxy.
**Fit:** A plausible SMB buyer once de-anonymised. It needs an attribution step (passive DNS / co-hosted certs).

---

## Record 3 — 36.255.14.35:22 — Version-hidden, hardened OpenSSH server (4096-bit RSA plus Ed25519, modern-only kex/ciphers) on RailTel in Bengaluru. Shodan wrongly labels it a "Linksys WRT45G dropbear"

| Key | Value | Meaning / inference |
|---|---|---|
| data | `SSH-2.0-OpenSSH` + key + algorithm lists | **The version suffix has been stripped.** That needs a recompile or a vendor build. Stock OpenSSH always sends `OpenSSH_X.Y`. |
| opts | {} | |
| port | 22 | |
| hostnames / domains | [] | No PTR, which is typical of RailTel enterprise/leased-line blocks. |
| location | Bengaluru, KA, IN | |
| org | "RailTel Corporation is an Internet Service Provider." | A WHOIS free-text description was put into `org`, which is a data-quality issue. |
| isp | RailTel Corporation of India Ltd | A government-owned ISP (Indian Railways). Its customers are government, PSUs, universities, hospitals and enterprises on leased lines. |
| asn | AS24186 | RailTel. |
| os | null | |
| product | **"Linksys WRT45G modified dropbear sshd"** | **Wrong.** The banner says OpenSSH, and the algorithm set (curve25519@libssh, aes-gcm@openssh.com, zlib@openssh.com) is OpenSSH. Shodan's regex matched a bare `SSH-2.0-OpenSSH` to a legacy Linksys signature. |
| devicetype | "router" | Also wrong, because it follows from the bad product match. |
| info | protocol 2.0 | |
| hash | -609664202 | |
| tcp.fp / raw | t1_64_m44_7_MNNSNW_df,id0: TTL 51 (64), window 64240, MSS 1460, SACK, WS 7 | Modern Linux. It is not a 2005 Linksys (a WRT54G would have an old 2.4 kernel fingerprint). |
| link | Ethernet or modem | |
| ssh.type | ssh-rsa | |
| ssh.key | decoded: RSA, e=65537, **4096-bit** modulus | Strong key size. |
| ssh.fingerprint | ef:c3:fc:23:…:68:52 (MD5). SHA256 = ErPf7PhkQ60vt6dRVBXERdyrlXJsCCTYlt8hQ3eQEps | Pivot: the same key on other IPs means the same box or a cloned image. |
| ssh.hassh | af6ae7a5e63e67f7814fa13778390546 | HASSH-server: an MD5 of the kex;enc;mac;comp lists. It fingerprints the SSH implementation and config, so it is useful for clustering identical hardened builds or honeypots. |
| ssh.kex.kex_algorithms | curve25519-sha256@libssh.org, diffie-hellman-group-exchange-sha256 | **A hardened list** (ssh-audit / Mozilla "modern"). There is no `sntrup761`/`mlkem768` PQ kex and no `ext-info-s`/`kex-strict-s`. |
| ssh.kex.server_host_key_algorithms | ssh-rsa, ssh-ed25519 | `ssh-rsa` here is the key type. rsa-sha2-* is not advertised separately, which is odd for modern OpenSSH and suggests a custom or older build. |
| ssh.kex.encryption_algorithms | aes256-gcm, aes128-gcm, aes256/192/128-ctr | No chacha20-poly1305 and no CBC. A deliberate hardening template. |
| ssh.kex.mac_algorithms | hmac-sha2-512, hmac-sha2-256 | No ETM variants and no SHA1. |
| ssh.kex.compression_algorithms | none, zlib@openssh.com | |
| ssh.kex.languages | [''] | Empty. |
| ssh.kex.kex_follows | false | |
| ssh.kex.unused | 0 | |
| ssh.cipher / ssh.mac | aes128-ctr / hmac-sha2-256 | What was negotiated with Shodan's client. |
| _shodan | module ssh, region **na**, crawler 3cb1aaba…, id 07c50598… | |
| ip | 620695075 | |

**Identification:** A Linux host running a hardened OpenSSH with the version string hidden. Hiding the version and avoiding chacha20 (because of Terrapin, CVE-2023-48795) are typical of compliance-driven builds: security-appliance vendors, government-hardening baselines, or a bastion host. The missing `kex-strict` suggests an older OpenSSH with Terrapin mitigated by dropping chacha20 and ETM MACs, which matches this config exactly.
**Owner:** A RailTel leased-line customer in Bengaluru. RailTel suggests government/PSU/education/enterprise. Attribution **low** (no names anywhere).
**Business type:** Enterprise or public sector rather than a home user (RailTel is not mainly a consumer ISP in Bengaluru, and the config is deliberate).
**Posture:** Good: a strong key, modern algorithms only, and Terrapin-relevant ciphers removed. Risky: SSH on port 22 is open to the world, and there is no PQ kex, which suggests the underlying OpenSSH may be older and unpatched (the version is hidden, so it cannot be verified; regreSSHion CVE-2024-6387 would be untestable).
**Sales signals:** Weak. This team already cares about hardening. Rule note: `ssh.kex.*` lets you score SSH hygiene (`diffie-hellman-group1-sha1`, `ssh-dss`, `*-cbc`, `hmac-md5`/`hmac-sha1` = bad). Here it scores well, so the account is low priority.
**Fit:** A plausible enterprise/public-sector entity, but not a hot lead. **Shows how `product`/`devicetype` can be badly wrong.**

---

## Record 4 — 139.196.184.85:2068 — RealVNC Server (RFB 5.0, proprietary RealVNC protocol) on a non-standard port of an Alibaba Cloud ECS in Shanghai, probably Windows

| Key | Value | Meaning / inference |
|---|---|---|
| data | `RFB 005.000` | The RFB handshake. Version 5.0 is **RealVNC-proprietary** (RealVNC Server 5.x+/VNC Connect). Open-source VNC speaks 003.003/003.007/003.008. |
| opts.raw | 524642203030352e3030300a | = "RFB 005.000\n" |
| port | 2068 | Non-standard (default 5900). Light obscurity, which is why `_shodan.module` = auto. |
| hostnames / domains | [] | |
| location | Shanghai, SH, CN | Aliyun cn-shanghai region. |
| org / isp | Aliyun Computing Co., LTD / Hangzhou Alibaba Advertising Co.,Ltd. | Cloud provider. The tenant is unknown. |
| asn | AS37963 | Alibaba (shared with Record 9). |
| os | null | |
| product / version / info | RealVNC Enterprise / "5.3 or later" / protocol 5.0 | Inferred from the RFB version. "Enterprise" is a guess, since RFB 5 is used by all paid RealVNC editions. |
| cpe / cpe23 | cpe:/a:realvnc:realvnc:::enterprise; cpe:2.3:a:realvnc:realvnc:*:*:enterprise | A wildcard version, so no CVE matching is possible. |
| vnc.protocol_version | 5.0 | |
| hash | -42767839 | Identical for every RealVNC 5 banner, so worthless for clustering. |
| tcp.fp | t1_128_8192_-_-_- | |
| tcp.raw | TTL 78 (initial 128 → about 50 hops, unusually far), **DF not set, IP-ID 0x0600, SYN-ACK with no TCP options at all**, window 8192 | A real Windows stack always sends MSS/WS/SACK. A bare 8192-window SYN-ACK with no options looks like a **SYN proxy / anti-DDoS middlebox** (Aliyun security group / SLB) or a minimal emulator. TTL 128 still suggests Windows. |
| _shodan | module auto, region eu, crawler da082170…, id 61b098b4… | |
| ip | 2344925269 | |
| Absent | link, cpe23_hash | No `link` key because there was no MSS option to infer it from. |

**Identification:** RealVNC Server (Connect/Enterprise) for remote desktop, probably on a Windows ECS VM, moved to port 2068.
**Owner:** An unknown Aliyun tenant. Attribution **low**.
**Business type:** A Chinese company or developer running a cloud Windows box administered over VNC. RealVNC licences cost money, so a business is more likely than a hobbyist.
**Posture:** Risky: a remote-desktop service is exposed directly to the Internet (only a port change hides it). RealVNC 5 does support strong auth and encryption, but VNC is a top brute-force target. Version unknown.
**Sales signals:** **Medium.** "Remote-access service exposed" is one of the strongest ransomware precursors (along with RDP). Rule: `product` matches `(?i)vnc` OR `vnc.*` exists OR `data` starts with `RFB `. Weight it up when `port != 5900` (shows someone made a choice but misunderstood security).
**Fit:** A possible buyer, but the tenant cannot be identified from this record. The odd optionless SYN-ACK is a mild **honeypot/proxy hint**, so it should be cross-checked against other ports on the IP.

---

## Record 5 — 126.129.174.24:161/udp — NEC network device (likely an NEC Platforms router: UNIVERGE IX / Aterm class) answering SNMPv3 discovery on a SoftBank broadband line in Yokohama

| Key | Value | Meaning / inference |
|---|---|---|
| data | SNMP versions [3], engine-id format mac, boots 26105, engine-id 00:60:b9:7c:a8:0c, enterprise 119, engine time 276 d 19:37:02, enterprise name NEC Corporation | Unauthenticated SNMPv3 discovery leaks all of this. |
| opts.raw | BER decoded: SNMPv3 msg, msgID 0x4a69, maxSize 1280, flags 0x00, USM params {engineID 80000077 03 0060b97ca80c, boots 0x65f9=26105, time 0x016cf1de=23,917,022 s}; **Report PDU (0xa8)** carrying OID 1.3.6.1.6.3.15.1.1.4.0 = **usmStatsUnknownEngineIDs = 3928** | The Report counter shows about 3,900 discovery probes since the last boot, meaning scanners hit this device constantly. Engine ID 0x80000077 = enterprise 119 (NEC), format 3 = MAC. |
| port / transport | 161 / udp | |
| hostnames | softbank126129174024.bbtec.net | **SoftBank BB generic residential/SOHO PTR**. bbtec.net is SoftBank's broadband domain. |
| domains | bbtec.net | |
| location | Yokohama, Kanagawa (14), JP | |
| org / isp | SOFTBANK Corp. / SoftBank Corp. | Consumer and SOHO ISP. |
| asn | AS17676 | SoftBank. |
| os | null | |
| product | "NEC Corporation" | A vendor, not a product. Shodan copied the enterprise name. |
| snmp.versions | [3] | Only v3 answered. v1/v2c community strings are not exposed (good). |
| snmp.engineid_format | mac | |
| snmp.engineid_data | 00:60:b9:7c:a8:0c | **OUI 00:60:B9 = NEC Platforms (formerly NEC AccessTechnica)**, the maker of Aterm consumer routers and UNIVERGE IX SMB routers. |
| snmp.enterprise / enterprise_name | 119 / NEC Corporation | |
| snmp.engine_boots | 26105 | A very high boot counter. Either the device reboots very often or the counter persists across firmware events. Either way the device is long-lived. |
| snmp.engine_time | 276 days, 19:37:02 | **Uptime about 9 months.** No reboot means no firmware update in about 9 months. |
| udp.fp | u1_64_- | |
| udp.raw | TTL 58 (64), IP-ID 0x1c7f, no DF; UDP length 111, checksum 0x3847 | Embedded Linux/RTOS. |
| _shodan | module snmp_v3, region eu, crawler cdd92e2d…, id 5cc1f5e0… | |
| hash | -1979722050 | Includes boots/time, so it changes every scan and is useless for clustering. |
| ip | 2122427928 | |
| Absent | link, tcp, cpe, vulns | |

**Identification:** An NEC Platforms router or gateway with SNMPv3 enabled on the WAN side. The SNMP agent on the WAN suggests a business router (UNIVERGE IX series, common in Japanese SMBs and branch offices) rather than a consumer Aterm, which usually does not run SNMP on the WAN. Medium confidence.
**Owner:** A SoftBank Hikari/BB subscriber in Yokohama. Attribution **low** (generic PTR).
**Business type:** A small office or branch (business-grade router on a consumer-grade line), possibly a home user.
**Posture:** Good: v3 only. Risky: the SNMP agent is reachable from the Internet (information leak, a UDP amplification/brute-force surface); 276 days of uptime means firmware is stale; it gets constant scanning.
**Sales signals:** Weak to medium. Rule: `snmp.versions` contains 1 or 2 → strong (community-string exposure). v3-only → weak. `snmp.engine_time` > 180 days → "unpatched since" signal. `snmp.engineid_data` OUI → vendor attribution even when `product` is junk.
**Fit:** Probably SOHO/SMB, hard to attribute. Low priority.

---

## Record 6 — 113.161.8.241:443 — DrayTek Vigor2962 multi-WAN business VPN router, firmware 4.4.3.4 (build 27 Mar 2025), admin web UI exposed on WAN; VNPT, Huế, Vietnam

| Key | Value | Meaning / inference |
|---|---|---|
| data | HTTP/1.1 200 + headers: a strict CSP (`nonce-draytek`, connect-src *.draytek.com(.tw)), Permissions-Policy, no-store, nosniff, XSS-Protection, X-Frame-Options SAMEORIGIN, HSTS 1 y, Content-Length 23153, **Date 08:00:06 GMT**, `Server: Server` | The Date header runs **7 h ahead** of the scan time (01:00 UTC). The device sends local Vietnam time (UTC+7) labelled as GMT, i.e. a misconfigured clock/timezone. `Server: Server` is DrayTek's banner suppression. |
| opts | {} | |
| port | 443 | The **management GUI on the WAN** over HTTPS. |
| hostnames | static.vnpt.vn, **www.draytek.com** | `static.vnpt.vn` is a VNPT generic static-IP PTR. **`www.draytek.com` comes from the default certificate's SAN, so it is false attribution.** |
| domains | vnpt.vn, draytek.com | Same problem. A naive pipeline would conclude "DrayTek owns this IP". |
| location | Huế (region 26), VN | |
| org / isp / asn | Vietnam Posts and Telecommunications Group / VNPT Corp / AS45899 | ISP. A static IP suggests a business line. |
| os | null | |
| product / version | DrayTek Vigor2962 / 4.4.3.4 | Correct. It matches the HTML `product_name` "Vigor2962" and `fwver:"4.4.3.4"`. |
| draytek_vigor.build_time | Mar 27 2025 22:39:39 | Firmware build date. **About 20 months old at scan time.** |
| cpe / cpe23 / cpe23_hash | cpe:/a:angularjs:angular.js; cpe:2.3:a:angularjs:angular.js; -1078199083 | **The CPE describes the web UI's JS library, not the router.** There is no `cpe:/h:draytek:vigor2962` or `o:draytek:vigor_firmware`, so no DrayTek CVEs get matched and there is no `vulns` key. |
| tags | ["self-signed"] | |
| http.status | 200 | |
| http.redirects[0] | host 113.161.8.241, 302 → `/weblogin.htm`, location `/`, Date 08:00:05 | The CSP on the redirect lacks `*.draytek.com`, an inconsistency between the two handlers. |
| http.location | /weblogin.htm | The final URL. |
| http.host | 113.161.8.241 | Scanned by IP (no SNI name). |
| http.title | "Vigor Login Page" | |
| http.title_hash / dom_hash / components_hash / headers_hash / html_hash / server_hash | -1486103398 / 671897391 / -1678873618 / 1593571415 / 1686152338 / -439896574 | MMH3 fingerprints of title, DOM structure, tech stack, header set, body and Server header. The title/dom hash identify "DrayTek Vigor login page" across the Internet. html_hash changes per device because the HTML embeds the IP, uptime and WAN state. |
| http.favicon.data | base64 ICO 16×16 32bpp (1150 B) → `decoded/b04_r6_favicon.png` | **Viewed: a red italic "D", the DrayTek logo.** |
| http.favicon.hash | 396447408 | The DrayTek favicon MMH3. `http.favicon.hash:396447408` finds every Vigor with this favicon. |
| http.favicon.location | data:image/x-icon | Inline in the HTML, not /favicon.ico. |
| http.html | 23 KB AngularJS login page | It leaks a lot (below). |
| http.headers.* | content-length 23153, x-xss-protection, permissions-policy, nosniff, HSTS, server "Server", CSP, cache-control, date, x-frame-options, content-type text/html | Good hardening headers for an embedded device. |
| http.components | HSTS (Security), AngularJS (JS frameworks) | Wappalyzer-style detection. |
| http.server | "Server" | |
| http.robots / robots_hash / sitemap / sitemap_hash / securitytxt / securitytxt_hash | all null | Not present. That is normal for a device and not a signal. |
| ssl.cert.subject / issuer | identical: C=TW, ST=HsinChu, L=HuKou, O=DrayTek Corp., OU=DrayTek Support, CN=Vigor Router | **Self-signed DrayTek default cert.** It says nothing about the owner. |
| ssl.cert.extensions | EKU serverAuth; SAN DNS:www.draytek.com | The source of the bogus hostname. |
| ssl.cert.issued / expires / expired | 2026-08-23 22:01:25Z / 2027-09-24 22:01:25Z / false | Generated about 3 months before the scan, with a 13-month validity. DrayOS regenerates its default cert, so Aug 23 2026 probably marks a factory reset, reconfiguration or cert regeneration. It is valid at scan time. |
| ssl.cert.serial / version / sig_alg | 14877343637333014634 / v3 / sha256WithRSA | |
| ssl.cert.pubkey | RSA 2048 | |
| ssl.cert.fingerprint | sha256 f0d9b547…0729, sha1 c6a98852…26ca | Unique per device, so it can pivot to this router on other IPs or ports. |
| ssl.chain / chain_sha256 | one PEM (same cert) | No CA chain, consistent with self-signed. |
| ssl.trust.browser / revoked | null / false | Not browser-trusted. |
| ssl.versions | -SSLv2, -SSLv3, -TLSv1, -TLSv1.1, TLSv1.2, TLSv1.3 | **Good: only TLS 1.2/1.3.** |
| ssl.cipher | TLSv1.3 TLS_AES_256_GCM_SHA384, 256 bits | Strong. |
| ssl.jarm | 29d3fd00029d29d00042d43d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb | Active TLS server fingerprint. Clusters DrayOS TLS stacks. |
| ssl.ja3s | 6c2811f7ba8e88604ea41a2bf9fa5ad7 | Passive ServerHello fingerprint. |
| ssl.tlsext | supported_versions(43), key_share(51) | TLS 1.3 extensions. |
| ssl.kex_groups / dhparams / acceptable_cas / alpn / ocsp | [] / null / [] / [] / {} | No group list probed, no DHE, no client-cert request, no ALPN (no HTTP/2), no OCSP stapling. |
| ssl.handshake_states | full OpenSSL client state trace, ending "SSL negotiation finished successfully" | The handshake completed. |
| tcp.fp / raw | t1_255_25600_-_MSNN_tos02: TTL 236 (initial **255**), TOS 0x02, no DF, IP-ID 0x0668, window 25600, MSS 1400, SACK | TTL 255 is a non-Linux, proprietary-RTOS signature (**DrayOS**), consistent with the product. tcp.mptcp.supported=false. |
| link | generic tunnel or VPN | Because of MSS 1400. |
| _shodan | module https, region eu, crawler a23c78e6… (same as Record 7), **options.referrer ce1faeb4-…** | This was a follow-up scan triggered by another banner from the same host (probably the HTTP 80 → 443 redirect). |
| hash / ip | 1368300612 / 1906378993 | |

**What the HTML leaks without authentication** (`cfg`/`$scope` variables):
- `fwver:"4.4.3.4"`, `sysbuild:"Mar 27 2025 22:39:39"`, `product_name` Vigor2962, `cc:"71"` (country code), `httpsport:443`, `mode:6`.
- `wannum=7`. `aryBwEnable` shows WAN1, WAN2 and WAN5 configured. `aryBwType[1]="2"` means WAN2 is **Fiber**. `aryBwColor` shows WAN1 and WAN5 "green" (online). **WAN1 uptime 26:59:09**. `aryWanLinkUp=[3,0,3,0,3,…]`. This is a **multi-WAN (load-balancing/failover) setup**, which is a business deployment.
- `vpn_status {"L2L":[],"H2L":[]}`: the router is a VPN concentrator, but no tunnels were up at scan time.
- `iCustomLoginFlag:0`, and the **default "Welcome Message … Replace this text with your own message" template is unedited**, a hint of a default, unpolished setup.
- 2FA/OTP UI (TOTP/two-step) is present in the code but whether it is enabled is unknown. `issecmodel:0`, `fw_set:"0"`, `fw_rule:"0"`.
- Field names `u5ern4me`/`pa55w0rd` are DrayTek's anti-autofill obfuscation.

**Identification:** A DrayTek Vigor2962, a 7-WAN load-balancing VPN router/firewall aimed at SMBs and multi-branch businesses. Running FW 4.4.3.4.
**Owner:** A VNPT static-IP business subscriber in Huế. The cert, SAN and hostnames point to DrayTek and VNPT, never to the customer. Attribution **low** (the business is unknown). Vertical guess: an SMB, hotel or branch office (Huế is a tourism city).
**Business type:** SMB/mid-market. Vigor2962 is about a USD 500+ device, deployed with several WANs including fiber, which is not a home setup.
**Posture:**
- Risky: the **admin UI is exposed on the WAN**. DrayTek Vigor routers have repeatedly been mass-exploited, including CISA KEV entries such as CVE-2020-8515 and CVE-2024-41592/41585 "DrayBreak", and 2025 reports of reboot loops and exploitation. From memory (not in the data, needs verification), FW 4.4.3.4 sits **below the fix for the Oct-2025 DrayTek web-UI unauthenticated RCE (CVE-2025-10547)**, which I believe was fixed in a 4.4.3.6/4.4.5.x-class release for the 2962. Firmware is about 20 months old. The default cert is used and the default welcome text is unedited. The clock/timezone is mis-set (log correlation suffers).
- Good: TLS 1.2/1.3 only, HSTS, strong CSP, 2FA capability.
**Sales signals:** **Strong.** This is an edge device from a vendor with a KEV history, its management plane is on the Internet, the firmware is stale, and a business is clearly running it. Shodan's `vulns` is **empty** because the CPE is AngularJS, so **a naive vuln-count rule would miss this**. Rules:
- `product` starts with `DrayTek` OR `http.favicon.hash == 396447408` OR `http.title == 'Vigor Login Page'` OR `ssl.cert.subject.O == 'DrayTek Corp.'`
- AND port in {80, 443, 8080, 4433} → "edge admin exposed".
- Parse `version`/`draytek_vigor.build_time` against a vendor fixed-version table to compute "firmware age" and "behind security fix".
- Parse `aryBwEnable`/`wannum` from `http.html` for a "multi-WAN business" size signal.
**Fit:** A **good B2B prospect** (SMB with real infrastructure). It needs attribution via an ISP static-IP customer lookup or by looking at other services on the IP.

---

## Record 7 — 114.33.196.152:445 — Windows 11 Pro 25H2 (build 26200) PC "MYCOMPUTER" with SMBv1 exposed to the Internet on a HiNet broadband line in Kaohsiung. Shodan's "verified" SMBGhost CVE is very likely a false positive. Mild honeypot suspicion

| Key | Value | Meaning / inference |
|---|---|---|
| data | SMB Status: Authentication enabled, **SMB Version 1**, OS "Windows 10 Pro 26200", Software "Windows 10 Pro 6.3", capabilities list | It negotiated the **SMB1** dialect. |
| opts.vulns | ["CVE-2020-0796"] | Shodan's SMB module flagged SMBGhost at module level. |
| port | 445 | |
| hostnames / domains | 114-33-196-152.hinet-ip.hinet.net / hinet.net | Chunghwa HiNet **dynamic residential/SOHO** PTR. |
| location | Kaohsiung (KHH), TW | |
| org / isp / asn | Chunghwa Telecom Data Communication Business Group / Data Communication Business Group / AS3462 | National ISP. |
| os | Windows 10 Pro 26200 | **Build 26200 = Windows 11 version 25H2.** Windows 11 still reports "Windows 10 Pro" in the SMB NativeOS string, so Shodan's `os` label is misleading. |
| smb.smb_version | 1 | **SMBv1 enabled.** It is off and not installed by default on Windows 11, so someone turned it on deliberately (legacy NAS/printer/scanner/POS/ERP?) or this is an emulator. |
| smb.raw[0] | SMB1 Negotiate response: dialect index 0x0011 (NT LM 0.12), security mode 0x03 (user-level, encrypt passwords), max mpx 50, capabilities 0x8001e3fc (extended security), server GUID, SPNEGO with NTLMSSP OID | |
| smb.raw[1] | Session Setup: STATUS_MORE_PROCESSING_REQUIRED (0xC0000016) + **NTLMSSP CHALLENGE** decoded: target name **MYCOMPUTER**, NetBIOS domain **MYCOMPUTER**, NetBIOS computer **MYCOMPUTER**, DNS domain/computer **mycomputer**, timestamp **2026-11-27 01:02:42 UTC** (matches the scan, so the clock is correct), flags 0xe28a8205, **version 10.0 build 26100** (0x65f4), NTLM rev 15; then NativeOS "Windows 10 Pro 26200", NativeLanMan "Windows 10 Pro 6.3" | A workgroup machine, not domain-joined (domain == computer name). **NTLM says build 26100 while NativeOS says 26200.** The 25H2 enablement package raises the reported build to 26200 while sharing the 24H2 binaries, so this can be real. It is still a detail worth recording. |
| smb.raw[2] | Session Setup response, status **0xC000006D STATUS_LOGON_FAILURE** | Anonymous/guest login was **rejected**, so shares were not listed. |
| smb.os / smb.software | Windows 10 Pro 26200 / Windows 10 Pro 6.3 | |
| smb.capabilities | rpc-remote-api, unicode, infolevel-passthru, large-files, nt-status, level2-oplocks, extended-security, lock-and-read, large-readx, nt-smb, nt-find, lwio, large-writex | Standard NT SMB1 capability set. |
| uptime | 3822 | **Minutes** (about 2.65 days). It is derived from the TCP timestamp: TSval 229,347,543 at a 1 kHz tick = 3822.5 min. That checks out. |
| tcp.fp / raw | t1_128_65535_8_MNWST_df: TTL 110 (initial 128 = Windows), DF, window 65535, MSS **1440**, WS 8, SACK, TS | A Windows-like option order. |
| link | IPIP or SIT | From MSS 1440 (PPPoE/tunnel-ish). |
| vulns.CVE-2020-0796 | SMBGhost; cvss 10.0 (v3.0), cvss_v2 7.5, **epss 0.9981 (99.96th percentile)**, **kev true**, **ransomware_campaign "Known"**, references (packetstorm PoCs ×6, duplicated twice; MSRC; CISA KEV), **verified: true** | Note that `verified` is **true** here, unlike most Shodan vulns. **However, SMBGhost affects only Windows 10 1903/1909 (builds 18362/18363) over SMB 3.1.1 compression. Build 26200 is not affected, and the probe negotiated SMB1, not 3.1.1.** "Verified" probably reflects a heuristic check (for example, the compression capability being advertised) and should not be trusted. **Likely false positive.** The references list is duplicated, another data-quality issue. |
| _shodan | module smb, region eu, crawler a23c78e6…, id 5731fd32… | |
| hash / ip | 2014738049 / 1914815640 | |
| Absent | product, cpe | Shodan gives no product for SMB. Use `smb.os`. |

**Identification:** A Windows 11 Pro 25H2 workstation (it is the PC itself, not a server SKU) sharing files over SMB with SMBv1 turned on. It is directly reachable on 445 from the Internet, so it is either directly on the modem (PPPoE) or port-forwarded.
**Honeypot check:** The generic hostname "MYCOMPUTER" (Windows defaults to DESKTOP-XXXXXXX), SMB1 on Windows 11, a "verified" SMBGhost on an unaffected build, and the 26100/26200 split together give **moderate suspicion**. Arguments for a real host: the TCP stack and NTLM structure are fully Windows-consistent, the timestamp clock is real, and guest login is refused. My verdict: probably real, about 60/40.
**Owner:** A HiNet subscriber. Attribution **low/none**.
**Business type:** Home user or micro-business (a Pro edition in a workgroup on a residential line, for example a small shop whose PC shares a folder with an old scanner or POS).
**Posture:** **Very risky**: SMB on the Internet, plus SMBv1 (EternalBlue-class protocol, wormable exposure surface even if patched), plus NTLM challenge exposure (password-spray and relay surface). Good: auth is required and the OS is current.
**Sales signals:** A strong *technical* signal (`port == 445` AND `smb.smb_version == 1`) but a weak *commercial* one (no identity, residential). A rule could be `smb.smb_version == 1` OR (`port == 445` AND `transport == 'tcp'`) → critical exposure. Discount when `hostnames` matches residential PTR patterns (`hinet-ip`, `dynamic`, `dsl`, `bbtec`). **Do not take `vulns.*.verified == true` at face value. Cross-check the CVE's affected builds against `smb.os`.**
**Fit:** Mostly noise for B2B unless it is enriched. It is a good example for alerting an ISP or CERT, not for selling.

---

## Record 8 — 177.143.68.25:37777 — Intelbras MHDX 1108 (8-channel HDCVI/hybrid DVR, a Dahua OEM) web UI exposed on Dahua's service port; Claro NET Virtua cable, Mogi das Cruzes, Brazil

| Key | Value | Meaning / inference |
|---|---|---|
| data | HTTP 200 with `CONNECTION: close`, **Date Thu 26 Nov 2026 22:00:30 GMT**, Last-Modified Sat 10 Jul 2021 07:00:21, Etag "1625900421:bf8", CONTENT-LENGTH 3064, P3P CP=CAO PSA OUR, X-Frame-Options, HSTS 7 d, X-XSS-Protection, CSP with 'unsafe-inline' 'unsafe-eval', nosniff; then Shodan's parsed block: Web Version 3.2.7.83177, Plugin 4.1.63.829750, Mac 4.1.0.0, ClassID 2CDC07A1-…, WebActiveX.Plugin.INTELBRAS.4.1.63.0 | Date is **3 h behind** UTC: the device sends BRT local time as GMT. **Last-Modified/Etag 2021-07-10 (epoch 1625900421) is the build date of the web bundle, so the firmware is about 5.4 years old.** The uppercase headers and P3P are Dahua's web-server signature. |
| opts | {} | |
| port | 37777 | Dahua's proprietary DVR protocol port. Here HTTP is served on it too, or the router forwards 37777 to the web UI. |
| hostnames / domains | b18f4419.virtua.com.br / virtua.com.br | NET Virtua (Claro) **residential/SMB cable** PTR, hex-encoded. |
| location | Mogi das Cruzes, SP, BR | |
| org / isp / asn | Claro NXT Telecomunicacoes Ltda / same / AS28573 | ISP. |
| os | null | |
| uptime | 1194 | Minutes (about 20 h) from the TCP timestamp. A recent reboot (power cycle?). |
| product | Intelbras MHDX 1108 | Correct. Intelbras MHDX = HDCVI multi-HD DVR, 1108 = 8 channels (entry-level 1-HDD). |
| http.status / title | 200 / "Intelbras" | |
| http.html | 2.9 KB ExtJS + RequireJS loader with **Chinese developer comments** (启用缓存 "enable caching", 配置基础项目的文件路径 "configure base project path", 自验问题修改… "self-test fix: password box JS error") and module list incl. `h5Player`, `libs/aes`, `libs/rsa`, `libs/md5` | **The Chinese comments show Dahua's codebase**, so this is a Dahua OEM, white-labelled for Intelbras (the main Brazilian Dahua partner). Loads `pluginVersion.js`, `webVersion.js`, `cap.js`. |
| http.title_hash / dom_hash / components_hash / headers_hash / html_hash | -551947463 / -734492760 / 280561400 / -777302947 / 1648532334 | The html_hash is stable across all Intelbras devices on this web build, so it can count the fleet. |
| http.favicon.data → `decoded/b04_r8_favicon.png` | 16×16 ICO | **Viewed: a black camera body/frame with a purple-blue lens in the centre, the generic Dahua/Intelbras surveillance "camera lens" icon.** |
| http.favicon.hash | 2019488876 | Search key for this Intelbras/Dahua web build. |
| http.favicon.location | http://177.143.68.25:37777/baseProj/images/favicon.ico | |
| http.headers.* | content-length 3064, x-xss-protection, nosniff, CSP (weak: unsafe-inline/eval), HSTS max-age 604800 **sent over plain HTTP** (meaningless), last-modified, connection close, etag, date, p3p, content-type, x-frame-options | Cargo-cult security headers. |
| http.components | HSTS, RequireJS | |
| http.server / server_hash | null / null | No Server header, typical of Dahua. |
| http.redirects | [] | |
| http.host / location | 177.143.68.25 / "/" | |
| http.robots / robots_hash / sitemap / sitemap_hash / securitytxt / securitytxt_hash | null | |
| dahua_dvr_web.web_version | 3.2.7.83177 | |
| dahua_dvr_web.plugin.* | version 4.1.63.829750, mac_version 4.1.0.0, classid 2CDC07A1-BB08-46DE-A8B6-716B99E75EA5, name WebActiveX.Plugin.INTELBRAS.4.1.63.0 | **An IE ActiveX plugin**, a legacy client architecture. |
| tcp.fp / raw | t1_64_t20_5_MSTNW_df,id0: TTL 48 (64), window 28960 (= 20×1448, older Linux), MSS 1460, SACK, TS 6,314,515, WS 5 | Old embedded Linux 3.x kernel. |
| link | Ethernet or modem | |
| _shodan | module auto, region na, crawler 1fbfdc1b…, id 2c832d68… | |
| hash / ip | -864515040 / 2978956313 | |
| Absent | cpe, vulns, ssl | **No CPE, so no CVEs**, even though Dahua builds of this era are in the scope of CISA KEV auth-bypass CVE-2021-33044/33045 (fixed in builds after about mid-2021). Exposure cannot be confirmed from the data, but a July-2021 web build is suspicious. |

**Identification:** A CCTV DVR, specifically an Intelbras MHDX 1108 8-channel HDCVI recorder with firmware/web from July 2021. It is exposed for remote viewing via port-forward 37777, the standard installer practice for mobile-app access.
**Owner:** A Claro Virtua cable subscriber. Attribution **low**. The typical owner is a small shop, clinic, condominium or a home installed by a local CCTV integrator.
**Business type:** A micro/SMB or residential with a professional install.
**Posture:** Risky: a DVR on the Internet, ~5-year-old firmware, Dahua-family auth-bypass history (KEV), plain HTTP (credentials in the clear apart from the JS-side hashing), and the legacy ActiveX plugin. Clock skew. Camera footage and privacy (LGPD) exposure, and botnet recruitment (Mirai variants target Dahua/Intelbras).
**Sales signals:** Medium technical signal, weak commercial one (small buyer). Rules: `dahua_dvr_web` exists OR `port == 37777` OR `http.favicon.hash` in the Dahua/Intelbras hash list → "CCTV exposed". Use `http.headers.last-modified` as a **firmware-age proxy** for embedded web UIs.
**Fit:** Poor for a direct enterprise sale. It could be a channel lead for an MSP or integrator, or matter if attributed to a chain or franchise.

---

## Record 9 — 123.57.146.205:21116/udp — Self-hosted RustDesk rendezvous/ID server (hbbs) on Alibaba Cloud, Beijing

| Key | Value | Meaning / inference |
|---|---|---|
| data | `:\x02\x10\x01` | The raw protobuf reply. |
| opts.raw | 3a021001 | **Decoded protobuf: field 7 (len 2) → inner field 2 varint 1**, i.e. `RendezvousMessage.register_peer_response { request_pk: true }`. The server answered Shodan's RegisterPeer heartbeat by asking for the peer's public key, which is what a live hbbs does. |
| port / transport | 21116 / udp | Default RustDesk hbbs ID/rendezvous port (TCP 21115–21119 usually sit alongside it). |
| hostnames / domains | [] | |
| location | Beijing, BJ, CN | Aliyun cn-beijing. |
| org / isp / asn | Aliyun Computing Co., LTD / Hangzhou Alibaba Advertising / AS37963 | Cloud. The same AS as Record 4. |
| os | null | |
| product | RustDesk | Correct, but it means the *server*, not a client. |
| cpe / cpe23 / cpe23_hash | cpe:/a:rustdesk:rustdesk (version-less) / cpe:2.3:a:rustdesk:rustdesk / -228337940 | No version, so no CVEs. |
| udp.fp / raw | u1_64_df,tos40: TTL 50 (64), DF, TOS 0x40, IP-ID 0x9d34; UDP length 12 (8 header + 4 payload), checksum 0x6b32 | Linux. |
| _shodan | module **rustdesk-heartbeat**, region eu, crawler 7f43fd5d… (same as Record 2), id 4d7a1fed… | A dedicated probe exists, so Shodan hunts these servers specifically. |
| hash / ip | -1763806543 / 2067370701 | Identical for all hbbs, so not useful for clustering. |

**Identification:** A self-hosted RustDesk ID/relay infrastructure, the open-source TeamViewer/AnyDesk alternative popular with Chinese SMB IT and MSPs. It is also widely abused by tech-support scammers and threat actors because it is self-hostable and has no vendor telemetry.
**Owner:** An Aliyun tenant. Attribution **low**. The likely operator is a company IT team or MSP running their own remote-support platform.
**Business type:** SMB or MSP (it serves many endpoints).
**Posture:** Running your own remote-access server is legitimate, but if `-k` key enforcement is not set, anyone can register and relay through it. It is a high-value target: compromising it means remote access to every managed endpoint. Version unknown.
**Sales signals:** Medium. "Organisation runs its own remote-access infrastructure" is a good conversation opener (remote-access governance). Rule: `_shodan.module == 'rustdesk-heartbeat'` OR `product == 'RustDesk'` → "self-hosted RMM". Combine it with any other attributable service on the same IP.
**Fit:** A plausible SMB/MSP buyer, but also plausibly malicious infrastructure. It needs threat-intel screening before outreach.

---

## Record 10 — 221.180.211.98:3306 — Not MySQL: a Wangsu (ChinaNetCenter) CDN/edge nginx node (Shenyang PoP) on China Mobile that answers anything with HTTP 400

| Key | Value | Meaning / inference |
|---|---|---|
| data | `HTTP/1.1 400 Bad Request`, `Server: nginx`, Date 01:00:57 GMT (correct clock), Content-Length 2408, Connection close, **`x-ws-request-id: 6b08d649_PS-SHE-01RDH201_17373-38881`**, then a styled 400 page "Error Times: Fri, 27 Nov 2026 …" | **`x-ws-request-id` is the request-ID header of Wangsu Science & Technology (网宿, ChinaNetCenter CDN).** `PS-SHE-01RDH201` reads as the node name for a **SHE = Shenyang** PoP (Liaoyang is next to Shenyang). The 400 page with orange "400" and "Error Times" is Wangsu's branded error template. **The banner is truncated** at 1079 chars (Content-Length says 2408). |
| opts | {} | |
| port | 3306 | The MySQL probe got HTTP back. This is a CDN edge listening on many ports, not a database. |
| hostnames / domains | [] | |
| location | Liaoyang, LN, CN | |
| org / isp / asn | China Mobile Communications Group / AS9808 | The CDN node sits in China Mobile's network (Wangsu colocates edges inside carrier networks). |
| os | null | |
| product | nginx | Technically true (Wangsu's edge is nginx-derived), but it misleads: the operator is the CDN. |
| cpe / cpe23 / cpe23_hash | cpe:/a:f5:nginx / cpe:2.3:a:f5:nginx / -1725627573 | No version, so no CVEs. |
| tcp.fp / raw | t1_64_m39_10_MNNSNW_df,id0: TTL 50 (64), window 56940 (= 39×1460), MSS 1460, SACK, WS 10 | Linux with a large WS, a tuned server stack, consistent with a CDN. |
| link | Ethernet or modem | |
| _shodan | module mysql, region eu, crawler 487814a7…, id a61212c9… | Note module=mysql but there is **no `http` sub-object** even though the reply is HTTP. The parser mismatch loses data (title, hashes). |
| hash / ip | 1402217059 / 3719615330 | |

**Identification:** A Wangsu CDN edge server. The customer content behind it is unknown.
**Owner:** Wangsu (CDN) inside China Mobile. Attribution of the *CDN* is **high** (from the header), and of any end customer **none**.
**Business type:** CDN infrastructure.
**Posture:** Not applicable to a buyer.
**Sales signals:** None. Rule to suppress it: `data` contains `x-ws-request-id` (and similarly `cf-ray`, `x-amz-cf-id`, `x-akamai`, `x-cache: … cloudfront`, `via: … varnish`/`x-swift-*` for Alibaba CDN, `x-tt-trace` …). Also suppress when the protocol module ≠ the detected protocol (port 3306 + `data` starting with `HTTP/`).
**Fit:** Noise (CDN infrastructure).

---

# Batch-level analysis

## (a) Recurring patterns
1. **`org` names the ISP or cloud in 10/10 records.** Hetzner, Aliyun ×2, VNPT, HiNet, Claro, SoftBank, RailTel, China Mobile and ACE. Not a single record names the end business, and no record has a real customer domain. `hostnames` are generic PTRs (`dedi5925.your-server.de`, `static.vnpt.vn`, `…hinet-ip.hinet.net`, `b18f4419.virtua.com.br`, `softbank…bbtec.net`) or **vendor names from default certs** (`www.draytek.com`).
2. **Remote-access and management planes dominate:** VNC (4), RustDesk (9), router admin (6), DVR (8), SSH (3), SNMP (5), SMB (7) and an exposed DB (2). These are the high-value exposures for ransomware and botnets.
3. **Embedded devices send local time labelled as GMT** (DrayTek +7 h, Intelbras −3 h). That is clock/timezone misconfiguration, and it gives a free country/timezone hint.
4. **Hosts on cloud ranges (Aliyun ×2, Hetzner) are unattributable from one banner.** Every one of them needs an IP-level pivot (other ports, passive DNS).
5. **Only 1 of 10 records has `vulns`, and that one is probably a false positive.** The two records with real, likely vulnerable firmware (DrayTek 2025, Intelbras/Dahua 2021) have no `vulns` because of missing or wrong CPEs.

## (b) Hidden signals a naive reader (product / vulns / org) would miss
- **Wrong CPE means no vulns.** DrayTek's CPE is `angular.js`, so its vulns are empty despite a KEV-heavy vendor. Intelbras and RustDesk have no CPE or version. Hetzner MariaDB's CPE version string is polluted with the distro suffix. **Absence of `vulns` is not evidence of safety.**
- **The version and firmware age are hidden in other fields:** `draytek_vigor.build_time`, `fwver` inside `http.html`, `http.headers.last-modified`/`etag` epoch (Dahua 2021-07-10), and `snmp.engine_time` (276 days without a reboot).
- **The HTML leaks business size:** the DrayTek login page exposes `wannum=7`, three enabled WANs including fiber, WAN uptime and VPN tunnel counts, all unauthenticated. Multi-WAN plus VPN means a real business.
- **Protocol details carry ownership:** NTLMSSP in `smb.raw` gives the hostname, domain/workgroup and real build. A workgroup (domain == host) means no AD, i.e. a tiny org. SNMP `engineid_data` gives the OUI and therefore the vendor (00:60:B9 = NEC Platforms) when `product` only says "NEC Corporation". `opts.raw` from MySQL gives the connection counter (brute-force pressure). The RustDesk protobuf proves a live server.
- **CDN and proxy fingerprints in headers:** `x-ws-request-id` → Wangsu, so the "nginx on 3306 in China Mobile" is a CDN, not a company.
- **Default artefacts show lack of care:** the unedited DrayTek "Welcome Message" template, the default self-signed vendor cert, `Server: Server`, and HSTS sent over plain HTTP.
- **`product` and `devicetype` can be plainly wrong:** "Linksys WRT45G dropbear router" for a hardened modern OpenSSH. `os` says "Windows 10" for Windows 11. `product` is a vendor name for SNMP.
- **Hostnames polluted by certificates:** `www.draytek.com` appears as a hostname and domain of a Vietnamese router.
- **Honeypot and proxy hints:** an optionless 8192-window SYN-ACK (VNC on Aliyun), an empty MQTT banner (ACE), and the SMB "MYCOMPUTER" + SMB1-on-Win11 + "verified" SMBGhost on an unaffected build.

## (c) Most and least useful keys
**(i) Company attribution:**
- Most useful (in principle): `ssl.cert.subject.O/CN` + SAN, `hostnames` (**after** filtering generic PTR patterns and vendor-default cert names), `http.title`/`http.html` (custom login banners and welcome text), and the NTLMSSP names in `smb.raw`. In this batch none of them named a business. That fact is itself a key finding: single-banner attribution will fail for most SMB/residential lines.
- Moderately useful: `isp` + `hostnames` pattern (static vs dynamic PTR tells business line from consumer line), and `location` for regional targeting.
- Least useful: `org` (always the carrier/cloud), `asn`, `hash`, `_shodan.*`, `ip`.

**(ii) Need for security:**
- Most useful: `port` + `_shodan.module` (exposure class), protocol sub-objects (`smb.smb_version`, `snmp.versions`, `mysql.authentication_plugin`, `ssh.kex.*`, `ssl.versions`), vendor-specific version keys (`draytek_vigor.build_time`, `dahua_dvr_web.*`, `version`), `http.favicon.hash`/`http.title` for device-family detection, and `http.headers.last-modified` as an age proxy.
- Use with caution: `vulns` (CPE-dependent; it missed 2–3 real risks and gave 1 likely false positive, even with `verified:true`), `product`/`devicetype`/`os` (wrong in 3–4 of 10 records).
- Least useful: `tags` (only "database" and "self-signed"), `link`, `http.robots/sitemap/securitytxt` (always null on devices).

## (d) Data-quality issues
- `org` contains WHOIS free text ("RailTel Corporation is an Internet Service Provider.").
- Wrong `product`/`devicetype` (Record 3); a vendor name as `product` (Record 5); `os` says Windows 10 for build 26200 (Record 7).
- `hostnames`/`domains` contaminated by default certificate SANs (Record 6 `www.draytek.com`).
- CPE errors: a JS library instead of the device (6), distro-suffixed version strings (2), version-less CPEs (4, 9, 10). These cascade into missing or incorrect `vulns`.
- `vulns.*.verified: true` on a CVE whose affected builds exclude the reported OS (7), and the `references` list is duplicated.
- Banner truncated (Record 10: 1079 of 2408 bytes), and an HTTP reply on a mysql module is not parsed into `http.*` (10).
- `hash = 0` for empty banners (1). `uptime` units are minutes but undocumented in the record. `location.area_code` is always null outside the US.
- Device `Date` headers are not normalised (local time labelled GMT). Scan `timestamp` has no timezone suffix.
- `_shodan.ptr = true` even when `hostnames` is empty, so "ptr attempted" ≠ "ptr found".
- Some records lack `link` or `tcp` entirely (UDP records, or an option-less SYN-ACK), so features must handle absent keys, not just nulls.
