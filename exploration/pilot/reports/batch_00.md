# Batch 00 — exhaustive read of 10 Shodan banners

Source: `exploration/pilot/batches/batch_00.jsonl` (10 records, scan window 2026-11-27 00:59–01:06 UTC).
Method: loaded with `python3 -I`, every key walked recursively (`pilot/dump00.py`). I decoded favicons, the DrayTek page images, TCP/UDP raw headers, `opts.raw` payloads, the DNS response and the FortiGate cert chain. Decoded artefacts are in `pilot/decoded/b00_*`. Everything here is passive: I contacted no host.

**Vulns: none of the 10 records has a `vulns` key.** So the CVSS, EPSS, KEV and ransomware fields don't exist for this batch. That matters. Three of the riskiest devices here (FortiGate SSL-VPN, DrayTek WAN admin, Dahua DVR/NVR) have no `vulns` because Shodan's CPEs for them either lack a version (`cpe:/o:fortinet:fortios`) or are missing entirely. A filter like "has vulns" would drop all of them.

---

## Common-key legend (applies to every record; per-record tables give values and record-specific meaning)

| Key | Meaning |
|---|---|
| `ip` / `ip_str` | The IPv4 address as a 32-bit integer and as a dotted string. They are redundant. |
| `port`, `transport` | The service port and L4 protocol. |
| `timestamp` | When Shodan collected the banner (UTC, no TZ suffix). Use it as "now" when comparing against cert dates and HTTP `Date`. |
| `hash` | Shodan's 32-bit (murmur3) hash of `data`, the banner text. It is used to dedupe and to detect banner changes between scans. It is not a security fingerprint. |
| `data` | The raw banner text the probe received (headers for HTTP, the protocol greeting for others). |
| `opts` / `opts.raw` | Module-specific extras. `opts.raw` is a hex dump of the raw response bytes. `{}` means the module stored nothing extra. |
| `org` / `isp` / `asn` | Registry/GeoIP organisation, ISP and BGP origin AS. `org` is usually the netblock name: an ISP or cloud, almost never the end customer. |
| `hostnames` / `domains` | PTR names **plus names Shodan scraped from certs/HTTP**. A non-PTR entry can be the vendor's name (see Record 4). `domains` is the registrable domain of each hostname. |
| `location.*` | GeoIP city, country, region and lat/long. `area_code` is US-only, so it is null everywhere here. |
| `os` | Shodan's OS guess. `null` means it made no guess. |
| `product` / `version` / `info` / `cpe` / `cpe23` / `cpe23_hash` | Shodan's fingerprint result. These are often wrong or version-less (details per record). `cpe23_hash` is a hash of the CPE list, used for grouping. |
| `tags` | Shodan's classifier labels (`honeypot`, `cloud`, `self-signed`, …). Coverage is incomplete. |
| `cloud.*` | Cloud provider, region and service, when Shodan recognises the netblock. |
| `link` | p0f-style link-type guess derived from the MSS. "Ethernet or modem" means MSS 1460. |
| `uptime` | Minutes since boot, estimated from TCP timestamps (Shodan reports minutes). |
| `tcp.fp` / `udp.fp` | Shodan's compact stack fingerprint: `t1_<initialTTL>_<window or tN = N×MSS or mN>_<wscale>_<option order M=MSS S=SACK T=TS N=NOP W=WS>_<flags: df, id0, tos>`. |
| `tcp.raw` / `udp.raw` | Hex of the reply's IP header **with src/dst addresses removed**, then the L4 header **from data-offset/flags onward** (ports and seq/ack removed) plus options. I decoded them by hand per record. |
| `_shodan.id` | UUID of this banner record. |
| `_shodan.crawler` | ID of the crawler node that scanned it. |
| `_shodan.region` | Region of the crawler (na/eu). |
| `_shodan.module` | Which probe produced it (`auto`, `https`, `dahua-dvr`, …). |
| `_shodan.options` | Probe options (`{}` = default). |
| `_shodan.ptr` | Whether a PTR lookup was done. It is absent on records 5 and 6. |
| `http.*_hash` | Murmur hashes of `html`, `title`, DOM structure (`dom_hash`), the header set (`headers_hash`), the Server header, robots, sitemap, security.txt and detected components. Use them to cluster identical deployments or pages, e.g. the same appliance login page across thousands of IPs. `0` or `None` means empty or absent. |
| `http.favicon.hash` | mmh3 of the base64 favicon, the classic Shodan pivot (`http.favicon.hash:X`) for identifying a product family. |
| `ssl.jarm` / `ssl.ja3s` | Active TLS-server and passive ServerHello fingerprints. They cluster TLS stacks (e.g. all FortiOS). |
| `ssl.chain_sha256` / `ssl.cert.fingerprint.*` | Cert identities. Pivot on them to find other IPs with the same cert. |

---

## Record 0 — 60.205.134.118:7634 — Fake "hddtemp" responder on an Aliyun ECS host; Shodan-tagged honeypot (noise)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1020102262 / 60.205.134.118 | Aliyun Beijing range. |
| port / transport | 7634 / tcp | The hddtemp daemon's default port. |
| timestamp | 2026-11-27T01:06:11 | Scan time. |
| data | `hddtemp\n\t: \x12\x04:  \n\t: : \x05 …` (hex `68646474656d700a093a2012…`) | **Not a real hddtemp reply.** Real hddtemp returns `\|/dev/sda\|MODEL\|38\|C\|`. This is the word "hddtemp" followed by control-byte junk in a templated `\t: ` layout. It is a synthetic, protocol-shaped response, typical of honeypots that answer on every port. |
| hash | 783054385 | Banner hash. |
| opts | {} | No raw bytes stored. |
| product | hddtemp | Shodan matched on the literal word. Wrong in spirit: there is no real hddtemp here. |
| os | null | No guess. |
| org / isp / asn | Aliyun Computing Co., LTD / Hangzhou Alibaba Advertising / AS37963 | Alibaba Cloud. This is a cloud tenant, not a business identity. |
| hostnames / domains | [] / [] | No PTR. |
| location.* | Beijing, CN, BJ, 39.9075/116.397, area_code null | Generic Beijing centroid. Typical for cloud IPs and meaningless for the owner. |
| tags | ['honeypot'] | Shodan's own honeypot classifier fired. |
| tcp.fp | t1_128_8192_-_-_tos14 | Initial TTL 128, window 8192, **no TCP options at all**, TOS 0x14. |
| tcp.raw | `4514 0028 0600 0000 53 06 009c \| 50 12 2000 414d 0000` | IPv4, TOS 0x14, len 40, **IP-ID 0x0600**, TTL 83 (=128−45), proto TCP; data-offset 5 (no options), flags SYN+ACK, window 8192. A real Windows host would send MSS/WS/SACK options. An option-less SYN-ACK points to a userland/raw-socket responder or a SYN-proxy. **The same IP-ID 0x0600 and window 8192 appear in Record 5**, suggesting the same software. |
| _shodan.* | ptr True, options {}, module hddtemp, id 1592e755…, crawler cdd92e2d…, region eu | The dedicated hddtemp module was used. |

1. **What it is:** a honeypot/deception service imitating hddtemp. Evidence: malformed `data`, the `honeypot` tag, and a stack with no TCP options.
2. **Owner:** unknown Aliyun tenant. Attribution confidence: **none/low**.
3. **Business type:** likely a researcher or threat-intel sensor operator. Not a customer.
4. **Posture:** not applicable. It is a decoy.
5. **Sales signals:** none. It is a negative signal. Rule: `'honeypot' in tags` leads to exclusion. Also add `data` not matching the expected protocol grammar for `_shodan.module`.
6. **Fit:** noise (honeypot).

---

## Record 1 — 139.59.19.60:50011 — vsftpd 3.0.5 FTP server on a DigitalOcean Bangalore droplet, on a non-standard port

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 2335904572 / 139.59.19.60 | DigitalOcean BLR1. |
| port / transport | 50011 / tcp | **A non-standard port for FTP.** Probably either "security by obscurity" or the passive-range/control port of a container. |
| timestamp | 2026-11-27T01:02:44 | |
| data | `220 (vsFTPd 3.0.5)\r\n` | A genuine vsftpd greeting. 3.0.5 is the current release (Ubuntu 22.04/24.04 package), so it is not outdated. |
| opts.raw | `323230…0d0a` | Hex of the same greeting. |
| hash | -1264071599 | |
| product / version | vsftpd / 3.0.5 | Correct. |
| cpe / cpe23 | cpe:/a:vsftpd:vsftpd:3.0.5 | Correct, versioned. No known CVEs apply, which is why there is no `vulns`. |
| os | Unix | Generic. The stack (below) says Linux. |
| org / isp / asn | DigitalOcean, LLC / same / AS14061 | Cloud host. Says nothing about the customer. |
| cloud.provider / region / service | DigitalOcean / in-ka / null | `service` null = plain droplet (no managed-service mapping). |
| tags | ['cloud'] | |
| hostnames / domains | [] | No PTR set. Default DO droplets have none. |
| location.* | Doddaballapura, IN, KA, 13.2257/77.575, area_code null | The DO BLR1 datacenter location (north of Bangalore). |
| link | Ethernet or modem | MSS 1460. |
| tcp.fp | t1_64_t45_7_MSTNW_df,id0,tos20 | Linux: initial TTL 64, window = 45×MSS, WS 7, option order MSS,SACK,TS,NOP,WS. |
| tcp.raw | `4520 003c 0000 4000 2f 06 … \| a0 12 fe88 … 020405b4 0402 080a … 01 030307` | TTL 47 (64−17 hops), DF, IP-ID 0. Data-offset 40 bytes, SYN+ACK, window 65160 (=45×1448), MSS 1460, SACK-perm, Timestamps, WS 7. A modern Linux 5.x/6.x kernel. |
| _shodan.* | ptr True, module auto, crawler 1fbfdc1b…, region na | The `auto` module detected FTP on an odd port. |

1. **What it is:** a stock Linux droplet running vsftpd 3.0.5 (an FTP file-transfer server) on port 50011. Shodan's labels are accurate.
2. **Owner:** an unknown DigitalOcean customer, probably India-based (they chose the BLR1 region). No hostname, cert or HTML. Attribution: **low**.
3. **Business type:** an individual developer, small agency or SMB file-drop. Running plain FTP on a high port is an amateur pattern.
4. **Posture:** *Risky:* FTP sends credentials in cleartext (unless FTPS is forced, which we can't see because no AUTH TLS was probed), the service is internet-exposed, and the odd port is a sign of obscurity instead of controls. *Good:* current vsftpd, a modern kernel, and no anonymous-login banner.
5. **Sales signals:** weak. "Cleartext file-transfer protocol exposed on cloud" is a hygiene signal (`product in {vsftpd, ProFTPD, Pure-FTPd}` AND `port`, and no `ssl` key). It can't be acted on without an owner.
6. **Fit:** low. It is an unattributable cloud tenant. It could become useful if an enrichment pass (reverse DNS history, cert pivot on other ports of the same IP) yields a domain.

---

## Record 2 — 139.9.44.223:8029 — Mislabelled "Sophos SSL VPN" that is really an HTTP service with a Moxa server header returning a JSON "create user ok!" stub; inconsistent fingerprints, probably a honeypot or test API on Huawei Cloud

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 2332634335 / 139.9.44.223 | Huawei Cloud (Guangzhou). |
| port / transport | 8029 / tcp | Non-standard HTTP port. |
| timestamp | 2026-11-27T01:06:14 | |
| data | `HTTP/1.1 200 OK … Server: MoxaHttp/2.2 …` | Minimal headers, Content-Length 54. |
| hash | -45433927 | |
| opts | {} | |
| product | Sophos SSL VPN User Portal | **Contradicted by every raw field.** There is no Sophos title, HTML, cert or TLS. Shodan almost certainly matched on `http.favicon.hash` alone. |
| os | null | |
| uptime | 44637 | ≈31 days since the TCP-timestamp clock reset. |
| http.status | 200 | |
| http.server / headers.server | MoxaHttp/2.2 | The embedded web server used by **Moxa** industrial serial-to-Ethernet servers (NPort) and switches. It makes no sense on a Huawei Cloud VM: no real Moxa device lives in a cloud. It is a spoofed/replayed header. |
| http.headers.date | Fri, 27 Nov 2026 01:06:14 GMT | Matches the scan time, so the clock is in sync. |
| http.headers.content-length / content-type | 54 / text/html | The body is actually JSON served as text/html. |
| http.html | `{"code":200,"message":"create user ok!","data":null}` | A JSON API stub that claims a user was created, in response to a plain `GET /`. Either a careless dev API or a honeypot lure telling bots that "user creation" worked. |
| http.html_hash | 375503917 | Hash of the JSON stub. Pivot to find identical stubs elsewhere (honeypot fleet detection). |
| http.title / title_hash | null / null | No `<title>`. |
| http.favicon.data | 1150-byte ICO, 16×16 32-bpp | Decoded to `decoded/b00_r2_favicon.png`. **It is an orange ring with an orange teardrop/comet mark.** No Sophos branding is visible (Sophos's current mark is a blue shield/"S"). I could not positively identify it. Shodan's product label probably comes from this hash being in its Sophos (UTM/Astaro-era user-portal) favicon list. |
| http.favicon.hash | 1045696447 | The value that drove the "Sophos" label (inferred). |
| http.favicon.location | http://139.9.44.223:8029/favicon.ico | Served from the default path. |
| http.robots / robots_hash | null / null | No robots.txt. |
| http.sitemap / sitemap_hash | null / null | None. |
| http.securitytxt / _hash | null / null | None. |
| http.redirects | [] | No redirect. |
| http.location | / | Path fetched. |
| http.host | 139.9.44.223 | Host header used (bare IP, so no SNI/vhost info). |
| http.components / components_hash | {} / 0 | No tech detected. |
| http.dom_hash / headers_hash / server_hash | -2006505642 / -837354126 / -26211915 | Clustering hashes. |
| org / isp / asn | Huawei Public Cloud Service / Huawei Cloud Service data center / AS55990 | Cloud. |
| hostnames / domains | ecs-139-9-44-223.compute.hwclouds-dns.com / hwclouds-dns.com | A Huawei-generated ECS PTR. Gives no tenant name. |
| location.* | Guangzhou, CN, GD, 23.117/113.25, area_code null | Cloud region. |
| link | Ethernet or modem | |
| tcp.fp | t1_64_t30_7_MSTNW_df,id0 | Linux. |
| tcp.raw | `4500 003c 0000 4000 2e 06 … \| a0 12 a9b0 … MSS1460 SACK TS NOP WS7` | TTL 46 (64−18), window 43440 = 30×1448. A standard Linux kernel, **not** a Moxa RTOS. |
| _shodan.* | ptr True, module auto, crawler 3124f652…, region na | |
| (missing) | no `cloud` key, no `tags` | **Data quality issue:** a Huawei Cloud IP is not tagged `cloud`, while DO and AWS IPs are. |

1. **What it is:** a Linux VM on Huawei Cloud serving a JSON stub with a Moxa `Server` header and a favicon Shodan maps to Sophos. **Three mutually incompatible identities** (Sophos VPN, Moxa ICS device, JSON REST API) on one cloud VM is a classic multi-persona honeypot signature. A careless dev mock server is the less likely alternative. Shodan's `product` is wrong.
2. **Owner:** an unknown Huawei Cloud tenant. Attribution: **none**.
3. **Business type:** researcher, honeypot operator, or a developer's test box.
4. **Posture:** not meaningful.
5. **Sales signals:** none. Detection rule for exclusion: `cloud ASN` AND (`http.server` names an embedded/ICS/hardware vendor (Moxa, HP-iLO, Hikvision…) OR `product` names an appliance) leads to "implausible combo" and a honeypot-suspect flag. Shodan did **not** tag it.
6. **Fit:** noise (probable honeypot).

---

## Record 3 — 185.238.238.190:37777 — Dahua DVR (CCTV recorder), very old firmware 2.616 (~2015–2016), exposed on the Dahua private protocol via a small Polish WISP

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3119443646 / 185.238.238.190 | |
| port / transport | 37777 / tcp | The Dahua DVRIP proprietary management/streaming port. This is the port Dahua clients (SmartPSS, DMSS) use, and botnets brute-force it. |
| timestamp | 2026-11-27T01:02:20 | |
| data | `Dahua DVR:\n  Firmware Version: 2.616.0000.0` | Shodan's rendering of the binary reply. |
| opts.raw | `b4 00 00 58 0d 00 00 00 08 00 … 32 2e 36 31 36 2e 30 30 30 30 2e 30 00` | A DVRIP reply: `0xB4` header byte (login/info reply), 0x58 length field. Then the ASCII `2.616.0000.0`. Sent before authentication, so it is an unauthenticated version disclosure. |
| hash | -1035867278 | |
| product / version | Dahua DVR / 2.616.0000.0 | Correct family. There is no model (the reply didn't include one). |
| (no cpe) | — | So Shodan can't attach CVEs, hence no `vulns`. |
| dahua | {} | Dahua module's structured fields are empty: no serial or model returned, unlike Record 8. |
| os | Linux 3.x | From the stack fingerprint. Consistent with Dahua's HiSilicon Linux. |
| org / isp / asn | LUKASZ KUZMINSKI trading as RADIO-NET / same / AS207221 | A **sole-trader local wireless ISP** (WISP) in Oława, Lower Silesia. The org is the ISP, not the DVR owner. |
| hostnames / domains | [] | No PTR. Small ISPs often don't set one. |
| location.* | Oława, PL, region 02 (Dolnośląskie), 50.9466/17.2926, area_code null | City-level location. Useful for local-SMB targeting. |
| link | Ethernet or modem | |
| tcp.fp | t1_64_m10_2_MNNSNW_df,id0,tos28 | Window = 10×MSS, WS 2, **no timestamps**. An old Linux 2.6/3.x embedded kernel. |
| tcp.raw | `4528 0034 0000 4000 26 06 … \| 80 12 3908 … 020405b4 0101 0402 01 030302` | TTL 38 (64−26), window 14600, MSS 1460, NOP NOP SACK-perm, NOP WS 2. Matches old HiSilicon SDKs. |
| _shodan.* | ptr True, module dahua-dvr, crawler 1fbfdc1b…, region na | Dedicated Dahua probe. |

1. **What it is:** a Dahua-made (or Dahua-OEM: many brands rebadge Dahua) **DVR for analogue/HDCVI CCTV cameras**. Firmware 2.616.x is the 2015–2016 generation. Evidence: port 37777, the `0xB4` DVRIP reply, the firmware string, and the old Linux stack.
2. **Owner:** a customer of a tiny WISP in Oława. That points to a small local business (shop, warehouse, farm, workshop) or a household with a camera system. Attribution: **low** (city only).
3. **Business type:** micro/small business or home. A WISP link plus a CCTV DVR is very typical of rural/peri-urban premises.
4. **Posture:** *Risky:* ~10-year-old firmware. The 2.6xx generation predates fixes for Dahua's 2017 auth-bypass/credential-disclosure flaws (CVE-2017-7927/7925 class) and the 2021 login bypass (CVE-2021-33044/33045 class), which I am version-matching from memory, not verifying. Port 37777 exposed directly with no VPN. These devices are prime Mirai/brute-force targets, and the camera feeds are privacy-sensitive. *Good:* nothing visible.
5. **Sales signals:** medium need, weak buyer. Rule: `_shodan.module == 'dahua-dvr'` or `port in {37777,37778}` with `product` starting "Dahua", then parse `version` (major < 4, or build date) to get an outdated-firmware flag. But the buyer is likely too small and unidentifiable, so it is better suited to an MSP/ISP-partner channel than direct B2B.
6. **Fit:** low (micro business or home behind a WISP). Not a honeypot: the stack fingerprint and protocol are coherent.

---

## Record 4 — 92.27.141.237:8443 — DrayTek Vigor 2865ax (VDSL + Wi-Fi 6 SMB router), firmware 4.5.2.2_BT, WAN web-admin exposed on TalkTalk business static IP (UK SMB)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1545309677 / 92.27.141.237 | |
| port / transport | 8443 / tcp | The DrayTek HTTPS management port (`webcfg.httpsport: 8443`). This is **the router's admin UI reachable from the internet.** |
| timestamp | 2026-11-27T01:00:44 | |
| data | HTTP 200 headers (CSP with `nonce-draytek`, HSTS, XFO, Permissions-Policy, `Server: Server`) | Hardened header set from DrayTek's newer UI. `Server: Server` is DrayTek's deliberate obfuscation. |
| hash | 548829024 | |
| opts | {} | |
| product | DrayTek Vigor Router | Correct, but no model or version. Shodan missed `fwver` in the HTML. |
| (no version / cpe) | — | So no `vulns` is possible. |
| os | null | |
| tags | ['self-signed'] | The default DrayTek cert. |
| org / isp / asn | Customer Static IPs / TalkTalk Communications / AS13285 | **A TalkTalk *Business* static-IP pool.** A static IP is a business product, so this is a strong SMB indicator. |
| hostnames | `host-92-27-141-237.static.as13285.net`, **`www.draytek.com`** | The first is the PTR (confirms static). The second is **scraped from the cert SAN. It is DrayTek's vendor domain, not the owner's.** This is an attribution trap. |
| domains | as13285.net, draytek.com | Same caveat. `draytek.com` must not be treated as the company. |
| location.* | Blyth, GB, ENG, 55.127/-1.509, area_code null | Blyth, Northumberland. Plausible town-level location for a TalkTalk business line. |
| link | generic tunnel or VPN | From MSS 1400. Actually a PPPoE/VDSL-style WAN with reduced MSS, not a VPN. |
| tcp.fp | t1_255_25600_-_MSNN_- | Initial TTL **255**, window 25600, MSS, SACK, NOP, NOP, no WS/TS, no DF. A **DrayOS proprietary RTOS** stack signature. |
| tcp.raw | `4500 0030 24c6 0000 f8 06 … \| 70 12 6400 … 0204 0578 0402 0101` | TTL 248 (255−7 hops: close to the UK crawler), IP-ID 0x24c6 (non-zero, no DF), window 25600, **MSS 1400**. |
| http.status | 200 | After the redirect. |
| http.redirects[0] | host 92.27.141.237, `302 Found → /weblogin.htm`, location `/` | The first fetch of `/` redirected to the login page. Its CSP allowed `connect-src *.draytek.com.tw`. |
| http.location | /weblogin.htm | The final URL. |
| http.host | 92.27.141.237 | |
| http.title / title_hash | Vigor Login Page / -1486103398 | The DrayTek login page. The title hash clusters all Vigor routers. |
| http.server / server_hash | Server / -439896574 | Obfuscated. |
| http.headers.* | content-length 194576; CSP; X-Content-Type-Options nosniff; X-XSS-Protection; X-Frame-Options SAMEORIGIN; Permissions-Policy (all sensors off); HSTS 1y includeSubdomains; Cache-Control no-store; Expires = Date = 01:00:43 | A good header posture. The Date is 1 s before the scan timestamp, so NTP is in sync. |
| http.html (194 KB) | A Vue.js single-page login (`__name:"LoginPage"`, `OTPage`, `/cgi-bin/wlogin.cgi`, `/send_authcode.cgi`, `/wloginauth.cgi`), base64 username/password POST, CAPTCHA (`sVerifCode`), OTP/2FA page, plus 3 hidden `<textarea>` config blobs | **The pre-auth page leaks the device config** (below). Saved to `decoded/b00_r4_page.html`. |
| ↳ `initWebcfg` | `sysbuild: 'Jan  7 2026 11:53:45'`, `cc: '9'`, `sValidatedCode: ' checked'`, `iValidatedNum: '4'`, `httpsport: 8443`, `url: https://www.draytek.com/` | Firmware build date **2026-01-07** (≈11 months old at scan time). CAPTCHA enabled with 4 digits. |
| ↳ `initSSI` (window.cfg) | **`fwver: '4.5.2.2_BT'`**; `iWan1IsXdsl: 1`; `aryWanLinkUp: [0,1,0,0]`; `aryBwUpTime: ['00:00:00','910:16:05',…]`; `aryDslInfo: [...,'TRAINING']`; `iWireless11AXExists: 1`; `wannum: 6`; `iLTEIndexNum: '3'`, `objLte: {}`, `bQLTE: 0`; `vpn_status: {"L2L":[],"H2L":[]}`; `enAdAuth: 1`; `bUser_mgt: 1`; `iFrmLgErr: 5`; `mode: 3`; `fw_set/fw_rule: '0'`; `issecmodel: 0`; `isfiber: 0`; `csrf: 67a72800…` | Firmware **4.5.2.2** (DrayOS 4.5 branch). `_BT` is a regional/ISP build suffix, consistent with the UK. **WAN1 (VDSL) is down ("TRAINING"); WAN2 is up for 910 h ≈ 38 days**, so the site is running on its secondary/failover WAN. The **Wi-Fi 6 (11ax)** radio is present. No LAN-to-LAN or teleworker VPN tunnels are up. User-management mode is on, with lockout after 5 failed logins. A pre-auth CSRF token is in the page (harmless). |
| ↳ `sArpTbl501` | 96×24 PNG | **The login CAPTCHA image is embedded in the page.** Decoded (`decoded/b00_r4_captcha_big.png`), it reads **"3995"**: clean digits on a plain background, trivially OCR-able. The CAPTCHA gives little brute-force protection. |
| ↳ `sCustomLoginURL` | "Welcome Message … Replace this text with your own message." | **The factory-default welcome text was never customised**, a sign of a set-and-forget install. |
| ↳ `sCustomLoginDesc` | Router Login | Default. |
| ↳ embedded images | favicon ICO (red "D", DrayTek logo); 534×378 PNG sprite; 1-px gradient; two ~20 px UI icons | **The sprite contains the "Vigor2865 Series" and "Vigor2866 Series" banners.** With `issecmodel: 0` the page uses the `login1` sprite row = **Vigor2865 Series**. Combined with the 11ax flag, this gives a **Vigor 2865ax**. |
| http.favicon.hash / location | 396447408 / `data:image/x-icon` | A DrayTek favicon pivot. It is an inline data-URI, so `favicon.data` is absent. |
| http.html_hash / dom_hash / headers_hash | 710015018 / 1560467873 / 1036696369 | html_hash varies per device (csrf and uptime embedded), so cluster on dom_hash/title_hash instead. |
| http.components / components_hash | HSTS (Security) / -1458108667 | The same components_hash as Record 9 (both HSTS-only). |
| http.robots / sitemap / securitytxt (+hashes) | all null | Absent. |
| ssl.cert.subject / issuer | C=TW, ST=HsinChu, L=HuKou, O=DrayTek Corp., OU=DrayTek Support, CN=Vigor Router (identical) | **Self-signed DrayTek default.** No owner identity. |
| ssl.cert.extensions | extendedKeyUsage = serverAuth; subjectAltName = `www.draytek.com` | The SAN is the vendor domain (source of the bogus hostname). |
| ssl.cert.issued / expires / expired | 2026-07-08 / 2027-08-09 / False | The cert was regenerated **2026-07-08**, ~4.5 months before the scan. Probably a factory reset/firmware upgrade or auto-regen. It is valid. |
| ssl.cert.serial / version / sig_alg | 12266719673643804279 / 2 (=X.509 v3) / sha256WithRSA | |
| ssl.cert.pubkey | RSA 2048 | Fine. |
| ssl.cert.fingerprint.sha1/sha256 | 8c25991e… / daa7df36… | Per-device cert, so the hash pivot finds this device across IP changes. |
| ssl.chain / chain_sha256 | 1 cert / daa7df36… | Leaf only. |
| ssl.cipher | TLSv1.3, TLS_AES_256_GCM_SHA384, 256 bits | Modern. |
| ssl.versions | [] | **Not enumerated.** It does not mean "none". Legacy TLS support is unknown. |
| ssl.tlsext | 43 supported_versions, 51 key_share | TLS 1.3 ServerHello extensions. |
| ssl.handshake_states | single ClientHello → finished | No HelloRetryRequest (contrast with Record 9). |
| ssl.jarm / ja3s | 29d3fd00029d29d00042d43d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb / 6c2811f7… | A DrayOS-TLS cluster fingerprint. |
| ssl.acceptable_cas / alpn / ocsp | [] / [] / {} | No client-cert auth, no ALPN, no OCSP stapling. |
| ssl.trust.revoked / browser | False / None | Not browser-trusted (self-signed). |
| _shodan.* | ptr True, module https, crawler cdd92e2d…, region eu | |

1. **What it is:** a **DrayTek Vigor 2865ax** VDSL2 multi-WAN router/firewall with Wi-Fi 6, firmware **4.5.2.2_BT** built 2026-01-07, with its web admin UI exposed on WAN:8443. Shodan got the family right but missed the model and version that sit in the HTML (`window.cfg.fwver`, the sprite).
2. **Owner:** a UK business on a TalkTalk Business static IP around Blyth, Northumberland. There is no company name in the record. **`www.draytek.com` in hostnames is the vendor, not the owner.** Attribution: **low**. Next step: RIPE `inetnum` lookup on the /32 or /29 (TalkTalk sometimes registers customer assignments with names), or a cert/domain pivot on other ports of the same IP.
3. **Business type:** an **SMB (5–50 staff)**. The 2865ax is DrayTek's flagship SMB VDSL router and very popular with UK small businesses and their IT resellers. Static IP + multi-WAN failover + Wi-Fi 6 fits an office or retail site.
4. **Posture:** *Good:* current-ish firmware (Jan 2026 build), TLS 1.3, strong CSP/HSTS headers, login lockout, CAPTCHA, and 2FA support in the UI. *Risky:* **admin UI exposed to the internet.** DrayTek web UIs have a long run of pre-auth RCE bugs (CVE-2020-8515; the DRAY:BREAK set CVE-2024-41592 and others in 2024; 2025 advisories), several KEV-listed, and the 2025 mass-exploitation/reboot campaigns hit UK Vigors. The **pre-auth page leaks the firmware version, WAN topology, failover state, uptime and Wi-Fi capability.** The CAPTCHA is shipped as an OCR-able image. The default welcome message and default self-signed cert point to no hardening pass after install. The **primary VDSL WAN is down**, so the business is running degraded on backup.
5. **Sales signals: strong.** (a) An internet-facing router admin UI on a business static IP (`product ~ 'DrayTek'` AND `http.title == 'Vigor Login Page'` AND `org/hostnames` contain "static"). (b) A firmware version parseable from `http.html` via regex `fwver:\s*'([^']+)'` and build date `sysbuild:\s*'([^']+)'`, compared against DrayTek's advisory baselines. (c) A default-config fingerprint: `'Replace this text with your own message' in http.html`, `'self-signed' in tags`, `ssl.cert.subject.CN == 'Vigor Router'`. (d) An operational-pain signal: `aryWanLinkUp` / `aryDslInfo` "TRAINING". Pitch: "your router admin is on the internet, here's the version; managed firewall/MDR".
6. **Fit:** **good B2B SMB prospect.** Coherent fingerprints (DrayOS TTL 255, vendor-specific HTML); not a honeypot.

---

## Record 5 — 59.110.229.199:8830 — "Hamster smtpd" deny banner on Aliyun, sharing Record 0's odd TCP stack; probable honeypot or junk responder (noise)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 997123527 / 59.110.229.199 | Aliyun Beijing. |
| port / transport | 8830 / tcp | Not an SMTP port. |
| timestamp | 2026-11-27T01:02:34 | |
| data | `500 Permission denied - closing connection.\r\n` | An SMTP-style 500 rejection. |
| opts.raw | hex of the same | |
| hash | 1623746877 | |
| product / info | Hamster smtpd / Access denied | Hamster is an old (2000s) German Windows Usenet/mail proxy whose default rejects non-local clients with this text. Shodan matched the string. |
| cpe / cpe23 | cpe:/o:microsoft:windows | Inferred from "Hamster runs on Windows", not observed. |
| os | Windows | Same inference. |
| org / isp / asn | Aliyun / Hangzhou Alibaba Advertising / AS37963 | Cloud. |
| hostnames / domains | [] | |
| location.* | Beijing (same centroid as Record 0), area_code null | |
| tcp.fp | t1_128_8192_-_-_tos28 | **Identical shape to Record 0:** TTL 128, window 8192, no options. |
| tcp.raw | `4528 0028 0600 0000 54 06 … \| 50 12 2000 …` | **IP-ID 0x0600 again**, no options, SYN+ACK, window 8192. Same responder software/SYN front as Record 0. Real Windows hosts include MSS/SACK/WS. |
| _shodan.* | **no `ptr` key**, options {}, module auto, crawler 3318df79…, region na | `ptr` is absent (the PTR step was skipped or not recorded). Record 6 has the same crawler and also lacks it. |
| (no tags) | — | Not tagged honeypot, unlike its twin Record 0. |

1. **What it is:** most likely the same kind of multi-port fake-service responder as Record 0: an ancient Windows Usenet proxy on a random high port in Alibaba Cloud, with a stack identical to a tagged honeypot. A real legacy Hamster install is possible but implausible.
2. **Owner:** unknown. Attribution: **none**.
3. **Business type:** n/a.
4. **Posture:** n/a.
5. **Sales signals:** none. Hidden rule: a **cross-record stack fingerprint** (`tcp.fp == 't1_128_8192_-_-_*'` with IP-ID 0x0600 in `tcp.raw`) on a cloud ASN propagates honeypot suspicion from tagged records to untagged ones.
6. **Fit:** noise.

---

## Record 6 — 16.28.82.243:8451 — "HP iLO" on AWS EC2 Cape Town serving an ASUS router "Download Master" page; impossible combo, so a honeypot (noise)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 270291699 / 16.28.82.243 | AWS af-south-1. |
| port / transport | 8451 / tcp | Random high port. |
| timestamp | 2026-11-27T01:05:34 | |
| data | 200 OK, `Server: HP-iLO-Server/1.30`, `Last-Modified: Mon, 11 May 2020`, len 1767 | |
| hash | 786334099 | |
| opts | {} | |
| product | HP iLO | From the Server header. **Impossible on EC2:** iLO is a physical server's baseboard management controller. |
| cpe / cpe23 | jquery (unversioned), `hp:integrated_lights-out:1.30` | Version 1.30 would match old iLO CVEs if Shodan had attached any (it didn't, so no `vulns`). |
| cpe23_hash | 1738092059 | |
| uptime | 27606 | ≈19 days. |
| os | null | |
| tags | ['cloud'] | No honeypot tag. |
| cloud.* | Amazon / af-south-1 / EC2 | |
| org / isp / asn | Amazon Data Services South Africa / Amazon.com / AS16509 | |
| hostnames / domains | ec2-16-28-82-243.af-south-1.compute.amazonaws.com / amazonaws.com | The default EC2 PTR. |
| location.* | Cape Town, ZA, WC, -33.93/18.42, area_code null | |
| link | Ethernet or modem | |
| tcp.fp | t1_255_62643_7_MSTNW_df,id0,tos28 | Linux option order (MSS,SACK,TS,NOP,WS7) but initial **TTL 255** and an **odd window 62643**. Linux defaults to TTL 64, so this was tuned to impersonate an embedded device. |
| tcp.raw | `4528 003c 0000 4000 f4 06 … \| a0 12 f4b3 …` | TTL 244 (255−11), window 0xf4b3 = 62643. |
| http.status / location / host | 200 / / / 16.28.82.243 | |
| http.title / title_hash | Download Master / -1502948498 | **"Download Master" is ASUS routers' built-in download manager app**, not an HP product. |
| http.html | XHTML page with `IE=EmulateIE8`, loads `jquery.js`, JS redirects every user agent to `/downloadmaster/index.asp` | ASUS-router firmware page (`.asp` is the ASUSWRT pattern). Both branches of the mobile/desktop `if` do the same thing. It is a copy of the real ASUS page. |
| http.headers.* | date (in sync), last-modified 2020-05-11, content-length 1767, content-type text/html, server HP-iLO-Server/1.30 | The Last-Modified date was copied from the original device. |
| http.server / server_hash | HP-iLO-Server/1.30 / 1639478484 | |
| http.favicon.data | 1086-byte ICO, 15×16 | Decoded (`decoded/b00_r6_favicon.png`): **a blue ring around three grey horizontal bars.** Consistent with the ASUS Download Master icon, and not HP's logo. |
| http.favicon.hash / location | 1163764264 / /favicon.ico | |
| http.components | jQuery (JS libraries); HP iLO 1.30 (Web servers, Remote access) | Wappalyzer-style detection, fooled by the header. |
| http.components_hash / dom_hash / headers_hash / html_hash | -754856147 / -633290767 / -369474000 / 559765034 | Pivot on html_hash to find more of the same honeypot fleet. |
| http.robots / sitemap / securitytxt (+hashes), redirects | null / [] | |
| _shodan.* | **no ptr**, module auto, crawler 3318df79… (same as Record 5), region na | |

1. **What it is:** a **honeypot**. It mixes an HP iLO Server header with an ASUS-router Download Master page and favicon on an EC2 VM with a TTL-255-tuned Linux stack. Shodan's product/cpe (HP iLO 1.30) is wrong.
2. **Owner:** an AWS tenant (a researcher or deception vendor). Attribution: **none**.
3. **Business type:** n/a.
4. **Posture:** n/a.
5. **Sales signals:** none. Exclusion rule: `cloud.provider` set AND `product`/`cpe` contains a hardware-only product (iLO, iDRAC, IPMI, DVR, router) leads to a honeypot-suspect flag. Also: `http.server` vendor ≠ `http.title`/favicon vendor.
6. **Fit:** noise. Shodan did not tag it.

---

## Record 7 — 90.151.96.210:53/udp — Open recursive DNS on a Rostelecom dynamic-broadband IP, answering with the ISP resolver's ID (CPE DNS forwarder or ISP infra; noise)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1519870162 / 90.151.96.210 | |
| port / transport | 53 / udp | |
| timestamp | 2026-11-27T01:04:11 | |
| data | `Recursion: enabled / Resolver name: 66-EKTB-BB01-DNS-1 / Resolver ID: …` | It answers recursive queries for anyone. |
| opts.raw | DNS message: id 0x34ef, flags 0x8180 (response, RD, **RA**, NOERROR), 1 Q / 1 A; Q = `id.server` TXT **CH**; A = TXT TTL 0 `"66-EKTB-BB01-DNS-1"` | A CHAOS-class identity query. The answer name decodes as region code **66 = Sverdlovsk oblast**, **EKTB = Ekaterinburg**, **BB01 = broadband #1**, DNS-1. That is Rostelecom's regional broadband resolver naming. |
| hash | 528886866 | |
| dns.recursive | True | An open resolver, usable for DNS amplification. |
| dns.resolver_hostname / resolver_id | 66-EKTB-BB01-DNS-1 | See above. |
| dns.software | null | No `version.bind` answer. |
| os / product | null / (absent) | Shodan didn't name a product. |
| org / isp / asn | "Dynamic distribution IP's for broadband services" / PJSC Rostelecom / AS12389 | A **residential dynamic pool**. |
| hostnames / domains | [] | |
| location.* | Yekaterinburg, RU, SVE, 56.85/60.61, area_code null | Consistent with the resolver name. |
| udp.fp | u1_64_df,id0 | Initial TTL 64, DF, IP-ID 0 (Linux). |
| udp.raw | `4500 0056 0000 4000 39 11 10d8 \| 0042 d696` | len 86, DF, TTL 57 (64−7), UDP; UDP length 66, checksum. |
| _shodan.* | ptr True, module dns-udp, crawler a23c78e6…, region eu | |

1. **What it is:** an open recursive DNS on a dynamic consumer IP. Most likely a **home/SOHO CPE router whose DNS forwarder (dnsmasq-like) is exposed on WAN**, relaying to Rostelecom's resolver, which answered the `id.server` query. Less likely: an ISP resolver directly on this address.
2. **Owner:** a Rostelecom residential subscriber. Attribution: **none**.
3. **Business type:** home user.
4. **Posture:** open resolver (amplification/DDoS-reflection abuse, cache-snooping).
5. **Sales signals:** none for B2B. Rule: `org` contains "Dynamic"/"broadband"/"B2C" or `hostnames` contains "dynamic" leads to a residential down-weight. `dns.recursive == True` is a generic hygiene flag, useful for ISP-abuse reporting, not sales.
6. **Fit:** noise (residential/ISP). Also a sanctions/region consideration for a Western vendor (RU).

---

## Record 8 — 85.221.196.190:37777 — Dahua NVR4X-4KS2 (4K "Lite" network video recorder), firmware 3.210.0002.0, serial exposed, on INEA consumer GPON in Poznań

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 1440597182 / 85.221.196.190 | |
| port / transport | 37777 / tcp | Dahua DVRIP. |
| timestamp | 2026-11-27T00:59:53 | |
| data | `Dahua NVR4X-4KS2: Firmware Version: 3.210.0002.0 Serial Number: 3H0414EPAZC2E2F` | Pre-auth disclosure of model, firmware **and serial**. |
| opts.raw | `b4 00 00 68 0e 00 … "3.210.0002.0." 00` | DVRIP 0xB4 reply. The raw version ends `3.210.0002.0.` (trailing dot), so Shodan trimmed it. |
| hash | 969503585 | |
| product / version | Dahua NVR4X-4KS2 / 3.210.0002.0 | Correct. "NVR4X-4KS2" is Dahua's generic board name for the NVR41xx/42xx-4KS2 Lite 4K series (4/8/16-ch). |
| dahua.serial_number | 3H0414EPAZC2E2F | The device serial. It identifies the unit (warranty, P2P cloud ID on Dahua devices = serial, so it is an abuse vector for P2P access). |
| (no cpe / vulns) | — | |
| uptime | 4314 | ≈3.0 days since boot (a recent power cycle). |
| os | null | |
| org / isp / asn | GPON B2C / INEA sp. z o.o. / AS13110 | **B2C** = INEA's consumer fibre pool. |
| hostnames / domains | c196-190.icpnet.pl / icpnet.pl | INEA's generic customer PTR. |
| location.* | Poznań, PL, region 30 (Wielkopolskie), 52.41/16.93, area_code null | |
| link | Ethernet or modem | |
| tcp.fp | t1_64_t20_-_MST_df,id0 | Linux, window 20×MSS, timestamps, **no window scaling**. Embedded Linux. |
| tcp.raw | `4500 0038 0000 4000 38 06 … \| 90 12 7120 … MSS1460 SACK TS` | TTL 56 (64−8), window 28960. |
| _shodan.* | ptr True, module dahua-dvr, crawler a23c78e6…, region eu | |

1. **What it is:** a **Dahua NVR (network video recorder for IP cameras)**, Lite 4K "4KS2" series, firmware 3.210 (circa 2018–2019 generation). Evidence: the DVRIP reply, model string, and serial.
2. **Owner:** an INEA consumer-fibre subscriber in Poznań: a household or a micro-business (shop or small office on a residential plan). Attribution: **low**.
3. **Business type:** home / micro.
4. **Posture:** *Risky:* old firmware (pre-dates fixes for the 2021 Dahua auth-bypass class, CVE-2021-33044/33045, version-matched from knowledge), 37777 exposed to the internet, serial leaked (the P2P ID), and cameras behind it are privacy-sensitive. *Good:* none visible.
5. **Sales signals:** weak for B2B (consumer plan). Rule: `org` matches `B2C|Dynamic|residential` gives a down-weight. Dahua + outdated firmware is an "exposed CCTV" flag that suits an ISP/MSP channel.
6. **Fit:** low/noise (consumer). Coherent fingerprints; not a honeypot.

---

## Record 9 — 186.86.124.125:10443 — Fortinet FortiGate-60F SSL-VPN portal (S/N FGT60FTK21012037), factory certificate, ~mid-2024 firmware build, on a Claro/Telmex Colombia cable line (SMB branch)

| Key | Value | Meaning / inference |
|---|---|---|
| ip / ip_str | 3126230141 / 186.86.124.125 | |
| port / transport | 10443 / tcp | The common custom FortiGate **SSL-VPN** port (moved off 443). |
| timestamp | 2026-11-27T01:02:39 | |
| data | 200 OK, ETag `"83-6642a980"`, CSP, XFO, X-XSS, nosniff, HSTS; followed by Shodan's Fortinet summary | |
| hash | -2135548570 | |
| opts | {} | |
| product | Fortinet FortiGate-60F | Correct (from the cert CN prefix FGT60F). |
| cpe / cpe23 | cpe:/o:fortinet:fortios (**no version**) | So **no `vulns`**, despite FortiOS SSL-VPN being among the most-exploited KEV surfaces. |
| cpe23_hash | -779809698 | |
| fortinet.device / model / serial_number | FortiGate-60F / FGT60F / FGT60FTK21012037 | The serial comes from the default cert CN. "TK21" fits a 2021 manufacture, consistent with the cert issue date. |
| uptime | 4941 | ≈3.4 days since reboot. Possibly a recent firmware change, crash or power event. |
| os | null | |
| org / isp / asn | Telmex Colombia S.A. / same / AS14080 | Claro Colombia. The ISP, not the customer. |
| hostnames / domains | dynamic-ip-18686124125.cable.net.co / cable.net.co | **A dynamic cable IP**. An SMB on a cable plan; it may change IP. |
| location.* | Bogotá, CO, DC, 4.61/-74.08, area_code null | |
| link | Ethernet or modem | |
| tcp.fp | t1_64_65535_14_MSTNW_- | TTL 64, window 65535, WS 14, **no DF, non-zero IP-ID**. FortiOS stack. |
| tcp.raw | `4500 003c 34de 0000 3b 06 … \| a0 12 ffff … MSS1460 SACK TS NOP WS14` | TTL 59 (64−5). |
| http.status / location / host | 200 / / / 186.86.124.125 | |
| http.html | `<script>if(window!=top)… top.location="/remote/login";</script>` | **`/remote/login` is the FortiGate SSL-VPN web portal**. This proves SSL-VPN is enabled and exposed. |
| http.html_hash | -1454941180 | The standard FortiGate SSL-VPN landing stub. Clusters all of them. |
| http.title / title_hash | null / null | |
| http.server / server_hash | null / null | FortiOS sends no Server header. |
| http.headers.etag | `"83-6642a980"` | 0x83 = 131 bytes (= content-length). **0x6642a980 = 1715644800 = 2024-05-14 00:00 UTC**, the file mtime baked into the firmware image. It points to a **FortiOS build from ~May 2024 (7.2.8 / 7.4.4 era, inference)**, ~2.5 years old at scan time, missing all 2025–2026 FortiOS fixes. |
| http.headers.date | Fri, 27 Nov 2026 **00:37:43** GMT | The scan was at 01:02:39, so the **device clock is ~25 min slow**. NTP is likely not configured or failing (it breaks log correlation and cert/OTP validation). |
| http.headers.* (others) | content-length 131, accept-ranges bytes, CSP (`script-src … 'unsafe-eval' 'unsafe-inline'`), HSTS 1y, XFO SAMEORIGIN, X-XSS, nosniff, content-type text/html | Vendor default headers. |
| http.components / components_hash | HSTS / -1458108667 | |
| http.dom_hash / headers_hash | -1830446565 / -856167962 | |
| http.favicon | (absent) | None fetched. |
| http.robots / sitemap / securitytxt (+hashes), redirects | null / [] | |
| ssl.cert.subject | C=US, ST=California, L=Sunnyvale, O=Fortinet, OU=FortiGate, **CN=FGT60FTK21012037**, email support@fortinet.com | **The factory per-device cert.** The admin never installed their own cert, so VPN users click through warnings. No customer domain. |
| ssl.cert.issuer | O=Fortinet, OU=Certificate Authority, CN=fortinet-subca2001 | Fortinet's private factory CA. Not browser-trusted. |
| ssl.cert.issued / expires / expired | 2021-01-29 / **2056-01-19** / False | The 35-year factory validity. Issued at manufacture. |
| ssl.cert.serial / version / sig_alg | 2252974 / 2 (v3) / sha256WithRSA | |
| ssl.cert.pubkey | RSA 2048 | |
| ssl.cert.extensions | subjectKeyIdentifier; authorityKeyIdentifier (→ fortinet-ca2, serial 0x2001); basicConstraints critical CA:FALSE; keyUsage critical digitalSignature | **No SAN.** |
| ssl.cert.fingerprint sha1/sha256 | ec56308e… / 4144db33… | A stable device ID across IP changes (this is a dynamic IP, so track by this). |
| ssl.chain (3) / chain_sha256 | leaf → fortinet-subca2001 (2016–2056, RSA 2048) → fortinet-ca2 root (2016–2056, **RSA 8192**, self-signed) | Decoded in `decoded/b00_r9_cert{0,1,2}.pem`. |
| ssl.cipher | TLSv1.3 / TLS_AES_256_GCM_SHA384 / 256 | |
| ssl.versions | [] | Not enumerated. Legacy TLS support is unknown. |
| ssl.tlsext | [43, 51, 43, 51, 0] | Duplicated because of a **HelloRetryRequest** (see handshake). Also server_name. |
| ssl.handshake_states | client hello → server hello → write CCS → **second client hello** → … finished | HRR: the server rejected the client's first key-share group. A FortiOS TLS-config trait, useful for fingerprinting. |
| ssl.jarm / ja3s | 2ad2ad16d2ad2ad00042d42d000000a5308aa908d3edc2392a602b7adac57a / f2a6a59f… | FortiOS TLS cluster. |
| ssl.acceptable_cas / alpn / ocsp | [] / [] / {} | |
| ssl.trust.revoked / browser | False / None | |
| _shodan.* | ptr True, module https-simple-new, crawler 487814a7…, region eu | |

1. **What it is:** a **FortiGate-60F** (an entry-level NGFW for small offices and branches), with **FortiOS SSL-VPN web portal exposed on 10443**. Firmware build ~May 2024 by ETag (inferred). Shodan's product is correct, but the CPE has no version, so there is no vulns enrichment.
2. **Owner:** an unknown business in Bogotá on a Claro cable connection. There is no domain anywhere (factory cert, generic PTR). Attribution: **low**. It is trackable over time via the cert sha256 or serial even if the IP changes.
3. **Business type:** an **SMB (≈10–50 users) or a branch office**. A 60F is bought and licensed by businesses, usually installed by a Fortinet partner. Cable instead of dedicated fibre points to a smaller budget.
4. **Posture:** *Risky:* the SSL-VPN portal is internet-exposed. FortiOS SSL-VPN has had repeated KEV-listed, ransomware-used pre-auth bugs (CVE-2018-13379, CVE-2022-42475, CVE-2023-27997, CVE-2024-21762, plus 2025 issues; Fortinet itself has deprecated SSL-VPN tunnel mode in favour of IPsec in 7.6.x). The firmware appears ~2.5 years old. It uses the factory cert (users trained to click through warnings → MITM-able). The clock is 25 min off (no NTP). A reboot 3 days ago could be patching or instability. *Good:* TLS 1.3, security headers present. The fact that they run a NGFW at all shows some security intent.
5. **Sales signals: strong.** (a) `product ~ 'FortiGate'` AND `'/remote/login' in http.html` gives SSL-VPN exposed. (b) `ssl.cert.issuer.CN ~ '^fortinet-subca'` AND `ssl.cert.subject.CN == fortinet.serial_number` gives a factory cert, i.e. a low-maturity admin. (c) Firmware age from `http.headers.etag` (hex after the dash → epoch → build date), which works even without a version. (d) Clock skew = `timestamp − http.headers.date`; >5 min gives an "unmanaged NTP" flag. (e) A low `uptime`. Pitch: SSL-VPN → IPsec/ZTNA migration, patch management, managed firewall.
6. **Fit:** **good B2B prospect** (once attributed). Coherent FortiOS fingerprints; not a honeypot.

---

## Batch-level analysis

### (a) Recurring patterns
- **There are no `vulns` anywhere.** Every appliance either lacks a CPE (Dahua, DrayTek) or has a version-less CPE (FortiOS). The highest-risk devices therefore look "clean" to a CVE-count scorer.
- **3–4 of 10 are honeypots/decoys** (R0 tagged; R2, R5, R6 untagged). All of them sit on **cloud ASNs** (Aliyun ×2, Huawei, AWS) on random high ports. Honeypots look like the dominant source of "interesting" products on cloud IPs.
- **Real targets live on ISP/access ASNs**: DrayTek (TalkTalk static), FortiGate (Claro cable), Dahua ×2 (WISP, GPON B2C), DNS (Rostelecom dynamic).
- **`org` is never the customer.** It is the ISP/cloud in 10/10. In 5/10 the netblock name encodes the customer *segment* ("Customer Static IPs", "GPON B2C", "Dynamic distribution … broadband").
- **Non-standard ports** everywhere (7634, 50011, 8029, 8443, 8830, 8451, 10443). Products are found by module/protocol, not by port.
- **Vendor-default identity artefacts** (DrayTek default cert + default welcome text, Fortinet factory cert, Dahua serial) recur. They are cheap proxies for "nobody hardened this".

### (b) Hidden signals a naive reader misses
1. **HTML-embedded device config** (DrayTek `window.cfg`): the exact firmware `fwver`, build date, WAN failover state (primary down, 38 days on backup), Wi-Fi 6, VPN tunnel status, and an OCR-able CAPTCHA, all pre-auth. The model is only recoverable from an embedded **sprite image**.
2. **ETag as a firmware clock** (FortiGate `"83-6642a980"` → build 2024-05-14) gives firmware age with no version string.
3. **HTTP `Date` vs `timestamp` skew** (FortiGate −25 min) is an operational-maturity signal.
4. **TCP stack forensics**: TTL 255 + Linux option order + odd window (R6) and identical option-less SYN-ACK with IP-ID 0x0600 across two Aliyun IPs (R0/R5) expose untagged honeypots. TTL 255 + MSS 1400 + no DF identifies DrayOS. WS 14 + no DF identifies FortiOS.
5. **Cross-vendor contradictions** (Moxa header + Sophos favicon + JSON API; HP iLO header + ASUS page/favicon on EC2) are the most reliable honeypot tells, stronger than Shodan's own `honeypot` tag.
6. **Cert-SAN pollution of `hostnames`/`domains`** (`www.draytek.com`) would mis-attribute a UK SMB to the router vendor.
7. **`uptime`** (low = recent reboot) and the **`/remote/login`** stub (SSL-VPN on) are not surfaced in `product`.

### (c) Key usefulness
**(i) Company attribution:** In this batch *nothing* yielded a company name. Most useful in general: `ssl.cert.subject.CN/O` + SAN (but discard vendor defaults: DrayTek, Fortinet), `hostnames` (only PTR-derived, after filtering cert-scraped vendor names), `http.title`/`html`. For segmentation: `org` (netblock naming: static/B2C/dynamic), `location.city`. For persistent identity across dynamic IPs: `ssl.cert.fingerprint.sha256` / `fortinet.serial_number` / `dahua.serial_number`. Least useful: `isp`, `asn`, `hash`, `_shodan.*`, `ip`, `location.lat/long` for cloud.
**(ii) Need-for-security:** Most useful: `product` + `http.html` (SSL-VPN path, embedded fwver), `http.headers.etag`/`date`, `ssl.cert.issuer` (factory/self-signed), `port`/`_shodan.module` (37777, admin UIs), `version` (Dahua). Useful as a filter: `tags`, `tcp.raw`/`tcp.fp` (honeypot and OS sanity), `cloud.*`. Least useful *in this batch*: `vulns` (absent), `cpe` (version-less or inferred), `os` (inferred, e.g. "Windows" from Hamster), `http.components`.

### (d) Data-quality issues
- `product` is wrong in 3/10 (R2 "Sophos", R6 "HP iLO", R0 "hddtemp"), and arguably R5 too.
- `cpe` and `os` are sometimes *inferred* (R5 Windows) rather than observed. CPEs lack versions (R9), so `vulns` is suppressed.
- The `honeypot` tag covers only 1 of ~4 likely honeypots.
- The `cloud` key/tag is inconsistent: present for DO and AWS, absent for Aliyun ×2 and Huawei Cloud.
- `hostnames`/`domains` mix PTR with cert-SAN vendor names (R4).
- `_shodan.ptr` is missing on R5/R6 (same crawler 3318df79), so the schema is not uniform.
- `ssl.versions` is `[]` even on TLS hosts. It means "not enumerated", not "no versions".
- `version` is truncated (R8 raw `3.210.0002.0.`). The DrayTek version and model sit in HTML but are not parsed into `version`.
- `ssl.tlsext` shows duplicates (an HRR artefact), so don't treat it as a set without dedupe.
- `location` for cloud IPs is the provider-region centroid (two Beijing records have identical coordinates).
- `http.html_hash` for DrayTek varies per device (embedded csrf/uptime), so cluster on `title_hash`/`dom_hash` for that family.
