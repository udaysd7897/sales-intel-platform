# Batch 08 — exhaustive record analysis (10 Shodan banners)

Source: `exploration/pilot/batches/batch_08.jsonl` (scan window 2026-11-27 00:59–01:06 UTC). Passive analysis only; nothing was contacted.
Decoded artefacts: `exploration/pilot/decoded/b08_r*` (favicons, PNG renders, RDP screenshot, PEM certs). Generator scripts: `exploration/pilot/b08/` and `exploration/pilot/b08_*.py`.

**How to read the key tables.** Every key of every record is listed, flattened recursively (`a.b.c`, list-of-object items as `[i]`). Column 3 gives the record-specific inference first; the italic bracket is the generic meaning of that key. Long values are cut, with the full length shown.

**Batch-wide facts (stated once):**
- **No record in this batch has a `vulns` key.** So there are no CVSS, EPSS, KEV or ransomware values to summarise. That does not mean the hosts are safe. Shodan only attaches vulns when it can match a CPE plus version. Records 1 (DrayTek, 2018 firmware) and 3 (Dahua XVR) are very likely vulnerable to known KEV-listed bugs but got no `vulns` because Shodan emitted no versioned CPE for them. Where I name CVEs below, they come from my own knowledge, are version-inferred, and were not tested (the same idea as Shodan's `verified:false`).
- `tcp.raw` format, worked out from the bytes: Shodan stores the IPv4 header **without the source/destination addresses** (12 bytes), then the TCP header **without ports/seq/ack** (it starts at data-offset/flags), then the options. Every record decodes as a SYN-ACK (flags 0x012).
- In `tcp.fp`, `tNN` means the window equals NN × (MSS − 12 bytes of timestamp), the Linux "multiple of MSS" style. I checked this: 45×1448 = 65160 and 45×1440 = 64800.
- `uptime` is in minutes.

---

## Record 1 — 79.132.128.87:8480 — DrayTek Vigor router (SSL-VPN-capable 2860/2925/2926/3900-class) with 2018 firmware, admin web UI exposed over plain HTTP on a moved port

{{TABLE_1}}

**Decoding notes.** Favicon: 639 bytes, but the ICO directory says the image is 1384 bytes. **The favicon is truncated** (header plus part of the palette, no pixel rows), so the render (`decoded/b08_r1_favicon.png`) comes out black and the logo can't be identified visually. The hash 601536689 was computed on this truncated blob. The TCP SYN-ACK has TTL 48 (starting value 64), window 65160, MSS **1308** (the WAN goes through some encapsulation), WS 8 and TOS 0x28. The HTML contains the build string `Jul 16 2018 17:49:46` and the DrayTek copyright. The login form only base64-"encodes" the credentials (`encode()` → fields `aa`/`ab` → `cgi-bin/wlogin.cgi`) and sends them over plain HTTP.

1. **What it is.** A DrayTek Vigor router/firewall's web management login (`http.title` "Vigor Login Page", HTML copyright "DrayTek Corp.", `draytek_vigor.build_time`). The SSL-VPN group selector and admin-LDAP variables point to a business Vigor model with SSL VPN (2860/2925/2926/2952/3900 family). Shodan's `product` is right, but it has no `version` and no `cpe`, so no vulns were matched. The build date is the only version proxy.
2. **Owner.** `org`/`isp` = servinga GmbH, a German hosting company, so this is not the business. There is no hostname, cert or custom text (the welcome message is still the default placeholder). Attribution: **low**. The router is probably a customer's edge device on servinga address space (office uplink or colo). The org is unknown.
3. **Business type/size.** SMB. DrayTek Vigor is a classic SMB/branch-office router in Europe (UK, NL, DE). SSL-VPN plus LDAP admin points to a 10–200-seat office with remote workers.
4. **Posture.** *Bad:* the WAN admin UI is internet-exposed; the firmware build is about 8.4 years old, which predates CVE-2022-32548 (unauthenticated buffer overflow in `wlogin.cgi`, CVSS 10, the exact endpoint this page posts to), the 2024 "DrayBreak" set and CVE-2025-10547. DrayTek bugs are regularly on CISA KEV and used by botnets and APTs. Credentials travel over HTTP with only base64. The CAPTCHA is off. The admin moved the port to 8480 (obscurity, not security). The router rebooted 6.8 days ago. *Good:* X-Frame-Options is set. Nothing else.
5. **Sales signals.** **Strong**: an edge device of a known-exploited vendor, with old firmware and its management plane exposed. Rules:
   - `product ~ "DrayTek"` OR `http.title == "Vigor Login Page"` OR `http.favicon.hash` in the DrayTek set;
   - firmware age = `timestamp − parse(draytek_vigor.build_time)` > 2 years, which maps to a vuln class even when `vulns` is absent;
   - `http.html` contains `wlogin.cgi` and the port has no `ssl` (credentials in cleartext);
   - a non-standard `port` for an admin UI.
   The blocker is attribution: the ISP must be resolved, or the host joined with other services on the same IP.
6. **Fit.** A plausible B2B buyer (an SMB with an unmanaged edge router) but not attributable from this record alone. No honeypot hints: the template is real, the build date is plausible and the uptime is consistent.

---

## Record 2 — 63.231.92.59:443 — Carrier/Automated Logic i-Vu building-automation (HVAC BMS) server for "St Anthony's MOB II" (a medical office building, Denver area), directly on the internet

{{TABLE_2}}

**Decoding notes.** Favicon (5430 bytes, 16×16 and 32×32) rendered to `decoded/b08_r2_favicon.png` / `_fav256.jpg`. **Viewed: a black glossy square with white "i-Vu" lettering**, Carrier's i-Vu BAS logo. Cert (`decoded/b08_r2_cert0.pem`): self-signed RSA-2048, valid 2018-11-18 to 2028-11-17. The DN is made of placeholders `cVuCountry/cVuState/cVuCity/cVuUnit/cVuOrg` plus three CNs: `205.171.3.65`, `63.231.92.59` and `ivu`. Shodan's parsed `subject.CN` keeps only "ivu". The SYN-ACK has window 14480 and MSS 1452, which is an old Linux kernel on PPPoE/DSL.

1. **What it is.** A Carrier i-Vu (Automated Logic WebCTRL-family) building automation system web server, used to control and schedule HVAC and setpoints. Evidence: the favicon logo, cert CN "ivu" with "cVu*" defaults, the `/_common/lvl5/` UI framework (shared by ALC WebCTRL and i-Vu), `cjmaker.js`, the `equip_templates/setpt_graphics/setpointtempindicator.gif` assets, `Server: CJServer/1.1` and the EULA link. Shodan's `product` = CJServer and `cpe` = `oracle:jre` are **misleading**: the real product is Carrier i-Vu and should be `cpe:/a:carrier:i-vu`. The i-Vu version isn't visible.
2. **Owner.** The page names the site "**St Anthony's MOB II**", meaning St. Anthony's **Medical Office Building II**. Together with the Denver geolocation, this very likely belongs to the St. Anthony Hospital campus (Lakewood/Westminster, CO), part of a large health system. It could also be the building's property manager or the HVAC controls contractor that installed it. Attribution: **medium** for "healthcare facility in the Denver area", **low-medium** for which legal entity runs it. CenturyLink is only the DSL carrier.
3. **Business type/size.** Healthcare real estate: an enterprise health system or a medical-office REIT/property manager. The BAS was probably put on its own business DSL line by a controls contractor in about Nov 2018 (the cert issue date is effectively the commissioning date).
4. **Posture.** *Bad:* OT/BMS reachable from the internet (CISA explicitly warns against this). The device holds its public IP itself, since its own cert embeds 63.231.92.59 and the ISP DNS IP, so there is no NAT or firewall in front. The cert is self-signed with untouched vendor placeholders. TLS 1.1 is enabled and TLS 1.3 is missing. The clock is about 56 minutes off (no NTP). The install is roughly 8 years old. There are past advisories for WebCTRL/i-Vu (e.g. ICSA-17-234-01, and 2024 open-redirect/XSS issues; from my knowledge and version-dependent). The page leaks the site name. *Good:* HTTPS only, a strong negotiated cipher, Secure+HttpOnly session cookie, password obfuscated client-side, robots "Disallow: /".
5. **Sales signals.** **Very strong and urgent**: exposed building-control OT in a **healthcare** facility, which is regulated and ransomware-targeted. Rules:
   - `http.favicon.hash == -563462974` OR `http.server ~ "CJServer"` OR `http.html ~ "/_common/lvl5/"` → class = BAS/OT;
   - parse the site name from `http.html` (`<span class="bigText">…</span>`);
   - `ssl.cert.subject.*` contains placeholder "cVu" → vendor-default cert;
   - clock skew = `http.headers.date − timestamp` beyond a few minutes → unmanaged device;
   - `ssl.versions` contains "TLSv1.1".
   Feed the extracted site name to an entity resolver (hospital / property manager).
6. **Fit.** **High.** A real organisation with a real, specific weakness. No honeypot hints: the cert dates back to 2018, uptime is 111 days and the clock drift is organic.

---

## Record 3 — 200.59.112.193:37777 — Dahua DH-XVR4104HS-X 4-channel CCTV XVR/DVR, DVRIP port forwarded on a residential cable modem (Rawson, Argentina)

{{TABLE_3}}

**Decoding notes.** `opts.raw` is a Dahua DVRIP binary reply (first byte 0xb4) whose payload holds the ASCII firmware "4.000.0000001.6". There is no HTTP, favicon or cert. The SYN-ACK has TTL 45, window 28960, MSS 1460 and WS 5, which fits embedded Linux.

1. **What it is.** An entry-level Dahua 4-channel penta-brid digital video recorder for CCTV. The proprietary SDK port 37777 is open to the internet, usually for the DMSS phone app. Shodan's product and version fields are right. There is no `cpe`, and therefore no vulns.
2. **Owner.** The PTR `cablemodem-…rawson.sinectis.com.ar` is a residential/SOHO cable subscriber of Sinectis/SION. No name. Attribution: **low**. It could be a home or a small shop in Rawson, Chubut.
3. **Business type/size.** A home user or micro-business (4 cameras, consumer cable line).
4. **Posture.** *Bad:* the DVR protocol is exposed; the model, firmware and serial are leaked pre-auth; the generic V4 firmware lineage is in scope of CVE-2021-33044/33045 (auth bypass, KEV) unless patched; Dahua DVRs are a staple of Mirai-type botnets. *Good:* nothing visible.
5. **Sales signals.** Weak for B2B because of who owns it. Detection is easy: `_shodan.module == "dahua-dvr"` or `port == 37777`, `dahua.serial_number` present, `hostnames` matching `cablemodem|dsl|dynamic|pool`. Better used as an **ISP-level** signal (Sinectis customers with exposed DVRs) or as a negative filter.
6. **Fit.** **Noise for direct sales** (consumer/micro). Not a honeypot: it's a real Dahua response with a plausible serial format.

---

## Record 4 — 46.23.90.224:587 — OpenSMTPD mail-submission server "hermes.mbp.kg" on an OpenBSD VM at OpenBSD Amsterdam, owned by whoever runs mbp.kg (Kyrgyzstan)

{{TABLE_4}}

**Decoding notes.** Chain (`decoded/b08_r4_cert{0,1,2}.pem`): leaf `hermes.mbp.kg` (RSA-2048, LE YR2, 2026-11-12 to 2027-02-10), then YR2, then Root YR (cross-signed by ISRG Root X1). The SYN-ACK has window 16384, options M,N,N,S,N,W6,N,N,T and a random IP ID, which is a textbook OpenBSD fingerprint and matches the `org`. The EHLO line echoes client IP 224.112.45.20, a multicast address, so the scanner's address has been masked.

1. **What it is.** OpenSMTPD (OpenBSD's MTA) on submission port 587 with STARTTLS. It's the outbound/client mail server for the domain mbp.kg. Shodan's product is right. `os` is null even though the TCP fingerprint clearly says OpenBSD.
2. **Owner.** `hostnames`/cert SAN `hermes.mbp.kg`, so the owner is whoever holds **mbp.kg** (a Kyrgyz ccTLD). OpenBSD Amsterdam is only the VM host. Attribution: **medium** to the domain, **low** to the real-world entity (it could be a small org or a personal domain made of initials).
3. **Business type/size.** A self-hosted small org or individual with technical skill. OpenBSD plus OpenSMTPD on a niche VPS host is a deliberate choice by a skilled admin.
4. **Posture.** *Good:* TLS 1.3 with AES-256-GCM, a fresh automated LE certificate, CT-logged, AUTH not offered before STARTTLS, a security-focused OS, a sensible size limit. *Risk:* SMTP is a public brute-force target (normal for 587). No real findings.
5. **Sales signals.** Very weak: a well-run host. Useful only for **attribution**: `hostnames`, `domains` and `ssl.cert.subject.CN` give the owner's domain. It's also a mail-infrastructure fact (the org self-hosts mail, so look at SPF/DMARC later).
6. **Fit.** Low. Small, technically capable, sits outside a typical vendor's market. Not a honeypot.

---

## Record 5 — 177.3.252.148:22 — Debian 12 Linux VPS running patched OpenSSH 9.2p1 (deb12u10) on leased IP space of a tiny hosting reseller (UPHOST)

{{TABLE_5}}

**Decoding notes.** The host key is ECDSA P-256. The SYN-ACK has TTL 40 (24 hops), window 65160 and WS 7, which fits Linux 6.x. HASSH 425d29fe… is stock OpenSSH 9.x.

1. **What it is.** A generic Debian 12 server with SSH open. Shodan's product, version and cpe are correct.
2. **Owner.** UPHOST SOLUTIONS LIMITED (a reseller), and `isp` is a private person's name, so this is a one-person LIR leasing IPs. A LACNIC Brazilian block announced by a RIPE-range ASN means the geolocation (Brasília) is probably wrong. No hostname or cert. Attribution: **none/low**.
3. **Business type/size.** An unknown VPS tenant. Hosts like this are often used for VPN exits, bots or proxies.
4. **Posture.** *Good:* a current Debian security build (after the regreSSHion fix), strict-KEX (Terrapin mitigated), a post-quantum hybrid KEX, no CBC or ssh-rsa/SHA-1 host-key signatures. *Minor:* hmac-sha1 and umac-64 are still offered (defaults). Password authentication can't be determined from the banner.
5. **Sales signals.** None. The rule-level takeaway is that a patched `version` plus `kex-strict-s-v00` in `ssh.kex.kex_algorithms` gives a **positive hygiene** score. `isp` that looks like a person's name, or an `asn` registry that doesn't match the IP block, flags low-value leased space.
6. **Fit.** Noise (anonymous VPS). Not a honeypot as far as I can see (a honeypot would more often fake an older OpenSSH).

---

## Record 6 — 1.0.0.1:80 — Cloudflare's public DNS resolver anycast address (one.one.one.one), HTTP 301 to HTTPS

{{TABLE_6}}

**Decoding notes.** No favicon or cert, because this is port 80. CF-RAY POP `YYZ` (Toronto) against the geolocation Brisbane shows the geolocation is just the registrant's address. The SYN-ACK has TTL 58 and WS 13, which is a tuned edge stack.

1. **What it is.** Cloudflare's 1.1.1.1 resolver service (secondary IP 1.0.0.1), whose web front end redirects to HTTPS. Shodan's fields are correct.
2. **Owner.** Cloudflare, operating it on APNIC-owned address space. Attribution: **high**, but it's infrastructure, not a prospect.
3. **Business type/size.** Global infrastructure provider.
4. **Posture.** Irrelevant; it's well run.
5. **Sales signals.** None. Rules should **exclude** it: `asn == AS13335`, `http.waf` set, `hostnames` contains `one.one.one.one`, or `isp ~ Cloudflare`.
6. **Fit.** Noise (CDN/DNS infrastructure).

---

## Record 7 — 47.110.0.1:443 — Alibaba Cloud edge (SLB / anti-DDoS SYN-proxy) answering with an empty Tengine 404; no tenant behind it

{{TABLE_7}}

**Decoding notes.** The SYN-ACK is synthetic: DF off, a non-zero IP ID, no timestamps or window scaling, SACK_OK followed by 14 NOP padding bytes, window 11520, TTL 81. That pattern comes from a SYN-cookie proxy or load balancer, not an end host. Shodan's `tcp.fp` "t1_128" implies a Windows-like TTL, which is misleading. The record has `_shodan.module` = https but **no `ssl` object**.

1. **What it is.** An Alibaba Cloud ingress (Tengine is Alibaba's nginx fork) with no virtual host configured for bare-IP requests. The `.1` address suggests a gateway or SLB VIP.
2. **Owner.** Alibaba Cloud. Attribution of any tenant: **none**.
3. **Business type/size.** Cloud provider infrastructure.
4. **Posture.** Nothing to assess.
5. **Sales signals.** None. Exclude with: `http.status == 404` AND `http.html_hash == 0` AND `org ~ Aliyun` AND no hostnames.
6. **Fit.** Noise (cloud infrastructure).

---

## Record 8 — 50.116.20.198:443 — ASP.NET Core (Kestrel) JWT-protected DEV API "api-cuanticus-dev.koud.cloud" on a Linode VM (Dallas)

{{TABLE_8}}

**Decoding notes.** Chain (`decoded/b08_r8_cert{0..3}.pem`): leaf ECDSA P-256 (LE YE2, 2026-10-17 to 2027-01-15), then YE2, then Root YE, then ISRG Root X2, cross-signed by X1. **Shodan's `ssl.cert.pubkey.type` = "dsa" is wrong; the key is EC P-256.** The SYN-ACK shows a Linux VM.

1. **What it is.** The development environment of a backend REST API, built with ASP.NET Core and served directly by Kestrel (no reverse proxy). Bearer (JWT/OAuth) auth is required on `/`. Shodan's product (Kestrel) and cpe (asp.net, no version) are right but shallow.
2. **Owner.** **koud.cloud**, probably a small software or cloud consultancy. The name "koud" is Dutch for "cold" (a play on "cloud"), and "Cuanticus" (Spanish-flavoured, "cuántico") reads like a client or product name, which hints at a Latin-American or Spanish-speaking dev shop. Attribution: **medium-high** to the domain koud.cloud, **low** to the legal entity without a WHOIS/website lookup.
3. **Business type/size.** A small dev agency or startup (Linode, a single VM, a dev API on the public internet).
4. **Posture.** *Good:* only TLS 1.2/1.3, a modern ECDSA cert with automated renewal, auth enforced (401 Bearer). *Risk:* a non-production environment is public (dev environments often have weaker auth, debug endpoints or Swagger — check `/swagger` in the future, not here); the Server header discloses Kestrel; Kestrel faces the internet directly with no WAF; the CT log exposes the naming scheme `api-<client>-dev`, so the other client environments are discoverable.
5. **Sales signals.** **Moderate.** A tech SMB with sprawling environments is a fit for AppSec, attack-surface management or cloud posture services. Rules:
   - `hostnames`/`ssl.cert.subject.CN` match `(dev|test|staging|uat|qa)` → exposed non-prod;
   - `http.server == "Kestrel"` with no `http.waf` → app server on the edge;
   - `cloud.provider` set → cloud tenant;
   - then pivot on the domain from `domains` (minus cloud-default domains like `linodeusercontent.com`).
6. **Fit.** **Plausible B2B (SMB tech).** Not a honeypot.

---

## Record 9 — 5.252.167.204:3389 — Freshly provisioned Windows Server 2019 (build 17763) Hyonix VPS "HY-08258" with RDP open, NLA not enforced, Administrator logon screen exposed

{{TABLE_9}}

**Decoding notes.** Screenshot (`decoded/b08_r9_screenshot.jpg`, 1024×800). **Viewed: the Windows logon screen with the default sea-cave/beach Spotlight image and an "Administrator" user tile with a password box.** The X.224 response (`opts.raw`) selected protocol 0x2 (CredSSP) with flags 0x1f. The cert is self-signed `HY-08258.317797`, issued 2026-11-10, i.e. the OS is about 17 days old. The NTLM FILETIME decodes to 2026-11-27 01:02:55, matching the scan. The SYN-ACK has TTL 121 (starting value 128), window 64000, no timestamps, which is a Windows stack.

1. **What it is.** A standalone (workgroup) Windows Server 2019 VPS with RDP. Shodan's product and OS are right.
2. **Owner.** Hyonix (a budget host). The hostname follows Hyonix's default `HY-<id>` scheme, with suffix `.317797`, probably a customer or order ID. There's no company name. Attribution: **none**.
3. **Business type/size.** A rented Windows "RDP VPS", typically used by individuals for bots, trading, scraping or proxies, and sometimes by very small firms.
4. **Posture.** *Bad:* RDP is on the internet, the built-in **Administrator** account is the logon user (the usual brute-force target), NLA isn't required (the screen is visible before authentication), and there's no domain. Patch level is unknown (no UBR). *Good:* no legacy RDP Standard Security/RC4, TLS 1.2 with ECDHE-AES256-GCM, a supported OS (extended support to 2029).
5. **Sales signals.** Technically strong (`port == 3389`, `rdp_encryption.protocols` contains "TLS 1.0, 1.1 or 1.2 Security" = NLA off, `screenshot.text ~ "Administrator"`) but **no buyer**. Score it as risk and drop it at attribution because `org` is a VPS host and `ntlm.netbios_domain_name == ntlm.netbios_computer_name` (workgroup).
6. **Fit.** Noise for B2B. Possibly a short-lived box. It could be a deliberate lure, though nothing indicates a honeypot (real Windows NTLM, a real screenshot).

---

## Record 10 — 102.53.189.170:31337 — 3proxy HTTP proxy with Basic auth on port 31337, residential Maroc Telecom DSL (likely a proxy-farm or compromised/rented home node)

{{TABLE_10}}

**Decoding notes.** The body is 3proxy's verbatim default 407 text. The SYN-ACK has MSS 1452 (PPPoE DSL), window 64800 and WS 10, which is modern Linux.

1. **What it is.** A 3proxy forward proxy that requires credentials, on the "eleet" port 31337. Shodan's product and the `proxy` tag are right.
2. **Owner.** A Maroc Telecom DSL subscriber, with no hostname. Attribution: **none**.
3. **Business type/size.** A home line. This pattern (3proxy, odd high port, auth realm "proxy") is typical of residential-proxy reselling or malware-installed proxies.
4. **Posture.** The proxy itself is protected by authentication. The *existence* of a proxy on a home DSL line on 31337 suggests the device may be compromised or monetised.
5. **Sales signals.** None for B2B. Exclude with: `tags` contains "proxy", or `product ~ 3proxy`, or `port == 31337` on `link == DSL`. Possibly useful for threat-intelligence products.
6. **Fit.** Noise (residential and possibly malicious infrastructure).

---

## Batch-level synthesis

### (a) Recurring patterns
- **Only 2 of the 10 are real business prospects** (R2 healthcare BMS, R8 dev-shop API), plus one unattributable SMB (R1 DrayTek). The other 7 are infrastructure (R6 Cloudflare, R7 Alibaba), anonymous VPSes (R5, R9), consumer or residential devices (R3 DVR, R10 proxy), or a well-run personal or small-org server (R4).
- **`org` is almost never the customer.** It was an ISP, cloud or hosting company in 10 of 10 records. Real identities came only from **HTML text (R2)**, **cert CN/SAN plus hostnames (R4, R8)** and nowhere else.
- **Old management planes on the internet** (R1 router UI, R2 BMS UI, R9 RDP) carry the highest risk, and **none has a `vulns` entry**.
- **Firmware/install age can be inferred without a version string**: `draytek_vigor.build_time` (2018), self-signed cert `issued` (2018 for i-Vu, which acts as the commissioning date), and the RDP cert `issued` (17 days ago, so a fresh VPS).
- **Self-signed certs mark appliances and Windows** (R2, R9). Let's Encrypt marks self-managed modern stacks (R4, R8).

### (b) Hidden signals a naive reader (product/vulns/org) would miss
1. **R2 is a hospital-campus HVAC controller.** Product says "CJServer", cpe says "oracle:jre", org says "CenturyLink". Only the favicon (the i-Vu logo), the `/_common/lvl5/` paths and `<span class="bigText">St Anthony's MOB II</span>` show that it's healthcare OT.
2. **The cert shows the device sits on a bare public IP** (R2 cert CNs include its own WAN IP). Nothing is in front of it.
3. **Clock skew** from `http.headers.date` versus `timestamp` (R2 is about 56 minutes off) signals an unmanaged device with no NTP.
4. **Firmware age** from `draytek_vigor.build_time` (R1) is a vuln proxy when `vulns` is empty.
5. **Credentials in cleartext**: R1's login posts base64 credentials over HTTP on port 8480. You only see this by reading the JavaScript in `http.html`.
6. **NLA off and the Administrator account name leaked** through `rdp_encryption.protocols` plus `screenshot.text` (R9).
7. **Exposed non-production environments**: "dev" in the cert CN (R8), and CT-logged naming schemes enumerate the other client environments.
8. **TCP fingerprint truths**: R4 is OpenBSD although `os` is null; R7 is a middlebox SYN-proxy although `tcp.fp` says TTL 128; MSS 1308/1436 reveal tunnels; MSS 1452 means DSL (`link`).
9. **ISP field holding a person's name, plus a registry mismatch** (R5) marks leased, low-reputation IP space.

### (c) Key usefulness
| Purpose | Most useful | Least useful |
|---|---|---|
| (i) Company attribution | `http.html` (site name, R2), `ssl.cert.subject.CN` / SAN extension / raw `ssl.chain` (R4, R8; the raw chain also holds CNs that Shodan dropped, R2), `hostnames`/`domains` (after removing ISP and cloud default PTRs), `ntlm.*` (useful when AD-joined; here only showed a workgroup) | `org`/`isp` (always the carrier), `location.*` (wrong for anycast R6 and leased space R5), `asn`, `_shodan.*`, `hash`, `ip` |
| (ii) Need for security | Exposed-service class via `port` + `_shodan.module` + `http.title` + `http.favicon.hash`; age proxies (`draytek_vigor.build_time`, `ssl.cert.issued`); `ssl.versions`; `rdp_encryption.protocols`; `screenshot.*`; `http.headers.date` skew; `tags` (self-signed/proxy/cloud) | `vulns` (absent in 10/10, so not usable alone); `ssl.trust.browser` (always null); `ssl.trust.revoked` (always false); `location.area_code` (always null); `http.components` (empty on appliances); `cpe` (wrong for R2) |

### (d) Data-quality issues
- **`vulns` missing everywhere**, including where versioned products are known-vulnerable, because CPE/version extraction is missing (R1 has no cpe, R3 has no cpe).
- **Wrong or shallow product/CPE:** R2 is labelled `CJServer` + `oracle:jre` but is really Carrier i-Vu.
- **Multi-valued DN fields collapsed:** R2's cert has 3 CNs but `ssl.cert.subject.CN` keeps only the last. Parse `ssl.chain` yourself.
- **Wrong key type:** R8 `ssl.cert.pubkey.type` = "dsa" for an ECDSA P-256 key.
- **Cert serials stored as floats** (R4, R8: `5.99e+41`). Precision is lost, so they can't be used as join keys.
- **Truncated favicon** (R1: 639 of 1384 bytes). The favicon hash may differ from hashes of complete captures.
- **Missing TLS block:** R7 module "https" on 443 has no `ssl`. R4 and R9 have `ssl.versions` = [] (not enumerated for STARTTLS/RDP), so "[]" must not be read as "no TLS".
- **The scanner IP is masked or rewritten** (R4 EHLO echo shows multicast 224.112.45.20).
- **GeoIP is unreliable** for anycast (R6 Brisbane vs Toronto POP) and leased blocks (R5).
- **Formatting issues:** duplicated `org`/`isp` strings (R10); `org` and `isp` disagree (R3).
- **Fields that are always empty:** `location.area_code` and `ssl.trust.browser` are always null; `uptime` appears only on some records.
- **Schema varies by module:** for example `tcp.mptcp`, `cloud.*`, `cpe23_hash`, `ssl.kex_groups`, `ssl.jarm` and `ssl.dhparams` appear on only some records. A parser must treat every key as optional.
