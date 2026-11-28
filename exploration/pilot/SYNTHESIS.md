# Pilot synthesis: 10 agents × 10 rows (100 varied rows)

Each agent read every key of 10 full Shodan records (decoding favicons, certificates, TCP headers and HTML) and wrote a report in `reports/batch_XX.md`. This file merges the 10 reports. Where possible, findings are checked against counts over the first **500,000 rows** of the file.

Cost of the pilot: ~1.16M sub-agent tokens, 10 agents, ~6–8 minutes each.

## 1. What the 100 rows actually were

| Bucket | ~Count | Examples |
|---|---|---|
| **Real business leads** | ~12–15 | City of Newark OH Fire Dept (SharePoint 2010, KEV + ransomware CVE); Carrier i-Vu HVAC server for "St Anthony's MOB II" (medical building); IQVIA Tableau Server (F5 cookie leaks internal IP, cert expiring in 27 days); MediaScalers.com Nextcloud; TAIN Malta (OV cert); DrayTek/SonicWall/FortiGate admin or VPN pages on business static IPs; Grafana 11 on default config; MariaDB on the internet; RDP with NLA off; internal.watchmegrow.com (EOL CentOS 7, cert expiring in 6 days) |
| **Home / consumer** | ~25 | Dahua/Hikvision DVRs on residential lines, Hue bridge, PS5, ASUS/TP-Link/ZTE home routers, game servers |
| **Cloud / CDN / vendor infra** | ~15 | Exchange Online, Cisco Umbrella, Menlo, Apple iCloud, Cloudflare 1.1.1.1, Alibaba WAF pages, Wangsu CDN |
| **Honeypots / decoys / spoofers** | ~10–12 | Mostly on Alibaba/AWS/Huawei clouds; only ~1/3 carried Shodan's `honeypot` tag |
| **Other noise** | rest | Proxy farms, attacker/pentest staging servers, iperf, open resolvers, unidentified devices |

**Takeaway: only ~1 in 8 rows is a usable B2B lead.** The pipeline's first job is subtraction.

## 2. Ten findings that change the design

1. **`org` is almost never the buyer.** Agents found the ISP or cloud provider in ~95% of rows. At scale, 68% of rows have an infra/cloud org and 33% carry the `cloud` key.
   Identity comes from: `ssl.cert.subject.O` (2.3% of rows), certificate CN/SAN, customer-set reverse DNS, **`ntlm.*`** (domain and NetBIOS names), NetBIOS names, page HTML and titles, and `org ≠ isp` combined with an own ASN.
2. **An empty `vulns` doesn't mean safe.** The riskiest devices (Dahua/Hikvision recorders, DrayTek, SonicWall, FortiGate, Domino, PLCs, VNC) usually have **no versioned CPE**, so Shodan matched no CVEs. Only 2.7% of rows have `vulns`. **We need our own product+version → known-exploited mapping.**
3. **A non-empty `vulns` doesn't mean vulnerable.** Agents found many wrong matches:
   - HTTP/2 bugs on servers without HTTP/2
   - musl-only bugs on CentOS
   - Odoo/Django/mutt CVEs on unrelated servers
   - a fake Windows header pulling in 496 CVEs
   - a Grafana CVE that needs a feature flag that's off

   **At scale, 2.2% of rows have a KEV CVE: 79% of all rows with vulns.** So `kev=true` alone hardly tells rows apart. It must be weighted by product relevance and the exposed service.
4. **Honeypots are common and mostly untagged** (1.9% of rows tagged; agents estimate 3× more untagged in cloud ranges). Ways to spot them:
   - brands that contradict each other in one row
   - too many products, titles or CPEs on one port
   - a Windows header with a non-Windows TCP fingerprint
   - identical TCP replies across IPs
   - TTL 255 on "Linux"

   **Without this filter, naive scoring ranks honeypots #1.**
5. **Software age without a CVE list:** `last-modified`, Dahua/FortiGate **ETags that encode build dates**, `draytek_vigor.build_time`, `fwver` in HTML, `snmp.engine_time`, certificate issue dates, the `uptime` key, and default/test pages that reveal an EOL OS.
6. **Signs that nobody runs the device:** the clock is off (`http.headers.date` vs `timestamp`, gaps from 25 minutes to hours), factory or default certificates (`192.168.168.168`, `www.draytek.com`), expired or self-signed certificates, provider-default hostnames, and default pages.
7. **Exposure classes worth more than CVEs:** admin login pages of edge devices (firewalls, VPNs, routers), remote-desktop tools (RDP with NLA off, VNC, RustDesk), databases and message brokers, ICS/building automation (Omron FINS, Carrier i-Vu, Modbus), CCTV recorders, mail servers accepting plaintext auth, SMBv1, and IKE Aggressive Mode or weak DH on VPNs.
8. **Business vs. home can be told from the network name and hostname patterns.** "Customer Static IPs", "Business network", and the company owning its ASN suggest a business. "GPON B2C", "Dynamic…", residential reverse-DNS patterns and cable/DSL ISPs suggest a home.
9. **Shodan's parsed fields are often wrong:**
   - `product` and `cpe` are wrong roughly 30% of the time in the pilot
   - a fake MAC is parsed from certificate text
   - certificate serials are stored as lossy floats
   - only one of several certificate CNs is kept
   - ECDSA keys are labelled "dsa"

   The pipeline should re-derive the key facts from the raw `data`, headers, favicon hash and certificate.
10. **Compliance and ethics filters are needed:** exclude sanctioned countries (e.g. Iran), consumer devices and personal data (e.g. an owner's first name in a PS5 banner). Analysis stays passive.

## 3. Signal catalogue (draft for scoring)

| Group | Signal | Field paths |
|---|---|---|
| Exposure | Edge-device admin or VPN login reachable | http.title/html, favicon.hash, port, product family |
| Exposure | Remote access open (RDP/VNC/RustDesk), RDP without NLA | port, rdp_encryption, vnc |
| Exposure | Database or broker reachable | port 3306/5432/27017/6379/9200/5672, product |
| Exposure | ICS / building automation reachable | port 502/102/9600/47808, html/title |
| Exposure | CCTV recorder reachable | dahua.*, port 37777, favicon.hash, title |
| Exploitability | KEV/ransomware CVE **relevant to the identified product** | vulns.*.kev, ransomware_campaign, epss + product check |
| Staleness | EOL OS/software; firmware build date > N years | headers (server, last-modified, etag), os, html |
| Neglect | Expired, self-signed or factory certificate; clock skew; default page | ssl.cert.*, http.headers.date vs timestamp, html_hash |
| Crypto hygiene | TLS 1.0/1.1, SSLv3, weak DH, IKE aggressive, plaintext auth | ssl.versions, ssl.dhparams, isakmp.*, data |
| Urgency | Certificate expiring within 30 days; new exposure vs previous file | ssl.cert.expires, file-to-file diff |
| Noise filters | Honeypot, cloud/CDN infra, home line, sanctioned country | tags, tcp.fp, org/isp/asn, hostnames, location |
| Identity | Company name/domain | ssl.cert.subject.O/CN/SAN, ntlm.*, netbios, hostnames, html/title |

## 4. Recommended next steps
1. **Write rule-based extractors** for the signals above and run them over the full file. That's the "code checks how common it is" half.
2. **Build the company resolver** (certificate O/CN, NTLM, rDNS, own ASN) and **hand-label ~200 rows** to measure its precision and coverage.
3. **Scale the agent reading only where rules are unsure:** route ambiguous rows (possible honeypot, unknown device, unclear owner) to an LLM classifier. Measure its accuracy against the hand labels and record its cost.
