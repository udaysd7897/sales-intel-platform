| Key | Value | Meaning / inference |
|---|---|---|
| `data` | Dahua DH-XVR4104HS-X:⏎  Firmware Version: 4.000.0000001.6⏎  Serial Number: 4E06CA9PAZF64CF | Parsed Dahua DVRIP response: model DH-XVR4104HS-X, firmware 4.000.0000001.6, serial 4E06CA9PAZF64CF - all given to an UNAUTHENTICATED probe. _[Raw banner text Shodan captured (the ground truth; parsed fields below derive from it).]_ |
| `opts.raw` | b400006810000000080000000000000000000000000000000000000000000000342e3030302e303030303030312e3600 | b4 00 00 68 ... "4.000.0000001.6": Dahua DVRIP binary reply (0xb4 = version/info response) carrying the firmware string. _[Hex of the raw binary protocol response (non-text protocols).]_ |
| `port` | 37777 | 37777 - Dahua proprietary DVRIP/"TCP port" for the client app (SmartPSS/DMSS) - exposed via port-forward. _[TCP port the service answered on.]_ |
| `hostnames` | ["cablemodem-200-59-112-193.rawson.sinectis.com.ar"] | cablemodem-200-59-112-193.rawson.sinectis.com.ar - ISP generic PTR: a cable-modem subscriber. _[Reverse-DNS (PTR) and/or cert-derived hostnames; [] = no PTR / none known.]_ |
| `timestamp` | 2026-11-27T01:03:52.543868 | 2026-11-27 01:03:52. _[UTC time Shodan collected this banner (scan time; compare cert dates/uptime against it).]_ |
| `domains` | ["sinectis.com.ar"] | sinectis.com.ar (ISP). _[Registrable domains extracted from hostnames; [] = none.]_ |
| `location.area_code` | null | null. _[US telephone area code; null outside US / unknown (always null in this batch).]_ |
| `location.city` | Rawson | Rawson (Chubut, Patagonia) _[GeoIP city (IP-registry/geo-DB derived, not physical proof).]_ |
| `location.country_code` | AR | AR _[GeoIP ISO country.]_ |
| `location.country_name` | Argentina | Argentina _[GeoIP country name.]_ |
| `location.latitude` | -43.30016 | Rawson _[GeoIP latitude (city centroid, not a street address).]_ |
| `location.longitude` | -65.10228 | Rawson _[GeoIP longitude (city centroid).]_ |
| `location.region_code` | U | U = Chubut _[GeoIP region/state code.]_ |
| `org` | Sinectis S.A. | Sinectis S.A. - Argentine ISP. _[WHOIS org of the IP allocation (often ISP/cloud, not the end user).]_ |
| `isp` | SION S.A | SION S.A - ISP (parent/brand); differs from org = WHOIS vs GeoIP source mismatch. _[ISP owning the netblock per GeoIP/WHOIS.]_ |
| `os` | null | null (embedded Linux, not inferred). _[Shodan OS guess; null = no OS inference made.]_ |
| `product` | Dahua DH-XVR4104HS-X | Dahua DH-XVR4104HS-X - 4-channel penta-brid XVR (analog HD-CVI + IP) DVR for CCTV, entry-level ("Cooper"/HS line). _[Shodan-parsed product name.]_ |
| `hash` | 1358742580 | Banner hash. |
| `ip` | 3359338689 | = 200.59.112.193 _[IPv4 as unsigned 32-bit int (same as ip_str; verified identical).]_ |
| `dahua.serial_number` | 4E06CA9PAZF64CF | Device serial - unique hardware ID; leaked pre-auth (lets an attacker do serial-based password-reset/cloud P2P lookups on some Dahua firmwares). |
| `tcp.fp` | t1_64_t20_5_MSTNW_df,id0 | TTL64 Linux, window = 20 x 1448, WS5. |
| `tcp.raw` | 4500003c000040002d067923a01271204fe40000020405b40402080a0b5fd4a16bd3040b01030305 | Decoded: IPID 0, DF, TTL 45 (19 hops), win 28960, MSS 1460, SACK, TS, WS 5 => embedded Linux 3.x/4.x (Dahua HiSilicon). |
| `_shodan.ptr` | true | PTR resolved (hostnames). _[Shodan performed a PTR lookup (true) - result lands in hostnames.]_ |
| `_shodan.options` | {} | Defaults. _[Crawler options used; {} = defaults.]_ |
| `_shodan.module` | dahua-dvr | dahua-dvr - dedicated Dahua module. _[Shodan probe module that produced the banner.]_ |
| `_shodan.id` | 684272a9-aa6a-4737-af31-af9e27ff4b19 | UUID. _[Unique UUID of this banner record (dedupe key, not host identity).]_ |
| `_shodan.crawler` | 1fbfdc1b0315df33fa363e4b960720395dff69c6 | Node. _[ID (SHA1) of the crawler node that scanned it.]_ |
| `_shodan.region` | na | na. _[Region of the crawler (na/eu).]_ |
| `version` | 4.000.0000001.6 | 4.000.0000001.6 - generic "4.000.0000001.x" build string; does not reveal build date, but this V4 baseline lineage was affected by CVE-2021-33044/33045 (auth bypass, CISA KEV) unless patched; Shodan did NOT attach vulns. _[Shodan-parsed version string.]_ |
| `link` | Ethernet or modem | Ethernet or modem (MSS 1460). _[Link type guessed from TCP MSS (MTU) - e.g. 1460=Ethernet, 1452=PPPoE/DSL.]_ |
| `transport` | tcp | tcp _[L4 protocol.]_ |
| `ip_str` | 200.59.112.193 | 200.59.112.193 _[IPv4 dotted string.]_ |
| `asn` | AS10617 | AS10617 (SION/Sinectis). _[Autonomous system announcing the IP.]_ |
