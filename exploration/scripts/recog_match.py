"""Apply Rapid7 Recog fingerprints to Shodan records (passive, offline).

Usage: python3 -I recog_match.py <recog_xml_dir> <rows.jsonl> [--show N]
Prints coverage stats: how often Recog identifies a product vs Shodan's own `product`.
"""
import base64, collections, hashlib, json, re, sys
import xml.etree.ElementTree as ET

# Recog "matches" target -> function(record) -> list of strings to test
def _hdr(r, name):
    h = ((r.get("http") or {}).get("headers") or {})
    v = h.get(name)
    return [v] if isinstance(v, str) else (v or [])

def _first_line(r):
    d = r.get("data") or ""
    return d.split("\n", 1)[0].strip()

def _banner_after_code(r, code="220"):
    line = _first_line(r)
    m = re.match(rf"^{code}[ -](.*)$", line)
    return [m.group(1).strip()] if m else []

def _ssh(r):
    line = _first_line(r)
    m = re.match(r"^SSH-\d+\.\d+-(.*)$", line)
    return [m.group(1).strip()] if m else []

def _favicon_md5(r):
    f = ((r.get("http") or {}).get("favicon") or {})
    d = f.get("data")
    if not d:
        return []
    try:
        return [hashlib.md5(base64.b64decode(d)).hexdigest()]
    except Exception:
        return []

def _title(r):
    t = (r.get("http") or {}).get("title")
    return [t] if t else []

def _server(r):
    s = (r.get("http") or {}).get("server")
    return [s] if s else _hdr(r, "server")

def _snmp(r):
    d = (r.get("snmp") or {}).get("description")
    return [d] if d else []

EXTRACT = {
    "http_header.server": _server,
    "http_header.x-powered-by": lambda r: _hdr(r, "x-powered-by"),
    "http_header.cookie": lambda r: _hdr(r, "set-cookie"),
    "http_header.wwwauth": lambda r: _hdr(r, "www-authenticate"),
    "html_title": _title,
    "favicon.md5": _favicon_md5,
    "ssh.banner": _ssh,
    "ftp.banner": lambda r: _banner_after_code(r, "220") if r.get("port") in (21, 2121) or (r.get("_shodan") or {}).get("module", "").startswith("ftp") else [],
    "smtp.banner": lambda r: _banner_after_code(r, "220") if (r.get("_shodan") or {}).get("module", "").startswith("smtp") or r.get("port") in (25, 465, 587) else [],
    "snmp.sys_description": _snmp,
}

def ruby_to_py(p):
    return (p.replace(r"\A", "^").replace(r"\z", r"\Z").replace(r"\h", "[0-9a-fA-F]"))

def load(xml_dir):
    import glob, os
    dbs, bad = [], 0
    for path in glob.glob(os.path.join(xml_dir, "*.xml")):
        root = ET.parse(path).getroot()
        target = root.get("matches")
        if target not in EXTRACT:
            continue
        fps = []
        for fp in root.findall("fingerprint"):
            flags = re.I if "REG_ICASE" in (fp.get("flags") or "") else 0
            try:
                rx = re.compile(ruby_to_py(fp.get("pattern")), flags)
            except re.error:
                bad += 1
                continue
            params = [(int(p.get("pos")), p.get("name"), p.get("value")) for p in fp.findall("param")]
            fps.append((rx, params, fp.findtext("description")))
        dbs.append((target, os.path.basename(path), fps))
    return dbs, bad

def match(dbs, r):
    out = {}
    for target, fname, fps in dbs:
        for s in EXTRACT[target](r):
            for rx, params, desc in fps:
                m = rx.search(s)
                if not m:
                    continue
                for pos, name, value in params:
                    if pos == 0:
                        out.setdefault(name, value)
                    else:
                        try:
                            g = m.group(pos)
                            if g:
                                out.setdefault(name, g)
                        except IndexError:
                            pass
                out.setdefault("_sources", []).append(fname)
                break
    return out

def label(m):
    keys = ["service.vendor", "service.product", "service.version", "hw.vendor", "hw.product", "hw.device", "os.vendor", "os.product", "os.version"]
    return " | ".join(f"{k.split('.')[0][0]}.{k.split('.')[1]}={m[k]}" for k in keys if m.get(k))

if __name__ == "__main__":
    xml_dir, rows = sys.argv[1], sys.argv[2]
    show = int(sys.argv[sys.argv.index("--show") + 1]) if "--show" in sys.argv else 0
    dbs, bad = load(xml_dir)
    print(f"loaded {sum(len(f) for _,_,f in dbs)} fingerprints from {len(dbs)} files ({bad} regex not portable)")
    C = collections.Counter(); src = collections.Counter(); shown = 0
    for line in open(rows):
        r = json.loads(line); C["rows"] += 1
        m = match(dbs, r)
        sp = r.get("product")
        has_recog = any(k in m for k in ("service.product", "hw.product", "os.product", "service.vendor", "hw.vendor"))
        has_ver = any(k in m for k in ("service.version", "os.version", "hw.version"))
        C["shodan_product"] += bool(sp); C["shodan_cpe_with_version"] += any(c.count(":") >= 5 and not c.endswith(":-") and not c.endswith(":*") for c in (r.get("cpe23") or []))
        C["recog_any"] += has_recog; C["recog_version"] += has_ver
        C["recog_only"] += has_recog and not sp
        C["either"] += has_recog or bool(sp)
        if has_recog and m.get("service.cpe23"): C["recog_cpe"] += 1
        for s in set(m.get("_sources", [])): src[s] += 1
        if show and has_recog and shown < show:
            shown += 1
            print(f"  {r.get('ip_str')}:{r.get('port')}  shodan={sp!r}  recog: {label(m)}")
    n = C["rows"]
    print("\n".join(f"{k:26s} {v:6d}  {100*v/n:5.1f}%" for k, v in C.items()))
    print("matches by fingerprint file:", src.most_common())
