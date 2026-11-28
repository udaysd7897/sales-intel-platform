import json,sys
def walk(o,p,out):
    if isinstance(o,dict):
        if not o: out.append(f"{p} = {{}}")
        for k,v in o.items(): walk(v,f"{p}.{k}" if p else k,out)
    elif isinstance(o,list):
        if not o: out.append(f"{p} = []")
        if all(not isinstance(x,(dict,list)) for x in o):
            s=json.dumps(o); out.append(f"{p} = {s[:600]}{'...(%d)'%len(s) if len(s)>600 else ''}")
        else:
            for i,x in enumerate(o): walk(x,f"{p}[{i}]",out)
    else:
        s=json.dumps(o); out.append(f"{p} = {s[:400]}{'...(len %d)'%len(s) if len(s)>400 else ''}")
for i,l in enumerate(open(sys.argv[1]),1):
    r=json.loads(l); out=[]; walk(r,"",out)
    print(f"===== RECORD {i} ({len(l)} bytes) =====")
    print("\n".join(out))
