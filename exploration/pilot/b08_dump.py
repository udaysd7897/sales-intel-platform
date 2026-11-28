import json,sys
def short(v,n=300):
    s=json.dumps(v) if not isinstance(v,str) else v
    return s if len(s)<=n else s[:n]+f'...<{len(s)} chars>'
def walk(o,p=''):
    if isinstance(o,dict):
        if not o: print(p,'= {}')
        for k,v in o.items(): walk(v,f'{p}.{k}' if p else k)
    elif isinstance(o,list) and o and any(isinstance(x,(dict,list)) for x in o):
        for i,x in enumerate(o): walk(x,f'{p}[{i}]')
    else:
        lim = 300
        if p.endswith(('favicon.data','screenshot.data')): lim=60
        print(p,'=',short(o,lim))
for i,l in enumerate(open(sys.argv[1]),1):
    print(f'\n===== RECORD {i} ({len(l)} bytes) =====')
    walk(json.loads(l))
