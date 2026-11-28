import json,sys
def short(v,n=300):
    s=json.dumps(v,ensure_ascii=False) if not isinstance(v,str) else repr(v)
    return s if len(s)<=n else s[:n]+f'...<len {len(s)}>'
def walk(o,p=''):
    if isinstance(o,dict):
        if not o: print(p,'= {}')
        for k,v in o.items(): walk(v,f'{p}.{k}' if p else k)
    elif isinstance(o,list) and o and any(isinstance(x,(dict,list)) for x in o):
        for i,v in enumerate(o): walk(v,f'{p}[{i}]')
    else:
        n=int(sys.argv[2]) if len(sys.argv)>2 else 300
        if p.endswith('vulns') : n=100
        print(p,'=',short(o,n))
lines=open('batches/batch_03.jsonl').readlines()
walk(json.loads(lines[int(sys.argv[1])-1]))
