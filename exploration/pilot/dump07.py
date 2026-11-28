import json,sys
def short(v,n=300):
    s=json.dumps(v) if not isinstance(v,str) else v
    return s if len(s)<=n else s[:n]+f'...<{len(s)} chars>'
def walk(d,p=''):
    if isinstance(d,dict):
        if not d: print(p,'= {}')
        for k,v in d.items(): walk(v,f'{p}.{k}' if p else k)
    elif isinstance(d,list) and d and any(isinstance(x,(dict,list)) for x in d):
        for i,x in enumerate(d): walk(x,f'{p}[{i}]')
    else: print(p,'=',short(d))
lines=open('batches/batch_07.jsonl').readlines()
for n in map(int,sys.argv[1:]):
    print(f'===== RECORD {n}')
    walk(json.loads(lines[n-1]))
