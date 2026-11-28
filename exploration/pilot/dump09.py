import json,sys
def walk(o,p=''):
    if isinstance(o,dict):
        if not o: print(p,'= {}')
        for k,v in o.items(): walk(v,f'{p}.{k}' if p else k)
    elif isinstance(o,list):
        if not o: print(p,'= []')
        for i,v in enumerate(o): walk(v,f'{p}[{i}]')
    else:
        s=repr(o)
        if len(s)>600: s=s[:600]+f'...<len {len(s)}>'
        print(p,'=',s)
lines=open('batches/batch_09.jsonl').readlines()
for n in map(int,sys.argv[1:]):
    print('#'*20,'RECORD',n); walk(json.loads(lines[n-1]))
