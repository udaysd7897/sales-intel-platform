import json,sys
def walk(o,p=''):
    if isinstance(o,dict):
        if not o: print(p,'= {}')
        for k,v in o.items(): walk(v,p+'.'+k if p else k)
    elif isinstance(o,list):
        if not o: print(p,'= []')
        for i,v in enumerate(o): walk(v,f'{p}[{i}]')
    else:
        s=repr(o)
        if len(s)>int(sys.argv[2]): s=s[:int(sys.argv[2])]+f'...<len {len(s)}>'
        print(p,'=',s)
lines=open('batches/batch_04.jsonl').readlines()
for n in sys.argv[1].split(','):
    print('#### RECORD',n); walk(json.loads(lines[int(n)-1]))
