import json,sys
recs=[json.loads(l) for l in open('/Users/sid/sales-platform/exploration/pilot/batches/batch_02.jsonl')]
def walk(o,p=''):
    if isinstance(o,dict):
        if not o: print(p,'= {}')
        for k,v in o.items(): walk(v,p+'.'+k if p else k)
    elif isinstance(o,list):
        if not o: print(p,'= []')
        if p.endswith('vulns') : pass
        for i,v in enumerate(o[:40]): walk(v,f'{p}[{i}]')
        if len(o)>40: print(p,'... len',len(o))
    else:
        s=repr(o)
        if len(s)>300: s=s[:300]+f'...<len {len(s)}>'
        print(p,'=',s)
n=int(sys.argv[1])
r=recs[n]
v=r.pop('vulns',None)
walk(r)
if v and 0:
    print('VULNS count',len(v))
    for c,d in v.items():
        print(' ',c,d.get('cvss'),d.get('epss'),d.get('kev'),d.get('ransomware_campaign'),d.get('verified'), str(d.get('summary'))[:80], [k for k in d])
