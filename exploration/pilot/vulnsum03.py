import json,collections
lines=open('batches/batch_03.jsonl').readlines()
for i,l in enumerate(lines,1):
    r=json.loads(l); v=r.get('vulns')
    if not v: continue
    keys=collections.Counter(k for x in v.values() for k in x)
    cv=[x.get('cvss') or 0 for x in v.values()]
    ep=sorted(((x.get('epss') or 0,k) for k,x in v.items()),reverse=True)[:5]
    kev=[k for k,x in v.items() if x.get('kev')]
    rw=collections.Counter(str(x.get('ransomware_campaign')) for x in v.values())
    ver=collections.Counter(str(x.get('verified')) for x in v.values())
    bands=collections.Counter('crit' if c>=9 else 'high' if c>=7 else 'med' if c>=4 else 'low' for c in cv)
    yrs=collections.Counter(k.split('-')[1] for k in v)
    print(f'R{i} n={len(v)} keys={dict(keys)}\n bands={dict(bands)} maxcvss={max(cv)} verified={dict(ver)} ransomware={dict(rw)}\n topEPSS={ep}\n KEV({len(kev)})={kev[:40]}\n years={sorted(yrs.items())}')
    for k in kev[:15]: print('   ',k,v[k].get('cvss'),v[k].get('epss'),v[k].get('ransomware_campaign'),v[k]['summary'][:90])
