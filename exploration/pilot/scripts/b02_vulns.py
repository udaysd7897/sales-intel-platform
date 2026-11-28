import json,sys,collections
recs=[json.loads(l) for l in open('/Users/sid/sales-platform/exploration/pilot/batches/batch_02.jsonl')]
for i,r in enumerate(recs):
    v=r.get('vulns') or {}
    if not v: continue
    cv=[d.get('cvss') or 0 for d in v.values()]
    b=collections.Counter('crit' if c>=9 else 'high' if c>=7 else 'med' if c>=4 else 'low' for c in cv)
    ep=sorted(((d.get('epss') or 0,c) for c,d in v.items()),reverse=True)[:5]
    kev=[(c,d.get('ransomware_campaign')) for c,d in v.items() if d.get('kev')]
    ver=collections.Counter(d.get('verified') for d in v.values())
    keys=collections.Counter(k for d in v.values() for k in d)
    cvv=collections.Counter(d.get('cvss_version') for d in v.values())
    print(i+1,len(v),dict(b),'max',max(cv),'top epss',ep,'KEV',kev,'verified',dict(ver),'cvssver',dict(cvv))
    print('   keys',dict(keys))
    years=collections.Counter(c.split('-')[1] for c in v)
    print('   years',sorted(years.items()))
