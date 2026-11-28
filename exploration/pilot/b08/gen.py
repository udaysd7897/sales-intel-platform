import json,re,sys
sys.path.insert(0,'.')
from gloss import G
from spec import S
R=[json.loads(l) for l in open('../batches/batch_08.jsonl')]
def short(v,n=140):
    s=v if isinstance(v,str) else json.dumps(v)
    s=s.replace('\r','').replace('\n','⏎').replace('|','\\|')
    return s if len(s)<=n else s[:n]+f'… ({len(s)} chars)'
def flat(o,p=''):
    if isinstance(o,dict):
        if not o and p: yield p,o
        for k,v in o.items(): yield from flat(v,f'{p}.{k}' if p else k)
    elif isinstance(o,list) and o and all(isinstance(x,dict) for x in o):
        for i,x in enumerate(o): yield from flat(x,f'{p}[{i}]')
    else: yield p,o
missing=[]
for i,r in enumerate(R,1):
    out=[f'| Key | Value | Meaning / inference |','|---|---|---|']
    for p,v in flat(r):
        g=re.sub(r'\[\d+\]','',p)
        gen=G.get(g) or G.get(g.rsplit('.',1)[0]) or ''
        if p.startswith('http.headers.') and not gen: gen='Response header.'
        if p.startswith('ssl.cert.subject.') or p.startswith('ssl.cert.issuer.'): gen=gen or 'Cert DN attribute.'
        if p.startswith('ssl.cert.extensions'): gen=gen or 'X.509 extension.'
        spc=S[i].get(p,'')
        if not spc and not gen: missing.append((i,p))
        lim=60 if p.endswith(('.data','html','chain')) and p not in('data',) else 140
        note = (gen+' ' if gen and not spc else '') + spc if spc else gen
        if spc and gen and not spc.startswith(gen[:20]): note=f'{spc} _[{gen}]_' if len(gen)<90 else spc
        out.append(f'| `{p}` | {short(v,lim)} | {note} |')
    open(f'r{i}_table.md','w').write('\n'.join(out)+'\n')
print('missing',missing)
nospec=[(i,p) for i,r in enumerate(R,1) for p,_ in flat(r) if p not in S[i]]
print('generic-only',len(nospec)); print(nospec)
