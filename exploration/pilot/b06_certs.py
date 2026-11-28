import json,subprocess
recs=[json.loads(l) for l in open('batches/batch_06.jsonl')]
for i,r in enumerate(recs,1):
    s=r.get('ssl')
    if not s: continue
    print('=== REC',i, 'handshake:',s.get('handshake_states'))
    for n,pem in enumerate(s['chain']):
        out=subprocess.run(['openssl','x509','-noout','-text'],input=pem.encode(),capture_output=True).stdout.decode()
        lines=[l for l in out.splitlines() if any(k in l for k in ('subject=','issuer=','notBefore','notAfter','Public-Key','Signature Algorithm','DNS:','CA:','Subject:','Issuer:'))]
        print(' chain',n); print('\n'.join('   '+l.strip() for l in lines[:16]))
