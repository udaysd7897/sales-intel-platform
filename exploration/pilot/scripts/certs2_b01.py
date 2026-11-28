import json,subprocess,struct
R=[json.loads(l) for l in open('batches/batch_01.jsonl')]
for i in (4,6):
    for j,pem in enumerate(R[i-1]['ssl']['chain']):
        p=subprocess.run(['openssl','x509','-noout','-subject','-issuer','-dates','-text'],input=pem.encode(),capture_output=True)
        t=p.stdout.decode(); import re; t='\n'.join(l for l in t.splitlines() if re.search(r'subject=|issuer=|notBefore|notAfter|Public-Key|Signature Algorithm|CA:|DNS:|Not ',l)); print(f"R{i} chain[{j}]:\n{t}{p.stderr.decode()[:300]}")
for i,r in enumerate(R,1):
  for proto in ('tcp','udp'):
    if proto not in r: continue
    h=bytes.fromhex(r[proto]['raw'])
    tos,tot=h[1],struct.unpack('>H',h[2:4])[0]; ipid=struct.unpack('>H',h[4:6])[0]; df=bool(h[6]&0x40); ttl=h[8]
    s=f"R{i} {proto} fp={r[proto].get('fp')} tos={tos:#x} totlen={tot} ipid={ipid} DF={df} ttl={ttl}"
    if proto=='tcp':
        t=h[12:]; off=(t[0]>>4)*4; flags=t[1]; win=struct.unpack('>H',t[2:4])[0]; opts=t[8:]; o=[];k=0
        while k<len(opts):
            kind=opts[k]
            if kind==0: o.append('EOL');break
            if kind==1: o.append('N');k+=1;continue
            L=opts[k+1];val=opts[k+2:k+L]
            o.append('MSS=%d'%int.from_bytes(val,'big') if kind==2 else 'WS=%d'%val[0] if kind==3 else 'SACK' if kind==4 else 'TS' if kind==8 else f'k{kind}');k+=L
        s+=f" tcphdr={off} flags={flags:#x} win={win} opts={o}"
    else:
        s+=f" udplen={struct.unpack('>H',h[12:14])[0]}"
    print(s)
