import json,base64,subprocess,struct
R=[json.loads(l) for l in open('batches/batch_08.jsonl')]
for i,r in enumerate(R,1):
    f=r.get('http',{}).get('favicon')
    if f:
        b=base64.b64decode(f['data']); p=f'decoded/b08_r{i}_favicon.ico'; open(p,'wb').write(b)
        print(i,'favicon',len(b),b[:8].hex())
    s=r.get('screenshot')
    if s:
        b=base64.b64decode(s['data']); p=f'decoded/b08_r{i}_screenshot.jpg'; open(p,'wb').write(b); print(i,'screenshot',len(b))
    ch=r.get('ssl',{}).get('chain')
    if ch:
        for j,c in enumerate(ch):
            p=f'decoded/b08_r{i}_cert{j}.pem'; open(p,'w').write(c)
            out=subprocess.run(['openssl','x509','-in',p,'-noout','-subject','-issuer','-dates','-ext','subjectAltName,basicConstraints'],capture_output=True,text=True)
            print(i,j,out.stdout,out.stderr[:200])
    # tcp raw
    raw=bytes.fromhex(r['tcp']['raw'])
    ihl=(raw[0]&15)*4
    tos=raw[1]; tot=struct.unpack('>H',raw[2:4])[0]; ipid=struct.unpack('>H',raw[4:6])[0]; ff=struct.unpack('>H',raw[6:8])[0]
    ttl=raw[8]; proto=raw[9]
    t=raw[ihl:]
    sp,dp=struct.unpack('>HH',t[:4]); seq,ack=struct.unpack('>II',t[4:12]); off=(t[12]>>4)*4; flags=t[13]; win=struct.unpack('>H',t[14:16])[0]
    opts=t[20:off]; o=[];k=0
    while k<len(opts):
        kind=opts[k]
        if kind==0: o.append('EOL');k+=1;continue
        if kind==1: o.append('NOP');k+=1;continue
        ln=opts[k+1]; v=opts[k+2:k+ln]
        if kind==2:o.append(f'MSS={struct.unpack(">H",v)[0]}')
        elif kind==3:o.append(f'WS={v[0]}')
        elif kind==4:o.append('SACKOK')
        elif kind==8:o.append('TS')
        else:o.append(f'k{kind}')
        k+=ln
    print(i,f'IP tos=0x{tos:02x} len={tot} id={ipid} DF={bool(ff&0x4000)} ttl={ttl} | TCP flags=0x{flags:02x} win={win} hdr={off} opts={o} fp={r["tcp"]["fp"]}')
    if 'ip' in r: print(i,'ip int->', '.'.join(str(x) for x in r['ip'].to_bytes(4,'big')), r['ip_str'])
