import json,subprocess,struct
R=[json.loads(l) for l in open('batches/batch_01.jsonl')]
for i in (4,6):
    for j,pem in enumerate(R[i-1]['ssl']['chain']):
        out=subprocess.run(['openssl','x509','-noout','-subject','-issuer','-dates','-serial','-ext','subjectAltName,basicConstraints'],input=pem.encode(),capture_output=True).stdout.decode()
        print(f"R{i} chain[{j}]:\n{out}")
print("DH prime R4 head", R[3]['ssl']['dhparams']['prime'][:40], 'gen tail', R[3]['ssl']['dhparams']['generator'][-4:])
print("dhparams keys", list(R[3]['ssl']['dhparams'].keys()))
# tcp raw
for i,r in enumerate(R,1):
    for proto in ('tcp','udp'):
        if proto in r:
            h=bytes.fromhex(r[proto]['raw'])
            ihl=(h[0]&15)*4; ttl=h[8]; tos=h[1]; ipid=struct.unpack('>H',h[4:6])[0]; df=bool(h[6]&0x40); tot=struct.unpack('>H',h[2:4])[0]
            s=f"R{i} {proto} tos={tos:#x} totlen={tot} id={ipid} DF={df} ttl={ttl} proto={h[9]} srcIP={'.'.join(map(str,h[12:16]))}"
            if proto=='tcp' and len(h)>=ihl+20:
                t=h[ihl:]; sp,dp=struct.unpack('>HH',t[:4]); off=(t[12]>>4)*4; flags=t[13]; win=struct.unpack('>H',t[14:16])[0]
                opts=t[20:off]; o=[];k=0
                while k<len(opts):
                    kind=opts[k]
                    if kind==0: o.append('EOL');break
                    if kind==1: o.append('NOP');k+=1;continue
                    L=opts[k+1];val=opts[k+2:k+L]
                    o.append({2:'MSS=%d'%int.from_bytes(val,'big'),3:'WS=%d'%(val[0] if val else -1),4:'SACKOK',8:'TS'}.get(kind,f'k{kind}'));k+=L
                s+=f" sport={sp} dport={dp} flags={flags:#x} win={win} opts={o} raw_len={len(h)}"
            print(s)
for i in (2,8):
    print(i, R[i-1]['opts']['raw'])
