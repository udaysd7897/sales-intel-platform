import json,base64,struct
recs=[json.loads(l) for l in open('/Users/sid/sales-platform/exploration/pilot/batches/batch_02.jsonl')]
for i,r in enumerate(recs,1):
    raw=bytes.fromhex(r['tcp']['raw'])
    ihl=(raw[0]&15)*4
    ttl=raw[8]; tos=raw[1]; ipid=struct.unpack('>H',raw[4:6])[0]; df=bool(raw[6]&0x40); tl=struct.unpack('>H',raw[2:4])[0]
    t=raw[12:]  # shodan strips src/dst IP, ports, seq, ack
    sp=dp=0; off=(t[0]>>4)*4; fl=t[1]; win=struct.unpack('>H',t[2:4])[0]
    opts=t[8:8+off-20]; o=[];j=0
    while j<len(opts):
        k=opts[j]
        if k==0: o.append('EOL');break
        if k==1: o.append('NOP');j+=1;continue
        L=opts[j+1];d=opts[j+2:j+L]
        if k==2:o.append(f'MSS={struct.unpack(">H",d)[0]}')
        elif k==3:o.append(f'WS={d[0]}')
        elif k==4:o.append('SACKOK')
        elif k==8:o.append('TS')
        else:o.append(f'opt{k}')
        j+=L
    print(i,r['ip_str'],r['port'],f'IPlen={tl} tos=0x{tos:02x} id={ipid} DF={df} TTL={ttl} srcport={sp} dstport={dp} flags=0x{fl:02x} win={win} opts={o}', r['tcp']['fp'])
    fav=r.get('http',{}).get('favicon')
    if fav:
        b=base64.b64decode(fav['data']); ext='ico' if b[:4]==b'\0\0\1\0' else 'png' if b[:4]==b'\x89PNG' else 'bin'
        p=f'/Users/sid/sales-platform/exploration/pilot/decoded/b02_r{i}_favicon.{ext}'; open(p,'wb').write(b); print('  favicon',p,len(b),b[:16])
