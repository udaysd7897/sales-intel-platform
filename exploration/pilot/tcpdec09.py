# Shodan tcp.raw layout (observed): IPv4 header first 12 bytes (no src/dst addrs) + TCP header from data-offset byte (no ports/seq/ack) + options
import json,struct
for n,l in enumerate(open('batches/batch_09.jsonl'),1):
    r=json.loads(l); b=bytes.fromhex(r['tcp']['raw'])
    tos=b[1]; tl=struct.unpack('>H',b[2:4])[0]; ipid=struct.unpack('>H',b[4:6])[0]; ff=struct.unpack('>H',b[6:8])[0]; ttl=b[8]
    t=b[12:]; off=(t[0]>>4)*4; flags=t[1]; win=struct.unpack('>H',t[2:4])[0]
    opts=t[8:]; i=0; o=[]
    while i<len(opts):
        k=opts[i]
        if k==0: o.append('EOL'); break
        if k==1: o.append('NOP'); i+=1; continue
        ln=opts[i+1]; v=opts[i+2:i+ln]
        if k==2: o.append(f'MSS={struct.unpack(">H",v)[0]}')
        elif k==3: o.append(f'WS={v[0]}')
        elif k==4: o.append('SACKOK')
        elif k==8: o.append('TS')
        else: o.append(f'opt{k}')
        i+=max(ln,1)
    print(n,r['tcp']['fp'],f'tos=0x{tos:02x} len={tl} id={ipid} DF={bool(ff&0x4000)} ttl={ttl} tcphdr={off} flags=0x{flags:02x} win={win}',o)
