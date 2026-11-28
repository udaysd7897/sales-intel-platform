import json,struct
R=[json.loads(l) for l in open('batches/batch_08.jsonl')]
for i,r in enumerate(R,1):
    raw=bytes.fromhex(r['tcp']['raw'])
    tos=raw[1]; tot=struct.unpack('>H',raw[2:4])[0]; ipid=struct.unpack('>H',raw[4:6])[0]; ff=struct.unpack('>H',raw[6:8])[0]; ttl=raw[8]
    t=raw[12:]  # shodan strips src/dst IPs, ports, seq, ack
    off=(t[0]>>4)*4; flags=((t[0]&1)<<8)|t[1]; win=struct.unpack('>H',t[2:4])[0]
    opts=t[8:]; o=[];k=0
    while k<len(opts):
        kind=opts[k]
        if kind in(0,1): o.append('EOL' if kind==0 else 'NOP');k+=1;continue
        ln=opts[k+1]; v=opts[k+2:k+ln]
        o.append({2:lambda:f'MSS={struct.unpack(">H",v)[0]}',3:lambda:f'WS={v[0]}',4:lambda:'SACK_OK',8:lambda:'TS'}.get(kind,lambda:f'k{kind}')()); k+=max(ln,1)
    print(i,f'tos=0x{tos:02x} len={tot} ipid={ipid} DF={bool(ff&0x4000)} ttl={ttl} tcphdr={off} flags=0x{flags:03x} win={win} opts={o} | fp={r["tcp"]["fp"]}')
