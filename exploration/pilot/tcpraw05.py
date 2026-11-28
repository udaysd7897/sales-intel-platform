import json
L=[json.loads(l) for l in open('batches/batch_05.jsonl')]
for n,r in enumerate(L,1):
    t=r.get('tcp') or r.get('udp'); raw=bytes.fromhex(t['raw'])
    tos=raw[1]; tot=int.from_bytes(raw[2:4],'big'); ipid=int.from_bytes(raw[4:6],'big'); fl=raw[6]>>5; ttl=raw[8]; proto=raw[9]
    out=f"r{n} fp={t['fp']} tos=0x{tos:02x} totlen={tot} ipid={ipid} DF={bool(fl&2)} ttl={ttl} proto={proto}"
    if proto==6:
        tcp=raw[12:]  # after checksum, addresses stripped
        off=(tcp[0]>>4)*4; flags=tcp[1]; win=int.from_bytes(tcp[2:4],'big')
        opts=tcp[8:]; i=0; o=[]
        while i<len(opts):
            k=opts[i]
            if k==1: o.append('NOP'); i+=1; continue
            if k==0: o.append('EOL'); break
            ln=opts[i+1]; v=opts[i+2:i+ln]
            o.append({2:'MSS=%d',3:'WS=%d',4:'SACKOK%s',8:'TS%s'}.get(k,'opt%d'%k+'%s') % ((int.from_bytes(v,'big'),) if k in (2,3) else ('',)))
            i+=ln
        out+=f" tcphdr={off}B flags=0x{flags:02x} win={win} opts={o}"
    else: out+=f" rest={raw[10:].hex()}"
    print(out)
