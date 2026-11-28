import json,sys,base64,subprocess
recs=[json.loads(l) for l in open('batches/batch_06.jsonl')]
for i,r in enumerate(recs,1):
    raw=bytes.fromhex(r['tcp']['raw'])
    ihl_ver=raw[0]; tos=raw[1]; tot=int.from_bytes(raw[2:4],'big'); ipid=int.from_bytes(raw[4:6],'big'); fl=int.from_bytes(raw[6:8],'big'); ttl=raw[8]; proto=raw[9]
    t=raw[12:]
    off=t[0]>>4; flags=t[1]; win=int.from_bytes(t[2:4],'big'); opts=t[8:]
    # parse options
    o=[];j=0
    while j<len(opts):
        k=opts[j]
        if k==0: o.append('EOL');j+=1;continue
        if k==1: o.append('NOP');j+=1;continue
        if j+1>=len(opts): break
        L=opts[j+1]; v=opts[j+2:j+L]
        if k==2:o.append(f'MSS={int.from_bytes(v,"big")}')
        elif k==3:o.append(f'WS={v[0]}')
        elif k==4:o.append('SACKOK')
        elif k==8:o.append(f'TS={v.hex()}')
        else:o.append(f'opt{k}:{v.hex()}')
        j+=max(L,2)
    print(i,r['ip_str'],r['port'],f'tos={tos:#x} len={tot} ipid={ipid:#x} DF={(fl>>14)&1} ttl={ttl} proto={proto} tcpoff={off} flags={flags:#x} win={win}',o, r['tcp']['fp'])
