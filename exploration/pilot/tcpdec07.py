import json
def dec(h):
    b=bytes.fromhex(h)
    r=dict(ver=b[0]>>4,ihl=b[0]&15,tos=b[1],len=int.from_bytes(b[2:4],'big'),ipid=b[4:6].hex(),flags=hex(int.from_bytes(b[6:8],'big')),ttl=b[8],proto=b[9])
    t=b[12:]  # src/dst/ports/seq/ack stripped
    r['tcp_off']=t[0]>>4; r['tcpflags']=hex(t[1]); r['win']=int.from_bytes(t[2:4],'big')
    o=t[8:]; opts=[];i=0
    while i<len(o):
        k=o[i]
        if k==1: opts.append('NOP');i+=1;continue
        if k==0: opts.append('EOL');break
        l=o[i+1];v=o[i+2:i+l]
        name={2:'MSS',3:'WS',4:'SACKOK',8:'TS'}.get(k,k)
        opts.append(f"{name}={int.from_bytes(v,'big') if v and k!=8 else v.hex()}")
        i+=l
    r['opts']=opts;return r
for n,l in enumerate(open('batches/batch_07.jsonl'),1):
    d=json.loads(l)
    t=d.get('tcp') or {}
    if 'raw' in t: print(n,t.get('fp'),dec(t['raw']))
    else: print(n,'no tcp',d.get('udp'))
