import json
def dec(h):
    b=bytes.fromhex(h); o={}
    o['ver_ihl']=hex(b[0]); o['iplen']=int.from_bytes(b[2:4],'big'); o['ipid']=hex(int.from_bytes(b[4:6],'big'))
    fl=int.from_bytes(b[6:8],'big'); o['DF']=bool(fl&0x4000); o['ttl']=b[8]; o['proto']=b[9]
    t=b[12:20]; off=t[0]>>4; flags=int.from_bytes(t[0:2],'big')&0x1ff
    o['tcp_off']=off*4; o['flags']=hex(flags); o['win']=int.from_bytes(t[2:4],'big')
    opts=b[20:]; i=0; ol=[]
    while i<len(opts):
        k=opts[i]
        if k==0: ol.append('EOL'); break
        if k==1: ol.append('NOP'); i+=1; continue
        L=opts[i+1]; v=opts[i+2:i+L]
        if k==2: ol.append(f'MSS={int.from_bytes(v,"big")}')
        elif k==3: ol.append(f'WS={v[0]}')
        elif k==4: ol.append('SACKOK')
        elif k==8: ol.append(f'TS val={int.from_bytes(v[:4],"big")} ecr={int.from_bytes(v[4:],"big")}')
        else: ol.append(f'opt{k}:{v.hex()}')
        i+=L
    o['opts']=ol; return o
for i,l in enumerate(open('batches/batch_03.jsonl'),1):
    r=json.loads(l); t=r.get('tcp')
    if t: print(i,t.get('fp'),t.get('mptcp'),dec(t['raw']))
    else: print(i,'no tcp; udp=',r.get('udp'))
