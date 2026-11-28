import json,base64,struct
def mmh3(data,seed=0):
    c1,c2=0xcc9e2d51,0x1b873593; h=seed; n=len(data)//4
    for i in range(n):
        k=struct.unpack_from('<I',data,i*4)[0]
        k=(k*c1)&0xffffffff; k=((k<<15)|(k>>17))&0xffffffff; k=(k*c2)&0xffffffff
        h^=k; h=((h<<13)|(h>>19))&0xffffffff; h=(h*5+0xe6546b64)&0xffffffff
    t=data[n*4:]; k=0
    if len(t)>=3: k^=t[2]<<16
    if len(t)>=2: k^=t[1]<<8
    if len(t)>=1:
        k^=t[0]; k=(k*c1)&0xffffffff; k=((k<<15)|(k>>17))&0xffffffff; k=(k*c2)&0xffffffff; h^=k
    h^=len(data); h^=h>>16; h=(h*0x85ebca6b)&0xffffffff; h^=h>>13; h=(h*0xc2b2ae35)&0xffffffff; h^=h>>16
    return h-2**32 if h&0x80000000 else h
L=[json.loads(l) for l in open('batches/batch_05.jsonl')]
for n,r in enumerate(L,1):
    h=r.get('http')
    out=[n]
    if h:
        if h.get('favicon'): out+=['fav',h['favicon']['hash'],mmh3(h['favicon']['data'].encode())]
        out+=['title',h['title_hash'],mmh3(h['title'].encode()),'html',h['html_hash'],mmh3(h['html'].encode()),'server',h.get('server_hash'),mmh3((h.get('server') or '').encode())]
    out+=['data hash',r['hash'],mmh3(r['data'].encode())]
    print(*out)
