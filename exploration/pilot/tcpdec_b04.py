import json,struct,datetime
L=open('batches/batch_04.jsonl').readlines()
def opts(b):
    out=[];i=0
    while i<len(b):
        k=b[i]
        if k==0: out.append('EOL');break
        if k==1: out.append('NOP');i+=1;continue
        l=b[i+1];v=b[i+2:i+l]
        if k==2: out.append(f'MSS={struct.unpack(">H",v)[0]}')
        elif k==3: out.append(f'WS={v[0]}')
        elif k==4: out.append('SACKOK')
        elif k==8: out.append(f'TS val={struct.unpack(">I",v[:4])[0]} ecr={struct.unpack(">I",v[4:])[0]}')
        else: out.append(f'opt{k}:{v.hex()}')
        i+=l
    return out
for n,l in enumerate(L,1):
    r=json.loads(l)
    for key in ('tcp','udp'):
        if key in r:
            b=bytes.fromhex(r[key]['raw'])
            print(n,key,r[key]['fp'],'| IPlen',struct.unpack('>H',b[2:4])[0],'tos',hex(b[1]),'id',hex(struct.unpack('>H',b[4:6])[0]),'flags/frag',hex(struct.unpack('>H',b[6:8])[0]),'TTL',b[8],'proto',b[9])
            if key=='tcp':
                off=b[12]>>4; fl=b[13]; win=struct.unpack('>H',b[14:16])[0]
                print('   tcp off',off,'flags',hex(fl),'win',win,'opts',opts(b[20:]))
            else:
                print('   udp len,checksum',struct.unpack('>HH',b[12:16]))
# FILETIME
ft=struct.unpack('<Q',bytes.fromhex('302f53010b7edd01'))[0]
print('filetime',datetime.datetime(1601,1,1)+datetime.timedelta(microseconds=ft/10))
