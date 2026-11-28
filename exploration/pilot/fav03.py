import json,base64,hashlib
for i,l in enumerate(open('batches/batch_03.jsonl'),1):
    r=json.loads(l)
    for key in ('favicon',):
        f=(r.get('http') or {}).get('favicon')
        if f:
            b=base64.b64decode(f['data']); ext='png' if b[:4]==b'\x89PNG' else 'ico' if b[:4]==b'\x00\x00\x01\x00' else 'gif' if b[:3]==b'GIF' else 'svg' if b'<svg' in b[:300] else 'jpg' if b[:2]==b'\xff\xd8' else 'bin'
            p=f'decoded/b03_r{i}_favicon.{ext}'; open(p,'wb').write(b); print(i,p,len(b),b[:16], f['location'])
    if r.get('screenshot'): print(i,'screenshot', r['screenshot'].keys())
