import json,base64
for n,l in enumerate(open('batches/batch_07.jsonl'),1):
    d=json.loads(l); h=d.get('http') or {}
    f=(h.get('favicon') or {})
    if f.get('data'):
        b=base64.b64decode(f['data'])
        ext='ico' if b[:4]==b'\x00\x00\x01\x00' else 'png' if b[:4]==b'\x89PNG' else 'svg' if b'<svg' in b[:200] else 'bin'
        p=f'decoded/b07_r{n}_favicon.{ext}'; open(p,'wb').write(b); print(n,p,len(b),b[:16])
    if d.get('screenshot'): print(n,'screenshot',d['screenshot'].keys())
