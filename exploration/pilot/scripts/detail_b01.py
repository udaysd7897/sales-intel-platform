import json,base64,subprocess,sys
R=[json.loads(l) for l in open('batches/batch_01.jsonl')]
print([sorted(r.keys()) for r in R][0])
for i,r in enumerate(R,1):
    print(i, 'vulns' in r, 'screenshot' in r, 'tags' in r, r.get('tags'), len(r.keys()))
print("=== R5 data"); print(R[4]['data'])
print("=== R6 data"); print(R[5]['data'])
print("=== R6 html"); print(R[5]['http']['html'])
print("=== R4 html"); print(R[3]['http']['html'])
print("=== R6 SAN"); print(R[5]['ssl']['cert']['extensions'][9]['data'])
for i in (1,6):
    fav=R[i-1]['http']['favicon']['data']; b=base64.b64decode(fav)
    ext='png' if b[:4]==b'\x89PNG' else 'ico'
    p=f'decoded/b01_r{i}_favicon.{ext}'; open(p,'wb').write(b); print(p,len(b),b[:8])
    if b'Adobe' in b: 
        import re; print(re.findall(rb'xmp[^>]{0,200}',b)[:5]); print(b[40:1200])
