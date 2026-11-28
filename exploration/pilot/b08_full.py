import json,sys
R=[json.loads(l) for l in open('batches/batch_08.jsonl')]
print([ 'vulns' in r for r in R])
print('R2 data:\n',R[1]['data']); print('R2 hs', R[1]['ssl']['handshake_states'])
print('R5 data:\n',R[4]['data']); print(R[4]['ssh']['kex']['kex_algorithms'])
print('R9 data:\n',R[8]['data']); print('R10 data:\n',R[9]['data'])
print('R8 hs', R[7]['ssl']['handshake_states'])
