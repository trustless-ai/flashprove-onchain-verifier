from pathlib import Path
import json
m,_,_=json.load(open('timing.json'))
items=[
(2,3,'binding','A model claim needs evidence','The service runs outside the chain',['Identify a model and input','Attach proof to a result','Verify on ME Hub'],'The contract checks a specific claim.'),
(5,6,'costs','Data size and verification cost','Bytes and gas describe different costs',['Count the original file bytes','Separate computation from data','Read gas from the receipt'],'A small proof must also be economical to verify.'),
(9,11,'recursion','The outer proof','There are two different verification steps',['Run the Rust verifier','Prove its execution in SP1','Check Groth16 and the digests on chain'],'The contract verifies the outer proof.'),
(13,14,'tokens','Counting outputs','The prompt and the next token change the counts',['Start with 24 prompt tokens','Generate 1,000 more','Include the next token in the proof'],'The 1,024-token request yields 1,001 checked outputs.'),
(15,16,'measurements','What took fourteen hours','Offline work and chain work have different units',['Start with 18.78 MB','Prove verification on one A100','Check 356 bytes on chain'],'The fourteen hours belong to off-chain proving.'),
(18,18,'change','One changed bit','A hash suffix can hide the difference',['Read the last byte','Expand 0x92 in binary','Flip the low bit to obtain 0x93'],'The output digest changes while input and proof stay fixed.'),
(19,21,'decision','Execution and validity','Successful transactions can reject claims',['Read both receipt statuses','Compare valid flags','Check each task state'],'Only the matching claim is accepted.'),
(22,22,'retry','Rejection and replay','Task identity could affect the verdict',['Retry task B','Restore the original digest','Observe a successful read-only check'],'A rejected task remains available.'),
(24,26,'operators','Consistency across operations','A shared value links separate operations',['Compute probabilities','Use the same data in attention','Trace claims in reverse'],'Both operations must agree on the shared probabilities.')]
points=[]
for i,j,name,title,why,steps,goal in items:
 s=round(m[i][0]);points.append(dict(id=name,title=title,why_difficult=why,example=dict(summary=title,steps=steps,outcome=goal),animation=dict(path=f'assets/{name}.mp4',concept=title,static_fallback=f'assets/{name}.jpg'),placement=f'{s//60}:{s%60:02}',takeaway=goal))
Path('../share-coverage.json').write_text(json.dumps(dict(difficult_points=points),indent=2))
