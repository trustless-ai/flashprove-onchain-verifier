'use strict';
const $$=s=>[...document.querySelectorAll(s)],$=s=>document.querySelector(s);
const {specimen:f,verifyCase}=window.FlashProve;
const short=h=>h.slice(0,10)+'…'+h.slice(-8);
const branches={recorded:{help:'Use the result digest and proof from the published A100 run.',why:'Proof and both digests match.'},changedOutput:{help:'Flip the last bit of the claimed output. Keep the original proof bytes.',why:'Claimed output differs from the proven digest.'},changedProof:{help:'Flip the last bit of the proof. Keep both original claim digests.',why:'The Groth16 verifier rejects the changed proof.'}};
let mode='recorded',generation=0;
function select(m){
  mode=m;generation++;$$('[data-case]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.case===mode)));
  $('#case-help').textContent=branches[mode].help;$('#inp').textContent=short(f.input);$('#out').textContent=short(mode==='changedOutput'?f.changedOutput:f.output);$('#proof-state').textContent='356 B · '+(mode==='changedProof'?'last bit flipped':'original');
  $('#return').textContent='Ready';$('#reason').textContent='Awaiting contract call';$('#result').removeAttribute('data-state');$('#run').disabled=false;$('#run').textContent='Run verifier';
}
$$('[data-case]').forEach(b=>b.onclick=()=>select(b.dataset.case));
$('#run').onclick=async()=>{let rev=++generation;const m=mode;$('#run').disabled=true;$('#run').textContent='Verifying…';$('#return').textContent='Running';$('#reason').textContent='Executing verifier bytecode';await new Promise(r=>setTimeout(r,70));
  try{const {valid}=await verifyCase(m);if(rev!==generation)return;$('#return').textContent=String(valid);$('#reason').textContent=branches[m].why;$('#result').dataset.state=valid?'yes':'no';}
  catch(error){if(rev!==generation)return;$('#return').textContent='Error';$('#reason').textContent='Execution unavailable. Inspect the recorded ME calls below.';console.error(error);}
  finally{if(rev===generation){$('#run').disabled=false;$('#run').textContent='Run again';}}
};
for(const [name,v] of Object.entries({'Input digest':f.input,'Original output':f.output,'Changed output':f.changedOutput,'Program key':f.programKey,'Model commitment':f.commitment})){const p=document.createElement('p'),s=document.createElement('strong'),c=document.createElement('code');s.textContent=name+'  ';c.textContent=v;p.append(s,c);$('#values').append(p)}
select(mode);
const topics={'digest-binding':'Hash the canonical result line to bind the output.','proof-pipeline':'The Rust guest commits public values; SP1 proves execution; the contract checks the proof.','one-bit-control':'The input and proof stay fixed while one bit flips the claimed output digest.'};
$$('[data-topic]').forEach(b=>b.onclick=()=>{const key=b.dataset.topic;$$('[data-topic]').forEach(t=>t.setAttribute('aria-pressed',String(t===b)));$('#lesson-pic source').srcset='assets/'+key+'.png';const img=$('#lesson-pic img');img.src='assets/'+key+'.gif';img.alt=topics[key]});
const canvas=$('#terrain'),cx=canvas.getContext('2d');
const proof=Array.from(f.proof.slice(2).match(/../g),x=>parseInt(x,16));
function plot(){
 const rect=canvas.getBoundingClientRect(),w=rect.width,h=rect.height,r=Math.min(2,devicePixelRatio||1);canvas.width=w*r;canvas.height=h*r;cx.setTransform(r,0,0,r,0,0);cx.clearRect(0,0,w,h);if(!w)return;
 const scale=Math.min(w/540,h/340),ox=w*.53,oy=h*.53;
 const pt=(x,y,z)=>[ox+(x*.84-y*.87)*scale,oy+(x*.29+y*.32-z)*scale];
 const ln=(a,b,col,width=1)=>{cx.beginPath();cx.moveTo(...a);cx.lineTo(...b);cx.strokeStyle=col;cx.lineWidth=width;cx.stroke()};
 for(let i=0;i<=18;i++){const x=(i-9)*14;ln(pt(x,-132,-47),pt(x,132,-47),'#34483b',.65);ln(pt(-132,x,-47),pt(132,x,-47),'#34483b',.65)}
 const pts=proof.map((v,i)=>{let col=i%20,row=Math.floor(i/20);let x=(col-9.5)*13,y=(row-8.5)*14;let z=v*.37+21*Math.sin(row*.49)-11;return {x,y,z,v,i}});
 for(const p of pts.sort((a,b)=>(a.x+a.y)-(b.x+b.y))){const [x,y]=pt(p.x,p.y,p.z);const last=pt(p.x,p.y,-46);let brightness=.25+p.v/355;ln(last,[x,y],'rgba(188,245,119,'+(.13+p.v/1250)+')',.85*scale);if(p.i%20<19&&p.i+1<356){const w=proof[p.i+1]*.37+21*Math.sin(Math.floor(p.i/20)*.49)-11;ln([x,y],pt(p.x+13,p.y,w),'rgba(199,249,119,.34)',.7*scale)}cx.beginPath();cx.arc(x,y,(1+p.v/150)*scale,0,2*Math.PI);cx.fillStyle='rgba(203,250,113,'+brightness+')';cx.fill()}
}
new ResizeObserver(plot).observe(canvas);plot();
if(['localhost','127.0.0.1'].includes(location.hostname)&&location.protocol==='http:'){
 fetch('/api/status').then(r=>r.json()).then(s=>{if(s.engine==='flashprove-local-bridge'){$('#live-controls').hidden=false;$('#live-result').textContent='Ready to request a fresh read-only result at the latest testnet block.'}}).catch(()=>{});
 $('#live-run').onclick=async()=>{const btn=$('#live-run');btn.disabled=true;$('#live-result').textContent='Waiting for the ME testnet RPC…';try{const r=await fetch('/api/verify?case='+encodeURIComponent($('#live-case').value));const data=await r.json();if(!r.ok)throw Error(data.error);$('#live-result').textContent='Returned '+data.valid+' · chain '+data.chainId+' · block '+data.blockNumber+' · '+data.blockHash;}catch(e){$('#live-result').textContent='ME call unavailable: '+e.message;}finally{btn.disabled=false}};
}