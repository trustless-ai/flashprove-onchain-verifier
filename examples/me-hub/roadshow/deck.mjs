import {Presentation,PresentationFile,FileBlob} from '@oai/artifact-tool'
import fs from 'node:fs'
const p=Presentation.create({slideSize:{width:1280,height:720}})
const lines=fs.readFileSync('script.txt','utf8').trim().split(/\r?\n/)
const notes=Array.from({length:8},(_,i)=>lines.filter(l=>l.startsWith((i+1)+'|')).map(l=>l.slice(2)).join(' '))
const org='github.com/trustless-ai',repo=org+'/flashprove-onchain-verifier',base='https://'+repo
const report=base+'/blob/v1.1.2/docs/end-to-end-gpu-fullsize-groth16.md',chain=base+'/tree/9e358ed00578196d6a30b96f1075f3f564e05de4/examples/me-hub'
const tx=JSON.parse(fs.readFileSync('../../../me-deployment/fullsize-explorer.json')).slice(1,3).map(t=>t.url)
const credit='Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.'
let s,fg,accent,sub,n=0
function line(v,x,y,z,c=fg,b=false,w=1210-x,a='left',url){
 const h=s.shapes.add({name:v.slice(0,45),geometry:'textbox',position:{left:x,top:y,width:w,height:z*1.35},fill:'none',line:{fill:'none',width:0}})
 h.text=v;h.text.style={fontSize:z,typeface:'Helvetica Neue',bold:b,color:c,verticalAlignment:'middle',alignment:a,autoFit:'none',wrap:'none',insets:{left:0,right:0,top:0,bottom:0}}
 if(url)h.hyperlink={uri:url,isExternal:true}
}
function pic(f,x,y,w,h,alt){s.images.add({blob:fs.readFileSync(f),contentType:f.endsWith('jpg')?'image/jpeg':'image/png',position:{left:x,top:y,width:w,height:h},fit:'contain',alt})}
function slide(label,title,kind,refs){
 s=p.slides.add();const light=kind===1
 s.background.fill=light?'#F4F3E9':kind===2?'#000000':'#0A1B1A'
 fg=light?'#0A1B1A':'#F4F3E9';accent=light?'#007566':'#C4FF52';sub=light?'#42605A':'#A5BFBA'
 line(org,70,36,23,accent,true,400,'left','https://'+org);line(label,690,38,18,sub,false,520,'right')
 if(title)line(title,70,103,47,fg,true)
 s.speakerNotes.text=notes[n++]+'\n\n'+refs
}
function logo(){pic('logo.jpg',796,134,398,438,'zkIE robot')}
function foot(r){line('View the project on GitHub · '+r,70,633,22,accent,false,1140,'left','https://'+r)}
slide('HARBOR   /   ME HUB MAINNET','',2,chain);logo()
line('Onchain AI',70,159,73,fg,true);line('Inference Verifier',70,244,73,fg,true)
line('How can a contract tell whether a specific model',72,406,29)
line('produced the answer it received?',72,449,29)
line('Trustless AI',70,616,26,accent,true)
slide('ONCHAIN COSTS','What does it cost to check an AI result?',1,report+'\n'+chain)
for(const [x,name,num,l1,l2] of [[70,'Original proof size','18.78 MB','Sending the entire proof would add','nearly 19 million bytes to the transaction.'],[665,'Mainnet transaction cost','375,000 gas','Each test transaction used this much gas','with the compact proof, including task logic.']]){
line(name,x,253,27,fg,true);line(num,x,308,63,accent,true);line(l1,x,433,25);line(l2,x,471,25)}
line('We reduced the data sent to ME Hub by proving the verification off chain.',70,616,27,fg,true)
slide('PROOF PIPELINE','ME Hub checks the proof and the claim',0,chain+'\n'+report)
pic('art0.png',0,179,1280,360,'A Rust verifier in SP1 checks FlashProve evidence. ME Hub checks the outer Groth16 proof.')
line('The contract checks the model commitment, program key and input and output digests.',70,555,25)
foot(repo)
slide('FULL-SIZE EXPERIMENT','A synthetic test at Llama 4 Maverick scale',1,report)
line('48 layers and 128 routed experts with synthetic weights',70,176,26,sub)
pic('art1.png',0,225,1280,258,'24 prompt tokens and 1,000 generated tokens, plus the next token')
line('The proof covers 1,001 outputs, including the next token.',70,481,29,fg,true)
for(const [x,a,b] of [[70,'18,779,540 bytes','FlashProve proof'],[526,'14 h 06 min','Off chain on an A100 80 GB'],[963,'356 bytes','Groth16 proof']]){
 line(a,x,558,39,accent,true);line(b,x,621,22,sub)}
slide('ME HUB MAINNET   /   CHAIN 2404','One bit changes the verification result',0,chain+'\n'+tx.join('\n'))
line('Both transactions succeeded. Read the valid field in the VerificationCompleted event.',70,179,26,sub)
for(let i=0;i<2;i++){
 const x=70+584*i,c=i?'#FF9060':'#5CEAD7'
 line(i?'B    Altered digest  …93':'A    Original digest  …92',x,265,29,fg,true)
 pic('qr'+(i+1)+'.png',x,332,204,204,tx[i])
 line(i?'valid = false':'valid = true',x+228,348,33,c,true)
 line(i?'Task stays open':'Task marked used',x+228,411,24)
 line(i?'Block 16,598,360':'Block 16,598,358',x+228,467,22,sub,false,290,'left',tx[i])
}
line('We used the same proof and input with separate task IDs. Scan each code to inspect the transaction.',70,622,23)
slide('RESEARCH IN PROGRESS','Could we prove the model as it runs?',1,'https://'+org+'/zkIE')
pic('art2.png',0,211,1280,258,'Softmax writes probabilities and attention reads them. The arrows below trace checks backward.')
line('Softmax produces the probabilities that attention reads.',70,485,30,fg,true)
line('We are exploring how to check these shared values backward through the model.',70,546,25)
foot(org+'/zkIE')
slide('ROADMAP','From a mainnet prototype to a public network',0,report+'\n'+chain+'\nhttps://'+org+'/zkIE')
const stages=[
 ['COMPLETED','#5CEAD7','Establish the on-chain baseline',
  'ME Hub used 375,000 gas per test transaction with a 356-byte proof.',
  'Proving took 14 h 06 min on one NVIDIA A100.'],
 ['IN PROGRESS',accent,'Shorten proving time with zkIE',
  'We are reusing intermediate tensors from the model run to test',
  'whether zkIE can reduce end-to-end proving time.'],
 ['PLANNED','#FF9060','Open a distributed AI verification network',
  'Users would pay nodes to check inference claims. The nodes would',
  'record results on chain for anyone to verify.']
]
stages.forEach(([state,color,title,first,second],i)=>{
 const y=211+i*156
 line((i+1)+'   '+state,70,y+6,21,color,true,231)
 line(title,315,y,34,fg,true)
 line(first,315,y+51,25,sub)
 line(second,315,y+86,25,sub)
})
slide('OPEN SOURCE COMMUNITY','',2,'https://'+org+'\n'+credit);logo()
line('Trustless AI',70,122,72,accent,true)
line('Our global open-source community brings together',70,253,28)
line('university researchers, systems architects working',70,294,28)
line('in industry, and independent developers and contributors.',70,335,27)
line('We work on AI, cryptography and decentralization.',70,415,28,'#5CEAD7',true)
line('We are seeking funding for GPU time and test machines.',70,509,26,accent,true)
line(credit.slice(0,credit.indexOf('under project')).trim(),70,624,17,sub)
line(credit.slice(credit.indexOf('under project')),70,650,17,sub)
await (await PresentationFile.exportPptx(p)).save('../HARBOR.pptx')
const q=await PresentationFile.importPptx(await FileBlob.load('../HARBOR.pptx'))
for(const [i,t] of q.slides.items.entries())fs.writeFileSync('s'+i+'.png',new Uint8Array(await (await q.export({slide:t,format:'png',scale:.4})).arrayBuffer()))
