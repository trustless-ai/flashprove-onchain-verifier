from PIL import Image,ImageFont,ImageDraw,ImageColor,ImageOps
import numpy as np,json,math,sys,subprocess,os,bisect
from pathlib import Path
from functools import lru_cache
from reportlab.graphics.barcode.qrencoder import QRCode
from math import sin,cos,pi
W,H=1920,1080
m,subs,total=json.load(open('timing.json')); times=[z[0] for z in m]
base=Path('../../../me-deployment')
r=json.load(open(base/'fullsize-2404.json'));a,b,c=r['transactions']
assert int(b['output'],16)^int(c['output'],16)==1

ink='#0a1b1a';paper='#f4f3e9';green='#c4fc65';red='#ff9877';teal='#64ebd2';muted='#a1bcb7';dim='#34504d'
@lru_cache(None)
def font(sz,k='b'):
 f,i={'b':('HelveticaNeue',1),'r':('HelveticaNeue',0),'m':('Menlo',0),'M':('Menlo',1),'a':('Avenir Next',2),'l':('HelveticaNeue',7)}[k]
 return ImageFont.truetype('/System/Library/Fonts/'+f+'.ttc',sz,index=i)
def txt(x,y,s,size=38,col=None,k='r',anc='lm',width=None):
 s=str(s);f=font(size,k)
 if width:
  while f.getlength(s)>width:size-=1;f=font(size,k)
 if k in ('m','M'):s=s.replace('→','>')
 draw.text((x,y),s,font=f,fill=col or fg,anchor=anc)
def line(x1,y1,x2,y2,col=None,w=2):draw.line((x1,y1,x2,y2),fill=col or rule,width=w)
def dot(x,y,r,c):draw.ellipse((x-r,y-r,x+r,y+r),c)
def sat(x):return min(1,max(0,x))
def ease(x):x=sat(x);return x*x*(3-2*x)
def mix(a,b,e):return tuple(round(i*(1-e)+j*e) for i,j in zip(ImageColor.getrgb(a),ImageColor.getrgb(b)))
def label(x,y,s,col=None):txt(x,y,s,28,col or sub,'M')
def headline(s):txt(104,211,s,77,fg,'b',width=1700)
def note(s):txt(106,854,s,34,sub,'r',width=1700)
def short(s,n=10):return s[:n]+'…'+s[-8:]
def scan(x,y,w,t):
 line(x,y,x+w,y,rule,3);p=(t*.30)%1;line(x,y,x+w*p,y,accent,4);dot(x+w*p,y,7,accent)
def field(t,x0=1380,y0=565,s=1):
 # Orthographic sample lattice. Each row uses a different phase.
 for j in range(54):
  q=j/53;u=np.linspace(-1,1,99);y=q*2-1
  h=np.exp(-2.8*(u*u+y*y))*(1.0+.41*np.cos(9*u+3*y+t*.94)+.31*np.cos(y*10-1.1*t))
  xx=x0+s*(u*406+y*133);yy=y0+s*(y*185-u*54-h*259+56)
  pts=list(zip(xx.astype(int).tolist(),yy.astype(int).tolist()))
  color=mix('#163330',green,.08+.44*(q)+.42*max(h)/1.8)
  draw.line(pts,fill=color,width=2)
  for z in range(1,99,4):
   px,py=pts[z];dot(px,py,2 if z%8==1 else 1,green if h[z]>.45 else teal)
  z=int((t*12+j*1.8)%98);dot(*pts[z],3,green)
def matrix(x,y,cols,rows,pct,col,dx,dy,seed=17):
 rng=np.random.default_rng(seed)
 colors=[mix(rule,col,v) for v in [.35,.5,.65,.85,1]]
 vals=rng.integers(0,5,(cols,rows))
 for j in range(rows):
  for l in range(cols):
   px=x+l*dx;py=y+j*dy;idx=j*cols+l
   draw.rectangle((px,py,px+dx-5,py+dy-5),colors[vals[l,j]] if idx<pct*cols*rows else rule)
def qr(x,y,url):
 q=QRCode(None,1);q.addData(url);q.make()
 a=np.pad(np.array(q.modules,dtype='uint8'),4)
 img=ImageOps.colorize(Image.fromarray(a*255),paper,ink);sz=len(a)*10
 im.paste(img.resize((sz,sz),Image.Resampling.NEAREST),(x,y))
def arrow(x,y,x2,t,col=None):
 cc=col or accent;line(x,y,x2,y,rule,4);line(x,y,x+(x2-x)*ease(t),y,cc,5)
 if t>.8:draw.polygon([(x2-20,y-12),(x2,y),(x2-20,y+12)],cc)
def rows(title,data,phase):
 headline(title)
 for j,(a1,a2,a3) in enumerate(data):
  yy=350+155*j;line(105,yy,1810,yy)
  anim=ease(phase-j*.8)
  txt(106,yy+72,a1,37,sub,'a')
  txt(590,yy+72,a2,44,mix(bg,fg,anim),'M',width=850)
  txt(1810,yy+72,a3,33,mix(bg,accent,anim),'a','rm')
def bits(byte,x,y,t,bad=False):
 for j,ch in enumerate(f'{byte:08b}'):
  xx=x+91*j;color=warn if bad and j==7 else accent if j==7 else fg
  if j==7:draw.rectangle((xx-38,y-54,xx+38,y+54),color)
  txt(xx,y,ch,66,bg if j==7 else color,'M','mm')
logo=Image.open('logo.jpg').convert('RGB')
links=json.load(open(base/'fullsize-explorer.json'))
assert [t['hash'] for t in (a,b,c)] == [row['evmHash'] for row in links]
for row in links:
 assert row['url']=='https://explorer.mec.me/en-US/transactions/'+row['native']
@lru_cache(None)
def code(url,pix):
 q=QRCode(None,1);q.addData(url);q.make()
 arr=np.pad(np.array(q.modules,dtype='uint8'),4);sz=len(arr)*pix
 return ImageOps.colorize(Image.fromarray(arr*255),paper,ink).resize((sz,sz),Image.Resampling.NEAREST)
def stamp(x,y,url,pix=6):
 z=code(url,pix);im.paste(z,(x-z.width//2,y-z.height//2))
@lru_cache(None)
def mark(sz):
 return logo.resize((sz,round(sz*logo.height/logo.width)),Image.Resampling.LANCZOS)
def robot(t,x,y,sz):
 z=mark(sz);im.paste(z,(int(x-z.width/2),int(y-z.height/2+10*sin(t*1.1))))
def github(path):
 txt(107,855,'View the project on GitHub · github.com/trustless-ai/'+path,31,accent,'m')
def duo(t,idx):
 headline('One proof, two decisions');txt(1810,218,'VerificationCompleted',32,sub,'m','rm')
 line(960,296,960,854)
 for j,tr in enumerate((b,c)):
  x=531+858*j;cc=accent if not j else warn;show=idx>=20+j
  label(x-310,325,['A   ORIGINAL DIGEST','B   ONE BIT CHANGED'][j])
  txt(x+306,325,'…'+tr['output'][-8:],33,sub,'M','rm')
  txt(x,422,('valid = '+str(tr['valid']).lower()) if show else 'Receipt status = 1',65 if show else 51,cc if show else fg,'b','mm')
  stamp(x,636,links[j+1]['url'],6)
  txt(x,841,'Block '+format(tr['block'],',')+'   /   375,000 gas',30,fg,'m','mm')
  if show:line(x-270,475,x-270+540*ease((t-times[20+j])/.9),475,cc,4)
def flow(i,e,u):
 headline('Could we prove the model as it runs?')
 label(108,315,'TRANSFORMER BLOCK');txt(960,314,'Circles show data. Boxes show operations.',26,sub,'m','mm')
 txt(1810,315,'Research in progress',33,accent,'a','rm')
 names=['Input','QKV + scores','Scores','Softmax','Probabilities','Attention','Hidden','MLP','Output']
 xs=[146,334,539,732,945,1159,1357,1542,1740]
 for j,(name,x) in enumerate(zip(names,xs)):
  op=j%2;ww=166 if op else 84
  phase=(j/8 if i!=26 else (8-j)/8)
  hot= i==25 and j in (3,4,5) or i in (24,26) and u*1.4>=phase
  if j<8:
   right=xs[j+1]-(42 if op else 83)-7
   arrow(x+ww//2+4,489,right,1 if i!=24 else (u*1.45-j/8)*7,accent if hot else rule)
   if i==26 and hot:
    line(x+ww//2+4,573,right,573,warn,4)
    draw.polygon([(x+ww//2+3,573),(x+ww//2+16,564),(x+ww//2+16,582)],warn)
  if op:
   draw.rounded_rectangle((x-ww//2,434,x+ww//2,544),12,fill=ink if not hot else '#11564b')
   txt(x,489,name,28,green if hot else paper,'b','mm',width=150)
  else:
   dot(x,489,45,accent if hot else '#c3ddd2')
   txt(x,489,['X','S','P','H','Y'][j//2],41,paper if hot else ink,'M','mm')
   txt(x,620,name,29,fg,'a','mm')
 if i==25:
  line(732,398,732+425*ease(u*1.5),398,accent,4)
  txt(945,371,'Shared P',25,accent,'M','mm')
 txt(105,738,{23:'The goal is to reuse intermediate data from one model run.',24:'Operations read and write values during the forward pass.',25:'Softmax writes P. Attention reads the same P.',26:'Check claims backward, from the output toward the input.',27:'Our deployed application uses FlashProve verification inside SP1.'}[i],45,fg,'a',width=1680)
 github('zkIE')
def frame(t):
 global draw,im,fg,bg,accent,sub,rule,warn
 i=max(0,bisect.bisect_right(times,t+.02)-1);start,dur,ch,_=m[i];e=t-start;u=sat(e/dur)
 light=i in [4,5,6,7,12,13,14,18,23,24,25,26,27]
 bg,fg,accent,sub,rule,warn=(paper,ink,'#087464','#475f58','#c4d1c7','#b94221') if light else (ink,paper,green,muted,dim,red)
 if i in [0,1] or ch==8:bg='#000000'
 im=Image.new('RGB',(W,H),bg);draw=ImageDraw.Draw(im)
 names=['HARBOR 2026','VERIFICATION COSTS','PROOF PIPELINE','FULL-SIZE EXPERIMENT','ME HUB MAINNET    /    CHAIN 2404','RESEARCH IN PROGRESS','ROADMAP','OPEN SOURCE COMMUNITY']
 txt(105,72,'github.com/trustless-ai',32,accent,'M');txt(1810,72,names[ch-1],28,sub,'m','rm')
 line(105,119,1810,119,rule,2);line(105,119,105+1705*t/total,119,accent,4)
 if t>=total-8.7:
  txt(106,266,'Onchain AI Inference Verifier',88,fg,'b')
  label(108,430,'COMPUTE ACKNOWLEDGEMENT')
  for j,s in enumerate(['Compute for this work was provided on Deucalion (CNCA/FCCN)','under project 2026.00071.INOVIA.VERTICECRIATIVO,','awarded by FCT through the BSC AI Factory.']):
   txt(106,531+j*70,s,47,fg,'r')
  txt(108,839,'Trustless AI    /    Meta Earth Hackathon 2026    /    HARBOR',34,accent,'a')
 elif i<2:
  robot(t,1460,503,550)
  txt(100,310,'Onchain AI',133,fg,'b');txt(100,446,'Inference',133,fg,'b');txt(100,582,'Verifier',133,accent,'b')
  txt(107,740,'Did the specified model produce this answer?',41,fg,'a')
  txt(107,827,'ME Hub mainnet   /   Trustless AI',33,sub,'m')
 elif i in [2,3]:
  rows('What can the contract check?', [('Model commitment',short(r['commitment']),'Expected model'),('Input digest',short(r['input']),'Request'),('Output digest',short(b['output']),'Claimed result')],(t-times[2])*.63)
  note('Full-size synthetic fixture   /   ME Hub mainnet   /   Llama 4 Maverick architecture')
 elif i ==4:
  headline('What determines the cost on chain?')
  for j,(name,desc) in enumerate([('Data','Bytes in the transaction'),('Computation','Gas to run the verifier')]):
   x=108+880*j
   txt(x,378,name,64,fg,'b');txt(x,459,desc,39,sub)
   if j==0:matrix(x,549,29,7,.25+.72*ease((t-times[4])/6),accent,25,28)
   else:
    for k in range(34):
     h=145*(.45+.39*sin(.22*k+.9*t)+.14*cos(.69*k))
     line(x+21*k,740,x+21*k,740-h,accent if (k-int(t*6))%34<8 else rule,13)
  note('FlashProve and DeepProve generate evidence of inference off chain.')
 elif i==5:
  headline('How much data would we send?')
  txt(97,420,f'{int(18779540*ease(e/3.6)):,}',150,fg,'b')
  txt(110,555,'bytes in the original FlashProve file',42,sub)
  matrix(1120,334,30,18,ease(e/3.6),accent,23,24)
  note('Full-size synthetic example   /   18.78 MB before recursive proving')
 elif i in [6,7]:
  headline('What work remains on chain?')
  label(108,348,'OFF CHAIN');label(1060,348,'ME HUB MAINNET')
  line(955,315,955,770)
  txt(109,467,'Check FlashProve',59,fg,'b');txt(109,554,'inside SP1',59,fg,'b')
  txt(1060,467,'Verify Groth16',59,fg,'b');txt(1060,554,'and the claim',59,fg,'b')
  arrow(110,701,850,(t-times[6])/3);arrow(1060,701,1780,(t-times[6]-3)/2)
  dot(109+1660*((t-times[6])%5)/5,701,11,accent)
  note('Each verification receipt on ME Hub reports 375,000 gas.' if i==6 else 'The application checks the result without running the model again.')
 elif i in [8,9,10,11]:
  headline({8:'FlashProve generates the inference proof',9:'The Rust verifier checks the evidence',10:'SP1 proves the verifier ran',11:'ME Hub checks the proof and the claim'}[i])
  idx={8:0,9:1,10:2,11:3}[i]
  names=['Model','Rust in SP1','Groth16','ME Hub'];details=['Inference','Inner check','Outer proof','Decision']
  for j in range(4):
   x=272+455*j;hot=j==idx;cc=accent if hot else fg if j<idx else sub
   if j<3:arrow(x+108,496,x+346,1 if j<idx else ease(u*1.8) if hot else 0,accent)
   if j==0:
    for l in range(4):
     for v in range(5):
      xx=x-72+l*48;yy=416+v*40
      if l<3:
       for w in range(5):line(xx,yy,xx+48,416+w*40,rule)
      dot(xx,yy,7,cc)
   elif j==1:matrix(x-78,418,8,8,(t%4)/4 if hot else 1,cc,20,20)
   elif j==2:
    for k in range(8):draw.rounded_rectangle((x-71+k*4,422-k*4,x+48+k*4,581-k*4),6,fill=bg,outline=cc,width=2)
    txt(x+13,472,'356 B',28,cc,'M','mm')
   else:
    draw.ellipse((x-79,417,x+79,575),outline=cc,width=5)
    if hot and u>.36:draw.line([(x-41,496),(x-9,530),(x+43,458)],fill=cc,width=10)
   txt(x,670,names[j],48,cc,'b','mm');txt(x,740,details[j],33,sub,'r','mm')
   if hot:line(x-115,785,x-115+230*ease(u*1.5),785,accent,6)
  label(106,321,'OFF CHAIN');label(1515,321,'ON CHAIN');line(1409,304,1409,815,rule)
  github('flashprove-onchain-verifier')
 elif i==12:
  headline('Llama 4 Maverick architecture at full scale')
  label(108,350,'SYNTHETIC WEIGHTS')
  txt(105,479,'48 layers',98,fg,'b');txt(105,612,'128 routed experts',79,fg,'b')
  for k in range(48):
   x=1120+k*12;y=730-k*4.4
   cc=accent if k<48*ease(u*1.35) else rule
   draw.line([(x,y),(x,y-205),(x+98,y-153),(x+98,y+52),(x,y)],fill=cc,width=2)
  note('The example reproduces the architecture and uses generated weights.')
 elif i in (13,14):
  headline('Which tokens does the proof cover?')
  label(108,332,'REQUEST SEQUENCE');txt(1808,332,'1,024 tokens',43,fg,'b','rm')
  for j in range(1024):
   x=107+(j%128)*13;y=406+(j//128)*20
   clr=ink if j<24 else accent if j<24+1000*ease((t-times[13]-2.7)/4.3) else rule
   draw.rectangle((x,y,x+10,y+16),clr)
  if i==14:draw.rectangle((1782,466,1812,502),warn)
  txt(107,624,'24 prompt tokens',39,fg,'a')
  txt(678,624,'1,000 generated tokens',39,accent,'a')
  if i==14:txt(1810,624,'+ 1 next token',39,warn,'a','rm')
  txt(105,773,'1,000 + 1 = 1,001 checked outputs' if i==14 else '24 + 1,000 = 1,024 request tokens',65,fg,'b')
  note('The proof covers the generated sequence and the next token.' if i==14 else 'Each square represents one token in the request.')
 elif i in (15,16):
  headline('From the original proof to the on-chain check')
  for j,(x,n,desc,tag) in enumerate([(104,'18.78 MB','FlashProve file','18,779,540 bytes'),(730,'14 h 06 min','SP1 proving time','1 × A100   /   80 GB'),(1418,'356 B','Groth16 proof','ME Hub mainnet')]):
   v=ease((t-times[15]-[0,4,12][j])/1.3)
   txt(x,459,n,91,mix(rule,accent if j==2 else fg,v),'b',width=560)
   txt(x,580,desc,41,mix(rule,fg,v),'a')
   txt(x,685,tag,32,mix(rule,sub,v),'m')
   line(x,358,x+(370 if j==2 else 500)*v,358,accent,5)
  note('The 14-hour measurement covers off-chain proving on a single NVIDIA A100.')
 elif i==17:
  headline('Two fresh tasks on ME Hub mainnet')
  for j,z in enumerate((b,c)):
   y=370+219*j;line(107,y-57,1810,y-57)
   txt(107,y,'Block '+format(z['block'],','),49,fg,'b')
   txt(107,y+86,'Task '+short(z['task']),32,accent,'m')
   txt(880,y,'EVM transaction',34,sub,'a')
   if e>j*2:txt(880,y+86,short(z['hash'],20),39,fg,'m')
  note('Application   '+r['address'])
 elif i==18:
  headline('One bit changes in the output digest')
  for j,z in enumerate([b,c]):
   y=419+j*223;cc=accent if j==0 else warn
   line(107,y-105,1810,y-105)
   txt(108,y-32,['Original','Changed'][j],40,sub,'a')
   txt(108,y+45,'…'+z['output'][-8:],61,cc,'M')
   txt(736,y,'0x'+z['output'][-2:],54,cc,'M','mm')
   if e>1.5+j*2.5:bits(int(z['output'][-2:],16),1015,y,t,j==1)
  note('Same 640-byte bundle and input digest in both transactions.' if e<4 else 'XOR 0x01 changes the least significant bit. The other 255 bits stay fixed.')
  if e>4:
   for j in range(8):
    x=1015+91*j
    if e>.15+j*.32:line(x-22,503,x+22,503,accent if j!=7 else warn,3)
  if e>4:line(1613,520,1613+84*ease((e-4)/1.5),520,warn,6)
 elif i in [19,20,21]:duo(t,i)
 elif i==22:
  rows('Can the second task pass on retry?', [('A   Used task','…bfd08592','Replay rejected'),('B   Open task','…bfd08593','Mismatch rejected'),('B   Same task','…bfd08592','Correction accepted')],e*.49)
  note('Read-only call at block 16,598,360   /   The task ID stayed fixed during the correction.')
 elif i in range(23,28):flow(i,e,u)
 elif ch==7:
  headline('From a mainnet prototype to a public network')
  stages = [
   ('COMPLETED', 'Establish the on-chain baseline',
    'ME Hub mainnet   /   356-byte proof   /   375,000 gas per test transaction',
    'Off-chain proving took 14 h 06 min on one NVIDIA A100.'),
   ('IN PROGRESS', 'Shorten proving time with zkIE',
    'Reuse intermediate tensors from the model run.',
    'Compare end-to-end proving time with the A100 baseline.'),
   ('PLANNED', 'Open a distributed AI verification network',
    'Users would pay nodes to check inference claims.',
    'Nodes would record results on chain for anyone to verify.')]
  line(144,346,144,752,rule,4)
  for j,(status,title,first,second) in enumerate(stages):
   y=346+203*j
   active=i==28+j
   color=(teal,green,red)[j]
   if j and i>=28+j:
    line(144,y-168,144,y-168+133*ease((t-times[28+j])/.65),teal,4)
   dot(144,y,35,color if active else rule)
   txt(144,y,str(j+1),36,ink if active else fg,'b','mm')
   txt(208,y,status,31,color,'M')
   txt(500,y,title,52,fg if i>=28+j else sub,'b',width=1300)
   if i>=28+j:
    txt(500,y+63,first,36,fg if active else sub,'r',width=1300)
    txt(500,y+110,second,36,fg if active else sub,'r',width=1300)
   if active:
    line(208,y+42,208+222*ease(u),y+42,color,4)
 else:
  robot(t,1486,501,512)
  txt(103,249,'Trustless AI',116,accent,'b')
  txt(107,376,'Our global open-source community',51,fg,'a')
  for j,role in enumerate(['University researchers','Systems architects working in industry','Independent developers and contributors']):
   dot(117,465+62*j,6,teal)
   txt(145,465+62*j,role,41,fg,'r')
  if i>=32:txt(107,696,'AI, cryptography and decentralization',47,teal,'b')
  if i==33:
   txt(107,797,'We are seeking funding for GPU time and test machines.',42,accent,'a',width=1590)
 if t<total-8.7:
  line(105,911,1810,911,rule)
  for aa,bb,ls in subs:
   if aa<=t<bb:
    for j,s in enumerate(ls):txt(960,989+(j-(len(ls)-1)/2)*52,s,43,fg,'a','mm',width=1740)
    break
 for z in [4,8,12,17,23,28,31]:
  dt=t-times[z]+.02
  if -.36<dt<.25:
   front=int(W*ease((dt+.36)/.33));back=int(W*ease((dt+.06)/.31))
   if front>back:draw.rectangle((back,0,front,H),green)
 if t<.5 or t>total-.8:im=Image.blend(Image.new('RGB',im.size,ink),im,sat(min(t/.5,(total-t)/.8)))
 return im
if __name__=='__main__':
 if len(sys.argv)==1:
  for p in range(2):
   thumb=Image.new('RGB',(1600,5*225))
   for k in range(20):
    j=k+20*p
    tt=times[j]+m[j][1]*.81 if j<34 else [285,179,190,15,110,165,278][j-34]
    thumb.paste(frame(tt).resize((400,225)),(k%4*400,k//4*225))
   thumb.save(f'preview{p}.jpg',quality=93)
 else:
  fps=24;start=int(sys.argv[1]);end=int(sys.argv[2])
  ff=subprocess.Popen(['ffmpeg','-loglevel','error','-y','-f','rawvideo','-pix_fmt','rgb24','-s','1920x1080','-r',str(fps),'-i','-','-an','-vf','scale=out_color_matrix=bt709,format=yuv420p','-colorspace','bt709','-color_primaries','bt709','-color_trc','bt709','-c:v','libx264','-crf','16','-preset','veryfast','-threads','5','-g','48',f'part{start}.mp4'],stdin=subprocess.PIPE)
  for n in range(start,end):
   if n%480==0:print(n,flush=True)
   ff.stdin.write(frame(n/fps).tobytes())
  ff.stdin.close();assert ff.wait()==0
