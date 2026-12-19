from pathlib import Path
import numpy as np,json,re,subprocess as sp,wave,math
from speak import spoken
R=32000
def clean(x):return re.sub('[^a-z0-9]','',x.lower())
def cut(l):
 if len(l)<80:return [l]
 breaks=[j for j,c in enumerate(l) if c==' ' and j>26 and len(l)-j>26]
 if not breaks:return [l]
 j=min(breaks,key=lambda j:abs(len(l)/2-j)-19*(l[j-1] in '.!?')-9*(l[j-1]==',')-6*(l[j+1:].split()[0] in ['and','that','with','so','but','for','to','from','a','on','in','an']))
 return cut(l[:j])+cut(l[j+1:])
def wrap(l):
 if l.startswith("university researchers, systems architects"):return l.replace(", systems",",|systems").split("|")
 if len(l)<48:return [l]
 j=min([j for j,c in enumerate(l) if c==' '],key=lambda j:abs(len(l)/2-j)-7*(l[j-1] in '.,?'))
 return [l[:j],l[j+1:]]
def stamp(x):
 m,v=divmod(round(x*1000),60000);return f'00:{m:02}:{v//1000:02},{v%1000:03}'
marks=[];subs=[];buf=[];t=.88
lines=Path('script.txt').read_text().splitlines()
for n in range(1,9):
 data=json.load(open(f'mm/{n}.sub.json'))
 meta=json.load(open(f'mm/{n}.json'))
 assert meta['request']['model']=='speech-2.8-hd'
 units=[w for row in data for w in row['timestamped_words']]
 timings=[w['time_begin']/1000 for w in units for char in clean(w['word'])]
 text=[s[2:] for s in lines if int(s[0])==n]
 assert clean(''.join(spoken(line) for line in text))==clean(''.join(w['word'] for w in units)),n
 x=np.frombuffer(sp.check_output(['ffmpeg','-v','error','-i',f'mm/{n}.mp3','-ac','1','-ar',str(R),'-f','f32le','-']),np.float32).copy()
 x*=.087/np.sqrt(np.mean(x*x));x[:320]*=np.linspace(0,1,320);x[-320:]*=np.linspace(1,0,320)
 buf.append((t,x));dur=len(x)/R
 assert abs(dur-data[-1]['time_end']/1000)<1
 timings.append(dur);pos=0
 for line in text:
  start=t+timings[pos]
  pieces = cut(line)
  if n == 7:
   pieces = re.split(r'(?<=\.) ', line)
  if n == 8 and line.startswith("We're Trustless AI."):
   pieces = ["We're Trustless AI.", "Our global open-source community brings together",
             "university researchers, systems architects working in industry,",
             "and independent developers and contributors."]
   assert " ".join(pieces) == line
  for piece in pieces:
   s=t+timings[pos];pos+=len(clean(spoken(piece)));e=t+timings[pos]
   subs.append([s,e,wrap(piece)])
  marks.append([start,e-start,n,line])
 assert pos==len(timings)-1
 t+=dur+.44
print(t,'seconds before credits',len(subs),'cues')
tempo=max(1,round((t+.5)/286,4))
for row in marks+subs:row[0]/=tempo;row[1]/=tempo
end=t/tempo;total=round(end+8.7,3)
json.dump([marks,subs,total],open('timing.json','w'))
Path('../HARBOR.en.srt').write_text(''.join(f'{i+1}\n{stamp(s)} --> {stamp(e)}\n'+'\n'.join(l)+'\n\n' for i,(s,e,l) in enumerate(subs)))
Path('../Narration.en.txt').write_text('\n\n'.join(' '.join(line[2:] for line in lines if int(line[0])==n) for n in range(1,9)))
mix=np.zeros(round(t*R),np.float32)
for s,x in buf:mix[round(s*R):round(s*R)+len(x)]=x
sp.run(['ffmpeg','-y','-loglevel','error','-f','f32le','-ar',str(R),'-ac','1','-i','-','-af',f'atempo={tempo},loudnorm=I=-17:LRA=6:TP=-1.6,aresample=48000,apad','-t',str(total),'-c:a','pcm_s24le','mix.wav'],input=mix.tobytes(),check=True)
print(tempo,total,[(i,round(s,1),round(d,1)) for i,(s,d,c,l) in enumerate(marks)])
for s,e,l in subs:
 if e-s<1.4 or max(map(len,l))>52:print('check',s,e,l)
