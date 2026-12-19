from render import *
from ledger import items
from subprocess import run
import re
def ff(*args):
 run(['ffmpeg','-loglevel','error','-y',*args],check=True)
dest='../HARBOR-MiniMax.mp4'
Path('list.txt').write_text(f"file 'part0.mp4'\nfile 'part{int(sys.argv[1])}.mp4'\n")
ff('-f','concat','-safe','0','-i','list.txt','-i','mix.wav','-map','0:v','-map','1:a','-c:v','copy','-af','aresample=48000','-c:a','aac','-b:a','160k','-metadata','title=Onchain AI Inference Verifier | ME Hub Mainnet','-metadata','artist=Trustless AI','-metadata','language=eng','-metadata:s:a:0','language=eng','-movflags','+faststart',dest)
ff("-i",dest,"-vn","-c:a","copy","../HARBOR-MiniMax.m4a")
ff("-i",dest,"-vn","-t","30","-c:a","libmp3lame","-b:a","128k","../MiniMax-preview.mp3")
print('Video muxed',flush=True)
for start,end,k,*rest in items:
 p='../assets/'+k
 ss=times[start]+.45
 ee=times[end]+m[end][1]-.5
 tt=ee-ss;scale=min(1,11.8/tt)
 ff('-ss',str(ss),'-t',str(tt),'-i',dest,'-an','-vf',f'crop=1920:910:0:0,scale=1280:606,setpts={scale:.5f}*PTS,fps=20','-c:v','libx264','-crf','18','-threads','5','-preset','veryfast','-movflags','+faststart',p+'.mp4')
 ff('-ss',str(ee-.5),'-i',dest,'-frames:v','1','-vf','crop=1920:910:0:0','-q:v','2',p+'.jpg')
 print(k,flush=True)
ff('-ss','5','-i',dest,'-vf','crop=1920:908:0:0,pad=1920:1080:0:70:color=0x0a1b1a','-frames:v','1','-q:v','2','../Poster.jpg')
ff('-ss','184','-i',dest,'-frames:v','1','-q:v','2','qr.jpg')
ff('-i',dest,'-vf','fps=1/10,scale=320:180,tile=5x6','-frames:v','1','-q:v','2','review.jpg')
print('Clips and fallback frames ready.')
