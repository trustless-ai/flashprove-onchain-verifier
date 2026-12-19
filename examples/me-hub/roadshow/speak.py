import urllib.request as req,urllib.error,os,json,sys,hashlib,ssl,time
from pathlib import Path
class NoRedirect(req.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
opener=req.build_opener(NoRedirect())
def spoken(s):
 for k,v in [('zkIE','Z K I E'),('ME Hub','M E Hub'),('SP1','S P One'),('Groth16','Groth sixteen'),('FlashProve','Flash Prove'),('DeepProve','Deep Prove'),('A100','A one hundred'),('Llama 4','Llama four'),('Softmax','softmax')]:s=s.replace(k,v)
 return s
def synthesize(i):
 text=' '.join(spoken(line[2:]) for line in Path('script.txt').read_text().splitlines() if int(line[0])==i)
 body=dict(model='speech-2.8-hd',text=text,stream=False,language_boost='English',voice_setting=dict(voice_id='English_CalmWoman',speed=1,vol=1,pitch=0),audio_setting=dict(sample_rate=32000,bitrate=128000,format='mp3',channel=1),subtitle_enable=True,subtitle_type='word',output_format='hex')
 raw=json.dumps(body).encode()
 target=Path('mm');target.mkdir(exist_ok=True)
 meta=target/f'{i}.json';mp=target/f'{i}.mp3'
 if mp.exists() and meta.exists() and (target/f'{i}.sub.json').exists():
  print('Cached',i);assert json.loads(meta.read_text())['request']==body;return
 token=os.environ['MINIMAX_API_KEY']
 api={'cn':'https://api.minimax.cn/v1/t2a_v2','global':'https://api.minimax.io/v1/t2a_v2'}[os.getenv('MINIMAX_REGION','cn')]
 resp=opener.open(req.Request(api,raw,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'}),timeout=125)
 res=json.load(resp)
 status=res['base_resp']['status_code']
 if status!=0:
  print('Status',status);sys.exit(1)
 audio=bytes.fromhex(res['data']['audio'])
 mp.write_bytes(audio)
 meta.write_text(json.dumps(dict(request=body,sha256=hashlib.sha256(audio).hexdigest(),extra=res.get('extra_info',{}))))
 print('Chapter',i,'chars',len(text),'bytes',len(audio),flush=True)
 url=res['data'].get('subtitle_file')
 if url:
  assert url.startswith('https://')
  sub=json.load(req.urlopen(url,timeout=30))
  (target/f'{i}.sub.json').write_text(json.dumps(sub))
  print(str(sub)[:150],flush=True)
if __name__=='__main__':
 try:
  for j in sys.argv[1:]:synthesize(int(j))
 except urllib.error.HTTPError as er:print('HTTP',er.code);sys.exit(2)
 except Exception as er:print(type(er).__name__);sys.exit(3)
