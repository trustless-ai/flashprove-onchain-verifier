import hashlib,zipfile,json
from pathlib import Path
root=Path('..')
a,b=[x["url"] for x in json.load(open("../../../me-deployment/fullsize-explorer.json"))[1:3]]
(root/'README.md').write_bytes(Path('../../GUIDE.md').read_bytes())
files='README.md HARBOR-MiniMax.mp4 HARBOR.pptx MiniMax-preview.mp3 HARBOR-MiniMax.m4a Poster.jpg HARBOR.en.srt Narration.en.txt share-coverage.json'.split()
for x in json.load(open('../share-coverage.json'))['difficult_points']:
 for ext in ['jpg','mp4']:files.append('assets/'+x['id']+'.'+ext)
with zipfile.ZipFile(root/'HARBOR.pptx') as z:
 assert z.testzip()==None
 for i in range(1,9):assert len(z.read(f'ppt/notesSlides/notesSlide{i}.xml'))>400
 for link in [a,b]:assert link.encode() in z.read('ppt/slides/_rels/slide5.xml.rels')
(root/'SHA256SUMS').write_text(''.join(hashlib.sha256((root/f).read_bytes()).hexdigest()+'  '+f+'\n' for f in files))
out=Path('../HARBOR-MiniMax.zip')
with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED,compresslevel=1) as z:
 for f in files+['SHA256SUMS']:z.write(root/f,'HARBOR/'+f)
with zipfile.ZipFile(out) as z:
 assert z.testzip()==None
 print(len(z.namelist()),out.resolve(),out.stat().st_size)
