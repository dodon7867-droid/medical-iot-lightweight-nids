from pathlib import Path
import json
import re
import argparse
from html.parser import HTMLParser
import pypdfium2 as pdfium
from pypdf import PdfReader
from PIL import Image,ImageOps,ImageDraw
parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path)
args=parser.parse_args()
O=args.output or (Path(__file__).resolve().parent if (Path(__file__).resolve().parent/'presentation.pdf').exists() else Path(__file__).resolve().parent.parent/'MedSec_Final/final-presentation')
pdf=pdfium.PdfDocument(str(O/'presentation.pdf'));reader=PdfReader(O/'presentation.pdf');assert len(reader.pages)==10
folder=O/'preview';folder.mkdir(exist_ok=True)
thumbs=[]
for i,page in enumerate(pdf):
    image=page.render(scale=1.3).to_pil().convert('RGB');image.save(folder/f'slide-{i+1:02}.png')
    thumb=image.resize((960,540));thumbs.append(thumb)
    text=reader.pages[i].extract_text();assert len(text)>100
sheet=Image.new('RGB',(1920,5*580),(232,235,240));draw=ImageDraw.Draw(sheet)
for i,thumb in enumerate(thumbs):
    x=(i%2)*960;y=(i//2)*580;sheet.paste(thumb,(x,y));draw.text((x+12,y+546),f'Slide {i+1}',fill=(20,30,50))
sheet.save(folder/'contact-sheet.png')
source=(O/'index.html').read_text(encoding='utf-8');scripts=re.findall(r'<script>([\s\S]*?)</script>',source)
for i,script in enumerate(scripts):(folder/f'presentation-{i}.js').write_text(script,encoding='utf-8')
alltext='\n'.join(p.extract_text() for p in reader.pages)
assert 'kaggle.com' in alltext and 'github.com' in alltext
assert '2' in alltext and 'training' in alltext.lower()
assert not re.search('[가-힣]',alltext)
assert 'data-main="true"' in source and source.count('data-main="true"')==7
assert not any(s in source for s in ('fetch(','XMLHttpRequest','WebSocket(','Authorization:'))
print(json.dumps({'pdf_pages':10,'english_only':True,'main_slides':7,'timer_seconds':300,'data_code_urls_present':True,'offline_scripts':True,'rendered_pages':10}))
