from pathlib import Path
import re,json,subprocess,sys
here=Path(__file__).resolve().parent
pdf=Path(sys.argv[1])
pages=subprocess.check_output(['pdftotext','-layout',pdf,'-']).decode().split('\f')[:-1]
dests=subprocess.check_output(['pdfinfo','-dests',pdf]).decode()
targets={name:int(page) for page,name in re.findall(r'^\s*(\d+)\s+\[.*?\]\s+"([^"]+)"',dests,re.M)}
index=json.loads((here/'index.json').read_text())
assert len(pages)==len(index)+1
assert targets['contents']==1
for item in index:
 t=item['title']
 page=item['page']
 assert targets.get(item['id'])==page,(item,targets.get(item['id']))
 assert t in ' '.join(pages[page-1].split()),item
 assert re.search(re.escape(t)+r'\s+'+str(page)+r'\b',pages[0]),item
assert 'Windows 11 has not been tested' in pages[0]
print('Verified',len(pages),'pages and',len(index),'section titles, contents numbers and PDF destinations')
