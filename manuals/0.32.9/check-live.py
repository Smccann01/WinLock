import urllib.request as u,json,sys,re,subprocess,hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
root=Path(__file__).resolve().parent
url='https://tech-academy.online'
html=u.urlopen(url+'/winlock/user-manual',timeout=25).read().decode()
for item in json.loads((root/'index.json').read_text()):
 assert 'href="#'+item['id']+'"' in html and 'id="'+item['id']+'"' in html,item
assert 'Windows 11 has not been tested.' in html
assert 'href="/winlock/user-manual.pdf"' in u.urlopen(url+'/downloads',timeout=25).read().decode()
print('Verified all topic anchors and Downloads link')
with TemporaryDirectory() as tmp:
 pdf=Path(tmp)/'manual.pdf'
 pdf.write_bytes(u.urlopen(url+'/winlock/user-manual.pdf',timeout=35).read())
 assert pdf.read_bytes()==(root/'WinLock-0.32.9-User-Manual.pdf').read_bytes()
 print(hashlib.sha256(pdf.read_bytes()).hexdigest())
 subprocess.run([sys.executable,str(root/'verify.py'),str(pdf)],check=True)
