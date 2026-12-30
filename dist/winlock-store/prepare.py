"""Rebuild an offline review packet. No credentials, binaries or customer evidence."""
from pathlib import Path
import hashlib,json,zipfile
from PIL import Image
out=Path(__file__).resolve().parent
root=out.parents[1]
version=(root/'VERSION').read_text().strip()
signed=root/'bin'/('signed-'+version)
site=root/'bin/academy329-runtime'
media=site/'content/winlock'/version
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def check(ok,msg):
    if not ok: raise ValueError(msg)
checks={}
for row in (signed/'SHA256SUMS.windows').read_text().splitlines():
    sha,name=row.split()
    check(Path(name).name==name and digest(signed/name)==sha,name)
    checks[name]=sha
check(len(checks)==7,'incomplete release')
manifest=json.loads((signed/'manifest.json').read_text())
check(version==manifest['Version'],'version')
for name,sha in manifest['Files'].items():
    check(digest((signed if name.endswith('.exe') else root)/name)==sha,name)
for name in ['WinLock-Setup.exe','agent.exe','control.exe','dashboard.exe']:
    receipt=json.loads((signed/'receipts'/(name+'.json')).read_text())
    check(receipt['sha256']==checks[name] and receipt['publisher']=='Steven McCann',name)
for name in ['WinLock-Setup.exe','WinLock-windows-amd64.zip']:
    check(digest(media/name)==checks[name],name)
files={p.name:p for p in (out/'review').glob('*')}
for name in ['user-manual.pdf','administrator-recovery.pdf','quick-start.pdf','validation.pdf','THIRD-PARTY-NOTICES.txt']:
    files['desktop-reference/'+name]=media/name
for name in ['Server-2025-validation.md','Server-2025-coverage.csv','Store-test-results.txt']:
    files['msix-validation/'+name]=out/name
images={}
for name in ['dashboard','investigate','admin','guide-shadow','guide-processes','guide-incident-response']:
    path=site/'public/winlock'/(name+'.png')
    with Image.open(path) as img:
        images[name]=img.size
        img.verify()
    files['reference-images/'+path.name]=path
report={'version':version,'desktop_hashes':checks,'receipt_matches':4,'academy_matches':2,'reference_image_dimensions':images,'msix_tested':True,'msix_platform':'Windows Server 2025 Datacenter x64, test-signed copy','windows11_tested':False}
packet=out/('WinLock-'+version+'-Store-Review.zip')
with zipfile.ZipFile(packet,'w',zipfile.ZIP_DEFLATED) as z:
    for key,path in sorted(files.items()): z.write(path,key)
    z.writestr('desktop-checks.json',json.dumps(report,indent=2))
with zipfile.ZipFile(packet) as z:
    check(z.testzip() is None,'bad archive')
    print(packet.name,len(z.namelist()),'entries')
(out/'SHA256SUMS').write_text(digest(packet)+'  '+packet.name+'\n')
