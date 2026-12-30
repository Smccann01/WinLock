"""Refresh the private Windows kit and source snapshot from the tested build."""
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile, ZIP_DEFLATED
import json
root=Path(__file__).resolve().parents[1]
out=root/'dist/winlock-store'
prefix='WinLock-Control-Center-1.32.9.0'
pkg=out/(prefix+'-x64-UNSIGNED.msix')
kit=out/(prefix+'-Windows-Test-Kit.zip')
source=out/(prefix+'-Source.zip')
steps=root/'packaging/store/windows11'
review=out/'review'
def digest(p):
    return sha256(p.read_bytes()).hexdigest()
def refresh(target, edits):
    tmp=target.with_suffix('.tmp')
    with ZipFile(target) as old, ZipFile(tmp,'w',ZIP_DEFLATED) as z:
        for key in old.namelist():
            if key not in edits:
                z.writestr(key,old.read(key))
        for key,path in edits.items():
            z.write(path,key)
    with ZipFile(tmp) as z:
        if z.testzip() or len(z.namelist()) != len(set(z.namelist())):
            raise ValueError(target)
        for key,path in edits.items():
            if z.read(key)!=path.read_bytes():
                raise ValueError(key)
    tmp.replace(target)
checker=steps/'Check-Windows11.ps1'
guide=steps/'START-HERE.md'
with ZipFile(pkg) as z:
    expected=sha256(z.read('manifest.json')).hexdigest()
    if expected not in checker.read_text() or any(digest(pkg) not in p.read_text() for p in (checker,guide)):
        raise ValueError('Requalify changed build before refreshing checks')
    for key,h in json.loads(z.read('manifest.json'))['Files'].items():
        if sha256(z.read(key)).hexdigest()!=h:
            raise ValueError(key)
files=[pkg,pkg.with_suffix('.sha256'),out/'Store-test-results.txt',out/'Server-2025-validation.md',out/'Server-2025-coverage.csv']
kitfiles=files+[guide,checker,root/'scripts/Test-WinLockStore.ps1',root/'packaging/store/README.md',review/'capabilities.md',review/'product.json']
refresh(kit,{p.name:p for p in kitfiles})
refresh(source,{str(p.relative_to(root)):p for p in [guide,checker,root/'scripts/Test-WinLockStore.ps1',root/'packaging/store/README.md']})
(out/'Store-SHA256SUMS').write_text(''.join(digest(p)+'  '+p.name+'\n' for p in [kit,source,*files]))
