"""Stage and verify only the three WinLock payloads, never the Academy installer."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'dist/winlock-store'
SRC = ROOT / 'packaging/store'
EXES = {'agent.exe', 'dashboard.exe', 'control.exe'}
FILES = EXES | {'policy.json', 'canary.txt'}
VERSION = (ROOT / 'VERSION').read_text().strip()


# The Store reserves revision zero and rejects zero as the first field.
# Keep the desktop pilot's semantic version in the payload and UI.
PACKAGE_VERSION = '1.32.9.0'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate(data):
    numbers = [int(n) for n in PACKAGE_VERSION.split('.')]
    require(len(numbers)==4 and numbers[0]>0 and numbers[-1]==0 and all(0<=n<=65535 for n in numbers),'Store version')
    xml = ET.fromstring(data)
    identity = xml.find('{*}Identity')
    require(identity.attrib == dict(Name='StevenMcCann.WinLockControlCenter',
        Publisher='CN=3EE2D38F-5FDD-4F14-A4C6-7C8F99F97A27', Version=PACKAGE_VERSION,
        ProcessorArchitecture='x64'), 'Partner Center identity')
    app, = xml.findall('./{*}Applications/{*}Application')
    require(app.get('Executable') == 'dashboard.exe' and app.get('EntryPoint')=='Windows.FullTrustApplication','dashboard entry')
    svc, cli = app.findall('./{*}Extensions/{*}Extension')
    require(svc.get('Executable')=='agent.exe' and svc.get('Category')=='windows.service','service path')
    require(svc.find('{*}Service').attrib==dict(Name='WinLockStoreObserver',StartupType='manual',StartAccount='localService'),'service privileges')
    require(cli.get('Executable')=='control.exe' and cli.get('Category')=='windows.appExecutionAlias'
        and cli.find('.//{*}ExecutionAlias').get('Alias')=='WinLockStoreCtl.exe','recovery alias')
    require({x.get('Name') for x in xml.find('{*}Capabilities')}=={'runFullTrust','allowElevation','packagedServices'},'capabilities')


def verify(stage, archive):
    expected={p.relative_to(stage).as_posix():p for p in stage.rglob('*') if p.is_file()}
    with zipfile.ZipFile(archive) as z:
        names={n.replace('\\','/'):n for n in z.namelist()}
        require(len(names)==len(z.namelist()) and z.testzip() is None,'archive integrity')
        require(set(names)==set(expected)|{'AppxBlockMap.xml','[Content_Types].xml'},'package file list')
        for name,path in expected.items():
            require(z.read(names[name])==path.read_bytes(),name)
        validate(z.read('AppxManifest.xml'))
        for name in EXES:
            data=z.read(name)
            pe=struct.unpack_from('<I',data,60)[0]
            require(data[:2]==b'MZ' and data[pe:pe+6]==b'PE\0\0\x64\x86',name+' x64')
            require(b'StevenMcCann.WinLockControlCenter_38me16k2e6kdt' in data,name+' package guard')
        require(b'WinLockStoreCtl.exe' in z.read('dashboard.exe'),'Store UI')
        require(json.loads(z.read('policy.json'))=={'version':1,'mode':'OBSERVE'},'default policy')
        manifest=json.loads(z.read('manifest.json'))
        require(manifest=={'Schema':1,'Version':VERSION,'Files':{n:sha(z.read(n)) for n in FILES}},'application hashes')
        print('Verified',len(names),'MSIX entries, identity, dashboard, service, alias, capabilities, x64 executables and observation policy')


def main(stage):
    require(stage.parent.parent==ROOT/'bin' and stage.parent.name.startswith('storebuild.') and stage.name=='package','staging location')
    require({p.name for p in stage.iterdir()}==EXES,'expected only compiled programs')
    validate((SRC/'AppxManifest.xml').read_bytes())
    for name in FILES-EXES:
        shutil.copyfile(ROOT/name, stage/name)
    for name in ['AppxManifest.xml','THIRD-PARTY-NOTICES.txt']:
        shutil.copyfile(SRC/name,stage/name)
    (stage/'Assets').mkdir()
    for size in (44,50,150):
        name=f'Logo{size}.png'
        shutil.copyfile(SRC/'Assets'/name,stage/'Assets'/name)
    meta={'Schema':1,'Version':VERSION,'Files':{n:sha((stage/n).read_bytes()) for n in FILES}}
    (stage/'manifest.json').write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
    OUT.mkdir(parents=True,exist_ok=True)
    pkg=stage.parent/f'WinLock-Control-Center-{PACKAGE_VERSION}-x64-UNSIGNED.msix'
    subprocess.run([os.getenv('MAKEMSIX','makemsix'),'pack','-d',stage,'-p',pkg],check=True)
    verify(stage,pkg)
    pkg=pkg.replace(OUT/pkg.name)
    pkg.with_suffix('.sha256').write_text(sha(pkg.read_bytes())+'  '+pkg.name+'\n')
    print(pkg)


if __name__=='__main__':
    main(Path(sys.argv[1]).resolve())
