"""One isolated Azure build and one clean boot. Run from the WinLock root."""
import json, os, secrets, subprocess, time, sys, datetime, pathlib, re
from pathlib import Path
az=os.environ.get('AZCLI',str(Path.home()/'.local/share/windows-publisher-signing/az'))
sub='b1921e9c-811d-4f6d-8e88-12ca465f8ff2'
region='eastus'
root=Path('dist/azure-winlock')
root.mkdir(parents=True,exist_ok=True)
state=root/'lab.json'
here=Path(__file__).resolve().parent
def cli(*args,stdin=None,env=None,timeout=900):
    p=subprocess.run([az,*args,'--only-show-errors','-o','json'],text=True,input=stdin,capture_output=True,env=env,timeout=timeout)
    if p.returncode:
        if stdin or env: raise RuntimeError('Sensitive command failed '+str(args[:2])+' '+str(re.findall(r'\b[A-Za-z]+(?:Error|Failed|Denied|NotAvailable|NotAllowed|NotFound|NotSupported|Exceeded)\b',p.stderr)[:4]))
        raise RuntimeError(p.stderr[:1200])
    if p.stdout.strip(): return json.loads(p.stdout)
def save():
    state.write_text(json.dumps(d,indent=2))
def group(name):
    if cli('group','exists','-n',name): raise RuntimeError('Existing resource group')
    cli('group','create','-n',name,'-l',region,'--tags','WinLockLab='+key)
    d[name]=True
    save()
def drop(name):
    if not d.get(name):return
    if cli('group','exists','-n',name):
        assert cli('group','show','-n',name)['tags']['WinLockLab']==key
        cli('group','delete','-n',name,'--yes',timeout=1500)
    assert not cli('group','exists','-n',name)
    d[name]=False
    save()
    print('Confirmed removed',name,flush=True)
def network():
    group(rg)
    cli('network','nsg','create','-g',rg,'-n','closed')
    cli('network','nsg','rule','create','-g',rg,'--nsg-name','closed','-n','DenyAllInbound','--priority','100','--direction','Inbound','--access','Deny','--protocol','*','--source-address-prefixes','*','--destination-address-prefixes','*','--destination-port-ranges','*')
    cli('network','vnet','create','-g',rg,'-n','lab','--subnet-name','nodes','--network-security-group','closed','--address-prefixes','10.72.0.0/16','--subnet-prefixes','10.72.1.0/24')
    cli('network','public-ip','create','-g',rg,'-n','egress','--sku','Standard','--allocation-method','Static')
    nic=cli('network','nic','create','-g',rg,'-n','node','--vnet-name','lab','--subnet','nodes','--network-security-group','closed','--public-ip-address','egress')
    d['nic']=cli('network','nic','show','-g',rg,'-n','node')['id']
    save()
    print('Network ready',flush=True)
def vm(name,image):
    assert name in ['build','probe'] and not d.get(name)
    assert not cli('vm','list','-g',rg)
    rule=cli('network','nsg','rule','show','-g',rg,'--nsg-name','closed','-n','DenyAllInbound')
    assert rule['priority']==100 and rule['access']=='Deny' and rule['destinationPortRange']=='*'
    if not d.get('start'): d['start']=time.time()
    assert time.time()-d['start']<3*3600
    d[name]='requested'
    save()
    props=dict(hardwareProfile=dict(vmSize='Standard_D2s_v4'),storageProfile=dict(imageReference=image,osDisk=dict(createOption='FromImage',deleteOption='Delete',managedDisk=dict(storageAccountType='StandardSSD_LRS'))),osProfile=dict(computerName='wl'+name,adminUsername='wl'+secrets.token_hex(5),adminPassword=secrets.token_urlsafe(29)+'X7$z',windowsConfiguration=dict(provisionVMAgent=True,enableAutomaticUpdates=True)),networkProfile=dict(networkInterfaces=[dict(id=d['nic'])]))
    url=f'https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{name}?api-version=2024-11-01'
    cli('rest','--method','put','--url',url,'--headers','Content-Type=application/json','--body','@-',stdin=json.dumps(dict(location=region,properties=props)))
    cli('vm','wait','-g',rg,'-n',name,'--created','--interval','10','--timeout','800')
    d[name]=cli('vm','show','-g',rg,'-n',name)['id']
    save()
    print(name,'ready',flush=True)
def guest(node,script,expected):
    import tempfile
    with tempfile.NamedTemporaryFile(mode='w',suffix='.ps1') as f:
        f.write(script)
        f.flush()
        result=cli('vm','run-command','invoke','-g',rg,'-n',node,'--command-id','RunPowerShellScript','--scripts','@'+f.name,env=os.environ.copy())
    out='\n'.join(x['message'] for x in result['value'])
    out=re.sub(r'https://\S+','[URL]',out)
    print(out[:1600],flush=True)
    if expected not in out or (len(result['value'])>1 and result['value'][1]['message'].strip()): raise RuntimeError('Guest validation failed')
    return out

def stage():
    import base64
    acct='wlstage'+key
    cli('storage','account','create','-g',rg,'-n',acct,'--sku','Standard_LRS','--kind','StorageV2','--allow-blob-public-access','false','--https-only','true','--min-tls-version','TLS1_2')
    try:
        env=dict(os.environ,AZURE_STORAGE_ACCOUNT=acct,AZURE_STORAGE_KEY=cli('storage','account','keys','list','-g',rg,'-n',acct)[0]['value'])
        cli('storage','container','create','-n','setup',env=env)
        cli('storage','blob','upload','-c','setup','-n','setup.exe','-f','bin/signed-0.32.9/WinLock-Setup.exe','--no-progress',env=env)
        expiry=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=20)).strftime('%Y-%m-%dT%H:%MZ')
        url=cli('storage','blob','generate-sas','-c','setup','-n','setup.exe','--permissions','r','--expiry',expiry,'--https-only','--full-uri',env=env)
        script=(here/'Stage.ps1').read_text().replace('__URL__',url).replace('__BOOT__',base64.b64encode((here/'FirstBoot.ps1').read_bytes()).decode())
        d['stage']=guest('build',script,'PASS staged')
        save()
    finally:
        cli('storage','account','delete','-g',rg,'-n',acct,'--yes')
def capture():
    assert d.get('stage') and not cli('storage','account','list','-g',rg)
    if not d.get('sealed'):
        guest('build',(here/'Seal.ps1').read_text(),'PASS seal scheduled')
        d['sealed']=True
        save()
    for _ in range(40):
        if cli('vm','show','-g',rg,'-n','build','-d')['powerState'] in ('VM stopped','VM deallocated'):break
        time.sleep(15)
    else:raise TimeoutError('Sysprep did not shut down')
    print('Guest shut down',flush=True)
    cli('vm','deallocate','-g',rg,'-n','build')
    cli('vm','generalize','-g',rg,'-n','build')
    d['generalized']=True
    save()
def publish_private():
    assert d.get('generalized')
    if not d.get(gallery):group(gallery)
    opts=['-g',gallery,'--gallery-name','winlock'+key]
    cli('sig','create',*opts,'-l',region)
    opts+=['--gallery-image-definition','winlock-server']
    cli('sig','image-definition','create',*opts,'--publisher','WinLock','--offer','winlock-server','--sku','server2025','--os-type','Windows','--os-state','Generalized','--hyper-v-generation','V2','--features','SecurityType=TrustedLaunchSupported')
    opts+=['--gallery-image-version','0.32.9']
    version=cli('sig','image-version','create',*opts,'--virtual-machine',d['build'],'--replica-count','1','--storage-account-type','Standard_LRS',timeout=2400)
    assert version['provisioningState']=='Succeeded'
    d['image']=version['id']
    save()
    print('Private image ready',flush=True)
def probe():
    assert d.get('image') and d.get('generalized')
    if cli('vm','list','-g',rg):
        assert cli('vm','show','-g',rg,'-n','build')['id'].lower()==d['build'].lower()
        cli('vm','delete','-g',rg,'-n','build','--yes')
    vm('probe',dict(id=d['image']))
def verify():
    out=guest('probe',(here/'Verify.ps1').read_text(),'PASS WinLock 0.32.9')
    if not d.get('first'):
        d['first']=out
        save()
        cli('vm','restart','-g',rg,'-n','probe')
        time.sleep(75)
        out=guest('probe',(here/'Verify.ps1').read_text(),'PASS WinLock 0.32.9')
    assert int(out.split(' to ')[-1].strip())>int(d['first'].split(' to ')[-1].strip())
    d['qualified']=out
    save()
if __name__=='__main__':
    assert cli('account','show')['id']==sub
    op=sys.argv[1]
    if op=='start':
        assert not state.exists()
        d=dict(key=secrets.token_hex(5))
        save()
    else:d=json.loads(state.read_text())
    key=d['key']
    assert re.fullmatch('[a-f0-9]{10}',key)
    rg='wl-test-'+key
    gallery='wl-gallery-'+key
    if op=='start':network()
    elif op=='build':vm('build',dict(publisher='MicrosoftWindowsServer',offer='WindowsServer',sku='2025-datacenter-g2',version='26100.34034.261209'))
    elif op=='stage': stage()
    elif op=='capture': capture()
    elif op=='gallery': publish_private()
    elif op=='probe': probe()
    elif op=='verify': verify()
    elif op=='cleanup':
        drop(rg)
        if not d.get('qualified'):drop(gallery)
    else:raise ValueError(op)
