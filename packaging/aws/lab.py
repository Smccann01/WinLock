"""Bounded single-host CloudFormation tests. Run from the WinLock root."""
import hashlib,json,subprocess,time,sys,zipfile,datetime
from pathlib import Path
out=Path('dist/aws-marketplace/winlock')
here=Path('packaging/aws')
release=Path('bin/signed-0.32.9')
base='ami-0800008c5fef0f4e7'
sizes={'build':'t3.large','medium':'t3.medium','large':'t3.large','xlarge':'t3.xlarge','2xlarge':'t3.2xlarge'}
def aws(*args):
    raw=subprocess.check_output(['aws',*args,'--region','us-east-1','--output','json','--no-cli-pager'],timeout=160)
    return json.loads(raw) if raw.strip() else {}
def save(name,obj):
    (out/name).write_text(json.dumps(obj,indent=2))
def check():
    if aws('sts','get-caller-identity')['Account']!='740185440674':raise RuntimeError('Wrong account')
def template(kind):
    y=Path('scripts/windows-lab.yaml').read_text()
    y=y.replace('HTTPS outbound only.', 'HTTP and HTTPS outbound only.').replace('  Transfer:', '        - {IpProtocol: tcp, FromPort: 80, ToPort: 80, CidrIp: 0.0.0.0/0}\n  Transfer:')
    if kind=='build':
        y=y.replace('Encrypted: true','Encrypted: false').replace('Behavior: terminate','Behavior: stop')
    return y.replace('InstanceType: t3.large','InstanceType: '+sizes[kind]).replace('PT90M','PT%dM'%({'build':42,'medium':165}.get(kind,30)))
def stackid(kind):
    stack=(out/(kind+'.arn')).read_text().strip()
    if not stack.startswith('arn:aws:cloudformation:us-east-1:740185440674:stack/winlock-ami-'+kind+'-'):raise ValueError(stack)
    return stack
def resources(kind):
    return {r['LogicalResourceId']:r.get('PhysicalResourceId') for r in aws('cloudformation','list-stack-resources','--stack-name',stackid(kind))['StackResourceSummaries']}
def start(kind):
    if any(not p.with_suffix('.removed').exists() for p in out.glob('*.arn')):raise RuntimeError('Previous stack not cleaned')
    if (out/(kind+'.arn')).exists():raise RuntimeError('Already launched')
    image=base if kind=='build' else (out/'image').read_text().strip()
    if kind=='build' and aws('ec2','get-ebs-encryption-by-default')['EbsEncryptionByDefault']:raise RuntimeError('Cannot use encrypted snapshot')
    name='winlock-ami-'+kind+'-'+time.strftime('%Y%m%d%H%M%S',time.gmtime())
    path=out/(kind+'.yaml')
    path.write_text(importkey(template(kind)) if kind=='medium' else template(kind))
    stack=aws('cloudformation','create-stack','--stack-name',name,'--template-body','file://'+str(path),'--parameters','ParameterKey=Image,ParameterValue='+image,'--capabilities','CAPABILITY_IAM','--timeout-in-minutes',str({'medium':175,'build':50}.get(kind,37)),'--on-failure','DELETE','--tags','Key=Project,Value=WinLockAMI')['StackId']
    (out/(kind+'.arn')).write_text(stack)
    print('Started',name,flush=True)
def ready(kind,oldboot=None):
    for i in range(55):
        instance=resources(kind).get('Windows')
        if instance:
            rows=aws('ssm','describe-instance-information','--filters','Key=InstanceIds,Values='+instance)['InstanceInformationList']
            if rows and rows[0]['PingStatus']=='Online':
                print(instance,rows[0]['PlatformName'],flush=True)
                return instance
        time.sleep(9)
    raise TimeoutError('SSM agent')
def send(instance,script,output,timeout=420,wait=True):
    command=aws('ssm','send-command','--instance-ids',instance,'--document-name','AWS-RunPowerShellScript','--parameters',json.dumps(dict(commands=["$ErrorActionPreference='Stop'\n"+script],executionTimeout=[str(timeout)])),'--timeout-seconds','180')['Command']['CommandId']
    (out/(output+'.cmdid')).write_text(command)
    print(output,command,flush=True)
    if wait:return result(instance,output,timeout)
def result(instance,output,timeout=420):
    command=(out/(output+'.cmdid')).read_text().strip()
    deadline=time.monotonic()+timeout+180
    while time.monotonic()<deadline:
        time.sleep(6 if timeout<1000 else 50)
        res=aws('ssm','get-command-invocation','--command-id',command,'--instance-id',instance)
        if res['Status'] in ('Pending','InProgress','Delayed'):continue
        log=res['StandardOutputContent']+'\n'+res['StandardErrorContent']
        (out/(output+'.log')).write_text(log)
        print(log[-1250:],flush=True)
        if res['Status']!='Success':raise RuntimeError(res['Status'])
        return log
    raise TimeoutError(output)
def transfer(kind,files,script,output):
    r=resources(kind)
    path=out/(kind+'.zip')
    with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=2) as z:
        for f in files:z.write(f,f.name)
    sha=hashlib.sha256(path.read_bytes()).hexdigest()
    bucket=r['Transfer']
    aws('s3api','put-object','--bucket',bucket,'--key','lab.zip','--body',str(path))
    try:
        return send(r['Windows'],script.replace('__HASH__',sha).replace('__BUCKET__',bucket),output)
    finally:
        aws('s3api','delete-object','--bucket',bucket,'--key','lab.zip')
def stage():
    ready('build')
    files=[release/'WinLock-Setup.exe',Path('packaging/azure/FirstBoot.ps1'),Path('scripts/Set-WinLockAudit.ps1')]
    if 'PASS staged' not in transfer('build',files,(here/'Stage.ps1').read_text(),'stage'):raise RuntimeError('Staging failed')
def cleanup(kind):
    stack=stackid(kind)
    r=resources(kind)
    if r.get('Transfer'):
        buckets=aws('s3api','list-buckets')['Buckets']
        if any(x['Name']==r['Transfer'] for x in buckets):
            aws('s3api','delete-object','--bucket',r['Transfer'],'--key','lab.zip')
    aws('cloudformation','delete-stack','--stack-name',stack)
    for _ in range(80):
        status=aws('cloudformation','describe-stacks','--stack-name',stack)['Stacks'][0]['StackStatus']
        if status=='DELETE_COMPLETE':break
        if status=='DELETE_FAILED':raise RuntimeError('Check stack cleanup')
        time.sleep(9)
    else:raise TimeoutError('stack delete')
    if r.get('Windows'):
        hosts=aws('ec2','describe-instances','--filters','Name=instance-id,Values='+r['Windows'])['Reservations']
        if any(i['State']['Name']!='terminated' for x in hosts for i in x['Instances']):raise RuntimeError('Host exists')
    save(kind+'.removed',dict(stack=stack,status=status,instance=r.get('Windows'),time=time.time()))
    print('Deleted',kind,flush=True)
def capture():
    if (out/'image').exists():raise RuntimeError('Image exists')
    assert 'PASS staged' in (out/'stage.log').read_text()
    instance=resources('build')['Windows']
    if not (out/'seal.cmdid').exists():
        send(instance,(here/'Seal.ps1').read_text(),'seal')
    for _ in range(64):
        host=aws('ec2','describe-instances','--instance-ids',instance)['Reservations'][0]['Instances'][0]
        if host['State']['Name']=='stopped':break
        time.sleep(10)
    else:raise TimeoutError('Sysprep shutdown')
    if host['ImageId']!=base or len(host['BlockDeviceMappings'])!=1:raise RuntimeError('Unexpected source')
    print('Builder stopped',flush=True)
    tags='Tags=[{Key=Project,Value=WinLockAMI},{Key=Source,Value='+instance+'}]'
    image=aws('ec2','create-image','--instance-id',instance,'--name','WinLock-2025-0.32.9-'+instance,'--no-reboot','--tag-specifications','ResourceType=image,'+tags,'ResourceType=snapshot,'+tags)['ImageId']
    (out/'image').write_text(image)
    print('Private image',image,flush=True)
def image_ready():
    image=(out/'image').read_text()
    for _ in range(100):
        info=aws('ec2','describe-images','--owners','self','--image-ids',image)['Images'][0]
        if info['State']=='available':break
        if info['State']=='failed':raise RuntimeError(info['StateReason'])
        time.sleep(15)
    else:raise TimeoutError('image')
    assert not info['Public'] and info['Platform']=='windows' and info['VirtualizationType']=='hvm'
    ebs=info['BlockDeviceMappings'][0]['Ebs']
    assert not ebs['Encrypted']
    assert not aws('ec2','describe-snapshot-attribute','--snapshot-id',ebs['SnapshotId'],'--attribute','createVolumePermission')['CreateVolumePermissions']
    save('ami.json',info)
    print('Private only',image,ebs['SnapshotId'],flush=True)
def importkey(y):
    import tempfile
    folder=Path(tempfile.mkdtemp(prefix='winlock-ami-test-'))
    key=folder/'desktop.pem'
    subprocess.run(['ssh-keygen','-t','rsa','-m','PEM','-b','2048','-N','','-q','-f',str(key)],check=True)
    (out/'desktop.keypath').write_text(str(key))
    return y.replace('  Windows:\n',"""  TestKey:
    Type: AWS::EC2::KeyPair
    Properties:
      KeyName: !Ref 'AWS::StackName'
      PublicKeyMaterial: '"""+key.with_suffix('.pem.pub').read_text().split(' ')[0]+' '+key.with_suffix('.pem.pub').read_text().split(' ')[1]+"""'
  Windows:
""").replace('      ImageId: !Ref Image','      KeyName: !Ref TestKey\n      ImageId: !Ref Image')
def dropkey():
    k=out/'desktop.keypath'
    if k.exists():
        key=Path(k.read_text())
        if key.name!='desktop.pem' or key.parent.parent!=Path('/tmp') or not key.parent.name.startswith('winlock-ami-test-'):raise ValueError('key path')
        key.unlink(missing_ok=True)
        key.with_suffix('.pem.pub').unlink(missing_ok=True)
        key.parent.rmdir()
        k.unlink()
def verify(kind):
    node=ready(kind)
    ps=Path('packaging/azure/Verify.ps1').read_text().replace('WinLockAzure','WinLockEC2').replace('AddMinutes(4)','AddMinutes(12)')
    ps+="""\nif ((Get-Service AmazonSSMAgent).Status -ne 'Running') {throw 'SSM unavailable'}
if ((Get-LocalUser | Where-Object {$_.SID.Value -match '-501$' -and $_.Enabled})) {throw 'Guest enabled'}
if (Get-LocalGroupMember -SID S-1-5-32-555) {throw 'Unexpected Remote Desktop Users'}
(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
"""
    if 'PASS WinLock 0.32.9' not in send(node,ps,kind+'-boot',960):raise RuntimeError('Boot')
def loadtests(kind):
    files=[out/'control.test.exe',release/'inventory-windows.json',Path('scripts/Test-WinLock.ps1')]
    script=r"""
$dir="$env:ProgramFiles\WinLockEC2"
$zip=Join-Path $dir 'tests.zip'
Read-S3Object -BucketName '__BUCKET__' -Key lab.zip -File $zip -Region us-east-1 |Out-Null
if ((Get-FileHash $zip).Hash -ne '__HASH__') {throw 'Test bundle hash'}
Expand-Archive $zip -DestinationPath $dir -Force
Remove-Item $zip
Set-Location $dir
$env:WINLOCK_WFP_DRILL='1'
.\control.test.exe '-test.timeout' '240s' '-test.v' '-test.run' '^Test(WFPRollback|LiveScopes|WatchdogRelease)$'
if ($LASTEXITCODE) {throw 'WFP failed'}
"""
    log=transfer(kind,files,script,kind+'-wfp')
    if any('--- PASS: Test'+n not in log for n in ['WFPRollback','LiveScopes','WatchdogRelease']):raise RuntimeError('Missing WFP result')
def desk(kind):
    from desktop import run
    run(resources(kind)['Windows'],Path((out/'desktop.keypath').read_text()),aws,send,here)
def soak(kind):
    assert kind=='medium'
    node=resources(kind)['Windows']
    log=send(node,(here/'Endurance.ps1').read_text(),'endurance',7800)
    if 'PASS two hours and audit restoration' not in log:raise RuntimeError('Endurance failed')
def reboot(kind):
    node=resources(kind)['Windows']
    aws('ec2','reboot-instances','--instance-ids',node)
    time.sleep(100)
    ready(kind)
    ps=Path('packaging/azure/Verify.ps1').read_text().replace('WinLockAzure','WinLockEC2').replace('AddMinutes(4)','AddMinutes(12)')
    log=send(node,ps+"\n(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')",kind+'-reboot')
    before=(out/(kind+'-boot.log')).read_text().strip().splitlines()[-1]
    if 'PASS WinLock 0.32.9' not in log or log.strip().splitlines()[-1]<=before:raise RuntimeError('Restart not verified')
def passed(kind):
    if kind=='medium':
        for file,match in [('endurance','PASS two hours and audit restoration'),('desktop','PASS interactive'),('medium-wfp','--- PASS: TestWFPRollback'),('medium-reboot','PASS WinLock 0.32.9')]:
            if match not in (out/(file+'.log')).read_text():raise RuntimeError(file)
    if 'PASS WinLock 0.32.9' not in (out/(kind+'-boot.log')).read_text():raise RuntimeError('boot')
    (out/(kind+'.passed')).write_text((out/'image').read_text())
if __name__=='__main__':
    check()
    action=sys.argv[1]
    if action=='start':start(sys.argv[2])
    elif action=='stage':stage()
    elif action=='cleanup': cleanup(sys.argv[2])
    elif action=='capture':capture()
    elif action=='wait':image_ready()
    elif action in ('verify','loadtests','desk','soak','reboot','passed'):globals()[action](sys.argv[2])
    elif action=='dropkey':dropkey()
    else: raise ValueError(action)
