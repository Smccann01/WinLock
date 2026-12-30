from catalog import call,change,check,current,out,json,title,save
from lab import resources,aws,here
import subprocess,tempfile,time,sys
check()
p=(out/'product.ref').read_text()
info=current(p)
data=json.loads((here/'offer.json').read_text())
if info['DetailsDocument']['Description']['ProductTitle']!=title:raise RuntimeError('Unexpected title')
subprocess.run(['ffmpeg','-v','error','-y','-i',str(here/'professional-logo-for-winlock.jpg'),'-map_metadata','-1','-vf','scale=640:640:flags=lanczos','-frames:v','1',str(out/'winlock-logo.png')],check=True)
bucket=resources(sys.argv[1])['Transfer']
key='winlock-logo.png'
aws('s3api','put-object','--bucket',bucket,'--key',key,'--body',str(out/'winlock-logo.png'),'--content-type','image/png')
try:
    data['LogoUrl']=subprocess.check_output(['aws','s3','presign','s3://'+bucket+'/'+key,'--expires-in','900','--region','us-east-1'],text=True).strip()
    changes=[change('AmiProduct','UpdateInformation',data,info['EntityIdentifier'])]
    with tempfile.NamedTemporaryFile(mode='w') as f:
        json.dump(changes,f)
        f.flush()
        cid=call('start-change-set','--change-set-name','WinLock description and logo','--change-set','file://'+f.name)['ChangeSetId']
    (out/'wordmark.id').write_text(cid)
    for _ in range(50):
        r=call('describe-change-set','--change-set-id',cid)
        if r['Status']=='SUCCEEDED':break
        if r['Status'] in ['FAILED','CANCELLED']:
            print([e['ErrorCode'] for c in r['ChangeSet'] for e in c.get('ErrorDetailList',[])])
            raise RuntimeError('Change failed')
        time.sleep(6)
    else:raise TimeoutError(cid)
    document=current(p)['DetailsDocument']
    desc=dict(document['Description'],LogoUrl=document['PromotionalResources']['LogoUrl'])
    if '?' in desc['LogoUrl']:raise RuntimeError('Logo not copied by AWS')
    save('saved-description.json',desc)
    print('Saved',desc['ProductTitle'],desc['LogoUrl'])
finally:
    aws('s3api','delete-object','--bucket',bucket,'--key',key)
