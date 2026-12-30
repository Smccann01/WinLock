"""Resume only the approved WinLock 0.32.9 hourly release."""
from catalog import aws, call, change, check, current, out, save, title, rates
import hashlib, json, sys, time
from decimal import Decimal

P='prod-stlodxhqf7p72'
O='offer-i227n257eaozm'
AMI='ami-0c6e05de93565292a'
def load(name):
    return json.loads((out/name).read_text())

def preflight():
    p,o=current(P),current(O)
    d,f=p['DetailsDocument'],o['DetailsDocument']
    desc=d['Description']
    assert desc['ProductTitle']==title and desc['ProductCode']=='elu4u63cyx9p4yh4dmgbrksyn'
    assert d['RegionAvailability']['Regions']==['us-east-1']
    assert f['ProductId']==P and not f.get('Targeting')
    terms={t['Type']:t for t in f['Terms']}
    assert set(terms)=={'LegalTerm','SupportTerm','UsageBasedPricingTerm'}
    assert terms['SupportTerm']['RefundPolicy']==load('verified.json')['Refund']
    legal,=terms['LegalTerm']['Documents']
    assert legal['Type']=='StandardEula' and legal['Version']=='2022-07-14'
    bill=terms['UsageBasedPricingTerm']
    card,=bill['RateCards']
    approved={'t3.'+s:Decimal(v) for s,v in rates.items()}
    assert set(d['Compatibility']['AvailableInstanceTypes'])==set(approved)
    assert bill['CurrencyCode']=='USD' and {r['DimensionKey']:Decimal(r['Price']) for r in card['RateCard']}==approved
    assert all((out/(s+'.passed')).read_text().strip()==AMI for s in rates)
    return p,o

def run(step,kind,action,details,ref):
    ticket=out/(step+'.id')
    if not ticket.exists():
        body=[change(kind,action,details,ref)]
        save(step+'.json',body)
        token=hashlib.sha256(json.dumps(body).encode()).hexdigest()[:32]
        cid=call('start-change-set','--client-request-token',token,'--change-set-name','WinLock '+step,'--change-set','file://'+str(out/(step+'.json')))['ChangeSetId']
        ticket.write_text(cid)
    cid=ticket.read_text().strip()
    old=None
    for i in range(240):
        r=call('describe-change-set','--change-set-id',cid)
        c,=r['ChangeSet']
        assert c['ChangeType']==action and c['Entity']['Identifier'].split('@')[0]==ref.split('@')[0]
        status=r['Status']
        if old!=status: print(step,cid,status,flush=True)
        old=status
        if status in ('SUCCEEDED','FAILED','CANCELLED'):
            save(step+'-status.json',r)
            if status!='SUCCEEDED':raise RuntimeError([r.get('FailureDescription'),c.get('ErrorDetailList')])
            return
        time.sleep(35 if step in ('ingestion','public') else 9)
    raise TimeoutError(cid)

def publish():
    check()
    validation=load('delivery-validation.json')
    assert validation['Status']=='SUCCEEDED' and validation['Intent']=='VALIDATE'
    payload=load('delivery-options.json')[0]['DetailsDocument']
    assert payload==validation['ChangeSet'][0]['DetailsDocument']
    assert payload['Version']['VersionTitle']=='0.32.9'
    src=payload['DeliveryOptions'][0]['Details']['AmiDeliveryOptionDetails']['AmiSource']
    assert src['AmiId']==AMI and src['AccessRoleArn']=='arn:aws:iam::740185440674:role/SentinelMarketplaceIngestion'
    image,=aws('ec2','describe-images','--owners','self','--image-ids',AMI)['Images']
    assert image['State']=='available' and not image['Public']
    for step,kind,action,details in [('ingestion','AmiProduct','AddDeliveryOptions',payload),('limited','AmiProduct','ReleaseProduct',{}),('hourly-release','Offer','ReleaseOffer',{}),('public','AmiProduct','UpdateVisibility',{'TargetVisibility':'Public'})]:
        p,o=preflight()
        d=p['DetailsDocument']
        if not (out/(step+'.id')).exists():
            assert d['Description']['Visibility']==('Draft' if step in ('ingestion','limited') else 'Limited')
            assert o['DetailsDocument']['State']==('Released' if step=='public' else 'Draft')
            assert [v['VersionTitle'] for v in (d.get('Versions') or [])]==([] if step=='ingestion' else ['0.32.9'])
        run(step,kind,action,details,(o if kind=='Offer' else p)['EntityIdentifier'])
    p,o=preflight()
    d=p['DetailsDocument']
    summary=dict(product=P,offer=O,visibility=d['Description']['Visibility'],productState=d['Description']['ProductState'],offerState=o['DetailsDocument']['State'],versions=[v['VersionTitle'] for v in d['Versions']],rates=rates)
    print(summary)
    save('release-confirmation.json',summary)
    assert (summary['visibility'],summary['productState'],summary['offerState'])==('Public','Active','Released')
if __name__=='__main__':
    if sys.argv[1:]==['release'] and __debug__:publish()
