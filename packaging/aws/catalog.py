"""Seller-only WinLock draft. No release or public visibility operations."""
from lab import aws,check,out,save
import time,sys,json,hashlib
title='WinLock for Windows Server 2025'
rates={'medium':'0.008','large':'0.015','xlarge':'0.020','2xlarge':'0.025'}
def call(op,*args):return aws('marketplace-catalog',op,'--catalog','AWSMarketplace',*args)
def change(kind,action,details,ident=None):
    entity={'Type':kind+'@1.0'}
    if ident:entity['Identifier']=ident
    return dict(ChangeType=action,Entity=entity,DetailsDocument=details)
def submit(name,changes):
    path=out/(name+'.id')
    if not path.exists():
        save(name+'.json',changes)
        token=hashlib.sha256(json.dumps(changes).encode()).hexdigest()[:32]
        result=call('start-change-set','--client-request-token',token,'--change-set-name','WinLock '+name,'--change-set','file://'+str(out/(name+'.json')))
        path.write_text(result['ChangeSetId'])
    for i in range(80):
        r=call('describe-change-set','--change-set-id',path.read_text().strip())
        if r['Status'] in ('SUCCEEDED','FAILED','CANCELLED'):
            save(name+'-status.json',r)
            if r['Status']!='SUCCEEDED':raise RuntimeError([r.get('FailureDescription'),[c.get('ErrorDetailList') for c in r['ChangeSet']]])
            ref=r['ChangeSet'][0]['Entity']['Identifier'].split('@')[0]
            print(name,ref,flush=True)
            return ref
        time.sleep(6)
    raise TimeoutError(name)
def current(ref):
    return call('describe-entity','--entity-id',ref)
def draft():
    if not (out/'product.id').exists():
        if any('winlock' in e.get('Name','').lower() for e in call('list-entities','--entity-type','AmiProduct')['EntitySummaryList']):raise RuntimeError('Existing product')
    p=submit('product',[change('AmiProduct','CreateProduct',dict(ProductTitle=title))])
    (out/'product.ref').write_text(p)
    o=submit('offer',[change('Offer','CreateOffer',dict(ProductId=p,Name=title+' - hourly'))])
    (out/'offer.ref').write_text(o)
    for name,verb,body in [
        ('legal','UpdateLegalTerms',dict(Terms=[dict(Type='LegalTerm',Documents=[dict(Type='StandardEula',Version='2022-07-14')])])),
        ('support','UpdateSupportTerms',dict(Terms=[dict(Type='SupportTerm',RefundPolicy='For a full refund of WinLock software charges, email support@tech-academy.online within 7 days of purchase with your AWS Marketplace agreement ID. AWS infrastructure charges are excluded.')])),
        ('description','UpdateInformation',dict(Name=title+' - hourly',Description='Monitor and investigate activity on one new Windows Server 2025 EC2 instance. Software is billed hourly by instance type. AWS infrastructure and Windows charges apply separately. No Academy or hosted exchange membership required.'))]:
        submit(name,[change('Offer',verb,body,current(o)['EntityIdentifier'])])
def price(p,o,sizes):
    names=['t3.'+s for s in sizes]
    if not names:raise ValueError('No qualified sizes')
    return [change('AmiProduct','AddDimensions',[dict(Key=n,Name=n,Description=n,Types=['Metered'],Unit='Hrs') for n in names],p),
            change('Offer','UpdatePricingTerms',dict(PricingModel='Usage',Terms=[dict(Type='UsageBasedPricingTerm',CurrencyCode='USD',RateCards=[dict(RateCard=[dict(DimensionKey='t3.'+s,Price=rates[s]) for s in sizes])])]),o),
            change('AmiProduct','AddInstanceTypes',dict(InstanceTypes=names),p),
            change('AmiProduct','AddRegions',dict(Regions=['us-east-1']),p)]
if __name__=='__main__':
    check()
    if sys.argv[1]=='draft':draft()
    elif sys.argv[1]=='price':
        p,o=[current((out/(x+'.ref')).read_text()) for x in ['product','offer']]
        sizes=[s for s in rates if (out/(s+'.passed')).exists() and (out/(s+'.passed')).read_text()==(out/'image').read_text()]
        if 'medium' not in sizes: raise RuntimeError('Endurance test required for this image')
        if p['DetailsDocument']['Description']['Visibility']!='Draft' or o['DetailsDocument']['State']!='Draft':
            raise RuntimeError('Only unpublished drafts may be edited')
        if o['DetailsDocument']['ProductId']!=(out/'product.ref').read_text() or p['DetailsDocument']['Description']['ProductTitle']!=title:
            raise RuntimeError('Product mismatch')
        submit('prices',price(p['EntityIdentifier'],o['EntityIdentifier'],sizes))
