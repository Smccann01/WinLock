"""VALIDATE creates no version but Marketplace can copy the image and leave grants. Audit grants after use."""
from catalog import call, change, check, current, json, out, save, time, title
from lab import here

def validate():
    check()
    product = current((out / 'product.ref').read_text().strip())
    description = product['DetailsDocument']['Description']
    if description['ProductTitle'] != title or description['Visibility'] != 'Draft':
        raise RuntimeError('Unexpected draft')
    image = json.loads((out / 'ami.json').read_text())
    if image['Public'] or image['ImageId'] != (out / 'image').read_text().strip():
        raise RuntimeError('Check source image')
    source = dict(AmiId=image['ImageId'],
                  AccessRoleArn='arn:aws:iam::740185440674:role/SentinelMarketplaceIngestion',
                  ScanningPort=3389, UserName='Administrator',
                  OperatingSystemName='WIN2025',
                  OperatingSystemVersion='Windows Server 2025 Datacenter x86_64')
    details = dict(AmiSource=source, RecommendedInstanceType='t3.medium',
                    SecurityGroups=[dict(IpProtocol='tcp', FromPort=3389, ToPort=3389, IpRanges=['192.0.2.1/32'])],
                   UsageInstructions=(here / 'USAGE.md').read_text())
    version = dict(VersionTitle='0.32.9', ReleaseNotes='Windows Server 2025 with signed WinLock setup at first boot, local monitoring, investigation dashboard, Shadow Defense and optional Security log setup.')
    payload = dict(Version=version, DeliveryOptions=[dict(Details=dict(AmiDeliveryOptionDetails=details))])
    path = 'delivery-options.json'
    save(path, [change('AmiProduct', 'AddDeliveryOptions', payload, product['EntityIdentifier'])])
    cid = call('start-change-set', '--intent', 'VALIDATE', '--change-set-name',
               'Validate WinLock delivery only', '--change-set', 'file://' + str(out / path))['ChangeSetId']
    (out / 'delivery-validation.id').write_text(cid)
    monitor(cid)

def monitor(cid):
    for _ in range(150):
        response = call('describe-change-set', '--change-set-id', cid)
        if response['Status'] in ('FAILED', 'SUCCEEDED', 'CANCELLED'):
            save('delivery-validation.json', response)
            print(cid, response['Status'])
            if response['Status'] != 'SUCCEEDED':
                raise RuntimeError([response.get('FailureDescription'), [c.get('ErrorDetailList') for c in response['ChangeSet']]])
            return
        time.sleep(45)
    raise TimeoutError(cid)

if __name__ == '__main__':
    import sys
    if sys.argv[1:] == ['status']:
        check()
        monitor((out / 'delivery-validation.id').read_text().strip())
    else:
        validate()
