"""Read back seller-side WinLock settings, lab deletion and private image permissions."""
from decimal import Decimal
from catalog import check, current, rates, title
from lab import aws, json, out, save, sizes, stackid


def verify():
    check()
    product, offer = [current((out / (x + '.ref')).read_text().strip())['DetailsDocument']
                      for x in ['product', 'offer']]
    assert product['Description']['ProductTitle'] == title
    assert product['Description']['Visibility'] == offer['State'] == 'Draft'
    assert offer['ProductId'] == (out / 'product.ref').read_text().strip()
    assert product['PromotionalResources']['LogoUrl'] == json.loads((out / 'saved-description.json').read_text())['LogoUrl']
    assert (out / 'aws-served-logo.png').read_bytes() == (out / 'winlock-logo.png').read_bytes()
    terms = {t['Type']: t for t in offer['Terms']}
    legal = terms['LegalTerm']['Documents'][0]
    assert legal['Type'] == 'StandardEula' and legal['Version'] == '2022-07-14'
    refund = terms['SupportTerm']['RefundPolicy']
    assert refund == json.loads((out / 'support.json').read_text())[0]['DetailsDocument']['Terms'][0]['RefundPolicy']
    pricing = terms['UsageBasedPricingTerm']
    assert pricing['CurrencyCode'] == 'USD'
    card = {x['DimensionKey']: x['Price'] for c in pricing['RateCards'] for x in c['RateCard']}
    image = (out / 'image').read_text().strip()
    expected = {'t3.' + s: Decimal(r) for s, r in rates.items()
                if (out / (s + '.passed')).exists() and (out / (s + '.passed')).read_text().strip() == image}
    assert expected == {k: Decimal(v) for k, v in card.items()}
    print('Verified draft rates', card, flush=True)
    deleted = {}
    for kind in sizes:
        stack = aws('cloudformation', 'describe-stacks', '--stack-name', stackid(kind))['Stacks'][0]
        assert stack['StackStatus'] == 'DELETE_COMPLETE'
        deleted[kind] = stack['StackStatus']
    assert not (out / 'desktop.keypath').exists()
    machines = aws('ec2', 'describe-instances', '--filters', 'Name=tag:Project,Values=WinLockAMI')['Reservations']
    assert all(i['State']['Name'] == 'terminated' for r in machines for i in r['Instances'])
    assert not aws('ec2', 'describe-volumes', '--filters', 'Name=tag:Project,Values=WinLockAMI')['Volumes']
    images = aws('ec2', 'describe-images', '--owners', 'self', '--filters', 'Name=tag:Project,Values=WinLockAMI')['Images']
    assert len(images) == 1 and images[0]['ImageId'] == image and not images[0]['Public']
    assert not aws('ec2', 'describe-image-attribute', '--image-id', image, '--attribute', 'launchPermission')['LaunchPermissions']
    snap = images[0]['BlockDeviceMappings'][0]['Ebs']['SnapshotId']
    snapshots = aws('ec2', 'describe-snapshots', '--owner-ids', 'self', '--filters', 'Name=tag:Project,Values=WinLockAMI')['Snapshots']
    assert len(snapshots) == 1 and snapshots[0]['SnapshotId'] == snap
    assert not aws('ec2', 'describe-snapshot-attribute', '--snapshot-id', snap, '--attribute', 'createVolumePermission')['CreateVolumePermissions']
    save('verified.json', dict(ProductId=offer['ProductId'], Offer=offer['Id'], State=offer['State'],
         RatesUSD=card, Contract={k: legal[k] for k in ('Type', 'Version')}, Refund=refund, Logo=product['PromotionalResources']['LogoUrl'],
         Stacks=deleted, PrivateImage=image, PrivateSnapshot=snap))
    print('Verified cleanup and private source', image, snap)


if __name__ == '__main__':
    verify()
