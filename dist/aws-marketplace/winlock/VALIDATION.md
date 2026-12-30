# WinLock 0.32.9 · AWS Marketplace draft

20 December 2026 (Chicago) · us-east-1 · Windows Server 2025 Datacenter

The product prod-stlodxhqf7p72 and offer offer-i227n257eaozm are drafts. AWS returned the saved prices below. Buyers cannot purchase this draft. The charge covers the configured EC2 image. The standalone installer remains free. Infrastructure and Windows charges are separate.

| EC2 size | USD per hour | Software for 730 hours | Evidence sequence on boot |
|---|---:|---:|---|
| t3.medium | 0.008 | 5.84 | 3 to 4 |
| t3.large | 0.015 | 10.95 | 2 to 3 |
| t3.xlarge | 0.020 | 14.60 | 1 to 2 |
| t3.2xlarge | 0.025 | 18.25 | 1 to 2 |

The seller readback in [verified.json](verified.json) records the standard contract, refund terms, prices, hosted logo, stack deletions and private source IDs. The original JPEG was preserved. The PNG returned by AWS matched the upload byte for byte.

## Test scope

All four instances booted independently from the same private AMI. Each passed installer verification, WinLock version and LocalService identity checks, WebView2 and Start menu checks, inventory freshness, local evidence audit, SSM availability and guest and remote access group checks. The lab used encrypted test volumes, IMDSv2 and no inbound security group rules. On medium, an initial four-minute readiness window expired. Setup finished automatically. Allow 15 to 20 minutes from launch and check the task before troubleshooting. See [launch instructions](USAGE.md).

Only t3.medium received the following extended tests.

- [Desktop](desktop.log) via a private Systems Manager tunnel. Both dashboard launches showed fresh data. Inventory views, help, export entry point, admin status, Shadow Defense, simulation, incidents, services, investigations and recovery navigation passed. Two warnings and partial data appeared before optional Security log configuration. The navigation test did not authorize automated defense.
- [Firewall](medium-wfp.log) using a separate Windows test executable and loopback TCP. Shield and Scalpel scope checks passed. Timeout, cancellation, process exit and watchdog tests recovered connectivity. This does not establish routed traffic behavior or end-to-end enforcement through the signed GUI.
- [Endurance](endurance.log) with temporary Security log access and process creation, termination and filtering platform success auditing. Over 7,236 seconds all 121 checks showed a subscription. No reported drops, gaps, collector issues or service restarts. Peak sampled working set 65.8 MiB, private memory 56.6 MiB, 192 handles and maximum sample age 59.9 seconds. Settings restored. This was an idle lab run, not a load benchmark.
- [Reboot](medium-reboot.log) verified a new Windows boot time and new evidence advancing from 138 to 139 after restoration.

## Release boundary

[Marketplace validation](delivery-validation.json) succeeded with intent VALIDATE. AWS copied the image for validation. CloudTrail showed Marketplace added one source launch grant and one snapshot grant. Both were removed and verified empty. The AWS-managed copy is outside the seller account. Five lab stacks were deleted. The retained seller AMI uses one private, unencrypted 40 GiB source snapshot that incurs storage charges.

No version was submitted for release, no public offer was requested, and no buyer purchase was tested. Before ingestion, refresh the product revision in the delivery request after pricing changes. Marketplace requires a sample security group rule. The draft uses 192.0.2.1/32 on TCP 3389 and the launch guide directs operators to remove it and use the private tunnel. Recheck grants after any further validation or ingestion.
