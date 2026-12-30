# WinLock 0.32.9 for Windows Server 2025

This image monitors the new server you launch. The standalone installer is also available free. No membership or exchange subscription is required. EC2, Windows, storage and network costs are separate from the hourly software price.

## Launch and connect

1. Choose an EC2 RSA key pair and keep the private key on your workstation. Use a 40 GiB or larger encrypted root volume, require IMDSv2 and attach an instance profile with Systems Manager core permissions. Select a security group with no inbound rules. Remove the Marketplace sample RDP rule for 192.0.2.1/32. Allow outbound access to Systems Manager over HTTPS and Microsoft certificate and update services over HTTP and HTTPS.
2. Allow 15 to 20 minutes for first boot on a small instance. EC2Launch sets a unique Administrator password. A startup task verifies and installs WinLock, starts the service under LocalService, creates the Start menu shortcut and removes itself. Systems Manager may report Online before installation finishes.
3. From an authorized workstation with AWS CLI and Session Manager plugin, replace INSTANCE_ID and run the following command. Keep the session open.

    aws ssm start-session --region us-east-1 --target INSTANCE_ID --document-name AWS-StartPortForwardingSession --parameters portNumber=3389,localPortNumber=13389

4. Use EC2 Get Windows password with your launch key. Connect your Remote Desktop client to 127.0.0.1:13389 as Administrator. Check the remote identity before accepting the certificate. Do not open public RDP. If the tunnel fails, check the instance profile, operator permissions, outbound connectivity and SSM Agent status.

## Verify monitoring

Open WinLock from Start. Check for a fresh sample on the correct host. From elevated 64-bit Windows PowerShell run

    Get-Service WinLock
    & "$env:ProgramFiles\WinLock\control.exe" version
    & "$env:ProgramFiles\WinLock\control.exe" audit

Expect Running, version 0.32.9 and an evidence audit after at least two samples. If the shortcut is missing, check Get-ScheduledTaskInfo WinLockFirstBoot while setup is pending. Check network and certificate validation failures before retrying. Keep signature checks enabled.

## Decide whether to add Security log coverage

Partial data can appear before Security log access is granted. Review Activity and the collector warnings. Check local policy first.

    $guide = "$env:ProgramFiles\WinLockEC2\Set-WinLockAudit.ps1"
    & $guide -Action Status

With administrator approval, run the guide with -Action AccessOnly to grant read access under existing policy, or -Action Enable to also enable success auditing for process creation, termination and filtering platform connections. Confirm the prompt. This restarts WinLock and may increase event volume and record sensitive details. Check Activity again after the next sample. Run the guide with -Action Restore before uninstalling to undo its changes.

## Investigate and recover

Start with Incidents. Compare the timeline with Processes and Listeners. Save evidence to restricted storage. Review proposed actions in Shadow Defense before authorizing any response. Keep an independent recovery route available and avoid blocking management traffic. Check Recovery and fresh observations after any temporary restriction.

Close Remote Desktop and the tunnel when finished. Stop or terminate the instance when monitoring is no longer needed. Preserve required evidence before termination. Retained storage can continue to incur charges.

Email support@tech-academy.online with the version, instance type and symptoms. Exclude credentials, keys and raw evidence.
