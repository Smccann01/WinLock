Get-Process *sysprep*,*ec2launch* -ErrorAction SilentlyContinue|select Name,StartTime
Get-ScheduledTaskInfo WinLockSeal -ErrorAction SilentlyContinue
Get-Content "$env:windir\System32\Sysprep\Panther\setuperr.log" -Tail 8 -ErrorAction SilentlyContinue
Get-Content "$env:ProgramData\Amazon\EC2Launch\log\agent.log" -Tail 10 -ErrorAction SilentlyContinue
