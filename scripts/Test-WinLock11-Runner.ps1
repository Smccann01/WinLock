# Tests the platform gate and result parsing only. No installation.
$ErrorActionPreference='Stop'
$tokens=$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Test-WinLock11.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false) | ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }
function Reject([scriptblock]$test){
    try {& $test} catch {return}
    throw 'Invalid input accepted'
}
$client=@{Caption='Microsoft Windows 11 Enterprise';ProductType=1;BuildNumber='26200'}
Assert-Client $client 'AMD64' $true
Reject {Assert-Client @{Caption='Microsoft Windows Server 2025';ProductType=3;BuildNumber=26100} 'AMD64' $true}
Reject {Assert-Client @{Caption='Microsoft Windows 10 Pro';ProductType=1;BuildNumber=19045} 'AMD64' $true}
Reject {Assert-Client $client 'AMD64' $false}
Reject {Assert-Client $client 'ARM64' $true}
$lines=foreach($i in 1..5){
    "Launch $i window=1200 ms ready=2000 ms fresh=True"
    'PASS dashboard rendered local view for this endpoint (Connected)'
}
$lines+='PASS Investigations collected inventory and opened cases, recovery and monitoring'
if((Read-LaunchResults $lines).Review){throw 'Unexpected review'}
if(!(Read-LaunchResults ($lines -replace 'Connected','Partial data')).Review){throw 'Partial status missed'}
if(!(Read-LaunchResults ($lines -replace 'ready=2000','ready=60001')).Review){throw 'Slow start missed'}
Reject {Read-LaunchResults ($lines -replace 'fresh=True','fresh=False')}
Reject {Read-LaunchResults ($lines -replace 'Launch 2','Launch 1')}
Reject {Read-LaunchResults $lines[0..9]}
'PASS platform and result checks'
foreach($file in $args){
    $result=Read-LaunchResults (Get-Content $file)
    "Replay only $file - Review=$($result.Review) ready=$($result.ReadyMs)"
}
