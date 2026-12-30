from pathlib import Path
import json,subprocess,hashlib
root=Path(__file__).resolve().parent
screens=root/'screens'
s=Path('ui/inbox-check.cjs').read_text().split('    await click("Incidents");')[0]
s=s.replace('require("playwright-core")','require("./ui/node_modules/playwright-core")').replace('width: 1180, height: 900','width: 1280, height: 930')
def row(n,st,d='',label='',acts=[]):
 return dict(Name=n,State=st,Detail=d,Label=label,Actions=acts)
def digest(x):return hashlib.sha256(x.encode()).hexdigest()
rows={
'Services':[row('LabReports','Running','Automatic · PID 1940\nAccount: LocalService\nDepends on: None listed\nTraining report viewer','Reports worker'),row('EventLog','Running','Automatic · PID 1000','Windows Event Log'),row('WinLock','Running','Automatic · PID 2480','WinLock')],
'Processes':[row('Reports.exe','Visible',r'''Parent PID 880 · 4 threads
Started 2026-12-19T13:46:00Z
C:\Lab\Reports.exe
Owner S-1-5-19''','PID 1940'),row('services.exe','Limited details','Parent PID 724 · 8 threads','PID 880')],
'Listeners':[row('127.0.0.1:8443','PID 1940','TCP'),row('127.0.0.1:9100','PID 2260','TCP')],
'Startup':[row('Operator / Run / Reports','Startup value',digest('reports')),row('Machine / Run / Training','Startup value',digest('training'))],
'Tasks':[row('Lab\\Daily report','Task definition',digest('daily report')),row('Lab\\Inventory','Task definition',digest('inventory'))],
'Accounts':[row('LabReader','Disabled','Normal user account'),row('LabOperator','Enabled','Normal user account')],
'Sessions':[row('Session 2','Active','Current operator session','RDP-Tcp#1'),row('Session 3','Disconnected','','RDP-Tcp#2')],
'Sign-ins':[row('2026-12-19T13:42:10Z','Failed','4625 · LabReader · 192.0.2.14'),row('2026-12-19T13:45:00Z','Success','4624 · LabOperator · 192.0.2.22')],
'Files':[row('C:\\Lab\\training.txt','Custom',digest('training file'),'', ['Remove watch'])]+[row('C:\\Program Files\\WinLock\\'+n,'',digest(n)) for n in ['canary.txt','policy.json']]+[row('C:\\Windows\\System32\\drivers\\etc\\hosts','',digest('hosts'))],
'Tools':[row(n,'Windows','Open '+v+' in a separate administrator window. Windows edition and policy apply.','',['Open']) for n,v in [('Event Viewer','eventvwr.msc'),('Local Users and Groups','lusrmgr.msc'),('Task Manager','Taskmgr.exe'),('Task Scheduler','taskschd.msc'),('Windows Firewall','wf.msc'),('Windows Services','services.msc')]]}
rows['Services'][0]['Refusal']='Use Windows Services under Tools for operating system and third-party services.'
s=s.replace('Inventory: async () => ({ Rows: [] }),','''Inventory: async g => ({Rows:(%s)[g]||[]}),
  ShadowReport:async()=>{},PreviewArm:async()=>{},PolicySettings:async()=>{},
  AlertSettings:async()=>({Policy:{Enabled:false, Rules:["FIM-01"],Version:1,Cooldown:15},Rules:["BL-01","NET-01","FIM-01","DRV-01","DRV-02","ID-01","ID-02","HM-01","COR-01"],Revision:"v1"}),'''%json.dumps(rows))
s=s.replace('History: "",','''History: JSON.stringify({action:"Open",group:"Tools",target:"Event Viewer",at:"2026-12-19T13:48:00Z",note:"Check training sign-ins",operator:"LabOperator",state:"completed"}),''')
s+='''
for(const name of %s) {
 await page.getByRole('navigation',{name:'Admin sections'}).getByRole('button',{name,exact:true}).click()
 if (name==="Alerts") await page.getByLabel('Record alerts').waitFor()
 else if(name!=="WinLock") await page.locator('.inventory button').first().waitFor()
 await page.evaluate(()=>document.fonts.ready)
 await page.screenshot({path:'manuals/0.32.9/screens/'+name.toLowerCase()+'.png'})
}
assert.deepEqual(errors,[])
} finally {await b.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
'''%json.dumps(['WinLock',*rows,'Alerts','History'])
subprocess.run(['node','-'],input=s,text=True,check=True)
s=Path('ui/watch-check.cjs').read_text().replace('require("playwright-core")','require("./ui/node_modules/playwright-core")').replace('bin/Investigate-0.25.0-fixture.png','manuals/0.32.9/screens/investigate.png')
for hook,name in [('await note.fill("Resolved in lab");','cases'),('await click("Prepare follow-up review");','recovery'),('await page.getByLabel("Include sign-in history").uncheck();','monitoring')]:
 assert hook in s
 s=s.replace(hook,'await page.screenshot({path:"manuals/0.32.9/screens/'+name+'.png"});\n    '+hook)
subprocess.run(['node','-'],input=s,text=True,check=True)
