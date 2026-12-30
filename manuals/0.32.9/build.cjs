const fs=require('fs'), path=require('path')
const site=path.resolve(__dirname,'../../bin/academy-0329')
const md=require(site+'/node_modules/markdown-it')({typographer:true})
const read=f=>fs.readFileSync(path.join(__dirname,f),'utf8')
const chapters=new Map()
fs.copyFileSync(path.join(__dirname,'screens/monitoring.png'),site+'/public/winlock/guide-monitoring.png')
for(const part of read('chapters.md').split(/^# /m).slice(1)){
 const [header,...lines]=part.trim().split('\n')
 const [id,title,group,img]=header.split(' | ')
 let body=md.render(lines.join('\n').replace(/^## /gm,'### ')).replace(/<blockquote>/g,'<blockquote class="wl-notice">')
 if(img!=='-'){
   const fn='guide-'+img+'.png'
   fs.copyFileSync(path.join(__dirname,'screens',img+'.png'),site+'/public/winlock/'+fn)
   const src='/assets/winlock/'+fn+'?v=0.32.9'
   body=body.replace('</p>',`</p>
<figure class="download-preview"><a href="${src}" data-title="WinLock · ${title}" aria-label="Enlarge ${title} example"><img src="${src}" loading="lazy" alt="WinLock ${title} panel with fictional training data. The controls and steps are described below."><span aria-hidden="true">⤢ Enlarge</span></a><figcaption>${title} · Simulated desktop example</figcaption></figure>`)
 }
 chapters.set(id,{title,group,body,shot:img!=='-'})
}
const oldIds=['overview','trace','investigate','cases','monitoring','report','keyboard','summary','observer','evaluation']
read('foundations.ejs').split(/<section class="wl-sheet"[^>]*>/).slice(1).forEach((s,i)=>{
 const title=i===8?'Shadow Defense walkthrough':s.match(/<h2>(.+?)<\/h2>/)[1]
 const body=s.split('</h2>')[1].split('</section>')[0].trim()
 chapters.set(oldIds[i],{title,group:i<2?'Dashboard':i<5?'Investigate':i<8?'Reports and navigation':'Shadow evaluation',body})
})
const order=('orientation navigation overview evidence trace investigate cases monitoring report keyboard summary winlock incidents protect live-defense shadow-defense arm-once policy-editor decisions services processes listeners startup tasks accounts sessions sign-ins files alerts tools history rule-reference observer evaluation response-map incident-response recovery-check exchange identity playbooks approval-states walkthrough practice-file troubleshooting').split(' ')
if(new Set(order).size!==chapters.size)throw Error('Missing chapter')
const contents=order.map((id,i)=>'<a href="#'+id+'"><span>'+chapters.get(id).title+'</span><b>'+(i+2)+'</b></a>')
const parts=['<section class="wl-sheet wl-directory" id="contents"><h2>Find a feature</h2><p><strong>Built and tested for Windows Server 2025 x64. Windows 11 has not been tested.</strong></p><p>Choose a topic or use the page numbers in the PDF. The 19 Admin sections start on page 13. For an active restriction, go to <a href="#recovery-check">Recover and verify a restriction</a>.</p><nav aria-label="Manual contents"><div>'+contents.slice(0,22).join('')+'</div><div>'+contents.slice(22).join('')+'</div></nav><p>New installation? Start with <a href="/winlock/quick-start">Quick Start</a>. See the <a href="/winlock/administrator-recovery">administrator manual</a> for setup, audit policy and rollback. Check <a href="/winlock/validation">what was tested</a> before running a lab.</p></section>']
for(const [i,id] of order.entries()){
 const {title,group,body,shot}=chapters.get(id)
 parts.push('<section class="wl-sheet feature'+(shot?' feature-shot':'')+'" id="'+id+'"><div class="feature-label"><span>'+group+' &nbsp; / &nbsp; '+String(i+2).padStart(2,'0')+'</span><a href="#contents">All topics ↑</a></div><h2>'+title+'</h2>'+body+'</section>')
}
fs.writeFileSync(site+'/views/winlock/user-manual.ejs',parts.join('\n')+'\n')
fs.writeFileSync(__dirname+'/index.json',JSON.stringify(order.map((id,i)=>({id,title:chapters.get(id).title,page:i+2})),null,2))
