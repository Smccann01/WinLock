import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const site=process.env.ACADEMY||process.env.HOME+'/Desktop/tech-academy-winlock-025';
const ejs=require(process.env.HOME+'/Desktop/tech-academy/node_modules/ejs');
const {chromium}=require('../../ui/node_modules/playwright-core');
const {winlock}=await import(site+'/server/winlock.mjs');
const browser=await chromium.launch({executablePath:'/usr/bin/google-chrome'});
try{
for(const g of winlock.guides.filter(g=>['user-manual','administrator-recovery'].includes(g.id))){
const page=await browser.newPage();
let content=await ejs.renderFile('views/winlock/'+g.id+'.ejs',{winlock},{views:[site+'/views/winlock']});
const data=(path,mime)=>'data:'+mime+';base64,'+fs.readFileSync(site+'/public/'+path).toString('base64');
const css=fs.readFileSync(site+'/scripts/winlock-print.css','utf8').replace('__VERSION__',winlock.version).replaceAll(/\/assets\/(fonts\/[\w-]+\.woff2)/g,(_,p)=>data(p,'font/woff2'))+fs.readFileSync('manual.css','utf8');
content=content.replaceAll(/<a [^>]+data-title=[\s\S]*?(<img [^>]+>)[\s\S]*?<\/a>/g,'$1').replaceAll(/src="\/assets\/(winlock\/\w+\.png)[^"]*"/g,(_,p)=>'src="'+data(p,'image/png')+'"').replaceAll('loading="lazy"','').replaceAll('href="/','href="https://tech-academy.online/');
const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WinLock 0.25.0 | '+g.title+'</title><style>'+css+'</style><main class="'+g.id+'"><header><p>TECH ACADEMY &nbsp; / &nbsp; WINLOCK 0.25.0 &nbsp; / &nbsp; WINDOWS X64 PILOT</p><h1>'+g.title+'</h1></header>'+content+'</main></html>';
fs.writeFileSync(g.id+'.html',html);
await page.goto('file://'+process.cwd()+'/'+g.id+'.html');
await page.emulateMedia({media:'print'});
await page.evaluate(async()=>{await document.fonts.ready;for(let i of document.images) await i.decode()});
await page.pdf({path:'content/winlock/0.25.0/'+g.id+'.pdf',preferCSSPageSize:true,printBackground:true,tagged:true,outline:true});
await page.emulateMedia({media:'screen'});
for(let width of [320,390,1280]){
await page.setViewportSize({width,height:880});
console.log(g.id,width,await page.evaluate(()=>[document.documentElement.scrollWidth,document.images.length,document.querySelectorAll('.wl-sheet').length,Array.from(document.links).filter(a=>a.getAttribute('href').startsWith('#')&&!document.querySelector(a.hash)).length]));
}
await page.close();
}
}finally{await browser.close()}
