from pathlib import Path
import re,html,itertools,subprocess
from os import chdir
chdir(Path(__file__).parent)
for role,name in [('user','user-manual'),('admin','administrator-recovery')]:
    base=re.findall(r'<section.*?</section>',Path(name+'.ejs').read_text(),re.S)
    chapters=[]
    for block in re.split(r'(?m)(?=^# |^@\d)',Path(role+'.txt').read_text().strip()):
        if not block: continue
        title,*lines=block.strip().splitlines()
        if title.startswith('@'):
            page=base[int(title[1:])-1]
        else:
            out=['<section class="wl-sheet">','<h2>'+html.escape(title[2:])+'</h2>']
            for key,group in itertools.groupby(lines,lambda l:l[:2]):
                g=[html.escape(l) for l in group]
                if key=='= ': raise ValueError(g)
                if key[0]=='=':
                    if out[-1].endswith('</dl>'):out[-1]=out[-1][:-5]
                    else:out.append('<dl class="wl-facts">')
                    for l in g:
                        k,v=l[1:].split('|')
                        out.append('<dt>'+k+'</dt><dd>'+v+'</dd>')
                    out[-1]+='</dl>'
                elif key=='1 ':out.append('<ol>'+''.join('<li>'+l[2:]+'</li>' for l in g)+'</ol>')
                elif key=='> ':out.append('<pre class="download-command"><code>'+'\n'.join(l[2:] for l in g)+'</code></pre>')
                else:
                    for l in g:
                        if key=='##':out.append('<h3>'+l[3:]+'</h3>')
                        elif key=='! ':out.append('<aside class="wl-notice">'+l[2:]+'</aside>')
                        else:out.append('<p>'+l+'</p>')
            page='\n'.join(out+['</section>'])
        n=len(chapters)+1
        if ' id="' not in page.split('>')[0]: page=page.replace('class="wl-sheet"',f'class="wl-sheet" id="{role}-{n:02}"',1)
        chapters.append(page)
    toc=['<section class="wl-sheet wl-index" id="contents"><h2>Contents</h2>','<ol>']
    for i,p in enumerate(chapters):
        t=re.search('<h2>(.*?)</h2>',p)[1]
        a=re.search('id="([^"]+)"',p)[1]
        toc.append(f'<li><a href="#{a}">{t}</a></li>')
        chapters[i]=p.replace('<h2>',f'<h2>{i+1:02} · ',1)
    toc+=['</ol></section>']
    Path('views/winlock/'+name+'.ejs').write_text('\n'.join(toc+chapters)+'\n')
subprocess.run(['node','render.mjs'],check=True)
