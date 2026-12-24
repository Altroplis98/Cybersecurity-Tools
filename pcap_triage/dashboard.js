(async function(){
'use strict';
const $=id=>document.getElementById(id);
// Captured content is attacker-controlled: it only ever reaches the page as text nodes, never as HTML.
function el(t,a,...kids){const e=document.createElement(t);for(const k in a||{}){const v=a[k];if(v==null||v===false)continue;if(k==='on')for(const ev in v)e.addEventListener(ev,v[ev]);else if(k==='bg')e.style.background=v;else e.setAttribute(k,v===true?'':v);}
 for(const c of kids.flat(3))if(c!=null&&c!==false)e.append(c);return e;}
const LV=['high','medium','low','info'],LVC=LV.map((_,i)=>`var(--l${i})`);
const unb=s=>{const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
let D;
try{
 if(!('DecompressionStream' in window))throw new Error('This browser is too old to open the dashboard. Use a current version of Chrome, Edge or Firefox.');
 const u=unb($('data').textContent.trim());$('data').remove();
 D=JSON.parse(await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
}catch(e){$('load').textContent='Could not load the dashboard. '+e.message;return;}
const R=D.recs,M=D.meta,byConn=new Map();R.forEach(r=>{if(r.k==='connection')byConn.set(r.c,r);});
const store={get(k){try{return localStorage.getItem(k)}catch(e){return null}},set(k,v){try{localStorage.setItem(k,v);return true}catch(e){return false}}};
document.documentElement.dataset.theme=store.get('pct-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
$('bth').onclick=()=>{const t=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=t;store.set('pct-theme',t);};
const fmt=n=>n.toLocaleString('en-US');
const ts=(t,ms=true)=>new Date(t).toISOString().replace('T',' ').slice(0,ms?23:19);
const rel=t=>((t-M.start)/1000).toFixed(3);
const sz=n=>{if(n==null)return'';let u=0;while(n>=1024&&u<3){n/=1024;u++;}return(u?n.toFixed(1):n)+' '+['B','KB','MB','GB'][u];};

// ---- marks: kept in this browser only ----
const VERD={malicious:['Malicious','var(--l0)'],suspicious:['Suspicious','var(--l1)'],benign:['Benign','var(--l2)'],followup:['Follow up','var(--v0)']};
const MK='pct-marks:'+M.case_id,key=r=>r.k+':'+r.t+':'+(r.c??'')+':'+r.s.slice(0,80),byKey=new Map(R.map(r=>[key(r),r]));let marks={};
try{marks=JSON.parse(store.get(MK)||'{}')||{}}catch(e){}
for(const k in marks)if(!byKey.has(k)||!VERD[marks[k].v])delete marks[k];
let saveOk=true;const saveMarks=()=>{saveOk=store.set(MK,JSON.stringify(marks));},markOf=r=>marks[key(r)];

// ---- fields and query ----
const ALIAS={dst:'server',dest:'server',src:'client',host:'name',domain:'name',sni:'name',query:'name',program:'process',hash:'sha256',severity:'level',type:'type',srcport:'cport',dstport:'port',command:'cmdline'};
const L=x=>x==null?[]:Array.isArray(x)?x:[x];
function vals(f,r){const k=ALIAS[f]||f;switch(k){case'level':return[LV[r.l]];case'kind':return[r.k];case'why':return r.w;case'ip':return[...L(r.f.client),...L(r.f.server)];
 case'verdict':{const m=markOf(r);return m?[VERD[m.v][0]]:[];}case'note':{const m=markOf(r);return m&&m.n?[m.n]:[];}case'text':return[r.s];}return L(r.f[k]);}
const NUM=new Set(['port','cport','pid','ppid','up','down','packets','seconds','frame','size','score','connections','status']);
const hays=new Map();const hay=r=>{let h=hays.get(r);if(h==null){h=[r.s,r.k,...r.w,...Object.entries(r.f).filter(x=>x[0]!=='filter').map(x=>L(x[1]).join(' '))].join('\n').toLowerCase();hays.set(r,h);}return h;};
function parse(q){const out=[],rx=/(-)?(?:([A-Za-z_][\w.]*):)?(?:"([^"]*)"|\(([^)]*)\)|(\S+))/g;let m;
 while((m=rx.exec(q))){let[,neg,f,ph,grp,w]=m;if(!f&&grp!=null){w='('+grp+')';grp=null;}
  if(f&&!R.some(r=>vals(f.toLowerCase(),r).length)&&!['note','verdict'].includes(f.toLowerCase())&&ph==null&&grp==null){w=f+':'+(w||'');f=null;}  // "http://x" or an unknown field: plain text
  f=f&&f.toLowerCase();const vs=(grp!=null?grp.split(',').map(s=>s.trim().replace(/^"|"$/g,'')):[ph!=null?ph:w]).filter(Boolean).map(s=>s.toLowerCase());if(!vs.length)continue;
  const num=f&&NUM.has(ALIAS[f]||f);
  const tests=vs.map(v=>{const c=num&&/^([<>]=?)(\d+(?:\.\d+)?)$/.exec(v);if(c){const n=+c[2];return{'>':s=>+s>n,'<':s=>+s<n,'>=':s=>+s>=n,'<=':s=>+s<=n}[c[1]];}
   if(ph==null&&f&&v.includes('*')){const r=new RegExp('^'+v.split('*').map(s=>s.replace(/[.+?^${}()|[\]\\]/g,'\\$&')).join('[\\s\\S]*')+'$');return s=>r.test(s);}
   return num?s=>s===v:s=>s.includes(v);});
  out.push(f?r=>vals(f,r).some(x=>{const y=String(x).toLowerCase();return tests.some(t=>t(y));})!==!!neg:r=>hay(r).includes(vs[0])!==!!neg);}
 return out;}

// ---- tabs ----
const TABS=[['answers','Quick answers'],['story','Attack story'],['connection','Connections'],['process','Programs'],['file','Files'],['web','Web requests'],['dns','DNS'],['login','Logins'],['all','Everything'],['marks','My timeline']];
const COLS={
 connection:[['process','Program',150],['pid','PID',64],['client','From',130],['server','To',150],['port','Port',60],['name','Name',190],['service','Service',84],['state','State',84],['up','Sent',76],['down','Received',80],['score','Score',56]],
 process:[['process','Program',190],['pid','PID',64],['ppid','Parent PID',84],['parent','Parent',130],['user','User',170],['cmdline','Command line',330],['connections','Connections',92]],
 file:[['file','File',210],['type','Type',150],['size','Size',80],['name','From site',190],['server','Server',140],['port','Port',60],['process','Program',140],['sha256','SHA-256',300]],
 web:[['method','Method',66],['name','Site',190],['uri','Address',330],['status','Status',62],['type','Type',150],['size','Size',76],['server','Server',140],['port','Port',60],['process','Program',140]],
 dns:[['client','Asked by',140],['name','Name',260],['qtype','Type',62],['answer','Answer',330],['status','Result',110],['process','Program',140]],
 login:[['type','Kind',120],['user','User',200],['secret','Password',140],['name','Site or computer',170],['client','From',140],['server','To',140],['port','Port',60]],
 all:[['kind','Kind',92],['text','What happened',430],['process','Program',150],['pid','PID',64],['server','Server',150],['port','Port',60]]};
const FAC={connection:['process','server','port','service','name','client','state','proto'],process:['process','user','parent','server'],file:['type','name','server','process'],web:['name','method','status','type','agent','server','process'],
 dns:['name','qtype','status','client','process'],login:['type','user','client'],all:['kind','process','server','port','name']};
const FN={process:'Program',server:'Server',port:'Port',service:'Service',name:'Name',client:'From',state:'State',proto:'Protocol',user:'User',parent:'Parent',type:'Type',method:'Method',status:'Status',agent:'User agent',qtype:'Record type',kind:'Kind',verdict:'My marks'};
const byKind={all:R};for(const[k]of TABS)if(COLS[k]&&k!=='all')byKind[k]=R.filter(r=>r.k===k);

// ---- state ----
const S={q:'',lv:[true,true,true,true],pills:[],from:null,to:null,zoom:[],tab:'answers',sort:{},sel:null,facetMore:{}};
let rows=[],lvCount=[0,0,0,0];
const pillKey=p=>p.f+'\u0000'+p.v,inR=r=>S.from==null||(r.t>=S.from&&r.t<S.to);
function compute(){const tests=parse(S.q),g={};S.pills.forEach(p=>{if(p.neg)tests.push(r=>!vals(p.f,r).some(x=>String(x)===p.v));else(g[p.f]=g[p.f]||[]).push(p.v);});
 for(const f in g)tests.push(r=>vals(f,r).some(x=>g[f].includes(String(x))));
 lvCount=[0,0,0,0];rows=[];for(const r of byKind[S.tab]||R){if(!inR(r)||!tests.every(t=>t(r)))continue;lvCount[r.l]++;if(S.lv[r.l])rows.push(r);}
 counts=TABS.map(([k])=>k==='marks'?Object.keys(marks).length:k==='story'?shownSteps().length:byKind[k]?byKind[k].filter(r=>inR(r)&&S.lv[r.l]&&tests.every(t=>t(r))).length:null);sortRows();}
let counts=[];
const sortOf=()=>S.sort[S.tab]||['t',1];
function sortRows(){const[k,d]=sortOf(),g=k==='t'?r=>r.t:k==='l'?r=>r.l:r=>{const v=vals(k,r)[0];return NUM.has(k)?(v==null?-1:+v):String(v??'').toLowerCase()||'\uffff';};
 const c=new Map(rows.map(r=>[r,g(r)]));rows.sort((a,b)=>{const x=c.get(a),y=c.get(b);return x<y?-d:x>y?d:a.i-b.i;});}
let raf=0;function update(){cancelAnimationFrame(raf);raf=requestAnimationFrame(render);}
function render(){compute();const list=!!COLS[S.tab];for(const i of['side','hist','bar','pills'])$(i).hidden=!list;$('bar').style.display=$('pills').style.display=list?'':'none';$('hist').style.display=list?'':'none';$('side').style.display=list?'':'none';$('bexp').hidden=!list;
 tabs();if(list){levels();pills();facets();hist();}view();}

// ---- controls ----
let tm;$('q').oninput=()=>{clearTimeout(tm);tm=setTimeout(()=>{S.q=$('q').value;update();},160);};
$('bhelp').onclick=()=>$('help').showModal();
function levels(){$('lvls').replaceChildren(...LV.map((n,i)=>el('button',{class:'lv'+(S.lv[i]?' on':''),'aria-pressed':String(S.lv[i]),title:'Show or hide '+n,on:{click(){S.lv[i]=!S.lv[i];update();}}},el('i',{bg:LVC[i]}),`${n} ${fmt(lvCount[i])}`)));}
function addPill(f,v,neg){setFull(false);v=String(v);S.pills=S.pills.filter(p=>pillKey(p)!==f+'\u0000'+v);S.pills.push({f,v,neg:!!neg});update();}
const setRange=(a,b)=>{S.zoom.push([S.from,S.to]);S.from=a;S.to=b;update();};
const reset=()=>{S.pills=[];S.q='';$('q').value='';S.from=S.to=null;S.zoom=[];S.lv=[true,true,true,true];};
function pills(){const k=[];S.pills.forEach((p,n)=>k.push(el('span',{class:'pill'+(p.neg?' neg':''),title:(p.neg?'Excluding ':'Only ')+p.f+': '+p.v},el('span',null,(p.neg?'not ':'')+p.f+': '+p.v),el('button',{'aria-label':'Remove filter',on:{click(){S.pills.splice(n,1);update();}}},'×'))));
 if(S.pills.length||S.q||S.from!=null||S.lv.includes(false))k.push(el('button',{on:{click(){reset();update();}}},'Clear all'));else k.push(el('span',{class:'mu'},'Click a filter on the left, or drag across the chart to zoom. Filters apply to every tab.'));$('pills').replaceChildren(...k);}
const facetClosed={};
function facets(){const side=$('side'),top=side.scrollTop;side.replaceChildren(...[...FAC[S.tab],'verdict'].map((f,ix)=>{const c=new Map();for(const r of rows)for(const v of new Set(vals(f,r)))if(v!=='')c.set(v,(c.get(v)||0)+1);if(!c.size)return null;
  const all=[...c].sort((a,b)=>b[1]-a[1]),id=S.tab+f,n=S.facetMore[id]?300:6,open=facetClosed[id]==null?ix<5:!facetClosed[id];
  const d=el('details',{open},el('summary',null,FN[f]||f),all.slice(0,n).map(([v,k])=>el('div',{class:'fc'},el('button',{class:'n',title:'Only '+v,on:{click(){addPill(f,v);}}},String(v)),el('button',{class:'x',title:'Exclude '+v,'aria-label':'Exclude '+v,on:{click(){addPill(f,v,true);}}},'−'),el('span',{class:'c'},fmt(k)))),
   all.length>6?el('button',{class:'more',on:{click(){S.facetMore[id]=!S.facetMore[id];facets();}}},S.facetMore[id]?'Show fewer':`${fmt(all.length-6)} more`):null);
  d.addEventListener('toggle',()=>{facetClosed[id]=!d.open;});return d;}).filter(Boolean));side.scrollTop=top;}

// ---- time chart ----
const SEC=1e3,MIN=6e4,HR=36e5,DAY=864e5,STEPS=[1,2,5,10,20,50,100,200,500,SEC,2*SEC,5*SEC,10*SEC,30*SEC,MIN,2*MIN,5*MIN,10*MIN,30*MIN,HR,2*HR,6*HR,12*HR,DAY,7*DAY,30*DAY,365*DAY];
const stName=s=>s>=DAY?s/DAY+' days':s>=HR?s/HR+' h':s>=MIN?s/MIN+' min':s>=SEC?s/SEC+' s':s+' ms';
const NS='http://www.w3.org/2000/svg';function sv(t,a,x){const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(x!=null)e.textContent=x;return e;}
function tip(e,txt){const t=$('tip');t.textContent=txt;t.hidden=false;const r=t.getBoundingClientRect();t.style.left=Math.min(innerWidth-r.width-8,Math.max(8,e.clientX+12))+'px';t.style.top=(e.clientY+16+r.height>innerHeight?e.clientY-r.height-10:e.clientY+16)+'px';}
const noTip=()=>{$('tip').hidden=true;};let H=null;
function hist(){const s=$('hsvg'),W=s.clientWidth||800,HT=112,Lf=40,Rt=8,T=12,Bm=20,w=W-Lf-Rt,h=HT-T-Bm;s.setAttribute('viewBox',`0 0 ${W} ${HT}`);s.replaceChildren();
 $('hits').textContent=fmt(rows.length)+(rows.length===1?' row':' rows');$('zback').hidden=!S.zoom.length;$('zall').hidden=S.from==null;H=null;
 let a=S.from,b=S.to;if(a==null){a=Infinity;b=-Infinity;for(const r of rows){if(r.t<a)a=r.t;if(r.t>b)b=r.t;}b+=1;}
 if(!rows.length||a>b){$('range').textContent='Nothing matches';return;}
 const st=STEPS.find(x=>(b-a)/x<=Math.min(160,w/6))||STEPS[STEPS.length-1],n=Math.max(1,Math.ceil((b-a)/st)),B={a,st,n},bw=w/n,cnt=Array.from({length:n},()=>[0,0,0,0]);
 for(const r of rows){const x=Math.min(n-1,Math.floor((r.t-a)/st));if(x>=0)cnt[x][r.l]++;}
 const mx=Math.max(1,...cnt.map(c=>c[0]+c[1]+c[2]+c[3]));$('range').textContent=`${ts(a,false)} to ${ts(b,false)} UTC, one bar = ${stName(st)}`+(lvCount[0]&&S.lv[0]?', ▼ = high':'');
 for(const f of[0,1]){const y=T+h-f*h;s.append(sv('line',{x1:Lf,x2:W-Rt,y1:y,y2:y,stroke:'var(--ln)'}),sv('text',{x:Lf-6,y:y+4,'text-anchor':'end'},fmt(f*mx)));}
 cnt.forEach((c,i)=>{let y=T+h;for(let l=3;l>=0;l--)if(c[l]){const bh=c[l]/mx*h;y-=bh;s.append(sv('rect',{x:Lf+i*bw+.5,y,width:Math.max(1,bw-1.5),height:Math.max(.8,bh-(bh>4?1:0)),fill:LVC[l]}));}
  if(c[0]){const x=Lf+(i+.5)*bw;s.append(sv('path',{d:`M${x-4} 1h8l-4 7z`,fill:LVC[0]}));}});
 for(let k=0;k<=5;k++)s.append(sv('text',{x:Lf+k/5*w,y:HT-5,'text-anchor':k===0?'start':k===5?'end':'middle'},'+'+((a+k/5*n*st-M.start)/1000).toFixed(n*st<5000?3:0)+' s'));
 const br=sv('rect',{y:T-4,height:h+4,fill:'var(--ac)',opacity:.2,visibility:'hidden'});s.append(br);H={B,L:Lf,w,W,cnt,br};}
{const s=$('hsvg');let x0=null;const px=e=>{const r=s.getBoundingClientRect();return Math.min(H.L+H.w,Math.max(H.L,(e.clientX-r.left)*H.W/r.width));},tAt=x=>H.B.a+(x-H.L)/H.w*H.B.n*H.B.st;
 s.addEventListener('pointerdown',e=>{if(!H)return;x0=px(e);s.setPointerCapture(e.pointerId);});
 s.addEventListener('pointermove',e=>{if(!H)return;const x=px(e);if(x0!=null){H.br.setAttribute('x',Math.min(x,x0));H.br.setAttribute('width',Math.abs(x-x0));H.br.setAttribute('visibility','visible');tip(e,'+'+rel(tAt(Math.min(x,x0)))+' s to +'+rel(tAt(Math.max(x,x0)))+' s');return;}
  const b=Math.min(H.B.n-1,Math.floor((x-H.L)/H.w*H.B.n)),c=H.cnt[b],t=H.B.a+b*H.B.st;tip(e,ts(t)+' UTC\n+'+rel(t)+' s\n'+(LV.map((n,l)=>c[l]?`${n}: ${fmt(c[l])}`:'').filter(Boolean).join('\n')||'Nothing')+'\nClick or drag to zoom');});
 s.addEventListener('pointerup',e=>{if(!H||x0==null)return;const x=px(e),a=Math.min(x,x0),b=Math.max(x,x0);x0=null;noTip();if(b-a<4){const k=Math.min(H.B.n-1,Math.floor((x-H.L)/H.w*H.B.n));if(H.B.n>1)setRange(H.B.a+k*H.B.st,H.B.a+(k+1)*H.B.st);}else setRange(tAt(a),tAt(b));});
 s.addEventListener('pointercancel',()=>{x0=null;noTip();if(H)H.br.setAttribute('visibility','hidden');});s.addEventListener('pointerleave',()=>{if(x0==null)noTip();});}
$('zback').onclick=()=>{[S.from,S.to]=S.zoom.pop();update();};$('zall').onclick=()=>{S.zoom=[];S.from=S.to=null;update();};

// ---- views ----
const isFull=()=>$('view').classList.contains('wide');
function setFull(on){$('view').classList.toggle('wide',on);const b=$('bfull');if(b)b.textContent=on?'Exit full screen':'Full screen';}
const go=(tab,f)=>{setFull(false);if(f)f();S.tab=tab;if(P)P.scrollTop=0;update();};
function tabs(){$('tabs').replaceChildren(...TABS.map(([k,n],i)=>(byKind[k]&&!byKind[k].length)?null:el('button',{class:S.tab===k?'on':'','aria-pressed':String(S.tab===k),on:{click(){if(S.tab!==k)go(k);}}},n+(counts[i]!=null?` (${fmt(counts[i])})`:''))).filter(Boolean));}
function view(){noTip();const v=$('view');S.tab==='answers'?vAnswers(v):S.tab==='story'?vStory(v):S.tab==='marks'?vMarks(v):vList(v);}
const side=v=>{if(S.sel)v.append(detail(S.sel));else v.classList.remove('wide');};
function vAnswers(v){v.replaceChildren(el('div',{class:'panel'},el('div',{id:'cards'},D.answers.map(c=>el('section',{class:'card'},el('h3',null,c.q),c.a.length?c.a.map(x=>el('button',{class:'a',on:{click(){if(x.tab)go(x.tab);else if(x.r!=null)pick(R[x.r]);else go('connection',()=>{reset();S.q=x.s;$('q').value=x.s;});}}},x.t)):el('div',null,c.none),c.more?el('p',{class:'mu'},`and ${c.more} more in the tabs above`):null,c.note?el('p',{class:'mu'},c.note):null)))));side(v);}
const RH=28;let P=null;
const disp=(f,r)=>{if((f==='up'||f==='down'||f==='size')&&r.f[f]!=null)return sz(r.f[f]);return vals(f,r).join(', ');};
function vList(v){const keep=P&&P.isConnected&&P.dataset.tab===S.tab?P.scrollTop:0,C=COLS[S.tab],grid='26px 184px 82px 84px '+C.map(c=>c[2]+'px').slice(0,-1).join(' ')+` minmax(${C[C.length-1][2]}px,1fr)`,min=376+C.reduce((a,c)=>a+c[2],0),[sk,sd]=sortOf();
 const hd=(k,n)=>el('button',{on:{click(){S.sort[S.tab]=[k,sk===k?-sd:NUM.has(k)?-1:1];sortRows();vList(v);}}},n+(sk===k?(sd>0?' ↑':' ↓'):''));
 const head=el('div',{id:'thead'},el('div'),hd('t','Time (UTC)'),hd('t','+ sec'),hd('l','Level'),C.map(c=>hd(c[0],c[1]))),body=el('div',{id:'body'});for(const e of[head,body])e.style.minWidth=min+'px';head.style.gridTemplateColumns=grid;body.style.height=rows.length*RH+'px';
 P=el('div',{class:'panel',tabindex:'0','data-tab':S.tab,'aria-label':'Results'},head,rows.length?body:el('div',{class:'empty'},'Nothing matches these filters. Remove one, or choose Clear all.'));v.replaceChildren(P);side(v);
 const draw=()=>{const a=Math.max(0,Math.floor((P.scrollTop-30)/RH)-8),b=Math.min(rows.length,a+Math.ceil(P.clientHeight/RH)+18),f=[];
  for(let n=a;n<b;n++){const r=rows[n],m=markOf(r),e=el('div',{class:'row'+(r===S.sel?' sel':''),on:{click(){pick(r);}}},el('div',null,m?el('i',{class:'dot',bg:VERD[m.v][1],title:VERD[m.v][0]}):''),el('div',{class:'mono'},ts(r.t)),el('div',{class:'mono'},rel(r.t)),el('div',null,tag(r.l)),C.map(c=>{const x=disp(c[0],r);return el('div',{class:c[0]==='sha256'?'mono':'',title:x.slice(0,600)},x.slice(0,400));}));e.style.top=n*RH+'px';e.style.gridTemplateColumns=grid;f.push(e);}
  body.replaceChildren(...f);};
 P.draw=draw;P.addEventListener('scroll',()=>requestAnimationFrame(draw));P.scrollTop=keep;draw();P.onkeydown=keys;}
const tag=l=>el('span',{class:'tag'},el('i',{class:'dot',bg:LVC[l]}),LV[l]);
function pick(r){S.sel=r;const v=$('view'),o=$('det');if(o)o.remove();if(r)v.append(detail(r));else v.classList.remove('wide');if(P&&P.isConnected&&P.draw)P.draw();}
function keys(e){const k=e.key;if(k==='m'||k==='M'){if(S.sel)setMark(S.sel,markOf(S.sel)?null:'suspicious');return;}
 if(k!=='ArrowDown'&&k!=='ArrowUp'||!rows.length)return;e.preventDefault();let n=rows.indexOf(S.sel);n=n<0?0:Math.min(rows.length-1,Math.max(0,n+(k==='ArrowDown'?1:-1)));const y=n*RH+30;if(y<P.scrollTop+34)P.scrollTop=y-34;else if(y+RH>P.scrollTop+P.clientHeight)P.scrollTop=y+RH-P.clientHeight;pick(rows[n]);}
addEventListener('keydown',e=>{if(!S.sel||$('help').open||e.ctrlKey||e.metaKey||e.altKey||/^(INPUT|TEXTAREA)$/.test(e.target.tagName))return;
 if(e.key==='Escape')isFull()?setFull(false):pick(null);else if(e.key==='f'||e.key==='F')setFull(!isFull());});
addEventListener('resize',()=>{if(COLS[S.tab]){hist();if(P)P.draw();}});
function setMark(r,v){const k=key(r);if(!v)delete marks[k];else marks[k]={v,n:(marks[k]||{}).n||''};saveMarks();update();}
async function copy(t,b){let ok=true;try{await navigator.clipboard.writeText(t);}catch(e){const a=el('textarea');a.value=t;document.body.append(a);a.select();try{ok=document.execCommand('copy');}catch(x){ok=false;}a.remove();}const o=b.textContent;b.textContent=ok?'Copied':'Copy failed';setTimeout(()=>b.textContent=o,1100);}
const LAB={process:'Program',pid:'PID',ppid:'Parent PID',parent:'Parent program',cmdline:'Command line',decoded:'Decoded command',path:'Path',user:'User',started:'Started (UTC)',client:'From',cport:'From port',server:'To',port:'To port',name:'Name',service:'Service',proto:'Protocol',state:'State',up:'Sent',down:'Received',packets:'Packets',seconds:'Lasted (sec)',
 frame:'Wireshark frame',score:'Score',ja3:'JA3',alpn:'ALPN',gaps:'Note',uri:'Address',status:'Status',agent:'User agent',referer:'Came from',sent:'Data sent',file:'File',type:'Type',size:'Size',sha256:'SHA-256',md5:'MD5',whole:'Complete',ran:'Ran as',qtype:'Record type',answer:'Answer',method:'Method',secret:'Password',connections:'Connections',comment:'Comment'};
function detail(r){const m=markOf(r),f=r.f,cn=r.c!=null?byConn.get(r.c):null,flt=f.filter||(cn&&cn.f.filter),enc=cn&&['tls','quic','ssh'].includes(cn.f.service);
 const F=k=>L(f[k]).slice(0,60).map((v,i)=>el('div',{class:'kv'},el('div',{class:'mu'},i?'':LAB[k]||k),el('div',{class:'v mono'},k==='up'||k==='down'||k==='size'?`${sz(v)} (${fmt(v)} bytes)`:String(v)),el('div',{class:'a'},['gaps','whole','ran','up','down','size','seconds','sent'].includes(k)?null:[el('button',{title:'Only this value','aria-label':'Only this '+k,on:{click(){if(!COLS[S.tab])S.tab='all';addPill(k,v);}}},'+'),el('button',{title:'Exclude this value','aria-label':'Exclude this '+k,on:{click(){if(!COLS[S.tab])S.tab='all';addPill(k,v,true);}}},'−')],el('button',{title:'Copy',on:{click(e){copy(String(v),e.currentTarget);}}},'Copy'))));
 const note=el('textarea',{placeholder:'Your note, saved as you type','aria-label':'Note'});note.value=m?m.n:'';note.oninput=()=>{const k=key(r);if(!marks[k])marks[k]={v:'followup',n:''};marks[k].n=note.value;saveMarks();};note.onchange=()=>update();
 const jump=(label,tab,fn)=>el('button',{on:{click(){go(tab,()=>{reset();fn();});}}},label);
 const wide=el('button',{id:'bfull',title:'Shortcut: F',on:{click(){setFull(!isFull());}}},isFull()?'Exit full screen':'Full screen');
 return el('aside',{id:'det','aria-label':'Details'},el('div',{class:'top'},tag(r.l),el('span',null,wide,' ',el('button',{on:{click(){pick(null);}}},'Close'))),el('h2',null,r.s),el('div',{class:'mono mu'},`${ts(r.t)} UTC   +${rel(r.t)} s`),
  r.w.length?[el('h3',null,'Why it stands out'),el('ul',{class:'why'},r.w.map(w=>el('li',null,w)))]:null,
  el('h3',null,'Look further'),el('div',{class:'acts'},f.pid!=null?jump('Everything by this program','all',()=>S.pills=[{f:'pid',v:String(f.pid)}]):null,r.k==='process'?jump('Programs it started','process',()=>S.pills=[{f:'ppid',v:String(f.pid)}]):null,
   f.server&&!Array.isArray(f.server)?jump('Everything with this server','all',()=>S.pills=[{f:'server',v:f.server}]):null,jump('The next 5 minutes','all',()=>{S.from=r.t;S.to=r.t+5*MIN;}),
   cn&&cn!==r?el('button',{on:{click(){pick(cn);}}},'Open the connection'):null,flt?el('button',{title:flt,on:{click(e){copy(flt,e.currentTarget);}}},'Copy Wireshark filter'):null),
  el('h3',null,'My verdict'),el('div',{class:'acts'},Object.keys(VERD).map(k=>el('button',{class:m&&m.v===k?'on':'',on:{click(){setMark(r,m&&m.v===k?null:k);}}},el('i',{class:'dot',bg:VERD[k][1]}),' '+VERD[k][0]))),note,saveOk?null:el('p',{class:'mu'},'This browser is not saving marks. Save them from My timeline before you close the page.'),
  r.k==='connection'&&!enc?stream(r.c):null,el('h3',null,'Details'),Object.keys(f).filter(k=>k!=='filter').map(F),r.c!=null&&(r.k!=='connection'||enc)?stream(r.c):null);}

// ---- stream viewer ----
let mode='text';
function stream(id){const T=D.streams[id];if(!T)return[el('h3',null,'Contents'),el('p',{class:'mu'},'No contents were kept for this connection.')];
 const box=el('div',{id:'strm',class:'mono',tabindex:'0'}),find=el('input',{type:'search',placeholder:'Find in contents','aria-label':'Find in contents',style:'flex:1;min-width:120px;padding:4px 8px;border:1px solid var(--ln);border-radius:6px;background:var(--sf)'}),info=el('span',{class:'mu'});let hits=[],at=-1;
 const chr=c=>c===10||c===9||(c>=32&&c<127)?String.fromCharCode(c):c===13?'':'.';
 const show=(u)=>{if(mode==='hex'){const o=[];for(let i=0;i<Math.min(u.length,16384);i+=16){const s=[...u.subarray(i,i+16)];o.push(i.toString(16).padStart(6,'0')+'  '+s.map(x=>x.toString(16).padStart(2,'0')).join(' ').padEnd(49)+s.map(x=>x>=32&&x<127?String.fromCharCode(x):'.').join(''));}return o.join('\n')+(u.length>16384?'\n… first 16 KB shown in hex':'');}
  if(mode==='wide'){let s='';for(let i=0;i+1<u.length;i+=2){const c=u[i]|u[i+1]<<8;s+=c<128?chr(c):c<0xd800?String.fromCharCode(c):'.';}return s;}
  let s='';for(let i=0;i<u.length;i++)s+=chr(u[i]);return s;};
 const draw=()=>{hits=[];at=-1;const q=find.value.toLowerCase();box.className='mono'+(mode==='hex'?' hex':'');
  box.replaceChildren(...T.flatMap(([d,fr,b,cut])=>{const s=show(unb(b)),n=[],low=s.toLowerCase();if(q){let i=0,j;while((j=low.indexOf(q,i))>=0&&hits.length<2000){n.push(s.slice(i,j));const k=el('mark',null,s.slice(j,j+q.length));hits.push(k);n.push(k);i=j+q.length;}n.push(s.slice(i));}else n.push(s);
   return[el('span',{class:'d'},`${d?'← server':'→ client'}, from frame ${fr}`),el('span',{class:d?'s':'c'},n),cut?el('span',{class:'d'},`… ${fmt(cut)} more bytes not shown. Use the Wireshark filter to see them.`):null].filter(Boolean);}));
  info.textContent=q?(hits.length?fmt(hits.length)+' found, Enter for next':'Not found'):'';};
 find.oninput=draw;find.onkeydown=e=>{if(e.key==='Enter'&&hits.length){if(at>=0)hits[at].className='';at=(at+1)%hits.length;hits[at].className='cur';hits[at].scrollIntoView({block:'nearest'});}};
 const btns=el('span');const bar=()=>btns.replaceChildren(...[['text','Text'],['wide','Text (UTF-16)'],['hex','Hex']].map(([k,n])=>el('button',{class:mode===k?'on':'',on:{click(){mode=k;bar();draw();}}},n)));bar();draw();
 const enc=(byConn.get(id)||{f:{}}).f.service;
 return[el('h3',null,'Contents'),['tls','quic','ssh'].includes(enc)?el('p',{class:'mu'},'This connection is encrypted, so the contents won\'t be readable.'):null,el('div',{class:'acts'},btns,find,info),box];}

// ---- my timeline and export ----
const safe=s=>{s=String(s==null?'':s);return/^[\s]*[=+\-@]/.test(s)&&!/^-?\d+(\.\d+)?$/.test(s)?"'"+s:s;},csvq=s=>'"'+safe(s).replace(/"/g,'""')+'"';
function save(name,text,type){const u=URL.createObjectURL(new Blob([text],{type})),a=el('a',{href:u,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),5000);}
const toCsv=l=>{const k=[...new Set(l.flatMap(r=>Object.keys(r.f)))];return'\ufeff'+[['Time (UTC)','Seconds','Kind','Level','Summary',...k,'Why','Verdict','Note'].map(csvq).join(',')].concat(l.map(r=>{const m=markOf(r);return[ts(r.t),rel(r.t),r.k,LV[r.l],r.s,...k.map(x=>L(r.f[x]).join('; ')),r.w.join('; '),m?VERD[m.v][0]:'',m?m.n:''].map(csvq).join(',');})).join('\r\n');};
$('bexp').onclick=()=>save('pcap_'+S.tab+'.csv',toCsv(rows),'text/csv');
const mdq=s=>String(s).replace(/[\r\n]+/g,' ').replace(/([\\|`*_<>\[\]])/g,'\\$1');let mErr='';
// ---- attack story: the tool proposes it, the analyst edits it ----
const DK='pct-dropped:'+M.case_id,sKey=s=>key(R[s.r])+'|'+s.title;let dropped=new Set();try{dropped=new Set(JSON.parse(store.get(DK)||'[]'));}catch(e){}
let onlySure=false;const shownSteps=()=>D.story.steps.filter(s=>!dropped.has(sKey(s))&&(!onlySure||s.sure==='confirmed'));
const drop=f=>{f();store.set(DK,JSON.stringify([...dropped]));update();};
function vStory(v){const l=shownSteps(),n=D.story.steps.filter(s=>dropped.has(sKey(s))).length;
 const addAll=el('button',{disabled:!l.length,title:'Confirmed steps are marked Malicious and inferred ones Suspicious. Marks you already made stay as they are',on:{click(){let a=0;for(const s of l){const k=key(R[s.r]);if(!marks[k]){marks[k]={v:s.sure==='confirmed'?'malicious':'suspicious',n:`${s.title}. ${s.sure==='confirmed'?'Confirmed':'Inferred'}: ${s.link}.`};a++;}}saveMarks();sMsg=`Added ${a} step(s) to My timeline.`;update();}}},'Add to My timeline');
 const md=()=>`# Attack story: ${mdq(M.label)}\n\nAll times UTC. Confirmed links rest on a recorded ID. Inferred links rest on a shared address, a name, or timing.\n\n| Time | What happened | Link | Why it's linked | ATT&CK |\n|---|---|---|---|---|\n`+l.map(s=>`| ${ts(s.t)} | ${mdq(s.title)}${s.notes.length?'. '+mdq(s.notes.join('. ')):''} | ${s.sure} | ${mdq(s.link)} | ${s.tech} |`).join('\n')+(D.story.gaps.length?'\n\n## What this capture can\'t show\n\n'+D.story.gaps.map(g=>'- '+mdq(g)).join('\n'):'')+'\n';
 const bar=el('div',{class:'acts pad',style:'margin:0'},addAll,el('button',{disabled:!l.length,on:{click(){save('attack_story.md',md(),'text/markdown');}}},'Export for a report (Markdown)'),el('button',{class:onlySure?'on':'','aria-pressed':String(onlySure),on:{click(){onlySure=!onlySure;update();}}},'Confirmed links only'),n?el('button',{on:{click(){drop(()=>dropped.clear());}}},`Restore ${n} removed`):null,el('span',{class:'mu'},sMsg||'A starting point, not a verdict. Check each step and remove any that don\'t belong.'));sMsg='';
 v.replaceChildren(el('div',{class:'panel'},bar,l.length?l.map(s=>el('div',{class:'ev'},el('div',{class:'mono'},ts(s.t),el('div',{class:'mu'},'+'+rel(s.t)+' s')),el('div',{class:'ln'},el('i',{class:s.sure})),el('div',{class:'bx',tabindex:'0',on:{click(){pick(R[s.r]);},keydown(e){if(e.key==='Enter'&&e.target===e.currentTarget)pick(R[s.r]);}}},el('b',null,s.title),el('span',{class:'chip '+s.sure},s.sure),s.tech?el('span',{class:'chip'},s.tech):null,el('div',{class:'mu'},s.link+'.'),s.notes.map(x=>el('div',null,x)),el('button',{class:'drop',on:{click(e){e.stopPropagation();drop(()=>dropped.add(sKey(s)));}}},'Not part of this')))):el('div',{class:'empty'},D.story.steps.length?'Every step is hidden. Restore the removed ones, or turn off Confirmed links only.':'Nothing in this capture stood out enough to start a story. Try Connections, sorted by Score.'),
  D.story.more?el('p',{class:'pad mu'},`${D.story.more} later step(s) not shown.`):null,D.story.gaps.length?el('div',{class:'pad'},el('h3',{style:'margin:0 0 4px'},'What this capture can\'t show'),el('ul',{class:'why'},D.story.gaps.map(g=>el('li',null,g)))):null));side(v);}
let sMsg='';
function vMarks(v){const l=Object.keys(marks).map(k=>byKey.get(k)).sort((a,b)=>a.t-b.t||a.i-b.i),fi=el('input',{type:'file',accept:'.json',hidden:true});
 fi.onchange=async()=>{try{const j=JSON.parse(await fi.files[0].text());if(!j||typeof j.marks!=='object')throw 0;let n=0,s=0;for(const k in j.marks){const m=j.marks[k];if(byKey.has(k)&&m&&VERD[m.v]){marks[k]={v:m.v,n:String(m.n||'')};n++;}else s++;}saveMarks();mErr=`Loaded ${n} mark(s).`+(s?` Skipped ${s} that are not in this capture.`:'');}catch(e){mErr='That file is not a marks export from this dashboard.';}update();};
 const bar=el('div',{class:'acts pad',style:'margin:0'},el('button',{disabled:!l.length,on:{click(){save('my_timeline.csv',toCsv(l),'text/csv');}}},'Export CSV'),el('button',{disabled:!l.length,on:{click(){save('my_timeline.md',`# Timeline: ${mdq(M.label)}\n\nAll times UTC.\n\n| Time | What happened | Verdict | Note |\n|---|---|---|---|\n`+l.map(r=>{const m=markOf(r);return`| ${ts(r.t)} | ${mdq(r.s)} | ${VERD[m.v][0]} | ${mdq(m.n)} |`;}).join('\n')+'\n','text/markdown');}}},'Export for a report (Markdown)'),el('button',{disabled:!l.length,on:{click(){save('marks.json',JSON.stringify({case_id:M.case_id,marks},null,1),'application/json');}}},'Save marks'),el('button',{on:{click(){fi.click();}}},'Load marks'),fi,el('span',{class:'mu'},mErr||'Marks are kept in this browser only. Save them to share or back up.'));mErr='';
 v.replaceChildren(el('div',{class:'panel'},bar,l.length?l.map(r=>{const m=markOf(r);return el('div',{class:'ev'},el('div',{class:'mono'},ts(r.t)),el('div',{class:'ln'},el('i',{bg:VERD[m.v][1]})),el('div',{class:'bx',tabindex:'0',on:{click(){pick(r);},keydown(e){if(e.key==='Enter')pick(r);}}},el('b',null,r.s),el('div',null,VERD[m.v][0]+'  ·  '+r.k),m.n?el('div',null,m.n):null));}):el('div',{class:'empty'},'Nothing marked yet. Open a row and give it a verdict to build your timeline.')));side(v);}

// ---- start ----
$('title').textContent=M.label;$('sub').textContent=`${fmt(M.packets)} packets, ${fmt(byConn.size)} connections`+(M.processes?`, ${fmt(M.processes)} process records`:', no process records');
if(M.warnings.length){$('warn').hidden=false;$('warn').textContent=M.warnings.join(' ');}
$('load').remove();render();
})();
