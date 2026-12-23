(async function(){
'use strict';
const $=id=>document.getElementById(id);
// Log content is attacker-controlled: it only ever reaches the page as text nodes, never as HTML.
function el(t,a,...kids){const e=document.createElement(t);for(const k in a||{}){const v=a[k];if(v==null||v===false)continue;if(k==='on')for(const ev in v)e.addEventListener(ev,v[ev]);else if(k==='bg')e.style.background=v;else e.setAttribute(k,v===true?'':v);}
 for(const c of kids.flat())if(c!=null&&c!==false)e.append(c);return e;}
const LV=['critical','high','medium','low','info'],LVC=LV.map((_,i)=>`var(--l${i})`);
let D;
try{
 if(!('DecompressionStream' in window))throw new Error('This browser is too old to open the dashboard. Use a current version of Chrome, Edge or Firefox.');
 const b=atob($('data').textContent.trim()),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);
 $('data').remove();
 D=JSON.parse(await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
}catch(e){$('load').textContent='Could not load the dashboard. '+e.message;return;}
const C=D.cols,N=C.t.length,X=D.dict,M=D.meta;
const store={get(k){try{return localStorage.getItem(k)}catch(e){return null}},set(k,v){try{localStorage.setItem(k,v);return true}catch(e){return false}}};
document.documentElement.dataset.theme=store.get('hbt-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
$('bth').onclick=()=>{const t=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=t;store.set('hbt-theme',t);};
const fmt=n=>n.toLocaleString('en-US');
const ts=(t,ms=true)=>t==null?'(no valid time)':new Date(t).toISOString().replace('T',' ').slice(0,ms?23:19);

// ---- marks (kept in this browser only; the report file itself never changes) ----
const VERD={malicious:['Malicious','var(--l1)'],suspicious:['Suspicious','var(--l2)'],benign:['Benign','var(--l3)'],followup:['Follow up','var(--l0)']};
const MK='hbt-marks:'+M.case_id;let marks={};
try{marks=JSON.parse(store.get(MK)||'{}')||{}}catch(e){}
let saveOk=true;const saveMarks=()=>{saveOk=store.set(MK,JSON.stringify(marks));};
const byKey=new Map();C.k.forEach((k,i)=>byKey.set(k,i));
for(const k in marks)if(!byKey.has(k)||!VERD[marks[k].v])delete marks[k];
const markOf=i=>marks[C.k[i]];

// ---- fields ----
const parts=new Map();
function kv(i){let p=parts.get(i);if(!p){p=[];for(const s of [C.d[i],C.e[i]])if(s&&s!=='-')for(const x of s.split(' ¦ ')){const j=x.indexOf(':');if(j>0&&j<40)p.push([x.slice(0,j).trim(),x.slice(j+1).trim()]);else if(p.length)p[p.length-1][1]+=' ¦ '+x;else p.push(['Text',x]);}
 if(parts.size>20000)parts.clear();parts.set(i,p);}return p;}
const USERK=new Set(['user','tgtuser','srcuser','targetusername','subjectusername','acct']),IPK=new Set(['srcip','tgtip','ip','ipaddress','sourceip','destinationip']);
const TAC=X.tac.map(s=>s?s.split('|'):[]);
const get={level:i=>[LV[C.l[i]]],host:i=>[X.host[C.h[i]]],rule:i=>[X.rule[C.r[i]]],eid:i=>[String(C.v[i])],channel:i=>[X.chan[C.c[i]]],tactic:i=>TAC[C.a[i]],technique:i=>X.tags[C.g[i]].split(' ¦ '),
 user:i=>kv(i).filter(x=>USERK.has(x[0].toLowerCase())).map(x=>x[1]),ip:i=>kv(i).filter(x=>IPK.has(x[0].toLowerCase())).map(x=>x[1]),
 file:i=>[X.file[C.f[i]]],ruleid:i=>[X.rid[C.r[i]]||''],recordid:i=>[C.n[i]],note:i=>[(markOf(i)||{}).n||''],verdict:i=>{const m=markOf(i);return m?[VERD[m.v][0]]:[]}};
const ALIAS={computer:'host',ruletitle:'rule',title:'rule',eventid:'eid',id:'eid',severity:'level',mitretactics:'tactic',mitretags:'technique',username:'user',evtxfile:'file',src:'ip'};
const vals=(f,i)=>{const k=f.toLowerCase(),g=get[ALIAS[k]||k];return g?g(i):kv(i).filter(x=>x[0].toLowerCase()===k).map(x=>x[1]);};
const LVA={crit:'critical',med:'medium',informational:'info'};
let blob=null;const hay=i=>{if(!blob)blob=new Array(N);return blob[i]||(blob[i]=[X.host[C.h[i]],X.rule[C.r[i]],C.v[i],X.chan[C.c[i]],X.tac[C.a[i]],X.tags[C.g[i]],C.d[i],C.e[i]].join('\n').toLowerCase());};

// ---- query ----
function parse(q){const out=[];const rx=/(-)?(?:([A-Za-z_][\w.]*):)?(?:"([^"]*)"|\(([^)]*)\)|(\S+))/g;let m;
 while((m=rx.exec(q))){let[,neg,f,ph,grp,w]=m;
  if(f&&ph==null&&grp==null&&w==null)continue;
  if(!f&&grp!=null){w='('+grp+')';grp=null;}
  const vs=(grp!=null?grp.split(',').map(s=>s.trim().replace(/^"|"$/g,'')):[ph!=null?ph:w]).filter(Boolean).map(s=>s.toLowerCase());if(!vs.length)continue;
  const lvl=f&&(ALIAS[f.toLowerCase()]||f.toLowerCase())==='level',num=f&&/^(eid|eventid|id|recordid)$/i.test(f);
  const tests=vs.map(v=>{if(lvl)v=LVA[v]||v;if(ph==null&&f&&v.includes('*')){const r=new RegExp('^'+v.split('*').map(s=>s.replace(/[.+?^${}()|[\]\\]/g,'\\$&')).join('[\\s\\S]*')+'$');return s=>r.test(s);}
   return num||lvl?s=>s===v:s=>s.includes(v);});
  out.push(f?i=>{const x=vals(f,i);let hit=false;for(const s of x){const y=String(s).toLowerCase();if(tests.some(t=>t(y))){hit=true;break;}}return hit!==!!neg;}:i=>hay(i).includes(vs[0])!==!!neg);}
 return out;}

// ---- state ----
const S={q:'',lv:[true,true,true,true,false],pills:[],from:null,to:null,zoom:[],tab:'events',sort:'t',dir:1,sel:null,facetMore:{}};
if(!C.l.some(x=>x<4))S.lv[4]=true;
let base=[],rows=[],lvCount=[0,0,0,0,0];
const pillKey=p=>p.f+'\u0000'+p.v;
function compute(){
 const tests=parse(S.q);
 const groups={};S.pills.forEach(p=>{if(!p.neg)(groups[p.f]=groups[p.f]||[]).push(p.v);else tests.push(i=>!vals(p.f,i).some(x=>String(x)===p.v));});
 for(const f in groups)tests.push(i=>vals(f,i).some(x=>groups[f].includes(String(x))));
 const nt=tests.length;base=[];
 outer:for(let i=0;i<N;i++){for(let k=0;k<nt;k++)if(!tests[k](i))continue outer;base.push(i);}
 lvCount=[0,0,0,0,0];const inR=i=>S.from==null||(C.t[i]!=null&&C.t[i]>=S.from&&C.t[i]<S.to);
 rows=[];for(const i of base){if(!inR(i))continue;lvCount[C.l[i]]++;if(S.lv[C.l[i]])rows.push(i);}
 sortRows();
}
const SK={t:i=>C.t[i]==null?-Infinity:C.t[i],l:i=>C.l[i],h:i=>X.host[C.h[i]].toLowerCase(),r:i=>X.rule[C.r[i]].toLowerCase(),v:i=>+C.v[i]||0,a:i=>X.tac[C.a[i]]||'~'};
function sortRows(){const g=SK[S.sort],d=S.dir;const keys=new Map();if(S.sort!=='t')for(const i of rows)keys.set(i,g(i));const k=S.sort==='t'?g:i=>keys.get(i);
 rows.sort((a,b)=>{const x=k(a),y=k(b);return x<y?-d:x>y?d:a-b;});}
let raf=0;function update(){cancelAnimationFrame(raf);raf=requestAnimationFrame(render);}
function render(){compute();levels();pills();facets();hist();tabs();view();}

// ---- controls ----
let tm;$('q').oninput=()=>{clearTimeout(tm);tm=setTimeout(()=>{S.q=$('q').value;update();},160);};
$('bhelp').onclick=()=>$('help').showModal();
function levels(){$('lvls').replaceChildren(...LV.map((n,i)=>el('button',{class:'lv'+(S.lv[i]?' on':''),'aria-pressed':String(S.lv[i]),title:'Show or hide '+n,on:{click(){S.lv[i]=!S.lv[i];update();}}},el('i',{bg:LVC[i]}),`${n} ${fmt(lvCount[i])}`)));}
function addPill(f,v,neg){v=String(v);S.pills=S.pills.filter(p=>pillKey(p)!==f+'\u0000'+v);S.pills.push({f,v,neg:!!neg});update();}
const setRange=(a,b)=>{S.zoom.push([S.from,S.to]);S.from=a;S.to=b;update();};
function pills(){const k=[];S.pills.forEach((p,n)=>k.push(el('span',{class:'pill'+(p.neg?' neg':''),title:(p.neg?'Excluding ':'Only ')+p.f+': '+p.v},el('span',null,(p.neg?'not ':'')+p.f+': '+p.v),el('button',{'aria-label':'Remove filter',on:{click(){S.pills.splice(n,1);update();}}},'×'))));
 if(S.pills.length||S.q||S.from!=null)k.push(el('button',{on:{click(){S.pills=[];S.q='';$('q').value='';S.from=S.to=null;S.zoom=[];update();}}},'Clear all'));
 else k.push(el('span',{class:'mu'},S.lv[4]?'Click a filter on the left, or drag across the chart to zoom.':'Info-level events are hidden. Turn them on at the top right. Drag across the chart to zoom.'));
 $('pills').replaceChildren(...k);}
const FAC=[['host','Computer'],['rule','Rule'],['tactic','ATT&CK tactic'],['eid','Event ID'],['user','User'],['ip','IP address'],['channel','Log channel'],['verdict','My marks']];
const facetOpen={host:1,rule:1,tactic:1,eid:1};
function facets(){const side=$('side'),top=side.scrollTop;side.replaceChildren(...FAC.map(([f,label])=>{
  const body=el('div');const d=el('details',{open:!!facetOpen[f]},el('summary',null,label),body);
  const fill=()=>{const c=new Map();for(const i of rows)for(const v of new Set(vals(f,i)))if(v!==''&&v!=='-')c.set(v,(c.get(v)||0)+1);
   const all=[...c].sort((a,b)=>b[1]-a[1]),n=S.facetMore[f]?200:7;
   body.replaceChildren(...[...all.slice(0,n).map(([v,k])=>el('div',{class:'fc'},el('button',{class:'n',title:'Only '+v,on:{click(){addPill(f,v);}}},v),el('button',{class:'x',title:'Exclude '+v,'aria-label':'Exclude '+v,on:{click(){addPill(f,v,true);}}},'−'),el('span',{class:'c'},fmt(k)))),
    all.length>7?el('button',{class:'more',on:{click(){S.facetMore[f]=!S.facetMore[f];fill();}}},S.facetMore[f]?'Show fewer':`${fmt(all.length-7)} more`):null,!all.length?el('span',{class:'mu'},'None in this view'):null].filter(Boolean));};
  // open facets only: counting users and IPs parses every row
  if(facetOpen[f])fill();d.addEventListener('toggle',()=>{const was=facetOpen[f];facetOpen[f]=d.open;if(d.open&&!was)fill();});return d;}));side.scrollTop=top;}

// ---- time axis ----
const SEC=1e3,MIN=6e4,HR=36e5,DAY=864e5,STEPS=[1,10,100,SEC,2*SEC,5*SEC,10*SEC,30*SEC,MIN,2*MIN,5*MIN,10*MIN,30*MIN,HR,2*HR,3*HR,6*HR,12*HR,DAY,2*DAY,7*DAY,14*DAY,30*DAY,91*DAY,182*DAY,365*DAY];
function extent(){let a=Infinity,b=-Infinity;if(S.from!=null)return[S.from,S.to];for(const i of rows){const t=C.t[i];if(t==null)continue;if(t<a)a=t;if(t>b)b=t;}return a>b?null:[a,b+1];}
function bins(max){const x=extent();if(!x)return null;const st=STEPS.find(s=>(x[1]-x[0])/s<=max)||STEPS[STEPS.length-1]*Math.ceil((x[1]-x[0])/STEPS[STEPS.length-1]/max);const a=Math.floor(x[0]/st)*st;return{a,st,n:Math.max(1,Math.ceil((x[1]-a)/st))};}
const stName=s=>s>=DAY?s/DAY+' day'+(s>DAY?'s':''):s>=HR?s/HR+' h':s>=MIN?s/MIN+' min':s>=SEC?s/SEC+' s':s+' ms';
const NS='http://www.w3.org/2000/svg';function sv(t,a,x){const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(x!=null)e.textContent=x;return e;}
function axisLabels(B,x0,w,n,span){const out=[];const L=span>=2*365*DAY?t=>ts(t).slice(0,7):span>=3*DAY?t=>ts(t).slice(0,10):span>=2*MIN?t=>ts(t).slice(5,16):t=>ts(t).slice(11,span<5*SEC?23:19);for(let k=0;k<=n;k++){const f=k/n;out.push({x:x0+f*w,s:L(B.a+f*B.n*B.st),an:k===0?'start':k===n?'end':'middle'});}return out;}
function tip(e,txt){const t=$('tip');t.textContent=txt;t.hidden=false;const r=t.getBoundingClientRect();t.style.left=Math.min(innerWidth-r.width-8,Math.max(8,e.clientX+12))+'px';t.style.top=(e.clientY+16+r.height>innerHeight?e.clientY-r.height-10:e.clientY+16)+'px';}
const noTip=()=>{$('tip').hidden=true;};
let H=null;
function hist(){const s=$('hsvg'),W=s.clientWidth||800,HT=112,L=40,R=8,T=12,Bm=20,w=W-L-R,h=HT-T-Bm;s.setAttribute('viewBox',`0 0 ${W} ${HT}`);s.replaceChildren();
 $('hits').textContent=fmt(rows.length)+(rows.length===1?' detection':' detections');$('zback').hidden=!S.zoom.length;$('zall').hidden=S.from==null;
 const B=bins(Math.min(160,Math.floor(w/6)));H=null;if(!B){$('range').textContent='No timed detections match';return;}
 const cnt=Array.from({length:B.n},()=>[0,0,0,0,0]);for(const i of rows)if(C.t[i]!=null){const b=Math.floor((C.t[i]-B.a)/B.st);if(cnt[b])cnt[b][C.l[i]]++;}
 const mx=Math.max(1,...cnt.map(c=>c.reduce((a,b)=>a+b)));const bw=w/B.n;
 $('range').textContent=`${ts(B.a,false)} to ${ts(Math.min(B.a+B.n*B.st,S.to??Infinity),false)} UTC, one bar = ${stName(B.st)}`+(lvCount[0]&&S.lv[0]?', ▼ = critical':'');
 for(const f of[0,1]){const y=T+h-f*h;s.append(sv('line',{x1:L,x2:W-R,y1:y,y2:y,stroke:'var(--ln)'}),sv('text',{x:L-6,y:y+4,'text-anchor':'end'},fmt(f*mx)));}
 cnt.forEach((c,b)=>{let y=T+h;for(let l=4;l>=0;l--)if(c[l]){const bh=c[l]/mx*h;y-=bh;s.append(sv('rect',{x:L+b*bw+.5,y,width:Math.max(1,bw-1.5),height:Math.max(.8,bh-(bh>4?1:0)),fill:LVC[l]}));}
  if(c[0]){const x=L+(b+.5)*bw;s.append(sv('path',{d:`M${x-4} 1h8l-4 7z`,fill:LVC[0]}));}});
 axisLabels(B,L,w,Math.min(6,Math.max(2,Math.floor(W/170))),B.n*B.st).forEach(a=>s.append(sv('text',{x:a.x,y:HT-5,'text-anchor':a.an},a.s)));
 const br=sv('rect',{y:T-4,height:h+4,fill:'var(--ac)',opacity:.2,visibility:'hidden'});s.append(br);H={B,L,w,W,cnt,br};}
{const s=$('hsvg');let x0=null;const px=e=>{const r=s.getBoundingClientRect();return Math.min(H.L+H.w,Math.max(H.L,(e.clientX-r.left)*H.W/r.width));},tAt=x=>H.B.a+(x-H.L)/H.w*H.B.n*H.B.st;
 s.addEventListener('pointerdown',e=>{if(!H)return;x0=px(e);s.setPointerCapture(e.pointerId);});
 s.addEventListener('pointermove',e=>{if(!H)return;const x=px(e);if(x0!=null){H.br.setAttribute('x',Math.min(x,x0));H.br.setAttribute('width',Math.abs(x-x0));H.br.setAttribute('visibility','visible');tip(e,ts(tAt(Math.min(x,x0)),false)+'\n'+ts(tAt(Math.max(x,x0)),false));return;}
  const b=Math.min(H.B.n-1,Math.floor((x-H.L)/H.w*H.B.n)),c=H.cnt[b];tip(e,ts(H.B.a+b*H.B.st,false)+' UTC\n'+(LV.map((n,l)=>c[l]?`${n}: ${fmt(c[l])}`:'').filter(Boolean).join('\n')||'No detections')+'\nClick or drag to zoom');});
 s.addEventListener('pointerup',e=>{if(!H||x0==null)return;const x=px(e),a=Math.min(x,x0),b=Math.max(x,x0);x0=null;noTip();if(b-a<4){const k=Math.min(H.B.n-1,Math.floor((x-H.L)/H.w*H.B.n));if(H.B.n>1)setRange(H.B.a+k*H.B.st,H.B.a+(k+1)*H.B.st);}else setRange(Math.floor(tAt(a)),Math.ceil(tAt(b)));});
 s.addEventListener('pointercancel',()=>{x0=null;noTip();if(H)H.br.setAttribute('visibility','hidden');});
 s.addEventListener('pointerleave',()=>{if(x0==null)noTip();});}
$('zback').onclick=()=>{[S.from,S.to]=S.zoom.pop();update();};$('zall').onclick=()=>{S.zoom=[];S.from=S.to=null;update();};

// ---- tabs ----
const TABS=[['events','Events'],['rules','By rule'],['hosts','By computer'],['attack','ATT&CK'],['marks','My timeline']];
function tabs(){$('tabs').replaceChildren(...TABS.map(([k,n])=>el('button',{class:S.tab===k?'on':'','aria-pressed':String(S.tab===k),on:{click(){S.tab=k;tabs();view();}}},n+(k==='marks'?` (${Object.keys(marks).length})`:''))),el('span',{class:'sp'}),el('span',{class:'mu'},{events:'Click a row for every field',rules:'Click a rule to see its events',hosts:'Colour is the worst level in each period. Click a cell to open it',attack:'Click a rule to see its events',marks:'Detections you marked, in time order'}[S.tab]));}
const tag=l=>el('span',{class:'tag'},el('i',{class:'dot',bg:LVC[l]}),LV[l]);
const go=f=>{f();S.tab='events';update();};
function view(){noTip();const v=$('view');({events:vEvents,rules:vRules,hosts:vHosts,attack:vAttack,marks:vMarks})[S.tab](v);}

// events: only the visible rows exist in the DOM
const RH=28;let P=null;
function vEvents(v){const keep=P&&P.isConnected?P.scrollTop:0;const cols=[['',''],['t','Time (UTC)'],['l','Level'],['h','Computer'],['r','Rule'],['v','Event'],['a','Tactic'],['','Details']];
 const head=el('div',{id:'thead'},cols.map(([k,n])=>k?el('button',{on:{click(){if(S.sort===k)S.dir=-S.dir;else{S.sort=k;S.dir=1;}sortRows();vEvents(v);}}},n+(S.sort===k?(S.dir>0?' ↑':' ↓'):'')):el('div',{style:'padding:0 6px'},n)));
 const body=el('div',{id:'body'});body.style.height=rows.length*RH+'px';P=el('div',{class:'panel',tabindex:'0','aria-label':'Event list'},head,rows.length?body:el('div',{class:'empty'},'Nothing matches these filters. Remove one, or turn on more levels.'));
 v.replaceChildren(P);if(S.sel!=null)v.append(detail(S.sel));
 const draw=()=>{const a=Math.max(0,Math.floor((P.scrollTop-30)/RH)-8),b=Math.min(rows.length,a+Math.ceil(P.clientHeight/RH)+18);const f=[];
  for(let n=a;n<b;n++){const i=rows[n],m=markOf(i);const r=el('div',{class:'row'+(i===S.sel?' sel':''),on:{click(){pick(i);}}},el('div',null,m?el('i',{class:'dot',bg:VERD[m.v][1],title:VERD[m.v][0]}):''),el('div',{class:'mono'},ts(C.t[i])),el('div',null,tag(C.l[i])),el('div',{title:X.host[C.h[i]]},X.host[C.h[i]]),el('div',{title:X.rule[C.r[i]]},X.rule[C.r[i]]),el('div',{class:'mono'},String(C.v[i])),el('div',null,TAC[C.a[i]].join(', ')),el('div',{class:'mono mu'},C.d[i].slice(0,400)));r.style.top=n*RH+'px';f.push(r);}
  body.replaceChildren(...f);};
 P.draw=draw;P.addEventListener('scroll',()=>requestAnimationFrame(draw));P.scrollTop=keep;draw();P.onkeydown=keys;}
function pick(i){S.sel=i;const v=$('view');const o=$('det');if(o)o.remove();if(i!=null)v.append(detail(i));if(P&&P.draw)P.draw();}
function keys(e){const k=e.key;if(k==='Escape'){pick(null);return;}if(k==='m'||k==='M'){if(S.sel!=null)setMark(S.sel,markOf(S.sel)?null:'suspicious');return;}
 if(k!=='ArrowDown'&&k!=='ArrowUp')return;e.preventDefault();let n=rows.indexOf(S.sel);n=n<0?0:Math.min(rows.length-1,Math.max(0,n+(k==='ArrowDown'?1:-1)));if(!rows.length)return;const y=n*RH+30;if(y<P.scrollTop+34)P.scrollTop=y-34;else if(y+RH>P.scrollTop+P.clientHeight)P.scrollTop=y+RH-P.clientHeight;pick(rows[n]);}
addEventListener('resize',()=>{hist();if(S.tab==='events'&&P)P.draw();else view();});
function setMark(i,v){const k=C.k[i];if(!v)delete marks[k];else marks[k]={v,n:(marks[k]||{}).n||''};saveMarks();tabs();if(facetOpen.verdict)facets();if(S.tab==='marks')view();else pick(i);}
async function copy(t,b){let ok=true;try{await navigator.clipboard.writeText(t);}catch(e){const a=el('textarea');a.value=t;document.body.append(a);a.select();try{ok=document.execCommand('copy');}catch(x){ok=false;}a.remove();}const o=b.textContent;b.textContent=ok?'Copied':'Copy failed';setTimeout(()=>b.textContent=o,1100);}
function detail(i){const m=markOf(i),h=X.host[C.h[i]];
 const F=(k,v,f)=>el('div',{class:'kv'},el('div',{class:'mu'},k),el('div',{class:'v mono'},v),el('div',{class:'a'},v&&v!=='-'?[el('button',{title:'Only this value','aria-label':'Only this '+k,on:{click(){addPill(f||k,v);}}},'+'),el('button',{title:'Exclude this value','aria-label':'Exclude this '+k,on:{click(){addPill(f||k,v,true);}}},'−'),el('button',{title:'Copy',on:{click(e){copy(v,e.currentTarget);}}},'Copy')]:null));
 const near=(n,sameHost)=>go(()=>{S.q='';$('q').value='';S.pills=sameHost?[{f:'host',v:h}]:[];S.lv=[true,true,true,true,true];S.zoom.push([S.from,S.to]);S.from=C.t[i]-n*MIN;S.to=C.t[i]+n*MIN+1;S.sort='t';S.dir=1;});
 const note=el('textarea',{placeholder:'Your note, saved as you type','aria-label':'Note'});note.value=m?m.n:'';note.oninput=()=>{const k=C.k[i];if(!marks[k]){marks[k]={v:'followup',n:''};tabs();}marks[k].n=note.value;saveMarks();};note.onchange=()=>pick(i);
 return el('aside',{id:'det','aria-label':'Detection details'},el('div',{class:'acts',style:'justify-content:space-between'},tag(C.l[i]),el('button',{on:{click(){pick(null);}}},'Close')),el('h2',null,X.rule[C.r[i]]),el('div',{class:'mono mu'},ts(C.t[i])+' UTC'),
  C.t[i]!=null?el('div',{class:'acts'},el('button',{on:{click(){near(5,true);}}},'±5 min on this computer'),el('button',{on:{click(){near(5,false);}}},'±5 min everywhere')):null,
  el('h3',null,'My verdict'),el('div',{class:'acts'},Object.keys(VERD).map(k=>el('button',{class:m&&m.v===k?'on':'',on:{click(){setMark(i,m&&m.v===k?null:k);}}},el('i',{class:'dot',bg:VERD[k][1]}),' '+VERD[k][0]))),note,
  saveOk?null:el('p',{class:'mu'},'This browser is not saving marks. Export them from My timeline before you close the page.'),
  el('h3',null,'Event fields'),kv(i).map(([k,v])=>F(k,v)),el('h3',null,'Detection'),F('Computer',h,'host'),F('Event ID',String(C.v[i]),'eid'),F('Channel',X.chan[C.c[i]],'channel'),F('Record ID',C.n[i],'recordid'),TAC[C.a[i]].map(t=>F('Tactic',t,'tactic')),X.tags[C.g[i]]?X.tags[C.g[i]].split(' ¦ ').map(t=>F('ATT&CK ID',t,'technique')):null,F('Log file',X.file[C.f[i]],'file'),F('Rule ID',X.rid[C.r[i]]||'','ruleid'));}

function group(f){const g=new Map();for(const i of rows)for(const v of new Set(vals(f,i))){let o=g.get(v);if(!o)g.set(v,o={v,n:0,l:4,h:new Set(),a:Infinity,b:-Infinity,rl:new Map()});o.n++;o.l=Math.min(o.l,C.l[i]);o.h.add(C.h[i]);const t=C.t[i];if(t!=null){o.a=Math.min(o.a,t);o.b=Math.max(o.b,t);}if(f==='tactic'){const r=C.r[i],q=o.rl.get(r)||[0,4];q[0]++;q[1]=Math.min(q[1],C.l[i]);o.rl.set(r,q);}}return[...g.values()];}
const T=t=>isFinite(t)?ts(t,false):'';
function vRules(v){const g=group('rule').sort((a,b)=>a.l-b.l||b.n-a.n);v.replaceChildren(el('div',{class:'panel'},g.length?el('table',null,el('thead',null,el('tr',null,['Level','Rule','Events','Computers','First (UTC)','Last (UTC)'].map(x=>el('th',null,x)))),el('tbody',null,g.map(o=>el('tr',{class:'go',tabindex:'0',on:{click(){go(()=>addPill('rule',o.v));},keydown(e){if(e.key==='Enter')go(()=>addPill('rule',o.v));}}},el('td',null,tag(o.l)),el('td',null,o.v),el('td',{class:'num'},fmt(o.n)),el('td',{class:'num'},fmt(o.h.size)),el('td',{class:'mono'},T(o.a)),el('td',{class:'mono'},T(o.b)))))):el('div',{class:'empty'},'Nothing matches these filters.')));}
let allHosts=false;
function vHosts(v){const p=el('div',{class:'panel pad'});v.replaceChildren(p);const g=group('host').sort((a,b)=>a.l-b.l||b.n-a.n),W=Math.max(700,p.clientWidth-26),L=230,R=64,w=W-L-R;const B=bins(Math.floor(w/11));if(!B||!g.length){p.append(el('div',{class:'empty'},'No timed detections match.'));return;}
 const sh=allHosts?g:g.slice(0,30),ix=new Map(sh.map((o,n)=>[o.v,n])),RHt=22,bw=w/B.n;const cell=new Map();for(const i of rows){const n=ix.get(X.host[C.h[i]]);if(n==null||C.t[i]==null)continue;const b=Math.floor((C.t[i]-B.a)/B.st),k=n*1e6+b;let c=cell.get(k);if(!c)cell.set(k,c=[0,0,0,0,0]);c[C.l[i]]++;}
 const HT=sh.length*RHt+26,s=sv('svg',{width:W,height:HT,viewBox:`0 0 ${W} ${HT}`,role:'img','aria-label':'Detections per computer over time'});
 axisLabels(B,L,w,5,B.n*B.st).forEach(a=>s.append(sv('text',{x:a.x,y:12,'text-anchor':a.an},a.s)));
 sh.forEach((o,n)=>{const y=20+n*RHt;s.append(sv('line',{x1:0,x2:W,y1:y+RHt,y2:y+RHt,stroke:'var(--ln)'}));const t=sv('text',{x:0,y:y+15,style:'cursor:pointer;fill:var(--tx);font-size:12px'},o.v.length>34?o.v.slice(0,33)+'…':o.v);t.addEventListener('click',()=>go(()=>addPill('host',o.v)));s.append(t,sv('text',{x:W,y:y+15,'text-anchor':'end'},fmt(o.n)));});
 for(const[k,c]of cell){const n=Math.floor(k/1e6),b=k%1e6,l=c.findIndex(Boolean),t=c.reduce((a,b)=>a+b);const r=sv('rect',{x:L+b*bw+.5,y:20+n*RHt+3,width:Math.max(3,bw-1.5),height:RHt-6,rx:2,fill:LVC[l],style:'cursor:pointer'});
  r.addEventListener('pointermove',e=>tip(e,`${sh[n].v}\n${ts(B.a+b*B.st,false)} UTC, ${stName(B.st)}\n${LV.map((x,j)=>c[j]?x+': '+fmt(c[j]):'').filter(Boolean).join('\n')}`));r.addEventListener('pointerleave',noTip);
  r.addEventListener('click',()=>go(()=>{addPill('host',sh[n].v);setRange(B.a+b*B.st,B.a+(b+1)*B.st);}));s.append(r);}
 p.append(s);if(g.length>30)p.append(el('button',{on:{click(){allHosts=!allHosts;view();}}},allHosts?'Show the top 30':`Show all ${g.length} computers`));}
const ORDER=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Stealth','Defense Evasion','Defense Impairment','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact'];
function vAttack(v){const o=x=>{const k=ORDER.indexOf(x);return k<0?99:k;},g=group('tactic').sort((a,b)=>o(a.v)-o(b.v));
 v.replaceChildren(el('div',{class:'panel'},g.length?el('div',{id:'att'},g.map(t=>{const all=[...t.rl].sort((a,b)=>a[1][1]-b[1][1]||b[1][0]-a[1][0]);const box=el('div',{class:'tac'},el('h3',null,el('span',null,t.v),el('span',{class:'mu'},fmt(t.n))));const add=l=>l.forEach(([r,[n,l]])=>box.append(el('button',{on:{click(){go(()=>addPill('rule',X.rule[r]));}}},el('i',{class:'dot',bg:LVC[l],title:LV[l]}),el('span',null,X.rule[r]),el('span',{class:'mu'},fmt(n)))));
  add(all.slice(0,8));if(all.length>8){const m=el('button',{class:'more',on:{click(){m.remove();add(all.slice(8));}}},`${all.length-8} more rules`);box.append(m);}return box;})):el('div',{class:'empty'},M.has_tactics?'No detections in this view map to an ATT&CK tactic.':'This timeline has no ATT&CK columns. Run the scan again with --profile verbose.')));}

// ---- export ----
const safe=s=>{s=String(s==null?'':s);return /^[\s]*[=+\-@]/.test(s)&&!/^-?\d+(\.\d+)?$/.test(s)?"'"+s:s;};
const csvq=s=>'"'+safe(s).replace(/"/g,'""')+'"';
function save(name,text,type){const u=URL.createObjectURL(new Blob([text],{type})),a=el('a',{href:u,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),5000);}
const toCsv=l=>'\ufeff'+[['Timestamp (UTC)','Level','Computer','Rule','EventID','Channel','RecordID','Tactics','ATT&CK IDs','Details','ExtraFieldInfo','RuleID','EvtxFile','Verdict','Note'].join(',')].concat(l.map(i=>{const m=markOf(i);return[ts(C.t[i]),LV[C.l[i]],X.host[C.h[i]],X.rule[C.r[i]],C.v[i],X.chan[C.c[i]],C.n[i],TAC[C.a[i]].join('; '),X.tags[C.g[i]],C.d[i],C.e[i],X.rid[C.r[i]],X.file[C.f[i]],m?VERD[m.v][0]:'',m?m.n:''].map(csvq).join(',');})).join('\r\n');
$('bexp').onclick=()=>save('hayabusa_view.csv',toCsv(rows),'text/csv');
const mdq=s=>String(s).replace(/[\r\n]+/g,' ').replace(/([\\|`*_<>\[\]])/g,'\\$1');
let mErr='';
function vMarks(v){const l=Object.keys(marks).map(k=>byKey.get(k)).sort((a,b)=>(C.t[a]??0)-(C.t[b]??0)||a-b);
 const fi=el('input',{type:'file',accept:'.json',hidden:true});fi.onchange=async()=>{try{const j=JSON.parse(await fi.files[0].text());if(!j||typeof j.marks!=='object')throw 0;let n=0,s=0;for(const k in j.marks){const m=j.marks[k];if(byKey.has(k)&&m&&VERD[m.v]){marks[k]={v:m.v,n:String(m.n||'')};n++;}else s++;}saveMarks();mErr=`Imported ${n} mark(s).`+(s?` Skipped ${s} that are not in this timeline.`:'');}catch(e){mErr='That file is not a marks export from this dashboard.';}update();};
 const bar=el('div',{class:'acts pad',style:'margin:0'},el('button',{disabled:!l.length,on:{click(){save('my_timeline.csv',toCsv(l),'text/csv');}}},'Export CSV'),el('button',{disabled:!l.length,on:{click(){save('my_timeline.md',`# Attack timeline: ${mdq(M.label)}\n\nAll times UTC.\n\n| Time | Computer | Detection | Level | Verdict | Note |\n|---|---|---|---|---|---|\n`+l.map(i=>{const m=markOf(i);return`| ${ts(C.t[i],false)} | ${mdq(X.host[C.h[i]])} | ${mdq(X.rule[C.r[i]])} | ${LV[C.l[i]]} | ${VERD[m.v][0]} | ${mdq(m.n)} |`;}).join('\n')+'\n','text/markdown');}}},'Export for a report (Markdown)'),el('button',{disabled:!l.length,on:{click(){save('marks.json',JSON.stringify({case_id:M.case_id,marks},null,1),'application/json');}}},'Save marks'),el('button',{on:{click(){fi.click();}}},'Load marks'),fi,el('span',{class:'mu'},mErr||'Marks are kept in this browser only. Save them to share or back up.'));mErr='';
 v.replaceChildren(el('div',{class:'panel'},bar,l.length?l.map(i=>{const m=markOf(i);return el('div',{class:'ev'},el('div',{class:'mono'},ts(C.t[i])),el('div',{class:'ln'},el('i',{bg:VERD[m.v][1]})),el('div',{class:'bx',tabindex:'0',on:{click(){pick(i);},keydown(e){if(e.key==='Enter')pick(i);}}},el('b',null,X.rule[C.r[i]]),el('div',null,X.host[C.h[i]]+'  ·  '+LV[C.l[i]]+'  ·  '+VERD[m.v][0]),m.n?el('div',null,m.n):null,el('div',{class:'mono mu'},C.d[i].slice(0,220))));}):el('div',{class:'empty'},'Nothing marked yet. Open an event and give it a verdict to build your timeline.')));if(S.sel!=null)v.append(detail(S.sel));}

// ---- start ----
$('title').textContent=M.label;$('sub').textContent=`${fmt(N)} detections on ${fmt(X.host.length)} computer${X.host.length===1?'':'s'}`+(M.hayabusa?`, Hayabusa ${M.hayabusa}`:'');
if(M.warnings.length){$('warn').hidden=false;$('warn').textContent=M.warnings.join(' ');}
$('load').remove();render();
})();
