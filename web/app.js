const $=s=>document.querySelector(s);
const IC={
ov:'<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 9h8V3h-8z"/>',
nd:'<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5 6.5 17M12 11.5l5.5 5.5"/>',
sb:'<path d="M4 4h16v4H4zM4 10h16v4H4zM4 16h10v4H4z"/>',
dv:'<rect x="6" y="2" width="12" height="20" rx="3"/><path d="M11 18h2"/>',
lg:'<path d="M4 6h16M4 12h16M4 18h10"/>',
st:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>'};
const TABS=[['ov','概览'],['nd','节点'],['sb','订阅'],['dv','设备'],['lg','日志'],['st','设置']];
const STABS=[['rule','分流规则'],['net','网络优化'],['wd','故障切换'],['gn','访客与通知'],['sys','系统与更新'],['about','关于']];
const svg=k=>`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">${IC[k]}</svg>`;
const MODES={rule:'规则分流',global:'全局代理',direct:'全局直连'};
const MT={domain:'完整域名',domain_suffix:'域名后缀',domain_keyword:'关键词',domain_regex:'正则',ip_cidr:'IP 段',port:'端口',source_ip:'来源 IP'};
const LS=localStorage;
const S={rx:{},tab:LS.tl_tab||'ov',theme:LS.tl_theme||'auto',accent:LS.tl_accent||'blue',lang:LS.tl_lang||((navigator.language||'zh').toLowerCase().startsWith('zh')?'zh':'en'),ndSort:LS.tl_ndsort||'pri',ndQ:'',ndOk:LS.tl_ndok=='1',gCol:(()=>{try{return JSON.parse(LS.tl_gcol||'{}')}catch(e){return{}}})(),gExp:{},allNd:false,ndLim:{},st:null,lv:{traffic:[]},cx:null,lgv:'dev',appView:false,paused:false,q:'',sub:['rule','net','wd','gn','sys','about'].includes(LS.tl_sub)?LS.tl_sub:'rule',ord:{},rules:null,busy:{}};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtR=b=>b>=1048576?(b/1048576).toFixed(1)+' MB/s':b>=1024?Math.round(b/1024)+' KB/s':Math.round(b||0)+' B/s';
const fmtB=b=>b>=1073741824?(b/1073741824).toFixed(2)+' GB':b>=1048576?(b/1048576).toFixed(1)+' MB':Math.round((b||0)/1024)+' KB';
const kb=v=>v>=1024?(v/1024).toFixed(1)+' MB/s':v+' KB/s';
const tz={timeZone:'Asia/Shanghai',hour12:false};
function tfmt(u){if(!u)return'—';const d=new Date(u*1e3),n=new Date(),day=x=>x.toLocaleDateString('zh-CN',tz);const hm=d.toLocaleTimeString('zh-CN',{...tz,hour:'2-digit',minute:'2-digit'});if(day(d)==day(n))return hm;const y=new Date(n-864e5);return day(d)==day(y)?'昨天 '+hm:d.toLocaleDateString('zh-CN',{...tz,month:'2-digit',day:'2-digit'})+' '+hm}
function ago(u){if(!u)return'未检测';const s=Date.now()/1e3-u;return s<60?'刚刚':s<3600?Math.floor(s/60)+' 分钟前':Math.floor(s/3600)+' 小时前'}
function toast(t,bad){const e=document.createElement('div');e.className='toast'+(bad?' bad':'');e.textContent=trText(t);document.body.appendChild(e);setTimeout(()=>e.remove(),bad?4200:1800)}
function sheet(html,onMount){const m=document.createElement('div');m.className='mask';const g=html.startsWith('<div class="grab"')||html.startsWith('<div id="login"')?'':'<div class="grab"></div>';m.innerHTML=`<div class="sheet">${g}${html}</div>`;trNode(m);m.onclick=e=>{if(e.target===m)m.remove()};m.addEventListener('touchmove',e=>{if(e.target===m)e.preventDefault()},{passive:false});document.body.appendChild(m);onMount&&onMount(m);if(!m.querySelector('#login'))swipeSheet(m);return m}
function scrollLock(on){const v=on?'hidden':'';document.documentElement.style.overflow=v;document.body.style.overflow=v}
new MutationObserver(()=>scrollLock(!!document.querySelector('body>.mask'))).observe(document.body,{childList:true});
function swipeSheet(m){const s=m.querySelector('.sheet');if(!s)return;let y0=0,t0=0,dy=0,st=0;
 const set=(y,an)=>{s.style.transition=an?'transform .24s cubic-bezier(.2,.8,.2,1)':'none';s.style.transform=y?`translateY(${y}px)`:'';m.style.transition=an?'background-color .24s':'none';m.style.backgroundColor=y?`rgba(28,25,23,${(.44*Math.max(0,1-y/s.offsetHeight)).toFixed(3)})`:''};
 s.addEventListener('touchstart',e=>{if(e.touches.length!=1||e.target.closest('button,a,input,select,textarea,label,.sw')){st=2;return}y0=e.touches[0].clientY;t0=Date.now();dy=0;st=0},{passive:true});
 s.addEventListener('touchmove',e=>{if(st==2||e.touches.length!=1)return;const d=e.touches[0].clientY-y0;
  if(st==0){if(Math.abs(d)<10)return;const ta=e.target.closest&&e.target.closest('textarea,.dlist,.tw');if(d>0&&s.scrollTop<=0&&!(ta&&(ta.scrollTop>0||ta.classList.contains('dlist')))){st=1;y0=e.touches[0].clientY;t0=Date.now()}else{st=2;return}}
  e.preventDefault();dy=Math.max(0,e.touches[0].clientY-y0);const h=s.offsetHeight||1;set(dy<h*.3?dy:h*.3+(dy-h*.3)*.55,false)},{passive:false});
 const end=()=>{if(st!=1){st=0;return}st=0;const h=s.offsetHeight||1,v=dy/Math.max(1,Date.now()-t0);
  if(dy>h*.3||(v>.6&&dy>40)){set(h+40,true);setTimeout(()=>m.dispatchEvent(new MouseEvent('click',{bubbles:false})),230)}else set(0,true)};
 s.addEventListener('touchend',end,{passive:true});s.addEventListener('touchcancel',end,{passive:true})}
async function A(path,body){const o=body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-TL':'1'},body:JSON.stringify(body)};
 const r=await fetch('/api'+path,o);const j=await r.json().catch(()=>({}));if(r.status==401&&path!='/login'){login();throw new Error('请先登录')}if(!r.ok)throw new Error(j.error||'HTTP '+r.status);return j}
async function act(path,body,ok,el){if(el){if(el.dataset.busy)return;el.dataset.busy=1;el.dataset.t=el.textContent;el.textContent='…'}
 try{const j=await A(path,body);if(ok)toast(ok);await loadState();return j}catch(e){toast('✗ '+e.message,1)}finally{if(el&&el.isConnected){delete el.dataset.busy;el.textContent=el.dataset.t}}}
const nodeBy=n=>(S.st?.nodes||[]).find(x=>x.name==n)||{name:n,type:'?'};
const gl=g=>g?(g.label||g.name):'';
function lab(o){const g=(S.st?.groups||[]).find(x=>x.name==o);return g?gl(g):o}
function relab(t){for(const g of S.st?.groups||[]){if(!g.label||g.label==g.name)continue;const suf=g.label.startsWith(g.name)?g.label.slice(g.name.length):'';t=t.split(g.name).map((x,i,a)=>i<a.length-1?x+(suf&&a[i+1].startsWith(suf)?g.name:g.label):x).join('')}return t}
const KEEP=new Set(['data-busy','data-t']),DG=new WeakSet();
function morph(a,b){if(a.dataset&&a.dataset.busy&&b.nodeType==1)return;if(a.nodeType!==b.nodeType||a.nodeName!==b.nodeName){a.replaceWith(b);return}
 if(a.nodeType!==1){if(a.nodeValue!==b.nodeValue)a.nodeValue=b.nodeValue;return}
 for(const x of [...a.attributes])if(!b.hasAttribute(x.name)&&!KEEP.has(x.name))a.removeAttribute(x.name);
 for(const x of [...b.attributes])if(a.getAttribute(x.name)!==x.value)a.setAttribute(x.name,x.value);
 if(a.tagName=='INPUT'||a.tagName=='TEXTAREA'||a.tagName=='SELECT'){if(document.activeElement!==a&&a.tagName!='SELECT'&&a.value!==b.value)a.value=b.value;if(a.tagName!='SELECT')return}
 kids(a,b)}
function kids(a,b){const bc=[...b.childNodes],ac=[...a.childNodes],keyed=bc.length&&bc.every(n=>n.nodeType==1&&n.dataset.k);
 if(keyed){const m=new Map();ac.forEach(n=>{if(n.nodeType==1&&n.dataset.k&&!m.has(n.dataset.k))m.set(n.dataset.k,n);else n.remove()});let prev=null;
  for(const n of bc){let o=m.get(n.dataset.k);if(o){m.delete(n.dataset.k);morph(o,n);if(!o.isConnected)o=n}else o=n;
   const want=prev?prev.nextSibling:a.firstChild;if(o!==want)a.insertBefore(o,want);prev=o}
  m.forEach(n=>n.remove());return}
 for(let i=0;i<bc.length;i++){if(i<ac.length)morph(ac[i],bc[i]);else a.appendChild(bc[i])}for(let i=bc.length;i<ac.length;i++)ac[i].remove()}
function patch(el,html){if(!el)return;const t=document.createElement(el.tagName);t.innerHTML=html;trNode(t);kids(el,t)}
const ptag=t=>t=='hysteria2'?'<span class="tag t-hy2">hy2</span>':t=='wireguard'?'<span class="tag t-wg">WG</span>':t=='vless'?'<span class="tag t-vl">VLESS</span>':t=='socks'?'<span class="tag">SOCKS5</span>':t=='http'?'<span class="tag">HTTP</span>':`<span class="tag">${esc(t)}</span>`;
const egTag=d=>{const e=d&&d.egress;if(d&&d.eg_pending&&!(e&&e.ip))return '<span class="tag">出口检测中…</span>';if(e&&e.ip)return `<span class="tag" data-egt="${esc(d.name)}" title="${esc([e.org,e.city].filter(Boolean).join(' · ')+' · 点击重测')}">${esc(e.cc?e.cc+' ':'')}${esc(e.ip)}</span>`;if(e&&e.err)return `<span class="tag t-blk" data-egt="${esc(d.name)}" title="${esc(e.err)} · 点击重测">出口未测出</span>`;return ''};
const nmRe=p=>{p=(p||'').trim();if(!p)return null;if(p.length>1&&p[0]=='/'&&p.endsWith('/')){try{const r=new RegExp(p.slice(1,-1),'i');return s=>r.test(s)}catch(e){return null}}const k=p.split(/[|,，]/).map(x=>x.trim().toLowerCase()).filter(Boolean);return k.length?s=>{s=s.toLowerCase();return k.some(x=>s.includes(x))}:null};
function hdot(h){if(!h||!h.delay_at)return'idle';if(h.heavy_ok===false||h.fail_streak>0)return h.fail_streak>=3||h.heavy_fail>=3?'bad':'warn';return h.delay?'ok':'bad'}
const KTAG='<span class="tag t-dir" title="国内 IP 由路由器内核直接转发，不经过代理内核">内核直连</span>';
function outTag(o){return o=='direct'||o=='直连'?'<span class="tag t-dir">直连</span>':o=='block'||o=='拦截'?'<span class="tag t-blk">拒绝</span>':`<span class="tag t-px">${esc(lab(o))}</span>`}
const DIC={
 phone:'<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M11 18h2"/>',
 laptop:'<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/>',
 tablet:'<rect x="4" y="3" width="16" height="18" rx="2.5"/><path d="M11 17.5h2"/>',
 tv:'<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
 plug:'<rect x="4" y="8" width="16" height="8" rx="2"/><path d="M8 12h.01M12 12h.01M16 12h.01"/>',
 ban:'<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
 edit:'<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
 trash:'<path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14M10 11v6M14 11v6"/>',
 user:'<circle cx="12" cy="8" r="4"/><path d="M4 20c1.5-4 14.5-4 16 0"/>',
 wifi:'<path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h.01"/>',
 lock:'<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
 shield:'<path d="M12 3l7 3v5c0 5-3.2 8.4-7 10-3.8-1.6-7-5-7-10V6l7-3z"/>',
 bolt:'<path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z"/>',
 arrow:'<path d="M5 12h14M13 5l7 7-7 7"/>',
 pulse:'<path d="M3 12h4l3-7 4 14 3-7h4"/>',
 pin:'<path d="M12 17v5M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16h14v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/>',
 repo:'<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
 star:'<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>'
};
const dsvg=k=>`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${DIC[k]||DIC.plug}</svg>`;
function goTab(k){S.tab=LS.tl_tab=k;S.ic=null;nav();render();scrollTo(0,0);upDot(S.st&&S.st.update&&S.st.update.dot);if(S.tab=='ov'&&!S.mh){S.mhAt=0;loadMH().then(()=>S.tab=='ov'&&render())}if(['ov','dv','lg'].includes(S.tab))loadConns();if(S.tab=='lg'&&S.lgv=='blk')loadBlocks();if(S.tab=='sb')syncSubQuota(false)}
async function syncSubQuota(force){if(S.subQBusy||(!force&&Date.now()-(S.subQAt||0)<12e4))return;if(!(S.st?.subs?.length))return;S.subQBusy=1;if(S.tab=='sb')render();try{const r=await A('/sub/quota',{force:!!force});S.subQAt=Date.now();if(r&&r.updated){await loadState();if(force)toast('流量已同步')}else if(force)toast('已是最新流量')}catch(e){if(force)toast('✗ '+e.message,1)}finally{S.subQBusy=0;if(S.tab=='sb')render()}}
function nav(){
 const h=TABS.map(([k,n])=>`<button data-t="${k}" class="${S.tab==k?'on':''}"><span class="tb-ic">${svg(k)}</span><span>${n}</span></button>`).join('');
 $('#tb').innerHTML=h;
 $('#side').innerHTML='<div class="logo"><i></i><span class="logo-t"><b>TinyLane</b><span class="lver" id="sver"></span></span></div>'+TABS.map(([k,n])=>`<button data-t="${k}" class="${S.tab==k?'on':''}">${svg(k)}${n}</button>`).join('')+`<div class="side-ft" id="sft"><b><span class="dot d-idle"></span>连接中…</b></div>`;
 trNode($('#tb'));trNode($('#side'));
 document.querySelectorAll('[data-t]').forEach(b=>b.onclick=()=>goTab(b.dataset.t));
}
function head(){const st=S.st;
 const lb=$('#lng');if(lb){const en=S.lang=='en';lb.textContent=en?'中':'EN';lb.classList.toggle('zh',en);lb.title=en?'切换中文':'Switch to English';lb.setAttribute('aria-label',en?'切换中文':'Switch to English')}
 const tb=$('#thm');if(tb){tb.title=S.lang=='en'?'Theme':'主题';tb.setAttribute('aria-label',S.lang=='en'?'Toggle theme':'切换浅色/深色')}
 if(!st)return;const p=$('#mpill');
 p.textContent=trText(st.fallback?'内核异常·直连':st.enabled?MODES[st.mode]:'已停用');p.className='pill'+(st.enabled&&!st.fallback?'':' off');
 $('#hsw').className='sw'+(st.enabled?' on':'');const l=S.lv.traffic.at(-1)||[0,0];$('#hspd').innerHTML=`↓ ${fmtR(l[1])}<br>↑ ${fmtR(l[0])}`;
 const v=st.version?'v'+String(st.version).replace(/^v/,''):'';
 const hv=$('#hver'),sv=$('#sver');if(hv&&hv.textContent!==v)hv.textContent=v;if(sv&&sv.textContent!==v)sv.textContent=v;
 const sf=$('#sft');if(sf&&v){sf.innerHTML=`<b><span class="dot ${st.core_up?'d-ok':'d-bad'}"></span>${st.core_up?'内核运行中':'内核未响应'}</b><div class="mono" style="margin-top:3px">${esc(v)} · 内存 ${fmtB(st.rss?.core||0)}</div>`;trNode(sf)}}
function sPath(pts){if(pts.length<2)return'';let d=`M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
 if(pts.length==2)return d+` L${pts[1][0].toFixed(1)},${pts[1][1].toFixed(1)}`;
 for(let i=1;i<pts.length-1;i++){const mx=(pts[i][0]+pts[i+1][0])/2,my=(pts[i][1]+pts[i+1][1])/2;d+=` Q${pts[i][0].toFixed(1)},${pts[i][1].toFixed(1)} ${mx.toFixed(1)},${my.toFixed(1)}`}
 const b=pts[pts.length-1];return d+` L${b[0].toFixed(1)},${b[1].toFixed(1)}`}
const gridSvg=(W,H)=>[.25,.5,.75].map(f=>`<line x1="0" x2="${W}" y1="${(H*f).toFixed(1)}" y2="${(H*f).toFixed(1)}" stroke="var(--line)" stroke-dasharray="2 3" vector-effect="non-scaling-stroke"/>`).join('');
function chart(){const W=300,H=112,pad=10,pts=S.lv.traffic.slice(-60);if(pts.length<2)return`<div class="mut" style="height:112px;display:grid;place-items:center;font-size:12.5px">等待流量数据…</div>`;
 const peak=Math.max(...pts.map(p=>Math.max(p[0],p[1]))),mx=Math.max(1024,peak)*1.18,n=pts.length-1;
 const xy=k=>pts.map((p,i)=>[i/n*W,H-p[k]/mx*(H-pad)]);
 const dn=xy(1),up=xy(0),dp=sPath(dn),upP=sPath(up),area=`${dp} L${W},${H} L0,${H} Z`;
 ICD.tr={n:pts.length,x:i=>i/n,row:i=>{const p=pts[i],t=new Date(Date.now()-(n-i)*1e3);return `<b>${t.toLocaleTimeString('zh-CN',{...tz,hour:'2-digit',minute:'2-digit',second:'2-digit'})}</b><br>↓ ${fmtR(p[1])}<br>↑ ${fmtR(p[0])}`}};
 return ichW('tr',`<span class="ch-peak">${fmtR(peak)}</span><svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><defs><linearGradient id="g-tr" x1="0" x2="0" y1="0" y2="1"><stop offset="0" style="stop-color:var(--acc);stop-opacity:.22"/><stop offset="1" style="stop-color:var(--acc);stop-opacity:0"/></linearGradient></defs>${gridSvg(W,H)}<path fill="url(#g-tr)" d="${area}"/><path fill="none" style="stroke:var(--acc)" stroke-width="2" stroke-linecap="round" d="${dp}" vector-effect="non-scaling-stroke"/><path fill="none" style="stroke:var(--warn)" stroke-width="1.5" stroke-opacity=".8" stroke-linecap="round" d="${upP}" vector-effect="non-scaling-stroke"/></svg>`)}
const V={};
function grp(n){return (S.st?.groups||[]).find(g=>g.name==n)}
function evList(n){const ev=(S.st?.events||[]).slice(0,n);return ev.length?`<div class="tl">${ev.map(e=>`<div class="ev"><i class="ev-dot k-${esc(e.kind||'config')}"></i><div class="ev-msg ${e.kind=='error'?'chg':''}">${esc(relab(e.msg))}</div><time>${tfmt(e.t)}</time></div>`).join('')}</div>`:'<p class="mut sm2">暂无动态</p>'}
function latCls(h){const stale=!h.delay&&h.delay_at&&h.last_ok&&h.fail_streak<2&&h.delay_at-h.last_ok_at<900;if(stale)return'lat-stale';const bad=h.delay_at&&(!h.delay||h.fail_streak>0);return !h.delay_at?'lat-n':bad?'lat-bad':h.heavy_ok===false||h.delay>=450?'lat-warn':'lat-ok'}
function lat(h){const stale=!h.delay&&h.delay_at&&h.last_ok&&h.fail_streak<2&&h.delay_at-h.last_ok_at<900;if(stale)return `<div class="lat-badge lat-stale" title="刚才一次测试失败，显示上次成功的值">${h.last_ok} ms</div>`;return `<div class="lat-badge ${latCls(h)}">${h.delay?h.delay+' ms':h.delay_at?'超时':'未测'}</div>`}
V.ov=()=>{const st=S.st,g=grp(st.main_group)||st.groups[0],n=g?.now||'—',nd=nodeBy(n),h=nd.health||{},mg=st.groups.find(x=>x.strict&&x.type=='failover'&&x.name!=g?.name)||st.groups.find(x=>x.type=='failover'&&x.name!=g?.name),cx=S.cx;
 const on=cx?cx.devices.filter(d=>d.online).length:'…',totDev=cx?cx.devices.filter(d=>!d.black).length:0;
 const held=g&&g.hold_until*1e3>Date.now(),giMain=g?st.groups.indexOf(g):-1;
 const heroCls=st.fallback?'bad':st.enabled?'':'off',stTxt=st.fallback?'内核异常 · 直连自保':st.enabled?'代理运行中':'代理已停用';
 const lv=S.lv.traffic.at(-1)||[0,0];
 const todayStr=st.traffic?.ok?fmtB(st.traffic.today_down+st.traffic.today_up):cx?fmtB(cx.down_total+cx.up_total):'…';
 const callout=held
  ?`<div class="callout">${dsvg('lock')}<div class="co-tx">手动锁定至 <b>${tfmt(g.hold_until)}</b> 后恢复自动</div>${giMain>=0?`<button class="btn" style="height:26px;font-size:12px;padding:0 10px" data-auto="${giMain}">恢复自动</button>`:''}</div>`
  :mg?`<div class="callout dl" data-go="nd">${dsvg('arrow')}<div class="co-tx">${esc(gl(mg))} · <b>${esc(mg.now||'—')}</b></div>${nodeBy(mg.now).health?.delay?`<span class="co-ms mono">${nodeBy(mg.now).health.delay} ms</span>`:''}<span style="opacity:.6">›</span></div>`
  :`<div class="callout">${dsvg('pulse')}<div class="co-tx">看门狗正常守护 · ${ago(g?.last_check)}检测</div></div>`;
 const subWarn=(()=>{for(const s of st.subs||[]){const dl=subLiveOf(s.name),u=(s.sub_up||0)+(s.sub_down||0)+(dl.up||0)+(dl.down||0),tot=s.sub_total>0?s.sub_total:(s.quota_gb>0?s.quota_gb*1073741824:0),pct=tot>0?Math.round(u/tot*100):0,days=s.sub_expire>0?Math.ceil((s.sub_expire-Date.now()/1e3)/86400):null;
  if(tot>0&&pct>=90)return `订阅「${s.name}」流量已用 ${pct}% · ${fmtB(u)} / ${fmtB(tot)}`;
  if(days!==null&&days<=5)return days<=0?`订阅「${s.name}」套餐已到期`:`订阅「${s.name}」将在 ${days} 天后到期`}return ''})();
 const showBlk=(st.dns_blocked>0)||(st.rule_sets||[]).some(r=>!r.disabled&&r.outbound=='block');
 return `<div class="eyebrow"><span class="dot d-${st.enabled&&!st.fallback?hdot(h):'idle'}"></span>${stTxt} · ${MODES[st.mode]||''}</div>
<h2 class="ovh">概览</h2>${rawBanner()}
${st.fallback?'<div class="banner bad"><span>内核短时间内多次崩溃，已自动撤掉透明代理，全部设备临时直连上网；稳定后将自动恢复。</span></div>':''}
${st.enabled?'':'<div class="banner"><span>代理已停用，所有设备当前直连上网。</span><button class="btn pri" data-a="power">立即开启</button></div>'}
${subWarn?`<div class="callout dl" style="margin-bottom:12px" data-go="sb">${dsvg('bolt')}<div class="co-tx">${esc(subWarn)}</div><span style="opacity:.6">›</span></div>`:''}
<div class="stat-pills${showBlk?' c4':''}">
 <button class="sp-pill dl" data-go="dv"><span style="color:var(--ok)">${dsvg('phone')}</span><span><b>${on}</b>/${totDev||'…'} 在线</span></button>
 <div class="sp-pill"><span style="color:var(--acc)">${dsvg('pulse')}</span><span>${showBlk?'':'今日 '}<b>${todayStr}</b></span></div>
 <button class="sp-pill dl" data-go="lg"><span style="color:var(--warn)">${dsvg('bolt')}</span><span><b>${cx?cx.total:'…'}</b> 连接</span></button>
 ${showBlk?`<button class="sp-pill dl" data-go-blk><span style="color:var(--bad)">${dsvg('shield')}</span><span><b>${st.dns_blocked||0}</b> 拦截</span></button>`:''}
</div>
<div class="card hero ${heroCls}">
 <div class="hero-grid">
  <div class="hero-left">
   <div class="hero-top"><span class="hero-ey">${esc(gl(g)||'主线路')} · 当前主力出口</span><span class="sp"></span><button class="btn soft" style="height:28px;font-size:12px;padding:0 11px" data-go="nd">切换节点 ›</button></div>
   <div class="hero-node">
    <div class="hero-main"><div class="hero-name">${esc(n)}</div><div class="hero-tags">${ptag(nd.type)}${nd.detour?`<span class="tag t-warn">链式 → ${esc(lab(nd.detour))}</span>`:''}${egTag(nd)}${h.heavy_at?`<span class="mut tp">↓${kb(h.down_kbps)} ↑${kb(h.up_kbps)}</span>`:''}</div></div>
    <div class="hero-lat"><div class="lat-badge big ${latCls(h)}">${h.delay?h.delay+' ms':h.delay_at?'超时':'—'}</div><small>${g?.type=='failover'?(held?'手动锁定':'自动切换'):'手动模式'}</small></div>
   </div>
  </div>
  <div class="hero-right">
   <div class="seg">${Object.entries(MODES).map(([k,v])=>`<button data-mode="${k}" class="${st.mode==k?'on':''}">${v}</button>`).join('')}</div>
   ${callout}
  </div>
 </div>
</div>
<div class="cols">
 <div class="card"><h3>实时流量 <span class="sp"></span><span class="mut tp" style="font-size:11.5px;font-weight:500"><span style="color:var(--acc)">↓</span> ${fmtR(lv[1])} <span style="color:var(--warn);margin-left:6px">↑</span> ${fmtR(lv[0])}</span></h3><div id="chart">${chart()}</div></div>
 <div class="card"><h3>最近动态</h3>${evList(5)}</div>
</div>
${mhCard()}`};
function lockTag(g){return g.strict?`<span class="tag t-blk" title="组里没有可用节点时断网，不回落直连">${dsvg('shield')}断网保护</span>`:''}
function ndRow(d){const h=d.health||{};return `<div class="mem nb"><div class="row"><div class="nm"><div class="nm-top"><span class="nm-txt">${esc(d.name)}</span></div></div>${lat(h)}</div><div class="row"><div class="tags">${ptag(d.type)}${d.detour?`<span class="tag t-warn">链式 → ${esc(lab(d.detour))}</span>`:''}${egTag(d)}<span class="tag">${d.source=='manual'?'手动':'订阅'}</span>${h.heavy_at?`<span class="mut tp">↓${kb(h.down_kbps)} ↑${kb(h.up_kbps)}</span>`:''}</div><div class="trail">${d.mtu!==undefined?`<span class="mut tp">MTU</span><div class="sw sm ${d.mtu?'on':''}" data-mtu="${esc(d.name)}" title="MTU 修正"></div>`:''}<button class="btn" data-dt="${esc(d.name)}" title="设置前置链式代理">链式</button><button class="btn" data-sh="${esc(d.name)}" title="导出分享链接">分享</button><button class="btn" data-ulk="${esc(d.name)}">解锁</button><button class="btn" data-tn="${esc(d.name)}">测速</button>${d.source=='manual'||(d.source.startsWith('sub:')&&!S.st.subs.some(s=>'sub:'+s.name==d.source))?`<button class="btn dan" data-dn="${esc(d.name)}">删</button>`:''}</div></div></div>`}
function ndDead(d){const h=(typeof d=='string'?nodeBy(d):d)?.health||{};return h.delay_at>0&&(!h.delay||h.fail_streak>=2)}
function ndHit(d,keepNow){const q=(S.ndQ||'').trim().toLowerCase();const nd=typeof d=='string'?nodeBy(d):d;
 if(S.ndOk&&!keepNow&&ndDead(nd))return false;
 if(!q)return true;
 return ((nd.name||'')+' '+(nd.type||'')+' '+(nd.egress?.cc||'')+' '+(nd.egress?.org||'')).toLowerCase().includes(q)}
function ndSecs(st){const subs=st.subs||[],ks=subs.map(s=>'sub:'+s.name),sec=[...subs.map(s=>({k:'sub:'+s.name,n:s.name,l:[]})),{k:'manual',n:'手动',l:[]},{k:'other',n:'其他',l:[]}];
 st.nodes.forEach(d=>{if(!ndHit(d,false))return;const i=d.source=='manual'?subs.length:ks.indexOf(d.source);sec[i>=0?i:subs.length+1].l.push(d)});
 const open=LS.tl_ndsec||'';const flt=!!(S.ndQ.trim()||S.ndOk);return sec.filter((x,i)=>i<subs.length||x.l.length).map(x=>{const on=flt?x.l.length>0:x.k==open,ok=x.l.filter(d=>d.health&&d.health.delay).length,lim=flt?x.l.length:(S.ndLim[x.k]||5),rem=x.l.length-lim;
 return `<div class="nsec ${on?'on':''}" data-k="ns${esc(x.k)}"><div class="nsh" data-ns="${esc(x.k)}" role="button" aria-expanded="${on}"><div class="nst"><b>${esc(x.n)}</b><div class="mut">${x.l.length} 个节点 · ${ok} 个可用${x.k=='other'?' · 订阅已删除':''}</div></div>${x.l.length?`<button class="btn" data-nsd="${esc(x.k)}">测延迟</button>`:''}<span class="chev" aria-hidden="true">›</span></div>${on?`<div class="nsb">${x.l.slice(0,lim).map(ndRow).join('')||'<p class="mut" style="padding:10px 0">没有匹配的节点</p>'}${rem>0?`<button class="gmore-line" data-ndmore="${esc(x.k)}">加载更多 · 还有 ${rem} 个 ▾</button>`:''}</div>`:''}</div>`}).join('')||'<p class="mut">还没有节点</p>'}
function ndSecNodes(k){const st=S.st,ks=st.subs.map(s=>'sub:'+s.name);return st.nodes.filter(d=>k=='manual'?d.source=='manual':k=='other'?d.source!='manual'&&!ks.includes(d.source):d.source==k)}
V.nd=()=>{const st=S.st,byLat=S.ndSort=='lat',ng=st.groups.length,flt=!!(S.ndQ.trim()||S.ndOk);
 const dVal=n=>{const d=nodeBy(n).health?.delay;return d>0?d:999999};
 return `<div class="nd-hd"><h2>节点 <span class="mut">${ng} 组 · ${st.nodes.length} 节点</span></h2><div class="seg"><button data-ndsort="pri" class="${!byLat?'on':''}">优先级</button><button data-ndsort="lat" class="${byLat?'on':''}">按延迟</button></div></div>
<div class="nd-flt"><input id="ndq" placeholder="搜索节点名称 / 地区 / 协议" value="${esc(S.ndQ)}">${S.ndQ?'<button class="chip" data-ndclr>清除</button>':''}<button class="chip ${S.ndOk?'on':''}" data-ndok>隐藏超时</button><button class="chip soft-chip" data-a="addnode">＋ 添加</button></div>
<div class="cards-2">${st.groups.map((g,gi)=>{const eff=flt?g.eff.filter(n=>ndHit(n,n==g.now)):g.eff,m=eff.filter(n=>!g.auto.includes(n)),fo=g.type=='failover',held=g.hold_until*1e3>Date.now(),col=!!S.gCol[g.name],exp=!!S.gExp[g.name]||flt,lim=5,trunc=!exp&&eff.length>lim;
 const row=(n,i,au,nodrag)=>{const d=nodeBy(n),h=d.health||{};return `<div class="mem ${n==g.now?'active ':''}${au||nodrag?'':'drag'}" data-k="${esc(n)}" data-n="${esc(n)}">${nodrag?'':au?'<span class="hdl au" aria-hidden="true">⠿</span>':'<span class="hdl" aria-label="拖动排序">⠿</span>'}<div class="nm dl" data-sel="${gi},${esc(n)}"><div class="nm-top"><span class="no">${i+1}</span><span class="nm-txt">${esc(n)}</span>${n==g.now?'<span class="inuse">使用中</span>':''}</div><div class="nm-sub">${ptag(d.type)}${d.detour?`<span class="tag t-warn">链式 → ${esc(lab(d.detour))}</span>`:''}${au?'<span class="tag">自动</span>':''}${egTag(d)}${h.heavy_at?`<span class="mut tp">↓${kb(h.down_kbps)} ↑${kb(h.up_kbps)}</span>`:''}</div></div>${lat(h)}</div>`};
 const pickVis=arr=>{if(!trunc)return arr.map((n,i)=>[n,i]);const vis=arr.slice(0,4).map((n,i)=>[n,i]);const ni=arr.indexOf(g.now);if(ni>=4)vis[3]=[arr[ni],ni];return vis};
 let listHTML='';
 if(!col){
  if(!eff.length&&flt){
   listHTML='<p class="mut sm2" style="padding:10px 2px">没有匹配的节点</p>';
  }else if(byLat||trunc||flt){
   const ordered=byLat?[...eff].sort((a,b)=>dVal(a)-dVal(b)):eff;
   listHTML=`<div class="alist">${pickVis(ordered).map(([n,i])=>row(n,i,g.auto.includes(n),1)).join('')}</div>`;
  }else{
   listHTML=`<div class="dlist" data-gi="${gi}">${m.map((n,i)=>row(n,i,0,0)).join('')}</div>${g.auto.length?`<div class="alist">${g.auto.map((n,i)=>row(n,m.length+i,1,0)).join('')}</div>`:''}`;
  }
  if(!flt&&eff.length>lim)listHTML+=`<button class="gmore-line" data-gexp="${esc(g.name)}">${trunc?`展开全部 ${eff.length} 个节点 ▾`:'收起列表 ▴'}</button>`;
 }
 const canUlk=g.now&&g.now!='direct'&&g.now!='block'&&nodeBy(g.now).type!='?';
 const nowNd=nodeBy(g.now),nowH=nowNd.health||{};
 const mvBtns=ng>1?`<span class="gmv"><button class="btn" data-gmv="${gi},-1" ${gi==0?'disabled':''} title="上移策略组" aria-label="上移">↑</button><button class="btn" data-gmv="${gi},1" ${gi==ng-1?'disabled':''} title="下移策略组" aria-label="下移">↓</button></span>`:'';
 return `<div class="card${col?' gcol':''}"><div class="ghd"><h3><button class="gcol-btn" data-gcol="${esc(g.name)}" aria-expanded="${!col}"><i class="gchev">▾</i><span>${esc(gl(g))}</span></button></h3><button class="btn soft" style="height:28px;font-size:12px;padding:0 10px" data-test="${gi}">测延迟</button>${canUlk?`<button class="btn ghost" style="height:28px;font-size:12px" data-ulk="${esc(g.now)}" title="检测当前节点的 AI 与流媒体解锁">解锁</button>`:''}<button class="btn ghost" style="height:28px;font-size:12px" data-eg="${gi}">编辑</button></div><div class="gtags"><span class="tag">${fo?'自动切换':'手动选择'}</span>${lockTag(g)}${g.filter||g.exclude?`<span class="mut" style="font-size:11.5px">${esc([g.filter?'含「'+g.filter+'」':'',g.exclude?'排「'+g.exclude+'」':''].filter(Boolean).join(' · '))} · ${flt?eff.length+'/'+g.eff.length:g.eff.length} 项</span>`:`<span class="mut" style="font-size:11.5px">${flt?eff.length+'/'+g.eff.length:g.eff.length} 节点</span>`}${mvBtns}</div>
${col?`<div class="gsum" data-gcol="${esc(g.name)}">${ptag(nowNd.type)}<span class="gsum-nm">${esc(g.now||'—')}</span>${lat(nowH)}</div>`:`${held?`<div class="callout" style="margin-bottom:10px">${dsvg('lock')}<div class="co-tx">已锁定至 ${tfmt(g.hold_until)}</div><button class="btn" style="height:26px;font-size:12px;padding:0 9px" data-auto="${gi}">恢复自动</button></div>`:''}${g.now=='direct'?'<div class="banner" style="margin-bottom:8px"><span>组内节点全部不可用，暂时直连；恢复后自动切回</span></div>':''}${!g.eff.length?`<div class="banner bad" style="margin-bottom:8px"><span>组里没有节点：${g.strict?'流量将被拒绝':'流量将直连'}</span></div>`:''}${g.note?`<div class="mut sm2" style="margin-bottom:6px">${esc(relab(g.note))}</div>`:''}
${listHTML}
<div class="row" style="margin-top:8px;gap:8px"><div class="mut" style="flex:1;font-size:11.5px;padding-left:2px">${flt?'已按筛选条件过滤 · 清除筛选后可拖动调序':byLat?'按延迟从低到高排序 · 切回优先级可拖动调序':trunc?'点击节点切换 · 展开全部后可拖动调整顺序':fo?'点击节点立即锁定 · 长按拖动调整优先级':'点击节点切换 · 长按拖动调整顺序'}</div>${g.members.length>1&&g.members.some(n=>dVal(n)<999999)?`<button class="btn ghost" style="height:26px;font-size:11.5px;padding:0 8px;flex:none" data-gsort="${gi}" title="按当前实测延迟保存为该组故障切换顺序">按延迟重排</button>`:''}</div>`}</div>`}).join('')}</div>
<button class="btn dash" data-a="addgroup">＋ 新建策略组</button>
<div class="card${S.allNd?'':' gcol'}"><div class="ghd" style="${S.allNd?'':'margin-bottom:0'}"><h3><button class="gcol-btn" data-allnd aria-expanded="${!!S.allNd}"><i class="gchev">▾</i><span>全部节点</span></button></h3><span class="mut sm2">${st.nodes.length} 节点</span><button class="btn soft" style="height:28px;font-size:12px;padding:0 10px" data-a="addnode">＋ 手动添加</button></div>${S.allNd?`${ndSecs(st)}<p class="mut" style="font-size:11.5px;margin-top:10px">测速消耗下载 ${Math.round(st.watchdog.down_bytes/1024)} KB 与上传 ${Math.round(st.watchdog.up_bytes/1024)} KB；解锁检测按需实时探测。</p>`:''}</div>`};
const maskURL=u=>{const m=/^(\w+:\/\/[^/]+)(\/[^/?#]*)?/.exec(u||'');return m?m[1]+(m[2]&&m[2].length>1?m[2]+'/•••':'/•••'):'•••'};
const AUTO={weekly:'每周一 08:00',daily:'每天 08:00',off:'手动'};
const subLiveOf=n=>{const m=S.lv&&S.lv.sub_live!==undefined?S.lv.sub_live:(S.st?.sub_live||{});return m[n]||{up:0,down:0}};
function subQuota(s){const dl=subLiveOf(s.name),du=dl.up||0,dd=dl.down||0,add=du+dd,up=(s.sub_up||0)+du,dn=(s.sub_down||0)+dd,used=up+dn,tot=s.sub_total>0?s.sub_total:(s.quota_gb>0?s.quota_gb*1073741824:0),hasQ=used>0||tot>0||s.sub_expire>0;
 if(!hasQ&&!s.sub_note)return `<div class="qbar-w"><div class="qbar-h"><span class="mut">暂无流量统计</span></div></div>`;
 const pctRaw=tot>0?Math.min(100,used/tot*100):0,pct=Math.round(pctRaw);
 const days=s.sub_expire>0?Math.ceil((s.sub_expire-Date.now()/1e3)/86400):null;
 const cls=pct>=92?'bad':pct>=80?'warn':'';
 const dtag=days===null?(tot>0?'':'<span class="tag t-dir">不限流量</span>'):days<=0?'<span class="tag t-blk">已到期</span>':days<=7?`<span class="tag t-warn">剩 ${days} 天</span>`:`<span class="tag">剩 ${days} 天</span>`;
 const ud=up>0&&dn>0?` · ↓${fmtB(dn)} ↑${fmtB(up)}`:'';
 const txt=tot>0?`<span class="mono">已用 ${fmtB(used)} / ${fmtB(tot)} · ${pct}%</span>`:used>0?`<span class="mono">已用 ${fmtB(used)}${ud}</span>`:`<span class="mut">${esc(s.sub_note||'不限流量')}</span>`;
 const bar=tot>0?`<div class="qbar"><i class="${cls}" style="width:${pctRaw.toFixed(2)}%"></i></div>`:used>0?`<div class="qbar"><i class="unl"></i></div>`:'';
 const live=add>0?`<div class="qbar-live"><i class="dot d-ok"></i><span class="mono">实时 +${fmtB(add)}</span><span class="mut">· 后台自动校准</span></div>`:'';
 return `<div class="qbar-w"><div class="qbar-h">${txt}${dtag}</div>${bar}${live}</div>`}
function upSubQuotas(){if(S.tab!='sb'||!S.st?.subs?.length)return;S.st.subs.forEach((s,i)=>{const el=document.querySelector(`[data-sq="${i}"]`);if(el)patch(el,subQuota(s))})}
V.sb=()=>{const st=S.st;if(st.subs.length&&!S.subQAt&&!S.subQBusy)setTimeout(()=>syncSubQuota(false),0);return `<h2>订阅 <span class="mut">${st.subs.length} 个来源</span></h2>${st.subs.length?`<div class="cards-2">${st.subs.map((s,i)=>`<div class="card"><h3>${esc(s.name)}<span class="tag t-px">${s.count||0} 节点</span><span class="sp"></span><button class="btn ghost" style="height:28px;font-size:12.5px" data-es="${i}">编辑</button><button class="btn ghost dan" style="height:28px;font-size:12.5px" data-ds="${i}">删除</button></h3>${s.last_error?`<div class="banner bad"><span>上次自动更新失败：${esc(s.last_error)}</span></div>`:''}<div class="dev-metrics" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)"><div><small>上次更新</small><span class="mono kv-pair">${esc(s.updated||'从未')}</span></div><div><small>自动计划</small><span class="kv-pair">${AUTO[s.auto]||s.auto}</span></div></div><div data-sq="${i}">${subQuota(s)}</div><div class="row" style="margin-top:12px"><div class="mono mut" style="flex:1;min-width:0;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(maskURL(s.url))}</div><button class="btn pri" data-upd="${i}">立即更新</button></div></div>`).join('')}</div>`:'<div class="card mut">还没有订阅，点下方按钮添加订阅地址即可自动导入节点。</div>'}
<button class="btn dash" data-es="-1">＋ 添加订阅</button>
<div class="card"><h3>导入设置</h3><div class="fld"><label>过滤信息条目（名称含这些的不导入，| 分隔）</label><input id="ix" value="${esc(st.import.exclude)}"></div><div class="set"><div>自动检测出口<div class="mut sm2">新节点导入后经该节点测一次出口 IP，一次只测一个</div></div><div class="sw ${st.import.egress_probe?'on':''}" id="iep"></div></div><div class="btns"><button class="btn pri" data-a="impset">保存</button><button class="btn" data-a="ixdef">恢复默认</button><button class="btn" data-a="egall">重测全部出口</button></div></div>
<p class="mut sm2" style="margin:10px 2px">支持 Clash YAML、Base64 / 明文分享链接、sing-box JSON（hy2 / WireGuard / VLESS / VMess / Trojan / SS / TUIC / AnyTLS / SOCKS5 / HTTP）。手动节点永久保留；更新前先预览差异。</p>`};
const DT={phone:['phone','手机'],computer:['laptop','电脑'],tablet:['tablet','平板'],tv:['tv','电视/盒子'],other:['plug','其他']};
function devIcon(d){if(d.type&&DT[d.type])return dsvg(DT[d.type][0]);const h=(d.hostname+' '+(d.name||'')).toLowerCase();return dsvg(/iphone|android|phone|redmi|xiaomi|huawei|oppo|vivo|手机/.test(h)?'phone':/ipad|pad|tab/.test(h)?'tablet':/mac|book|laptop|pc|desktop|win|电脑/.test(h)?'laptop':/tv|电视|box/.test(h)?'tv':'plug')}
function sig(d){if(!d.wifi)return'';const v=d.signal,n=v>=-55?4:v>=-65?3:v>=-75?2:1,c=n>=3?'var(--ok)':n==2?'var(--warn)':'var(--bad)';return `<span class="sig" title="${v} dBm">${[1,2,3,4].map(i=>`<i style="height:${i*2.4+2}px;background:${i<=n?c:'var(--line)'}"></i>`).join('')}</span>`}
const dday=u=>u?new Date(u*1e3).toLocaleDateString('zh-CN',{...tz,year:'numeric',month:'2-digit',day:'2-digit'}):'—';
const dname=d=>d.name||d.hostname||d.ip||'未知设备';
function dmode(d){if(d.guest&&S.st.guest.direct_only)return'访客 · 仅直连';return d.mode=='follow'?'跟随全局':d.mode=='direct'?'全局直连':d.mode=='intl'?'国内直连 · 走 '+lab(d.group||S.st.main_group):'全局代理'+(d.group?' · '+lab(d.group):'')}
function dago(t){if(!t)return'';const m=Math.floor((Date.now()/1000-t)/60);return m<1?'刚刚活动':m<60?`${m} 分钟前活动`:`${Math.floor(m/60)} 小时前活动`}
function dstC(d){return d.state=='sleep'?'sl-c':d.online?'':'off-c'}
function devBtns(d){const b=[];
 if(d.ip&&(d.online||d.state=='sleep'))b.push(`<button class="btn soft" data-dm="${esc(d.ip)}">指定模式</button>`);
 if(d.ip)b.push(`<button class="btn" data-vc="${esc(d.ip)}" data-vo="${d.online?1:0}">查看连接</button>`);
 return b.length?`<div class="dev-acts">${b.join('')}</div>`:''}
function devMore(d){if(!d)return;sheet(`<h3>${esc(dname(d))}</h3><div class="mono mut sm2" style="margin:-6px 0 10px">${esc(d.ip||'—')} · ${esc(d.mac||'—')}</div>
<div class="act-list">
 <button class="act-item" id="am_ren"><span class="ai">${dsvg('edit')}</span><span>改名 / 修改类型</span></button>
 <button class="act-item" id="am_gt"><span class="ai">${dsvg('user')}</span><span>${d.guest?'设为家人（解除访客限制）':'设为访客'}</span></button>
 ${d.wifi?`<button class="act-item" id="am_kick"><span class="ai">${dsvg('wifi')}</span><span>踢下线（Wi‑Fi 断开）</span></button>`:''}
 <button class="act-item dan" id="am_ban"><span class="ai">${dsvg('ban')}</span><span>拉黑设备</span></button>
</div><div class="btns"><button class="btn" id="am_x">取消</button></div>`,m=>{
 m.querySelector('#am_x').onclick=()=>m.remove();
 m.querySelector('#am_ren').onclick=()=>{m.remove();renDev(d)};
 m.querySelector('#am_gt').onclick=()=>{m.remove();act('/device/guest',{mac:d.mac,guest:!d.guest},dname(d)+(d.guest?' 已标记为家人':' 已标记为访客')).then(loadConns)};
 const kk=m.querySelector('#am_kick');if(kk)kk.onclick=()=>{m.remove();kickSheet(d)};
 m.querySelector('#am_ban').onclick=()=>{m.remove();confirmSheet('拉黑这台设备？','路由器会丢弃它的所有包（含 DHCP/DNS），可随时解除。',()=>act('/device/block',{mac:d.mac,block:true},'已拉黑').then(loadConns))}})}
function renDev(d){if(!d)return;sheet(`<h3>改名 / 类型</h3><div class="fld"><label>名称</label><input id="rn" value="${esc(d.name||d.hostname||'')}" maxlength="64"></div><div class="fld"><label>类型</label><select id="rt"><option value="">自动识别</option>${Object.entries(DT).map(([k,v])=>`<option value="${k}" ${d.type==k?'selected':''}>${v[1]}</option>`).join('')}</select></div><div class="btns"><button class="btn pri" id="ok">保存</button><button class="btn" id="cn">取消</button></div>`,m=>{m.querySelector('#cn').onclick=()=>m.remove();m.querySelector('#ok').onclick=()=>{act('/device/name',{mac:d.mac,name:m.querySelector('#rn').value,type:m.querySelector('#rt').value},'已保存').then(loadConns);m.remove()}})}
function viewConns(ip,online){S.tab=LS.tl_tab='lg';nav();if(online){S.lgv='dev';render();scrollTo(0,0);loadConns();setTimeout(()=>{if(S.cx?.devices.some(x=>x.ip==ip))openDrawer(ip)},60)}else{S.lgv='hist';S.hip=ip;S.hist=null;render();scrollTo(0,0);loadHist()}}
function viewBlocks(ip){S.lgv='blk';S.bip=ip||'';goTab('lg')}
V.dv=()=>{const cx=S.cx;if(!cx)return'<h2>设备</h2><div class="card mut">读取中…</div>';const ds=cx.devices.filter(d=>!d.black),bl=cx.devices.filter(d=>d.black);
 return `<h2>设备 <span class="mut">${ds.filter(d=>d.online).length} 在线${ds.some(d=>d.state=='sleep')?` · ${ds.filter(d=>d.state=='sleep').length} 休眠`:''} · 共 ${ds.length} 台</span></h2>
${ds.length?`<div class="cards-2">${ds.map(d=>`<div class="card ${dstC(d)}" data-k="${esc(d.mac||d.ip)}">
 <div class="dev">
  <div class="ico">${devIcon(d)}<i class="st-dot ${d.state=='sleep'?'sl':d.online?'':'off'}"></i></div>
  <div style="flex:1;min-width:0"><b style="display:block;font-size:15.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(dname(d))}</b><div class="mono mut" style="font-size:11.5px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(d.ip||'—')} · ${esc(d.mac||'—')}</div></div>
  ${d.mac?`<button class="btn ghost ib" data-dmore="${esc(d.mac)}" aria-label="更多操作" title="更多操作">⋯</button>`:''}
 </div>
 <div class="dev-pills">
  <span class="tag ${d.guest&&S.st.guest.direct_only?'t-dir':d.mode=='follow'?'':'t-px'}">${esc(dmode(d))}</span>
  <span class="tag">${d.wifi?`${sig(d)}${esc(d.band)} · ${d.signal} dBm`:esc(d.conn||(d.online?'有线连接':'离线'))}</span>
  ${d.dns_blocked>0&&d.ip?`<button class="tag t-blk dl" data-vblk="${esc(d.ip)}" title="查看该设备的广告拦截记录">拦截 ${d.dns_blocked}</button>`:''}
  ${d.state=='sleep'?`<span class="tag t-warn">休眠 · ${dago(d.last_active)}</span>`:''}
 </div>
 <div class="dev-metrics">
  <div><small>今日流量</small><span class="mono kv-pair">↓ ${fmtB(d.today_down)}<span class="up">↑ ${fmtB(d.today_up)}</span></span></div>
  <div><small>实时速率</small>${d.online?`<span class="mono kv-pair">↓ ${fmtR(d.nft_down_rate||d.down_rate)}<span class="up">↑ ${fmtR(d.nft_up_rate||d.up_rate)}</span></span>`:'<span class="kv-pair mut">离线</span>'}</div>
  <div><small>直连 / 代理</small><span class="mono kv-pair">${d.direct} / ${d.proxy}<span class="up">${dday(d.first_seen).slice(5)} 加入</span></span></div>
 </div>
 ${d.state=='sleep'?'<p class="mut dnote">设备休眠中，唤醒连上 Wi‑Fi 后可踢下线；30 分钟无活动记为离线。</p>':''}${devBtns(d)}</div>`).join('')}</div>`:'<div class="card mut">没有发现设备</div>'}
${bl.length?`<div class="sec-hd"><span>已拉黑</span><span class="cnt">${bl.length}</span></div><div class="cards-2">`+bl.map(d=>`<div class="card off-c" data-k="b${esc(d.mac)}"><div class="dev"><div class="ico blk">${dsvg('ban')}</div><div style="flex:1;min-width:0"><b>${esc(dname(d))}</b><div class="mono mut sm2">${esc(d.ip||'')} ${esc(d.mac)}</div></div><button class="btn" data-unban="${esc(d.mac)}">解除拉黑</button></div></div>`).join('')+'</div>':''}
<p class="mut sm2" style="margin:4px 2px">指定设备模式时自动绑定 MAC，DHCP 换 IP 会自动跟随，无需手动设静态租约。点右上角 ⋯ 可改名、设访客、踢下线或拉黑。</p>`};
const APPS=[['抖音','douyin.com amemv.com snssdk.com douyinvod.com douyinpic.com bytedance.com ixigua.com pstatp.com byteimg.com zjcdn.com bytecdn.cn douyincdn.com'],['微信/QQ','weixin.qq.com wechat.com qq.com qpic.cn gtimg.com qlogo.cn'],['淘宝/阿里','taobao.com alicdn.com tmall.com alipay.com aliyun.com'],['哔哩哔哩','bilibili.com bilivideo.com hdslb.com biliapi.net'],['X','x.com twimg.com twitter.com t.co'],['Grok','x.ai grok.com'],['Instagram','instagram.com cdninstagram.com'],['Meta','facebook.com fbcdn.net fbsbx.com meta.ai meta.com messenger.com facebook.net muse.ai'],['WhatsApp','whatsapp.com whatsapp.net'],['YouTube','youtube.com googlevideo.com ytimg.com youtu.be'],['Google','google.com gstatic.com googleapis.com gvt1.com gvt2.com googleusercontent.com'],['Telegram','telegram.org t.me'],['GitHub','github.com githubusercontent.com github.io'],['Apple','apple.com icloud.com mzstatic.com aaplimg.com apple-dns.net cdn-apple.com'],['ChatGPT','openai.com chatgpt.com oaistatic.com oaiusercontent.com'],['Netflix','netflix.com nflxvideo.net nflximg.net'],['小红书','xiaohongshu.com xhscdn.com'],['百度','baidu.com bdstatic.com'],['知乎','zhihu.com zhimg.com'],['Cloudflare','cloudflare.com']].map(([n,s])=>[n,s.split(' ')]);
const appOf=h=>{for(const[n,l]of APPS)if(l.some(s=>h==s||h.endsWith('.'+s)))return n;return /^[\d.]+$/.test(h)?'IP 直连':h.split('.').slice(-2).join('.')};
function connRows(list){return list.slice(0,80).map(c=>`<div class="lr" data-k="${esc(c.id)}"><div class="row"><b style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(appOf(c.host))}</b>${c.kern?KTAG:outTag(c.out=='direct'?'direct':c.rule.includes('reject')?'block':c.group)}${c.kern?'':`<button class="btn ghost dan ib" title="断开此连接" aria-label="断开连接" data-ck="${esc(c.id)}">✕</button>`}<button class="btn ghost ib" aria-label="加规则" data-qr="${esc(c.host)}">⋯</button></div><div class="mono" style="margin:3px 0;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.host)}:${esc(c.port)}</div><div class="mut" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${new Date(c.start).toLocaleTimeString('zh-CN',tz)} · ${esc(devName(c.src))} · ${c.out!='direct'&&c.group!=c.out?'→ '+esc(c.out)+' · ':''}${esc(c.net)} · ↓${fmtB(c.down)} ↑${fmtB(c.up)}${c.kern?'':' · '+esc(c.rule)}</div></div>`).join('')||'<p class="mut" style="padding:16px 0;text-align:center">没有匹配的连接</p>'}
function histBody(){const h=S.hist;if(!h)return'<div class="card mut">读取中…</div>';const kind=r=>r.r.includes('reject')?'block':r.o=='direct'?'direct':r.g;
 return `<div class="mut sm2" style="margin:0 2px 8px">共 ${h.total} 条${h.total>h.list.length?'，显示最新 '+h.list.length+' 条':''} · 最早 ${h.oldest?tfmt(h.oldest):'—'} · 占用 ${fmtB(h.bytes)} / ${fmtB(h.cap_bytes)}</div><div class="card">${h.list.map(r=>`<div class="lr" data-k="${r.t}|${esc(r.s)}|${esc(r.h)}|${esc(r.p)}${r.k?'|k':''}"><div class="row"><b style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(appOf(r.h))}</b>${r.k?KTAG:outTag(kind(r))}<button class="btn ghost ib" aria-label="加规则" data-qr="${esc(r.h)}">⋯</button></div><div class="mono" style="margin:3px 0;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.h)}:${esc(r.p)}</div><div class="mut" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${tfmt(r.t)} · ${esc(devName(r.s))} · ${r.o!='direct'&&r.g!=r.o?'→ '+esc(r.o)+' · ':''}${esc(r.n)} · ${r.k?`↓${fmtB(r.d||0)} ↑${fmtB(r.u||0)}${r.e?' · 已结束':''}`:esc(r.r)}</div></div>`).join('')||'<p class="mut" style="padding:16px 0;text-align:center">没有记录</p>'}</div>`}
async function loadHist(){try{const q=new URLSearchParams({hours:24,ip:S.hip||'',q:S.hq||''});S.hist=await A('/history?'+q);upLog(true)}catch(e){toast('✗ '+e.message,1)}}
async function loadBlocks(){try{S.blks=await A('/dns/blocks');if(S.tab=='lg'&&S.lgv=='blk')render()}catch(e){toast('✗ '+e.message,1)}}
function blkBody(){const b=S.blks;if(!b){setTimeout(loadBlocks,0);return'<div class="card mut">读取中…</div>'}
 const q=(S.bq||'').trim().toLowerCase(),bip=S.bip||'';
 const byDev=(b.items||[]).filter(x=>!bip||x.s==bip);
 const list=byDev.filter(x=>!q||x.d.includes(q)||appOf(x.d).toLowerCase().includes(q)||(x.s&&devName(x.s).toLowerCase().includes(q)));
 const sumTot=bip?(b.by_ip?.[bip]||byDev.reduce((a,x)=>a+(x.n||0),0)):(b.total||0);
 const sumUniq=bip?new Set(byDev.map(x=>x.d)).size:(b.unique||0);
 return `<div class="blk-sum"><div class="card"><span>${bip?esc(devName(bip))+' 今日拦截':'今日 DNS 拦截'}</span><b class="mono" style="color:var(--bad)">${sumTot}</b><small class="mut">次请求已挡下</small></div><div class="card"><span>涉及广告域名</span><b class="mono">${sumUniq}</b><small class="mut">按域名与设备去重</small></div></div>
<div class="card">${list.length?list.map(x=>`<div class="lr" data-k="b|${esc(x.d)}|${esc(x.s||'')}"><div class="row"><div style="flex:1;min-width:0"><div class="mono" style="font-size:13px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(x.d)}</div><div class="mut" style="font-size:11.5px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${tfmt(x.t)}${x.s?` · ${esc(devName(x.s))}`:''} · ${esc(appOf(x.d))}</div></div><span class="tag t-blk">DNS 拦截${x.n>1?' ×'+x.n:''}</span><button class="btn ghost ib" title="误杀放行 / 加规则" aria-label="加规则" data-qr="${esc(x.d)}">⋯</button></div></div>`).join(''):`<div style="padding:20px 6px;text-align:center"><p class="mut">${b.total?(bip?'该设备今日暂无匹配拦截记录':'没有匹配的拦截域名'):'今日暂无 DNS 广告拦截记录'}</p>${!b.total?'<p class="mut sm2" style="margin-top:6px">在「设置 → 分流规则 → 添加规则集」启用去广告规则后，DNS 层挡下的广告域名会自动记录在这里。</p>':''}</div>`}</div>`}
function devName(ip){const d=S.cx?.devices.find(x=>x.ip==ip);return d?dname(d):ip}
function filt(list){const q=S.q.toLowerCase();return q?list.filter(c=>(c.host+' '+appOf(c.host)+' '+c.out+' '+c.group+' '+devName(c.src)).toLowerCase().includes(q)):list}
function appView(list){const m={};list.forEach(c=>{const a=appOf(c.host),o=c.out=='direct'?'直连':c.group||c.out;(m[a]=m[a]||{t:0,o:{}});m[a].t++;m[a].o[o]=(m[a].o[o]||0)+1});const cols=['var(--ok)','var(--acc)','var(--purple)','#60a5fa','var(--warn)'];
 return Object.entries(m).sort((a,b)=>b[1].t-a[1].t).map(([a,v])=>{const es=Object.entries(v.o);return `<div class="mem nb"><div class="row"><b style="flex:1">${esc(a)}</b><span class="mut sm2">${v.t} 连接</span></div><div class="bar">${es.map(([o,c],i)=>`<i style="width:${c/v.t*100}%;background:${o=='直连'?cols[0]:cols[1+i%4]}"></i>`).join('')}</div><div class="mut" style="font-size:11.5px;margin-top:4px">${es.map(([o,c])=>`${esc(o)} ${Math.round(c/v.t*100)}%`).join(' · ')}</div></div>`}).join('')||'<p class="mut">暂无连接</p>'}
function lgBody(){if(S.lgv=='blk')return blkBody();const cx=S.cx;if(!cx)return'<div class="card mut">读取中…</div>';if(S.lgv=='ev')return`<div class="card">${evList(60)}</div>`;if(S.lgv=='hist')return histBody();
 if(S.lgv=='all'){const l=filt(cx.conns);return`<div class="card" id="logbox">${S.appView?appView(l):connRows(l)}</div>`}return devList()}
V.lg=()=>{const bc=S.blks?.total||S.st?.dns_blocked||0;
 const blkDevs=(()=>{const by=S.blks?.by_ip||{},seen=new Set(),out=[];
  (S.cx?.devices||[]).filter(d=>d.ip).forEach(d=>{seen.add(d.ip);out.push([d.ip,dname(d),by[d.ip]||d.dns_blocked||0])});
  Object.keys(by).forEach(ip=>{if(!seen.has(ip))out.push([ip,devName(ip),by[ip]])});
  return out.sort((a,b)=>b[2]-a[2])})();
 const sub=S.lgv=='all'?`<div class="flt"><button class="chip ${S.appView?'on':''}" data-av>应用视图</button><input id="fq" placeholder="搜索域名/应用/节点" value="${esc(S.q)}"><button class="chip" data-a="pause">${S.paused?'▶ 继续':'⏸ 暂停'}</button></div>`
  :S.lgv=='hist'?`<div class="flt"><select id="hd"><option value="">全部设备</option>${(S.cx?.devices||[]).filter(d=>d.ip).map(d=>`<option value="${esc(d.ip)}" ${S.hip==d.ip?'selected':''}>${esc(dname(d))}</option>`).join('')}</select><input id="hq" placeholder="搜索域名/节点" value="${esc(S.hq||'')}"><button class="chip" data-a="hload">刷新</button></div>`
  :S.lgv=='blk'?`<div class="flt"><select id="bd"><option value="">全部设备</option>${blkDevs.map(([ip,nm,n])=>`<option value="${esc(ip)}" ${S.bip==ip?'selected':''}>${esc(nm)}${n?` (${n})`:''}</option>`).join('')}</select><input id="bq" placeholder="搜索域名" value="${esc(S.bq||'')}"><button class="chip" data-a="bload">刷新</button>${bc?`<button class="chip" data-a="bclr">清空</button>`:''}</div>`:'';
 return `<div class="nd-hd"><h2>日志</h2><div class="row" style="gap:6px"><button class="btn soft" style="height:30px;font-size:12.5px;padding:0 11px" data-a="health">网络体检</button><button class="btn soft" style="height:30px;font-size:12.5px;padding:0 11px" data-a="diag">诊断域名</button></div></div>
<div class="tabs-bar lg-tabs">${[['dev','设备'],['all','连接'],['hist','24h'],['blk','拦截'],['ev','事件']].map(([k,n])=>`<button data-lgv="${k}" class="${S.lgv==k?'on':''}">${n}${k=='blk'&&bc>0?`<span class="tcnt">${bc>999?'999+':bc}</span>`:''}</button>`).join('')}</div>
${sub}<div id="lgb">${lgBody()}</div>
<p class="mut" style="font-size:11.5px;margin:4px 2px">${S.lgv=='blk'?'仅占约 16 KB 固定环形内存，按日自动清零；遇到误杀点右侧 ⋯ 可一键加直连放行。':S.lgv=='hist'?'24 小时历史：每 3 秒记录一次新连接，存于内存 /tmp（最多约 2 MB，重启清空）。':`当前活动连接共 ${S.cx?.total??'…'} 条（最多显示 300；标「内核直连」的每 5 秒采样）。点 ⋯ 一键加规则，点 ✕ 断开旧连接。`}</p>`};
function devList(){const ds=S.cx.devices.filter(d=>d.online&&d.conns);return ds.length?`<div class="cards-2">${ds.map(d=>{const t=d.direct+d.proxy+d.blocked||1,dp=Math.round(d.direct/t*100),bp=Math.round(d.blocked/t*100);return `<div class="card dl" data-k="${esc(d.ip)}" data-dl="${esc(d.ip)}"><div class="dev"><div class="ico">${devIcon(d)}</div><div style="flex:1;min-width:0"><div class="row"><b style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(dname(d))}</b><span class="mut">›</span></div><div class="mut sm2">${d.conns} 个连接 · ↓ ${fmtR(d.down_rate)} · ↑ ${fmtR(d.up_rate)}</div><div class="bar"><i style="width:${dp}%;background:var(--ok)"></i><i style="width:${100-dp-bp}%;background:var(--acc)"></i><i style="width:${bp}%;background:var(--bad)"></i></div><div class="mut" style="font-size:11.5px;margin-top:5px"><span style="color:var(--ok)">直连 ${dp}%</span> · <span style="color:var(--acc)">代理 ${100-dp-bp}%</span>${bp?` · <span style="color:var(--bad)">拦截 ${bp}%</span>`:''}</div></div></div></div>`}).join('')}</div>`:'<div class="card mut">当前没有活动连接</div>'}
function drawerList(){const ip=S.drawer;if(!ip||!S.cx)return'';const q=(S.dq||'').toLowerCase(),fo=S.dout||'全部',m={};
 S.cx.conns.filter(c=>c.src==ip).forEach(c=>{const k=c.host+(c.kern?'#k':'');if(!m[k])m[k]={...c,n:0,app:appOf(c.host),kb:0};m[k].n++;if(c.kern)m[k].kb+=c.down+c.up});
 const kind=x=>x.rule.includes('reject')?'拦截':x.out=='direct'?'直连':'代理';
 let a=Object.values(m).filter(x=>(!q||(x.host+x.app).toLowerCase().includes(q))&&(fo=='全部'||kind(x)==fo));const dir=a.filter(x=>kind(x)=='直连').length;
 return `<div class="mut sm2" style="margin:2px 2px 6px">${a.length} 个域名 · 直连 ${dir} · 代理 ${a.length-dir}</div>`+(a.map(x=>`<div class="lr" data-k="${esc(x.host)}"><div class="row"><div style="flex:1;min-width:0"><div class="mono" style="font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(x.host)}</div><div class="mut" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(x.app)} · ${x.n} 连接${kind(x)=='代理'&&x.group!=x.out?' · → '+esc(x.out):''}${x.kern?' · '+fmtB(x.kb):' · '+esc(x.rule)}</div></div>${x.kern?KTAG:outTag(kind(x)=='直连'?'direct':kind(x)=='拦截'?'block':x.group)}<button class="btn ghost ib" aria-label="加规则" data-qr="${esc(x.host)}">⋯</button></div></div>`).join('')||'<p class="mut" style="padding:20px 0;text-align:center">没有匹配的连接</p>')}
function openDrawer(ip){const d=S.cx.devices.find(x=>x.ip==ip);S.drawer=ip;S.dq='';S.dout='全部';const m=sheet(`<div class="grab"></div><div class="row" style="margin-bottom:10px"><div class="ico">${devIcon(d)}</div><div style="flex:1;min-width:0"><b>${esc(dname(d))}</b><div class="mono mut sm2">${esc(ip)} · ${esc(dmode(d))}</div></div><div class="spd" id="dspd"></div><button class="btn dan" style="height:30px;font-size:12px;padding:0 10px" id="d_cls">断开连接</button></div>
<input id="dq" placeholder="搜索域名或应用，如 x.com / 抖音" style="margin-bottom:8px"><div class="flt">${['全部','直连','代理','拦截'].map(o=>`<button class="chip ${o=='全部'?'on':''}" data-do="${o}">${o}</button>`).join('')}</div><div id="dlist">${drawerList()}</div>`,m=>{m.querySelector('.sheet').classList.add('tall');
 m.querySelector('#d_cls').onclick=async e=>{const r=await act('/conn/close',{ip},null,e.target);if(r){toast(`已断开 ${r.closed} 条连接`);loadConns()}};
 m.querySelector('#dq').oninput=e=>{S.dq=e.target.value;upDrawer()};
 m.querySelectorAll('[data-do]').forEach(b=>b.onclick=()=>{S.dout=b.dataset.do;m.querySelectorAll('[data-do]').forEach(x=>x.classList.toggle('on',x==b));upDrawer()});bind2()});
 m.onclick=e=>{if(e.target===m){S.drawer=null;m.remove()}};upDrawer()}
function upDrawer(){const e=$('#dlist');if(e){patch(e,drawerList());bind2()}const sp=$('#dspd'),d=S.cx?.devices.find(x=>x.ip==S.drawer);if(sp&&d)sp.innerHTML=`↓ ${fmtR(d.down_rate)}<br>↑ ${fmtR(d.up_rate)}`}
V.st=()=>{const rc=(S.rules||S.st.rules||[]).length,sub=STABS.some(([k])=>k==S.sub)?S.sub:'rule';
 const body=sub=='net'?netView():sub=='wd'?wdView():sub=='gn'?gnView():sub=='sys'?sysView():sub=='about'?aboutView():ruleView();
 return `<h2>设置</h2><div class="tabs-bar">${STABS.map(([k,n])=>`<button data-sub="${k}" class="${sub==k?'on':''}">${n}${k=='rule'?`<span class="tcnt">${rc}</span>`:''}</button>`).join('')}</div>${rawBanner()}${body}`};
function rv(x){const ks=Object.keys(MT).filter(k=>x[k]?.length);return {tags:ks.map(k=>`<span class="tag">${MT[k]}</span>`).join(' '),vals:ks.flatMap(k=>x[k].map(v=>[k,String(v)]))}}
function ruleView(){const rules=S.rules||S.st.rules,dirty=!!S.rules;S.rx=S.rx||{};return `<div class="card"><h3>自定义规则 <span class="mut" style="font-size:12px;font-weight:400">从上到下优先</span><span class="sp"></span><button class="btn soft" data-a="diag">路由诊断</button><button class="btn pri" data-a="addrule">＋ 添加</button></h3>
${dirty?`<div class="banner"><span>规则已修改，保存后内核热重载</span><button class="btn pri" data-a="saverules">保存并应用</button><button class="btn" data-a="undorules">撤销</button></div>`:''}
<div class="dlist" data-rules="1">${rules.map((x,i)=>{const v=rv(x),open=S.rx[i],sh=open?v.vals:v.vals.slice(0,8),lk=!!x.pin;return `<div class="rule rc ${lk?'lock':'drow'} ${x.disabled?'off-c':''}" data-n="${i}" data-k="r${i}">${lk?`<div class="lk" title="固定规则，全局模式下也优先">${dsvg('lock')}</div>`:'<div class="hdl" title="长按拖动调整优先级">⋮⋮</div>'}<div class="body"><div class="row" style="gap:6px;flex-wrap:wrap"><b style="font-size:14.5px">${esc(relab(x.name||'未命名规则'))}</b><span style="white-space:nowrap">→ ${outTag(x.outbound)}</span>${x.pin?'<span class="tag t-warn">固定优先</span>':''}</div><div class="mut" style="font-size:11.5px;margin-top:4px">${v.vals.length} 项匹配${(()=>{const ap=[...new Set(v.vals.map(([k,t])=>k=='domain_keyword'?null:appOf(t)).filter(Boolean))];return ap.length>1?' · '+esc(ap.slice(0,6).join('、'))+(ap.length>6?' 等':''):''})()}</div><div class="vals">${sh.map(([k,t])=>`<span class="vchip${k=='domain_keyword'?' kw':k=='ip_cidr'?' ip':''}">${esc(t)}</span>`).join('')}${v.vals.length>8?`<button class="vchip more" data-rx="${i}">${open?'收起':'展开全部 '+v.vals.length+' 项'}</button>`:''}</div></div><div class="trail col"><div class="sw sm ${x.disabled?'':'on'}" data-ron="${i}"></div><div class="rule-acts"><button class="btn ghost ib" aria-label="编辑规则" title="编辑" data-redit="${i}">${dsvg('edit')}</button><button class="btn ghost dan ib" aria-label="删除规则" title="删除" data-rdel="${i}">${dsvg('trash')}</button></div></div></div>`}).join('')||'<p class="mut sm2">还没有自定义规则，点右上角「添加」</p>'}</div><p class="mut" style="font-size:11.5px;margin-top:8px">长按拖动调整优先级，点「编辑」可修改规则条件与去向。</p></div>
${rsCard()}
<div class="card"><h3>内置规则 <span class="tag">固定顺序</span></h3>${[['私有地址 / 局域网 / 远程运维链路','direct'],['访客设备仅直连','direct'],['.cn 域名与 geosite:cn','direct'],['geoip:cn 国内 IP','direct'],['未匹配流量：国内 IP 直连，其余走主线路',S.st.main_group]].map(x=>`<div class="rule sys"><div>${x[0]}</div>${outTag(x[1])}</div>`).join('')}</div>`}
function optCard(){const o=S.st.optimize;if(!o)return'';const q=o.sqm,lp=o.lan_proxy||{enabled:false,port:7892,username:'',has_password:false,lan_ip:'192.168.1.1'},excl=(o.cn_bypass_exclude||[]).join('\n'),nf=(k,l)=>`<div class="fld" style="margin:0"><label>${l}</label><input type="number" inputmode="numeric" min="1" max="10000" id="q_${k}" value="${q[k]}"></div>`;
 return `<div class="card"><h3>转发与性能优化</h3>
<div class="set"><div>国内 IP 内核直连<div class="mut sm2">共 ${o.cn4_count} 个国内网段由内核直接转发，全局代理时自动停用</div></div><div class="sw sm ${o.kernel_cn_bypass?'on':''}" id="o_by"></div></div>
<div class="fld" style="margin:4px 0 10px"><label>核内直连排除段 · 每行一个 IPv4 / CIDR（防海外 IP 误判直连）</label><textarea id="o_ex" rows="2" class="mono rs-urls" spellcheck="false" autocapitalize="off" placeholder="例如 43.168.0.0/14">${esc(excl)}</textarea><div class="ex-chips"><button type="button" class="chip" data-exadd="43.168.0.0/14">＋ 腾讯云海外 (43.168.0.0/14)</button></div></div>
<div class="set"><div>局域网代理端口<div class="mut sm2">${lp.enabled?`仅监听 LAN（${esc(lp.lan_ip)}:${lp.port||7892}），提供 HTTP / SOCKS5`:'面向局域网提供 HTTP / SOCKS5 混合代理，仅绑定 LAN IP'}</div></div><div class="sw sm ${lp.enabled?'on':''}" id="o_lp"></div></div>
<div id="o_lpb" style="${lp.enabled?'':'display:none'};padding:4px 0 10px">
<div class="row" style="gap:8px;align-items:flex-end;margin-bottom:8px"><div class="fld" style="width:96px;flex:none;margin:0"><label>端口</label><input type="number" inputmode="numeric" min="1024" max="65535" id="o_lpp" value="${lp.port||7892}"></div><div class="lp-addr" style="flex:1;min-width:0;margin:0;min-height:42px"><span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(lp.lan_ip)}:${lp.port||7892}</span><button type="button" class="btn sm" data-cp="http://${esc(lp.lan_ip)}:${lp.port||7892}">复制</button></div></div>
<div class="row" style="gap:8px"><div class="fld" style="flex:1;margin:0"><label>用户名 · 可选</label><input id="o_lpu" autocapitalize="off" spellcheck="false" value="${esc(lp.username||'')}" placeholder="留空无认证"></div><div class="fld" style="flex:1;margin:0"><label>密码 · 可选</label><input type="password" id="o_lpw" autocapitalize="off" spellcheck="false" placeholder="${lp.has_password?'已设密码，留空不变':'留空无认证'}"></div></div></div>
<div class="set"><div>屏蔽 QUIC<div class="mut sm2">拦截海外代理流量的 UDP 443，强制回落 TCP 缓解限速与断流</div></div><div class="sw sm ${o.block_quic?'on':''}" id="o_bq"></div></div>
<div class="set"><div>记录内核直连<div class="mut sm2">${o.kern?`活动 ${o.kern.active} · 近期 ${o.kern.ended}${o.kern.skipped?' · 已暂停':''}`:'在日志与设备页显示直连连接'}</div></div><div class="sw sm ${o.kernel_conn_log?'on':''}" id="o_kl"></div></div>
<div class="set"><div>内核内存上限<div class="mut sm2">Go 堆软上限 ${MLMIN}–${MLMAX} MB，填 0 关闭，保存立即生效</div></div><div class="trail"><input type="number" inputmode="numeric" min="0" max="${MLMAX}" id="o_ml" value="${o.core_mem_limit_mb??40}" style="width:70px;text-align:right"><span class="mut sm2">MB</span></div></div>
<div class="set"><div>直连连接超时<div class="mut sm2">宽带偶发丢包时可适当调大</div></div><div class="trail"><input type="number" inputmode="numeric" min="1" max="120" id="o_to" value="${o.direct_connect_timeout_s}" style="width:70px;text-align:right"><span class="mut sm2">秒</span></div></div>
<div class="set"><div>智能限速<div class="mut sm2">启用 cake-autorate 满载控延迟${o.sqm_available?'':' · 未安装'}</div></div><div class="sw sm ${q.enabled?'on':''}" id="o_sq"></div></div>
<div id="o_rates" style="${q.enabled?'':'display:none'}"><p class="mut" style="font-size:11.5px;margin:4px 0 8px">单位 Mbit/s，最低保底、常用为日常速度、最高不超过实测。</p>
<div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-bottom:8px">${nf('dl_min','下行 最低')}${nf('dl_base','下行 常用')}${nf('dl_max','下行 最高')}${nf('ul_min','上行 最低')}${nf('ul_base','上行 常用')}${nf('ul_max','上行 最高')}</div>
<p class="mut" id="o_ms" style="font-size:11.5px"></p></div>
<div class="btns"><button class="btn pri" id="o_save">保存优化设置</button><button class="btn" id="o_meas">自动测速建议</button></div></div>`}
function dnsCard(){const b=S.st.basic,ro=v=>`<span class="rov">${esc(v)}</span>`,ll=b.log_level||'warn';
 const hostsTxt=Object.entries(b.dns_hosts||{}).sort((a,c)=>a[0].localeCompare(c[0])).map(([k,v])=>`${k} ${v}`).join('\n');
 return `<div class="card"><h3>DNS 与内核日志</h3>
<div class="fld"><label>国内上游 DNS · 每行一个</label><textarea id="d_cn" rows="2" class="mono" spellcheck="false" autocapitalize="off">${esc((b.dns_cn||[]).join('\n'))}</textarea></div>
<div class="fld"><label>国外上游 DNS · 支持 DoH / IP</label><textarea id="d_fg" rows="2" class="mono" spellcheck="false" autocapitalize="off">${esc((b.dns_foreign||[]).join('\n'))}</textarea></div>
<div class="set"><div>DNS 乐观缓存<div class="mut sm2">TTL 过期先 0ms 返回旧缓存并后台刷新，网页秒开</div></div><div class="sw sm ${b.dns_optimistic!==false?'on':''}" id="d_opt"></div></div>
<div class="set"><div>DNS 缓存上限<div class="mut sm2">控制缓存条目防内存漂移（128–32768，-1 不限）</div></div><div class="trail"><input type="number" inputmode="numeric" min="-1" max="32768" id="d_cap" value="${b.dns_cache_capacity??2048}" style="width:78px;text-align:right"><span class="mut sm2">条目</span></div></div>
<div class="fld" style="margin-top:8px"><label>自定义 Hosts · 每行「域名 IP」，如 nas.home 192.168.1.50</label><textarea id="d_hosts" rows="3" class="mono rs-urls" spellcheck="false" autocapitalize="off" placeholder="nas.home 192.168.1.50">${esc(hostsTxt)}</textarea></div>
<div class="set"><div>内核日志级别</div><div class="seg" id="d_ll">${[['error','仅错误'],['warn','警告'],['info','详细']].map(([k,n])=>`<button data-ll="${k}" class="${ll==k?'on':''}">${n}</button>`).join('')}</div></div>
<div class="btns"><button class="btn pri" id="d_save">保存并重载</button></div>
<div class="set" style="margin-top:10px">局域网与 TPROXY${ro(b.lan_iface+' · :'+b.tproxy_port)}</div>
<div class="set">本地测试代理${ro(b.mixed||'关闭')}</div></div>`}
function netView(){return `<div class="cols"><div>${optCard()}</div><div>${dnsCard()}</div></div>`}
function wdBaseCard(){const w=S.st.watchdog;
 const num=(id,v,min,max,u)=>`<div class="trail"><input type="number" inputmode="numeric" min="${min}" max="${max}" id="${id}" value="${v}" style="width:72px;text-align:right"><span class="mut sm2">${u}</span></div>`;
 return `<div class="card"><h3>看门狗基础参数</h3>
<div class="set"><div>常规延迟探测间隔<div class="mut sm2">正常状态下的巡检周期，15–600 秒</div></div>${num('w_int',w.interval_s||60,15,600,'秒')}</div>
<div class="set"><div>吞吐测速间隔<div class="mut sm2">周期性小包下载与上传校验，2–120 分钟</div></div>${num('w_hvy',Math.round((w.heavy_interval_s||900)/60),2,120,'分钟')}</div>
<div class="set"><div>常规连续失败阈值<div class="mut sm2">关闭快速切换时连续失败几次触发切换</div></div>${num('w_fail',w.fail||3,1,10,'次')}</div>
<div class="set"><div>高优先级切回阈值<div class="mut sm2">更靠前节点连续正常几次后自动切回</div></div>${num('w_rec',w.recover||3,1,10,'次')}</div>
<div class="set"><div>手动锁定时长<div class="mut sm2">手动点选节点后暂停自动切换的时间</div></div>${num('w_hold',w.hold_minutes||60,5,1440,'分钟')}</div>
<div class="fld" style="margin-top:8px"><label>延迟探测 URL</label><input id="w_url" inputmode="url" autocapitalize="off" spellcheck="false" value="${esc(w.url||'https://www.gstatic.com/generate_204')}"></div>
<div class="btns"><button class="btn pri" id="w_save">保存全部切换参数</button></div><p class="mut" style="font-size:11.5px;margin-top:6px">保存后即时生效，无需重启内核。</p></div>`}
function wdView(){return `<div class="cols"><div>${autoCard()}</div><div>${wdBaseCard()}</div></div>`}
function notifyCard(){const n=S.st.notify||{};return `<div class="card"><h3>告警推送 <span class="tag">Webhook</span></h3>
<div class="set"><div>启用异常通知<div class="mut sm2">自动适配 Bark / 飞书 / 企微 / 钉钉 / Telegram / ntfy</div></div><div class="sw sm ${n.enabled?'on':''}" id="nf_on"></div></div>
<div class="fld" style="margin-top:8px"><label>推送 Webhook 地址</label><input id="nf_url" inputmode="url" autocapitalize="off" spellcheck="false" value="${esc(n.url||'')}" placeholder="https://api.day.app/你的Key 或 飞书/企微/Telegram 链接"></div>
<div class="set"><div>内核异常或进入自保直连</div><div class="sw sm ${n.on_error!==false?'on':''}" data-nf="err"></div></div>
<div class="set"><div>订阅自动更新失败</div><div class="sw sm ${n.on_sub_fail!==false?'on':''}" data-nf="sub"></div></div>
<div class="set"><div>发现新版本通知</div><div class="sw sm ${n.on_update!==false?'on':''}" data-nf="upd"></div></div>
<div class="set"><div>新设备首次连入网络</div><div class="sw sm ${n.on_new_dev?'on':''}" data-nf="dev"></div></div>
<div class="btns"><button class="btn pri" id="nf_save">保存推送</button><button class="btn" id="nf_test">发送测试</button></div></div>`}
function gnView(){return `<div class="cols"><div>${guestCard()}</div><div>${notifyCard()}</div></div>`}
function sysView(){const st=S.st;return `<div class="cols"><div>${updCard()}</div><div><div class="card"><h3>外观与配置备份</h3><div class="set">面板登录<span class="mut sm2" style="text-align:right">与 LuCI 共用 root 密码<br><a href="//${location.hostname}/cgi-bin/luci/admin/system/admin" target="_top" style="color:var(--acc)">在 LuCI 修改密码</a></span></div><div class="set">外观<div class="seg"><button data-th="auto" class="${S.theme=='auto'?'on':''}">自动</button><button data-th="light" class="${S.theme=='light'?'on':''}">暖纸</button><button data-th="dark" class="${S.theme=='dark'?'on':''}">深墨</button></div></div><div class="set">强调色<div class="seg"><button data-ac="blue" class="${S.accent!='teal'?'on':''}">靛蓝</button><button data-ac="teal" class="${S.accent=='teal'?'on':''}">青碧</button></div></div><div class="set">语言<div class="seg"><button data-ln="zh" class="${S.lang!='en'?'on':''}">中文</button><button data-ln="en" class="${S.lang=='en'?'on':''}">English</button></div></div><div class="set">配置备份<div class="trail"><a class="btn" href="/api/export" download>导出</a><button class="btn" data-a="import">导入…</button></div></div><div class="set">高级模式<button class="btn" data-a="raw">原始配置</button></div><div class="set">账号会话<button class="btn dan" data-a="logout">退出登录</button></div></div>
<div class="card"><h3>系统状态</h3><div class="kv"><div><span>版本</span>${esc(st.version)}</div><div><span>内核内存</span>${fmtB(st.rss.core)}</div><div><span>守护进程</span>${fmtB(st.rss.daemon)}</div><div><span>内核状态</span>${st.core_up?'运行中':'未响应'}</div><div><span>内核重启</span>${st.core_restarts} 次</div><div><span>自保状态</span>${st.fallback?'直连中':'正常'}</div></div></div></div></div>`}
async function loadPinned(force){if(S.pinLoading)return;S.pinLoading=1;try{S.pin=await A('/about/pinned'+(force?'?refresh=1':''));if(force&&!S.pin.err)toast('置顶项目已同步')}catch(e){if(force)toast('✗ 同步失败：'+e.message,1)}finally{S.pinLoading=0;if(S.tab=='st'&&S.sub=='about')render()}}
function aboutView(){const st=S.st,v=st.version?'v'+String(st.version).replace(/^v/,''):'';const isBeta=/-/.test(v);
 if(!S.pin&&!S.pinLoading)setTimeout(()=>loadPinned(false),0);
 const p=S.pin,repos=p&&Array.isArray(p.repos)?p.repos:null,mx=p?.max||5,owner=p?.user||'sprigly';
 const body=!repos?'<div class="ab-empty">正在从 GitHub 同步置顶项目…</div>':repos.length?`<div class="ab-grid ${repos.length>1?'multi':''}">${repos.map(r=>`<a class="ab-pin" href="${esc(r.url||'https://github.com/'+r.repo)}" target="_blank" rel="noopener noreferrer">
  <div class="ab-pin-top"><span class="ab-rico">${dsvg('repo')}</span><b>${esc(r.name)}</b><span class="ab-ext">↗</span></div>
  ${r.desc?`<p class="ab-pin-desc">${esc(r.desc)}</p>`:''}
  <div class="ab-pin-ft">${r.lang?`<span class="ab-lang"><i class="ab-ldot" ${r.color?`style="background:${esc(r.color)}"`:''}></i>${esc(r.lang)}</span>`:''}${r.stars?`<span class="ab-star">${dsvg('star')}${esc(r.stars)}</span>`:''}<span class="ab-slug">${esc(r.repo)}</span></div>
 </a>`).join('')}</div>`:`<div class="ab-empty">当前 GitHub 主页暂未置顶任何项目</div>`;
 return `<div class="ab-wrap">
 <div class="card ab-brand">
  <div class="ab-app-ico"></div>
  <div class="ab-title"><span>TinyLane</span><span class="tag">${esc(v)}</span>${isBeta?'<span class="tag t-warn">测试版</span>':''}</div>
  <p class="ab-sub">专为 128–256 MB 内存 OpenWrt 打造的极简单文件透明代理与家庭网关</p>
  <div class="ab-specs">
   <div><small>转发内核</small><b class="mono">sing-box 1.14.4</b></div>
   <div><small>开源协议</small><b>GPL-3.0</b></div>
   <div><small>运行模式</small><b>单文件 · 零依赖</b></div>
  </div>
  <div class="ab-actions">
   <a class="btn soft" href="https://github.com/sprigly/tinylane" target="_blank" rel="noopener noreferrer">项目源码 ↗</a>
   <a class="btn" href="https://github.com/sprigly/tinylane/releases" target="_blank" rel="noopener noreferrer">更新日志 ↗</a>
   <a class="btn" href="https://github.com/sprigly/tinylane/issues" target="_blank" rel="noopener noreferrer">反馈建议 ↗</a>
  </div>
 </div>
 <div class="card">
  <div class="ab-me">
   <div class="ab-av">L</div>
   <div class="ab-me-b">
    <div class="ab-me-hd"><b>Liam</b><span class="ab-handle">@${esc(owner)}</span></div>
    <div class="ab-bio">Tinkering with small tools that make dev life easier.</div>
   </div>
   <a class="btn soft" href="https://github.com/${esc(owner)}" target="_blank" rel="noopener noreferrer">主页 ↗</a>
  </div>
  <div class="ab-sec">
   <span class="ab-sec-l">${dsvg('pin')}GitHub 置顶项目${repos?`<span class="ab-sec-cnt">${repos.length} / ${mx}</span>`:''}</span>
   <button class="btn ghost" style="height:28px;font-size:12px" data-a="pinref">${S.pinLoading?'同步中…':'刷新'}</button>
  </div>
  ${body}
  ${p?.fallback?'<p class="ab-foot">暂无法连接 GitHub，已显示默认项目，恢复联网后点「刷新」即可同步。</p>':''}
  <a class="ab-more" href="https://github.com/${esc(owner)}?tab=repositories" target="_blank" rel="noopener noreferrer"><span>查看更多开源项目 ↗</span></a>
 </div>
</div>`}
function syncTitle(){const nt=$('#ntitle');if(!nt)return;const h=document.querySelector('#view h2');const t=h?(h.firstChild?.textContent||'').trim():'';if(nt.textContent!==t)nt.textContent=t}
function render(){if(!S.st||S.dragging)return;const v=$('#view');const chg=v.dataset.tab!==S.tab||!v.firstChild;
 if(chg){v.innerHTML=V[S.tab]();trNode(v);v.dataset.tab=S.tab;v.classList.remove('tab-in');void v.offsetWidth;v.classList.add('tab-in')}else patch(v,V[S.tab]());
 head();syncTitle();initDrag();icRe()}
async function togglePower(){const st=S.st;if(!st)return;const prev=st.enabled;st.enabled=!prev;render();
 try{await A('/enabled',{on:!prev});toast(!prev?'代理已启用':'代理已停用，全部直连');await loadState()}catch(e){st.enabled=prev;render();toast('✗ '+e.message,1)}}
async function setMode(mode){const st=S.st;if(!st||st.mode==mode)return;const prev=st.mode;st.mode=mode;render();
 try{await A('/mode',{mode});toast('已切换为 '+MODES[mode]);await loadState()}catch(e){st.mode=prev;render();toast('✗ '+e.message,1)}}
async function selNode(gi,node){const st=S.st,G=st.groups[gi];if(!G||node==G.now)return;
 const prevNow=G.now,prevHold=G.hold_until;G.now=node;
 if(G.type=='failover')G.hold_until=Math.floor(Date.now()/1e3)+(st.watchdog?.hold_minutes||60)*60;
 render();
 try{await A('/select',{group:G.name,node});toast(gl(G)+' → '+node+(G.type=='failover'?'（已锁定）':''));await loadState()}catch(e){G.now=prevNow;G.hold_until=prevHold;render();toast('✗ '+e.message,1)}}
function initDelegate(){const v=$('#view');
 v.addEventListener('click',async ev=>{
  const t=ev.target,st=S.st;if(!st)return;
  const hit=s=>t.closest(s);let e;
  if((e=hit('[data-a]'))){const a=e.dataset.a;ev.stopPropagation();
   if(a=='power')return togglePower();
   if(a=='addgroup')return editGroup(-1);
   if(a=='addnode')return addNode();
   if(a=='addrule')return ruleSheet(-1);
   if(a=='diag')return diagSheet();
   if(a=='health')return healthSheet();
   if(a=='hload')return loadHist();
   if(a=='bload')return loadBlocks();
   if(a=='bclr')return A('/dns/blocks/clear',{}).then(()=>{S.blks={total:0,unique:0,items:[]};if(S.st)S.st.dns_blocked=0;toast('已清空拦截记录');render()});
   if(a=='pause'){S.paused=!S.paused;return render()}
   if(a=='egall')return act('/node/egress',{names:[]},'已开始重测全部出口（一次一个）',e);
   if(a=='ixdef'){const x=$('#ix');if(x){S.impEdit=1;x.value=st.import.default_exclude}return}
   if(a=='impset'){S.impEdit=0;return act('/import/settings',{import_exclude:$('#ix').value,egress_probe:$('#iep').classList.contains('on')},'导入设置已保存',e)}
   if(a=='saverules')return act('/rules',{rules:S.rules},'规则已保存并生效',e).then(r=>{if(r){S.rules=null;render()}});
   if(a=='undorules'){S.rules=null;return render()}
   if(a=='rsupd')return startRSUpdate('builtin','',e);
   if(a=='logout')return A('/logout',{}).finally(()=>location.reload());
   if(a=='rsadd')return rsSheet(-1);
   if(a=='import')return importSheet();
   if(a=='raw')return rawSheet();
   if(a=='rawok')return act('/raw/confirm',{},'已保留改动',e);
   if(a=='rawundo')return act('/raw/rollback',{},'已恢复原配置',e);
   if(a=='gwifi')return gwifiSheet();
   if(a=='pinref')return loadPinned(true);
   if(a=='gnew'){const nv=!st.guest.new_device_default;if(nv)confirmSheet('打开「新设备默认算访客」？','现在在线和有租约的设备都会记为家人。之后新出现的设备只能直连上网，直到你在设备页把它设为家人。',()=>act('/guest/newdefault',{on:true},'已开启'));else act('/guest/newdefault',{on:false},'已关闭');return}
  }
  if((e=hit('[data-auto]'))){ev.stopPropagation();return act('/auto',{group:st.groups[+e.dataset.auto].name},'已恢复自动切换',e)}
  if((e=hit('[data-go]'))){goTab(e.dataset.go);return}
  if((e=hit('[data-go-blk]'))){S.bip='';S.lgv='blk';goTab('lg');return}
  if((e=hit('[data-vblk]'))){ev.stopPropagation();return viewBlocks(e.dataset.vblk)}
  if((e=hit('[data-ndsort]'))){S.ndSort=LS.tl_ndsort=e.dataset.ndsort;return render()}
  if((e=hit('[data-ndok]'))){S.ndOk=!S.ndOk;LS.tl_ndok=S.ndOk?'1':'0';return render()}
  if((e=hit('[data-ndclr]'))){S.ndQ='';return render()}
  if((e=hit('[data-gcol]'))){const k=e.dataset.gcol;S.gCol[k]=!S.gCol[k];if(!S.gCol[k])delete S.gCol[k];LS.tl_gcol=JSON.stringify(S.gCol);return render()}
  if((e=hit('[data-gexp]'))){const k=e.dataset.gexp;S.gExp[k]=!S.gExp[k];return render()}
  if((e=hit('[data-gmv]'))){ev.stopPropagation();const[gi,dir]=e.dataset.gmv.split(',').map(Number),ni=gi+dir;if(ni<0||ni>=st.groups.length)return;
   const gs=[...st.groups];[gs[gi],gs[ni]]=[gs[ni],gs[gi]];st.groups=gs;render();
   return act('/group/reorder',{names:gs.map(x=>x.name)},'策略组顺序已保存')}
  if((e=hit('[data-ulk]')))return unlockSheet(e.dataset.ulk);
  if((e=hit('[data-dt]')))return detourSheet(e.dataset.dt);
  if((e=hit('[data-sh]')))return shareNodeSheet(e.dataset.sh);
  if((e=hit('[data-gsort]'))){const gi=+e.dataset.gsort,g=st.groups[gi];if(!g)return;
   const dVal=n=>{const d=nodeBy(n).health?.delay;return d>0?d:999999};
   const sorted=[...g.members].sort((a,b)=>dVal(a)-dVal(b));
   return act('/group',{name:g.name,type:g.type,members:sorted,filter:g.filter||'',exclude:g.exclude||'',strict:!!g.strict},'已按当前延迟重排优先级',e)}
  if((e=hit('[data-ck]'))){ev.stopPropagation();const r=await act('/conn/close',{id:e.dataset.ck},'连接已断开',e);if(r)loadConns();return}
  if((e=hit('[data-mode]')))return setMode(e.dataset.mode);
  if((e=hit('[data-egt]'))){ev.stopPropagation();return act('/node/egress',{names:[e.dataset.egt]},'正在重测出口')}
  if((e=hit('[data-sel]'))){if(S.justDragged)return;const[gi,...n]=e.dataset.sel.split(',');return selNode(+gi,n.join(','))}
  if((e=hit('[data-nsd]'))){ev.stopPropagation();return act('/delay',{names:ndSecNodes(e.dataset.nsd).map(d=>d.name).slice(0,64)},'延迟测试完成',e)}
  if((e=hit('[data-allnd]'))){S.allNd=!S.allNd;return render()}
  if((e=hit('[data-ndmore]'))){const k=e.dataset.ndmore;S.ndLim[k]=(S.ndLim[k]||5)+5;return render()}
  if((e=hit('[data-ns]'))){const k=e.dataset.ns;LS.tl_ndsec=LS.tl_ndsec==k?'':k;if(LS.tl_ndsec!=k)delete S.ndLim[k];return render()}
  if((e=hit('[data-test]')))return act('/delay',{names:st.groups[+e.dataset.test].eff.filter(n=>nodeBy(n).name).slice(0,64)},'延迟测试完成',e);
  if((e=hit('[data-tn]'))){const r=await act('/speed',{node:e.dataset.tn},null,e);if(r)toast(r.error?'✗ '+r.error:`${e.dataset.tn} ↓${kb(r.down_kbps)} ↑${kb(r.up_kbps)}`,!!r.error);return}
  if((e=hit('[data-dn]')))return confirmSheet('删除手动节点 '+e.dataset.dn+'？','会同时从各组移除。',()=>act('/node/delete',{name:e.dataset.dn},'已删除'));
  if((e=hit('[data-mtu]'))){const d=nodeBy(e.dataset.mtu);return act('/node/mtu',{name:d.name,on:!d.mtu},'已保存（内核热重载）')}
  if((e=hit('[data-eg]')))return editGroup(+e.dataset.eg);
  if((e=hit('[data-upd]')))return subUpdate(+e.dataset.upd,e);
  if((e=hit('[data-es]')))return editSub(+e.dataset.es);
  if((e=hit('[data-ds]'))){const i=+e.dataset.ds,s=st.subs[i],n=st.nodes.filter(x=>x.source=='sub:'+s.name||(i==0&&x.source=='clash')).length;return confirmSheet('删除订阅「'+s.name+'」？',`会同时删除它导入的 ${n} 个节点，并从各组移除（规则或设备直接用到这些节点时会拒绝删除）。`,()=>act('/sub/delete',{index:i},'订阅和它的节点已删除'))}
  if((e=hit('[data-dmore]')))return devMore(S.cx?.devices.find(x=>x.mac==e.dataset.dmore));
  if((e=hit('[data-dm]')))return devMode(S.cx?.devices.find(x=>x.ip==e.dataset.dm));
  if((e=hit('[data-vc]')))return viewConns(e.dataset.vc,e.dataset.vo=='1');
  if((e=hit('[data-unban]')))return act('/device/block',{mac:e.dataset.unban,block:false},'已解除拉黑').then(loadConns);
  if((e=hit('[data-ban]')))return confirmSheet('拉黑这台设备？','路由器会丢弃它的所有包（含 DHCP/DNS），可随时解除。',()=>act('/device/block',{mac:e.dataset.ban,block:true},'已拉黑'));
  if((e=hit('[data-ren]')))return renDev(S.cx?.devices.find(x=>x.mac==e.dataset.ren));
  if((e=hit('[data-gt]'))){const d=S.cx?.devices.find(x=>x.mac==e.dataset.gt);if(d)act('/device/guest',{mac:d.mac,guest:!d.guest},dname(d)+(d.guest?' 已标记为家人':' 已标记为访客')).then(loadConns);return}
  if((e=hit('[data-kick]')))return kickSheet(S.cx?.devices.find(x=>x.mac==e.dataset.kick));
  if((e=hit('[data-rx]'))){S.rx[+e.dataset.rx]=!S.rx[+e.dataset.rx];return render()}
  if((e=hit('[data-lgv]'))){S.lgv=e.dataset.lgv;render();if(S.lgv=='hist')loadHist();if(S.lgv=='blk')loadBlocks();return}
  if((e=hit('[data-qr]'))){ev.stopPropagation();return quickRule(e.dataset.qr)}
  if((e=hit('[data-dl]')))return openDrawer(e.dataset.dl);
  if((e=hit('[data-av]'))){S.appView=!S.appView;return render()}
  if((e=hit('[data-sub]'))){S.sub=LS.tl_sub=e.dataset.sub;S.optEdit=0;if(S.sub=='sys'&&!S.up)loadUp().then(render);if(S.sub=='about'&&!S.pin)loadPinned(false);return render()}
  if((e=hit('[data-redit]')))return ruleSheet(+e.dataset.redit);
  if((e=hit('[data-ron]'))){const R=S.rules||(S.rules=JSON.parse(JSON.stringify(st.rules)));R[+e.dataset.ron].disabled=!R[+e.dataset.ron].disabled;return render()}
  if((e=hit('[data-rdel]'))){ev.stopPropagation();const idx=+e.dataset.rdel,cur=S.rules||st.rules,nm=relab(cur[idx]?.name||'这条规则');
   return confirmSheet('删除规则「'+nm+'」？','删除后会立即热重载生效。',()=>{const next=JSON.parse(JSON.stringify(cur));next.splice(idx,1);act('/rules',{rules:next},'规则已删除并生效').then(x=>{if(x){S.rules=null;render()}})})}
  if((e=hit('[data-rse]')))return rsSheet(+e.dataset.rse);
  if((e=hit('[data-rsu]')))return startRSUpdate('custom',st.rule_sets[+e.dataset.rsu].name,e);
  if((e=hit('[data-rsmv]'))){const[ri,dir]=e.dataset.rsmv.split(',').map(Number),ni=ri+dir,ls=[...(st.rule_sets||[])];
   if(ni<0||ni>=ls.length)return;[ls[ri],ls[ni]]=[ls[ni],ls[ri]];st.rule_sets=ls;render();
   return act('/ruleset/order',{names:ls.map(x=>x.name)},'规则集优先级已保存')}
  if((e=hit('[data-rson]'))){const r=st.rule_sets[+e.dataset.rson];if(!r)return;
   return act('/ruleset/toggle',{name:r.name,disabled:!r.disabled},r.disabled?'规则集已启用':'规则集已停用')}
  if((e=hit('[data-brse]')))return builtinRSSheet(e.dataset.brse);
  if((e=hit('[data-brsu]')))return startRSUpdate('builtin',e.dataset.brsu,e);
  if((e=hit('[data-gd]')))return act('/guest',{direct_only:!st.guest.direct_only},st.guest.direct_only?'已取消访客直连限制':'访客已限制为仅直连');
  if((e=hit('[data-th]'))){theme(e.dataset.th);return render()}
  if((e=hit('[data-ac]'))){accent(e.dataset.ac);return render()}
  if((e=hit('[data-ln]'))){setLang(e.dataset.ln);return}
  if((e=hit('#iep'))){S.impEdit=1;e.classList.toggle('on');return}
  if((e=hit('#o_by'))||(e=hit('#o_bq'))||(e=hit('#o_kl'))||(e=hit('#d_opt'))){S.optEdit=1;e.classList.toggle('on');return}
  if((e=hit('#o_lp'))){S.optEdit=1;e.classList.toggle('on');$('#o_lpb').style.display=e.classList.contains('on')?'':'none';return}
  if((e=hit('[data-exadd]'))){const ta=$('#o_ex');if(!ta)return;const v=e.dataset.exadd,ls=ta.value.split(/[\n,，\s]+/).map(x=>x.trim()).filter(Boolean);if(!ls.includes(v)){ls.push(v);ta.value=ls.join('\n');S.optEdit=1;toast('已填入排除段，请点保存')}else toast('该网段已在列表中');return}
  if((e=hit('[data-cp]'))){const txt=e.dataset.cp;try{if(navigator.clipboard)await navigator.clipboard.writeText(txt);else{const t=document.createElement('textarea');t.value=txt;document.body.appendChild(t);t.select();document.execCommand('copy');t.remove()}toast('✓ 已复制代理地址')}catch(_){toast(txt)}return}
  if((e=hit('#o_sq'))){S.optEdit=1;e.classList.toggle('on');$('#o_rates').style.display=e.classList.contains('on')?'':'none';return}
  if((e=hit('#o_save'))){const oq=$('#o_sq'),ob=$('#o_by'),K=['dl_min','dl_base','dl_max','ul_min','ul_base','ul_max'],q={enabled:oq.classList.contains('on'),iface:st.optimize.sqm.iface};K.forEach(k=>q[k]=+$('#q_'+k).value);
   const excl=($('#o_ex')?.value||'').split(/[\n,，\s]+/).map(x=>x.trim()).filter(Boolean);
   const lp={enabled:!!$('#o_lp')?.classList.contains('on'),port:+$('#o_lpp')?.value||7892,username:($('#o_lpu')?.value||'').trim(),password:$('#o_lpw')?.value||''};
   S.optEdit=0;return act('/optimize',{sqm:q,kernel_cn_bypass:ob.classList.contains('on'),cn_bypass_exclude:excl,lan_proxy:lp,block_quic:$('#o_bq')?.classList.contains('on')||false,direct_connect_timeout_s:+$('#o_to').value,...($('#o_ml')?{core_mem_limit_mb:+$('#o_ml').value}:{}),...($('#o_kl')?{kernel_conn_log:$('#o_kl').classList.contains('on')}:{})},'已保存',e)}
  if((e=hit('#nf_on'))||(e=hit('[data-nf]'))){S.optEdit=1;e.classList.toggle('on');return}
  if((e=hit('#nf_save'))){const on=k=>!!document.querySelector(`[data-nf=${k}]`)?.classList.contains('on');S.optEdit=0;return act('/notify/save',{enabled:!!$('#nf_on')?.classList.contains('on'),url:$('#nf_url')?.value.trim()||'',on_error:on('err'),on_sub_fail:on('sub'),on_new_dev:on('dev'),on_update:on('upd')},'推送设置已保存',e)}
  if((e=hit('#nf_test'))){const r=await act('/notify/test',{url:$('#nf_url')?.value.trim()||''},null,e);if(r)toast(`✓ 已通过 ${r.provider} 发送测试通知`);return}
  if((e=hit('#o_meas'))){const K=['dl_min','dl_base','dl_max','ul_min','ul_base','ul_max'];S.optEdit=1;$('#o_rates').style.display='';$('#o_ms').textContent=trText('测速中（约 30 秒，期间网速会被占满）…');e.disabled=true;let r=null,em='';try{r=await A('/optimize/measure',{})}catch(x){em=x.message;toast('✗ '+em,1)}e.disabled=false;if(r&&r.suggest){K.forEach(k=>$('#q_'+k).value=r.suggest[k]);$('#o_ms').textContent=trText(`实测 ↓${r.down_mbit} ↑${r.up_mbit} Mbit/s，已填入建议值（常用 = 实测 85%），确认后点「保存」。`)}else $('#o_ms').textContent=trText(em&&em.includes('内存')?'✗ '+em:'测速失败，请稍后再试');return}
  if((e=hit('[data-ll]'))){S.optEdit=1;e.parentNode.querySelectorAll('button').forEach(x=>x.classList.toggle('on',x==e));return}
  if((e=hit('#d_save'))){const split=s=>(s||'').split(/[\n,，\s]+/).map(x=>x.trim()).filter(Boolean),ll=$('#d_ll .on')?.dataset.ll||'warn';
   const hosts={};let badH='';
   ($('#d_hosts')?.value||'').split(/\r?\n/).forEach(ln=>{
    ln=ln.replace(/#.*$/,'').trim();if(!ln)return;
    const ps=ln.split(/[\s,]+/).filter(Boolean);if(ps.length<2){badH=ln;return}
    const isIP=x=>/^\d{1,3}(\.\d{1,3}){3}$/.test(x)||x.includes(':');
    if(isIP(ps[0])&&!isIP(ps[1]))hosts[ps[1]]=ps[0];
    else hosts[ps[0]]=ps.slice(1).join(',');
   });
   if(badH)return toast('Hosts 行格式不对：'+badH,1);
   S.optEdit=0;return act('/dns/save',{dns_cn:split($('#d_cn')?.value),dns_foreign:split($('#d_fg')?.value),log_level:ll,optimistic:!!$('#d_opt')?.classList.contains('on'),cache_capacity:+$('#d_cap')?.value||2048,hosts},'DNS 与日志设置已保存',e)}
  if((e=hit('.sw[data-asw]'))){S.optEdit=1;e.classList.toggle('on');return}
  if((e=hit('#a_save'))||(e=hit('#w_save'))){const on=k=>!!document.querySelector(`[data-asw=${k}]`)?.classList.contains('on'),val=id=>+$('#'+id)?.value;
   const body={fast_switch:on('fs'),fast_retest_s:val('a_rt'),fast_window_s:val('a_wd'),core_err_kick:on('ck'),core_err_count:val('a_cn'),probe_backup:on('pb'),switch_back_min:val('a_bm')};
   if($('#w_int')){body.interval_s=val('w_int');body.heavy_interval_s=val('w_hvy')*60;body.fail=val('w_fail');body.recover=val('w_rec');body.hold_minutes=val('w_hold');body.url=$('#w_url')?.value.trim()||''}
   S.optEdit=0;return act('/watchdog/auto',body,'故障切换参数已保存',e)}
  if((e=hit('[data-up]')))return handleUpClick(e);
 });
 v.addEventListener('input',ev=>{const id=ev.target.id;
  if(id=='ix')S.impEdit=1;
  else if(id=='ndq'){S.ndQ=ev.target.value;render()}
  else if(id=='fq'){S.q=ev.target.value;upLog(true)}
  else if(id=='bq'){S.bq=ev.target.value;upLog(true)}
  else if(id=='hq'){S.hq=ev.target.value;clearTimeout(S.hqt);S.hqt=setTimeout(loadHist,400)}
  else if(ev.target.closest('#o_rates')||['o_ex','o_lpp','o_lpu','o_lpw','o_ml','o_to','a_rt','a_wd','a_cn','a_bm','nf_url','d_cn','d_fg','d_cap','d_hosts','w_int','w_hvy','w_fail','w_rec','w_hold','w_url'].includes(id))S.optEdit=1;
 });
 v.addEventListener('change',ev=>{if(ev.target.id=='hd'){S.hip=ev.target.value;loadHist()}else if(ev.target.id=='bd'){S.bip=ev.target.value;upLog(true)}});
}
function bind2(){document.querySelectorAll('.sheet [data-qr]').forEach(e=>e.onclick=ev=>{ev.stopPropagation();quickRule(e.dataset.qr)})}
function confirmSheet(t,msg,fn){sheet(`<h3>${esc(t)}</h3><p class="mut">${esc(msg)}</p><div class="btns"><button class="btn pri dan" id="cb">确定</button><button class="btn" id="cn">取消</button></div>`,m=>{m.querySelector('#cb').onclick=()=>{m.remove();fn()};m.querySelector('#cn').onclick=()=>m.remove()})}
function outOpts(sel){const st=S.st;return `<option value="direct">直连</option><option value="block">拒绝</option>${st.groups.map(g=>`<option value="${esc(g.name)}">组：${esc(gl(g))}</option>`).join('')}${st.nodes.map(n=>`<option value="${esc(n.name)}">节点：${esc(n.name)}</option>`).join('')}`.replace(`value="${esc(sel)}"`,`value="${esc(sel)}" selected`)}
function editGroup(gi){const nw=gi<0,g=nw?{name:'',type:'failover',members:[],filter:'',exclude:'',strict:false}:S.st.groups[gi],w=S.st.watchdog,mem=g.members,all=[...mem.filter(n=>nodeBy(n).name),...S.st.nodes.map(n=>n.name).filter(n=>!mem.includes(n))];
 sheet(`<h3>${nw?'新建策略组':'编辑策略组 · '+esc(gl(g))}</h3><div class="fld"><label>名称</label><input id="gn" maxlength="40" value="${esc(g.name)}" placeholder="如 香港 / AI"></div><div class="fld"><label>类型</label><select id="gt"><option value="failover" ${g.type=='failover'?'selected':''}>故障切换</option><option value="select" ${g.type=='select'?'selected':''}>手动选择</option></select></div>
<div class="set"><div>断网保护<div class="mut sm2">组内无可用节点时直接断网，不回落直连</div></div><div class="sw ${g.strict?'on':''}" id="gs"></div></div>
<div class="fld"><label>只用名称含 · 用 | 分隔或 /正则/</label><input id="gf" value="${esc(g.filter||'')}" placeholder="如 香港|HK"></div>
<div class="fld"><label>排除名称含 · 手选节点也会排除</label><input id="gx" value="${esc(g.exclude||'')}" placeholder="如 高倍|3x"></div>
<div class="fld"><label>手选成员 · 勾选加入，节点页拖动调序<span class="mut" id="gp"></span></label>${all.map(n=>`<label class="opt"><input type="checkbox" value="${esc(n)}" ${mem.includes(n)?'checked':''}>${esc(n)} <span class="tag gtg" style="display:none"></span></label>`).join('')}</div>
<div class="btns"><button class="btn pri" id="ok">${nw?'创建':'保存'}</button>${nw?'':'<button class="btn dan" id="gd">删除组</button>'}<button class="btn" id="cn">取消</button></div>`,
 m=>{const q=s=>m.querySelector(s),sw=q('#gs');sw.onclick=()=>sw.classList.toggle('on');q('#cn').onclick=()=>m.remove();
  const upd=()=>{const fi=nmRe(q('#gf').value),ex=nmRe(q('#gx').value);let n=0;m.querySelectorAll('label.opt').forEach(l=>{const c=l.querySelector('input'),t=l.querySelector('.gtg'),v=c.value,x=ex&&ex(v),a=!c.checked&&fi&&fi(v);t.style.display=x||a?'':'none';t.textContent=trText(x?'已排除':'自动');t.className='tag gtg'+(x?' t-blk':'');if(!x&&(c.checked||a))n++});q('#gp').textContent=trText(` · 实际成员 ${n} 个`)};
  q('#gf').oninput=q('#gx').oninput=upd;m.querySelectorAll('label.opt input').forEach(c=>c.onchange=upd);upd();
  if(q('#gd'))q('#gd').onclick=()=>confirmSheet('删除组「'+gl(g)+'」？','引用它的规则、设备、规则集需要先改到其他组，否则会拒绝删除。',()=>act('/group/delete',{name:g.name},'组已删除').then(r=>{if(r){m.remove();render()}}));
  q('#ok').onclick=e=>{const members=[...m.querySelectorAll('input:checked')].map(x=>x.value),filter=q('#gf').value.trim(),nn=q('#gn').value.trim();if(!nn){toast('请填写组名称',1);return}if(!members.length&&!filter){toast('请勾选成员，或填写只用名称含',1);return}
   const b={type:q('#gt').value,members,filter,exclude:q('#gx').value.trim(),strict:sw.classList.contains('on')};if(nw)b.name=nn;else{b.name=g.name;if(nn!=g.name)b.new_name=nn}
   act(nw?'/group/add':'/group',b,nw?'组已创建':nn!=g.name?'组名与配置已保存':'已保存',e.target).then(r=>{if(!r)return;if(!nw&&nn!=g.name){if(S.gCol[g.name]){S.gCol[nn]=1;delete S.gCol[g.name];LS.tl_gcol=JSON.stringify(S.gCol)}if(S.gExp[g.name]){S.gExp[nn]=1;delete S.gExp[g.name]}}m.remove();render()})}})}
function detourOpts(sel,selfName){const st=S.st;
 return `<option value="">直连出站（不使用链式代理）</option>${st.groups.map(g=>`<option value="${esc(g.name)}">前置组：${esc(gl(g))}</option>`).join('')}${st.nodes.filter(n=>n.name!=selfName).map(n=>`<option value="${esc(n.name)}">前置节点：${esc(n.name)}</option>`).join('')}`.replace(`value="${esc(sel||'')}"`,`value="${esc(sel||'')}" selected`)}
function qrSVG(str){
 const data=Array.from(new TextEncoder().encode(str));
 const T=[[7,1,19,0,0],[10,1,34,0,0],[15,1,55,0,0],[20,1,80,0,0],[26,1,108,0,0],[18,2,68,0,0],[20,2,78,0,0],[24,2,97,0,0],[30,2,116,0,0],[18,2,68,2,69],[20,4,81,0,0],[24,2,92,2,93],[26,4,107,0,0],[30,3,115,1,116],[22,5,87,1,88],[24,5,98,1,99],[28,1,107,5,108],[30,5,120,1,121],[28,3,113,4,114],[28,3,107,5,108]];
 let ver=0;for(let v=1;v<=T.length;v++){const[,b1,d1,b2,d2]=T[v-1];if(data.length<=b1*d1+b2*d2-(v<10?2:3)){ver=v;break}}
 if(!ver)return'';
 const[ec,b1,d1,b2,d2]=T[ver-1],dc=b1*d1+b2*d2,N=17+4*ver,bits=[],push=(val,len)=>{for(let i=len-1;i>=0;i--)bits.push((val>>i)&1)};
 push(4,4);push(data.length,ver<10?8:16);data.forEach(b=>push(b,8));push(0,Math.min(4,dc*8-bits.length));while(bits.length&7)bits.push(0);
 const cw=[];for(let i=0;i<bits.length;i+=8){let x=0;for(let j=0;j<8;j++)x=(x<<1)|bits[i+j];cw.push(x)}
 for(let p=0;cw.length<dc;p++)cw.push(p&1?0x11:0xec);
 const exp=new Uint8Array(512),log=new Uint8Array(256);for(let x=1,i=0;i<255;i++){exp[i]=exp[i+255]=x;log[x]=i;x<<=1;if(x&256)x^=0x11d}
 const mul=(a,b)=>a&&b?exp[log[a]+log[b]]:0;let gen=[1];
 for(let i=0;i<ec;i++){const ng=new Array(gen.length+1).fill(0);for(let j=0;j<gen.length;j++){ng[j]^=gen[j];ng[j+1]^=mul(gen[j],exp[i])}gen=ng}
 const rs=blk=>{const r=new Uint8Array(ec);for(const b of blk){const f=b^r[0];for(let i=0;i<ec-1;i++)r[i]=r[i+1]^mul(gen[i+1],f);r[ec-1]=mul(gen[ec],f)}return r};
 const dB=[],eB=[];let off=0;for(let i=0;i<b1+b2;i++){const sz=i<b1?d1:d2,bl=cw.slice(off,off+sz);off+=sz;dB.push(bl);eB.push(rs(bl))}
 const all=[];for(let i=0;i<Math.max(d1,d2);i++)for(const b of dB)if(i<b.length)all.push(b[i]);for(let i=0;i<ec;i++)for(const b of eB)all.push(b[i]);
 const M=Array.from({length:N},()=>new Uint8Array(N)),F=Array.from({length:N},()=>new Uint8Array(N)),set=(r,c,v)=>{if(r>=0&&r<N&&c>=0&&c<N){M[r][c]=v?1:0;F[r][c]=1}};
 const fin=(r,c)=>{for(let dr=-1;dr<=7;dr++)for(let dc=-1;dc<=7;dc++){const d=Math.max(Math.abs(dr-3),Math.abs(dc-3));set(r+dr,c+dc,d!==2&&d<=3)}};
 fin(0,0);fin(0,N-7);fin(N-7,0);for(let i=8;i<N-8;i++){set(6,i,!(i&1));set(i,6,!(i&1))}set(4*ver+9,8,1);
 if(ver>=2){const cnt=Math.floor(ver/7)+2,step=cnt==2?N-13:Math.ceil((N-13)/(cnt-1)/2)*2,pos=[6];for(let p=N-7;pos.length<cnt;p-=step)pos.splice(1,0,p);
  for(const r of pos)for(const c of pos){if((r<9&&c<9)||(r<9&&c>=N-8)||(r>=N-8&&c<9))continue;for(let dr=-2;dr<=2;dr++)for(let dc=-2;dc<=2;dc++)set(r+dr,c+dc,Math.max(Math.abs(dr),Math.abs(dc))!==1)}}
 for(let i=0;i<9;i++){F[8][i]=1;F[i][8]=1}for(let i=0;i<8;i++){F[8][N-1-i]=1;F[N-1-i][8]=1}
 if(ver>=7){let v=ver<<12;for(let i=17;i>=12;i--)if(v&(1<<i))v^=0x1f25<<(i-12);const vb=(ver<<12)|v;for(let i=0;i<18;i++){const b=(vb>>i)&1,a=Math.floor(i/3),c=N-11+(i%3);set(a,c,b);set(c,a,b)}}
 let bi=0,dir=-1;for(let col=N-1;col>0;col-=2){if(col===6)col--;for(let r=dir<0?N-1:0;r>=0&&r<N;r+=dir)for(let k=0;k<2;k++){const c=col-k;if(!F[r][c]){M[r][c]=((all[bi>>3]||0)>>(7-(bi&7)))&1;bi++}}dir=-dir}
 const mf=[(r,c)=>(r+c)%2==0,(r,c)=>r%2==0,(r,c)=>c%3==0,(r,c)=>(r+c)%3==0,(r,c)=>((r>>1)+Math.floor(c/3))%2==0,(r,c)=>((r*c)%2+(r*c)%3)==0,(r,c)=>(((r*c)%2+(r*c)%3)%2)==0,(r,c)=>(((r+c)%2+(r*c)%3)%2)==0];
 const p1=[[0,8],[1,8],[2,8],[3,8],[4,8],[5,8],[7,8],[8,8],[8,7],[8,5],[8,4],[8,3],[8,2],[8,1],[8,0]];
 let best=null,bestP=1e9;
 for(let mk=0;mk<8;mk++){
  const mat=M.map((row,r)=>Uint8Array.from(row,(v,c)=>F[r][c]?v:(mf[mk](r,c)?v^1:v)));
  let d=(1<<3)|mk,rm=d<<10;for(let i=14;i>=10;i--)if(rm&(1<<i))rm^=0x537<<(i-10);const f=((d<<10)|rm)^0x5412;
  for(let i=0;i<15;i++){const b=(f>>i)&1;mat[p1[i][0]][p1[i][1]]=b;if(i<8)mat[8][N-1-i]=b;else mat[N-15+i][8]=b}
  let pen=0,dk=0;for(let r=0;r<N;r++){let rc=1,cc=1;for(let c=0;c<N;c++){dk+=mat[r][c];if(c){if(mat[r][c]===mat[r][c-1])rc++;else{if(rc>=5)pen+=rc-2;rc=1}if(mat[c][r]===mat[c-1][r])cc++;else{if(cc>=5)pen+=cc-2;cc=1}}if(r<N-1&&c<N-1&&mat[r][c]===mat[r][c+1]&&mat[r][c]===mat[r+1][c]&&mat[r][c]===mat[r+1][c+1])pen+=3}if(rc>=5)pen+=rc-2;if(cc>=5)pen+=cc-2}
  pen+=Math.floor(Math.abs(dk*100/(N*N)-50)/5)*10;if(pen<bestP){bestP=pen;best=mat}
 }
 let d='';for(let r=0;r<N;r++)for(let c=0;c<N;c++)if(best[r][c]){let w=1;while(c+w<N&&best[r][c+w])w++;d+=`M${c+4} ${r+4}h${w}v1h-${w}z`;c+=w-1}
 return `<svg viewBox="0 0 ${N+8} ${N+8}" role="img" aria-label="QR Code"><rect width="100%" height="100%" fill="#fff"/><path fill="#111" d="${d}"/></svg>`;
}
function addNode(){sheet(`<h3>添加节点</h3>
<div class="seg" id="an_t" style="margin-bottom:10px"><button data-v="link" class="on">分享链接</button><button data-v="wg">WireGuard</button><button data-v="socks">SOCKS5 / HTTP</button></div>
<div id="an_link"><div class="fld"><label>分享链接</label><textarea rows="3" class="mono rs-urls" id="lk" placeholder="vless://… hy2://pass@host:20000-40000/… wireguard://… socks5://user:pass@ip:port#落地"></textarea></div>
<div class="fld"><label>名称 · 可选</label><input id="nn" placeholder="留空使用链接内名称"></div></div>
<div id="an_wg" style="display:none">
<div class="fld"><label>粘贴 WireGuard .conf 配置（可选 · 一键自动填入下方）</label><textarea rows="3" class="mono rs-urls" id="wg_conf" spellcheck="false" placeholder="[Interface]&#10;PrivateKey = …&#10;Address = 172.16.0.2/32&#10;[Peer]&#10;PublicKey = …&#10;Endpoint = engage.cloudflareclient.com:2408"></textarea></div>
<div class="row" style="gap:8px"><div class="fld" style="flex:2"><label>Endpoint 主机</label><input id="wg_h" class="mono" placeholder="engage.cloudflareclient.com"></div><div class="fld" style="flex:1"><label>端口</label><input id="wg_pt" type="number" inputmode="numeric" placeholder="2408"></div></div>
<div class="fld"><label>PrivateKey（私钥）</label><input id="wg_priv" class="mono" autocapitalize="off" spellcheck="false"></div>
<div class="fld"><label>PublicKey（对端公钥）</label><input id="wg_pub" class="mono" autocapitalize="off" spellcheck="false"></div>
<div class="row" style="gap:8px"><div class="fld" style="flex:2"><label>内网地址 Address</label><input id="wg_addr" class="mono" placeholder="172.16.0.2/32"></div><div class="fld" style="flex:1"><label>MTU</label><input id="wg_mtu" type="number" inputmode="numeric" value="1280"></div></div>
<div class="row" style="gap:8px"><div class="fld" style="flex:1"><label>Reserved · 可选</label><input id="wg_res" class="mono" placeholder="如 1,2,3"></div><div class="fld" style="flex:1"><label>PresharedKey · 可选</label><input id="wg_psk" class="mono" autocapitalize="off" spellcheck="false"></div></div>
<div class="fld"><label>节点名称</label><input id="wg_n" placeholder="例如：WARP 落地 / 家宽 WG"></div></div>
<div id="an_socks" style="display:none">
<div class="fld"><label>快捷解析（可选）· 粘贴 IP:端口:用户:密码 一键拆分</label><input id="sk_q" class="mono" placeholder="198.51.100.88:1080:user:pass"></div>
<div class="fld"><label>协议</label><div class="seg" id="sk_p"><button data-v="socks5" class="on">SOCKS5</button><button data-v="http">HTTP</button><button data-v="https">HTTPS</button></div></div>
<div class="row" style="gap:8px"><div class="fld" style="flex:2"><label>服务器地址</label><input id="sk_h" class="mono" placeholder="198.51.100.88"></div><div class="fld" style="flex:1"><label>端口</label><input id="sk_pt" type="number" inputmode="numeric" placeholder="1080"></div></div>
<div class="row" style="gap:8px"><div class="fld" style="flex:1"><label>用户名 · 可选</label><input id="sk_u" autocapitalize="off" spellcheck="false"></div><div class="fld" style="flex:1"><label>密码 · 可选</label><input id="sk_pw" autocapitalize="off" spellcheck="false"></div></div>
<div class="fld"><label>节点名称</label><input id="sk_n" placeholder="例如：美国住宅落地"></div></div>
<div class="fld"><label>前置代理（链式落地 · 可选）</label><select id="an_dt">${detourOpts('','')}</select></div>
<p class="mut" style="font-size:11.5px;margin-bottom:8px">支持 hy2（含端口跳跃）/ WireGuard / VLESS / VMess / Trojan / SS / TUIC / AnyTLS / SOCKS5 / HTTP；设置前置代理可实现「机场中转 → 干净落地」。</p>
<div class="btns"><button class="btn pri" id="ok">添加节点</button><button class="btn" id="cn">取消</button></div>`,
 m=>{let mode='link';
  const q=s=>m.querySelector(s);
  q('#cn').onclick=()=>m.remove();
  m.querySelectorAll('#an_t button').forEach(b=>b.onclick=()=>{mode=b.dataset.v;m.querySelectorAll('#an_t button').forEach(x=>x.classList.toggle('on',x==b));q('#an_link').style.display=mode=='link'?'':'none';q('#an_wg').style.display=mode=='wg'?'':'none';q('#an_socks').style.display=mode=='socks'?'':'none'});
  m.querySelectorAll('#sk_p button').forEach(b=>b.onclick=()=>m.querySelectorAll('#sk_p button').forEach(x=>x.classList.toggle('on',x==b)));
  q('#sk_q').oninput=e=>{const ps=e.target.value.trim().split(':');if(ps.length>=2&&/^\d+$/.test(ps[1])){q('#sk_h').value=ps[0];q('#sk_pt').value=ps[1];if(ps[2])q('#sk_u').value=ps[2];if(ps.length>=4)q('#sk_pw').value=ps.slice(3).join(':')}};
  q('#wg_conf').oninput=e=>{
   const kv={};e.target.value.split(/\r?\n/).forEach(raw=>{const ln=raw.replace(/[#;].*$/,'').trim(),i=ln.indexOf('=');if(i>0)kv[ln.slice(0,i).trim().toLowerCase()]=ln.slice(i+1).trim()});
   if(kv.privatekey)q('#wg_priv').value=kv.privatekey;
   if(kv.publickey)q('#wg_pub').value=kv.publickey;
   if(kv.address)q('#wg_addr').value=kv.address;
   if(kv.presharedkey)q('#wg_psk').value=kv.presharedkey;
   if(kv.reserved)q('#wg_res').value=kv.reserved;
   if(kv.mtu&&/^\d+$/.test(kv.mtu))q('#wg_mtu').value=kv.mtu;
   if(kv.endpoint){const m2=kv.endpoint.match(/^(\[[^\]]+\]|[^:]+):(\d+)$/);if(m2){q('#wg_h').value=m2[1].replace(/^\[|\]$/g,'');q('#wg_pt').value=m2[2]}}
  };
  q('#ok').onclick=e=>{
   const detour=q('#an_dt').value;
   let body;
   if(mode=='link')body={link:q('#lk').value,name:q('#nn').value,detour};
   else if(mode=='wg'){
    const h=q('#wg_h').value.trim(),pt=+q('#wg_pt').value||0,priv=q('#wg_priv').value.trim(),pub=q('#wg_pub').value.trim();
    if(!h&&!priv&&q('#wg_conf').value.trim())body={wg_conf:q('#wg_conf').value.trim(),name:q('#wg_n').value.trim(),detour};
    else body={manual:{type:'wireguard',server:h,port:pt,private_key:priv,public_key:pub,address:q('#wg_addr').value.trim(),pre_shared_key:q('#wg_psk').value.trim(),reserved:q('#wg_res').value.trim(),mtu:+q('#wg_mtu').value||1280,name:q('#wg_n').value.trim()},detour};
   }else body={manual:{type:q('#sk_p .on')?.dataset.v||'socks5',server:q('#sk_h').value.trim(),port:+q('#sk_pt').value||0,username:q('#sk_u').value.trim(),password:q('#sk_pw').value,name:q('#sk_n').value.trim()},detour};
   act('/node/add',body,'已添加，正在检测出口',e.target).then(r=>{if(r)m.remove()});
  }})}
function detourSheet(name){const d=nodeBy(name);
 sheet(`<h3>链式代理 · ${esc(name)}</h3>
<p class="mut sm2" style="margin-bottom:10px">为该节点指定前置代理（例如先经「主线路」中转，再连本节点落地）。路由器会自动拦截循环引用。</p>
<div class="fld"><label>前置出站</label><select id="dt_sel">${detourOpts(d.detour||'',name)}</select></div>
<div class="btns"><button class="btn pri" id="dt_ok">保存并生效</button><button class="btn" id="dt_x">取消</button></div>`,m=>{
  m.querySelector('#dt_x').onclick=()=>m.remove();
  m.querySelector('#dt_ok').onclick=e=>act('/node/detour',{name,detour:m.querySelector('#dt_sel').value},'链式代理已保存',e.target).then(r=>{if(r)m.remove()});
 })}
async function shareNodeSheet(name){
 const m=sheet(`<h3>分享节点 · ${esc(name)}</h3><div id="sh_b"><p class="mut sm2" style="padding:14px 0;text-align:center">正在生成标准分享链接…</p></div><div class="btns" id="sh_ft"><button class="btn" id="sh_x">关闭</button></div>`,m=>{m.querySelector('#sh_x').onclick=()=>m.remove()});
 try{
  const r=await A('/node/share',{name});if(!m.isConnected)return;
  const b=m.querySelector('#sh_b'),ft=m.querySelector('#sh_ft'),qr=qrSVG(r.link);
  b.innerHTML=`${qr?`<div class="qr-box">${qr}</div>`:''}<p class="mut sm2" style="margin-bottom:8px">扫码或复制即可导入 Shadowrocket / sing-box / v2rayN 等客户端（含节点密钥，请妥善保管）。</p><textarea id="sh_lk" class="mono rs-urls" rows="3" readonly>${esc(r.link)}</textarea>${r.detour?`<div class="mut sm2" style="margin-top:6px">链式前置：${esc(r.detour)}</div>`:''}`;
  ft.innerHTML=`<button class="btn pri" id="sh_cp">复制分享链接</button><button class="btn" id="sh_x">关闭</button>`;
  trNode(b);trNode(ft);
  ft.querySelector('#sh_x').onclick=()=>m.remove();
  ft.querySelector('#sh_cp').onclick=async()=>{
   try{if(navigator.clipboard)await navigator.clipboard.writeText(r.link);else{const ta=m.querySelector('#sh_lk');ta.select();document.execCommand('copy')}toast('✓ 已复制分享链接')}
   catch(e){const ta=m.querySelector('#sh_lk');ta.select();toast('请长按文本框手动复制')}};
 }catch(e){if(m.isConnected){const b=m.querySelector('#sh_b');b.innerHTML=`<div class="banner bad"><span>生成失败：${esc(e.message)}</span></div>`;trNode(b)}}
}
async function healthSheet(){
 const m=sheet(`<h3>一键网络体检</h3><div id="hc_b"><p class="mut sm2" style="padding:18px 0;text-align:center">正在并发检测国内直连、海外代理、本地 DNS 与内存状态…</p></div><div class="btns" id="hc_ft"><button class="btn" id="hc_x">关闭</button></div>`,m=>{m.querySelector('#hc_x').onclick=()=>m.remove()});
 const run=async()=>{
  const b=m.querySelector('#hc_b'),ft=m.querySelector('#hc_ft');
  b.innerHTML='<p class="mut sm2" style="padding:18px 0;text-align:center">正在并发检测国内直连、海外代理、本地 DNS 与内存状态…</p>';trNode(b);
  try{
   const r=await A('/healthcheck',{});if(!m.isConnected)return;
   const cls={ok:'t-dir',warn:'t-warn',bad:'t-blk'};
   const sym={ok:'✓',warn:'!',bad:'✗'};
   b.innerHTML=`<div class="diag-box" style="margin-top:4px">${(r.items||[]).map(x=>`<div class="diag-row"><span>${esc(x.name)}</span><span class="tag ${cls[x.status]||''}">${sym[x.status]||''} <span>${esc(x.detail)}</span></span></div>`).join('')}</div><p class="mut" style="font-size:11.5px;margin-top:8px">按需并发实测，不增加后台轮询与常驻内存。</p>`;
   ft.innerHTML='<button class="btn pri" id="hc_re">重新体检</button><button class="btn" id="hc_x">关闭</button>';
   trNode(b);trNode(ft);
   ft.querySelector('#hc_x').onclick=()=>m.remove();
   ft.querySelector('#hc_re').onclick=run;
  }catch(e){if(m.isConnected){b.innerHTML=`<div class="banner bad"><span>体检失败：${esc(e.message)}</span></div>`;trNode(b)}}
 };
 run();
}
function editSub(i){const s=i>=0?S.st.subs[i]:{name:'主订阅',url:'',exit:'',auto:'weekly',quota_gb:0};sheet(`<h3>${i>=0?'编辑':'添加'}订阅</h3><div class="fld"><label>名称</label><input id="sn" value="${esc(s.name)}" ${i>=0?'disabled':''}></div><div class="fld"><label>订阅 URL</label><input class="mono" id="su" placeholder="https://" value="${esc(s.url)}"></div><div class="fld"><label>自动更新</label><select id="sa">${Object.entries(AUTO).map(([k,v])=>`<option value="${k}" ${s.auto==k?'selected':''}>${v}</option>`).join('')}</select></div><div class="fld"><label>月流量上限 · GB，不限流量或订阅自带配额可留空</label><input type="number" inputmode="numeric" min="0" id="sq" placeholder="例如 500 或 1000" value="${s.quota_gb||''}"></div><div class="btns"><button class="btn pri" id="ok">保存</button><button class="btn" id="cn">取消</button></div>`,
 m=>{m.querySelector('#cn').onclick=()=>m.remove();m.querySelector('#ok').onclick=e=>act('/sub/save',{index:i,name:m.querySelector('#sn').value,url:m.querySelector('#su').value,auto:m.querySelector('#sa').value,quota_gb:+m.querySelector('#sq').value||0},'已保存',e.target).then(r=>{if(r)m.remove()})})}
async function subUpdate(i,el){const d=await act('/sub/preview',{index:i},null,el);if(!d)return;const L=(a,c,p)=>a.map(x=>`<div class="${c}">${p} ${esc(x)}</div>`).join('');
 const qi=d.info&&(d.info.total?` · 流量 ${fmtB((d.info.up||0)+(d.info.down||0))} / ${fmtB(d.info.total)}`:((d.info.up||0)+(d.info.down||0))>0?` · 已用 ${fmtB((d.info.up||0)+(d.info.down||0))}`:d.info.note?` · ${d.info.note}`:'')||'';
 sheet(`<h3>订阅更新差异</h3><p class="mut sm2" style="margin-bottom:8px">${esc(d.format)} · 共 ${d.total} 个 · +${d.added.length} 新增 · −${d.removed.length} 移除 · ${d.changed.length} 参数变化${qi}</p><div class="diff">${L(d.added,'plus','+')}${L(d.removed,'chg','−')}${L(d.changed,'chg','~')}${d.kept.length?`<div class="mut">= 保留：${esc(d.kept.join('、'))}</div>`:''}${d.pruned.length?`<div class="chg">将从组中移除：${esc(d.pruned.join('、'))}</div>`:''}${d.filtered?.length?`<div class="mut">已过滤 ${d.filtered.length} 个信息条目：${esc(d.filtered.join('、'))}</div>`:''}${(d.warns||[]).map(w=>`<div class="mut">⚠ ${esc(w)}</div>`).join('')}${!d.added.length&&!d.removed.length&&!d.changed.length?'<div class="mut">节点没有变化</div>':''}</div><div class="btns"><button class="btn pri" id="ok">应用</button><button class="btn" id="cn">取消</button></div>`,
 m=>{m.querySelector('#cn').onclick=()=>m.remove();m.querySelector('#ok').onclick=e=>act('/sub/apply',{index:i},'订阅已应用',e.target).then(r=>{if(r)m.remove()})})}
function devMode(d){if(!d)return;if(d.guest&&S.st.guest.direct_only){sheet(`<h3>${esc(dname(d))}</h3><p class="mut">这是访客设备，已开启「访客只允许直连」，不能指定代理。可在 设置 → 访客 里关闭，或把它设为家人。</p><div class="btns"><button class="btn pri" onclick="this.closest('.mask').remove()">知道了</button></div>`);return}
 const cur=d.mode=='global'||d.mode=='intl'?d.mode+':'+(d.group||''):d.mode,opts=[['follow','跟随全局'],['global:','全局代理（'+lab(S.st.main_group)+'）'],['direct','全局直连'],...S.st.groups.filter(g=>g.name!=S.st.main_group).map(g=>['intl:'+g.name,'国内直连，国外走：'+gl(g)]),...S.st.groups.filter(g=>g.name!=S.st.main_group).map(g=>['global:'+g.name,'全部走组（含国内）：'+gl(g)])];
 sheet(`<h3>${esc(dname(d))} · 指定模式</h3><p class="mut sm2" style="margin-bottom:6px">IP ${esc(d.ip)}${d.mac?' · 已绑定 MAC（DHCP 换 IP 自动跟随）':''}</p>${opts.map(([v,n])=>`<label class="opt"><input type="radio" name="dm" value="${esc(v)}" ${cur==v?'checked':''}>${esc(n)}</label>`).join('')}<div class="btns"><button class="btn pri" id="ok">保存</button><button class="btn" id="cn">取消</button></div>`,
 m=>{m.querySelector('#cn').onclick=()=>m.remove();m.querySelector('#ok').onclick=e=>{const v=m.querySelector('input:checked')?.value||'follow',[mode,group]=v.split(':');act('/device/mode',{ip:d.ip,mac:d.mac||'',name:dname(d),mode,group:group||''},'已保存（内核热重载）',e.target).then(r=>{if(!r)return;m.remove();loadConns()})}})}
function diagSheet(){const devs=(S.cx?.devices||[]).filter(d=>d.ip);
 sheet(`<h3>域名路由诊断</h3><p class="mut sm2" style="margin-bottom:10px">输入任意域名或网址，实测路由器 DNS 解析结果、命中规则与实际出口节点。</p>
<div class="fld"><label>域名或网址</label><input id="dg_h" inputmode="url" autocapitalize="off" spellcheck="false" placeholder="如 openai.com / youtube.com / baidu.com"></div>
<div class="fld"><label>模拟来源设备（可选）</label><select id="dg_s"><option value="">路由器默认（跟随全局模式）</option>${devs.map(d=>`<option value="${esc(d.ip)}">${esc(dname(d))} (${esc(d.ip)})</option>`).join('')}</select></div>
<div class="btns"><button class="btn pri" id="dg_go">开始诊断</button><button class="btn" id="dg_x">关闭</button></div><div id="dg_res"></div>`,m=>{
 m.querySelector('#dg_x').onclick=()=>m.remove();
 const run=async()=>{const h=m.querySelector('#dg_h').value.trim();if(!h)return toast('请先输入域名',1);
  const b=m.querySelector('#dg_go');b.disabled=true;b.textContent=trText('诊断中…');
  try{const r=await A('/diagnose',{host:h,src_ip:m.querySelector('#dg_s').value});
   const dr=m.querySelector('#dg_res');dr.innerHTML=`<div class="diag-box">
    <div class="diag-row"><span>目标主机</span><span class="mono"><b>${esc(r.host)}</b></span></div>
    <div class="diag-row"><span>最终去向</span><div>${outTag(r.outbound)}${r.node?` <span class="mut">→</span> <b>${esc(r.node)}</b>`:''}</div></div>
    <div class="diag-row"><span>命中规则</span><span>${esc(r.rule)}</span></div>
    <div class="diag-row"><span>DNS 解析</span><span class="mono">${r.ips&&r.ips.length?esc(r.ips.slice(0,3).join(', '))+' ('+r.dns_ms+' ms)':r.dns_err?'<span style="color:var(--bad)">'+esc(r.dns_err)+'</span>':'—'}</span></div>
    <div class="diag-row"><span>内核直连绕过</span><span>${r.cn_bypass?'<span class="tag t-dir">是 · 绕过内核直发</span>':'<span class="mut">否</span>'}</span></div>
    ${r.skipped_rs&&r.skipped_rs.length?`<div class="mut" style="font-size:11.5px;margin-top:8px">提示：当前可用内存偏低，已跳过大规则集（${esc(r.skipped_rs.join('、'))}），其余规则集已实时匹配。</div>`:`<div class="mut" style="font-size:11.5px;margin-top:8px">已按内核真实路由顺序匹配自定义规则、远程规则集及国内规则。</div>`}
   </div>`;trNode(dr);
  }catch(e){toast('✗ '+e.message,1)}finally{b.disabled=false;b.textContent=trText('开始诊断')}};
 m.querySelector('#dg_go').onclick=run;m.querySelector('#dg_h').onkeydown=e=>{if(e.key=='Enter')run()};setTimeout(()=>m.querySelector('#dg_h').focus(),60)})}
async function unlockSheet(name){const m=sheet(`<h3>解锁快检 · ${esc(name)}</h3><div id="ulk_b"><p class="mut sm2" style="padding:18px 0;text-align:center">正在经该节点探测 11 项 AI 与流媒体解锁状态…</p></div><div class="btns"><button class="btn" id="ulk_x">关闭</button></div>`,m=>{m.querySelector('#ulk_x').onclick=()=>m.remove()});
 try{const r=await A('/node/unlock',{node:name});if(!m.isConnected)return;
  const cls={ok:'t-dir',partial:'t-warn',no:'t-blk',err:''},items=r.items||[];
  const okN=items.filter(x=>x.status=='ok').length;
  const eg=r.egress&&r.egress.ip?`出口 ${esc(r.egress.cc?r.egress.cc+' ':'')}${esc(r.egress.ip)}${r.egress.org?' · '+esc(r.egress.org):''} · `:'';
  const sec=(title,arr)=>arr.length?`<div class="ulk-sec">${title}</div>`+arr.map(x=>`<div class="ulk-row"><b>${esc(x.name)}</b><span class="tag ${cls[x.status]||''}">${esc(x.detail)}</span></div>`).join(''):'';
  const ai=items.filter(x=>x.group=='ai'),med=items.filter(x=>x.group!='ai');
  const ub=m.querySelector('#ulk_b');ub.innerHTML=`<div class="mut sm2" style="margin:-6px 0 8px">${eg}已解锁 ${okN} / ${items.length} 项</div>`+(ai.length?sec('AI 与搜索',ai)+sec('流媒体与影音',med):sec('检测结果',items))+'<p class="mut" style="font-size:11.5px;margin-top:10px">按需实时探测（4 并发限流），测完即释放，不占常驻内存。</p>';trNode(ub);
 }catch(e){if(m.isConnected){const ub=m.querySelector('#ulk_b');ub.innerHTML=`<div class="banner bad"><span>检测失败：${esc(e.message)}</span></div>`;trNode(ub)}}}
function quickRule(dom){const st=S.st,opts=[['direct','以后直连'],...st.groups.map(g=>[g.name,'以后走 '+gl(g)]),['block','拒绝']];
 sheet(`<h3>快捷规则</h3><div class="mono" style="margin-bottom:10px;overflow-wrap:anywhere">${esc(dom)}</div>${opts.map(([o,n])=>`<button class="opt" style="width:100%" data-o="${esc(o)}">${esc(n)}</button>`).join('')}<p class="mut" style="font-size:11.5px;margin-top:8px">添加为「完整域名」规则，放在最前面，立即生效。</p>`,
 m=>m.querySelectorAll('[data-o]').forEach(b=>b.onclick=()=>{const isIP=/^[\d.]+$/.test(dom),r={name:'快捷：'+dom,outbound:b.dataset.o};if(isIP)r.ip_cidr=[dom+'/32'];else r.domain=[dom];
  const rules=[r,...(S.rules||st.rules)];m.remove();act('/rules',{rules},'已添加规则：'+dom).then(x=>{if(x)S.rules=null})}))}
function kickSheet(d){if(!d)return;sheet(`<h3>踢下线 · ${esc(dname(d))}</h3><p class="mut sm2" style="margin-bottom:8px">${esc(d.band||'')} · ${d.signal} dBm。断开 Wi‑Fi，并在下面的时间内拒绝它重新连接（Wi‑Fi 重启后失效）。</p>${[[0,'只断开一次（可马上重连）'],[300,'断开并禁止 5 分钟'],[3600,'断开并禁止 1 小时'],[86400,'断开并禁止 24 小时']].map(([v,n],i)=>`<label class="opt"><input type="radio" name="kb" value="${v}" ${i==1?'checked':''}>${n}</label>`).join('')}<div class="btns"><button class="btn pri dan" id="ok">踢下线</button><button class="btn" id="cn">取消</button></div>`,m=>{m.querySelector('#cn').onclick=()=>m.remove();m.querySelector('#ok').onclick=e=>act('/device/kick',{mac:d.mac,ban_s:+m.querySelector('input:checked').value},dname(d)+' 已踢下线',e.target).then(r=>{if(r!==undefined){m.remove();loadConns()}})})}
const RT=[['domain_suffix','域名后缀','x.com\nfacebook.com','匹配该域名及其所有子域名'],['domain','完整域名','api.openai.com','仅精确匹配填写的域名'],['domain_keyword','关键词','twitter','域名包含该关键词即匹配'],['ip_cidr','IP 段','1.2.3.4\n10.0.0.0/8','单个 IP 自动补全 /32'],['port','端口','443\n8443','按目标端口号匹配'],['source_ip','来源 IP','192.168.1.50','按局域网来源设备 IP 匹配'],['domain_regex','正则','^ad\\..*','按正则表达式匹配域名']];
function ruleSheet(idx){const st=S.st,curList=S.rules||st.rules,edit=idx>=0&&curList[idx],orig=edit?curList[idx]:null;
 const tg=[['direct','直连'],...st.groups.map(g=>[g.name,gl(g)]),['block','拒绝']];
 if(orig&&orig.outbound&&!tg.some(([v])=>v==orig.outbound))tg.push([orig.outbound,orig.outbound]);
 const initTyp=orig?(RT.find(([k])=>orig[k]?.length)?.[0]||RT[0][0]):RT[0][0];
 const initVals=orig&&orig[initTyp]?orig[initTyp].join('\n'):'';
 const initOut=orig?orig.outbound:'direct';
 const initInfo=RT.find(x=>x[0]==initTyp)||RT[0];
 sheet(`<h3>${edit?'编辑规则':'添加规则'}</h3>
<div class="fld"><label>规则名称</label><input id="rn" value="${esc(orig?.name||'')}" placeholder="例如：工作网站直连"></div>
<div class="fld"><label>匹配方式</label><select id="rt">${RT.map(([k,n])=>`<option value="${k}" ${k==initTyp?'selected':''}>${n}</option>`).join('')}</select><div class="mut" id="rth" style="font-size:11.5px;margin-top:5px">${initInfo[3]}</div></div>
<div class="fld"><label>匹配内容 · 每行一个，支持逗号或空格分隔</label><textarea rows="4" class="mono" id="rv" placeholder="${initInfo[2]}" autocapitalize="off" autocorrect="off" spellcheck="false">${esc(initVals)}</textarea></div>
<div class="fld"><label>出站去向</label><div class="tgt" id="ro">${tg.map(([v,n])=>`<button class="chip ${v==initOut?'on':''}" data-v="${esc(v)}">${esc(n)}</button>`).join('')}</div></div>
<div class="set"><div>固定优先<div class="mut sm2">开启后始终最先匹配，全局代理模式下也生效</div></div><div class="sw sm ${orig?.pin?'on':''}" id="rpin"></div></div>
<div class="btns"><button class="btn pri" id="ok">保存并生效</button><button class="btn" id="cn">取消</button></div>`,m=>{
 let typ=initTyp,out=initOut;const q=s=>m.querySelector(s),pinSw=q('#rpin');
 pinSw.onclick=()=>pinSw.classList.toggle('on');
 q('#rt').onchange=e=>{typ=e.target.value;const r=RT.find(x=>x[0]==typ);q('#rth').textContent=trText(r[3]);q('#rv').placeholder=trText(r[2]);if(orig&&orig[typ]?.length)q('#rv').value=orig[typ].join('\n')};
 m.querySelectorAll('#ro button').forEach(b=>b.onclick=()=>{out=b.dataset.v;m.querySelectorAll('#ro button').forEach(x=>x.classList.toggle('on',x==b))});
 q('#cn').onclick=()=>m.remove();
 q('#ok').onclick=e=>{let raw=q('#rv').value.split(/[\n,，\s]+/).map(s=>s.trim()).filter(Boolean),vals=raw;
  if(typ=='ip_cidr'||typ=='source_ip'){vals=raw.map(v=>typ=='ip_cidr'&&!v.includes('/')?v+'/32':v);const re=typ=='ip_cidr'?/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/:/^\d{1,3}(\.\d{1,3}){3}$/;const bad=vals.find(v=>!re.test(v));if(bad){toast('IP 格式不对：'+bad,1);return}}
  else if(typ=='port'){const nums=raw.map(Number);if(nums.some(n=>!Number.isInteger(n)||n<1||n>65535)){toast('端口需为 1–65535 的整数',1);return}vals=[...new Set(nums)]}
  else if(typ!='domain_regex'){vals=raw.map(s=>s.replace(/^https?:\/\//,'').replace(/\/.*$/,'').replace(/^\*\./,'').toLowerCase()).filter(Boolean);const bad=vals.find(v=>!/^[a-z0-9\u00a1-\uffff_.-]+$/.test(v));if(bad){toast('格式不对：'+bad,1);return}}
  if(!vals.length){toast('请填写要匹配的内容',1);return}
  const r=orig?JSON.parse(JSON.stringify(orig)):{};
  if(orig&&typ!=initTyp)delete r[initTyp];
  const nm=q('#rn').value.trim();if(nm)r.name=nm;else delete r.name;
  r.outbound=out;if(pinSw.classList.contains('on'))r.pin=true;else delete r.pin;
  r[typ]=[...new Set(vals)];
  const next=JSON.parse(JSON.stringify(curList));
  if(edit)next[idx]=r;else next.unshift(r);
  act('/rules',{rules:next},edit?'规则已更新并生效':'规则已添加并生效',e.target).then(x=>{if(x){S.rules=null;m.remove();render()}})}})}
function initDrag(){document.querySelectorAll('.dlist').forEach(L=>{if(DG.has(L))return;DG.add(L);
 const start=(row,y)=>{const rows=[...L.children],idx=rows.indexOf(row);if(idx<0)return;const rects=rows.map(r=>r.getBoundingClientRect()),h=rects[idx].height;
  S.dragging={L,row,rows,idx,rects,h,y0:y,to:idx};row.classList.add('lift');L.classList.add('dragging');navigator.vibrate&&navigator.vibrate(12)};
 const move=y=>{const D=S.dragging;if(!D||D.L!==L)return;const dy=y-D.y0;D.row.style.transform=`translateY(${dy}px) scale(1.02)`;const c=D.rects[D.idx].top+D.h/2+dy;let to=D.idx;
  D.rects.forEach((r,i)=>{if(i<D.idx&&c<r.top+r.height/2)to=Math.min(to,i);if(i>D.idx&&c>r.top+r.height/2)to=Math.max(to,i)});const lk=D.rows.findIndex(r=>!r.classList.contains('lock'));if(lk>0)to=Math.max(to,lk);D.to=to;
  D.rows.forEach((r,i)=>{if(r===D.row)return;r.style.transform=i>D.idx&&i<=to?`translateY(${-D.h}px)`:i<D.idx&&i>=to?`translateY(${D.h}px)`:''})};
 const end=()=>{const D=S.dragging;if(!D||D.L!==L)return;D.rows.forEach(r=>r.style.transform='');D.row.classList.remove('lift');L.classList.remove('dragging');S.dragging=null;S.justDragged=1;setTimeout(()=>S.justDragged=0,350);
  if(D.to===D.idx)return;if(L.dataset.rules){const cur=S.rules||S.st.rules,ord=D.rows.map(r=>+r.dataset.n),[x]=ord.splice(D.idx,1);ord.splice(D.to,0,x);const nr=ord.map(i=>cur[i]);if(S.rules){S.rules=nr;render()}else act('/rules',{rules:nr},'规则优先级已保存');return}
  const G=S.st.groups[+L.dataset.gi],m=D.rows.map(r=>r.dataset.n),[x]=m.splice(D.idx,1);m.splice(D.to,0,x);
  if(D.to<D.idx)L.insertBefore(D.row,D.rows[D.to]);else L.insertBefore(D.row,D.rows[D.to].nextSibling);
  [...L.children].forEach((r,i)=>{const p=r.querySelector('.no');if(p)p.textContent=i+1});
  act('/group',{name:G.name,members:m},gl(G)+'：顺序已保存')};
 let tm=null,ty=0,tx=0;
 L.addEventListener('touchstart',e=>{if(e.target.closest('button,.sw,a,input'))return;const row=e.target.closest('.mem,.drow');if(!row||e.touches.length>1)return;const t=e.touches[0];ty=t.clientY;tx=t.clientX;
  const onH=!!e.target.closest('.hdl');clearTimeout(tm);if(onH){e.preventDefault();start(row,ty)}else tm=setTimeout(()=>{tm=null;start(row,ty)},280)},{passive:false});
 L.addEventListener('touchmove',e=>{const t=e.touches[0];if(S.dragging){e.preventDefault();move(t.clientY);return}if(tm&&(Math.abs(t.clientY-ty)>8||Math.abs(t.clientX-tx)>8)){clearTimeout(tm);tm=null}},{passive:false});
 const tend=e=>{clearTimeout(tm);tm=null;if(S.dragging){e.preventDefault();end()}};L.addEventListener('touchend',tend);L.addEventListener('touchcancel',tend);
 L.addEventListener('contextmenu',e=>{if(e.target.closest('.mem,.drow'))e.preventDefault()});
 L.addEventListener('mousedown',e=>{if(e.button||e.target.closest('button,.sw,a,input'))return;const row=e.target.closest('.mem,.drow');if(!row)return;e.preventDefault();const y=e.clientY,onH=!!e.target.closest('.hdl');let on=false;
  const mm=ev=>{if(!on&&(onH||Math.abs(ev.clientY-y)>4)){on=true;start(row,y)}if(on)move(ev.clientY)},mu=()=>{document.removeEventListener('mousemove',mm);document.removeEventListener('mouseup',mu);if(on)end()};
  document.addEventListener('mousemove',mm);document.addEventListener('mouseup',mu)})})}
const MQ=matchMedia('(prefers-color-scheme: dark)');
function theme(t){if(t===undefined)t=document.documentElement.dataset.theme=='dark'?'light':'dark';S.theme=LS.tl_theme=t;document.documentElement.dataset.theme=t=='auto'?(MQ.matches?'dark':'light'):t}
MQ.addEventListener&&MQ.addEventListener('change',()=>{if(S.theme=='auto'){theme('auto');render()}});
function accent(a){S.accent=LS.tl_accent=a;document.documentElement.dataset.accent=a}
function setLang(l){if(l===undefined)l=S.lang=='en'?'zh':'en';S.lang=LS.tl_lang=l=='en'?'en':'zh';document.documentElement.lang=S.lang=='en'?'en':'zh-CN';nav();const v=$('#view');if(v)v.dataset.tab='';if(S.st)render();else head()}
function upLog(force){const b=$('#lgb');if(!b||S.tab!='lg'||document.querySelector('.mask'))return;if(!force&&(S.paused||busyScroll()))return void(S.pend=1);S.pend=0;patch(b,lgBody())}
function busyScroll(){return S.touching||Date.now()-(S.lastScroll||0)<1500||(S.lgv!='dev'&&scrollY>240)}
const MLMIN=30,MLMAX=120;
const ICD={};
function ichW(id,h){return `<div class="ich" data-ic="${id}">${h}</div>`}
const ftm=t=>new Date(t*1e3).toLocaleString('zh-CN',{...tz,month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});
function icNear(d,f){let b=0,bd=9;for(let i=0;i<d.n;i++){const x=Math.abs(d.x(i)-f);if(x<bd){bd=x;b=i}}return b}
function icShow(el,f){const d=ICD[el.dataset.ic];if(!d||!d.n)return icHide();f=Math.max(0,Math.min(1,f));const i=icNear(d,f),x=d.x(i);
 let l=el.querySelector('.ich-l'),t=el.querySelector('.ich-t');if(!l){l=document.createElement('i');l.className='ich-l';t=document.createElement('div');t.className='ich-t';el.append(l,t)}
 l.style.left=(x*100)+'%';t.innerHTML=d.row(i);trNode(t);const w=el.clientWidth,tw=t.offsetWidth,px=x*w;t.style.left=Math.max(0,Math.min(w-tw,px>w/2?px-tw-8:px+8))+'px';S.ic={id:el.dataset.ic,f}}
function icHide(){S.ic=null;document.querySelectorAll('.ich-l,.ich-t').forEach(e=>e.remove())}
function icRe(){if(!S.ic)return;const el=document.querySelector(`.ich[data-ic="${S.ic.id}"]`);if(el)icShow(el,S.ic.f);else S.ic=null}
(()=>{let td=null;const fx=(el,x)=>{const r=el.getBoundingClientRect();return (x-r.left)/(r.width||1)};
 const flushChart=()=>{if(!S.chartDirty)return;S.chartDirty=0;const c=$('#chart');if(c){c.innerHTML=chart();icRe()}};
 document.addEventListener('touchstart',e=>{const el=e.target.closest&&e.target.closest('.ich');if(!el){if(S.ic)icHide();return}if(e.touches.length!=1)return;
  const t=e.touches[0];td={id:el.dataset.ic,x0:t.clientX,y0:t.clientY,t0:Date.now(),mode:0};S.icDrag=1;icShow(el,fx(el,t.clientX))},{passive:true});
 document.addEventListener('touchmove',e=>{if(!td||e.touches.length!=1)return;const t=e.touches[0],dx=t.clientX-td.x0,dy=t.clientY-td.y0;
  if(td.mode===0){if(Math.abs(dx)<5&&Math.abs(dy)<5)return;
   if(Math.abs(dx)>=Math.abs(dy)){td.mode=1;const el=document.querySelector(`.ich[data-ic="${td.id}"]`);if(el)el.classList.add('scrub')}
   else{td.mode=2;S.icDrag=0;icHide();flushChart();return}}
  if(td.mode===1){e.preventDefault();const el=document.querySelector(`.ich[data-ic="${td.id}"]`);if(el)icShow(el,fx(el,t.clientX))}},{passive:false});
 const tend=()=>{if(!td)return;const d=td;td=null;S.icDrag=0;document.querySelectorAll('.ich.scrub').forEach(x=>x.classList.remove('scrub'));
  if(d.mode===1||Date.now()-d.t0>400)icHide();flushChart()};
 document.addEventListener('touchend',tend,{passive:true});
 document.addEventListener('touchcancel',tend,{passive:true});
 document.addEventListener('pointermove',e=>{if(e.pointerType!='mouse')return;const el=e.target.closest&&e.target.closest('.ich');if(el)icShow(el,fx(el,e.clientX));else if(S.ic)icHide()},{passive:true});
 document.addEventListener('pointerdown',e=>{if(e.pointerType!='mouse')return;const el=e.target.closest&&e.target.closest('.ich');if(el)icShow(el,fx(el,e.clientX));else if(S.ic)icHide()},{passive:true});
})();
const mhPts=()=>S.mh&&S.mh.points||[];
const glab=n=>{const g=grp(n);return g?gl(g):n};
function mhGroup(){const p=mhPts(),mg=S.st&&S.st.main_group||S.mh&&S.mh.main_group,has=n=>p.some(x=>(x.g||[]).some(y=>y.g==n));if(mg&&has(mg))return mg;for(let i=p.length-1;i>=0;i--)if(p[i].g&&p[i].g.length)return p[i].g[0].g;return ''}
const dlv=v=>v>0?v+' ms':v==0?'<span class="lat-bad">失败</span>':'未测';
function mhSw(a,b){return (S.mh&&S.mh.switches||[]).filter(e=>e.t>a&&e.t<=b)}
function mhRow(i){const p=mhPts()[i];if(!p)return'';const sw=mhSw(p.t-60,p.t);
 return `<b>${ftm(p.t)}</b><br>内核内存 ${(p.core/1024).toFixed(1)} MB<span class="mut">（Go ${(p.anon/1024).toFixed(1)}）</span><br>可用内存 ${(p.avail/1024).toFixed(0)} MB<br>↓ ${fmtB(p.down)} · ↑ ${fmtB(p.up)}${(p.g||[]).map(g=>`<br>${esc(glab(g.g))}：${esc(g.n)} ${dlv(g.d)}${g.b?`<br><span class="mut">　备用 ${esc(g.b)} ${dlv(g.bd)}</span>`:''}`).join('')}${sw.map(e=>`<br><span class="ich-sw">⇄ ${esc(glab(e.g))}：${esc(e.from)} → ${esc(e.to)}${e.fast?'（快速切换）':''}</span>`).join('')}`}
function mhGeo(){const p=mhPts(),t0=p[0].t,t1=p[p.length-1].t,sp=t1-t0||1;return {p,t0,t1,sp,W:300,H:96,X:t=>(t-t0)/sp*300,f:i=>(p[i].t-t0)/sp}}
function swLines(G,only){return (S.mh.switches||[]).filter(e=>e.t>=G.t0-60&&e.t<=G.t1&&(!only||e.g==only)).map(e=>{const x=G.X(Math.max(G.t0,e.t)).toFixed(1);return `<line x1="${x}" x2="${x}" y1="0" y2="${G.H}" stroke="var(--warn)" stroke-width="1.2" stroke-dasharray="3 3" vector-effect="non-scaling-stroke"/>`}).join('')}
function memChart(){const h=S.mh,p=mhPts();if(p.length<2)return '<p class="mut sm2" style="margin-top:4px">内存曲线：每分钟记一次，运行几分钟后即可显示。</p>';
 const G=mhGeo(),pad=10,mx=Math.max(...p.map(x=>x.core))*1.15||1,Y=v=>G.H-v/mx*(G.H-pad),pk=h.peak,last=p[p.length-1];
 const cPts=p.map(x=>[G.X(x.t),Y(x.core)]),aPts=p.map(x=>[G.X(x.t),Y(x.anon)]);
 const cp=sPath(cPts),ap=sPath(aPts),area=`${cp} L${G.W},${G.H} L0,${G.H} Z`;
 ICD.mem={n:p.length,x:G.f,row:mhRow};
 return `<div><div class="mut mh-h"><span>内核内存</span><span class="mono">现 ${(last.core/1024).toFixed(1)} MB · 可用 ${(last.avail/1024).toFixed(0)} MB</span></div>
${ichW('mem',`<span class="ch-peak">峰值 ${(pk.core/1024).toFixed(1)} MB</span><svg class="mh-svg" viewBox="0 0 ${G.W} ${G.H}" preserveAspectRatio="none"><defs><linearGradient id="g-mem" x1="0" x2="0" y1="0" y2="1"><stop offset="0" style="stop-color:var(--acc);stop-opacity:.2"/><stop offset="1" style="stop-color:var(--acc);stop-opacity:0"/></linearGradient></defs>${gridSvg(G.W,G.H)}${swLines(G)}<path fill="url(#g-mem)" d="${area}"/><path fill="none" stroke="var(--acc)" stroke-width="1.8" vector-effect="non-scaling-stroke" d="${cp}"/><path fill="none" stroke="currentColor" stroke-opacity=".35" stroke-width="1.2" stroke-dasharray="3 2" vector-effect="non-scaling-stroke" d="${ap}"/></svg>`)}
<div class="mut mh-n">峰值 ${(pk.core/1024).toFixed(1)} MB（${ftm(pk.t)}，↓${fmtB(pk.down)} ↑${fmtB(pk.up)}）· 实线总内存，虚线 Go 堆。</div></div>`}
function latChart(){const p=mhPts();if(p.length<2)return '';const mg=mhGroup();
 const v=p.map(x=>(x.g||[]).find(y=>y.g==mg)||null),ds=v.flatMap(g=>g?[g.d,g.bd||0]:[]).filter(d=>d>0);
 if(!mg||!ds.length)return '<div><p class="mut sm2" style="margin-top:8px">节点延迟曲线：看门狗每分钟采样，稍后自动显示。</p></div>';
 const G=mhGeo(),pad=10,maxD=Math.min(Math.max(...ds),3000),mx=maxD*1.18||1,Y=d=>G.H-Math.min(d,mx)/mx*(G.H-pad);
 const seg=(k,attr,fill)=>{const out=[];let c=[];p.forEach((x,i)=>{const d=v[i]?v[i][k]:-1;if(d>0)c.push([G.X(x.t),Y(d)]);else{if(c.length)out.push(c);c=[]}});if(c.length)out.push(c);
  return out.map(c=>{const d=c.length==1?`M${c[0][0].toFixed(1)},${c[0][1].toFixed(1)} l0.5,0`:sPath(c);
   const a=fill&&c.length>1?`<path fill="url(#g-lat)" d="${d} L${c[c.length-1][0].toFixed(1)},${G.H} L${c[0][0].toFixed(1)},${G.H} Z"/>`:'';
   return `${a}<path fill="none" ${attr} vector-effect="non-scaling-stroke" d="${d}"/>`}).join('')};
 const fails=p.map((x,i)=>v[i]&&v[i].d==0?`<rect x="${(G.X(x.t)-.9).toFixed(1)}" y="${G.H-6}" width="1.8" height="6" fill="var(--bad)"/>`:'').join('');
 let li=v.length-1;while(li>0&&!v[li])li--;const lv=v[li],nsw=mhSw(G.t0-60,G.t1).filter(e=>e.g==mg).length;
 ICD.lat={n:p.length,x:G.f,row:mhRow};
 return `<div><div class="mut mh-h"><span>${esc(glab(mg))} 节点延迟</span><span class="mh-now" style="font-variant-numeric:tabular-nums">${lv?esc(lv.n)+' '+dlv(lv.d):''}</span></div>
${ichW('lat',`<span class="ch-peak">${Math.round(maxD)} ms</span><svg class="mh-svg" viewBox="0 0 ${G.W} ${G.H}" preserveAspectRatio="none"><defs><linearGradient id="g-lat" x1="0" x2="0" y1="0" y2="1"><stop offset="0" style="stop-color:var(--ok);stop-opacity:.18"/><stop offset="1" style="stop-color:var(--ok);stop-opacity:0"/></linearGradient></defs>${gridSvg(G.W,G.H)}${swLines(G,mg)}${seg('bd','stroke="currentColor" stroke-opacity=".35" stroke-width="1.2" stroke-dasharray="3 2"',0)}${seg('d','stroke="var(--ok)" stroke-width="1.8"',1)}${fails}</svg>`)}
<div class="mut mh-n"><span style="color:var(--ok)">━</span> 当前　<span>┄</span> 备用　<span style="color:var(--warn)">┆</span> 切换${nsw?' '+nsw+' 次':''}　<span style="color:var(--bad)">▮</span> 失败</div></div>`}
function mhCard(){const p=mhPts(),sp=p.length>1?p[p.length-1].t-p[0].t:0,rng=sp>=3600?'近 '+Math.round(sp/3600)+' 小时':sp>0?'近 '+Math.max(1,Math.round(sp/60))+' 分钟':'';
 return `<div class="card"><h3>内存与节点延迟 <span class="sp"></span><span class="mut" style="font-size:11.5px;font-weight:400">${rng?rng+' · ':''}每分钟采样</span></h3><div class="cols" style="margin-bottom:0">${memChart()}${latChart()}</div><p class="mut" style="font-size:11px;margin-top:8px">滑动或悬停曲线查看明细；仅保存在内存中，最长保留 48 小时。</p></div>`}
function autoCard(){const a=S.st.auto;if(!a)return'';const r=a.ranges,rc=S.st.watchdog.recover||3,sw=(k,on)=>`<div class="sw sm ${on?'on':''}" data-asw="${k}"></div>`,num=(k,key,u)=>`<div class="trail"><input type="number" inputmode="numeric" min="${r[key][0]}" max="${r[key][1]}" id="a_${k}" value="${a[key]}" style="width:64px;text-align:right"><span class="mut sm2">${u}</span></div>`,d=t=>`<div class="mut sm2">${t}</div>`,ce=a.core_err;
 return `<div class="card"><h3>快速故障切换</h3>
<div class="set"><div>快速切换${d('单次探测失败即加快复测，判定时间内过半失败立刻切换')}</div>${sw('fs',a.fast_switch)}</div>
<div class="set"><div>复测间隔${d(`快速复测周期，范围 ${r.fast_retest_s[0]}–${r.fast_retest_s[1]} 秒`)}</div>${num('rt','fast_retest_s','秒')}</div>
<div class="set"><div>判定时间${d(`过半失败即切走，范围 ${r.fast_window_s[0]}–${r.fast_window_s[1]} 秒`)}</div>${num('wd','fast_window_s','秒')}</div>
<div class="set"><div>内核报错即时复测${d(`超时报错成批出现时提前复测${ce&&ce.kicks?' · 已触发 '+ce.kicks+' 次 · '+tfmt(ce.last_kick):''}`)}</div>${sw('ck',a.core_err_kick)}</div>
<div class="set"><div>报错条数${d(`20 秒内触发阈值，范围 ${r.core_err_count[0]}–${r.core_err_count[1]} 条`)}</div>${num('cn','core_err_count','条')}</div>
<div class="set"><div>备用节点也测${d('顺便检测下一顺位备用节点的延迟')}</div>${sw('pb',a.probe_backup)}</div>
<div class="set"><div>换走冷却时间${d(`需连续正常 ${rc} 次且过冷却，范围 ${r.switch_back_min[0]}–${r.switch_back_min[1]} 分钟`)}</div>${num('bm','switch_back_min','分钟')}</div>
<div class="btns"><button class="btn pri" id="a_save">保存切换策略</button></div></div>`}
async function loadMH(){if(S.tab!='ov'||Date.now()-(S.mhAt||0)<55e3)return;S.mhAt=Date.now();try{S.mh=await A('/memhist')}catch(e){}}
async function loadState(){await loadMH();try{S.st=await A('/state');if(S.lv&&S.st.sub_live!==undefined)S.lv.sub_live=S.st.sub_live;if(S.st.rs_jobs)syncRSJobs(S.st.rs_jobs);if(S.tab=='st'&&S.sub=='sys'&&Date.now()-(S.upAt||0)>9e3&&!document.querySelector('.mask'))await loadUp();if(document.querySelector('.mask')||S.dragging||S.icDrag||(S.optEdit&&S.tab=='st')||(S.impEdit&&S.tab=='sb'))head();else if(S.tab=='lg'&&busyScroll()){head();S.pend=1}else render();upHook()}catch(e){}}
async function loadConns(){try{S.cx=await A('/conns');S.cx.conns=S.cx.conns||[];S.cx.devices=S.cx.devices||[];if(S.drawer&&!S.touching)upDrawer();if(document.querySelector('.mask'))return;if(S.tab=='dv'||S.tab=='ov'){if(!S.touching)render()}else if(S.tab=='lg')upLog()}catch(e){}}
async function loadLive(){try{S.lv=await A('/live');if(S.lv.rs_jobs)syncRSJobs(S.lv.rs_jobs);if(S.st&&(S.lv.enabled!=S.st.enabled||S.lv.fallback!=S.st.fallback))loadState();head();const c=$('#chart');if(c){if(S.icDrag)S.chartDirty=1;else{c.innerHTML=chart();trNode(c);icRe()}}if(S.tab=='sb')upSubQuotas()}catch(e){}}
function login(){if($('#login'))return;$('#view').innerHTML='';const m=sheet(`<div id="login"><div class="logo" style="justify-content:center;margin:6px 0 14px"><i></i>TinyLane</div><div class="fld"><label>路由器 root 密码（与 LuCI 相同）</label><input type="password" id="lp" autocomplete="current-password"></div><div class="btns"><button class="btn pri" id="lb">登录</button></div><p class="mut" id="lm" style="font-size:12px;margin-top:8px"></p></div>`,m=>{
 const go=async()=>{try{await A('/login',{password:m.querySelector('#lp').value});m.remove();start()}catch(e){m.querySelector('#lm').textContent=trText(e.message)}};m.querySelector('#lb').onclick=go;m.querySelector('#lp').onkeydown=e=>{if(e.key=='Enter')go()};setTimeout(()=>m.querySelector('#lp').focus(),50)});m.onclick=null}
let timers=[];
addEventListener('scroll',()=>{S.lastScroll=Date.now();if(S.tab=='lg'&&S.pend&&scrollY<=240)setTimeout(()=>{if(!busyScroll())upLog(true)},1600)},{passive:true});
addEventListener('touchstart',()=>{S.touching=1},{passive:true});addEventListener('touchend',()=>{S.touching=0;S.lastScroll=Date.now()},{passive:true});addEventListener('touchcancel',()=>{S.touching=0},{passive:true});
setInterval(()=>{if(S.pend&&S.tab=='lg'&&!busyScroll()){S.pend=0;if(!document.querySelector('.mask'))render()}},1000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&S.st){loadLive();loadState();if(['ov','dv','lg'].includes(S.tab))loadConns();if(S.tab=='sb')syncSubQuota(false)}});
async function start(){timers.forEach(clearInterval);await loadState();loadLive();loadConns();
 timers=[setInterval(()=>{if(!document.hidden)loadLive()},2000),setInterval(()=>{if(!document.hidden)loadState()},10000),setInterval(()=>{if(['ov','dv','lg'].includes(S.tab)&&!document.hidden)loadConns()},3000)]}
$('#thm').onclick=()=>{theme();render()};$('#lng').onclick=()=>setLang();$('#hsw').onclick=()=>togglePower();
initDelegate();theme(S.theme);accent(S.accent);document.documentElement.lang=S.lang=='en'?'en':'zh-CN';nav();head();
(async()=>{const m=/(?:^#|&)sid=([0-9a-f]{32})/.exec(location.hash);if(m)history.replaceState(null,'',location.pathname+location.search);let s={};try{s=await A('/session')}catch(e){}
 if(!s.authed&&m){try{await A('/luci-login',{sid:m[1]});s.authed=true}catch(e){}}
 s.authed?start():login()})();
// M11：检查更新 / 一键更新 / 自检失败自动退回
const UPH={download:1,verify:2,backup:3,restart:3};
async function loadUp(){try{S.up=await A('/update/status');S.upAt=Date.now();S.upOff=0}catch(e){S.upOff=1}return S.up}
function upDot(on){document.querySelectorAll('#tb [data-t=ov],#side [data-t=ov]').forEach(b=>{let d=b.querySelector('.rdot');if(on&&!d){d=document.createElement('i');d.className='rdot';b.appendChild(d)}else if(!on&&d)d.remove()})}
function upHook(){const u=S.st&&S.st.update;if(!u)return;upDot(!!u.dot);if(S.upShown||document.querySelector('.mask'))return;
 if(u.busy||u.result){S.upShown=1;loadUp().then(()=>openUp())}else if(u.popup){S.upShown=1;loadUp().then(()=>{if(S.up&&S.up.newer)openUp('offer')})}}
function mdLite(t){return esc(t).split('\n').map(l=>{if(/^\s*```/.test(l))return'';l=l.replace(/\*\*(.+?)\*\*/g,'<b>$1</b>').replace(/`([^`]+)`/g,'<code>$1</code>');
 if(/^#{1,4}\s/.test(l))return `<div class="un-h">${l.replace(/^#+\s*/,'')}</div>`;if(/^\s{2,}[-*]\s+/.test(l))return `<div class="un-li un-li2">${l.replace(/^\s*[-*]\s+/,'')}</div>`;if(/^\s*[-*]\s+/.test(l))return `<div class="un-li">${l.replace(/^\s*[-*]\s+/,'')}</div>`;return l.trim()?`<div>${l}</div>`:'<div class="un-sp"></div>'}).join('')}
const pubDay=s=>s?new Date(s).toLocaleDateString('zh-CN',{...tz,month:'numeric',day:'numeric'})+' 发布':'';
function upSpace(u){const s=u.space;if(!s||s.mode=='flash')return'';return `<div class="banner ${s.mode=='none'?'bad':'warn'} up-sp"><span>${esc(s.msg)}</span></div>`}
function upOffer(u){const r=u.latest,no=u.space&&u.space.mode=='none',sch=u.scheduled==r.ver;
 return `<h3>有新版本 v${esc(r.ver)}${r.prerelease?' <span class="tag t-warn">测试版</span>':''}</h3><div class="mut up-meta">当前 ${esc(u.cur)} · 下载 ${fmtB(r.gz_size)} · ${pubDay(r.published)}</div>
<div class="up-notes">${r.notes?mdLite(r.notes):'<span class="mut">这个版本没有写更新说明。</span>'}</div>${upSpace(u)}
${r.missing?`<div class="banner bad up-sp"><span>这个版本缺少${esc(r.missing)}，不能自动更新。</span></div>`:''}
<div class="up-btns"><button class="btn pri" data-uo="now" ${no||r.missing?'disabled':''}>立即更新</button><button class="btn" data-uo="${sch?'unsched':'4am'}" ${no||r.missing?'disabled':''}>${sch?'取消 4:00 更新':'今晚 4:00 更新'}</button>
<button class="btn" data-uo="later">稍后</button><button class="btn dan" data-uo="skip">跳过这个版本</button></div>
<p class="mut up-tip">更新时 TinyLane 会重启，网络中断约 5 秒，面板会自动重连；之后自检 3 分钟，没通过会自动退回 ${esc(u.cur)}。</p>`}
function upItems(it,fin){return (it||[]).length?`<div class="up-items">${it.map(x=>{const c=x.skip?'sk':x.ok?'ok':fin?'bad':'wt';return `<div class="${c}"><i>${{sk:'–',ok:'✓',bad:'✗',wt:'…'}[c]}</i><span>${esc(x.name)}</span>${c=='wt'?'<small>还没通过，继续观察</small>':x.detail?`<small>${esc(x.detail)}</small>`:''}</div>`}).join('')}</div>`:''}
function upStep(n,cur,t,sub){const s=n<cur?'done':n==cur?'on':'';return `<div class="up-st ${s}"><i>${n<cur?'✓':n}</i><div><b>${t}</b>${sub?`<small>${sub}</small>`:''}</div></div>`}
function upResult(r){const ok=r.result=='ok'||r.result=='reverted',why=(r.reason||'').replace(/^自检没通过：/,'');
 const t={ok:`已更新到 v${esc(r.to)}，自检通过`,rolled_back:`自检没通过，已退回 v${esc(r.to)}`,rollback_failed:'自检没通过，没能自动退回',reverted:`已退回 v${esc(r.to)}`,revert_failed:'退回没完成',interrupted:'更新被中断'}[r.result]||esc(r.result);
 return `<div class="up-res ${ok?'ok':'bad'}"><div class="up-ic">${ok?'✓':'!'}</div><h3>${t}</h3>${why?`<p class="mut">${r.result=='rolled_back'?'没通过的项：':''}${esc(why)}</p>`:''}
${r.result=='ok'?'<p class="mut">各项自检都通过了。需要时可以在「设置 → 更新」里退回上一版。</p>':''}${r.result=='rolled_back'?'<p class="mut">配置也已恢复成更新前的样子。可以把这个提示截图发给维护者。</p>':''}</div>
<div class="btns"><button class="btn pri" data-uo="ack">好的</button></div>`}
function upProg(u){const j=u.job,tr=u.trial;if(u.result&&!u.result.acked&&(!j||u.result.t>=j.start-5))return upResult(u.result);
 if(j&&j.phase=='error')return `<div class="up-res bad"><div class="up-ic">!</div><h3>更新没完成</h3><p class="mut">${esc(j.err)}</p><p class="mut">当前版本没有变化，可以稍后再试。</p></div><div class="btns"><button class="btn pri" data-uo="ack">好的</button></div>`;
 const rv=(j&&j.kind=='revert')||(tr&&tr.kind=='revert'),ver=tr?(rv?tr.old:tr.new):j?j.ver:'';
 let cur=j?UPH[j.phase]||1:3,sub3=S.upOff?'正在重启，面板会自动重新连上…':'旧版先压缩保存，再换新版并重启（网络中断约 5 秒）',sub4='';
 if(tr&&tr.state=='check'){cur=4;const left=Math.max(0,Math.round(tr.deadline-tr.now-(Date.now()-S.upAt)/1e3));sub4=left>0?`还剩 ${Math.floor(left/60)}:${String(left%60).padStart(2,'0')}`:'最后确认中…'}
 if(tr&&/rollback/.test(tr.state)){cur=4;sub4='自检没通过，正在退回旧版…'}
 if(S.upOff&&cur<3)cur=3;const dl=j&&j.phase=='download'?`${fmtB(j.done)} / ${fmtB(j.total)}`:'';
 const pct=j&&j.total?Math.min(100,Math.round(j.done/j.total*100)):0;
 if(rv)return `<h3>正在退回 v${esc(ver)}</h3>${upStep(1,cur,'下载旧版',j&&j.phase=='download'?dl:'用路由器上保存的上一版时跳过')}${upStep(3,cur,'换回旧版并重启',sub3)}<p class="mut up-tip">完成后面板会自动刷新。</p>`;
 return `<h3>正在更新到 v${esc(ver)}</h3>${upStep(1,cur,'下载',dl)}${cur==1&&j?`<div class="up-bar"><i style="width:${pct}%"></i></div>`:''}${upStep(2,cur,'校验签名和文件')}${upStep(3,cur,'备份并重启',sub3)}${upStep(4,cur,'自检 3 分钟',sub4)}
${cur==4?upItems(tr.items,/rollback/.test(tr.state)):''}${tr&&tr.no_rollback?'<div class="banner bad up-sp"><span>内存里的旧版已丢失，GitHub 上也下载不到；这次自检不过也没法自动退回。</span></div>':''}<p class="mut up-tip">可以关掉这个窗口，更新会在后台继续；自检没通过会自动退回 ${esc(tr?tr.old:u.cur)}。</p>`}
function openUp(mode){const u=S.up;if(!u)return;if(document.getElementById('ups'))return;
 const view=()=>mode=='offer'&&u.newer&&!u.job&&!u.trial?'offer':'prog';
 if(view()=='offer')A('/update/seen',{ver:u.latest.ver}).catch(()=>{});
 const m=sheet(`<div class="grab"></div><div id="ups"></div>`,m=>{const box=m.querySelector('#ups');let tm=null,stop=0;
  const draw=()=>{const u=S.up;const v=mode=='offer'&&u.newer&&!u.job&&!u.trial?'offer':'prog';box.innerHTML=v=='offer'?upOffer(u):upProg(u);trNode(box);box.dataset.v=v;bindUp(m,box);
   const res=box.querySelector('.up-res');if(v=='prog'&&!res&&!stop){clearTimeout(tm);tm=setTimeout(async()=>{if(!m.isConnected)return;await loadUp();if(S.up&&!S.up.job&&!S.up.trial&&!S.up.result)S.up.job={phase:'restart',start:0};draw()},1000)}
   if(res&&S.upOff===0&&S.up.result&&S.up.result.t)loadState()};
  m.upDraw=d=>{mode=d||mode;draw()};m.onclick=e=>{if(e.target!==m)return;stop=1;clearTimeout(tm);if(box.querySelector('[data-uo=ack]'))A('/update/ack',{}).catch(()=>{});else if(box.dataset.v=='prog')toast('更新在后台继续');m.remove()};draw()});
 return m}
function bindUp(m,box){box.querySelectorAll('[data-uo]').forEach(b=>b.onclick=async e=>{e.stopPropagation();const k=b.dataset.uo,v=S.up.latest&&S.up.latest.ver;
 if(k=='later'){m.remove();return}
 if(k=='ack'){await A('/update/ack',{}).catch(()=>{});m.remove();S.upShown=1;await loadUp();loadState();return}
 if(k=='skip'){await act('/update/skip',{ver:v},'已跳过 v'+v+'，下一个版本再提醒',b);m.remove();loadUp().then(render);return}
 if(k=='4am'){const r=await act('/update/start',{ver:v,when:'4am'},'已安排今晚 4:00 更新',b);if(r){S.up=r;m.remove();render()}return}
 if(k=='unsched'){const r=await act('/update/start',{ver:v,when:'cancel'},'已取消 4:00 更新',b);if(r){S.up=r;m.remove();render()}return}
 if(k=='now'){b.disabled=true;try{S.up=await A('/update/start',{ver:v});m.upDraw('prog')}catch(err){toast('✗ '+err.message,1);b.disabled=false}}})}
function updCard(){const u=S.up;if(!u&&!S.upLoading){S.upLoading=1;setTimeout(()=>loadUp().then(()=>{S.upLoading=0;if(S.tab=='st')render()}),0)}if(!u)return `<div class="card"><h3>软件更新</h3><div class="set">当前版本<span class="rov">${esc(S.st.version)}</span></div><p class="mut sm2">读取中…</p></div>`;
 const r=u.latest,busy=u.job&&u.job.phase!='error'||u.trial,pc=u.prev,test=/-/.test(u.cur);
 const line=busy?'正在更新…':u.newer?`有新${r.prerelease?'测试版':'版本'} v${esc(r.ver)}${u.skip==r.ver?' · 已跳过':''}`:r?(test&&r.ver!=u.cur&&!u.beta?`当前为测试版，高于最新正式版 v${esc(r.ver)}`:'已是最新版本'):u.last_check?(u.beta?'暂无可用版本':'暂无正式版'):'尚未检查';
 const ro=v=>`<span class="rov">${v}</span>`;
 const needStableBtn=test&&(!pc||/-/.test(pc.ver));
 const ch=[1,6,12,24].includes(u.check_hours)?u.check_hours:1;
 const chTxt=ch==1?'每小时':ch==24?'每天':'每 '+ch+' 小时';
 return `<div class="card" id="upc"><h3>软件更新</h3><div class="set">当前版本${ro(esc(u.cur))}</div>
<div class="set"><div>${u.beta?'最新可用版本':'最新正式版'}${r&&r.prerelease?' <span class="tag t-warn">测试版</span>':''}<div class="mut sm2">${line}</div></div>${busy?'<button class="btn pri" data-up="prog">查看进度</button>':u.newer?`<button class="btn pri" data-up="open">查看 v${esc(r.ver)}</button>`:ro(r?'v'+esc(r.ver):'—')}</div>
${u.scheduled&&u.newer?`<div class="banner up-sp"><span>已安排今晚 4:00 更新到 v${esc(u.scheduled)}</span><button class="btn" data-up="unsched">取消</button></div>`:''}
<div class="set"><div>上次检查<div class="mut sm2">${u.last_check?ago(u.last_check)+' · ':''}${chTxt}自动检查一次</div></div><button class="btn" data-up="check">检查更新</button></div>
<div class="set-col"><div class="sc-hd">检查频率<div class="mut sm2">支持 ETag 条件缓存，无新版本时不消耗 GitHub API 限额</div></div><div class="seg">${[[1,'每小时'],[6,'6 小时'],[12,'12 小时'],[24,'每天']].map(([h,l])=>`<button data-up="freq" data-h="${h}" class="${ch==h?'on':''}">${l}</button>`).join('')}</div></div>
${u.check_err?`<p class="mut sm2 up-err">${esc(u.check_err)}</p>`:''}
<div class="set"><div>自动更新<div class="mut sm2">凌晨 4:00 自动安装已签名的新版本</div></div><div class="sw ${u.auto?'on':''}" data-up="auto"></div></div>
<div class="set"><div>接收测试版推送<div class="mut sm2">开启后包含 Pre-release 预发布测试版本</div></div><div class="sw ${u.beta?'on':''}" data-up="beta"></div></div>
<div class="set"><div>退回上一版<div class="mut sm2">${pc?`本地备份 v${esc(pc.ver)}`:'从 GitHub 下载上一正式版'}</div></div><button class="btn" data-up="revert" ${busy?'disabled':''}>退回…</button></div>
${needStableBtn?`<div class="set"><div>退回正式版<div class="mut sm2">从 GitHub 下载最新稳定正式版</div></div><button class="btn" data-up="revert_stable" ${busy?'disabled':''}>退回正式版</button></div>`:''}
<p class="mut sm2 up-tip">更新包均经 Ed25519 签名校验，换版后自检 3 分钟，异常自动退回。</p></div>`}
async function handleUpClick(e){const k=e.dataset.up;
 if(k=='check'){const r=await act('/update/check',{},null,e);if(r){S.up=r;toast(r.newer?'有新版本 v'+r.latest.ver:r.latest?'已是最新版本':'暂无可用版本');render();if(r.newer&&!(r.skip==r.latest.ver))openUp('offer')}else loadUp().then(render);return}
 if(k=='open')return openUp('offer');
 if(k=='prog')return openUp();
 if(k=='unsched'){const r=await act('/update/start',{ver:S.up.scheduled,when:'cancel'},'已取消 4:00 更新',e);if(r){S.up=r;render()}return}
 if(k=='freq'){const h=+e.dataset.h;if(!h||S.up?.check_hours==h)return;S.up.check_hours=h;render();const lbl={1:'每小时',6:'每 6 小时',12:'每 12 小时',24:'每天'}[h];const r=await act('/update/interval',{hours:h},'检查频率已改为'+lbl);if(r){S.up=r;render()}else loadUp().then(render);return}
 if(k=='auto'){const nv=!S.up.auto;S.up.auto=nv;e.classList.toggle('on',nv);await act('/update/auto',{on:nv},nv?'已开启凌晨 4:00 自动更新':'已关闭自动更新');await loadUp();render();return}
 if(k=='beta'){const nv=!S.up.beta;S.up.beta=nv;e.classList.toggle('on',nv);const r=await act('/update/beta',{on:nv},nv?'已开启测试版推送':'已关闭测试版推送');if(r)S.up=r;else await loadUp();render();return}
 if(k=='revert'||k=='revert_stable'){const stable=k=='revert_stable';const i=await act('/update/revert',stable?{stable:true}:{},null,e);if(!i)return;
  confirmSheet('退回到 v'+i.ver+'？',i.source=='github'?`将从 GitHub 下载 v${i.ver}（约 ${fmtB(i.gz_size)}），验签通过后替换并保留当前配置。网络将中断约 5 秒。`:'恢复路由器上保存的上一版与旧配置，网络将中断约 5 秒。',
   async()=>{try{S.up=await A('/update/revert',{confirm:true,ver:i.ver,stable});openUp()}catch(err){toast('✗ '+err.message,1)}})}}
