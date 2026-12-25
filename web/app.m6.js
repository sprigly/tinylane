
// ===== M6：远程规则集 · 在线内置源 · 后台下载进度 · 导入 · 高级模式 · 按设备流量 · 访客 Wi‑Fi =====
const UPD={daily:'每天',weekly:'每周',off:'不自动更新'};
const BUPD={1:'每天',7:'每周',30:'每月','-1':'仅手动'};
S.rsJobs=S.rsJobs||{};S.rsJobSeen=S.rsJobSeen||{};
const rsJobOn=j=>j&&['queued','downloading','verifying','applying'].includes(j.stage);
function rsJobStageTxt(j){
 if(!j)return '';
 const mir=j.mirror_tot>1&&j.mirror_idx>0?` (${j.mirror_idx}/${j.mirror_tot})`:'';
 const via=j.via=='proxy'?' · 代理':'';
 if(j.stage=='queued')return '等待下载…';
 if(j.stage=='downloading'){
  if(!j.bytes&&j.pct<0)return '连接中…'+mir+via;
  return (j.pct>=0?`下载中 ${j.pct}%`:'下载中…')+mir+via;
 }
 if(j.stage=='verifying')return '校验规则中…';
 if(j.stage=='applying')return '应用生效中…';
 if(j.stage=='done')return '已完成'+(j.count?`（${j.count} 条）`:'');
 if(j.stage=='error')return '下载失败：'+(j.error||'未知错误');
 return '';
}
function rsJobMeta(j){
 if(!j)return '';
 if(j.stage=='downloading'){
  const sz=j.total>0?`${fmtB(j.bytes)} / ${fmtB(j.total)}`:j.bytes>0?fmtB(j.bytes):'';
  const sp=j.speed_bps>0?fmtR(j.speed_bps):'';
  return [sz,sp].filter(Boolean).join(' · ');
 }
 return '';
}
function rsJobPct(j){
 if(!j)return 0;
 if(j.stage=='done'||j.stage=='error')return 100;
 if(j.stage=='applying')return 98;
 if(j.stage=='verifying')return 95;
 if(j.stage=='queued')return 6;
 if(j.stage=='downloading'){
  if(j.pct>=0)return Math.max(10,Math.min(94,j.pct));
  if(j.bytes>0)return Math.min(92,Math.round(14+78*(1-Math.exp(-j.bytes/65536))));
  return 10;
 }
 return 10;
}
function rsJobHTML(j){
 if(!j)return '';
 const err=j.stage=='error',ok=j.stage=='done';
 const conn=rsJobOn(j)&&(j.stage=='queued'||(j.stage=='downloading'&&!j.bytes&&j.pct<0));
 const w=rsJobPct(j);
 const cls=ok?'ok':err?'bad':conn?'conn':'';
 return `<div class="rs-prog"><div class="rs-bar"><i class="${cls}" style="width:${w}%"></i></div><div class="rs-st"><span${err?' style="color:var(--bad)"':ok?' style="color:var(--ok)"':''}>${esc(rsJobStageTxt(j))}</span><span class="mono mut">${esc(rsJobMeta(j))}</span></div></div>`;
}
function updateRSJobEl(el,j){
 if(!el)return;
 const show=j&&(rsJobOn(j)||j.stage=='error'||(j.stage=='done'&&Date.now()/1000-(j.done_at||0)<6));
 if(!show){if(el.innerHTML){el.innerHTML='';delete el.dataset.has}return}
 const bar=el.querySelector('.rs-bar i'),st=el.querySelector('.rs-st');
 if(!bar||!st){
  el.innerHTML=rsJobHTML(j);trNode(el);el.dataset.has='1';return;
 }
 const err=j.stage=='error',ok=j.stage=='done';
 const conn=rsJobOn(j)&&(j.stage=='queued'||(j.stage=='downloading'&&!j.bytes&&j.pct<0));
 bar.className=ok?'ok':err?'bad':conn?'conn':'';
 bar.style.width=rsJobPct(j)+'%';
 const s0=st.children[0],s1=st.children[1];
 if(s0){s0.style.color=err?'var(--bad)':ok?'var(--ok)':'';s0.textContent=trText(rsJobStageTxt(j))}
 if(s1){s1.textContent=rsJobMeta(j)}
}
let rsPollT=null;
function syncRSJobs(list){
 if(!Array.isArray(list))return;
 let anyOn=false,needReload=false;
 list.forEach(j=>{
  const prev=S.rsJobs[j.id];
  S.rsJobs[j.id]=j;
  if(rsJobOn(j))anyOn=true;
  const sig=j.id+'|'+j.done_at+'|'+j.stage;
  if((j.stage=='done'||j.stage=='error')&&j.done_at&&!S.rsJobSeen[sig]){
   S.rsJobSeen[sig]=1;
   if(prev&&rsJobOn(prev)){
    needReload=true;
    if(j.stage=='done')toast(`✓ 规则集「${j.name}」已更新${j.count?'（'+j.count+' 条）':''}`);
    else toast(`✗ 规则集「${j.name}」下载失败：${j.error||''}`,1);
   }
  }
 });
 if(anyOn&&!rsPollT)rsPollT=setInterval(pollRSJobs,250);
 else if(!anyOn&&rsPollT){clearInterval(rsPollT);rsPollT=null}
 patchRSJobs();
 if(needReload)loadState();
}
async function pollRSJobs(){
 if(document.hidden)return;
 try{const r=await A('/ruleset/jobs');syncRSJobs(r.jobs||[])}catch(e){}
}
function patchRSJobs(){
 document.querySelectorAll('[data-rsj]').forEach(el=>updateRSJobEl(el,S.rsJobs[el.dataset.rsj]));
 document.querySelectorAll('[data-rsbtn]').forEach(b=>{
  const on=rsJobOn(S.rsJobs[b.dataset.rsbtn]);
  b.disabled=on;
  const want=trText(on?'下载中…':'更新');
  if(b.textContent!==want)b.textContent=want;
 });
 if(S.rsSheetWatch)S.rsSheetWatch();
}
async function startRSUpdate(kind,target,btn){
 try{
  if(btn)btn.disabled=true;
  const path=kind=='builtin'?'/rulesets/update':'/ruleset/update';
  const body=kind=='builtin'?{target:target||'',async:true}:{name:target,async:true};
  const r=await A(path,body);
  const jobs=r.jobs||(r.job?[r.job]:[]);
  if(jobs.length)syncRSJobs(jobs);
  toast('已开始后台下载规则集');
 }catch(e){toast('✗ '+e.message,1);if(btn)btn.disabled=false}
}
function rsCard(){const st=S.st,rs=st.rulesets||{},list=st.rule_sets||[];
 const blist=(st.builtin_rulesets&&st.builtin_rulesets.length)?st.builtin_rulesets:['geosite-cn.srs','geoip-cn.srs'].map(f=>({file:f,urls:[],default_urls:[],custom:false,updated:rs[f]||0,size:0,update_days:7}));
 const bRow=b=>{
  const id='builtin:'+b.file,j=S.rsJobs[id],on=rsJobOn(j);
  const u0=(b.urls&&b.urls[0])||'';
  const uNote=b.urls&&b.urls.length>1?`（共 ${b.urls.length} 个源）`:'';
  const cyc=BUPD[String(b.update_days||7)]||`每 ${b.update_days} 天`;
  const jh=j&&(on||j.stage=='error'||(j.stage=='done'&&Date.now()/1000-(j.done_at||0)<6))?rsJobHTML(j):'';
  return `<div class="set rsrow" data-k="brs${esc(b.file)}"><div><div class="row" style="gap:6px;flex-wrap:wrap"><b>${esc(b.file)}</b><span class="tag">内置</span><span class="tag t-dir">直连</span>${b.custom?'<span class="tag t-px">自定义源</span>':''}</div>${u0?`<div class="mut sm2" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(u0)}</div>`:''}<div class="mut sm2">${b.size?fmtB(b.size)+' · ':''}${cyc}${uNote?' · '+uNote:''} · 上次 ${b.updated?tfmt(b.updated):'—'}</div></div><div class="rowbtns trail"><button class="btn" data-brsu="${esc(b.file)}" data-rsbtn="${esc(id)}" ${on?'disabled':''}>${on?'下载中…':'更新'}</button><button class="btn" data-brse="${esc(b.file)}">编辑</button></div><div data-rsj="${esc(id)}">${jh}</div></div>`;
 };
 const cRow=(r,i)=>{
  const id='custom:'+r.name,j=S.rsJobs[id],on=rsJobOn(j);
  const jh=j&&(on||j.stage=='error'||(j.stage=='done'&&Date.now()/1000-(j.done_at||0)<6))?rsJobHTML(j):'';
  const mv=list.length>1?`<span class="gmv" style="margin-left:0"><button class="btn" data-rsmv="${i},-1" ${i==0?'disabled':''} title="上移优先级" aria-label="上移">↑</button><button class="btn" data-rsmv="${i},1" ${i==list.length-1?'disabled':''} title="下移优先级" aria-label="下移">↓</button></span>`:'';
  return `<div class="set rsrow ${r.disabled?'off-c':''}" data-k="rs${esc(r.name)}"><div><div class="row" style="gap:6px;flex-wrap:wrap"><b>${esc(r.name)}</b>${outTag(r.outbound)}${r.loaded?'':on?'<span class="tag t-warn">下载中</span>':'<span class="tag t-blk">未加载</span>'}</div><div class="mut sm2" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.url)}</div><div class="mut sm2">${r.format=='source'?'JSON 源格式':'.srs 二进制'} · ${r.count?r.count+' 条':'—'}${r.has_ip?' · 含 IP 段':''} · ${UPD[r.update]||r.update} · 上次 ${esc(r.updated||'从未')}</div>${r.last_error&&!on?`<div class="sm2" style="color:var(--bad)">✗ ${esc(r.last_error)}</div>`:''}</div><div class="rowbtns trail" style="flex-wrap:wrap;justify-content:flex-end">${mv}<div class="sw sm ${r.disabled?'':'on'}" data-rson="${i}" title="启用或停用"></div><button class="btn" data-rsu="${i}" data-rsbtn="${esc(id)}" ${on?'disabled':''}>${on?'下载中…':'更新'}</button><button class="btn" data-rse="${i}">编辑</button></div><div data-rsj="${esc(id)}">${jh}</div></div>`;
 };
 return `<div class="card"><h3>规则集 <span class="sp"></span><button class="btn soft" data-a="rsadd">＋ 添加规则集</button></h3>
<div class="list">${blist.map(bRow).join('')}${list.map(cRow).join('')}</div>
<p class="mut sm2" style="margin-top:8px">自定义规则集排在「自定义规则」之后、国内直连之前；固定规则永远最先匹配。支持后台下载并实时显示进度，定时更新于 04:00–06:00 执行。</p>
<div class="btns"><button class="btn" data-a="rsupd">更新内置规则集</button></div></div>`}
function builtinRSSheet(file){
 const blist=S.st?.builtin_rulesets||[];
 const item=blist.find(x=>x.file==file)||{file,urls:[],default_urls:[],update_days:7};
 const defs=item.default_urls&&item.default_urls.length?item.default_urls:item.urls||[];
 const cur=(item.urls&&item.urls.length?item.urls:defs).join('\n');
 const isIP=file=='geoip-cn.srs';
 const mcx=isIP?'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs':'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs';
 const days=String(item.update_days||7);
 sheet(`<h3>编辑内置规则集 · ${esc(file)}</h3>
<p class="mut sm2" style="margin-bottom:10px">支持自定义在线 .srs 链接或自建加速镜像（每行一个，按顺序自动兜底尝试）。下载后会用内核解析器校验，失败自动保留旧文件。</p>
<div class="fld"><label>快捷预设</label><div class="presets"><button class="chip" id="br_def">恢复默认多镜像</button><button class="chip" id="br_mcx">MetaCubeX 优先</button></div></div>
<div class="fld"><label>在线 .srs 链接（每行一个，留空则恢复默认）</label><textarea id="br_u" class="mono rs-urls" rows="5" spellcheck="false" autocapitalize="off" placeholder="https://…/${esc(file)}">${esc(cur)}</textarea></div>
<div class="fld"><label>内置规则自动更新</label><div class="seg" id="br_d">${[['1','每天'],['7','每周'],['30','每月'],['-1','仅手动']].map(([k,v])=>`<button data-v="${k}" class="${days==k?'on':''}">${v}</button>`).join('')}</div></div>
<div id="rs_sprog"></div>
<div class="btns" id="rs_btns"><button class="btn pri" id="br_go">保存并更新</button><button class="btn" id="br_sv">仅保存</button><button class="btn" id="br_x">取消</button></div>`,m=>{
  const close=()=>{S.rsSheetWatch=null;m.remove()};
  m.querySelector('#br_x').onclick=close;
  m.querySelectorAll('#br_d button').forEach(b=>b.onclick=()=>m.querySelectorAll('#br_d button').forEach(x=>x.classList.toggle('on',x==b)));
  m.querySelector('#br_def').onclick=()=>{const c=loadPresetCache();const u=(c&&c.builtin&&c.builtin[file]&&c.builtin[file].length)?c.builtin[file]:defs;m.querySelector('#br_u').value=u.join('\n')};
  m.querySelector('#br_mcx').onclick=()=>{const rest=defs.filter(x=>x!=mcx);m.querySelector('#br_u').value=[mcx,...rest].join('\n')};
  const submit=async(dl,btn)=>{
   const urls=m.querySelector('#br_u').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
   const ud=+(m.querySelector('#br_d .on')?.dataset.v||'7');
   btn.disabled=true;
   try{
    const j=await A('/rulesets/builtin/save',{file,urls,update_days:ud,download:dl});
    if(!dl){toast('✓ 已保存内置规则集源');close();await loadState();render();return}
    if(j&&j.job){
     syncRSJobs([j.job]);
     watchSheetJob(m,j.job.id,()=>submit(true,btn));
    }else{close();await loadState();render()}
   }catch(er){toast('✗ '+er.message,1);btn.disabled=false}
  };
  m.querySelector('#br_go').onclick=e=>submit(true,e.target);
  m.querySelector('#br_sv').onclick=e=>submit(false,e.target);
 });
}
function watchSheetJob(m,jobId,onRetry){
 const box=m.querySelector('#rs_sprog'),btns=m.querySelector('#rs_btns');
 if(!box||!btns)return;
 let closed=false;
 const close=()=>{closed=true;S.rsSheetWatch=null;m.remove()};
 const draw=()=>{
  if(closed||!m.isConnected){S.rsSheetWatch=null;return}
  const j=S.rsJobs[jobId];
  if(!j)return;
  let wrap=box.querySelector('.rs-sprog');
  if(!wrap){box.innerHTML='<div class="rs-sprog"></div>';wrap=box.querySelector('.rs-sprog')}
  updateRSJobEl(wrap,j);
  const mode=rsJobOn(j)?'on':j.stage;
  if(btns.dataset.m!==mode){
   btns.dataset.m=mode;
   if(mode=='on'){
    btns.innerHTML=`<button class="btn pri" id="rs_bg">转到后台下载</button>`;trNode(btns);
    btns.querySelector('#rs_bg').onclick=()=>{toast('已转入后台下载，完成后自动生效');close();render()};
   }else if(mode=='done'){
    btns.innerHTML=`<button class="btn pri" id="rs_done">完成</button>`;trNode(btns);
    btns.querySelector('#rs_done').onclick=close;
    setTimeout(()=>{if(!closed&&m.isConnected)close()},650);
   }else if(mode=='error'){
    btns.innerHTML=`<button class="btn pri" id="rs_re">重试下载</button><button class="btn" id="rs_cl">关闭</button>`;trNode(btns);
    btns.querySelector('#rs_cl').onclick=close;
    btns.querySelector('#rs_re').onclick=e=>onRetry&&onRetry(e.target);
   }
  }
 };
 S.rsSheetWatch=draw;
 draw();
}
// 在线规则集预设目录：优先拉取 GitHub 在线清单（浏览器 localStorage 缓存 6 小时，零路由器常驻内存），离线时优雅回落精简兜底。
const RS_FALLBACK=[
 {g:'去广告',g_en:'Adblock',lbl:'秋风轻量',lbl_en:'AWAvenue',name:'全屋去广告（秋风）',url:'https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Singbox.json',fmt:'source',out:'block',upd:'daily',tip:'约 31 KB（秋风规则），极省内存',tip_en:'~31 KB (AWAvenue), ultra-light'},
 {g:'去广告',g_en:'Adblock',lbl:'精简 62KB',lbl_en:'Lite 62KB',name:'全屋去广告（精简）',url:'https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblocksingboxlite.srs',fmt:'binary',out:'block',upd:'daily',tip:'约 62 KB .srs（adblockfilters 精简版，每日构建）',tip_en:'~62 KB .srs (adblockfilters Lite, daily)'},
 {g:'AI 与开发',g_en:'AI & Dev',lbl:'AI 全家桶',lbl_en:'All AI',name:'AI 服务（全量）',url:'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ai-!cn.srs',fmt:'binary',out:'_alt',upd:'weekly',tip:'约 2.4 KB .srs，涵盖 ChatGPT / Claude / Gemini 等',tip_en:'~2.4 KB .srs for ChatGPT, Claude, Gemini, etc.'},
 {g:'流媒体影音',g_en:'Media',lbl:'YouTube',lbl_en:'YouTube',name:'YouTube',url:'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/youtube.srs',fmt:'binary',out:'_main',upd:'weekly',tip:'约 1.2 KB .srs，匹配 YouTube 视频与 CDN',tip_en:'~1.2 KB .srs for YouTube'}
];
function loadPresetCache(){
 try{const o=JSON.parse(LS.tl_rs_presets||'null');if(o&&Array.isArray(o.presets)&&o.presets.length)return o}catch(e){}
 return null;
}
function savePresetCache(o){try{LS.tl_rs_presets=JSON.stringify(o)}catch(e){}}
async function fetchOnlinePresets(force){
 const cur=loadPresetCache();
 if(!force&&cur&&Date.now()-(cur.at||0)<6*3600e3)return {...cur,from:'cache'};
 try{
  const r=await A('/ruleset/presets');
  if(r&&r.source=='online'&&Array.isArray(r.presets)&&r.presets.length){
   const obj={at:Date.now(),updated:r.updated||'',builtin:r.builtin||{},presets:r.presets};
   savePresetCache(obj);
   return {...obj,from:'online'};
  }
  return cur?{...cur,from:'stale',err:r?.error||''}:{presets:RS_FALLBACK,from:'offline',err:r?.error||''};
 }catch(e){
  return cur?{...cur,from:'stale',err:e.message}:{presets:RS_FALLBACK,from:'offline',err:e.message};
 }
}
function rsSheet(i){const st=S.st,r=i>=0?st.rule_sets[i]:{name:'',url:'',outbound:st.main_group,update:'weekly',format:''};
 const altGrp=(st.groups.find(g=>g.name!=st.main_group)||st.groups[0])?.name||st.main_group;
 const initCache=loadPresetCache();
 let presets=initCache?initCache.presets:RS_FALLBACK,curPg=0;
 const isEn=()=>S.lang=='en';
 const pGrpName=p=>isEn()&&p.g_en?p.g_en:p.g;
 const pLbl=p=>isEn()&&p.lbl_en?p.lbl_en:p.lbl;
 const pTip=p=>isEn()&&p.tip_en?p.tip_en:trText(p.tip||'');
 sheet(`<h3>${i>=0?'编辑规则集':'添加规则集'}</h3>
${i<0?`<div class="fld"><div class="row" style="margin-bottom:6px"><label style="margin:0">常用预设</label><span class="sp"></span><span class="mut" id="rsp_src" style="font-size:11.5px"></span><button type="button" class="btn ghost" id="rsp_ref" style="height:24px;font-size:11.5px;padding:0 6px">刷新</button></div><div class="seg p-seg" id="rpg"></div><div class="presets" id="rpl" style="margin-top:8px"></div><div class="mut sm2" id="rsp_tip" style="margin-top:5px"></div></div>`:''}
<div class="fld"><label>名称</label><input id="rn" maxlength="40" value="${esc(r.name)}" placeholder="如：Netflix"></div>
<div class="fld"><label>URL（.srs 二进制或 sing-box 源格式 .json，支持自建镜像）</label><input id="ru" inputmode="url" autocapitalize="off" spellcheck="false" value="${esc(r.url)}" placeholder="https://…/geosite-netflix.srs"></div>
<div class="fld"><label>去向</label><select id="ro">${outOpts(r.outbound)}</select></div>
<div class="fld"><label>格式</label><div class="seg" id="rf">${[['','自动'],['binary','.srs'],['source','.json']].map(([k,v])=>`<button data-v="${k}" class="${(r.format||'')==k?'on':''}">${v}</button>`).join('')}</div></div>
<div class="fld"><label>自动更新</label><div class="seg" id="rp">${Object.entries(UPD).map(([k,v])=>`<button data-v="${k}" class="${r.update==k?'on':''}">${v}</button>`).join('')}</div></div>
${i>=0?`<div class="set"><div>启用</div><div class="sw sm ${r.disabled?'':'on'}" id="ren"></div></div>`:''}
<p class="mut sm2">保存后自动开始下载并实时显示进度，可随时转入后台下载；选「拒绝」时会在 DNS 层直接拦截广告。</p>
<div id="rs_sprog"></div>
<div class="btns" id="rs_btns"><button class="btn pri" id="rs_ok">保存并下载</button>${i>=0?'<button class="btn dan" id="rs_del">删除</button>':''}<button class="btn" id="rs_x">取消</button></div>`,m=>{
  const segv=id=>m.querySelector('#'+id+' .on')?.dataset.v??'';
  m.querySelectorAll('#rf button,#rp button').forEach(b=>b.onclick=()=>{b.parentNode.querySelectorAll('button').forEach(x=>x.classList.toggle('on',x==b))});
  if(i<0){
   const rpg=m.querySelector('#rpg'),rpl=m.querySelector('#rpl'),tip=m.querySelector('#rsp_tip'),srcEl=m.querySelector('#rsp_src'),refBtn=m.querySelector('#rsp_ref');
   const drawPresets=(list,srcTxt)=>{
    presets=list&&list.length?list:RS_FALLBACK;
    const grps=[];presets.forEach(p=>{if(!grps.some(x=>x.k==p.g))grps.push({k:p.g,lbl:pGrpName(p)})});
    if(curPg>=grps.length)curPg=0;
    rpg.innerHTML=grps.map((g,gi)=>`<button type="button" data-pg="${gi}" class="${gi==curPg?'on':''}">${esc(g.lbl)}</button>`).join('');
    const drawChips=()=>{
     const gk=grps[curPg]?.k||'';
     rpl.innerHTML=presets.map((p,pi)=>p.g==gk?`<button type="button" class="chip" data-rsp="${pi}">${esc(pLbl(p))}</button>`:'').join('');
     rpl.querySelectorAll('[data-rsp]').forEach(b=>b.onclick=()=>{const p=presets[+b.dataset.rsp];
      rpl.querySelectorAll('[data-rsp]').forEach(x=>x.classList.toggle('on',x==b));
      m.querySelector('#rn').value=p.name;m.querySelector('#ru').value=p.url;
      m.querySelector('#ro').value=p.out=='_alt'?altGrp:p.out=='_main'?st.main_group:p.out;
      m.querySelectorAll('#rf button').forEach(x=>x.classList.toggle('on',x.dataset.v==(p.fmt||'')));
      if(p.upd)m.querySelectorAll('#rp button').forEach(x=>x.classList.toggle('on',x.dataset.v==p.upd));
      if(tip)tip.textContent=pTip(p)});
    };
    rpg.querySelectorAll('button').forEach(b=>b.onclick=()=>{curPg=+b.dataset.pg;rpg.querySelectorAll('button').forEach(x=>x.classList.toggle('on',x==b));drawChips();if(tip)tip.textContent=''});
    drawChips();
    if(srcEl&&srcTxt!=null)srcEl.textContent=trText(srcTxt);
   };
   const syncOnline=async force=>{
    if(refBtn)refBtn.disabled=true;
    if(srcEl)srcEl.textContent=trText('在线同步中…');
    const res=await fetchOnlinePresets(force);
    if(!m.isConnected)return;
    if(refBtn)refBtn.disabled=false;
    const lbl=res.from=='online'||res.from=='cache'?`在线库 · ${res.presets.length} 项`:res.from=='stale'?`离线缓存 · ${res.presets.length} 项`:`内置兜底 · ${res.presets.length} 项`;
    drawPresets(res.presets,lbl);
    if(force&&res.from=='online')toast(`✓ 已同步在线规则集预设（${res.presets.length} 项）`);
    else if(force&&res.err)toast(`⚠ 在线同步失败：${res.err}`,1);
   };
   drawPresets(presets,initCache?`在线库 · ${presets.length} 项`:'在线同步中…');
   if(refBtn)refBtn.onclick=()=>syncOnline(true);
   syncOnline(false);
  }
  const en=m.querySelector('#ren');if(en)en.onclick=()=>en.classList.toggle('on');
  m.querySelector('#rs_x').onclick=()=>{S.rsSheetWatch=null;m.remove()};
  const doSave=async btn=>{
   const rs={name:m.querySelector('#rn').value.trim(),url:m.querySelector('#ru').value.trim(),outbound:m.querySelector('#ro').value,update:segv('rp')||'weekly',format:segv('rf'),disabled:en?!en.classList.contains('on'):false};
   btn.disabled=true;
   try{
    const j=await A('/ruleset/save',{rs,old_name:i>=0?r.name:'',async:true});
    if(j&&j.job){
     await loadState();
     syncRSJobs([j.job]);
     watchSheetJob(m,j.job.id,()=>startRSUpdate('custom',rs.name));
    }else{
     toast(j&&j.warn?'⚠ '+j.warn:'✓ 已保存',!!(j&&j.warn));
     S.rsSheetWatch=null;m.remove();await loadState();render();
    }
   }catch(er){toast('✗ '+er.message,1);btn.disabled=false}
  };
  m.querySelector('#rs_ok').onclick=e=>doSave(e.target);
  const dl=m.querySelector('#rs_del');if(dl)dl.onclick=()=>{S.rsSheetWatch=null;m.remove();confirmSheet('删除规则集「'+r.name+'」？','引用它的路由规则会一起去掉，内核热重载一次。',()=>act('/ruleset/delete',{name:r.name},'已删除'))}})}

// ---- 导入 ----
function importSheet(){sheet(`<h3>导入</h3><p class="mut sm2" style="margin-bottom:10px">支持：TinyLane 配置（整份替换）· Clash / mihomo YAML · sing-box JSON · 分享链接 / Base64 订阅 · Clash 规则行 · 域名列表。先预览，确认后才应用。</p>
<div class="seg" id="isrc" style="margin-bottom:10px"><button data-v="file" class="on">文件</button><button data-v="url">URL</button><button data-v="text">粘贴</button></div>
<div id="i_file" class="fld"><input type="file" id="if" accept=".json,.yaml,.yml,.txt,.conf,.list"></div>
<div id="i_url" class="fld" style="display:none"><input id="iu" inputmode="url" autocapitalize="off" spellcheck="false" placeholder="https://…"></div>
<div id="i_text" class="fld" style="display:none"><textarea id="it" rows="7" class="mono" spellcheck="false" placeholder="粘贴配置、链接或规则"></textarea></div>
<div class="btns"><button class="btn pri" id="i_pv">预览</button><button class="btn" id="i_x">取消</button></div><div id="i_res"></div>`,m=>{
 const pick=v=>{m.querySelectorAll('#isrc button').forEach(b=>b.classList.toggle('on',b.dataset.v==v));['file','url','text'].forEach(k=>m.querySelector('#i_'+k).style.display=k==v?'':'none')};
 m.querySelectorAll('#isrc button').forEach(b=>b.onclick=()=>pick(b.dataset.v));
 m.querySelector('#i_x').onclick=()=>m.remove();
 m.querySelector('#i_pv').onclick=async e=>{const src=m.querySelector('#isrc .on').dataset.v;let body={};
  if(src=='file'){const f=m.querySelector('#if').files[0];if(!f)return toast('先选择文件',1);if(f.size>2e6)return toast('文件超过 2 MB',1);body.text=await f.text()}
  else if(src=='url'){body.url=m.querySelector('#iu').value.trim();if(!body.url)return toast('填写 URL',1)}else{body.text=m.querySelector('#it').value;if(!body.text.trim())return toast('内容为空',1)}
  const b=e.target;b.disabled=true;b.textContent=trText('解析中…');let p;try{p=await A('/import/preview',body)}catch(er){toast('✗ '+er.message,1);b.disabled=false;b.textContent=trText('预览');return}b.disabled=false;b.textContent=trText('重新预览');
  const AC={add:'新增',same:'已存在',rename:'重名→改名',replace:'替换'};
  const ir=m.querySelector('#i_res');ir.innerHTML=`<div class="card inset" style="margin-top:12px"><h3>${esc(p.kind)}</h3>${(p.summary||[]).map(x=>`<div class="sm2">• ${esc(x)}</div>`).join('')}${(p.warns||[]).map(x=>`<div class="sm2" style="color:var(--warn)">⚠ ${esc(x)}</div>`).join('')}
${p.nodes.length?`<div class="list" style="margin-top:8px;max-height:30vh;overflow:auto">${p.nodes.map(n=>`<div class="set"><div style="min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(n.name)} ${ptag(n.type)}</div><span class="mut sm2">${AC[n.action]||n.action}</span></div>`).join('')}</div>`:''}
${p.rules.length?`<div class="sm2 mut" style="margin-top:8px">规则：${p.rules.map(r=>esc(r.name)).join('、')}</div>${p.need_target?`<div class="fld" style="margin-top:8px"><label>「代理」类规则走哪个组</label><select id="itg">${outOpts(S.st.main_group)}</select></div>`:''}`:''}
<div class="btns"><button class="btn pri" id="i_ap">确认导入</button></div></div>`;trNode(ir);
  m.querySelector('#i_ap').onclick=async ev=>{const tg=m.querySelector('#itg');const j=await act('/import/apply',{token:p.token,target:tg?tg.value:''},null,ev.target);if(j){toast(j.nodes_added!=null?`✓ 新增 ${j.nodes_added} 个节点、${j.rules_added} 条规则`:'✓ 配置已替换');m.remove();render()}}}})}

// ---- 高级模式 ----
async function rawSheet(){let r;try{r=await A('/raw')}catch(e){return toast('✗ '+e.message,1)}
 sheet(`<h3>高级模式 · 原始配置</h3><div class="seg" id="rv" style="margin-bottom:10px"><button data-v="cfg" class="on">TinyLane 配置（可编辑）</button><button data-v="sb">生成的 sing-box（只读）</button></div>
<textarea id="rt" class="mono code" spellcheck="false" autocapitalize="off" autocorrect="off" rows="16">${esc(r.text)}</textarea>
<div id="r_msg" class="sm2" style="margin-top:8px"></div>
<p class="mut sm2">密钥已用 ******** 代替，保存时自动还原。应用后有 90 秒确认期：没点「保留」会自动恢复原配置。固定规则和远程运维链路受保护，这里删不掉。</p>
<div class="btns"><button class="btn" id="r_ck">校验</button><button class="btn pri" id="r_ap">校验并应用</button><button class="btn" id="r_x">关闭</button></div>`,m=>{
 const ta=m.querySelector('#rt'),msg=m.querySelector('#r_msg');let cur='cfg',edit=r.text;
 m.querySelectorAll('#rv button').forEach(b=>b.onclick=()=>{if(cur=='cfg')edit=ta.value;cur=b.dataset.v;m.querySelectorAll('#rv button').forEach(x=>x.classList.toggle('on',x==b));ta.value=cur=='cfg'?edit:r.singbox;ta.readOnly=cur!='cfg';m.querySelector('#r_ck').disabled=m.querySelector('#r_ap').disabled=cur!='cfg'});
 const show=(ok,t)=>{msg.style.color=ok?'var(--ok)':'var(--bad)';msg.innerHTML=t;trNode(msg)};
 m.querySelector('#r_x').onclick=()=>m.remove();
 m.querySelector('#r_ck').onclick=async()=>{try{const j=await A('/raw/check',{text:ta.value});show(1,'✓ 校验通过：'+j.summary.map(esc).join('；'))}catch(e){show(0,'✗ '+esc(e.message))}};
 m.querySelector('#r_ap').onclick=async()=>{try{await A('/raw/apply',{text:ta.value})}catch(er){return show(0,'✗ '+er.message)}m.remove();toast('已应用，请在 90 秒内确认');await loadState();render()}})}
function rawBanner(){const t=S.st?.raw_pending;if(!t)return'';const left=Math.max(0,Math.round(t-Date.now()/1e3));return `<div class="banner warn" data-k="rawpend"><div style="flex:1">高级模式改动已应用，<b>${left}</b> 秒内不确认会自动恢复原配置。</div><button class="btn pri" data-a="rawok">保留</button><button class="btn" data-a="rawundo">撤销</button></div>`}

// ---- 访客 ----
function guestCard(){const st=S.st,g=st.guest,w=st.guest_wifi||{},j=st.guest_job||{};
 return `<div class="card"><h3>访客</h3><div class="list">
<div class="set"><div>访客只允许直连<div class="mut sm2">访客设备不走代理，也不能被指定节点</div></div><div class="sw sm ${g.direct_only?'on':''}" data-gd></div></div>
<div class="set"><div>访客 Wi‑Fi<div class="mut sm2">${w.enabled?`「${esc(w.ssid)}」· ${w.band=='2g'?'2.4 GHz':w.band=='5g'?'5 GHz':'2.4 + 5 GHz'} · ${esc(w.subnet)}${w.applied?' · '+esc(w.applied)+' 生效':''}`:'独立名称与密码，与家庭局域网及后台完全隔离'}${j.running?'<br><b>'+esc(j.msg)+'</b>':j.msg?'<br>'+esc(j.msg):''}</div></div><button class="btn" data-a="gwifi">${w.enabled?'设置':'开启'}</button></div>
<div class="set"><div>新设备默认算访客<div class="mut sm2">开启后新连入设备自动设为访客，现有设备记为家人</div></div><div class="sw sm ${g.new_device_default?'on':''}" data-a="gnew"></div></div>
<div class="set"><div>已标记访客<div class="mut sm2">在「设备」页通过「更多」切换访客 / 家人</div></div><span class="mut">${(g.macs||[]).length} 台</span></div></div></div>`}
function gwifiSheet(){const w=S.st.guest_wifi||{},rnd=()=>{const a='abcdefghjkmnpqrstuvwxyz23456789';let s='';crypto.getRandomValues(new Uint32Array(10)).forEach(x=>s+=a[x%a.length]);return s};
 sheet(`<h3>访客 Wi‑Fi</h3>
<div class="fld"><label>名称（SSID）</label><input id="gs" maxlength="32" value="${esc(w.ssid||'TinyLane-Guest')}"></div>
<div class="fld"><label>密码（8–63 位）</label><div class="row"><input id="gk" autocapitalize="off" spellcheck="false" value="${esc(w.key||rnd())}"><button class="btn" id="gr">随机</button></div></div>
<div class="fld"><label>频段</label><div class="seg" id="gb">${[['both','2.4 + 5 GHz'],['2g','2.4 GHz'],['5g','5 GHz']].map(([k,v])=>`<button data-v="${k}" class="${(w.band||'both')==k?'on':''}">${v}</button>`).join('')}</div></div>
<p class="mut sm2">应用时 Wi‑Fi 会重启一次（所有设备断开约 10–30 秒后自动重连）。路由器会自检主 Wi‑Fi 和远程运维链路，任一项没恢复就自动撤回。</p>
<div class="btns"><button class="btn pri" id="g_on">${w.enabled?'保存并应用':'开启'}</button>${w.enabled?'<button class="btn dan" id="g_off">关闭访客 Wi‑Fi</button>':''}<button class="btn" id="g_x">取消</button></div>`,m=>{
 m.querySelector('#gr').onclick=()=>m.querySelector('#gk').value=rnd();
 m.querySelectorAll('#gb button').forEach(b=>b.onclick=()=>m.querySelectorAll('#gb button').forEach(x=>x.classList.toggle('on',x==b)));
 m.querySelector('#g_x').onclick=()=>m.remove();
 const go=on=>async e=>{const wifi={enabled:on,ssid:m.querySelector('#gs').value.trim(),key:m.querySelector('#gk').value,band:m.querySelector('#gb .on').dataset.v};const j=await act('/guest/wifi',{wifi},null,e.target);if(j){m.remove();render();toast(on?'正在开启访客 Wi‑Fi…':'正在关闭访客 Wi‑Fi…');pollGuest()}};
 m.querySelector('#g_on').onclick=go(true);const off=m.querySelector('#g_off');if(off)off.onclick=go(false)})}
function pollGuest(){let n=0;const t=setInterval(async()=>{n++;try{const j=await A('/guest/wifi');if(!j.running||n>60){clearInterval(t);await loadState();if(j.msg)toast(j.msg,!j.msg.startsWith('OK'))}}catch(e){if(n>60)clearInterval(t)}},3000)}

setInterval(()=>{const b=document.querySelector('[data-k=rawpend] b');if(b&&S.st?.raw_pending){b.textContent=Math.max(0,Math.round(S.st.raw_pending-Date.now()/1e3))}},1000);
// ---- iOS 大标题折叠（事件驱动，不再定时空转轮询）----
(()=>{const hd=document.querySelector('header');let on=null;
 const up=()=>{const s=scrollY>28;if(s!==on){on=s;hd.classList.toggle('scrolled',s)}if(s)syncTitle()};
 addEventListener('scroll',up,{passive:true})})();
