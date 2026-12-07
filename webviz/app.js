// A1-36 shared live logic (SSE events -> panels). Included by every page.
// All DOM writes are guarded: each page only contains a subset of panels.
function $(id){return document.getElementById(id);}
function setT(id,v){const e=$(id);if(e)e.textContent=v;}
// 用 DOM 构建替代 innerHTML：只为静态状态文字加一个着色 span，杜绝注入面
function setSpan(id,text,cls){
  const e=$(id); if(!e) return;
  e.textContent='';
  const s=document.createElement('span');
  if(cls) s.className=cls;
  s.textContent=text;
  e.appendChild(s);
}
function setC(id,v){const e=$(id);if(e)e.className=v;}

// ------------------------------------------------------------------ live state
const S={fwd:0,dec:0,rej:0,target:150,attack:{}};

function setStatus(id,txt,cls){
  const el=$(id); if(!el) return;
  el.textContent=txt;
  el.className='st '+(cls||'off');
}

// 高频遥测下（实测 ~100 条/秒）事件流必须批量刷帧：每条都 appendChild+scrollTop
// 会触发同步布局，几秒内就把页面拖死。聚合到 DocumentFragment，≤300ms 一刷。
const EV_BUF=[]; let EV_FLUSH=null;
function addEvent(ev){
  // Per-page filter: pages may set window.EV_SHOW = new Set([...kinds]).
  if(window.EV_SHOW && !window.EV_SHOW.has(ev.kind)) return;
  if(!$('ev')) return;
  EV_BUF.push(ev);
  if(!EV_FLUSH) EV_FLUSH=setTimeout(flushEvents,300);
}
function flushEvents(){
  EV_FLUSH=null;
  const box=$('ev'); if(!box){ EV_BUF.length=0; return; }
  const frag=document.createDocumentFragment();
  const ts=new Date().toLocaleTimeString('zh-CN',{hour12:false});
  for(const ev of EV_BUF){
    const div=document.createElement('div'); div.className='ln';
    const m=ev.raw.match(/^\[(\w+)\]/);
    const tag=m?`<span class="tag ${m[1]}">${m[1]}</span>`:'';
    div.innerHTML=`<span class="ts">${ts}</span>${tag}${escapeHtml(ev.raw.replace(/^\[\w+\]\s*/,''))}`;
    frag.appendChild(div);
  }
  const nAdded=EV_BUF.length; EV_BUF.length=0;
  box.appendChild(frag);
  while(box.children.length>400) box.firstChild.remove();   // DOM 有界
  box.scrollTop=box.scrollHeight;
  const c=$('ev-count');
  if(c) c.textContent=(+c.textContent.split(' ')[0]+nAdded)+' 条';
}
function escapeHtml(s){return s.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}

function handle(ev){
  if(ev.kind==='snapshot'){ (ev.order||[]).forEach(k=>{const s=(ev.state||{})[k]; if(s) handle(Object.assign({},s,{replay:true})); }); return; }
  if(ev.kind==='telem'){ if(typeof onTelemetry==='function') onTelemetry(ev.fields); return; }
  if(ev.kind==='statustext'){ const p=$('px4-message'); if(p) p.textContent=(ev.groups||[])[0]||ev.raw; }
  if(!ev.replay) addEvent(ev);
  const g=ev.groups||[];
  switch(ev.kind){
    case 'auth_handshake': setT('a-kex','完成'); setC('a-kex','ok'); break;
    case 'auth_connected': setT('a-conn',g[0]); break;
    case 'auth_ok_gcs': case 'auth_ok_term':
      setSpan('auth-big','认证通过','ok');
      setT('a-chal','通过'); setC('a-chal','ok');
      setStatus('st-auth','已认证','on'); break;
    case 'auth_fail': setStatus('st-auth','失败','off'); setSpan('auth-big','认证失败','bad'); break;
    case 'term_handshake': setT('d-kex','完成'); setC('d-kex','ok'); setStatus('st-term','已协商','on'); break;
    case 'sim_sent': setT('d-sim',`${g[0]} hb + ${g[1]} att + ${g[2]} gps → ${g[3]}`); break;
    case 'cloud_resp': setT('c-resp',g[0]); break;
    case 'bridge_open': setStatus('st-tel','链路已建立','on'); break;
    case 'first_ct': setT('wire-hex',g[1]||ev.raw); break;
    case 'forwarded': S.fwd=+g[0]; setT('tel-fwd',S.fwd.toLocaleString('en-US')); break;
    case 'telemetry':
      S.dec=+g[0];
      setT('tel-n',S.dec.toLocaleString('en-US'));
      const bar=$('tel-bar'); if(bar) bar.style.width=Math.min(100,S.dec/S.target*100)+'%';
      setT('tel-last',g[2]);
      if(S.dec>0) setStatus('st-tel','解密中','on');
      try{parseTelemHud(g[2]||'');}catch(_){}
      try{if(typeof onTrackPoint==='function')onTrackPoint(ev);}catch(_){}
      break;
    case 'rejected': S.rej++; setT('tel-rej',S.rej); setC('tel-rej','bad'); break;
    case 'attack_begin': setStatus('st-atk','测试中','on'); break;
    case 'attack_replay': mark('atk-replay','replay',g[0]); break;
    case 'attack_tamper': mark('atk-tamper','tamper',g[0]); break;
    case 'attack_forge': mark('atk-forge','forge',g[0]); break;
    case 'attack_summary':
      if(/全部通过/.test(ev.raw)) setStatus('st-atk','3/3 全部拦截','on'); break;
    case 'attacker_start': setStatus('st-atk','活攻击已串入','on'); break;
    case 'attacker_fwd': break;
    case 'attacker_replay': liveMark('atk-replay'); break;
    case 'attacker_tamper': liveMark('atk-tamper'); break;
    case 'attacker_forge': liveMark('atk-forge'); break;
    case 'upload_start':
      setT('c-file',g[0]); setT('c-plain',(+g[1]).toLocaleString()+' 字节');
      setT('c-sm3',g[2]); setStatus('st-cloud','上传中','on'); break;
    case 'upload_enc':
      setT('c-enc-key',g[0]+' B'); setT('c-enc-ct',(+g[1]).toLocaleString('en-US')+' B'); setT('c-enc-sig',g[2]+' B');
      setT('c-sizes',`${g[0]}B / ${(+g[1]).toLocaleString('en-US')}B / ${g[2]}B`);
      break;
    case 'cloud_verify': setSpan('c-verify','通过（仅验签）','ok'); break;
    case 'cloud_store': setT('c-store',`pkg-${g[0]} · ${(+g[1]).toLocaleString()}B（仅密文）`); break;
    case 'user_list': setT('u-list',`${g[0]} (${(+g[1]).toLocaleString()}B)`); setStatus('st-user','可查询','on'); break;
    case 'user_wrote': setT('u-out',`${g[0]}（${(+g[1]).toLocaleString()} 字节）`); setSpan('u-same','逐字节一致','ok'); setStatus('st-user','完成','on'); break;
    case 'c2_send':
      S.c2=(S.c2||0)+1; setT('c2-n',S.c2);
      setT('c2-last',g[0]+' → '+g[1]);
      setT('c2-state','已建立'); setC('c2-state','ok');
      setStatus('st-c2','C2 在线','on'); break;
    case 'c2_inject': setT('c2-inj',g[0]+' 帧 / '+g[1]+'B'); break;
    case 'c2_drop': setT('c2-last',ev.raw); break;
  }
}
function mark(id,key,val){
  const ok=/已拒绝/.test(val);
  S.attack[key]=ok;   // 先记账：atk-n 计数不依赖本页是否有三行明细元素
  const n=$('atk-n'); if(n) n.textContent=Object.values(S.attack).filter(Boolean).length;
  const el=$(id); if(!el) return;
  el.textContent=val; el.className=ok?'ok':'bad';
}
// 活攻击只是在路径上发了一发，GCS 拒收会走 rejected 计数；这里只标"已发送"，
// 不污染自测 3/3 的计数。
function liveMark(id){
  const el=$(id); if(!el) return;
  el.textContent='已发送'; el.className='ok';
}

// ------------------------------------------------------------------ decrypted-telemetry HUD (gcs C2 panel)
// 解密遥测里的 ATTITUDE / GLOBAL_POSITION_INT / SYS_STATUS / COMMAND_ACK
// （gcs describe() 输出格式）→ C2 面板 HUD 与飞控回执。元素缺失的页面自动跳过。
const ACK_CMD={'MAV_CMD_COMPONENT_ARM_DISARM':'解锁/上锁','MAV_CMD_NAV_TAKEOFF':'起飞','MAV_CMD_NAV_LAND':'降落',
  'MAV_CMD_NAV_RETURN_TO_LAUNCH':'返航','MAV_CMD_DO_SET_MODE':'模式切换','MAV_CMD_DO_FLIGHTTERMINATION':'急停',
  'MAV_CMD_DO_REPOSITION':'重定位'};
const ACK_RES={'ACCEPTED':'已接受','IN_PROGRESS':'执行中','TEMPORARILY_REJECTED':'暂时拒绝','DENIED':'被拒',
  'UNSUPPORTED':'不支持','FAILED':'失败','CANCELLED':'已取消'};
function parseTelemHud(t){
  let m;
  if(m=t.match(/^ATTITUDE roll=(-?[\d.]+) pitch=(-?[\d.]+) yaw=(-?[\d.]+)/)){
    setT('hud-att',(m[1]*57.29578).toFixed(0)+' / '+(m[2]*57.29578).toFixed(0));
    const yawEl=$('hud-yaw');
    // 若 GPI 已给罗盘航向则优先（hud-yaw 有 data-hdg 标记），否则用姿态 yaw
    if(yawEl && !yawEl.dataset.hdg) yawEl.textContent=String(Math.round(((m[3]*57.29578)+360)%360));
    return;
  }
  if(m=t.match(/^GLOBAL_POSITION_INT .*alt=(-?[\d.]+)m(?: rel=(-?[\d.]+)m)?(?: hdg=([\d.]+))?(?: vx=(-?\d+) vy=(-?\d+))?/)){
    const rel=m[2]!=null?parseFloat(m[2]):null;
    const altEl=$('hud-alt');
    if(altEl){
      altEl.textContent=(rel!=null?rel:parseFloat(m[1])).toFixed(1);   // 相对高度优先
      altEl.title='相对高度 '+(rel!=null?rel+' m':'—')+' · 海拔 '+parseFloat(m[1]).toFixed(1)+' m';
    }
    setT('hud-spd',(Math.hypot(+(m[4]||0),+(m[5]||0))/100).toFixed(1));
    if(m[3]!=null){ const yawEl=$('hud-yaw'); if(yawEl){ yawEl.textContent=String(Math.round(parseFloat(m[3]))%360); yawEl.dataset.hdg='1'; } }
    return;
  }
  if(m=t.match(/^SYS_STATUS battery=\d+mV (\d+)%/)){
    const b=$('hud-bat'); if(b){ b.textContent=m[1]; b.className=(+m[1]<30)?'bad':''; }
    return;
  }
  if(t.indexOf('COMMAND_ACK')===0){
    const mc=t.match(/MAV_CMD_(\w+)/), mr=t.match(/MAV_RESULT_(\w+)/);
    const el=$('c2-ack'); if(!el) return;
    const name=mc?ACK_CMD['MAV_CMD_'+mc[1]]||mc[1]:'';
    if(!mr){ el.textContent=(name?name+' · ':'')+'回执（旧格式日志截断）'; el.className='mono warn'; return; }
    const res=mr[1];
    el.textContent=(name?name+' · ':'')+(ACK_RES[res]||res);
    el.className='mono '+(res==='ACCEPTED'?'ok':res==='IN_PROGRESS'?'warn':'bad');
  }
}

// ------------------------------------------------------------------ live/replay/standby pill
// /api/mode 检查 tail 日志新鲜度：6 秒内更新 = 实时链路（飞行器在线）；
// 否则 tail demo.log → 日志回放；tail live-*.log → 基站待命（等待飞行器接入）。
(async function pollMode(){
  const el=$('st-live'); if(!el) return;
  const set=(txt,cls)=>{ el.textContent=txt; el.className='st '+cls; };
  async function tick(){
    try{
      const r=await fetch('/api/mode'); const j=await r.json();
      const demo=(j.logs||[]).some(l=>/demo\.log$/.test(l.name||''));
      set(j.live?'● 实时链路':(demo?'● 日志回放':'● 基站待命'), j.live?'on':'warn');
      // 断流时明确标注（"认证通过"是历史事件，避免被误读为链路仍活跃）
      if(!demo){
        const tel=$('st-tel');
        if(tel && !j.live){
          tel.textContent='数据中断'; tel.className='pill warn';
          tel.title='最近几秒无解密数据：飞行器链路断开或网络中断（基站看护会自动尝试恢复）';
        }else if(tel && j.live && /中断/.test(tel.textContent)){
          tel.textContent='解密中'; tel.className='pill ok'; tel.title='';
        }
      }
    }catch(_){ set('● 链路检测…','off'); }
  }
  tick(); setInterval(tick,4000);
})();

// ------------------------------------------------------------------ SSE
function connect(){
  const es=new EventSource('/events');
  es.onmessage=e=>{ try{ handle(JSON.parse(e.data)); }catch(_){} };
  es.onerror=()=>{ /* EventSource auto-reconnects */ };
}
if($('ev')||$('gl3d')) connect();
setT('src','SSE · /events');

// ------------------------------------------------------------------ view switchers
// .switch > .sw > .swb[data-view] toggles child .view[data-view] visibility.
// Re-measures canvas / three.js views when they become visible (flex layout).
function initSwitchers(){
  const hooks=name=>{
    const v=document.querySelector('.view[data-view="'+name+'"]');
    if(!v) return;
    try{ if(v.querySelector('#gl3d') && window.flightResize) window.flightResize(); }catch(_){}
    try{ if(v.querySelector('#cvMap') && window.drawMap) window.drawMap(); }catch(_){}
    try{ if(v.querySelector('#cvTrack') && window.drawTrack) window.drawTrack(); }catch(_){}
  };
  document.querySelectorAll('.sw').forEach(sw=>{
    const box=sw.parentElement;
    sw.querySelectorAll('.swb').forEach(b=>{
      b.addEventListener('click',()=>{
        if(b.classList.contains('active')) return;
        sw.querySelectorAll('.swb').forEach(x=>x.classList.remove('active'));
        b.classList.add('active');
        box.querySelectorAll('.view').forEach(v=>v.classList.remove('on'));
        const target=box.querySelector('.view[data-view="'+b.dataset.view+'"]');
        if(target) target.classList.add('on');
        hooks(b.dataset.view);
      });
    });
  });
}
if(document.querySelector('.sw')) initSwitchers();

(function(){
  const dronePort='8899', groundPort='8898';
  if(location.port!==dronePort && location.port!==groundPort) return;
  const map={'/index.html':dronePort,'/gcs.html':groundPort,'/monitor.html':groundPort,'/bench.html':groundPort};
  document.querySelectorAll('.sidebar-nav a').forEach(a=>{
    let u; try{ u=new URL(a.getAttribute('href'), location.href); }catch(_){ return; }
    const port=map[u.pathname]; if(!port) return;
    a.href=location.protocol+'//'+location.hostname+':'+port+u.pathname;
  });
})();
