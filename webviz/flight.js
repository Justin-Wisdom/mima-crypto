// A1-36 flight view (portal page only): 3D + map + HUD + control.
// Requires app.js (setStatus) loaded before this file.
// ================================================================ FLIGHT VIEW
const FL = {
  target:{roll:0,pitch:0,yaw:0,x:0,y:0,z:0,alt:0,lat:0,lon:0,gs:0,bat:null,armed:false,mode:'?',connected:false},
  disp:{roll:0,pitch:0,yaw:0,x:0,y:0,z:0,rel_alt:0},
  track:[], home:null, goal:null, have3d:false,mapCampus:false,mapDirty:false,mapView:null
};

function onTelemetry(f){
  if(!f) return;
  const now=performance.now();
  const wasConnected=!!FL.target.connected;
  FL.lastTelemetry=now;
  Object.assign(FL.target, f);
  if((f.lat||f.lon)) FL.home={lat:f.lat,lon:f.lon,x:f.x||0,y:f.y||0};
  // record track in NED x/y (meters)
  if(f.x!==undefined && (FL.target.lat||FL.target.lon)){
    const last=FL.track[FL.track.length-1];
    if(!last || Math.hypot(f.x-last[0], f.y-last[1])>0.15){
      FL.track.push([f.x,f.y]); if(FL.track.length>2000) FL.track.shift();
    }
  }
  // HUD 最多 10Hz：50Hz 全量刷 DOM 会把弱机器拖死
  if(now-(FL.lastHud||0)>100 || !!f.connected!==wasConnected){ FL.lastHud=now; updateHUD(FL.target); }
  FL.mapDirty=true;
}
function updateHUD(f){
  const d=x=>x.toFixed(2);
  document.getElementById('h-roll').textContent=d(f.roll)+' rad';
  document.getElementById('h-pitch').textContent=d(f.pitch)+' rad';
  document.getElementById('h-yaw').textContent=d(f.yaw)+' rad';
  document.getElementById('h-alt').textContent=(f.rel_alt||0).toFixed(1)+' m';
  document.getElementById('h-gs').textContent=(f.groundspeed||0).toFixed(1)+' m/s';
  document.getElementById('h-bat').textContent=(f.bat==null?'—':f.bat+' %');
  document.getElementById('h-ned').textContent=`
${(f.x||0).toFixed(1)} / ${(f.y||0).toFixed(1)} m`;
  document.getElementById('h-armed').innerHTML=f.armed?'<span class="ok">ARMED</span>':'<span class="muted">disarmed</span>';
  document.getElementById('h-mode').textContent=f.mode||'?';
  setStatus('fl-conn', f.connected?'已连接':'未连接', f.connected?'on':'off');
  updatePilotLimits(f);
  document.querySelectorAll('[data-mode]').forEach(b=>{const active=b.dataset.mode===(f.mode||'').replaceAll('.','_');b.classList.toggle('selected',active);b.setAttribute('aria-pressed',String(active));});
}

// ---- controls -> POST /api/c2（加密 C2：页面 -> gcs --qgc-in -> terminal -> 飞控）
const PILOT={direction:null,epoch:0,request:null,timer:null,boost:false,key:null,speedMode:'manual',cruise:1.5};
const pilotNames={forward:'前进',backward:'后退',strafe_left:'左移',strafe_right:'右移',turn_left:'左转',turn_right:'右转',up:'上升',down:'下降',hold:'悬停'};
// 手动: -1 => 飞控默认巡航(按手柄操作走, 不定速); 自动: 用「确定」提交的定速; 极速: 飞控上限.
function pilotSpeed(){return PILOT.boost?Number(document.getElementById('pilot-speed').max):(PILOT.speedMode==='auto'?PILOT.cruise:-1);}
function speedLabel(){return PILOT.boost?('极速 '+Number(document.getElementById('pilot-speed').max).toFixed(1)+' m/s'):(PILOT.speedMode==='auto'?('自动定速 '+PILOT.cruise.toFixed(1)+' m/s'):'手动 · 飞控默认');}
function updatePilotSpeed(){
  document.getElementById('pilot-speed-value').textContent=Number(document.getElementById('pilot-speed').value).toFixed(1)+' m/s';
  document.getElementById('pilot-boost').setAttribute('aria-pressed',String(PILOT.boost));
  const note=document.getElementById('pilot-mode-note'); if(note)note.textContent=speedLabel();
  const act=document.getElementById('pilot-actual'); if(act)act.textContent='目标 '+speedLabel()+' · 实测 '+(FL.target.groundspeed||0).toFixed(1)+' m/s';
  document.querySelectorAll('[data-speedmode]').forEach(b=>{const on=b.dataset.speedmode===PILOT.speedMode;b.classList.toggle('selected',on);b.setAttribute('aria-pressed',String(on));});
}
function applyCruise(){PILOT.cruise=Number(document.getElementById('pilot-speed').value);const r=document.getElementById('pilot-readout');if(r&&PILOT.speedMode==='auto')r.textContent='定速已确定 '+PILOT.cruise.toFixed(1)+' m/s';updatePilotSpeed();}
function updatePilotLimits(f){const limits=f.speed_limits,slider=document.getElementById('pilot-speed'),boost=document.getElementById('pilot-boost');const ready=!!(limits?.ready&&Number.isFinite(limits.horizontal)&&limits.horizontal>=.5);slider.disabled=boost.disabled=!ready;
  if(ready){slider.max=String(limits.horizontal);slider.step='0.1';slider.value=String(Math.min(Number(slider.value),limits.horizontal));document.getElementById('pilot-limit').textContent='飞控上限 '+limits.horizontal.toFixed(1)+' m/s（'+(limits.horizontal*3.6).toFixed(1)+' km/h）'+(limits.model_hold_speed?' · SIH 保高极速约 '+limits.model_hold_speed.toFixed(1)+' m/s':'')+' · 上升 '+limits.up.toFixed(1)+' / 下降 '+limits.down.toFixed(1)+' m/s';}
  else{PILOT.boost=false;document.getElementById('pilot-limit').textContent='—';}
  updatePilotSpeed();
  const flightReady=!!(f.connected&&f.armed&&f.rel_alt>=.5);if(PILOT.ready!==flightReady&&!PILOT.direction&&!PILOT.request)document.getElementById('pilot-readout').textContent=flightReady?'就绪':'—';PILOT.ready=flightReady;
}
// 摇杆按钮不直连飞控：每次下发一条「相对定点」指令，走 gcs 加密 C2。
// 树莓派侧 vfc 支持 DO_REPOSITION（COMMAND_INT），但不接收 yaw，故左右转明确禁用。
const PILOT_STEP=5.0;                       // 每次相对位移（米）
const PILOT_UNSUPPORTED={turn_left:'左转',turn_right:'右转'};
function pilotTarget(direction){
  const T=FL.target,yaw=T.yaw||0,step=PILOT_STEP;
  let dn=0,de=0,dalt=0;
  if(direction==='forward'){dn=Math.cos(yaw)*step;de=Math.sin(yaw)*step;}
  else if(direction==='backward'){dn=-Math.cos(yaw)*step;de=-Math.sin(yaw)*step;}
  else if(direction==='strafe_left'){dn=Math.sin(yaw)*step;de=-Math.cos(yaw)*step;}
  else if(direction==='strafe_right'){dn=-Math.sin(yaw)*step;de=Math.cos(yaw)*step;}
  else if(direction==='up'){dalt=2.0;}
  else if(direction==='down'){dalt=-2.0;}
  const lat=T.lat+dn/111320.0;
  const lon=T.lon+de/(111320.0*Math.cos(T.lat*Math.PI/180));
  const alt=Math.max(0.5,Math.min(30,(T.rel_alt||0)+dalt));
  const label=direction==='up'?'上升 2 m':direction==='down'?'下降 2 m':pilotNames[direction]+' '+step.toFixed(0)+' m';
  return {lat,lon,alt,label};
}
async function sendPilot(direction){
  const readout=document.getElementById('pilot-readout');
  if(PILOT_UNSUPPORTED[direction]){
    readout.textContent=PILOT_UNSUPPORTED[direction]+'未接入加密 C2（飞控不接收 yaw 指令）';
    readout.style.color='#ffb5a7';return false;
  }
  const request=(async()=>{
    try{
      const target=direction==='hold'?null:pilotTarget(direction);
      const body=direction==='hold'?{action:'loiter',params:{}}:{action:'goto',params:{lat:target.lat,lon:target.lon,alt:target.alt}};
      const r=await fetch('/api/c2',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      const response=await r.json();
      const ok=!!response.ok;
      readout.textContent=ok?(direction==='hold'?'悬停 · 已加密下发':target.label+' · 已加密下发'):(response.error||'操作失败');
      readout.style.color=ok?'#90e4ca':'#ffb5a7';return ok;
    }catch(e){readout.textContent='连接中断，停止发送手柄指令';return false;}
  })();
  PILOT.request=request;try{return await request;}finally{if(PILOT.request===request)PILOT.request=null;}
}
function startPilot(direction){
  if(PILOT.direction||PILOT.request||FL.controlPending)return;
  if(PILOT_UNSUPPORTED[direction]){document.getElementById('pilot-readout').textContent=PILOT_UNSUPPORTED[direction]+'未接入加密 C2（飞控不接收 yaw 指令）';return;}
  if(!FL.target.connected||!FL.target.armed||FL.target.rel_alt<.5){document.getElementById('pilot-readout').textContent='需先解锁起飞';return;}
  PILOT.direction=direction;const epoch=++PILOT.epoch;
  document.querySelectorAll('[data-pilot]').forEach(b=>b.classList.toggle('held',b.dataset.pilot===direction));
  async function tick(){
    if(epoch!==PILOT.epoch||PILOT.direction!==direction)return;
    if(!FL.target.armed||!FL.target.connected){stopPilot(false);return;}
    const ok=await sendPilot(direction);
    if(!ok){stopPilot(false);return;}
    if(epoch===PILOT.epoch)PILOT.timer=setTimeout(tick,900);
  }tick();
}
async function stopPilot(hold=true){
  const active=!!PILOT.direction;PILOT.direction=null;PILOT.key=null;PILOT.epoch++;clearTimeout(PILOT.timer);
  document.querySelectorAll('[data-pilot]').forEach(b=>b.classList.remove('held'));
  if(!active)return;
  if(PILOT.request)await PILOT.request;
  if(hold&&FL.target.connected&&FL.target.armed&&FL.target.rel_alt>=.5)await sendPilot('hold');
}
document.querySelectorAll('[data-pilot]').forEach(b=>{
  b.addEventListener('pointerdown',e=>{if(e.button!==0)return;e.preventDefault();b.setPointerCapture(e.pointerId);startPilot(b.dataset.pilot);});
  ['pointerup','pointercancel','lostpointercapture'].forEach(type=>b.addEventListener(type,()=>stopPilot()));
  b.addEventListener('click',e=>{if(e.detail===0){startPilot(b.dataset.pilot);setTimeout(()=>stopPilot(),650);}});
});
document.getElementById('pilot-speed').oninput=updatePilotSpeed;
document.getElementById('pilot-boost').onclick=()=>{PILOT.boost=!PILOT.boost;updatePilotSpeed();};
document.querySelectorAll('[data-speedmode]').forEach(b=>b.onclick=()=>{PILOT.speedMode=b.dataset.speedmode;updatePilotSpeed();});
document.getElementById('speed-apply').onclick=applyCruise;
async function requestHold(){if(PILOT.direction)await stopPilot();else if(!PILOT.request)await sendPilot('hold');}
document.getElementById('pilot-hold').onclick=requestHold;
const pilotKeys={w:'forward',s:'backward',a:'turn_left',d:'turn_right',q:'strafe_left',e:'strafe_right',r:'up',f:'down'};
window.addEventListener('keydown',e=>{
  if(document.getElementById('flight').style.display==='none'||e.ctrlKey||e.altKey||e.metaKey||/INPUT|TEXTAREA|SELECT/.test(e.target.tagName))return;
  const key=e.key.toLowerCase();
  if(key==='shift'&&FL.target.speed_limits?.ready){PILOT.boost=true;updatePilotSpeed();return;}
  if(key===' '){e.preventDefault();requestHold();return;}
  if(pilotKeys[key]){e.preventDefault();if(!e.repeat&&!PILOT.direction){startPilot(pilotKeys[key]);PILOT.key=key;}}
});
window.addEventListener('keyup',e=>{if(e.key==='Shift'){PILOT.boost=false;updatePilotSpeed();}if(e.key.toLowerCase()===PILOT.key)stopPilot();});
window.addEventListener('blur',()=>{PILOT.boost=false;updatePilotSpeed();stopPilot();});
document.addEventListener('visibilitychange',()=>{if(document.hidden)stopPilot();});
const C2_MODES={POSCTL:'posctl',ALTCTL:'altctl',AUTO_LOITER:'loiter',AUTO_RTL:'rtl'};
function waitState(pred,ms=2500){return new Promise(res=>{const t0=performance.now();(function step(){if(pred()){res(true);return;}if(performance.now()-t0>ms){res(false);return;}setTimeout(step,120);})();});}
function stateAfter(action){
  const T=FL.target;
  if(action==='arm')return ()=>!!T.armed;
  if(action==='disarm')return ()=>!T.armed;
  if(action==='takeoff')return ()=>(T.rel_alt||0)>0.4;
  if(action==='land')return ()=>(T.rel_alt||0)<0.4;
  const m=String(T.mode||'');
  if(action==='loiter')return ()=>m.includes('LOITER');
  if(action==='rtl')return ()=>m.includes('RTL');
  if(action==='posctl')return ()=>m.toUpperCase().includes('POSCTL');
  if(action==='altctl')return ()=>m.toUpperCase().includes('ALTCTL');
  return null;
}
async function control(action, params){
  if(PILOT.direction||PILOT.request){await stopPilot();if(PILOT.request)await PILOT.request;}
  if(FL.controlPending) return;
  const st=document.getElementById('ctl-status');
  const modeName=(params&&params.name)?String(params.name).toUpperCase():null;
  if(action==='mode'){
    if(modeName==='AUTO_MISSION'){st.textContent='AUTO_MISSION 未接入加密 C2 通道';st.className='pill bad';return;}
    if(!C2_MODES[modeName]){st.textContent='未知模式 '+modeName;st.className='pill bad';return;}
    action=C2_MODES[modeName];
  }
  const isGoto=(action==='goto');
  if((isGoto||action==='takeoff') && (!Number.isFinite(params.alt)||params.alt<0.5||params.alt>30)){st.textContent='目标高度需为 0.5–30 米';st.className='pill bad';document.getElementById('ctl-alt').focus();return;}
  FL.controlPending=true;
  document.querySelectorAll('#flight [data-act],#flight [data-mode]').forEach(b=>b.disabled=true);
  st.textContent='发送 '+action+'…';
  try{
    const body=JSON.stringify({action, params:isGoto?{alt:params.alt,lat:params.lat,lon:params.lon}:params||{}});
    const r=await fetch('/api/c2',{method:'POST',headers:{'Content-Type':'application/json'},body});
    const j=await r.json();
    if(!j.ok){ st.textContent='失败: '+(j.error||'?'); st.className='pill bad'; return; }
    const pred=stateAfter(action);
    let confirmed=false;
    if(pred) confirmed=await waitState(()=>pred());
    st.textContent=(action+' · ')+(confirmed?'飞控已确认':'已加密下发，等待飞控状态');
    st.className='pill ok';
    if(action==='goto'){FL.goal=j.ok?params.localGoal:null;drawMap();}
  }catch(e){ st.textContent='网络错误'; st.className='pill bad';if(action==='goto'){FL.goal=null;drawMap();} }
  finally{FL.controlPending=false;document.querySelectorAll('#flight [data-act],#flight [data-mode]').forEach(b=>b.disabled=false);}
}
document.querySelectorAll('.btn[data-act]').forEach(b=>b.onclick=()=>{
  const a=b.dataset.act;
  if(a==='takeoff') control('takeoff',{alt:parseFloat(document.getElementById('ctl-alt').value)});
  else control(a);
});
document.querySelectorAll('.btn[data-mode]').forEach(b=>b.onclick=()=>control('mode',{name:b.dataset.mode}));

// ---- top-down map (Canvas 2D)
function drawMap(){
  const cv=document.getElementById('cvMap'); if(!cv) return;
  const mapHeight=FL.mapCampus?760:520;if(cv.height!==mapHeight)cv.height=mapHeight;
  const ctx=cv.getContext('2d'), W=cv.width, H=cv.height;
  ctx.clearRect(0,0,W,H); ctx.fillStyle='#070d17'; ctx.fillRect(0,0,W,H);
  const pad=40;
  // View window (NED: x=North, y=East; screen: east=+x right, north=-y up).
  // Manual zoom/pan (FL.mapView) overrides the auto-fit.
  let centerN,centerE,spanE;
  if(FL.mapView){
    centerN=FL.mapView.cN;centerE=FL.mapView.cE;spanE=FL.mapView.spanE;
  }else{
    const pts=FL.track.slice(); if(FL.goal) pts.push(FL.goal);
    let minx=-5,maxx=5,miny=-5,maxy=5;
    for(const [x,y] of pts){ minx=Math.min(minx,x);maxx=Math.max(maxx,x);miny=Math.min(miny,y);maxy=Math.max(maxy,y); }
    if(FL.mapCampus){minx=Math.min(minx,-CAMPUS_BOUNDS.maxZ);maxx=Math.max(maxx,-CAMPUS_BOUNDS.minZ);miny=Math.min(miny,CAMPUS_BOUNDS.minX);maxy=Math.max(maxy,CAMPUS_BOUNDS.maxX);}
    centerN=(minx+maxx)/2;centerE=(miny+maxy)/2;
    // Equal meter scale on both axes; keep at least a 100 m east-west viewport.
    spanE=Math.max(100,(maxy-miny)*1.15,(maxx-minx)*1.15*(W-2*pad)/(H-2*pad));
  }
  const spanN=spanE*(H-2*pad)/(W-2*pad);
  const minx=centerN-spanN/2,maxx=centerN+spanN/2,miny=centerE-spanE/2,maxy=centerE+spanE/2;
  FL.mapProjection={minx,maxx,miny,maxy,pad,centerN,centerE,spanE,spanN};
  const sx=v=>pad+(v-miny)/(maxy-miny)*(W-2*pad);       // East -> right
  const sy=v=>H-pad-(v-minx)/(maxx-minx)*(H-2*pad);     // North -> up
  // The map shares the same decorative campus footprint as the 3D world.
  ctx.save();ctx.beginPath();ctx.rect(pad,pad,W-2*pad,H-2*pad);ctx.clip();
  drawCampusMap(ctx,sx,sy,(W-2*pad)/spanE);ctx.restore();
  // grid
  ctx.strokeStyle='#152238'; ctx.lineWidth=1;
  for(let i=0;i<=10;i++){ const x=pad+i*(W-2*pad)/10, y=pad+i*(H-2*pad)/10;
    ctx.beginPath();ctx.moveTo(x,pad);ctx.lineTo(x,H-pad);ctx.stroke();
    ctx.beginPath();ctx.moveTo(pad,y);ctx.lineTo(W-pad,y);ctx.stroke(); }
  ctx.fillStyle='#7f93ad'; ctx.font='12px Consolas';
  ctx.fillText('E→  '+(maxy-miny).toFixed(0)+'m', W-150, H-12);
  ctx.fillText('↑N', 10, 18);
  // home/start (NED 0,0)
  ctx.fillStyle='#7f93ad'; ctx.beginPath(); ctx.arc(sx(0),sy(0),4,0,7); ctx.fill();
  ctx.fillText('起点', sx(0)+6, sy(0)-6);
  // track
  if(FL.track.length>1){
    ctx.strokeStyle='#19d3c5'; ctx.lineWidth=2; ctx.beginPath();
    FL.track.forEach(([x,y],i)=>{ const px=sx(y),py=sy(x); i?ctx.lineTo(px,py):ctx.moveTo(px,py); });
    ctx.stroke();
  }
  // goal
  if(FL.goal){ const gx=sx(FL.goal[1]),gy=sy(FL.goal[0]);
    ctx.strokeStyle='#ffb020'; ctx.lineWidth=2; ctx.beginPath(); ctx.arc(gx,gy,9,0,7); ctx.stroke();
    ctx.fillStyle='#ffb020'; ctx.fillText('目标', gx+11, gy-8); }
  // current
  const cx=sx(FL.target.y||0), cy=sy(FL.target.x||0);
  ctx.fillStyle='#4a9eff'; ctx.beginPath(); ctx.arc(cx,cy,7,0,7); ctx.fill();
  ctx.strokeStyle='#dbe6f5'; ctx.lineWidth=1.5;
  // heading arrow (yaw rad; NED yaw 0 = north = up)
  const yaw=FL.target.yaw||0;
  ctx.beginPath(); ctx.moveTo(cx,cy);
  ctx.lineTo(cx+Math.sin(yaw)*22, cy-Math.cos(yaw)*22); ctx.stroke();
  ctx.fillStyle='#dbe6f5'; ctx.fillText('当前', cx+10, cy+16);
  ctx.fillStyle='#91a8bf';ctx.fillText('北 ↑ · 范围 '+spanE.toFixed(0)+' m · 拖拽平移 / 滚轮缩放 / 单击飞往',pad,22);
}
// map interaction: drag to pan, wheel to zoom, click (no drag) to goto
(function(){
  const cv=document.getElementById('cvMap');
  if(!cv) return;
  cv.style.touchAction='none'; cv.style.cursor='grab';
  const P={down:false,dragging:false,x0:0,y0:0,moved:0,base:null};
  const toCanvas=e=>{const r=cv.getBoundingClientRect();return{px:(e.clientX-r.left)*cv.width/r.width,py:(e.clientY-r.top)*cv.height/r.height};};
  const viewNow=()=>{const p=FL.mapProjection;return{cN:p.centerN,cE:p.centerE,spanE:p.spanE};};
  cv.addEventListener('pointerdown',e=>{
    if(e.button!==0)return;
    P.down=true;P.dragging=false;P.moved=0;P.x0=e.clientX;P.y0=e.clientY;P.base=viewNow();
    try{cv.setPointerCapture(e.pointerId);}catch(_){}
    cv.style.cursor='grabbing';
  });
  cv.addEventListener('pointermove',e=>{
    if(!P.down)return;
    const dx=e.clientX-P.x0,dy=e.clientY-P.y0;
    P.moved=Math.max(P.moved,Math.hypot(dx,dy));
    if(!P.dragging&&P.moved>3)P.dragging=true;
    if(!P.dragging)return;
    const r=cv.getBoundingClientRect(),sx=cv.width/r.width,sy=cv.height/r.height;
    const pad=FL.mapProjection.pad,W=cv.width;
    const mPerPx=P.base.spanE/(W-2*pad);
    FL.mapView={cN:P.base.cN+dy*sy*mPerPx, cE:P.base.cE-dx*sx*mPerPx, spanE:P.base.spanE};
    drawMap();
  });
  cv.addEventListener('pointerup',e=>{
    if(!P.down)return;
    const wasDrag=P.dragging; P.down=false; P.dragging=false; cv.style.cursor='grab';
    if(wasDrag)return; // a drag is a pan, not a goto
    if(!FL.home || !FL.target.connected){ setCtl('需连接 SITL'); return; }
    if(FL.controlPending){setCtl('等待上一条指令');return;}
    if(!FL.target.armed || FL.target.rel_alt<0.5){setCtl('需先解锁起飞');return;}
    const {px,py}=toCanvas(e);
    const W=cv.width,H=cv.height,{pad,minx,maxx,miny,maxy}=FL.mapProjection;
    if(px<pad||px>W-pad||py<pad||py>H-pad)return;
    const east = miny + (px-pad)/(W-2*pad)*(maxy-miny);
    const north= minx + (H-pad-py)/(H-2*pad)*(maxx-minx);
    // NED north=x, east=y -> lat/lon via local flat approx around home
    const lat=FL.home.lat + (north-FL.home.x)/111320.0;
    const lon=FL.home.lon + (east-FL.home.y)/(111320.0*Math.cos(FL.home.lat*Math.PI/180));
    control('goto',{lat,lon,alt:parseFloat(document.getElementById('ctl-alt').value),speed:pilotSpeed(),localGoal:[north,east]});
  });
  cv.addEventListener('pointercancel',()=>{P.down=false;P.dragging=false;cv.style.cursor='grab';});
  cv.addEventListener('wheel',e=>{
    e.preventDefault();
    const p=FL.mapProjection,{px,py}=toCanvas(e);
    const W=cv.width,H=cv.height,pad=p.pad;
    const u=(px-pad)/(W-2*pad), v=(py-pad)/(H-2*pad);
    const east=p.centerE+p.spanE*(u-0.5);      // world point under cursor
    const north=p.centerN+p.spanN*(0.5-v);
    const factor=e.deltaY<0?1/1.15:1.15;        // scroll up = zoom in
    const spanE=Math.max(10,Math.min(20000,p.spanE*factor));
    const spanN=spanE*(H-2*pad)/(W-2*pad);
    FL.mapView={cN:north-spanN*(0.5-v), cE:east-spanE*(u-0.5), spanE};
    drawMap();
  },{passive:false});
})();
function setCtl(msg){ const st=document.getElementById('ctl-status'); st.textContent=msg; st.className='pill warnbtn'; }
document.getElementById('map-local').onclick=()=>{FL.mapCampus=false;FL.mapView=null;drawMap();document.getElementById('map-local').setAttribute('aria-pressed','true');document.getElementById('map-campus').setAttribute('aria-pressed','false');};
document.getElementById('map-campus').onclick=()=>{FL.mapCampus=true;FL.mapView=null;drawMap();document.getElementById('map-local').setAttribute('aria-pressed','false');document.getElementById('map-campus').setAttribute('aria-pressed','true');};

// ---- three.js 3D scene
let renderer,scene,camera,droneGroup,droneMarker,rotors=[],orbit={theta:0.35,phi:0.85,r:3600,overview:true};
let campusFocus,campusSun,campusRoot,campusWarm=false,selectedLandmark=null;
function flightInit(){
  const host=document.getElementById('gl3d');
  if(!window.THREE){ host.innerHTML='<div style="padding:20px;color:#ff9aa6">three.js 未加载（检查 /three.min.js）</div>'; return; }
  try{
    renderer=new THREE.WebGLRenderer({antialias:true, alpha:false,logarithmicDepthBuffer:true});
  }catch(e){ host.innerHTML='<div style="padding:20px;color:#ffb020">WebGL 不可用，3D 已禁用</div>'; return; }
  renderer.setPixelRatio(Math.min(devicePixelRatio,2));
  renderer.shadowMap.enabled=true;
  renderer.shadowMap.type=THREE.PCFSoftShadowMap;
  renderer.outputColorSpace=THREE.SRGBColorSpace;
  renderer.toneMapping=THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure=.95;
  host.appendChild(renderer.domElement);
  scene=new THREE.Scene();
  campusFocus=new THREE.Vector3((CAMPUS_BOUNDS.minX+CAMPUS_BOUNDS.maxX)/2,0,(CAMPUS_BOUNDS.minZ+CAMPUS_BOUNDS.maxZ)/2);
  scene.background=new THREE.Color(0xc6d0c9);
  scene.fog=new THREE.Fog(0xc6d0c9,2600,7500);
  camera=new THREE.PerspectiveCamera(48,1,0.1,12000);
  const caption=document.createElement('div');caption.className='scene-caption';caption.innerHTML='<b>喻园 · 林间航线</b><span>HUST / 华中科技大学主校区</span>';host.appendChild(caption);
  const sky=new THREE.HemisphereLight(0xd6e1df,0x4b5140,1.45);scene.add(sky);
  const dl=campusSun=new THREE.DirectionalLight(0xffe8c1,2.4);dl.position.set(-180,260,160);dl.castShadow=true;dl.shadow.mapSize.set(2048,2048);dl.shadow.camera.left=-320;dl.shadow.camera.right=320;dl.shadow.camera.top=320;dl.shadow.camera.bottom=-320;dl.shadow.camera.far=1500;dl.shadow.bias=-.00015;dl.shadow.normalBias=.08;scene.add(dl);scene.add(dl.target);
  const fill=new THREE.DirectionalLight(0xc4d4d5,.35);fill.position.set(-4,2,-5);scene.add(fill);
  const ground=new THREE.Mesh(new THREE.PlaneGeometry(12000,12000),new THREE.MeshStandardMaterial({color:0x7c8c73,roughness:1}));ground.rotation.x=-Math.PI/2;ground.position.y=-.65;ground.receiveShadow=true;scene.add(ground);
  campusRoot=buildCampus(scene);
  document.getElementById('campus-light').onchange=e=>{const warm=campusWarm=e.target.value==='warm';const skyColor=warm?0xd8c9b2:0xc6d0c9;scene.background.setHex(skyColor);scene.fog.color.setHex(skyColor);dl.color.setHex(warm?0xffd39a:0xffe8c1);sky.intensity=warm?1.1:1.45;renderer.toneMappingExposure=warm?.9:.95;};
  const pad=new THREE.Mesh(new THREE.CylinderGeometry(1.25,1.25,0.025,64),new THREE.MeshStandardMaterial({color:0x172735,roughness:.85}));pad.position.y=-.22;pad.receiveShadow=true;scene.add(pad);
  const ring=new THREE.Mesh(new THREE.TorusGeometry(1.08,.018,8,80),new THREE.MeshBasicMaterial({color:0xe8c675}));ring.rotation.x=Math.PI/2;ring.position.y=-.2;scene.add(ring);
  [[-.22,0,.045,.65],[.22,0,.045,.65],[0,0,.44,.045]].forEach(([x,z,w,d])=>{const h=new THREE.Mesh(new THREE.BoxGeometry(w,.012,d),new THREE.MeshBasicMaterial({color:0xe8c675}));h.position.set(x,-.2,z);scene.add(h);});
  // grid
  // The campus promenade provides motion references instead of an abstract grid.
  // drone group
  droneGroup=new THREE.Group(); scene.add(droneGroup);
  const markerCanvas=document.createElement('canvas');markerCanvas.width=512;markerCanvas.height=128;
  const markerCtx=markerCanvas.getContext('2d');markerCtx.fillStyle='#102a39dd';markerCtx.fillRect(0,0,512,128);
  markerCtx.strokeStyle='#5bffd8';markerCtx.lineWidth=5;markerCtx.strokeRect(3,3,506,122);
  markerCtx.fillStyle='#dcfff6';markerCtx.font='bold 46px Microsoft YaHei';markerCtx.textAlign='center';markerCtx.fillText('◉ A1 · 无人机',256,82);
  droneMarker=new THREE.Sprite(new THREE.SpriteMaterial({map:new THREE.CanvasTexture(markerCanvas),depthTest:false,depthWrite:false}));droneMarker.renderOrder=21;scene.add(droneMarker);
  const bodyMat=new THREE.MeshStandardMaterial({color:0xe4e9ed,metalness:.35,roughness:.3});
  const armMat=new THREE.MeshStandardMaterial({color:0x26313c,metalness:.65,roughness:.36});
  const rotorMat=new THREE.MeshStandardMaterial({color:0x131b24,metalness:.3,roughness:.48});
  function part(geo,mat,x,y,z,parent=droneGroup){const m=new THREE.Mesh(geo,mat);m.position.set(x,y,z);m.castShadow=true;m.receiveShadow=true;parent.add(m);return m;}
  const body=part(new THREE.SphereGeometry(1,40,24),bodyMat,0,.035,0);body.scale.set(.18,.095,.26);
  part(new THREE.BoxGeometry(.19,.035,.3),armMat,0,-.025,.025);
  part(new THREE.BoxGeometry(.12,.02,.19),bodyMat,0,.116,.035);
  for(let i=0;i<5;i++)part(new THREE.BoxGeometry(.09,.005,.007),armMat,0,.13,.01+i*.022);
  const armGeo=new THREE.BoxGeometry(0.47,0.045,0.065);
  const armDirs=[[1,1],[-1,1],[-1,-1],[1,-1]];
  armDirs.forEach(([dx,dz])=>{
    const arm=part(armGeo,armMat,dx*.19,0,dz*.19);arm.rotation.y=-Math.atan2(dz,dx);
    part(new THREE.CylinderGeometry(.047,.04,.075,24),armMat,dx*.36,.045,dz*.36);
    part(new THREE.CylinderGeometry(.035,.035,.013,24),bodyMat,dx*.36,.088,dz*.36);
    const r=new THREE.Group();r.position.set(dx*.36,.105,dz*.36);droneGroup.add(r);rotors.push(r);
    [-1,1].forEach(sign=>{const blade=part(new THREE.SphereGeometry(1,20,8),rotorMat,sign*.095,0,0,r);blade.scale.set(.115,.006,.024);blade.rotation.y=sign*.15;});
    part(new THREE.CylinderGeometry(.019,.025,.024,16),armMat,0,.005,0,r);
    const led=new THREE.MeshStandardMaterial({color:dz<0?0xff594b:0x45e4b2,emissive:dz<0?0xff3020:0x13bb80,emissiveIntensity:2});
    part(new THREE.BoxGeometry(.04,.015,.023),led,dx*.31,-.021,dz*.31);
    part(new THREE.CylinderGeometry(.012,.018,.15,12),armMat,dx*.24,-.09,dz*.22);
  });
  [-1,1].forEach(dx=>part(new THREE.BoxGeometry(.035,.025,.53),armMat,dx*.24,-.17,0));
  part(new THREE.BoxGeometry(.04,.055,.04),armMat,0,-.07,-.12);
  const gimbal=part(new THREE.SphereGeometry(.062,24,16),bodyMat,0,-.12,-.15);gimbal.scale.set(1,.85,.9);
  const lens=part(new THREE.CylinderGeometry(.036,.036,.035,32),armMat,0,-.12,-.203);lens.rotation.x=Math.PI/2;
  const glass=part(new THREE.CylinderGeometry(.028,.028,.004,32),new THREE.MeshStandardMaterial({color:0x16466a,metalness:.9,roughness:.12}),0,-.12,-.224);glass.rotation.x=Math.PI/2;
  // orbit controls (hand-written)
  const dom=renderer.domElement,pointers=new Map();
  dom.addEventListener('pointerdown',e=>{dom.setPointerCapture(e.pointerId);pointers.set(e.pointerId,[e.clientX,e.clientY]);});
  dom.addEventListener('pointermove',e=>{const old=pointers.get(e.pointerId);if(!old)return;const other=[...pointers.entries()].find(([id])=>id!==e.pointerId);if(other){const p=other[1];orbit.r=Math.max(1.3,Math.min(6000,orbit.r+(Math.hypot(old[0]-p[0],old[1]-p[1])-Math.hypot(e.clientX-p[0],e.clientY-p[1]))*orbit.r*.003));}else{orbit.theta-=(e.clientX-old[0])*.008;orbit.phi=Math.max(.08,Math.min(1.55,orbit.phi+(e.clientY-old[1])*.008));}pointers.set(e.pointerId,[e.clientX,e.clientY]);});
  ['pointerup','pointercancel','lostpointercapture'].forEach(type=>dom.addEventListener(type,e=>pointers.delete(e.pointerId)));
  dom.addEventListener('wheel',e=>{ orbit.r=Math.max(1.3,Math.min(6000,orbit.r+e.deltaY*orbit.r*.001)); e.preventDefault(); },{passive:false});
  document.getElementById('view-reset').onclick=()=>{selectedLandmark=null;document.getElementById('campus-place').value='';Object.assign(orbit,{theta:.8,phi:.3,r:3,overview:false});};
  function centerCampus(){campusFocus.set((CAMPUS_BOUNDS.minX+CAMPUS_BOUNDS.maxX)/2,0,(CAMPUS_BOUNDS.minZ+CAMPUS_BOUNDS.maxZ)/2);}
  document.getElementById('view-campus').onclick=()=>{selectedLandmark=null;document.getElementById('campus-place').value='';centerCampus();Object.assign(orbit,{theta:.35,phi:.85,r:3600,overview:true});};
  document.getElementById('view-top').onclick=()=>{selectedLandmark=null;document.getElementById('campus-place').value='';centerCampus();Object.assign(orbit,{theta:0,phi:1.55,r:3800,overview:true});};
  const places=document.getElementById('campus-place'),launch=document.createElement('option');launch.value='launch';launch.textContent='西操场 · 飞行起点';places.appendChild(launch);
  HUST_MAP.labels.forEach((l,i)=>{const option=document.createElement('option');option.value=String(i);option.textContent=l.name;places.appendChild(option);});
  places.onchange=()=>{if(!places.value)return;const l=places.value==='launch'?{name:'西操场',x:0,z:0,h:0}:HUST_MAP.labels[Number(places.value)];selectedLandmark=l.name;campusFocus.set(l.x,l.h/2,l.z);Object.assign(orbit,{theta:.5,phi:.42,r:places.value==='launch'?180:250,overview:true});};
  FL.have3d=true;
  flightResize();
  requestAnimationFrame(flightLoop);
}
function flightResize(){
  const host=document.getElementById('gl3d'); if(!host||!renderer) return;
  const w=host.clientWidth||600, h=host.clientHeight||375;
  renderer.setSize(w,h,false);
  camera.aspect=w/h; camera.updateProjectionMatrix();
}
window.addEventListener('resize',flightResize);

function flightLoop(){
  requestAnimationFrame(flightLoop);
  if(!renderer) return;
  if(FL.mapDirty&&performance.now()-(FL.lastMapFrame||0)>150){drawMap();FL.mapDirty=false;FL.lastMapFrame=performance.now();}
  // lerp displayed toward target
  const now=performance.now(),dt=Math.min((now-(FL.frameTime||now-16.67))/1000,.05);FL.frameTime=now;
  const k=1-Math.exp(-dt*9.75), T=FL.target, D=FL.disp;
  if(FL.lastTelemetry&&performance.now()-FL.lastTelemetry>3000&&T.connected){T.connected=false;updateHUD(T);stopPilot(false);}
  ['roll','pitch','x','y','z','rel_alt'].forEach(a=>{ D[a]+=((T[a]||0)-D[a])*k; });
  D.yaw+=Math.atan2(Math.sin(T.yaw-D.yaw),Math.cos(T.yaw-D.yaw))*k;
  // NED(x N, y E, z Down) -> three(Y up): X=East=y, Y=Up=-z, Z=South=-x  (negate x so North=-Z)
  // Relative altitude uses the takeoff/home datum, unlike the estimator's NED z origin.
  droneGroup.position.set(D.y, Math.max(0,D.rel_alt), -D.x);
   // Model front=-Z, right=+X: FRD yaw/pitch/roll -> Ry(-yaw) Rx(pitch) Rz(-roll).
   // Positive pitch raises the nose; positive roll lowers the right side.
   droneGroup.rotation.set(D.pitch, -D.yaw, -D.roll, 'YXZ');
  droneMarker.visible=orbit.overview;droneMarker.position.copy(droneGroup.position);droneMarker.position.y+=Math.max(1.5,orbit.r*.02);const markerSize=Math.max(5,orbit.r*.05);droneMarker.scale.set(markerSize,markerSize/4,1);
  CAMPUS_LABEL_SPRITES.forEach(s=>s.visible=orbit.overview&&(selectedLandmark?s.userData.name===selectedLandmark:orbit.r>1000));
  // spin rotors, alternate direction
  rotors.forEach((r,i)=>{if(T.armed)r.rotation.y+=dt*65*(i%2?1:-1);});
  // camera orbit
  const focus=orbit.overview?campusFocus:droneGroup.position;
  const cx=focus.x+orbit.r*Math.cos(orbit.phi)*Math.sin(orbit.theta);
  const cy=focus.y+orbit.r*Math.sin(orbit.phi);
  const cz=focus.z+orbit.r*Math.cos(orbit.phi)*Math.cos(orbit.theta);
  camera.position.set(cx,cy,cz); camera.lookAt(focus);
  // Keep centimetre-scale surface separation stable across metres-to-kilometres views.
  const near=Math.max(.04,orbit.r/1500);if(Math.abs(camera.near-near)>.001){camera.near=near;camera.updateProjectionMatrix();}
  // Quantized shadow focus prevents the shadow texels crawling with noisy telemetry.
  const shadowX=Math.round(focus.x/2)*2,shadowZ=Math.round(focus.z/2)*2;
  campusSun.position.set(shadowX-180,campusWarm?150:260,shadowZ+160);campusSun.target.position.set(shadowX,0,shadowZ);
  campusSun.castShadow=orbit.r<1400;
  campusRoot.children.forEach(m=>{if(m.userData.nearDetail)m.visible=orbit.r<900;});
  campusRoot.userData.updateVegetation(focus,orbit.r);
  renderer.render(scene,camera);
}
flightInit();
drawMap();
