// A1-36 track map + decrypt feed (ground-station big screen only).
// Feeds on DECRYPTED GLOBAL_POSITION_INT log lines via app.js onTrackPoint hook.
// Radar-style HiDPI plot: all text lives in fixed edge/corner zones so labels
// never cross the trajectory. First fix = origin (takeoff pad), flat-earth meters.
// Basemap = the SAME 2D campus renderer as the drone-sim "飞行地图" tab
// (campus.js drawCampusMap), so the two screens show an identical map. The
// campus geometry is static OSM data (webviz/hust-data.js, shared origin); only
// the trajectory itself arrives over the encrypted link.
// Click the map -> /api/c2 goto (DO_REPOSITION) over the ENCRYPTED uplink.
const TRK={pts:[],max:2000,home:null,target:null,view:null};

function onTrackPoint(ev){
  // decrypt feed (latest first, cap 8)；高频遥测下节流：最多每 300ms 刷一次 DOM
  try{
    const feed=document.getElementById('dec-list');
    if(feed){
      if(!onTrackPoint._lastFeed || performance.now()-onTrackPoint._lastFeed>300){
        onTrackPoint._lastFeed=performance.now();
        if(/等待解密数据/.test(feed.textContent)) feed.textContent='';
        const div=document.createElement('div');
        div.textContent=ev.raw;
        feed.prepend(div);
        while(feed.children.length>8) feed.lastChild.remove();
      }
    }
  }catch(_){}
  // trajectory from GLOBAL_POSITION_INT lat/lon/alt/rel/hdg/vx/vy (decrypted)
  const txt=((ev.groups||[])[2])||ev.raw||'';
  const m=txt.match(/GLOBAL_POSITION_INT lat=(-?\d+\.\d+) lon=(-?\d+\.\d+)(?: alt=(-?[\d.]+)m)?(?: rel=(-?[\d.]+)m)?(?: hdg=([\d.]+))?(?: vx=(-?\d+) vy=(-?\d+))?/);
  if(!m) return;
  const la=parseFloat(m[1]), lo=parseFloat(m[2]);
  const alt=(m[3]!=null)?parseFloat(m[3]):null;
  const rel=(m[4]!=null)?parseFloat(m[4]):null;
  const hdg=(m[5]!=null)?parseFloat(m[5]):null;
  const vs=(m[6]!=null&&m[7]!=null)?Math.hypot(+m[6],+m[7])/100:null; // cm/s -> m/s
  if(!TRK.home) TRK.home={lat:la,lon:lo};
  // flat-earth meters around first fix
  const N=(la-TRK.home.lat)*111320.0;
  const E=(lo-TRK.home.lon)*111320.0*Math.cos(TRK.home.lat*Math.PI/180);
  const last=TRK.pts[TRK.pts.length-1];
  if(last && Math.hypot(N-last[0],E-last[1])<0.05){
    last[2]=alt; last[3]=vs; last[4]=rel; last[5]=hdg;   // hovering: just refresh readings
  }else{
    TRK.pts.push([N,E,alt,vs,rel,hdg]);
    if(TRK.pts.length>TRK.max) TRK.pts.shift();
  }
  requestTrackDraw();
}

// 重连时会一次性回放数百条历史事件；全量重绘很贵，
// 这里做 trailing 节流：最多 500ms 画一次，避免主线程卡死白屏。
let TRKdrawAt = 0, TRKdrawTimer = null;
function requestTrackDraw(){
  if(document.hidden) return;
  const now = performance.now();
  if(now - TRKdrawAt > 500 && !TRKdrawTimer){
    TRKdrawAt = now;
    drawTrack();
    return;
  }
  if(!TRKdrawTimer){
    TRKdrawTimer = setTimeout(()=>{
      TRKdrawTimer = null;
      TRKdrawAt = performance.now();
      if(!document.hidden) drawTrack();
    }, 500);
  }
}

// --- helpers ---------------------------------------------------------------

// "nice" grid step: 1/2/5 × 10^k, so axis labels stay human-readable
function trkNiceStep(span, target){
  const raw = span / target;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  for (const m of [1, 2, 5, 10]) if (m * mag >= raw) return m * mag;
  return 10 * mag;
}

function trkRoundRect(ctx, x, y, w, h, r){
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function trkSigned(v){ return (v>=0?'+':'') + v.toFixed(1); }

// --- main draw -------------------------------------------------------------

function drawTrack(){
  const cv=document.getElementById('cvTrack'); if(!cv) return;
  // HiDPI: back the canvas with device pixels so lines/text stay crisp
  const rect=cv.getBoundingClientRect();
  const dpr=window.devicePixelRatio||1;
  // 面板 flex 拉伸时 rect.height 可能为 0/极小：仍按 0.4 宽高比绘制，
  // 但用 CSS 把画布实际撑到可视高度（见 .map-fit），点击换算按同一 rect。
  const W=rect.width||900, H=(rect.height>40?rect.height:W*0.4);
  const bw=Math.round(W*dpr), bh=Math.round(H*dpr);
  if(cv.width!==bw||cv.height!==bh){ cv.width=bw; cv.height=bh; }
  const ctx=cv.getContext('2d');
  ctx.setTransform(dpr,0,0,dpr,0,0);

  const nEl=$('trk-n'); if(nEl) nEl.textContent=TRK.pts.length;
  const npts=TRK.pts.length;

  // background: deep-space gradient + vignette (visible around the campus map)
  const bg=ctx.createRadialGradient(W/2,H/2,40,W/2,H/2,Math.max(W,H)*.75);
  bg.addColorStop(0,'#0A1526'); bg.addColorStop(1,'#03060D');
  ctx.fillStyle=bg; ctx.fillRect(0,0,W,H);

  // plot area with generous margins: axis text lives here, never on the trace
  const PL=64, PR=26, PT=22, PB=40;
  const pw=W-PL-PR, ph=H-PT-PB;

  let minN=Infinity,maxN=-Infinity,minE=Infinity,maxE=-Infinity;
  for(const p of TRK.pts){
    if(p[0]<minN)minN=p[0]; if(p[0]>maxN)maxN=p[0];
    if(p[1]<minE)minE=p[1]; if(p[1]>maxE)maxE=p[1];
  }
  let cN,cE,spanE;
  if(npts){
    // fit the decrypted trajectory; keep at least a 60 m window so a hovering
    // track stays readable
    cN=(minN+maxN)/2; cE=(minE+maxE)/2;
    spanE=Math.max(60,(maxE-minE)*1.3,(maxN-minN)*1.3*pw/ph);
  }else if(typeof HUST_MAP!=='undefined' && HUST_MAP.bounds){
    // no telemetry yet: frame the whole campus so the basemap reads as a backdrop
    const B=HUST_MAP.bounds;               // x = 东, z = 南
    cE=(B.minX+B.maxX)/2;
    cN=-(B.minZ+B.maxZ)/2;                 // 南 -> 北
    spanE=Math.max(B.maxX-B.minX,(B.maxZ-B.minZ)*pw/ph)*1.08;
  }else{
    cN=0; cE=0; spanE=400;
  }
  const spanN=spanE*ph/pw;
  minN=cN-spanN/2; maxN=cN+spanN/2; minE=cE-spanE/2; maxE=cE+spanE/2;
  const sx=v=>PL+(v-minE)/spanE*pw;
  const sy=v=>PT+ph-(v-minN)/spanN*ph;
  // 记住投影参数，供点击换算（goto）与目标标记绘制
  TRK.view={PL,PT,pw,ph,minE,minN,spanE,spanN};

  // grid + edge labels (nice steps; text clipped to margins)
  const stepE=trkNiceStep(spanE,6), stepN=trkNiceStep(spanN,4);
  ctx.font='10px Consolas,Menlo,monospace';
  ctx.lineWidth=1;
  ctx.textAlign='center'; ctx.textBaseline='top';
  for(let e=Math.ceil(minE/stepE)*stepE;e<=maxE;e+=stepE){
    const x=sx(e), major=Math.round(e/stepE)%2===0;
    ctx.strokeStyle=major?'rgba(70,140,190,.32)':'rgba(70,140,190,.14)';
    ctx.beginPath();ctx.moveTo(x,PT);ctx.lineTo(x,PT+ph);ctx.stroke();
    ctx.fillStyle=major?'#8FA9C8':'#51677F';
    ctx.fillText((e===0?'0':e.toFixed(0))+'',x,PT+ph+8);
  }
  ctx.textAlign='right'; ctx.textBaseline='middle';
  for(let nn=Math.ceil(minN/stepN)*stepN;nn<=maxN;nn+=stepN){
    const y=sy(nn), major=Math.round(nn/stepN)%2===0;
    ctx.strokeStyle=major?'rgba(70,140,190,.32)':'rgba(70,140,190,.14)';
    ctx.beginPath();ctx.moveTo(PL,y);ctx.lineTo(PL+pw,y);ctx.stroke();
    ctx.fillStyle=major?'#8FA9C8':'#51677F';
    ctx.fillText((nn===0?'0':nn.toFixed(0))+'',PL-8,y);
  }
  // axis titles in corners (fixed, no data overlap)
  ctx.fillStyle='#51677F'; ctx.textAlign='left'; ctx.textBaseline='middle';
  ctx.fillText('N ↑  m',8,PT-4);
  ctx.textAlign='right';
  ctx.fillText('E →  m',W-8,H-10);

  // frame
  ctx.strokeStyle='rgba(80,160,210,.5)'; ctx.lineWidth=1.2;
  ctx.strokeRect(PL,PT,pw,ph);

  // plot clip: nothing drawn inside the frame may spill into the margins
  ctx.save(); ctx.beginPath(); ctx.rect(PL,PT,pw,ph); ctx.clip();

  // campus basemap: identical renderer to the drone-sim 飞行地图 (campus.js).
  // Same flat-earth frame (origin = home), so the map sits under the trajectory
  // exactly as it does on the flight-map tab.
  if(typeof drawCampusMap==='function'){
    ctx.textAlign='start'; ctx.textBaseline='alphabetic';   // campus labels expect defaults
    drawCampusMap(ctx,sx,sy,pw/spanE);
  }

  // home cross (origin)
  const hmx=sx(0), hmy=sy(0);
  ctx.strokeStyle='rgba(124,147,176,.65)'; ctx.lineWidth=1;
  ctx.beginPath();ctx.moveTo(hmx-7,hmy);ctx.lineTo(hmx+7,hmy);ctx.moveTo(hmx,hmy-7);ctx.lineTo(hmx,hmy+7);ctx.stroke();
  ctx.beginPath();ctx.arc(hmx,hmy,3.5,0,7);ctx.stroke();

  if(npts){
    // decrypted trail: older points fade out, recent ones glow
    if(npts>1){
      ctx.lineCap='round'; ctx.lineJoin='round';
      for(let i=1;i<npts;i++){
        const t=i/(npts-1);                 // 0 = oldest, 1 = newest
        ctx.strokeStyle=`rgba(34,211,238,${(0.08+0.8*t*t).toFixed(3)})`;
        ctx.lineWidth=1.4+2.6*t;
        ctx.shadowColor='rgba(34,211,238,.9)'; ctx.shadowBlur=12*t;
        ctx.beginPath();
        ctx.moveTo(sx(TRK.pts[i-1][1]),sy(TRK.pts[i-1][0]));
        ctx.lineTo(sx(TRK.pts[i][1]),sy(TRK.pts[i][0]));
        ctx.stroke();
      }
      ctx.shadowBlur=0;
      // breadcrumbs: a dot per sampled point, brighter toward the present
      const step=Math.max(1,Math.floor(npts/140));
      for(let i=0;i<npts;i+=step){
        const t=i/(npts-1);
        ctx.fillStyle=`rgba(34,211,238,${(0.15+0.65*t).toFixed(3)})`;
        ctx.beginPath(); ctx.arc(sx(TRK.pts[i][1]),sy(TRK.pts[i][0]),1.3+1.7*t,0,7); ctx.fill();
      }
    }

    // current position: halo + dot + heading tick
    const cur=TRK.pts[npts-1], lx=cur[0], ly=cur[1];
    const cx=sx(ly), cy=sy(lx);
    if(npts>1){
      const prev=TRK.pts[npts-2];
      const dx=sx(ly)-sx(prev[1]), dy=sy(lx)-sy(prev[0]), L=Math.hypot(dx,dy);
      if(L>0.5){
        const ux=dx/L, uy=dy/L;
        ctx.strokeStyle='#EAF2FF'; ctx.lineWidth=2;
        ctx.beginPath();ctx.moveTo(cx,cy);ctx.lineTo(cx+ux*16,cy+uy*16);ctx.stroke();
      }
    }
    const pulse=6+2.5*Math.sin(performance.now()/300);
    ctx.fillStyle='rgba(56,189,248,.18)';
    ctx.beginPath();ctx.arc(cx,cy,pulse+9,0,7);ctx.fill();
    ctx.fillStyle='#38BDF8'; ctx.shadowColor='#38BDF8'; ctx.shadowBlur=14;
    ctx.beginPath();ctx.arc(cx,cy,5,0,7);ctx.fill();
    ctx.shadowBlur=0;
    ctx.strokeStyle='#EAF2FF'; ctx.lineWidth=1.4;
    ctx.beginPath();ctx.arc(cx,cy,9,0,7);ctx.stroke();

    // goto target: amber crosshair + dashed leg from current position
    if(TRK.target){
      const [tn,te]=TRK.target;
      const tx=sx(te), ty=sy(tn);
      ctx.setLineDash([5,5]);
      ctx.strokeStyle='rgba(245,213,71,.55)'; ctx.lineWidth=1.4;
      ctx.beginPath();ctx.moveTo(cx,cy);ctx.lineTo(tx,ty);ctx.stroke();
      ctx.setLineDash([]);
      ctx.strokeStyle='#F5D547'; ctx.lineWidth=2;
      ctx.beginPath();ctx.arc(tx,ty,8,0,7);ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(tx-13,ty);ctx.lineTo(tx-4,ty);ctx.moveTo(tx+4,ty);ctx.lineTo(tx+13,ty);
      ctx.moveTo(tx,ty-13);ctx.lineTo(tx,ty-4);ctx.moveTo(tx,ty+4);ctx.lineTo(tx,ty+13);
      ctx.stroke();
      ctx.fillStyle='#F5D547'; ctx.font='10px Consolas,Menlo,monospace';
      ctx.textAlign='center'; ctx.textBaseline='bottom';
      ctx.fillText(`目标 N${tn.toFixed(0)} E${te.toFixed(0)}`,tx,ty-16);
      // 到达（1 m 内）即撤下标记
      if(Math.hypot(lx-tn,ly-te)<1) TRK.target=null;
    }
  }

  ctx.restore(); // end plot clip

  // HUD: fixed top-left chip — readings never touch the trace
  const cur=npts?TRK.pts[npts-1]:null;
  const lx=cur?cur[0]:null, ly=cur?cur[1]:null;
  const hud1=cur?`N ${trkSigned(lx)} m   E ${trkSigned(ly)} m`:'N — m   E — m';
  const alt=cur?cur[2]:null, vs=cur?cur[3]:null, rel=cur?cur[4]:null;
  const hud2=cur?((rel!=null?`高度 ${rel.toFixed(1)} m`:(alt!=null?`高度 ${alt.toFixed(1)} m`:'高度 —'))
    + (alt!=null?`（海拔 ${alt.toFixed(1)}）`:'')
    + (vs!=null?`  ·  地速 ${vs.toFixed(1)} m/s`:''))
    : '等待解密遥测…';
  const hud3=`轨迹 ${npts} 点 · 视野 ${spanE.toFixed(0)}×${spanN.toFixed(0)} m`;
  ctx.font='12px Consolas,Menlo,monospace';
  const hw=Math.max(ctx.measureText(hud1).width,ctx.measureText(hud2).width,ctx.measureText(hud3).width)+24;
  ctx.fillStyle='rgba(4,10,20,.8)';
  ctx.strokeStyle='rgba(56,189,248,.35)'; ctx.lineWidth=1;
  trkRoundRect(ctx,PL+10,PT+10,hw,64,7); ctx.fill(); ctx.stroke();
  ctx.textAlign='left'; ctx.textBaseline='middle';
  ctx.fillStyle='#38BDF8'; ctx.fillText(hud1,PL+22,PT+24);
  ctx.fillStyle='#EAF2FF'; ctx.font='11px Consolas,Menlo,monospace';
  ctx.fillText(hud2,PL+22,PT+42);
  ctx.fillStyle='#7C93B0'; ctx.font='10px Consolas,Menlo,monospace';
  ctx.fillText(hud3,PL+22,PT+58);

  // home tag: fixed bottom-left chip
  ctx.font='10px Consolas,Menlo,monospace';
  const ht='✚ 起点（首次定位）';
  ctx.fillStyle='rgba(4,10,20,.7)';
  trkRoundRect(ctx,PL+10,PT+ph-26,ctx.measureText(ht).width+18,18,5); ctx.fill();
  ctx.fillStyle='#7C93B0'; ctx.fillText(ht,PL+19,PT+ph-17);

  // scale bar: fixed bottom-right, inside the frame
  const sbM=trkNiceStep(spanE,5);
  const sbPx=sbM/spanE*pw;
  const bx=PL+pw-16-sbPx, by=PT+ph-14;
  ctx.strokeStyle='#EAF2FF'; ctx.lineWidth=2;
  ctx.beginPath();ctx.moveTo(bx,by);ctx.lineTo(bx+sbPx,by);ctx.stroke();
  ctx.lineWidth=1.4;
  ctx.beginPath();ctx.moveTo(bx,by-4);ctx.lineTo(bx,by+4);ctx.moveTo(bx+sbPx,by-4);ctx.lineTo(bx+sbPx,by+4);ctx.stroke();
  ctx.fillStyle='#EAF2FF'; ctx.textAlign='center'; ctx.textBaseline='bottom';
  ctx.fillText(sbM>=1000?(sbM/1000)+' km':sbM+' m',bx+sbPx/2,by-6);
}

// ------------------------------------------------------------------ click -> goto (C2 encrypted)
// 坐标系换算依赖 drawTrack 存下的 TRK.view；无遥测（无起点）时忽略点击。
(function(){
  const cv=document.getElementById('cvTrack'); if(!cv) return;
  cv.style.cursor='crosshair';
  cv.addEventListener('click',function(e){
    if(!TRK.view||!TRK.home) return;
    const r=cv.getBoundingClientRect();
    const x=e.clientX-r.left, y=e.clientY-r.top;
    const v=TRK.view;
    if(x<v.PL||x>v.PL+v.pw||y<v.PT||y>v.PT+v.ph) return;  // 只响应绘图区内点击
    const E=v.minE+(x-v.PL)/v.pw*v.spanE;
    const N=v.minN+(v.PT+v.ph-y)/v.ph*v.spanN;
    const lat=TRK.home.lat+N/111320.0;
    const lon=TRK.home.lon+E/(111320.0*Math.cos(TRK.home.lat*Math.PI/180));
    TRK.target=[N,E];
    drawTrack();
    fetch('/api/c2',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({action:'goto',params:{lat:lat,lon:lon}})})
      .then(r=>r.json()).then(j=>{
        const m=document.getElementById('c2-msg');
        if(m){
          if(j.ok){ m.className='c2-msg ok';
            m.textContent='已下发 goto（MAV_CMD '+j.mav_cmd+'）→ '+j.via+'，加密链路定点飞行…'; }
          else{ m.className='c2-msg bad'; m.textContent='定点失败：'+(j.error||''); }
        }
      }).catch(()=>{});
  });
})();
