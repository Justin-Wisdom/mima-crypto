// A1-36 benchmark page logic (bench.html only).
// Platform-aware: criterion-summary.csv carries both x86_64 and arm64 rows;
// the platform switcher re-renders every panel with rows of one platform only.
let BENCH=null, PLAT='x86_64';

async function loadBench(){
  const r=await fetch('/api/bench'); BENCH=await r.json();
}

function platRows(){
  const rows=(BENCH?BENCH.rows:[]).filter(r=>r.platform===PLAT);
  // 个别旧数据可能缺 platform 字段，回落为全量
  return rows.length?rows:(BENCH?BENCH.rows:[]);
}

function renderMeta(){
  const rows=platRows();
  document.getElementById('b-count').textContent=rows.length+' 行';
  document.getElementById('b-plat').textContent=PLAT==='arm64'?'ARM64 · 树莓派 4B（Cortex-A72）':'x86_64 · 工作站';
  const host=(BENCH.host||'').replace(/`/g,'');
  document.getElementById('b-host').textContent=host||'—';
  document.getElementById('bench-scope').textContent='当前平台：'+PLAT;
  document.getElementById('b-table-scope').textContent=`仅显示 ${PLAT} · 共 ${rows.length} 行`;
}

function renderCards(){
  const rows=platRows();
  const pick=(crate,b,u)=>{const r=rows.find(x=>x.crate===crate&&x.backend===b&&x.unit===u);return r?r.MiB_per_second:null;};
  const fmt=v=>v==null?'—':v.toFixed(1)+' MiB/s';
  const base=pick('SM4','reference_batch',1024), opt=pick('SM4','optimized_batch',1024), gm=pick('SM4','gmssl_batch',1024);
  document.getElementById('b-speed').innerHTML=(base&&opt)?`<span class="ok">${(opt/base).toFixed(2)}×</span><small style="font-size:12px;color:var(--muted)"> 优化 vs 基线</small>`:'—';
  document.getElementById('b-sm4-base').textContent=fmt(base);
  document.getElementById('b-sm4-opt').textContent=fmt(opt);
  document.getElementById('b-sm4-gm').textContent=fmt(gm);
  const r1=pick('SM3','rust',1024), g1=pick('SM3','gmssl',1024), r64=pick('SM3','rust',65536), g64=pick('SM3','gmssl',65536);
  document.getElementById('b-sm3-r1').textContent=fmt(r1);
  document.getElementById('b-sm3-g1').textContent=fmt(g1);
  document.getElementById('b-sm3-r64').textContent=fmt(r64);
  document.getElementById('b-sm3-g64').textContent=fmt(g64);
  let verdict='—';
  if(r64&&g64){
    verdict = r64>=g64
      ? `<span class="ok">Rust 反超 ${(r64/g64).toFixed(2)}×</span>`
      : `Rust 为 GmSSL 的 ${(r64/g64*100).toFixed(0)}%`;
  }
  document.getElementById('b-sm3-verdict').innerHTML=verdict;
}

function renderTable(){
  const tb=document.querySelector('#b-table tbody'); tb.innerHTML='';
  platRows().forEach(x=>{
    const tr=document.createElement('tr');
    const td=(t)=>{const e=document.createElement('td');e.textContent=t;return e;};
    tr.appendChild(td(x.crate));
    tr.appendChild(td(x.backend));
    tr.appendChild(td(x.unit));
    tr.appendChild(td((+x.median_ns).toFixed(0)));
    tr.appendChild(td((+x.MiB_per_second).toFixed(1)));
    tb.appendChild(tr);
  });
}

function drawBench(){
  if(!BENCH){loadBench().then(drawBench);return;}
  const rows=platRows();
  const units=[8,64,1024,4096];
  const series=[
    {key:'reference_batch',color:'#9AA3AF',label:'基线'},
    {key:'optimized_batch',color:'#22D3EE',label:'优化'},
    {key:'gmssl_batch',color:'#F5D547',label:'GmSSL'},
  ];
  const cv=document.getElementById('cvSm4'), ctx=cv.getContext('2d');
  const W=cv.width,H=cv.height,pad={l:56,r:16,t:16,b:34};
  ctx.clearRect(0,0,W,H);
  const vals=[]; rows.filter(r=>r.crate==='SM4').forEach(r=>vals.push(r.MiB_per_second));
  if(!vals.length) return;
  const max=Math.max(...vals)*1.15;
  const plotW=W-pad.l-pad.r, plotH=H-pad.t-pad.b;
  ctx.strokeStyle='#16324a';ctx.fillStyle='#7C93B0';ctx.font='12px Consolas';
  for(let i=0;i<=5;i++){const y=pad.t+plotH*i/5;ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(W-pad.r,y);ctx.stroke();
    ctx.fillText((max*(1-i/5)).toFixed(0),6,y+4);}
  const gw=plotW/units.length, bw=gw/(series.length+1);
  units.forEach((u,ui)=>{
    const x0=pad.l+ui*gw;
    ctx.fillStyle='#6E7680';ctx.textAlign='center';
    ctx.fillText(u+' 块',x0+gw/2,H-12);ctx.textAlign='left';
    series.forEach((s,si)=>{
      const r=rows.find(r=>r.crate==='SM4'&&r.backend===s.key&&r.unit===u);
      if(!r)return;
      const h=plotH*(r.MiB_per_second/max);
      const x=x0+bw*(si+0.5)+ (gw-bw*series.length)/2;
      ctx.save();ctx.shadowColor=s.color;ctx.shadowBlur=10;ctx.fillStyle=s.color;
      roundRect(ctx,x,pad.t+plotH-h,bw*0.82,h,4);ctx.fill();ctx.restore();
      ctx.fillStyle='#EAF2FF';ctx.font='11px Consolas';ctx.textAlign='center';
      ctx.fillText(r.MiB_per_second.toFixed(0),x+bw*0.41,pad.t+plotH-h-5);ctx.textAlign='left';ctx.font='12px Consolas';
    });
  });
  // SM3
  const c2=document.getElementById('cvSm3'), x2=c2.getContext('2d');
  const W2=c2.width,H2=c2.height,p2={l:56,r:16,t:16,b:34};
  x2.clearRect(0,0,W2,H2);
  const sm3units=[1024,65536], s3=[{key:'rust',color:'#22D3EE'},{key:'gmssl',color:'#F5D547'}];
  let m2=0; rows.filter(r=>r.crate==='SM3').forEach(r=>m2=Math.max(m2,r.MiB_per_second));
  if(m2>0){
    m2*=1.15; const pH2=H2-p2.t-p2.b,pW2=W2-p2.l-p2.r;
    x2.strokeStyle='#16324a';x2.fillStyle='#7C93B0';x2.font='12px Consolas';
    for(let i=0;i<=5;i++){const y=p2.t+pH2*i/5;x2.beginPath();x2.moveTo(p2.l,y);x2.lineTo(W2-p2.r,y);x2.stroke();x2.fillText((m2*(1-i/5)).toFixed(0),6,y+4);}
    const gw2=pW2/sm3units.length, bw2=gw2/3;
    sm3units.forEach((u,ui)=>{
      const x0=p2.l+ui*gw2;
      x2.textAlign='center';x2.fillStyle='#7C93B0';x2.fillText(u===1024?'1 KiB':'64 KiB',x0+gw2/2,H2-12);
      s3.forEach((s,si)=>{
        const r=rows.find(r=>r.crate==='SM3'&&r.backend===s.key&&r.unit===u); if(!r)return;
        const h=pH2*(r.MiB_per_second/m2);const x=x0+bw2*(si+0.6)+ (gw2-bw2*s3.length)/2;
        x2.save();x2.shadowColor=s.color;x2.shadowBlur=10;x2.fillStyle=s.color;roundRect(x2,x,p2.t+pH2-h,bw2*0.7,h,4);x2.fill();x2.restore();
        x2.fillStyle='#EAF2FF';x2.font='11px Consolas';x2.textAlign='center';
        x2.fillText(r.MiB_per_second.toFixed(0),x+bw2*0.35,p2.t+pH2-h-5);x2.textAlign='left';x2.font='12px Consolas';
      });
    });
  }
}
function roundRect(c,x,y,w,h,r){c.beginPath();c.moveTo(x+r,y);c.arcTo(x+w,y,x+w,y+h,r);c.arcTo(x+w,y+h,x,y+h,r);c.arcTo(x,y+h,x,y,r);c.arcTo(x,y,x+w,y,r);c.closePath();}

function renderAll(){ renderMeta(); renderCards(); renderTable(); drawBench(); }

// platform switcher（独立于 app.js 的 .sw 视图切换，避免互相干扰）
document.querySelectorAll('#plat-sw .swb').forEach(b=>{
  b.addEventListener('click',()=>{
    if(b.dataset.plat===PLAT) return;
    PLAT=b.dataset.plat;
    document.querySelectorAll('#plat-sw .swb').forEach(x=>x.classList.toggle('active',x===b));
    renderAll();
  });
});

// SM4/SM3 tab 切换后需要重绘对应画布
document.querySelectorAll('.swb[data-view]').forEach(b=>{
  b.addEventListener('click',()=>setTimeout(drawBench,30));
});

loadBench().then(renderAll);
