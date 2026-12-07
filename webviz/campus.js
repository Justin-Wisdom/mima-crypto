// HUST footprint data: ODbL-1.0. X East, Y Up, Z South; origin 西操场足球场.
const CAMPUS_BUILDINGS=HUST_MAP.buildings;
const CAMPUS_BOUNDS=HUST_MAP.bounds;
const CAMPUS_LABEL_SPRITES=[];
function campusShape(feature){
  function path(points,C){const p=new C();points.forEach(([x,z],i)=>i?p.lineTo(x,-z):p.moveTo(x,-z));p.closePath();return p;}
  const shape=path(feature.p,THREE.Shape);(feature.holes||[]).forEach(h=>shape.holes.push(path(h,THREE.Path)));return shape;
}
function buildCampus(scene){
  const T=THREE,root=new T.Group();scene.add(root);
  const material=color=>new T.MeshStandardMaterial({color,roughness:.92});
  function add(geometry,mat){const m=new T.Mesh(geometry,mat);m.receiveShadow=true;root.add(m);return m;}
  function area(a,color,y,order){const geo=new T.ShapeGeometry(campusShape(a));geo.rotateX(-Math.PI/2);geo.translate(0,y,0);const mat=material(color);mat.polygonOffset=true;mat.polygonOffsetFactor=-1;mat.polygonOffsetUnits=-order;const m=add(geo,mat);m.renderOrder=order;return m;}
  HUST_MAP.boundary.forEach(p=>area({p},0x81977a,-.52,1));
  const areaColors={green:0x6f8968,forest:0x536f55,water:0x527e80,sport:0x55725d,paving:0xb5b09e};
  const layers={green:[-.44,2],forest:[-.36,3],water:[-.30,4],paving:[-.26,5],sport:[-.22,6]};
  [...HUST_MAP.areas].sort((a,b)=>layers[a.type][1]-layers[b.type][1]).forEach(a=>area(a,a.sport==='athletics'?0x996653:areaColors[a.type],...layers[a.type]));
  function roads(extra,curb){
    const positions=[],colors=[];
    HUST_MAP.roads.forEach(r=>{
      const foot=['footway','path','steps','pedestrian'].includes(r.type),color=new T.Color(curb?0xc0b7a4:foot?0xb8ad96:0x56605d);
      for(let i=1;i<r.p.length;i++){
        const [ax,az]=r.p[i-1],[bx,bz]=r.p[i],dx=bx-ax,dz=bz-az,length=Math.hypot(dx,dz);if(length<.1)continue;
        const half=(r.w+extra)/2,nx=-dz/length*half,nz=dx/length*half,y=curb?-.19:-.175;
        [[ax+nx,y,az+nz],[ax-nx,y,az-nz],[bx+nx,y,bz+nz],[ax-nx,y,az-nz],[bx-nx,y,bz-nz],[bx+nx,y,bz+nz]].forEach(v=>{positions.push(...v);colors.push(color.r,color.g,color.b);});
      }
    });
    const geo=new T.BufferGeometry();geo.setAttribute('position',new T.Float32BufferAttribute(positions,3));geo.setAttribute('color',new T.Float32BufferAttribute(colors,3));geo.computeVertexNormals();
    const mat=new T.MeshStandardMaterial({vertexColors:true,roughness:.95,side:T.DoubleSide,polygonOffset:true,polygonOffsetFactor:-1,polygonOffsetUnits:curb?-7:-8});const m=add(geo,mat);m.renderOrder=curb?7:8;
  }roads(2,true);roads(0,false);
  // Three architectural families; subdued glazing avoids distant checkerboard shimmer.
  const styles=[{wall:0xdfd6c4,roof:0x7b8177},{wall:0xbfa58a,roof:0x686f64},{wall:0xc4cdd0,roof:0x64767b}];
  const wallTextures=styles.map((s,i)=>{const c=document.createElement('canvas');c.width=256;c.height=256;const g=c.getContext('2d');g.fillStyle=['#e4ddd0','#c0aa94','#ccd3d3'][i];g.fillRect(0,0,256,256);g.fillStyle=['#89938e','#827e74','#83979b'][i];g.fillRect(65,49,126,137);g.fillStyle=['#9da8a1','#99998b','#a0b2b3'][i];g.fillRect(69,53,118,62);g.fillStyle='#c4c6b9';g.fillRect(125,49,5,137);g.fillRect(60,187,137,7);g.fillStyle=['#d1c8b8','#b29d87','#b5c0c2'][i];g.fillRect(0,248,256,8);const t=new T.CanvasTexture(c);t.colorSpace=T.SRGBColorSpace;t.wrapS=t.wrapT=T.RepeatWrapping;t.repeat.set(.18,.25);t.anisotropy=16;return t;});
  const buckets=Array.from({length:6},()=>({p:[],n:[],uv:[],c:[]})),roofDetails=[],edges=[];
  HUST_MAP.buildings.forEach((b,i)=>{
    const family=/宿舍|公寓|舍|栋/.test(b.name)?1:/图书馆|实验|科技|研究/.test(b.name)?2:0,style=styles[family];
    const geo=new T.ExtrudeGeometry(campusShape(b),{depth:b.h,bevelEnabled:false,steps:1});geo.rotateX(-Math.PI/2);geo.translate(0,-.18,0);
    const p=geo.getAttribute('position'),n=geo.getAttribute('normal'),uv=geo.getAttribute('uv');
    geo.groups.forEach(g=>{
      const bucket=buckets[family*2+(g.materialIndex===0?0:1)],color=new T.Color(g.materialIndex===0?style.roof:0xffffff);color.multiplyScalar(.96+(i%7)*.012);
      for(let j=g.start;j<g.start+g.count;j++){bucket.p.push(p.getX(j),p.getY(j),p.getZ(j));bucket.n.push(n.getX(j),n.getY(j),n.getZ(j));bucket.uv.push(uv.getX(j),uv.getY(j));bucket.c.push(color.r,color.g,color.b);}
    });
    [b.p,...(b.holes||[])].forEach(p=>{for(let j=1;j<p.length;j++){const a=p[j-1],c=p[j];edges.push([a[0],a[1],c[0],c[1],b.h]);}});
    const xs=b.p.map(p=>p[0]),zs=b.p.map(p=>p[1]),x=(Math.min(...xs)+Math.max(...xs))/2,z=(Math.min(...zs)+Math.max(...zs))/2;
    if(i%3===0&&Math.max(...xs)-Math.min(...xs)>14&&Math.max(...zs)-Math.min(...zs)>14&&!(b.holes||[]).length)roofDetails.push([x,b.h+.4,z,family]);
    geo.dispose();
  });
  buckets.forEach((b,i)=>{
    const geo=new T.BufferGeometry();geo.setAttribute('position',new T.Float32BufferAttribute(b.p,3));geo.setAttribute('normal',new T.Float32BufferAttribute(b.n,3));geo.setAttribute('uv',new T.Float32BufferAttribute(b.uv,2));geo.setAttribute('color',new T.Float32BufferAttribute(b.c,3));
    const mat=new T.MeshStandardMaterial({vertexColors:true,map:i%2?wallTextures[Math.floor(i/2)]:null,roughness:i%2?.83:.96,metalness:i%2?.04:0,polygonOffset:true,polygonOffsetFactor:1,polygonOffsetUnits:1});
    if(i%2){const base=['vec3(0.773,0.723,0.631)','vec3(0.527,0.402,0.296)','vec3(0.604,0.651,0.651)'][Math.floor(i/2)];mat.onBeforeCompile=shader=>{shader.fragmentShader=shader.fragmentShader.replace('#include <map_fragment>','#include <map_fragment>\n diffuseColor.rgb = mix(diffuseColor.rgb, diffuseColor.rgb / max(sampledDiffuseColor.rgb, vec3(0.001)) * '+base+', smoothstep(180.0, 800.0, length(vViewPosition)));');};mat.customProgramCacheKey=()=>String(i);}
    const m=add(geo,mat);m.castShadow=true;
  });
  const parapets=new T.InstancedMesh(new T.BoxGeometry(1,.55,.32),material(0xbab5a4),edges.length),trimDummy=new T.Object3D();
  edges.forEach(([ax,az,bx,bz,h],i)=>{trimDummy.position.set((ax+bx)/2,h+.1,(az+bz)/2);trimDummy.rotation.y=-Math.atan2(bz-az,bx-ax);trimDummy.scale.set(Math.hypot(bx-ax,bz-az),1,1);trimDummy.updateMatrix();parapets.setMatrixAt(i,trimDummy.matrix);});parapets.userData.nearDetail=true;parapets.receiveShadow=true;root.add(parapets);
  const equipment=new T.InstancedMesh(new T.BoxGeometry(3,.8,2),material(0x9ca49c),roofDetails.length),roofDummy=new T.Object3D();roofDetails.forEach(([x,y,z,f],i)=>{roofDummy.position.set(x,y,z);roofDummy.rotation.y=f===2?Math.PI/2:0;roofDummy.updateMatrix();equipment.setMatrixAt(i,roofDummy.matrix);});equipment.castShadow=true;equipment.userData.nearDetail=true;root.add(equipment);
  // Painted court markings follow the mapped rectangle, rather than a world-axis grid.
  const paint=[];
  function stroke(a,b,width=.18){const dx=b[0]-a[0],dz=b[1]-a[1],l=Math.hypot(dx,dz);if(l<.01)return;const nx=-dz/l*width/2,nz=dx/l*width/2;[[a[0]+nx,a[1]+nz],[a[0]-nx,a[1]-nz],[b[0]+nx,b[1]+nz],[a[0]-nx,a[1]-nz],[b[0]-nx,b[1]-nz],[b[0]+nx,b[1]+nz]].forEach(([x,z])=>paint.push(x,-.195,z));}
  HUST_MAP.areas.filter(a=>a.type==='sport'&&a.p.length===5&&['soccer','basketball','tennis','volleyball','badminton'].includes(a.sport)).forEach(a=>{
    const [o,u,,v]=a.p,point=(x,z)=>[o[0]+(u[0]-o[0])*x+(v[0]-o[0])*z,o[1]+(u[1]-o[1])*x+(v[1]-o[1])*z];
    [[.06,.06,.94,.06],[.94,.06,.94,.94],[.94,.94,.06,.94],[.06,.94,.06,.06],[.06,.5,.94,.5]].forEach(p=>stroke(point(p[0],p[1]),point(p[2],p[3])));
    if(a.sport==='soccer'){[[.25,.06,.25,.2],[.25,.2,.75,.2],[.75,.2,.75,.06],[.25,.94,.25,.8],[.25,.8,.75,.8],[.75,.8,.75,.94]].forEach(p=>stroke(point(p[0],p[1]),point(p[2],p[3])));const radius=Math.min(Math.hypot(u[0]-o[0],u[1]-o[1]),Math.hypot(v[0]-o[0],v[1]-o[1]))*.12,c=point(.5,.5);for(let i=0;i<48;i++)stroke([c[0]+Math.cos(i*Math.PI/24)*radius,c[1]+Math.sin(i*Math.PI/24)*radius],[c[0]+Math.cos((i+1)*Math.PI/24)*radius,c[1]+Math.sin((i+1)*Math.PI/24)*radius]);}
  });
  const paintGeo=new T.BufferGeometry();paintGeo.setAttribute('position',new T.Float32BufferAttribute(paint,3));paintGeo.computeVertexNormals();const paintMesh=add(paintGeo,new T.MeshStandardMaterial({color:0xdbd8bc,roughness:1,polygonOffset:true,polygonOffsetFactor:-1,polygonOffsetUnits:-9}));paintMesh.renderOrder=9;
  // Mapped trees retain their positions. Other vegetation is repeatable decoration.
  function inside(x,z,p){let hit=false;for(let i=0,j=p.length-1;i<p.length;j=i++){const a=p[i],b=p[j];if((a[1]>z)!==(b[1]>z)&&x<(b[0]-a[0])*(z-a[1])/(b[1]-a[1])+a[0])hit=!hit;}return hit;}
  const trees=HUST_MAP.trees.map(p=>[...p]),seen=new Set();
  const buildingBoxes=HUST_MAP.buildings.map(b=>({b,x0:Math.min(...b.p.map(p=>p[0])),x1:Math.max(...b.p.map(p=>p[0])),z0:Math.min(...b.p.map(p=>p[1])),z1:Math.max(...b.p.map(p=>p[1]))}));
  const noise=(x,z)=>{const v=Math.sin(x*12.9898+z*78.233)*43758.5453;return v-Math.floor(v);};
  function plant(x,z){if(trees.length>=7000)return;const key=Math.round(x/8)+','+Math.round(z/8);if(seen.has(key)||buildingBoxes.some(a=>x>a.x0-2&&x<a.x1+2&&z>a.z0-2&&z<a.z1+2&&inside(x,z,a.b.p)&&!(a.b.holes||[]).some(h=>inside(x,z,h))))return;seen.add(key);trees.push([x,z]);}
  HUST_MAP.areas.filter(a=>['green','forest'].includes(a.type)).forEach(a=>{
    const xs=a.p.map(p=>p[0]),zs=a.p.map(p=>p[1]),step=a.type==='forest'?19:24;
    for(let x=Math.min(...xs);x<Math.max(...xs);x+=step)for(let z=Math.min(...zs);z<Math.max(...zs);z+=step){if(trees.length>=7000)break;const px=x+(noise(x,z)-.5)*step*.8,pz=z+(noise(z,x)-.5)*step*.8;if(inside(px,pz,a.p)&&!(a.holes||[]).some(h=>inside(px,pz,h)))plant(px,pz);}
  });
  HUST_MAP.roads.filter(r=>!['footway','path','steps'].includes(r.type)).forEach(r=>{
    for(let i=1;i<r.p.length;i++){
      const [ax,az]=r.p[i-1],[bx,bz]=r.p[i],length=Math.hypot(bx-ax,bz-az);if(length<12)continue;
      for(let d=12;d<length;d+=24){const x=ax+(bx-ax)*d/length,z=az+(bz-az)*d/length;[-1,1].forEach(s=>plant(x-s*(bz-az)/length*(r.w/2+3),z+s*(bx-ax)/length*(r.w/2+3)));}
    }
  });
  const trunk=new T.InstancedMesh(new T.CylinderGeometry(.25,.42,4.5,6),material(0x81674d),trees.length);
  const crown=new T.InstancedMesh(new T.SphereGeometry(1,12,8),material(0x527c52),trees.length*3);
  const distantCrown=new T.InstancedMesh(new T.SphereGeometry(1,8,6),material(0x527c52),trees.length);
  const dummy=new T.Object3D();trees.forEach(([x,z],i)=>{
    dummy.rotation.set(0,0,0);dummy.position.set(x,1.9,z);dummy.scale.set(1,1,1);dummy.updateMatrix();trunk.setMatrixAt(i,dummy.matrix);
    const size=.8+noise(x,z)*.6,angle=noise(z,x)*Math.PI*2;
    dummy.position.set(x,6.5+size,z);dummy.rotation.set(0,angle,0);dummy.scale.set(size*3.7,size*3.4,size*3.6);dummy.updateMatrix();distantCrown.setMatrixAt(i,dummy.matrix);distantCrown.setColorAt(i,new T.Color([0x48634c,0x5f7954,0x778459,0x596e58][i%4]));
    for(let j=0;j<3;j++){const a=angle+j*Math.PI*2/3;dummy.position.set(x+Math.cos(a)*size*1.3,5.4+size*1.6+(j===0?1:0),z+Math.sin(a)*size*1.3);dummy.rotation.set(.1*j,a,.08*j);dummy.scale.set(size*2.6,size*(j===0?3:2.3),size*2.5);dummy.updateMatrix();crown.setMatrixAt(i*3+j,dummy.matrix);crown.setColorAt(i*3+j,new T.Color([0x48634c,0x5f7954,0x778459,0x596e58][i%4]).multiplyScalar(.91+j*.06));}
  });[trunk,crown].forEach(m=>{m.castShadow=true;m.receiveShadow=true;root.add(m);});
  distantCrown.receiveShadow=true;root.add(distantCrown);
  // Only nearby trees carry three canopy lobes; keep the full-campus view inexpensive.
  const sourceNear=crown.instanceMatrix.array.slice(),sourceFar=distantCrown.instanceMatrix.array.slice(),colorNear=crown.instanceColor.array.slice(),colorFar=distantCrown.instanceColor.array.slice();let lastX=Infinity,lastZ=Infinity,lastRadius=-1;
  root.userData.updateVegetation=(focus,r)=>{const radius=r<900?Math.min(500,Math.max(120,r*1.3)):0;if(Math.hypot(focus.x-lastX,focus.z-lastZ)<15&&Math.abs(radius-lastRadius)<30)return;lastX=focus.x;lastZ=focus.z;lastRadius=radius;let near=0,far=0;
    trees.forEach(([x,z],i)=>{if(Math.hypot(x-focus.x,z-focus.z)<radius){crown.instanceMatrix.array.set(sourceNear.subarray(i*48,i*48+48),near*48);crown.instanceColor.array.set(colorNear.subarray(i*9,i*9+9),near*9);near++;}else{distantCrown.instanceMatrix.array.set(sourceFar.subarray(i*16,i*16+16),far*16);distantCrown.instanceColor.array.set(colorFar.subarray(i*3,i*3+3),far*3);far++;}});
    crown.count=near*3;distantCrown.count=far;[crown,distantCrown].forEach(m=>{m.instanceMatrix.needsUpdate=true;m.instanceColor.needsUpdate=true;m.computeBoundingSphere();});
  };
  HUST_MAP.labels.forEach(label=>{
    const c=document.createElement('canvas');c.width=768;c.height=128;const ctx=c.getContext('2d');ctx.fillStyle='#15382fe6';ctx.fillRect(0,0,768,128);
    ctx.font='600 44px Microsoft YaHei';ctx.textAlign='center';ctx.fillStyle='#f1f5de';ctx.fillText(label.name,384,80,730);
    const sprite=new T.Sprite(new T.SpriteMaterial({map:new T.CanvasTexture(c),depthTest:false,depthWrite:false}));sprite.renderOrder=20;sprite.position.set(label.x,label.h+12,label.z);sprite.scale.set(90,15,1);sprite.userData.name=label.name;root.add(sprite);CAMPUS_LABEL_SPRITES.push(sprite);
  });
  const circle=new T.Mesh(new T.RingGeometry(9.1,9.3,64),new T.MeshBasicMaterial({color:0xf0ead5,side:T.DoubleSide}));circle.rotation.x=-Math.PI/2;circle.position.y=-.16;root.add(circle);
  return root;
}
function drawCampusMap(ctx,sx,sy,scale){
  function polygon(a,color){ctx.fillStyle=color;ctx.beginPath();[a.p,...(a.holes||[])].forEach(p=>{p.forEach(([x,z],i)=>i?ctx.lineTo(sx(x),sy(-z)):ctx.moveTo(sx(x),sy(-z)));ctx.closePath();});ctx.fill('evenodd');}
  HUST_MAP.boundary.forEach(p=>polygon({p},'#142b29'));
  const colors={green:'#203c2e',forest:'#1e3b2c',water:'#235a69',sport:'#316052',paving:'#394344'};
  HUST_MAP.areas.forEach(a=>polygon(a,colors[a.type]));
  HUST_MAP.roads.forEach(r=>{ctx.strokeStyle=['path','footway','steps'].includes(r.type)?'#4d5d58':'#667673';ctx.lineWidth=Math.max(.6,r.w*scale);ctx.beginPath();r.p.forEach(([x,z],i)=>i?ctx.lineTo(sx(x),sy(-z)):ctx.moveTo(sx(x),sy(-z)));ctx.stroke();});
  HUST_MAP.buildings.forEach(b=>polygon(b,'#9aa99b'));
  ctx.font='12px Microsoft YaHei';const boxes=[];
  HUST_MAP.labels.forEach(l=>{
    const x=sx(l.x),y=sy(-l.z),width=ctx.measureText(l.name).width+10;
    if(x<30||x>ctx.canvas.width-30||y<30||y>ctx.canvas.height-30)return;
    for(const [dx,dy] of [[8,-24],[8,4],[-width-8,-24],[8,-50],[-width-8,4],[8,30],[-width-8,30]]){
      const box={x:x+dx,y:y+dy,w:width,h:20};
      if(box.x<30||box.x+width>ctx.canvas.width-30||box.y<30||boxes.some(b=>box.x<b.x+b.w+5&&box.x+box.w+5>b.x&&box.y<b.y+b.h+4&&box.y+box.h+4>b.y))continue;
      boxes.push(box);ctx.strokeStyle='#73918a';ctx.lineWidth=.8;ctx.beginPath();ctx.moveTo(x,y);ctx.lineTo(box.x+box.w/2,box.y+10);ctx.stroke();
      ctx.fillStyle='#142e2cec';ctx.fillRect(box.x,box.y,box.w,box.h);ctx.fillStyle='#d9eee1';ctx.fillText(l.name,box.x+5,box.y+14);break;
    }
  });
}
