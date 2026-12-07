// Run node webviz/check_campus.cjs; no network, GPU, or real MAVLink connection.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const THREE=require('./three.min.js');
function makeContext(){return {THREE,document:{createElement:()=>({width:0,height:0,getContext:()=>({fillRect(){},fillText(){}})})}};}
const context=makeContext();
vm.createContext(context);
vm.runInContext(fs.readFileSync(__dirname+'/hust-data.js','utf8')+'\n'+fs.readFileSync(__dirname+'/campus.js','utf8')+'\nthis.data=HUST_MAP;this.campus=buildCampus(new THREE.Scene());',context);
const {data,campus}=context;
assert.equal(data.meta.name,'华中科技大学主校区');
assert.equal(data.meta.license,'ODbL-1.0');
assert.ok(data.buildings.length>500);
assert.ok(data.labels.some(l=>l.name==='青年园'));
assert.ok(data.labels.some(l=>l.name.includes('图书馆')));
assert.ok(new Set(data.labels.map(l=>l.name)).size===data.labels.length);
let meshes=0,vertices=0;
campus.traverse(obj=>{
  if(!obj.geometry)return;
  meshes++;
  for(const attribute of ['position','normal','uv']){
    const values=obj.geometry.getAttribute(attribute)?.array;
    if(values)assert.ok(values.every(Number.isFinite),'Nonfinite '+attribute);
  }
  vertices+=obj.geometry.getAttribute('position')?.count||0;
  if(obj.isInstancedMesh)assert.ok(obj.instanceMatrix.array.every(Number.isFinite));
  if(obj.renderOrder>0&&obj.renderOrder<10){assert.ok(obj.material.polygonOffset,'Ground overlay lacks depth protection');}
});
assert.ok(vertices>50000,'Campus geometry was not generated');
assert.ok(meshes<250,'Building batching regressed');
const repeat=makeContext();vm.createContext(repeat);vm.runInContext(fs.readFileSync(__dirname+'/hust-data.js','utf8')+'\n'+fs.readFileSync(__dirname+'/campus.js','utf8')+'\nthis.campus=buildCampus(new THREE.Scene());',repeat);
const instances=root=>root.children.filter(m=>m.isInstancedMesh).map(m=>Array.from(m.instanceMatrix.array));
assert.deepEqual(instances(campus),instances(repeat.campus),'Decorative vegetation changes on reload');
function treeTriangleCost(){return campus.children.filter(m=>m.isInstancedMesh).reduce((sum,m)=>sum+m.count*(m.geometry.index?.count||m.geometry.attributes.position.count)/3,0);}
campus.userData.updateVegetation(new THREE.Vector3(1200,0,-500),3600);
assert.ok(treeTriangleCost()<1000000,'Overview vegetation detail exceeded budget');
campus.userData.updateVegetation(new THREE.Vector3(1200,0,-500),250);
assert.ok(treeTriangleCost()<1400000,'Nearby foliage detail exceeded budget');
console.log(`Campus OK: ${data.buildings.length} footprints, ${meshes} meshes, ${vertices} vertices.`);
