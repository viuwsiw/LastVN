// Both streams complete each block at the same simulated instant.
const assert=require('node:assert/strict');
const vm=require('node:vm');
let now=0;
const counts={up:0,down:0,ping:0};
const context=vm.createContext({
 performance:{now:()=>now},setTimeout:cb=>setImmediate(cb),
 fetch:async(_,opts)=>{
  const mode=opts.headers['X-Measure'];
  const n=++counts[mode];
  if(mode!=='ping'&&n%2===0)now+=100;
  return {ok:true,headers:{get:()=>'application/octet-stream'},
   arrayBuffer:async()=>({byteLength:mode==='down'?1048576:2})};
 }
});
vm.runInContext(require('node:fs').readFileSync(__dirname+'/network.js','utf8'),context);
context.measureNetwork('fixture',null,()=>{}).then(r=>{
 assert.equal(counts.up,32);
 assert.equal(counts.down,8);
 assert.equal(r.up,8388608*.008/1600);
 assert.equal(r.down,8388608*.008/400);
 console.log('TRANSFER_OK');
});
