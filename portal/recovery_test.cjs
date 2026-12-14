const assert=require('node:assert/strict');
const src=require('node:fs').readFileSync(__dirname+'/ui.js','utf8');
let scheduled, calls=0;
const {api,live}=Function('document','setTimeout','clearTimeout','fetch',
 "const window={isSecureContext:true},location={protocol:'https:'};let timer;const seal=async()=>({op:'sealed'});"+src.slice(src.indexOf('async function live'),src.indexOf('const labels='))+'; return {api,live}')(
 {},(fn,ms)=>{if(ms===5000) scheduled=fn;else if(ms===8000)queueMicrotask(fn)},()=>{},
 (...args)=>{calls++;return request(...args)});
let request=async()=>{throw TypeError('offline')};
(async()=>{
 const el={isConnected:true};
 await live(el);
 assert.match(el.textContent,/Нет ответа/);
 request=async()=>Response.json({nodes:{}});
 await scheduled();
 assert.match(el.innerHTML,/Германия/);
 scheduled=null;
 request=async()=>Response.json({error:'denied'},{status:403});
 await live(el);
 assert.equal(scheduled,null);
 request=(_,opts)=>new Promise((_,reject)=>opts.signal.addEventListener('abort',()=>reject(opts.signal.reason)));
 await assert.rejects(api({op:'me'}),/Нет ответа/);
 request=async()=>new Response('',{status:503});
 calls=0;
 await assert.rejects(api({op:'question'}),/временно/);
 assert.equal(calls,1);
 for(const [response,pattern] of [
  [new Response('<html>secret</html>'),/другой формат.*200/],
  [new Response(null,{status:204}),/пустой ответ/],
  [new Response('',{headers:{'Content-Type':'application/json'}}),/пустой ответ/],
  [new Response('{',{headers:{'Content-Type':'application/json'}}),/прочитать JSON/],
  [new Response('gateway',{status:502}),/недоступен.*502/],
  [new Response(null,{status:307}),/перенаправил/],
  [{type:'opaqueredirect',status:0},/перенаправил/],
  [Response.json(null),/Неверный формат/],
  [Response.json({error:'denied'},{status:400}),/denied/]
 ]){
  request=async(url,opts)=>{assert.equal(opts.redirect,'manual');return response};
  await assert.rejects(api({op:'question'}),pattern)
 }
 request=async()=>new Response('{}',{headers:{'Content-Type':'Application/JSON; charset=utf-8'}});
 assert.deepEqual(await api({op:'me'}),{});
 for(const op of ['register','bind','reset']){
  request=async()=>{throw TypeError('offline')};
  await assert.rejects(api({op}),/Сервис авторизации не отвечает/);
  request=async()=>new Response('',{status:504});
  await assert.rejects(api({op}),/Сервис авторизации не отвечает/);
  request=async()=>Response.json({error:'Занято'},{status:400});
  await assert.rejects(api({op}),/Занято/);
 }
 for(const op of ['me','status']){
  calls=0;
  request=async()=>{if(calls===1)throw TypeError('offline');return Response.json({ok:true})};
  assert.deepEqual(await api({op}),{ok:true});
  assert.equal(calls,2)
 }
 console.log('RECOVERY_OK')
})()
