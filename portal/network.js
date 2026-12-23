
// Same-origin HTTPS round trips include the proxy and application path.
;function stopNetwork(){
 networkView.active?.abort();
 networkView.active=null;
}
function netMedian(values){
 const sorted=[...values].sort((a,b)=>a-b),mid=Math.floor(values.length/2);
 return values.length?(sorted[mid]+sorted[values.length-1-mid])/2:null;
}
async function measureNetwork(grant,signal,progress){
 const upload=new Uint8Array(262144);
 const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
 async function send(mode){
  const res=await fetch('/network-test/',{method:'POST',credentials:'same-origin',mode:'same-origin',
   redirect:'error',cache:'no-store',signal,body:mode==='up'?upload:new Uint8Array(0),
   headers:{'Content-Type':'application/octet-stream','X-Measure':mode,'X-Grant':grant}});
  if(!res.ok||res.headers.get('content-type')!=='application/octet-stream')throw Error('probe');
  const bytes=(await res.arrayBuffer()).byteLength;
  if(bytes!==(mode==='down'?1048576:2))throw Error('size');
  return mode==='up'?upload.length:bytes
 }
 async function ping(){
  const start=performance.now();
  await send('ping');
  return Math.max(.1,performance.now()-start)
 }
 async function load(mode){
  const times=[],start=performance.now();
  let bytes=0,remaining=mode==='up'?32:8,end=0;
  async function pump(){
   while(remaining-->0&&performance.now()-start<3000){
    const transferred=await send(mode);
    bytes+=transferred;
    end=performance.now()
   }
  }
  let finished=false;
  async function sample(){
   while(!finished&&times.length<26){
    const value=await ping();
    if(!finished)times.push(value);
    await pause(75)
   }
  }
  await Promise.all([Promise.all([pump(),pump()]).finally(()=>{finished=true}),sample()]);
  return {speed:bytes*.008/Math.max(1,end-start),delay:times.length>=2?netMedian(times):null}
 }
 progress('1 из 3 · Задержка без нагрузки');
 await ping();
 const base=[];
 for(let i=0;i<7;i++){base.push(await ping());await pause(80)}
 progress('2 из 3 · Отправка данных');
 const up=await load('up');
 await pause(400);
 progress('3 из 3 · Приём данных');
 const down=await load('down');
 return {idle:netMedian(base),jitter:netMedian(base.slice(1).map((v,i)=>Math.abs(v-base[i]))),
  up:up.speed,down:down.speed,upDelay:up.delay,downDelay:down.delay}
}
function netAdvice(r){
 const peak=Math.max(r.upDelay||0,r.downDelay||0);
 if(peak-r.idle>=Math.max(40,r.idle*.5)){
  const direction=r.upDelay>=r.downDelay?'отдаче':'приёме';
  return 'При '+direction+' задержка выросла на '+Math.round(peak-r.idle)+' мс. Возможна очередь на пути. Остановите фоновые загрузки и сравните с другой сетью.'
 }
 if(r.jitter>=15)return 'Задержка нестабильна. Сравните Wi-Fi и мобильную сеть на одном устройстве.';
 if(r.upDelay===null||r.downDelay===null)return 'Для оценки очередей под нагрузкой недостаточно замеров.';
 return 'В этом коротком тесте сильного роста задержки не видно. Для сравнения повторите в той же сети с VPN и без него.'
}
async function networkView(root,admin){
 const add=(tag,text,parent=root)=>{
  const el=document.createElement(tag);el.textContent=text;parent.append(el);return el
 };
 const button=(label,parent)=>{
  const b=add('button',label,parent);b.type='button';b.className='pill';return b
 };
 const ms=n=>n==null?'—':Math.round(n)+' мс';
 const when=t=>new Date(t*1000).toLocaleTimeString('ru-RU');
 const history=add('div','');
 const credit=add('a','Данные ASN · DB-IP');
 credit.href='https://db-ip.com';credit.rel='noopener noreferrer';credit.target='_blank';
 function showReports(rows){
  history.replaceChildren();
  add('h3',admin?'Отчёты за сутки':'Переданные отчёты за сутки',history);
  if(!rows.length)add('small','Пока нет отчётов',history);
  for(const r of rows){
   const item=add('section','',history);
   add('b',(admin?r.name+' · ':'')+when(r.time)+(r.asn?' · AS'+r.asn:''),item);
   add('p','Без нагрузки '+ms(r.idle)+' · Разброс '+ms(r.jitter),item);
   add('p','↑ '+r.up+' Мбит/с · '+ms(r.upDelay)+'   ↓ '+r.down+' Мбит/с · '+ms(r.downDelay),item)
  }
 }
 if(admin){
  const refresh=button('Обновить');
  refresh.onclick=()=>{root.replaceChildren();networkView(root,true)};
  try{
   const d=await api({op:'net_admin'});
   const tcp=add('div','');root.prepend(tcp);
   add('h3','TCP на DE'+(d.stamp?' · '+when(d.stamp):''),tcp);
   if(!d.tcp.length)add('p',d.stamp?'Нет активных подключений на выбранных портах.':'Нет свежих данных.',tcp);
   for(const t of d.tcp){
    const item=add('section','',tcp);
    add('b',t.group+' · соединений '+t.sockets,item);
    add('p','RTT '+ms(t.rtt)+' · За час '+ms(t.baseline)+' · Повторы байтов '+(t.repeat==null?'—':t.repeat+'%'),item)
   }
   add('small','Медиана RTT активных сокетов. Повторы байтов за интервал не равны потерям пакетов.',tcp);
   add('h3','Сети по отчётам',tcp);
   if(!d.networks.length)add('p',d.asnReady?'Для сравнения нужны три разных аккаунта в одной сети.':'Локальная база ASN не подключена.',tcp);
   for(const n of d.networks)add('p','AS'+n.asn+' · '+n.users+' чел. · '+ms(n.idle)+' · Изменение под нагрузкой '+ms(n.rise),tcp);
   showReports(d.reports)
  }catch(e){history.textContent=e.message}
  return
 }
 const panel=add('div','');root.prepend(panel);
 const run=button('Начать проверку',panel);
 const status=add('p','Результат останется в браузере, пока вы не отправите его поддержке.',panel);
 status.setAttribute('aria-live','polite');
 const out=add('div','',panel);
 let serial=0;
 async function update(){
  const id=++serial;
  try{const d=await api({op:'net_history'});if(serial===id)showReports(d.reports)}
  catch{if(serial===id)history.textContent='История временно недоступна.'}
 }
 update();
 run.onclick=async()=>{
  if(networkView.active){run.disabled=true;stopNetwork();return}
  const job=networkView.active=new AbortController();
  const timer=setTimeout(()=>job.abort('timeout'),30000);
  run.textContent='Остановить';out.replaceChildren();status.textContent='Подключаемся…';
  try{
   const {grant}=await api({op:'net_start'});
   if(job.signal.aborted)return;
   const r=await measureNetwork(grant,job.signal,text=>status.textContent=text);
   if(job.signal.aborted)throw Error('aborted');
   status.textContent=netAdvice(r);
   for(const [label,value] of [['Задержка HTTPS',ms(r.idle)],['Разброс',ms(r.jitter)],
     ['Отдача',r.up.toFixed(1)+' Мбит/с · '+ms(r.upDelay)],['Приём',r.down.toFixed(1)+' Мбит/с · '+ms(r.downDelay)]]){
    const item=add('section','',out);add('small',label,item);add('b',value,item)
   }
   add('small','Скорость короткой передачи до сайта. Прочерк означает, что для замера задержки не хватило времени.',out);
   if(Object.values(r).includes(null))return;
   add('p','Поддержка увидит логин, время, результаты и номер сети выхода (ASN), если он известен. При VPN это может быть сеть сервера. Хранение до 24 часов.',out);
   const share=button('Передать отчёт поддержке',out);
   share.onclick=async()=>{
    share.disabled=true;
    try{
     await api({op:'net_share',grant,consent:'yes',...Object.fromEntries(Object.entries(r).map(([k,v])=>[k,v.toFixed(2)]))});
     share.textContent='Отчёт передан';update()
    }catch(e){share.textContent=e.message}
   }
  }catch(e){
   status.textContent=job.signal.aborted?(job.signal.reason==='timeout'?'Замер занял слишком много времени.':'Проверка остановлена.'):'Не удалось завершить замер. Проверьте соединение и повторите.'
  }finally{
   clearTimeout(timer);
   if(job.signal.aborted&&status.textContent==='Подключаемся…')status.textContent='Проверка остановлена.';
   job.abort();
   if(networkView.active===job)networkView.active=null;
   run.disabled=false;run.textContent='Проверить ещё раз'
  }
 }
}
