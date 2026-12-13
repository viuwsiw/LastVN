
function webStats(target,web){
 if(!web)return;
 const root=document.createElement('div');
 root.className='web-stats';
 const title=document.createElement('p');
 title.textContent='Сайт · за последние 5 минут онлайн '+web.active;
 const summary=document.createElement('p');
 summary.textContent='Всего визитов: '+web.total+' · Входов: '+web.logins+' · Аккаунтов с входом: '+web.accounts;
 const table=document.createElement('table');
 const header=table.createTHead().insertRow();
 for(const caption of ['МСК','Браузеры','Визиты','Входы']){
  const th=document.createElement('th');th.textContent=caption;header.append(th)
 }
 const body=table.createTBody();
 for(const d of web.days){
  const row=body.insertRow();
  const date=new Date(d.day*86400000).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit',timeZone:'UTC'});
  for(const field of [date,d.browsers,d.visits,d.logins])row.insertCell().textContent=field;
 }
 const foot=document.createElement('small');
 foot.textContent='Статистика с момента установки. Новый визит после 30 минут без активности или в начале дня. Входы включают регистрацию.';
 root.append(title,summary,table,foot);target.append(root)
}

async function visitLog(el,action='list',before=''){
 if(!el.isConnected)return;
 if(action==='clear'&&!confirm('Удалить все записи журнала подключений?'))return;
 el.textContent='Загрузка…';
 try{
  const log=await api({op:'visits',action,before});
  if(!el.isConnected)return;
  el.replaceChildren();
  function control(label,cmd,cursor=''){
   const button=document.createElement('button');
   button.type='button';button.textContent=label;
   button.onclick=()=>visitLog(el,cmd,cursor);el.append(button)
  }
  control(log.enabled?'Отключить приём данных':'Включить приём данных',log.enabled?'off':'on');
  control('Обновить','list');
  if(!log.rows.length)el.append('Нет записей');
  for(const item of log.rows){
   const entry=document.createElement('details'),head=document.createElement('summary'),text=document.createElement('p');
   head.textContent=new Date(item.ts*1000).toLocaleString('ru-RU',{timeZone:'Europe/Moscow'})+' МСК · '+item.ip;
   text.textContent=[item.country,item.city,item.device,item.model||'Модель неизвестна',item.ua].filter(Boolean).join('\n');
   entry.append(head,text);el.append(entry)
  }
  if(log.more)control('Более ранние записи','list',String(log.rows.at(-1).id));
  if(log.rows.length)control('Очистить журнал','clear');
  const current=el.firstChild;
  setTimeout(()=>{
   if(el.isConnected&&el.firstChild===current){
    el.replaceChildren('Журнал скрыт через минуту.');
    control('Открыть заново','list')
   }
  },60000)
 }catch(e){el.textContent=e.message}
}

;(()=>{
 const get=id=>document.getElementById(id);
 const refresh=get('netRefresh'),send=get('sendConnection'),note=get('netNote');
 const ua=navigator.userAgent;
 const iosTablet=/iPad/.test(ua)||(/Macintosh/.test(ua)&&navigator.maxTouchPoints>1);
 const device=iosTablet?'iPad':/iPhone/.test(ua)?'iPhone':/Android/.test(ua)?(/Mobile/.test(ua)?'Смартфон Android':'Планшет Android'):
  /Windows/.test(ua)?'Компьютер · Windows':/Macintosh/.test(ua)?'Mac · macOS':/Linux/.test(ua)?'Компьютер · Linux':'Устройство неизвестно';
 const browser=/Edg\//.test(ua)?'Edge':/Firefox|FxiOS/.test(ua)?'Firefox':/YaBrowser/.test(ua)?'Яндекс':/Chrome|CriOS/.test(ua)?'Chrome':/Safari/.test(ua)?'Safari':'';
 get('netDevice').textContent=[device,browser].filter(Boolean).join(' · ');
 function display(d){
  get('netIp').textContent=d.ip||'Не определён';
  get('netFallback').hidden=!!d.ip||location.origin==='https://lastvn.ru:19443';
  get('netFlag').textContent=/^[A-Z]{2}$/.test(d.cc)?String.fromCodePoint(...[...d.cc].map(c=>127397+c.charCodeAt(0))):'';
  get('netPlace').textContent=[d.country||d.cc,d.city].filter(Boolean).join(', ')||'Не определено';
  get('netShare').hidden=!d.enabled||!d.ip;
 }
 refresh.onclick=async()=>{
  if(refresh.disabled)return;
  refresh.disabled=send.disabled=true;note.textContent='';
  try{display(await api({op:'connection'}))}
  catch(e){display({});note.textContent=e.message}
  finally{refresh.disabled=send.disabled=false}
 };
 send.onclick=async()=>{
  if(send.disabled)return;
  refresh.disabled=send.disabled=true;
  try{
   let model='';
   try{model=(await navigator.userAgentData?.getHighEntropyValues?.(['model']))?.model||''}catch{}
   if(model)get('netDevice').textContent=[device,model,browser].filter(Boolean).join(' · ');
   display(await api({op:'share_connection',consent:'yes',device,model}));
   get('netShare').hidden=true;note.textContent='Данные отправлены администратору.'
  }catch(e){note.textContent=e.message}
  finally{refresh.disabled=send.disabled=false}
 };
 let memory,busy=false;
 async function presence(){
  if(document.hidden||busy)return;
  busy=true;
  try{
   const day=Math.floor((Date.now()+10800000)/86400000);
   let state=memory;
   try{state=JSON.parse(localStorage.getItem('lv-day'))||memory}catch{}
   if(state?.day!==day||!/^([a-f0-9]{32})$/.test(state.id)){
    state={day,id:Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('')};
    try{localStorage.setItem('lv-day',JSON.stringify(state))}catch{}
   }
   memory=state;
   await api({op:'presence',browser:state.id})
  }catch{}finally{busy=false}
 }
 refresh.onclick();presence();
 document.addEventListener('visibilitychange',()=>{presence();if(!document.hidden)refresh.onclick()});
 window.addEventListener('online',()=>{refresh.onclick();presence()});
 setInterval(presence,60000);
})();
