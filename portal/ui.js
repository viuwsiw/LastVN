const modal=document.querySelector('#panel'), box=modal.querySelector('form'), enter=document.querySelector('#enter');
let data={}, user=null, bot='', timer, expiresAt=0;
function telegramLink(){
 return '<a class="pill" href="https://t.me/'+bot+'?start=verify" target="_blank" rel="noopener noreferrer">Открыть @'+bot+' ↗</a>'
}
async function live(el){
 if(!el.isConnected)return;
 if(!document.hidden){
  try{
   const d=await api({op:'admin'});
   if(!el.isConnected)return;
   const val=(k,s='')=>!Number.isFinite(d[k])?'—':d[k].toLocaleString('ru-RU')+s;
   const row=(name,value,percent)=>'<div>'+name+'<b>'+value+'</b>'+(Number.isFinite(percent)?'<meter min="0" max="100" value="'+percent+'"></meter>':'')+'</div>';
   const nodes=Object.entries({de:'Германия',ru:'Россия',mail:'Авторизация'}).map(([k,n])=>'<span class="'+(d.nodes[k]===true?'up':d.nodes[k]===false?'down':'')+'">'+n+' · '+(d.nodes[k]===true?'OK':d.nodes[k]===false?'Сбой':'—')+'</span>').join('');
   el.innerHTML='<div class="signals">'+nodes+'</div><p>Канал DE · '+val('link',' Мбит/с')+' по настройке</p><div class="gauges">'+
    row('↓ Входящий',val('rx',' Мбит/с'),100*d.rx/d.link)+row('↑ Исходящий',val('tx',' Мбит/с'),100*d.tx/d.link)+
    row('Процессор',val('cpu','%'),d.cpu)+row('Память',val('ram','%'),d.ram)+'</div><p>Пользователи и соединения</p><div class="gauges">'+
    row('С трафиком / всего',val('active')+' / '+val('total'))+row('Подключены',val('connected'))+
    row('Соединения',val('connections'))+row('Пул QoS',val('pool',' Мбит/с'))+'</div><small>Активность по QoS · '+(d.stamp?'замер в '+new Date(d.stamp*1000).toLocaleTimeString('ru-RU'):'нет свежего замера')+'</small>'
   webStats(el,d.web);
  }catch(e){el.textContent=e.message;if(!e.transient)return}
 }
 if(el.isConnected)timer=setTimeout(()=>live(el),5000)
}

async function api(form){
 const sending=['register','bind','reset'].includes(form.op)&&!form.challenge;
 try{
  const result=await requestForm(form);
  if(sending&&!(result.screen==='verify'&&result.challenge))throw Error('Сервис авторизации не отвечает');
  return result
 }catch(e){
  if(sending&&e.transient)throw Error('Сервис авторизации не отвечает');
  throw e
 }
}
async function requestForm(form){
 if(!window.isSecureContext||location.protocol!=='https:')throw Error('Откройте сайт через HTTPS.');
 if(['register','activate','login','bind','change','reset','tgregister','tgbind','tgunlock'].includes(form.op))form=await seal(form);
 const read=['status','admin','me','connection'].includes(form.op);
 const controller=new AbortController();
 const timeout=setTimeout(()=>controller.abort(),read?8000:35000);
 try{
  const req=await fetch('/account/',{
   method:'POST',mode:'same-origin',credentials:'same-origin',cache:'no-store',redirect:'manual',headers:{'Content-Type':'application/json','Accept':'application/json'},
   body:JSON.stringify(form),signal:controller.signal
  });
  if(req.type==='opaqueredirect'||(req.status>=300&&req.status<400))
   throw Error('Сервер перенаправил запрос кабинета. Проверьте адрес сайта.');
  const fail=message=>Object.assign(Error(message+' (HTTP '+req.status+')'),{transient:req.status>=500||req.ok||req.status===408});
  if(req.status>=500)throw fail('Сервис временно недоступен.');
  const mime=(req.headers.get('content-type')||'').split(';')[0].trim().toLowerCase();
  if(req.status===204)throw fail('Сервер вернул пустой ответ.');
  if(mime!=='application/json'&&!/^application\/[a-z0-9._+-]+\+json$/.test(mime))
   throw fail(req.ok?'Вместо данных кабинета сервер вернул другой формат.':'Запрос отклонён.');
  const body=await req.text();
  if(!body.trim())throw fail('Сервер вернул пустой ответ.');
  let result;
  try{result=JSON.parse(body)}catch{throw fail('Не удалось прочитать JSON сервера.')}
  if(!result||typeof result!=='object'||Array.isArray(result))throw fail('Неверный формат данных кабинета.');
  if(typeof result.error==='string'&&result.error)throw Error(result.error);
  if(!req.ok)throw fail('Запрос отклонён.');
  return result
 }catch(e){
  if(e.name==='AbortError'||e instanceof TypeError)
   throw Object.assign(Error(read?'Нет ответа от сервера.':'Ответ не получен. Проверьте результат перед повтором.'),{transient:true});
  throw e
 }finally{clearTimeout(timeout)}
}
const labels={
 login:['Войти','Для первого входа используйте имя из подписки и временный пароль.'],
 register:['Создать аккаунт','Подтвердите почту или выберите Telegram. VPN-доступ выдаёт администратор.'],
 activate:['Смените пароль','Подтвердите действующую подписку и придумайте новый пароль. Почта пока не нужна.'],
 offer:['Привязать почту?','Она пригодится для восстановления пароля. Этот шаг можно пропустить.'],
 bind:['Привязать почту','Введите действующий пароль и адрес для получения кода.'],
 reset:['Восстановить доступ','Введите логин. Если почта подтверждена, на неё придёт код.'],
 verify:['Проверьте почту','Код действует 10 минут. Проверьте также папку «Спам».'],
 change:['Смена пароля','Используйте не менее 10 символов.'],
 tgregister:['Через Telegram','Откройте бота, нажмите «Старт» или «Получить код». Подписку подключает администратор.'],
 tgbind:['Привязать Telegram','Получите код в личном чате с ботом и подтвердите привязку паролем кабинета.'],
 tgunlock:['Вход в мониторинг','Получите новый код в Telegram. Доступ откроется на один час.'],
 visits:['Журнал подключений','Данные, которыми поделились посетители. Храним до 7 дней, максимум 1000 записей.'],
 admin:['Обзор сервера','DE · Автообновление каждые 5 секунд'],
 profile:['Моя подписка','']
};
function field(name,title,type='text',auto='off',extra=''){
 return '<label>'+title+'<input required name="'+name+'" type="'+type+'" autocomplete="'+auto+'" '+extra+'></label>'
}
const jump=(s,t)=>'<button type="button" data-go="'+s+'">'+t+'</button>';
const loginField=field('login','Логин','text','username','maxlength="64" pattern="[A-Za-z0-9_.\\-]+"');
const passwordField=field('password','Пароль','password','current-password','maxlength="128"');
const nextField=field('next','Новый пароль','password','new-password','minlength="10" maxlength="128"')+field('repeat','Повторите пароль','password','new-password');
const emailField=field('email','Электронная почта','email','email','maxlength="254"');
const gib=v=>v==null?'—':(v/1073741824).toFixed(2)+' ГиБ';
function show(s,msg=''){
 clearTimeout(timer);
 let [title,intro]=labels[s], fields='',ok='',links='';
 if(s==='login'){
  fields=loginField+passwordField;ok='Войти';links=jump('reset','Забыли пароль?')+jump('register','Создать аккаунт')
 }else if(s==='register'){
  fields=emailField+loginField+field('password','Пароль · от 10 символов','password','new-password','minlength="10" maxlength="128"');ok='Получить код';links=(bot?jump('tgregister','Без почты · Через Telegram'):'')+jump('login','Уже есть подписка? Войти')
 }else if(['tgregister','tgbind','tgunlock'].includes(s)){
  fields=telegramLink()+(s==='tgregister'?loginField+field('password','Пароль · от 10 символов','password','new-password','minlength="10" maxlength="128"'):s==='tgbind'?passwordField:'')+field('code','Код из Telegram · 5 минут','text','one-time-code','maxlength="12" minlength="12" autocapitalize="characters"');
  ok='Подтвердить';links=jump(s==='tgregister'?'register':'profile','Назад')
 }else if(s==='visits'){
  fields='<div id="visits"></div>';links=jump('admin','К обзору сервера')
 }else if(s==='admin'){
  fields='<div id="monitor">Получаем данные…</div>';links=jump('visits','Журнал подключений')+jump('profile','Моя подписка')
 }else if(s==='activate'){
  fields=field('link','Личная ссылка подписки','url')+nextField;ok='Сохранить пароль';links=jump('login','Назад')
 }else if(s==='offer'){
  links=(bot?jump('tgbind','Привязать Telegram'):'')+jump('bind','Привязать почту')+jump('profile','Позже')
 }else if(s==='verify'){
  fields=field('code','Код из письма','text','one-time-code','inputmode="numeric" pattern="[0-9]{6}" maxlength="6"')+(data.op==='reset'?nextField:'');ok='Подтвердить';links=jump('resend','Запросить код заново')+jump(data.op,'Изменить данные')
 }else if(s==='bind'||s==='reset'){
  fields=s==='bind'?emailField+passwordField:loginField;ok='Получить код';links=jump(s==='bind'?'profile':'login','Назад')
 }else if(s==='change'){
  fields=passwordField+nextField;ok='Сменить пароль';links=jump('profile','Назад')
 }else if(s==='profile'){
  if(!user)return openPage('profile');
  data={};fields='<p id="user"></p>';
  if(user.admin!==undefined)fields+='<button class="pill" type="button" data-go="'+(user.admin?'admin':'tgunlock')+'">Обзор сервера →</button>';
  if(user.url){
   fields+='<div class="stats">'+[['Скачано',gib(user.used)],['Отправлено',gib(user.uploaded)],['Квота',user.quota?gib(user.quota):'Безлимит'],['Личный лимит',Number.isFinite(user.rate)&&user.rate?user.rate+' Мбит/с':'Не задан']].map(([l,v])=>'<p class="glass">'+l+'<b>'+v+'</b></p>').join('')+'</div><a id="sub" class="pill">Открыть подписку</a>'+jump('copy','Скопировать ссылку')+jump('profile','Обновить данные')
  }else fields+='<p class="no-plan">Нет активной подписки. Напишите администратору для подключения.</p><a href="https://t.me/iuanvl" class="pill">Написать в Telegram</a>';
  links=(bot&&!user.telegram?jump('tgbind','Привязать Telegram'):'')+(!user.email?jump('bind','Привязать почту'):'')+jump('change','Изменить пароль')+jump('logout','Выйти')
 }
 box.innerHTML='<h2>'+title+'</h2><p>'+intro+'</p>'+fields+'<p role="status"></p>'+(ok?'<button class="pill" type="submit">'+ok+'</button>':'')+links;
 if(s==='verify'){
  const resendButton=box.querySelector('[data-go=resend]');
  cooldown(resendButton);
  const expire=()=>{
   if(!resendButton.isConnected)return;
   if(Date.now()>=expiresAt){const next=data.op;data={};show(next,'Срок кода истёк. Запросите новый код.')}
   else setTimeout(expire,Math.max(1,expiresAt-Date.now()))
  };
  setTimeout(expire,600000)
 }
 if(s==='visits')visitLog(box.querySelector('#visits'));
 if(s==='admin')live(box.querySelector('#monitor'));
 if(s==='profile'){
  box.querySelector('#user').textContent=user.login+' · '+(user.email||'Почта не привязана')+(user.telegram?' · Telegram ✓':'');
  if(user.url)box.querySelector('#sub').href=user.url
 }
 box.querySelector('[role=status]').textContent=msg;
 if(s==='verify')box.querySelector('[role=status]').classList.add('mail-success');
 for(const input of box.querySelectorAll('input[type=password]')){
  const toggle=document.createElement('button');toggle.type='button';toggle.className='reveal';toggle.textContent='Показать';
  input.parentElement.classList.add('secret');
  input.after(toggle);
  toggle.onclick=()=>{input.type=input.type==='password'?'text':'password';toggle.textContent=input.type==='password'?'Показать':'Скрыть'};
 }

 box.querySelector('input,button,a')?.focus({preventScroll:true});
 modal.scrollTop=0;
 box.onsubmit=async e=>{
  e.preventDefault();
  const values=Object.fromEntries(new FormData(box)),button=box.querySelector('[type=submit]');
  if(!button||button.disabled)return;
  box.querySelector('[role=status]').classList.remove('mail-success');
  if(values.next&&values.next!==values.repeat){box.querySelector('[role=status]').textContent='Пароли не совпадают';return}
  delete values.repeat;button.disabled=true;const original=button.textContent;button.textContent='Подождите…';
  const form=s==='verify'?{...data,...values}:s==='activate'?{...data,...values,op:s}:{op:s,...values};
  try{
   const r=await api(form);
   if(!button.isConnected)return;
   if(r.screen==='verify')expiresAt=Date.now()+600000;
   data=r.screen==='verify'?{...form,challenge:r.challenge}:r.screen==='activate'?form:{};
   if(r.screen==='profile'||r.screen==='offer'){history.replaceState(null,'','#account');await refresh();show(r.screen==='offer'?'offer':user?'profile':'login')}
   else show(r.screen,r.message)
  }catch(err){box.querySelector('[role=status]').textContent=err.message}finally{button.disabled=false;button.textContent=original}
 }
}
async function refresh(){
 const r=await api({op:'me'});
 if(r.url&&!/^https:\/\/(?:92-243-74-67\.sslip\.io|lastvn\.ru)(?::19443)?\/sub\/[a-f0-9]{32}$/.test(r.url))
  throw Error('Неверный адрес подписки.');
 bot=/^[a-zA-Z0-9_]{5,32}$/.test(r.bot||'')?r.bot:'';
 user=r.login?r:null;
 enter.textContent='Личный кабинет'
}
async function openPage(s){
 if(s==='profile'){try{await refresh()}catch(e){show('login',e.message);return}if(!user)s='login'}
 show(s)
}

function cooldown(button){
 const until=Date.now()+60000;
 function tick(){
  if(!button.isConnected)return;
  const left=Math.ceil((until-Date.now())/1000);
  button.disabled=left>0;
  button.textContent='Запросить код заново'+(left>0?' · '+left+' с':'');
  if(left>0)setTimeout(tick,1000)
 }
 tick()
}
async function resend(button){
 const submit=box.querySelector('[type=submit]');
 if(button.disabled||!submit||submit.disabled||!['bind','reset','register'].includes(data.op))return;
 const note=box.querySelector('[role=status]');
 const {challenge,...original}=data;
 button.disabled=submit.disabled=true;
 note.textContent='Запрашиваем новый код…';
 try{
  const result=await api(original);
  if(!button.isConnected||data.challenge!==challenge)return;
  if(result.screen!=='verify'||!result.challenge)throw Error('Сервер не подтвердил повторный запрос.');
  expiresAt=Date.now()+600000;
  data={...original,challenge:result.challenge};
  const code=box.querySelector('[name=code]');
  code.value='';code.focus();
  note.classList.add('mail-success');
  note.textContent='Код отправлен на почту';
  cooldown(button)
 }catch(err){
  if(button.isConnected){note.classList.remove('mail-success');note.textContent=err.message;button.disabled=false}
 }finally{submit.disabled=false}
}
modal.onclick=async e=>{
 const dest=e.target.dataset.go;
 if(!dest)return;
 if(dest==='resend')return resend(e.target);
 try{

  if(dest==='copy'){
   try{await navigator.clipboard.writeText(user.url);e.target.textContent='Ссылка скопирована'}
   catch{const input=document.createElement('input');input.readOnly=true;input.value=user.url;input.setAttribute('aria-label','Ссылка для ручного копирования');e.target.replaceWith(input);input.select()}
   return
  }
  if(dest==='logout'){await api({op:'logout'});user=null;location.hash='top';return}
  data={};openPage(dest)
 }catch(err){box.querySelector('[role=status]').textContent=err.message}
};
const nodes=document.querySelector('.nodes'),checks=document.querySelector('#checks');
nodes.onclick=()=>{checks.hidden=!checks.hidden;nodes.setAttribute('aria-expanded',String(!checks.hidden))};
let checking=false;
async function updateNodes(){
 if(checking)return;
 checking=true;
 let state={};
 try{state=await api({op:'status'})}catch{}finally{checking=false}
 const rows=[];
 for(const id of ['ru','de','mail']){
  const node=document.getElementById(id), ok=state[id];
  node.className=ok===true?'up':ok===false?'down':'';
  const label=ok===true?'Доступен':ok===false?'Нет связи':'Нет данных';
  node.querySelector('b').textContent=label;
  const row=document.createElement('div');row.textContent=node.firstChild.textContent+' · '+label;rows.push(row);
 }
 document.querySelector('#report').replaceChildren(...rows);
 document.querySelector('#mailMessage').textContent=state.mail===true?'Письма будут поступать стабильно. Если нет письма — проверьте папку «Спам».':state.mail===false?'Письма с авторизацией могут не приходить. Подождите некоторое время, идёт устранение неполадок.':'Статус почты пока неизвестен.';
 const status=document.querySelector('#mailState');
 status.textContent='Почта · '+(state.mail===true?'Доступна':state.mail===false?'Недоступна':'Нет данных');
 status.className=state.mail===true?'up':state.mail===false?'down':'';
}
updateNodes();
window.addEventListener('online',updateNodes);
setInterval(()=>{if(!document.hidden)updateNodes()},30000);
const menu=document.querySelector('#menu'),toggleMenu=document.querySelector('#toggle');
function navOpen(open){menu.classList.toggle('open',open);toggleMenu.setAttribute('aria-expanded',String(open));toggleMenu.textContent=open?'Закрыть':'Меню'}
toggleMenu.onclick=()=>navOpen(!menu.classList.contains('open'));
document.addEventListener('click',e=>{if(e.target!==toggleMenu)navOpen(false)});
document.addEventListener('keydown',e=>{if(e.key==='Escape'){navOpen(false);checks.hidden=true;nodes.setAttribute('aria-expanded','false')}});
const ask=document.querySelector('#ask');
ask.onsubmit=async e=>{
 e.preventDefault();
 const button=ask.querySelector('button'),note=ask.querySelector('p');
 button.disabled=true;note.textContent='Отправляем…';
 try{
  await api({op:'question',...Object.fromEntries(new FormData(ask))});
  ask.reset();note.textContent='Вопрос отправлен. Ответ придёт на указанную почту.';
 }catch(error){note.textContent=error.message}
 finally{button.disabled=false}
};
async function route(){
 const hash=location.hash;
 const account=['#account','#register'].includes(hash);
 const questions=hash==='#questions'||hash==='#faq';
 document.querySelector('#landing').hidden=account||questions;
 document.querySelector('#questionsPage').hidden=!questions;
 document.querySelector('#accountPage').hidden=!account;
 document.title=account?'Личный кабинет · LastVN':questions?'Вопросы · LastVN':'LastVN — Частный VPN';
 box.replaceChildren();data={};
 if(account||questions)window.scrollTo({top:0,behavior:'instant'});
 else if(hash)document.getElementById(hash.slice(1))?.scrollIntoView();
 window.dispatchEvent(new Event('resize'));
 if(!account)return;
 box.textContent='Загрузка…';
 try{
  await refresh();
  if(location.hash===hash)show(user?'profile':hash==='#register'?'register':'login');
 }catch(e){if(location.hash===hash)show('login',e.message)}
}
window.addEventListener('hashchange',route);
route();
