const modal=document.querySelector('#panel'), box=modal.querySelector('form'), enter=document.querySelector('#enter');
let invitation="",telegramLogin=false, data={}, user=null, bot='', timer, expiresAt=0;
function telegramLink(action='verify'){
 return '<a class="pill" href="https://t.me/'+bot+'?start='+action+'" target="_blank" rel="noopener noreferrer">Открыть @'+bot+' ↗</a>'
}
async function live(el){
 if(!el.isConnected)return;
 if(!document.hidden){
  try{
   const d=await api({op:'admin'});
   if(!el.isConnected)return;
   const val=(k,s='')=>!Number.isFinite(d[k])?'—':d[k].toLocaleString('ru-RU')+s;
   const row=(name,value,percent)=>'<div>'+name+'<b>'+value+'</b>'+(Number.isFinite(percent)?'<meter min="0" max="100" value="'+percent+'"></meter>':'')+'</div>';
   const nodes=Object.entries({de:'Германия',ru:'Россия',mail:'Почта'}).map(([k,n])=>'<span class="'+(d.nodes[k]===true?'up':d.nodes[k]===false?'down':'')+'">'+n+' · '+(d.nodes[k]===true?'OK':d.nodes[k]===false?'Сбой':'—')+'</span>').join('');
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
  let result;
  try{result=await requestForm(form)}
  catch(e){
   if(!['status','me','auth_key'].includes(form.op)||!e.transient)throw e;
   await new Promise(resolve=>setTimeout(resolve,1000+Math.random()*250));
   result=await requestForm(form)
  }
  if(sending&&!(result.screen==='verify'&&result.challenge))throw Error('Сервис авторизации не отвечает');
  return result
 }catch(e){
  if(sending&&e.transient)throw Error('Сервис авторизации не отвечает');
  throw e
 }
}
async function requestForm(form){
 if(!window.isSecureContext||location.protocol!=='https:')throw Error('Откройте сайт через HTTPS.');
 const message=['question','connection','share_connection','presence','admin','visits','status'].includes(form.op)
  ?'Сервис временно недоступен.':'Сервис авторизации не отвечает';
 if(['register','activate','login','bind','change','reset','tgregister','tglogin','tgbind','tgunlock'].includes(form.op)){
  try{form=await seal(form)}catch{throw Error(message)}
 }
 const read=['session','status','admin','me','connection'].includes(form.op);
 const controller=new AbortController();
 const timeout=setTimeout(()=>controller.abort(),read?8000:35000);
 try{
  const req=await fetch(location.origin+'/account/',{
   method:'POST',mode:'same-origin',referrerPolicy:'origin',credentials:'same-origin',cache:'no-store',redirect:'manual',headers:{'Content-Type':'application/json','Accept':'application/json'},
   body:JSON.stringify(form),signal:controller.signal
  });
  const failed=()=>Object.assign(Error(message),{transient:req.status>=500||req.ok||req.status===408});
  if(req.type==='opaqueredirect'||req.status>=500||req.status===403)throw failed();
  const mime=(req.headers.get('content-type')||'').split(';')[0].trim().toLowerCase();
  if(mime!=='application/json'&&!/^application\/[a-z0-9._+-]+\+json$/.test(mime))throw failed();
  const result=await req.json().catch(()=>{throw failed()});
  if(!result||typeof result!=='object'||Array.isArray(result))throw failed();
  if(req.status===400&&typeof result.error==='string'&&result.error)throw Error(result.error);
  if(!req.ok||result.error)throw failed();
  return result
 }catch(e){
  if(e.name==='AbortError'||e instanceof TypeError)throw Object.assign(Error(message),{transient:true});
  throw e
 }finally{clearTimeout(timeout)}
}
const labels={
 login:['Личный кабинет',''],
 register:['Регистрация по приглашению','Попросите подписчика LastVN отправить заявку через Telegram. После одобрения откройте полученную ссылку.'],
 invitations:['Заявки на подключение','Для управления откройте раздел «Заявки» в Telegram.'],
 activate:['Смените пароль','Подтвердите действующую подписку и придумайте новый пароль. Почта пока не нужна.'],
 offer:['Привязать почту?','Она пригодится для восстановления пароля. Этот шаг можно пропустить.'],
 bind:['Привязать почту','Введите действующий пароль и адрес для получения кода.'],
 reset:['Восстановить доступ','Введите логин или подтверждённый адрес почты. На привязанную почту придёт код.'],
 verify:['Проверьте почту','Код действует 10 минут. Проверьте также папку «Спам».'],
 change:['Смена пароля','Используйте не менее 10 символов.'],
 tgregister:['Создать аккаунт','Telegram подтверждён. Подписку подключит администратор.'],
 tglogin:['Вход через Telegram','Откройте бота с привязанного аккаунта и нажмите «Запустить» или отправьте /login. Вернитесь сюда и введите код.'],
 tgbind:['Привязать Telegram','Получите код в личном чате с ботом и подтвердите привязку паролем кабинета.'],
 tgunlock:['Вход в мониторинг','Получите новый код в Telegram. Доступ действует до конца текущего сеанса.'],
 visits:['Журнал подключений','Данные, которыми поделились посетители. Храним до 7 дней, максимум 1000 записей.'],
 admin:['Обзор сервера','DE · Автообновление каждые 5 секунд'],
 profile:['Обзор','']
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
function overview(){
 const sidebar=document.createElement('aside');
 sidebar.className='rail glass';
 sidebar.innerHTML='<a href="#account" aria-current="page"><svg aria-hidden="true" class="i-layout-dashboard" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" > <rect width="7" height="9" x="3" y="3" rx="1" /> <rect width="7" height="5" x="14" y="3" rx="1" /> <rect width="7" height="9" x="14" y="12" rx="1" /> <rect width="7" height="5" x="3" y="16" rx="1" /> </svg>Обзор</a>'+
  (user.url?'<a class="planLink"><svg aria-hidden="true" class="i-layers" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" > <path d="M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z" /> <path d="M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12" /> <path d="M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17" /> </svg>Подписка</a>':'')+
  '<a href="#setup"><svg aria-hidden="true" class="i-book-open" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" > <path d="M12 5v16" /> <path d="M20.001 19A2 2 0 0 0 22 17V5a2 2 0 0 0-1.999-2L16 3.002A5 5 0 0 0 12 5a5 5 0 0 0-4-2H4a2 2 0 0 0-2 2v12a2 2 0 0 0 1.999 2H8a5 5 0 0 1 4 2 5 5 0 0 1 4-2z" /> </svg>Инструкция</a><a href="#questions"><svg aria-hidden="true" class="i-circle-help" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" > <circle cx="12" cy="12" r="10" /> <path d="M9 9.5a3 2.5 0 0 1 6 0c0 2-2 2-3 3.5" /> <path d="M12 17h.01" /> </svg>Вопросы</a>';
 if(user.url)sidebar.querySelector('.planLink').href=user.url;
 sidebar.append(box.querySelector('[data-go=logout]'));
 const plan=document.createElement('section'),profile=document.createElement('section');
 plan.className=profile.className='dashCard glass';
 plan.innerHTML='<h3>Подписка</h3>';
 profile.innerHTML='<h3>Профиль</h3>';
 const stats=box.querySelector('.stats');
 if(stats){
  plan.innerHTML+='<p class="activePlan">Активна</p>';
  const open=box.querySelector('#sub');
  plan.append(open,box.querySelector('[data-go=copy]'));
  const traffic=document.createElement('section');
  traffic.className='dashCard glass traffic';
  traffic.innerHTML='<h3>Трафик</h3>';
  traffic.append(stats,box.querySelector('[data-go=profile]'));
  box.append(traffic)
 }else{
  plan.append(...box.querySelectorAll('p.no-plan, a.pill, [data-go=profile]'));
  if(user.subscription_unavailable) plan.prepend('Данные подписки временно недоступны.')
 }
 profile.append(box.querySelector('#user'),...box.querySelectorAll(':scope > button[data-go]'));
 box.querySelectorAll(':scope > p:not([role])').forEach(p=>p.remove());
 box.querySelector('h2').after(plan,profile);
 box.prepend(sidebar)
}
function show(s,msg=''){
 clearTimeout(timer);
 let [title,intro]=labels[s], fields='',ok='',links='';
 if(s==='login'){
  const primary=telegramLogin||!bot?'telegramLogin':'tglogin';
  fields=jump(primary,'Войти через Telegram')+'<div class="divider">или</div>'+field('login','Логин или почта','text','username','maxlength="254"')+passwordField;ok='Войти по паролю';links=jump('reset','Забыли пароль?')+jump('register','Создать аккаунт')
  if(telegramLogin&&bot)links+=jump('tglogin','Ввести код от бота')
 }else if(s==='register'){
  if(invitation)intro='Подтвердите приглашение через свой аккаунт Telegram.';
  links=(invitation?jump('telegramLogin','Подтвердить через Telegram'):'')+jump('login','Войти')
 }else if(s==='tgregister'){
  fields=loginField+'<label>Почта для восстановления · необязательно<input name="recovery" type="email" autocomplete="email" maxlength="254"></label>'+field('password','Пароль · от 10 символов','password','new-password','minlength="10" maxlength="128"');ok='Создать аккаунт';intro+=' Если укажете почту, отправим код подтверждения.';links=jump('login','Войти')
 }else if(s==='tglogin'){
  fields=telegramLink('login')+field('code','Код из Telegram · 5 минут','text','one-time-code','maxlength="12" minlength="12" autocapitalize="characters"');
  ok='Войти';links=jump('login','Назад')
 }else if(['tgbind','tgunlock'].includes(s)){
  fields=telegramLink()+(s==='tgbind'?passwordField:'')+field('code','Код из Telegram · 5 минут','text','one-time-code','maxlength="12" minlength="12" autocapitalize="characters"');
  ok='Подтвердить';links=jump('profile','Назад')
 }else if(s==='invitations'){
  fields='<div id="inviteList"></div>';links=jump('admin','К обзору сервера')
 }else if(s==='visits'){
  fields='<div id="visits"></div>';links=jump('admin','К обзору сервера')
 }else if(s==='admin'){
  fields='<div id="monitor">Получаем данные…</div>';links=jump('invitations','Заявки на подключение')+jump('visits','Журнал подключений')+jump('profile','Моя подписка')
 }else if(s==='activate'){
  fields=field('link','Личная ссылка подписки','url')+nextField;ok='Сохранить пароль';links=jump('login','Назад')
 }else if(s==='offer'){
  links=(bot&&!user?.telegram?jump('tgbind','Привязать Telegram'):'')+jump('bind','Привязать почту')+jump('profile','Позже')
 }else if(s==='verify'){
  fields=field('code','Код из письма','text','one-time-code','inputmode="numeric" pattern="[0-9]{6}" maxlength="6"')+(data.op==='reset'?nextField:'');ok='Подтвердить';links=jump('resend','Запросить код заново')+jump(data.op,'Изменить данные')
 }else if(s==='bind'||s==='reset'){
  fields=s==='bind'?emailField+passwordField:field('login','Логин или почта','text','username','maxlength="254"');ok='Отправить код на почту';links=jump(s==='bind'?'profile':'login','Назад')
 }else if(s==='change'){
  fields=passwordField+nextField;ok='Сменить пароль';links=jump('profile','Назад')
 }else if(s==='profile'){
  if(!user)return openPage('profile');
  data={};fields='<p id="user"></p>';
  if(user.admin!==undefined)fields+='<button class="pill" type="button" data-go="'+(user.admin?'admin':'tgunlock')+'">Обзор сервера →</button>';
  if(user.url){
   fields+='<div class="stats">'+[['Скачано',gib(user.used)],['Отправлено',gib(user.uploaded)],['Квота',user.quota?gib(user.quota):'Безлимит'],['Личный лимит',Number.isFinite(user.rate)&&user.rate?user.rate+' Мбит/с':'Не задан']].map(([l,v])=>'<p class="glass">'+l+'<b>'+v+'</b></p>').join('')+'</div><a id="sub" class="pill">Открыть подписку</a>'+jump('copy','Скопировать ссылку')+jump('profile','Обновить данные')
  }else if(user.subscription_unavailable)fields+='<p>Данные подписки временно недоступны.</p>'+jump('profile','Обновить данные');
  else fields+='<p class="no-plan">Нет активной подписки. Напишите администратору для подключения.</p><a href="https://t.me/iuanvl" class="pill">Написать в Telegram</a>';
  links=(bot&&!user.telegram?jump('tgbind','Привязать Telegram'):'')+(!user.email?jump('bind','Привязать почту'):'')+jump('change','Изменить пароль')+jump('logout','Выйти')+jump('logout_all','Завершить все сеансы на сайте')
 }
 modal.dataset.screen=s;
 if(!matchMedia('(prefers-reduced-motion: reduce)').matches&&box.animate){
  box.getAnimations().forEach(a=>a.cancel());
  box.animate([{opacity:.12,transform:'translateY(12px) scale(.99)'},{opacity:1,transform:'none'}],
   {duration:340,easing:'cubic-bezier(.22,.82,.22,1)'})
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
 if(s==='invitations'){
  const list=box.querySelector('#inviteList');
  const states={PENDING:'На рассмотрении',APPROVED:'Согласована',AWAITING_REGISTRATION:'Ожидает регистрации',REGISTERED:'Зарегистрирован',ACTIVE:'Подписка активирована',CANCELLED:'Отозвана',EXPIRED:'Истекла',REJECTED:'Отклонена'};
  api({op:'invitations'}).then(({items})=>{
   if(!items.length)list.textContent='Заявок пока нет.';
   for(const item of items){
    const row=document.createElement('p');row.textContent='@'+item.target+' · '+states[item.status];list.append(row)
   }
  }).catch(()=>list.textContent='Не удалось загрузить заявки.')
 }
 if(s==='visits')visitLog(box.querySelector('#visits'));
 if(s==='admin')live(box.querySelector('#monitor'));
 if(s==='profile'){
  box.querySelector('#user').textContent=user.login+' · '+(user.email||'Почта не привязана')+(user.telegram?' · Telegram ✓':'');
  if(user.url)box.querySelector('#sub').href=user.url;
  overview()
 }
 box.querySelector('[role=status]').textContent=msg;
 if(s==='verify')box.querySelector('[role=status]').classList.add('mail-success');
 for(const input of box.querySelectorAll('input[type=password]')){
  const toggle=document.createElement('button');toggle.type='button';toggle.className='reveal';toggle.textContent='Показать';
  input.parentElement.classList.add('secret');
  input.after(toggle);
  toggle.onclick=()=>{input.type=input.type==='password'?'text':'password';toggle.textContent=input.type==='password'?'Показать':'Скрыть'};
 }

 if(s!=='profile')box.querySelector('input,button,a')?.focus({preventScroll:true});
 modal.scrollTop=0;
 box.onsubmit=async e=>{
  e.preventDefault();
  const values=Object.fromEntries(new FormData(box)),button=box.querySelector('[type=submit]');
  if(!button||button.disabled)return;
  box.querySelector('[role=status]').classList.remove('mail-success');
  if(values.next&&values.next!==values.repeat){box.querySelector('[role=status]').textContent='Пароли не совпадают';return}
  delete values.repeat;button.disabled=true;const original=button.textContent;button.textContent='Подождите…';
  const recovery=values.recovery?.trim();delete values.recovery;
  const form=s==='verify'?{...data,...values}:s==='activate'?{...data,...values,op:s}:{op:s,...values};
  try{
   const r=await api(form);
   if(!button.isConnected)return;
   if(r.screen==='verify')expiresAt=Date.now()+600000;
   data=r.screen==='verify'?{...form,challenge:r.challenge}:r.screen==='activate'?form:{};
   if(r.screen==='profile'||r.screen==='offer'){
    history.replaceState(null,'','#account');
    await refresh();
    if(!button.isConnected)return;
    if(s==='tgregister'&&user&&recovery){
     const bind={op:'bind',password:form.password,email:recovery};
     try{
      const sent=await api(bind);
      if(!button.isConnected)return;
      expiresAt=Date.now()+600000;
      data={...bind,challenge:sent.challenge};
      show('verify',sent.message)
     }catch(err){
      if(button.isConnected)show('profile','Аккаунт создан. Почта не привязана. '+err.message)
     }
     return
    }
    show(r.screen==='offer'?'offer':user?'profile':'login')
   }
   else show(r.screen,r.message)
  }catch(err){box.querySelector('[role=status]').textContent=err.message}finally{button.disabled=false;button.textContent=original}
 }
}
let sessionTimer, sessionDeadline=0, validating=false;
function clearProfile(){
 clearTimeout(sessionTimer);clearTimeout(timer);
 enter.querySelector('span').textContent='Личный кабинет';user=null;data={};sessionDeadline=0;box.replaceChildren();box.onsubmit=null
}
function expired(){
 clearProfile();
 if(location.hash==='#account')show('login','Сеанс завершён. Войдите заново.')
}
function armDeadline(remaining,started){
 clearTimeout(sessionTimer);
 sessionDeadline=started+remaining*1000;
 sessionTimer=setTimeout(expired,Math.max(0,sessionDeadline-Date.now()))
}
async function validateSession(){
 if(!user||validating||document.hidden)return;
 const previous=user, started=Date.now();
 if(started>=sessionDeadline)return expired();
 validating=true;
 try{
  const result=await api({op:'session'});
  if(previous!==user)return;
  if(!result.remaining||result.generation!==previous.generation)return expired();
  if(started+result.remaining*1000<sessionDeadline)armDeadline(result.remaining,started)
 }catch{/* Local expiry still applies while offline. */}finally{validating=false}
}
setInterval(validateSession,15000);
document.addEventListener('visibilitychange',validateSession);
window.addEventListener('pageshow',validateSession);
async function refresh(){
 const started=Date.now();
 const r=await api({op:'me'});
 if(r.url&&!/^https:\/\/(?:92-243-74-67\.sslip\.io|lastvn\.ru)(?::19443)?\/sub\/[a-f0-9]{32}$/.test(r.url))
  throw Error('Неверный адрес подписки.');
 bot=/^[a-zA-Z0-9_]{5,32}$/.test(r.bot||'')?r.bot:'';
 telegramLogin=r.telegram_login===true&&location.hostname==='lastvn.ru';
 user=r.login?r:null;
 clearTimeout(sessionTimer);
 if(user)armDeadline(r.remaining,started);
 enter.querySelector('span').textContent=user?.login||'Личный кабинет'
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
  if(result.screen!=='verify'||!result.challenge)throw Error('Сервис авторизации не отвечает');
  expiresAt=Date.now()+600000;
  data={...original,challenge:result.challenge};
  const code=box.querySelector('[name=code]');
  code.value='';code.focus();
  note.classList.add('mail-success');
  note.textContent=result.message;
  cooldown(button)
 }catch(err){
  if(button.isConnected){note.classList.remove('mail-success');note.textContent=err.message;button.disabled=false}
 }finally{submit.disabled=false}
}
modal.onclick=async e=>{
 const dest=e.target.closest('[data-go]')?.dataset.go;
 if(!dest)return;
 if(dest==='resend')return resend(e.target);
 try{

  if(dest==='telegramLogin'){
   const button=e.target.closest('button');
   if(button.disabled)return;
   button.disabled=true;
   try{
    if(location.hostname!=='lastvn.ru')throw Error('Для входа через Telegram откройте lastvn.ru.');
    if(!telegramLogin){
     const me=await api({op:'me'});
     telegramLogin=me.telegram_login===true;
     if(!telegramLogin)throw Error('Вход через Telegram временно недоступен. Войдите по паролю.')
    }
    const r=await api({op:'telegram_begin',origin:location.origin,invite:invitation||undefined});
    const url=new URL(r.url);
    if(url.origin!=='https://oauth.telegram.org'||url.pathname!=='/auth'||url.username||url.password)throw Error('Ошибка входа Telegram');
    const redirects=url.searchParams.getAll('redirect_uri');
    if(redirects.length!==1||redirects[0]!=='https://lastvn.ru/auth/telegram/callback')
     throw Error('Не удалось проверить адрес возврата Telegram. Войдите по паролю.');
    if(button.isConnected)location.assign(url.href)
   }finally{button.disabled=false}
   return
  }
  if(dest==='copy'){
   try{await navigator.clipboard.writeText(user.url);e.target.textContent='Ссылка скопирована'}
   catch{const input=document.createElement('input');input.readOnly=true;input.value=user.url;input.setAttribute('aria-label','Ссылка для ручного копирования');e.target.replaceWith(input);input.select()}
   return
  }
  if(dest==='logout'||dest==='logout_all'){
   if(dest==='logout_all'&&!confirm('Выйти из кабинета на всех устройствах? VPN продолжит работать.'))return;
   await api({op:dest});clearProfile();location.hash='top';return
  }
  invitation='';data={};openPage(dest)
 }catch(err){box.querySelector('[role=status]').textContent=err.message}
};
/*PUBLIC_UI*/async function route(){
 invitation=/^#invite=[a-zA-Z0-9_-]{43}$/.test(location.hash)?location.hash.slice(8):'';
 if(invitation)history.replaceState(null,'','#register');
 const failed=location.hash==='#telegram-error';
 if(failed)history.replaceState(null,'','#account');
 const hash=location.hash;
 const account=['#account','#register','#join'].includes(hash);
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
  if(location.hash===hash)show(user?'profile':hash==='#join'?'tgregister':hash==='#register'?'register':'login',failed?'Не удалось войти через Telegram. Войдите по паролю и проверьте привязку.':'');
 }catch(e){if(location.hash===hash)show('login',e.message)}
}
window.addEventListener('hashchange',route);
route();
