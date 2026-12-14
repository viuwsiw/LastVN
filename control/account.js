const box=document.querySelector('#panel form');
const confidential=new Set(['login','bind','register','recover','mail_reset','mail_bind','mail_verify','prepare_bot','decide']);
const identity=JSON.stringify([navigator.language,navigator.platform,Intl.DateTimeFormat().resolvedOptions().timeZone]).slice(0,200);
let caps={},generation=0,expiry,invite='',reset='',busy=false;

const api=(form,admin=false)=>requestControl(form,admin);
async function requestControl(form,admin=false){
 if(!isSecureContext||location.protocol!=='https:')throw Error('Для входа нужен HTTPS.');
 const endpoint=admin?'/admin/api/':'/account/';
 const op=form.op;
 if(!['presence','connection','status','share_connection','question'].includes(op))form={...form,fingerprint:identity};
 if(confidential.has(op))form=await sealForm(form,admin);
 let response;
 try{
  response=await fetch(endpoint,{method:'POST',credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',
   signal:AbortSignal.timeout(35000),headers:{'Content-Type':'application/json'},body:JSON.stringify(form)});
 }catch{throw Error('Сервис авторизации не отвечает')}
 if(!response.headers.get('content-type')?.toLowerCase().startsWith('application/json'))throw Error('Сервис авторизации не отвечает');
 const result=await response.json().catch(()=>{throw Error('Сервис авторизации не отвечает')});
 if(!response.ok||result?.error)throw Object.assign(Error(result?.error||'Запрос отклонён.'),{status:response.status});
 return result
}
function element(tag,text,parent=box){
 const el=document.createElement(tag);el.textContent=text;parent.append(el);return el
}
function message(text){
 const note=box.querySelector('[role=status]')||element('p','');
 note.setAttribute('role','status');note.textContent=text;box.append(note)
}
function screen(title){
 box.replaceChildren();box.onsubmit=e=>e.preventDefault();element('h2',title)
}
function input(name,label,type='text',auto='off'){
 const field=element('input','',element('label',label));
 Object.assign(field,{name,type,required:true,autocomplete:auto,maxLength:type==='password'?128:254});
 if(auto==='new-password')field.minLength=10;
 return field
}
const passwordInput=()=>input('password','Пароль','password','current-password');
function action(text,fn,submit=false){
 const btn=element('button',text);
 btn.type=submit?'submit':'button';
 if(submit)btn.className='pill';
 const run=async e=>{
  e.preventDefault();if(busy)return;
  busy=true;btn.disabled=true;
  const version=generation;
  try{await fn(Object.fromEntries(new FormData(box)))}
  catch(err){if(version===generation)message(err.message)}
  finally{busy=false;btn.disabled=false}
 };
 if(submit)box.onsubmit=run;else btn.onclick=run;
 return btn
}
function back(){action('Вернуться в кабинет',()=>route())}
async function oidc(purpose){
 const url=new URL(await api({op:'begin',purpose}));
 if(url.origin!=='https://oauth.telegram.org'||url.pathname!=='/auth')throw Error('Ошибка входа Telegram.');
 sessionStorage.setItem('lv-intent',purpose);
 if(purpose==='register')sessionStorage.setItem('lv-invite',invite);
 location.assign(url.href)
}
function login(note=''){
 screen('Вход');
 input('identifier','Логин или почта','text','username');passwordInput();
 action('Войти',async f=>{await api({op:'login',...f});await route()},true);
 if(caps.telegram)action('Войти через Telegram',()=>oidc('login'));
 if(caps.mail||caps.telegram){
  element('p','Уже пользовались LastVN? При первом входе установите новый пароль через подтверждённую почту или привязанный Telegram.');
  action('Установить новый пароль',recovery)
 }
 if(note)message(note)
}
function recovery(){
 screen('Восстановление доступа');
 if(caps.mail){
  input('mail','Подтверждённая почта','email','email');
  action('Отправить ссылку',async f=>{await api({op:'mail_reset',...f});message('Если почта подтверждена, на неё придёт ссылка на 10 минут.')},true)
 }
 if(caps.telegram)action('Через привязанный Telegram',()=>oidc('recover'));
 back()
}
function finishReset(telegram){
 screen('Новый пароль');
 input('password','Пароль от 10 символов','password','new-password');
 action('Сменить пароль',async f=>{
  await api({op:'recover',...f,...(telegram?{telegram:'yes'}:{token:reset})});
  reset='';login('Пароль изменён. Выполните вход заново.')
 },true);back()
}
async function telegramReturn(){
 const purpose=sessionStorage.getItem('lv-intent');
 sessionStorage.removeItem('lv-intent');
 invite=sessionStorage.getItem('lv-invite')||'';sessionStorage.removeItem('lv-invite');
 if(purpose==='login'){await api({op:'login',telegram:'yes'});return route()}
 if(purpose==='recover')return finishReset(true);
 if(purpose==='bind'){
  screen('Привязка Telegram');passwordInput();
  action('Подтвердить привязку',async f=>{await api({op:'bind',...f});login('Telegram привязан. Войдите снова.')},true);back();return
 }
 if(purpose!=='register'||!invite)return login('Начните вход заново.');
 screen('Регистрация по приглашению');
 input('login','Логин','text','username').maxLength=64;
 input('password','Пароль от 10 символов','password','new-password');
 action('Зарегистрироваться',async f=>{
  await api({op:'register',token:invite,...f});invite='';
  login('Регистрация завершена. Подписку активирует администратор.')
 },true);back()
}
function bindMail(){
 screen('Привязка почты');
 input('mail','Почта','email','email');passwordInput();
 action('Запросить код',async f=>{
  await api({op:'mail_bind',...f});
  screen('Подтвердите почту');
  input('code','Код из письма','text','one-time-code').inputMode='numeric';
  action('Подтвердить',async data=>{await api({op:'mail_verify',...data});await route()},true);
  action('Запросить код заново',async()=>{await api({op:'mail_bind',...f});message('Запрошен новый код.')});back()
 },true);back()
}
const labels={PENDING:'На рассмотрении',APPROVED:'Согласована',AWAITING_REGISTRATION:'Ожидает регистрации',REGISTERED:'Ожидает активации',ACTIVE:'Активна',EXPIRED:'Истекла',CANCELLED:'Отменена',REJECTED:'Отклонена'};
function decision(item,verb,title){
 screen(title+' · @'+item.username);passwordInput();
 const send=async(op,f)=>{
  await api({op,id:item.id,action:verb,...f},true);
  await requests(true);message(op==='prepare_bot'?'Для завершения откройте /admin в боте в течение двух минут.':'Решение принято.')
 };
 action('Подтвердить на сайте',f=>send('decide',f),true);
 action('Завершить в боте',f=>{if(box.reportValidity())return send('prepare_bot',f)});back()
}
async function requests(admin=false){
 const list=await api({op:admin?'queue':'requests'},admin);
 screen(admin?'Заявки на подключение':'Мои приглашения');
 if(!admin){
  input('username','Имя пользователя Telegram без @');
  action('Пригласить пользователя',async f=>{const note=await api({op:'invite',...f});await requests();message(note)},true)
 }
 if(!list.length)element('p','Заявок пока нет.');
 for(const item of list){
  element('p','@'+item.username+' · '+labels[item.status]);
  if(!admin&&item.status==='APPROVED')action('Получить ссылку на 24 часа',async()=>{
   const url=await api({op:'issue',id:item.id}); screen('Одноразовое приглашение');
   element('p','Сохраните ссылку сейчас. Повторно она не отображается.');
   const link=input('link','Ссылка');link.readOnly=true;link.value=url;
   action('Копировать',async()=>{await navigator.clipboard.writeText(url);message('Скопировано')});back()
  });
  if(!admin)continue;
  const options={PENDING:{APPROVED:'Согласовать',REJECTED:'Отклонить'},REGISTERED:{ACTIVE:'Активировать подписку'},APPROVED:{CANCELLED:'Отменить'},AWAITING_REGISTRATION:{CANCELLED:'Отозвать приглашение'}};
  for(const [verb,title] of Object.entries(options[item.status]||{}))action(title,()=>decision(item,verb,title))
 }
 back()
}
function profile(me){
 screen(me.login);
 const s=me.subscription;
 element('p',s&&s.status==='ACTIVE'&&s.expires>Date.now()/1000?'Подписка активна до '+new Date(s.expires*1000).toLocaleDateString('ru-RU'):s?'Подписка неактивна':'Ожидается активация подписки');
 if(me.mail)element('p',me.mail);
 if(me.admin)action('Заявки на подключение',()=>requests(true));
 action('Мои приглашения',()=>requests());
 if(caps.mail)action(me.mail?'Изменить почту':'Привязать почту',bindMail);
 if(caps.telegram)action('Привязать Telegram',()=>oidc('bind'));
 for(const [op,title] of [['logout_all','Завершить все сеансы'],['logout','Выйти']])action(title,async()=>{await api({op});clearTimeout(expiry);login()});
 expiry=setTimeout(()=>login('Срок действия сессии истёк. Выполните повторный вход.'),Math.max(0,me.expires*1000-Date.now()))
}
async function route(){
 const version=++generation;clearTimeout(expiry);
 const hash=location.hash;
 const account=['#account','#register','#telegram'].includes(hash)||/^#(invite|reset)=/.test(hash);
 const questions=hash==='#questions'||hash==='#faq';
 if(account)history.replaceState(null,'','/#account');
 document.querySelector('#landing').hidden=account||questions;
 document.querySelector('#questionsPage').hidden=!questions;
 document.querySelector('#accountPage').hidden=!account;
 box.replaceChildren();window.dispatchEvent(new Event('resize'));
 if(!account){if(hash)document.getElementById(hash.slice(1))?.scrollIntoView();return}
 window.scrollTo(0,0);box.textContent='Загрузка…';
 try{
  caps=await api({op:'capabilities'});
  if(version!==generation)return;
  if(hash==='#telegram')return await telegramReturn();
  if(hash.startsWith('#reset=')){reset=hash.slice(7);return finishReset(false)}
  if(hash==='#register'||hash.startsWith('#invite=')){
   invite=hash.startsWith('#invite=')?hash.slice(8):'';
   screen('Доступ по приглашению');
   if(!invite)element('p','Попросите действующего подписчика отправить заявку через Telegram. После одобрения откройте полученную ссылку.');
   else if(caps.telegram)action('Подтвердить через Telegram',()=>oidc('register'));
   else message('Сервис авторизации не отвечает');
   action('Уже есть аккаунт? Войти',()=>login());return
  }
  const me=await api({op:'me'});
  if(version===generation)profile(me)
 }catch(e){if(version===generation)login(e.status===403&&hash==='#account'?'':e.message)}
}
window.addEventListener('hashchange',route);
