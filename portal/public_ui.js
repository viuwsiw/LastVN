const nodes=document.querySelector('.nodes'),checks=document.querySelector('#checks');
nodes.onclick=()=>{checks.hidden=!checks.hidden;nodes.setAttribute('aria-expanded',String(!checks.hidden))};
let checking=false,lastState=null,lastStamp=0,retry;
async function updateNodes(){
 if(checking)return;
 checking=true;
 let state={};
 let stale=false,failure='';
 clearTimeout(retry);
 try{
  state=await api({op:'status',detail:'auth'});
  lastState=state;lastStamp=Date.now()
 }catch(err){
  const code=err.message?.match(/HTTP [0-9]{3}/)?.[0];
  failure=code?' ('+code+')':err.message?.includes('8 секунд')?' (тайм-аут)':err.message?.includes('перенаправил')?' (перенаправление)':' (ошибка сети)';
  stale=true;
  if(lastState&&Date.now()-lastStamp<90000)state=lastState;
  retry=setTimeout(()=>{if(!document.hidden)updateNodes()},8000)
 }finally{checking=false}
 const rows=[];
 for(const id of ['ru','de','auth']){
  const node=document.getElementById(id), ok=state[id];
  node.className=stale?'':ok===true?'up':ok===false?'down':'';
  const label=stale?(typeof ok==='boolean'?'Устарело':'Нет ответа'):ok===true?'Доступен':ok===false?'Нет связи':'Нет данных';
  node.querySelector('b').textContent=label;
  const row=document.createElement('div');row.textContent=node.firstChild.textContent+' · '+label;rows.push(row);
 }
 document.querySelector('#report').replaceChildren(...rows);
 document.querySelector('#mailMessage').textContent=stale?'Не удалось обновить статусы'+failure+'.'+(lastStamp?' Последний ответ в '+new Date(lastStamp).toLocaleTimeString('ru-RU'):''):state.mail===true?'Почтовый сервер доступен. Если нет письма — проверьте папку «Спам».':state.mail===false?'Почтовый сервер недоступен. Для входа с паролем письмо не требуется.':'Статус почты пока неизвестен.';
 if(stale&&location.hostname==='lastvn.ru'&&!location.port){
  const link=document.createElement('a');
  link.href='https://lastvn.ru:19443/';link.rel='noreferrer';link.textContent='Открыть через порт 19443';
  document.querySelector('#mailMessage').append(' ',link)
 }
 const status=document.querySelector('#mailState');
 status.textContent='Почта · '+(stale?'Нет свежих данных':state.mail===true?'Доступна':state.mail===false?'Недоступна':'Нет данных');
 status.className=stale?'':state.mail===true?'up':state.mail===false?'down':'';
}
updateNodes();
window.addEventListener('online',updateNodes);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)updateNodes()});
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
