const nodes=document.querySelector('.nodes'),checks=document.querySelector('#checks');
nodes.onclick=()=>{checks.hidden=!checks.hidden;nodes.setAttribute('aria-expanded',String(!checks.hidden))};
let checking=false,retry;
const lastChecks=new Map();
async function updateNodes(){
 if(checking||document.hidden)return;
 checking=true;
 clearTimeout(retry);
 let state={};
 try{state=await api({op:'status',detail:'auth'})}catch{}finally{checking=false}
 const rows=[],now=Date.now();
 let retrySoon=false;
 for(const id of ['ru','de','auth']){
  const node=document.getElementById(id), ok=state?.[id];
  const fresh=typeof ok==='boolean';
  if(fresh)lastChecks.set(id,{ok,stamp:now-1000*(state.ages?.[id]||0)});
  else retrySoon=true;
  const last=lastChecks.get(id);
  const recent=last&&now-last.stamp<90000;
  node.className=fresh?(ok?'up':'down'):'';
  const label=fresh?(ok?'Доступен':'Нет связи'):(recent?'Устарело':'Нет данных');
  node.querySelector('b').textContent=label;
  const row=document.createElement('div');
  row.textContent=node.firstChild.textContent+' · '+(recent?(last.ok?'Доступен':'Нет связи')+' · '+new Date(last.stamp).toLocaleTimeString('ru-RU'):label);
  rows.push(row);
 }
 document.querySelector('#report').replaceChildren(...rows);
 retry=setTimeout(updateNodes,retrySoon?3000:5000)
}
updateNodes();
window.addEventListener('online',updateNodes);
window.addEventListener('pageshow',e=>{if(e.persisted)updateNodes()});
document.addEventListener('visibilitychange',updateNodes);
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
