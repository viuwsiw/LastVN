 const logo=selector=>$(selector+' svg').cloneNode(true)
 for(const el of document.querySelectorAll('.catalogue a'))el.prepend(logo(el.hash==='#spotify'?'#menu .spot':'#menu .ai'))
 const date=n=>new Date(n).toLocaleDateString('ru-RU',{day:'numeric',month:'short',year:'numeric'}).replace(' г.','')
 const days=n=>n+' '+(n%100>=11&&n%100<=14?'дней':n%10===1?'день':[2,3,4].includes(n%10)?'дня':'дней')
 function state(plan){
  return !plan.start?'wait':plan.end<=Date.now()?'ended':plan.end-Date.now()<=7*oneDay?'soon':'active'
 }
 function fan(ai){
  const paths=Array.from({length:34},(_,i)=>'<path d="M 0 '+(84+i*3)+' Q 110 '+(ai?i*6:-50+i*3)+' 170 '+(ai?90-i*3:55+i*3)+' T 340 '+(20+i*3)+'"/>').join('')
  return '<svg class="fan" aria-hidden="true" viewBox="0 0 340 225" fill="none" stroke="currentColor" opacity=".38">'+paths+'</svg>'
 }
 function planCard(plan){
  const ai=['renew','new'].includes(plan.sku),s=state(plan),n=Math.max(0,Math.ceil((plan.end-Date.now())/oneDay))
  const status={wait:'Ждёт активации',active:'Активна',soon:'Скоро истекает',ended:'Истекла'}[s]
  const card=document.createElement('article')
  card.className='glass plan '+s+(ai?' ai':'')
  const months=ai?1:Number(plan.sku.slice(2))
  const region=ai?'Индивидуальная':plan.sku.startsWith('pl')?'Польша':'Пакистан'
  const portion=plan.start?Math.max(0,Math.min(100,100*(Date.now()-plan.start)/(plan.end-plan.start))):0
  card.innerHTML=fan(ai)+'<div class="service"><div class="symbol"></div><span class="chip">'+status+'</span></div>'+
   '<h2>'+(ai?'ChatGPT Plus':'Spotify Premium')+'</h2><p>'+region+' · '+months+({1:' месяц',3:' месяца'}[months]||' месяцев')+(plan.extra?' · продлено на '+Number(plan.extra)+' мес.':'')+'</p>'+
   (s==='wait'?'<p class="period">Срок начнётся после подключения.</p>':
   '<div class="period"><strong>'+(s==='ended'?'Срок закончился':'До '+date(plan.end))+'</strong><span>'+(s==='ended'?'':days(n)+' до конца')+'</span></div>'+
   '<div class="track"><i style="width:'+portion+'%"></i></div><div class="cycle"><span>'+date(plan.start)+'</span><span>'+date(plan.end)+'</span></div>')+
   '<div class="cardFoot"><button aria-expanded="false">Подробнее +</button>'+(s==='wait'?'<button class="pill activate">Активировать демо</button>':'<a class="pill" href="'+(ai?'#plus':'#spotify')+'">Продлить →</a>')+'</div><p class="info" hidden></p>'
  card.querySelector('.symbol').append(logo(ai?'#menu .ai':'#menu .spot'))
  const details=card.querySelector('.info')
  details.textContent=config.items[plan.sku][0]+' · '+config.items[plan.sku][1]+' ₽. Автопродление отключено.'
  card.querySelector('button').onclick=e=>{
   details.hidden=!details.hidden
   e.currentTarget.setAttribute('aria-expanded',String(!details.hidden))
   e.currentTarget.textContent=details.hidden?'Подробнее +':'Скрыть −'
  }
  actions(card,plan,ai,s,region,months)
  return card
 }
 function render(){
  current()
  const show=location.hash==='#cabinet'
  document.body.classList.toggle('cabinet',show);root.hidden=!show
  $('#enter span').textContent=session?'Мои подписки':'Регистрация'
  $('#who span').textContent=session
  $('#subscriptions').replaceChildren()
  if(!show)return
  document.title='Кабинет магазина · LastVN'
  document.querySelectorAll('#menu a,#quick a').forEach(a=>a.toggleAttribute('aria-current',a.hash==='#cabinet'))
  $('#identity').hidden=!!session;$('#myPlans').hidden=!session
  if(!session){authView();return}
  const plans=users.get(session)
  $('#filters').replaceChildren()
  for(const name of ['Все','Действующие','Истекшие']){
   const b=document.createElement('button')
   b.textContent=name;b.setAttribute('aria-pressed',String(name===filter))
   b.onclick=()=>{filter=name;render()};$('#filters').append(b)
  }
  const visible=plans.filter(p=>filter==='Все'||(filter==='Истекшие'?state(p)==='ended':['active','soon'].includes(state(p))))
  const list=$('#subscriptions')
  visible.forEach(plan=>list.append(planCard(plan)))
  if(!visible.length){
   const p=document.createElement('p')
   p.textContent=plans.length?'В этом разделе пока пусто.':'В магазине пока нет покупок.'
   list.append(p)
  }
 }
