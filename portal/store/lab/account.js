;const shopOrder=(()=>{
 const root=$('#shopAccount'),auth=$('#shopAuth'),mail=$('#mailLabel input'),pin=$('#pinLabel input')
 const users=new Map(),oneDay=86400000
 const key='lastvn-shop-lab-v1'
 let renewal=null
 function save(){
  try{sessionStorage.setItem(key,JSON.stringify([session,Array.from(users)]))}catch{}
 }
 let session='',mode='register',code='',expires=0,filter='Все'
 try{
  const [saved,accounts]=JSON.parse(sessionStorage.getItem(key)||'["",[]]')
  for(const [email,plans] of accounts)users.set(email,plans.filter(p=>Object.hasOwn(config.items,p.sku)&&!p.sku.startsWith('tr')))
  if(users.has(saved))session=saved
 }catch{}
 const logo=selector=>$(selector+' svg').cloneNode(true)
 $('.orb').append(logo('.brand'))
 document.querySelectorAll('.orbit').forEach((el,i)=>el.style.setProperty('--a',i*15+'deg'))
 for(const el of document.querySelectorAll('.catalogue a'))el.prepend(logo(el.hash==='#spotify'?'#menu .spot':'#menu .ai'))
 const date=n=>new Date(n).toLocaleDateString('ru-RU',{day:'numeric',month:'short',year:'numeric'}).replace(' г.','')
 const days=n=>n+' '+(n%100>=11&&n%100<=14?'дней':n%10===1?'день':[2,3,4].includes(n%10)?'дня':'дней')
 function authView(){
  const verify=!!code,register=mode==='register'
  $('#shopError').textContent=''
  $('#mailLabel').hidden=verify;mail.disabled=verify
  $('#pinLabel').hidden=!verify;pin.disabled=!verify;pin.required=verify;pin.value=''
  $('#authTitle').textContent=verify?'Введите код':register?'Регистрация':'Вход в магазин'
  $('#authHint').textContent=verify?'Тестовый код для '+mail.value+' — '+code+'. Действует 5 минут.':register?'Создайте аккаунт, чтобы следить за сроками подписок и продлевать их в магазине.':'Введите почту, которую указали при регистрации.'
  $('#shopAuth button').textContent=verify?'Подтвердить код':'Получить код'
  $('#switchAuth').textContent=verify?'Изменить почту':register?'Уже есть аккаунт? Войти':'Создать аккаунт'
 }
 $('#switchAuth').onclick=()=>{if(!code)mode=mode==='register'?'login':'register';code='';authView();mail.focus()}
 function signedIn(email){
  session=email;code='';filter='Все';auth.reset();save();render()
 }
 auth.onsubmit=e=>{
  e.preventDefault()
  const email=mail.value.trim().toLowerCase()
  if(!code){
   if(mode==='login'&&!users.has(email))return $('#shopError').textContent='Создайте тестовый аккаунт в этой вкладке.'
   code=String(100000+crypto.getRandomValues(new Uint32Array(1))[0]%900000)
   expires=Date.now()+300000;authView();pin.focus();return
  }
  if(Date.now()>=expires){code='';authView();$('#shopError').textContent='Код истёк. Запросите новый.';return}
  if(pin.value!==code)return $('#shopError').textContent='Код не совпадает. Попробуйте ещё раз.'
  if(!users.has(email))users.set(email,[])
  signedIn(email)
 }
 $('#leave').onclick=()=>{session='';mode='register';save();render()}
 function term(start,months){
  const d=new Date(start),day=d.getDate()
  d.setDate(1);d.setMonth(d.getMonth()+months)
  d.setDate(Math.min(day,new Date(d.getFullYear(),d.getMonth()+1,0).getDate()))
  return +d
 }
 $('#example').onclick=()=>{
  const now=Date.now()
  users.set('demo@example.com',[['pk6',true,112],['renew',false,3],['pl3',true,-12]].map(([sku,music,left])=>{
   const end=now+left*oneDay
   return {sku,start:term(end,music?-Number(sku.slice(2)):-1),end}
  }))
  signedIn('demo@example.com')
 }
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
  if(s==='wait')card.querySelector('.activate').onclick=()=>{
   const plans=users.get(session),original=plans.find(p=>p.id&&p.id===plan.renews)
   if(original){
    if(original.end<=Date.now())original.start=Date.now()
    original.end=term(Math.max(original.end,Date.now()),months)
    original.extra=(original.extra||0)+months
    plans.splice(plans.indexOf(plan),1)
   }else{plan.start=Date.now();plan.end=term(plan.start,months)}
   save();render()
  }
  else card.querySelector('a').onclick=()=>{
   if(!ai)selectRegion(regions[region==='Польша'?1:0])
   renewal=plan
   openOrder(ai?'renew':plan.sku)
   dialog.addEventListener('close',()=>{renewal=null},{once:true})
  }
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
   p.textContent=plans.length?'В этом разделе пока пусто.':'У вас пока нет подписок.'
   list.append(p)
  }
 }
 window.addEventListener('hashchange',render)
 if(!location.hash)location.hash='cabinet'
 render()
 return sku=>{
  if(session&&!sku.startsWith('tr')){
   if(renewal&&!renewal.id)renewal.id=crypto.getRandomValues(new Uint32Array(2)).join('-')
   users.get(session).unshift({sku,renews:renewal?.id});filter='Все';save()
   dialog.addEventListener('close',()=>{location.hash='cabinet';render()},{once:true})
  }
 }
})()
