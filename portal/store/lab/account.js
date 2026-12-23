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
 function actions(card,plan,ai,s,region,months){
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
 }
@CARDS
 window.addEventListener('hashchange',render)

 render()
 return sku=>{
  if(session&&!sku.startsWith('tr')){
   if(renewal&&!renewal.id)renewal.id=crypto.getRandomValues(new Uint32Array(2)).join('-')
   users.get(session).unshift({sku,renews:renewal?.id});filter='Все';save()
   dialog.addEventListener('close',()=>{location.hash='cabinet';render()},{once:true})
  }
 }
})()
