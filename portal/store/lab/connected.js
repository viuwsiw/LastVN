;const shopOrder=(()=>{
 const root=$('#shopAccount'),auth=$('#shopAuth'),mail=$('#mailLabel input'),pin=$('#pinLabel input')
 const pw=$('#secretLabel input'),users=new Map(),oneDay=86400000
 let session='',mode='register',filter='Все',timer,challenge='',canLink=false
 async function api(op,args={}){
  const res=await fetch('/shop-api',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({op,...args}),cache:'no-store',redirect:'error',signal:AbortSignal.timeout(10000)})
  if(!res.headers.get('content-type')?.includes('application/json'))throw Error('Сервис магазина недоступен.')
  const result=await res.json()
  if(res.status===409&&result.existing){switchMode('password');pw.focus()}
  if(!res.ok)throw Error(result.error||'Не удалось выполнить запрос.')
  return result
 }
 function authView(){
  const verify=mode==='verify',waiting=mode==='poll',credentials=mode==='password'||mode==='approve'
  mail.type=credentials?'text':'email'
  $('#mailLabel').firstChild.textContent=credentials?'Логин или почта':'Электронная почта'
  mail.placeholder=credentials?'Введите логин или почту':'name@example.com'
  $('#mailLabel').hidden=mail.disabled=verify||waiting
  $('#pinLabel').hidden=pin.disabled=!verify;pin.required=verify
  $('#secretLabel').hidden=pw.disabled=mode!=='password';pw.required=!pw.disabled
  $('#authTitle').textContent=({register:'Регистрация',mail:'Вход в магазин',password:'Вход в магазин',approve:'Вход через Telegram',verify:'Введите код',poll:'Проверьте Telegram'})[mode]
  $('#authHint').textContent=({register:'Создайте аккаунт только для магазина LastVN.',mail:'Войдите по коду из письма.',password:'Используйте существующий аккаунт LastVN.',approve:'Введите логин или почту аккаунта с привязанным Telegram.',verify:'Код из письма действует 5 минут.',poll:'Подтвердите запрос № '+challenge+' в боте в течение двух минут.'})[mode]
  $('#shopAuth button').hidden=waiting
  $('#shopAuth button').textContent=({password:'Войти',approve:'Запросить подтверждение',verify:'Подтвердить код'})[mode]||'Получить код'
  $('#switchAuth').textContent=mode==='register'?'Уже есть аккаунт? Войти':mode==='mail'?'Создать аккаунт':'Назад'
  $('#shopMethods').hidden=verify||waiting||mode==='approve'
  $('#viaPassword').hidden=mode==='password'
 }
 function switchMode(next){
  clearTimeout(timer);mode=next;pw.value=pin.value='';$('#shopError').textContent='';authView()
 }
 async function refresh(){
  const data=await api('me')
  session=data.user||'';canLink=data.canLink
  closeVPN()
  $('#vpnAccess').hidden=!data.hasVPN
  $('#linkTG').hidden=!canLink
  users.clear()
  if(session)users.set(session,data.plans)
  render()
 }
 const vpnButton=$('#vpnAccess'),panel=$('#vpnDetails'),address=$('#vpnAddress')
 let requestNo=0
 function closeVPN(){
  requestNo++;panel.hidden=true;$('#vpnCopy').hidden=true;$('#vpnCopy').textContent='Скопировать ссылку';address.value='';$('#vpnState').textContent=''
  vpnButton.setAttribute('aria-expanded','false')
 }
 vpnButton.onclick=async()=>{
  if(!panel.hidden)return closeVPN()
  const current=++requestNo
  panel.hidden=false;vpnButton.setAttribute('aria-expanded','true')
  address.hidden=true;$('#vpnState').textContent='Загрузка…'
  try{
   const plan=await api('vpnSubscription')
   if(current!==requestNo)return
   $('#vpnState').textContent='Активна до '+date(plan.ends)+' · '+plan.used+' из '+plan.quota+' ГиБ'
   address.value=plan.url;address.hidden=false;$('#vpnCopy').hidden=false
  }catch(e){if(current===requestNo)$('#vpnState').textContent=e.message}
 }
 address.onclick=()=>address.select()
 $('#vpnCopy').onclick=async()=>{
  const current=requestNo
  try{
   await navigator.clipboard.writeText(address.value)
   if(current===requestNo)$('#vpnCopy').textContent='Скопировано'
  }catch{
   if(current===requestNo){address.select();$('#vpnCopy').textContent='Скопируйте выделенную ссылку'}
  }
 }
 window.addEventListener('hashchange',closeVPN)
 window.addEventListener('pagehide',closeVPN)
 function poll(link){
  const message=$(link?'#linkStatus':'#shopError')
  timer=setTimeout(async()=>{
   try{
    const result=await api('poll')
    if(result.step==='wait')return poll(link)
    switchMode('register');auth.reset()
    await refresh()
    if(link)message.textContent='Telegram привязан.'
   }catch(e){if(!link)switchMode('mail');message.textContent=e.message}
  },1200)
 }
 $('#switchAuth').onclick=async()=>{
  if(['verify','poll'].includes(mode)){clearTimeout(timer);await api('cancel').catch(()=>{})}
  switchMode(mode==='mail'?'register':'mail')
 }
 $('#viaTelegram').onclick=()=>switchMode('approve')
 $('#viaPassword').onclick=()=>switchMode('password')
 $('#linkTG').onclick=async()=>{
  try{
   const data=await api('link')
   $('#linkStatus').textContent='Подтвердите привязку № '+data.number+' в тестовом боте.'
   const link=document.createElement('a')
   link.href=data.link;link.target='_blank';link.rel='noopener noreferrer'
   link.textContent='Открыть Telegram'
   $('#linkStatus').append(' ',link)
   clearTimeout(timer);poll(true)
  }catch(e){$('#linkStatus').textContent=e.message}
 }
 auth.onsubmit=async e=>{
  e.preventDefault()
  const submit=$('#shopAuth button')
  submit.disabled=true
  try{
   const result=await api(mode,{login:mail.value.trim(),password:pw.value,code:pin.value})
   if(result.step==='code')switchMode('verify')
   else if(result.step==='wait'){challenge=result.number;switchMode('poll');poll(false)}
   else{auth.reset();switchMode('register');await refresh()}
  }catch(e){$('#shopError').textContent=e.message}
  finally{pw.value='';submit.disabled=false}
 }
 $('#leave').onclick=async()=>{
  await api('logout');switchMode('register');$('#linkStatus').textContent='';filter='Все';await refresh()
 }
 function actions(card,plan,ai,s,region){
  if(s==='wait')card.querySelector('.activate').remove()
  else card.querySelector('a').onclick=()=>{
   if(!ai)selectRegion(regions[region==='Польша'?1:0])
   openOrder(ai?'renew':plan.sku)
  }
 }
 @CARDS
 window.addEventListener('hashchange',render)
 render()
 refresh().catch(()=>{$('#shopError').textContent='Сервис магазина недоступен.'})
 return async sku=>{
  if(!session)throw Error('Сначала войдите в магазин.')
  if(!sku.startsWith('tr')){
   await api('order',{sku})
   dialog.addEventListener('close',()=>{location.hash='cabinet';refresh()},{once:true})
  }
 }
})()
