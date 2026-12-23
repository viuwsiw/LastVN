const config=@CONFIG
const dialog=$('#checkoutForm'),form=$('#details'),fields=form.elements
let sku,account
function registration(){
 if(!$('#kind').hidden) account=fields.account.value
 const required=account==='new'
 $('#registration').hidden=!required
 fields.register.required=required
 fields.register.checked=false
 $('#info').textContent=account==='none'?'Для получения реквизитов нажмите «Оплатить» в боте. Проверьте регион Apple — Турция.':'В боте откройте заказ и нажмите «Оплатить». Не сообщайте пароли и коды входа.'
}
function openOrder(code){
 sku=code
 const [title,price]=config.items[sku]
 form.reset()
 $('#heading').textContent='Оформление заказа'
 $('#productName').textContent=title
 $('#price').textContent=price.toLocaleString('ru-RU')+' ₽'
 const music=/^(pl|pk)/.test(code)
 $('#detail').textContent=music?(code.startsWith('pl')?'Гарантия на весь срок подписки':'Нет гарантии на весь срок подписки'):code.startsWith('tr')?'Цифровой код':'Индивидуальная подписка'
 account=music?'':code==='new'?'new':code==='renew'?'existing':'none'
 $('#kind').hidden=!music
 fields.account.required=music
 registration()
 $('#warning').hidden=true
 $('#ready').hidden=true
 form.hidden=false
 dialog.showModal()
 dialog.scrollTop=0
}
fields.account.onchange=registration
document.querySelectorAll('.xbtn').forEach(b=>b.onclick=()=>b.closest('dialog').close())
document.querySelectorAll('.doc').forEach(b=>b.onclick=()=>{
 $('#legal article').textContent=config[b.dataset.doc]
 $('#legal').showModal()
 $('#legal').scrollTop=0
})
function attach(group,cta,codes){
 const buttons=Array.from(group)
 const open=i=>openOrder(codes(i))
 buttons.forEach((b,i)=>b.addEventListener('click',()=>open(i)))
 $(cta).onclick=()=>open(buttons.findIndex(b=>b.getAttribute('aria-pressed')==='true'))
}
attach(plans,'#buy',i=>(region==='Польша'?'pl':'pk')+[3,6,12][i])
attach(cards,'#order',i=>'tr'+[250,500,1000,2000][i])
attach(offers,'#plusBuy',i=>i?'renew':'new')
const submitButton=$('#details [type=submit]')
let busy=false
dialog.oncancel=e=>{if(busy)e.preventDefault()}
form.onsubmit=async e=>{
 e.preventDefault()
 if(busy||!form.reportValidity())return
 busy=true
 submitButton.disabled=$('#checkoutForm .xbtn').disabled=true
 const data={op:'shop_order',sku,account,email:fields.email.value.trim(),register:fields.register.checked?'yes':'no',terms:fields.terms.checked?config.version:'',consent:fields.consent.checked?config.version:''}
 const demo=location.origin!=='https://lastvn.ru'
 try{
  let result
  if(!demo){
   const response=await fetch('/account/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data),signal:AbortSignal.timeout(15000)})
   result=await response.json()
   if(!response.ok||!/^https:\/\/t\.me\/\w+\?start=shop_[\w-]+$/.test(result.url))throw Error(result.error||'Не удалось создать заказ.')
   $('#openBot').href=result.url
  }
  $('#openBot').hidden=demo
  $('#number').textContent=demo?'Демо · заявка не отправлена':'Заказ №'+result.order
  $('#heading').textContent=demo?'Предпросмотр':'Завершите оформление'
  $('#next').textContent=demo?'После запуска здесь появится одноразовая ссылка на Telegram-бота.':'Откройте бот и нажмите «Старт» в течение 15 минут. Для получения реквизитов нажмите «Оплатить». Не пересылайте ссылку. Вернуться к заказу можно через /orders.'
  form.hidden=true
  $('#ready').hidden=false
  form.reset()
 }catch(err){
  $('#warning').textContent=err.message
  $('#warning').hidden=false
 }finally{
  submitButton.disabled=$('#checkoutForm .xbtn').disabled=busy=false
 }
}
