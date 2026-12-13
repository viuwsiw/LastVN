(()=>{
 const canonical=()=>location.origin+location.pathname;
 const note=document.querySelector('#notice');
 const popup=document.querySelector('#qr');
 const qrBox=popup.querySelector('figure');
 document.querySelector('#showQR').onclick=()=>{
  const qr=qrcode(0,'M');
  qr.addData(canonical());qr.make();
  qrBox.innerHTML=qr.createSvgTag({cellSize:6,scalable:true,alt:'QR-код подписки'});
  popup.showModal();
 };
 popup.querySelector('button').onclick=()=>popup.close();
 popup.onclose=()=>qrBox.replaceChildren();
 document.addEventListener('visibilitychange',()=>{if(document.hidden&&popup.open)popup.close()});
 for(const button of document.querySelectorAll('button[data-format]')){
  button.onclick=async()=>{
   const url=new URL(canonical());
   if(button.dataset.format)url.searchParams.set('format',button.dataset.format);
   try{
    await navigator.clipboard.writeText(url.href);
    note.textContent='Ссылка скопирована. Вставьте её в приложение VPN.';
   }catch{
    const manual=document.createElement('input');manual.readOnly=true;manual.value=url.href;
    note.replaceChildren('Скопируйте ссылку вручную',manual);manual.select();
   }
  };
 }
 document.querySelector('#refresh').onclick=()=>location.reload();
 for(const li of document.querySelectorAll('.profiles li')){
  const title=li.textContent;
  const btn=document.createElement('button');btn.textContent=title;
  const info=document.createElement('p');info.hidden=true;
  const detail=title.includes('WebSocket')?'Передаёт данные через WebSocket с TLS. Для подключения выберите этот профиль в приложении.':
  title.includes('TCP')?'Прямое TCP-соединение с REALITY. Клиент должен поддерживать этот режим.':
  title.includes('gRPC')?'Соединение по HTTP/2. Выберите его в приложении, которое поддерживает gRPC.':
  title.includes(' | ')&&title.includes('DE')&&title.includes('RU')?'Скачивание через '+(title.indexOf('RU')<title.indexOf('DE')?'Россию, отправка через Германию.':'Германию, отправка через Россию.'):'Дополнительный профиль. Переключение доступно в приложении после обновления подписки.';
  info.textContent=detail;btn.setAttribute('aria-expanded','false');
  btn.onclick=()=>{info.hidden=!info.hidden;btn.setAttribute('aria-expanded',String(!info.hidden))};
  li.replaceChildren(btn,info);
 }
})();
const incy=document.createElement('a');
incy.textContent='Открыть в INCY';
incy.href='incy://add/'+location.origin+location.pathname;
incy.id='incy';
document.querySelector('.actions').prepend(incy);
