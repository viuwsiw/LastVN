(()=>{
 const guide=document.querySelector('.guide');
 const buttons=[...guide.querySelectorAll('button')];
 const store='https://apps.apple.com/app/incy/id6756943388';
 const urls=[store,'https://play.google.com/store/apps/details?id=llc.itdev.incy','https://github.com/INCY-DEV/incy-platforms',store];
 const personal=!!document.querySelector('#download');
 function pick(index){
  buttons.forEach((b,i)=>b.setAttribute('aria-pressed',String(i===index)));
  const items=['Установите INCY для '+buttons[index].textContent+'.',
   personal?'Нажмите «Открыть в INCY» и подтвердите импорт. Если приложение не открылось, скопируйте подписку и добавьте её в INCY из буфера обмена.':'В личном кабинете откройте подписку. Нажмите «Открыть в INCY» и подтвердите импорт.',
   'Выберите профиль LastVN и нажмите кнопку подключения.'+(index===2?' Если Windows запросит разрешение, подтвердите его.':' Разрешите приложению создать VPN-подключение.')];
  guide.querySelector('ol').replaceChildren(...items.map(text=>{const el=document.createElement('li');el.textContent=text;return el}));
  const link=guide.querySelector('a');
  link.href=urls[index];link.textContent='Скачать INCY для '+buttons[index].textContent;
 }
 buttons.forEach((button,i)=>button.onclick=()=>pick(i));
 pick(/Android/.test(navigator.userAgent)?1:/Windows/.test(navigator.userAgent)?2:/Macintosh/.test(navigator.userAgent)&&navigator.maxTouchPoints<2?3:0);
})();
