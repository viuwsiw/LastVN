(()=>{
 const guide=document.querySelector('.guide');
 const buttons=[...guide.querySelectorAll('button')];
 const store='https://apps.apple.com/app/id6504287215';
 const apps=[
  ['Happ',store,'Нажмите «+» и добавьте подписку из буфера обмена. При первом подключении разрешите добавление VPN.'],
  ['v2rayNG','https://github.com/2dust/v2rayNG/releases/latest','В меню групп подписок нажмите «+». Вставьте ссылку в поле URL, сохраните и обновите подписки.'],
  ['v2rayN','https://github.com/2dust/v2rayN/releases/latest','Скачайте сборку Windows, распакуйте и запустите v2rayN. В настройках групп подписок добавьте URL и обновите группу.'],
  ['Happ',store,'В Happ нажмите «+», добавьте подписку из буфера обмена и разрешите создание VPN в настройках macOS.']
 ];
 const personal=!!document.querySelector('#download');
 function pick(index){
  const [name,url,step]=apps[index];
  buttons.forEach((b,i)=>b.setAttribute('aria-pressed',String(i===index)));
  const items=['Установите '+name+' для '+buttons[index].textContent+'. '+(personal?'Нажмите «Скопировать подписку» выше.':'Войдите в кабинет и скопируйте ссылку активной подписки.'),step,
   index===2?'Выберите профиль LastVN и включите системный прокси в меню приложения.':'Выберите профиль LastVN и нажмите кнопку подключения.'];
  guide.querySelector('ol').replaceChildren(...items.map(text=>{const el=document.createElement('li');el.textContent=text;return el}));
  const link=guide.querySelector('a');
  link.href=url;link.textContent='Скачать '+name+'';
 }
 buttons.forEach((button,i)=>button.onclick=()=>pick(i));
 pick(/Android/.test(navigator.userAgent)?1:/Windows/.test(navigator.userAgent)?2:/Macintosh/.test(navigator.userAgent)&&navigator.maxTouchPoints<2?3:0);
})();
