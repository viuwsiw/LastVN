const theme=document.getElementById('appearance');
function appearance(light){
 document.documentElement.classList.toggle('day',light);

 theme.setAttribute('aria-label',light?'Тёмная тема':'Светлая тема')
}
appearance(false);
try{appearance(localStorage.getItem('lastvn-theme')==='light')}catch{}
theme.onclick=()=>{
 const light=!document.documentElement.classList.contains('day');
 appearance(light);
 try{localStorage.setItem('lastvn-theme',light?'light':'dark')}catch{}
};
function activeTab(){
 const current=['#setup','#questions','#account'].includes(location.hash)?location.hash:
  document.querySelector('#accountPage:not([hidden])')?'#account':'#top';
 document.querySelectorAll('#quick a,#menu a').forEach(a=>{
  if(a.hash===current)a.setAttribute('aria-current','page');
  else a.removeAttribute('aria-current')
 })
}
addEventListener('hashchange',activeTab);
activeTab();
