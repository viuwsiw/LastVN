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
const motion=matchMedia('(prefers-reduced-motion: reduce)');
const quick=document.querySelector('#quick');
function positionMarker(){
 const selected=quick.querySelector('[aria-current]');
 if(!selected)return;
 const marker=quick.querySelector('.tab-marker');
 marker.setAttribute('width', selected.offsetWidth);
 marker.setAttribute('height', selected.offsetHeight);
 marker.setAttribute('x', selected.offsetLeft);
 marker.setAttribute('y', selected.offsetTop);
}
new ResizeObserver(positionMarker).observe(quick);
addEventListener('hashchange',positionMarker);
positionMarker();
theme.addEventListener('click',()=>{
 if(!motion.matches&&document.body.animate)document.body.animate([{opacity:.72},{opacity:1}],{duration:250})
});
