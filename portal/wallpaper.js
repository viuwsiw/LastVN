const wallpaper=document.getElementById('graphite');
async function paint(){
 const ctx=wallpaper.getContext('2d');
 if(!ctx)return;
 const bytes=Uint8Array.from(atob('WALLPAPER_DATA'),c=>c.charCodeAt(0));
 const bitmap=await createImageBitmap(new Blob([bytes],{type:'image/webp'}));
 wallpaper.width=bitmap.width;
 wallpaper.height=bitmap.height;
 ctx.drawImage(bitmap,0,0);
 bitmap.close()
}
paint().catch(()=>wallpaper.hidden=true);
