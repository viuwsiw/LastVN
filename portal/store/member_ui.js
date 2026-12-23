 async function payload(op,args){
  if(op==='auth_key')return {op:'store_key'}
  if(['password','verify','register','mail','approve'].includes(op)){
   if(!$('#shopPolicy').checked)throw Error('Подтвердите ознакомление с политикой.')
   const {jwe}=await seal({op,...args,policy:'read-v1'})
   return {op:'store_sealed',jwe}
  }
  return {op:'store_member',action:op,...args}
 }
