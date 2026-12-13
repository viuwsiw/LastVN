async function seal(form){
 if(!globalThis.crypto?.subtle)throw Error('Для входа нужен браузер с поддержкой Web Crypto.');
 const {kid,public:spki}=await api({op:'auth_key'});
 if(!kid||!spki)throw Error('Не удалось получить ключ входа.');
 const enc=new TextEncoder(),subtle=crypto.subtle;
 const b64=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const header=b64(enc.encode(JSON.stringify({alg:'RSA-OAEP-256',enc:'A256GCM',kid})));
 const publicKey=await subtle.importKey('spki',Uint8Array.from(atob(spki),c=>c.charCodeAt(0)),{name:'RSA-OAEP',hash:'SHA-256'},false,['wrapKey']);
 const key=await subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt']);
 const wrapped=await subtle.wrapKey('raw',key,publicKey,{name:'RSA-OAEP'});
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const body=await subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(header)},key,enc.encode(JSON.stringify(form)));
 const jwe=[header,b64(wrapped),b64(iv),b64(body.slice(0,-16)),b64(body.slice(-16))].join('.');
 if(jwe.length>4000)throw Error('Слишком длинные данные для входа.');
 return {op:'sealed',jwe}
}
