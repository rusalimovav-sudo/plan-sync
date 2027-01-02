'use strict';
/* Shared by the page and the service worker: storage on the phone, decryption, download. */
const DB=(()=>{let d;const open=()=>d||(d=new Promise((ok,no)=>{const r=indexedDB.open('pack',1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>{r.result.onclose=()=>{d=null};ok(r.result)};r.onerror=()=>{d=null;no(r.error)}}));
 const tx=async(m,f)=>{const db=await open();return new Promise((ok,no)=>{const t=db.transaction('kv',m),r=f(t.objectStore('kv'));t.oncomplete=()=>ok(r&&r.result);t.onerror=t.onabort=()=>no(t.error)})};
 return{get:k=>tx('readonly',s=>s.get(k)),set:(k,v)=>tx('readwrite',s=>s.put(v,k)),put:o=>tx('readwrite',s=>{for(const k in o)s.put(o[k],k)}),clear:()=>tx('readwrite',s=>s.clear())}})();
const Pack=(()=>{
 const derive=async c=>new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('poezdka2027:'+c)));
 const open=async(buf,key)=>{const b=new Uint8Array(buf),k=await crypto.subtle.importKey('raw',key,'AES-GCM',false,['decrypt']);return crypto.subtle.decrypt({name:'AES-GCM',iv:b.subarray(0,12)},k,b.subarray(12))};
 const text=async(buf,key)=>new Response(new Blob([await open(buf,key)]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
 const load=async(u,step)=>{const r=await fetch(u,{cache:'no-store'});if(!r.ok)throw Error('net');if(!step||!r.body)return r.arrayBuffer();const n=+r.headers.get('content-length')||0,L=[];let g=0;const q=r.body.getReader();for(;;){const{done,value}=await q.read();if(done)break;L.push(value);g+=value.length;if(n)step(Math.min(99,Math.round(g/n*100)))}return new Blob(L).arrayBuffer()};
 /* Nothing is replaced until both files have arrived and the key has opened them. */
 async function update(key,step,force,base=''){const v=await(await fetch(base+'v.json?t='+Date.now(),{cache:'no-store'})).json(),old=await DB.get('v');if(old&&!force&&old.a===v.a&&old.b===v.b)return false;
  const o={v},a=await load(base+'a.bin?'+v.a);try{JSON.parse(await text(a,key))}catch(e){throw Error('key')}o.a=a;if(!old||old.b!==v.b)o.b=await load(base+'b.bin?'+v.b,step);await DB.put(o);return true}
 return{derive,open,text,update}})();
