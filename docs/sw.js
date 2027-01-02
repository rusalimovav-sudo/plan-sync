'use strict';
importScripts('lib.js');
const SHELL=['./','lib.js','manifest.json','icon.png'],NAME='shell-1';
self.addEventListener('install',e=>e.waitUntil(caches.open(NAME).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==NAME).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
const MIME={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',css:'text/css; charset=utf-8',svg:'image/svg+xml',webp:'image/webp',jpg:'image/jpeg',png:'image/png',woff2:'font/woff2'};
let mem=null;
async function pack(){const v=await DB.get('v');if(!v)return null;if(mem&&mem.v.a===v.a&&mem.v.b===v.b)return mem;const key=await DB.get('key');if(!key)return null;const j=JSON.parse(await Pack.text(await DB.get('a'),key));return mem={v,key,...j,b:await DB.get('b')}}
async function page(name){const p=await pack();if(!p)return Response.redirect(self.registration.scope,302);
 const h={'Content-Type':MIME[name.split('.').pop()]||'application/octet-stream','Cache-Control':'no-store'};
 if(name in p.text){const c=await DB.get('codes')||[];let t=p.text[name].replace(/⟪(\d+)⟫/g,(m,i)=>c[i]||'скрыт');if(name==='plan.js')t+='\n;PLAN.esim='+JSON.stringify(await DB.get('esim')||[]).replace(/</g,'\\u003c');return new Response(t,{headers:h})}
 const q=p.bin[name];return q?new Response(await Pack.open(p.b.slice(q[0],q[0]+q[1]),p.key),{headers:h}):new Response('',{status:404})}
self.addEventListener('fetch',e=>{const s=self.registration.scope,u=e.request.url.split(/[?#]/)[0];if(e.request.method!=='GET'||!u.startsWith(s))return;const n=decodeURIComponent(u.slice(s.length));
 if(n.startsWith('app/'))return e.respondWith(page(n.slice(4)||'index.html'));
 const k=n===''||n==='index.html'?'./':n;if(!SHELL.includes(k))return;
 /* Saved copy first, fresh one for the next start. */
 e.respondWith(caches.open(NAME).then(async c=>{const old=await c.match(k),f=fetch(k,{cache:'no-cache'}).then(r=>{if(r.ok)c.put(k,r.clone());return r});if(old){e.waitUntil(f.catch(()=>{}));return old}return f}))});
