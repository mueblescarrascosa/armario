/* Deja la app lista para abrirse sin conexión. Solo guarda los archivos de la app, nunca datos ni fotos. */
const V='armario-yo-3',A=['./','plataforma.js','pin.js','manifest.webmanifest','fuentes/inter.woff2','fuentes/archivo.woff2','icono.svg','icono-192.png','icono-512.png'];
/* la carpeta ella/ es otra app, con su propio sw.js: aquí ni se toca */
const OTRA=new URL('ella/',self.registration.scope).pathname;
self.addEventListener('install',e=>e.waitUntil(caches.open(V).then(c=>c.addAll(A.map(u=>new Request(u,{cache:'reload'})))).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x.startsWith('armario-yo-')&&x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin||u.pathname.startsWith(OTRA))return;const clave=e.request.mode==='navigate'?'./':e.request;
  if(/\.(woff2|png|svg)$/.test(u.pathname)){e.respondWith(caches.match(clave).then(r=>r||fetch(e.request)));return}
  /* la última versión si hay red rápida; si no, la guardada */
  e.respondWith((async()=>{const c=await caches.open(V),g=await c.match(clave);const red=fetch(e.request.mode==='navigate'?new Request('./',{cache:'no-cache'}):new Request(e.request,{cache:'no-cache'})).then(r=>{if(r.ok)c.put(clave,r.clone());return r});if(!g)return red;red.catch(()=>{});return Promise.race([red.catch(()=>g),new Promise(r=>setTimeout(()=>r(g),2500))])})())});
