/* © 2026 Alfonso Carrascosa Martínez. Todos los derechos reservados. Desarrollada con ayuda de Claude, de Anthropic. */
/* Mi armario (ella). Hace de «plataforma» de la app:
   - datos y fotos en este móvil (IndexedDB);
   - copia cifrada en la nube: se cifra aquí con una llave que solo se abre con la contraseña o el código de recuperación;
   - IA a través de la función «armario-ella», que guarda la clave y lleva la cuenta del gasto;
   - tiempo real de Open-Meteo, sin IA. */
(()=>{'use strict';
const API='https://ezbzllaowdcouwtretdg.supabase.co/functions/v1/armario-ella/',BD='armario-ella',PRE='armario-ella.';
const T=new TextEncoder(),D=new TextDecoder(),W=crypto.subtle,$=(s,e=document)=>e.querySelector(s);
const espera=ms=>new Promise(r=>setTimeout(r,ms)),azar=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=b=>[...b].map(x=>x.toString(16).padStart(2,'0')).join(''),deHex=t=>new Uint8Array((t.match(/../g)||[]).map(x=>parseInt(x,16)));
const b64=b=>{b=new Uint8Array(b);let t='';for(let i=0;i<b.length;i+=32768)t+=String.fromCharCode(...b.subarray(i,i+32768));return btoa(t)},deB64=t=>Uint8Array.from(atob(t),c=>c.charCodeAt(0)),url64=b=>b64(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const clon=o=>JSON.parse(JSON.stringify(o));
const ls={get:k=>{try{return localStorage.getItem(PRE+k)}catch{return null}},set:(k,v)=>{try{v==null?localStorage.removeItem(PRE+k):localStorage.setItem(PRE+k,v)}catch{}}};

/* ---------- almacén del móvil ---------- */
let bd=null;
const abreBD=()=>new Promise((ok,no)=>{const r=indexedDB.open(BD,1);r.onupgradeneeded=()=>['kv','docs','fotos','ia'].forEach(n=>r.result.createObjectStore(n));r.onsuccess=()=>{bd=r.result;bd.onversionchange=()=>bd.close();ok(bd)};r.onerror=()=>no(r.error)});
const tx1=(n,modo,fn)=>new Promise((ok,no)=>{const t=bd.transaction(n,modo),r=fn(Array.isArray(n)?n.map(x=>t.objectStore(x)):t.objectStore(n));t.oncomplete=()=>ok(r?.result);t.onabort=t.onerror=()=>no(t.error?.name==='QuotaExceededError'?{code:'quota_exceeded'}:{code:'unavailable',message:String(t.error)})});
/* en iPhone la conexión con el almacén se puede cortar al volver de otra app: se abre otra vez y se repite */
const reabre=f=>async(...a)=>{try{return await f(...a)}catch(e){if(!/InvalidState|UnknownError|server lost|closing/i.test((e?.name||'')+' '+(e?.message||'')))throw e;await abreBD();return f(...a)}},tx=reabre(tx1);
const lee=(n,k)=>tx(n,'readonly',s=>s.get(k)),pone=(n,k,v)=>tx(n,'readwrite',s=>s.put(v,k)),saca=(n,k)=>tx(n,'readwrite',s=>s.delete(k));
const todo=reabre(n=>new Promise((ok,no)=>{const t=bd.transaction(n),s=t.objectStore(n),a=s.getAllKeys(),b=s.getAll();t.oncomplete=()=>ok(a.result.map((k,i)=>[k,b.result[i]]));t.onerror=()=>no(t.error)}));

/* ---------- llaves ---------- */
const hkdf=async(b,info,n=32)=>new Uint8Array(await W.deriveBits({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(32),info:T.encode(info)},await W.importKey('raw',b,'HKDF',false,['deriveBits']),n*8));
const aes=(b,u=['encrypt','decrypt'])=>W.importKey('raw',b,'AES-GCM',false,u);
async function deClave(clave,sal){const k=await W.importKey('raw',T.encode(clave.normalize('NFKC')),'PBKDF2',false,['deriveBits']),b=new Uint8Array(await W.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:deHex(sal),iterations:600000},k,512));return{pase:url64(b.slice(0,32)),kek:await aes(b.slice(32))}}
const deCodigo=async c=>{const b=T.encode(c);return{pase:url64(await hkdf(b,'recuperacion pase')),kek:await aes(await hkdf(b,'recuperacion llave'))}};
const cifraB=async(k,b,ad='')=>{const iv=azar(12),c=new Uint8Array(await W.encrypt({name:'AES-GCM',iv,additionalData:T.encode(ad)},k,b)),o=new Uint8Array(12+c.length);o.set(iv);o.set(c,12);return o},abreB=async(k,b,ad='')=>new Uint8Array(await W.decrypt({name:'AES-GCM',iv:b.slice(0,12),additionalData:T.encode(ad)},k,b.slice(12)));
const envuelve=async(kek,dk)=>b64(await cifraB(kek,dk,'llave')),desenvuelve=(kek,t)=>abreB(kek,deB64(t),'llave');
const llavesDe=async dk=>({enc:await aes(await hkdf(dk,'datos')),mac:await W.importKey('raw',await hkdf(dk,'nombres'),{name:'HMAC',hash:'SHA-256'},false,['sign'])});
const ABC='0123456789ABCDEFGHJKMNPQRSTVWXYZ',nuevoCod=()=>[...azar(24)].map(x=>ABC[x&31]).join(''),lindo=c=>c.match(/.{4}/g).join('-'),limpiaCod=t=>t.toUpperCase().replace(/O/g,'0').replace(/[IL]/g,'1').replace(/[^0-9A-Z]/g,'');
const nomDoc=async p=>url64(await W.sign('HMAC',ses.mac,T.encode(p))),usuarioDe=t=>t.trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,'.');

/* ---------- servidor ---------- */
let ses=null;/* {usuario,cuenta,pase,enc,mac,n} */
class Err extends Error{constructor(code,m){super(m||code);this.code=code}}
async function llama(que,cuerpo,{bin,foto,signal,crudo,sin}={}){let r;try{r=await fetch(API+que,{method:'POST',signal,cache:'no-store',referrerPolicy:'no-referrer',headers:{'content-type':bin?'application/octet-stream':'application/json',...(ses&&!sin?{'x-armario':ses.cuenta+'.'+ses.pase}:{}),...(foto?{'x-foto':foto}:{})},body:bin||JSON.stringify(cuerpo||{})})}catch(e){throw new Err(signal?.aborted?'cancelled':'sin_red')}
  if(!r.ok){let c='servidor';try{c=(await r.json()).error||c}catch{}if(c==='sesion'&&ses&&!ses.fuera){ses.fuera=true;pintaCta()}throw new Err(c)}
  return crudo?r:await r.json()}

/* ---------- datos: la misma forma de usarlos que en la app original ---------- */
const M=new Map(),oyen=new Set();let docsL=null;
const nid=()=>{const A='abcdefghijklmnopqrstuvwxyz0123456789';return[...azar(20)].map(x=>A[x%36]).join('')};
const cong=o=>{if(o&&typeof o==='object'){Object.values(o).forEach(cong);Object.freeze(o)}return o};
const fD=p=>{const x=M.get(p),hay=!!x&&!x.b;return{id:p.split('/').pop(),exists:hay,data:()=>hay?cong(clon(x.d)):undefined,metadata:{fromCache:false,hasPendingWrites:false}}};
const enCol=(p,c)=>p.startsWith(c+'/')&&p.indexOf('/',c.length+1)<0;
const fC=c=>{const d=[...M.keys()].filter(p=>enCol(p,c)&&!M.get(p).b).sort().map(fD);return{docs:d,size:d.length,empty:!d.length,docChanges:()=>[],metadata:{fromCache:false}}};
const avisa=P=>oyen.forEach(o=>{if(o.t==='d'?P.has(o.p):[...P].some(p=>enCol(p,o.p)))try{o.f(o.t==='d'?fD(o.p):fC(o.p))}catch(e){console.error(e)}});
async function escribe(p,d,b){const x={d,m:Date.now(),s:0,...(b?{b:1}:{})},antes=M.get(p);if(antes&&antes.m>=x.m)x.m=antes.m+1;await pone('docs',p,x);M.set(p,x);avisa(new Set([p]));prog()}
const une=(a,b)=>{for(const k in b){if(b[k]&&typeof b[k]==='object'&&!Array.isArray(b[k])&&a[k]&&typeof a[k]==='object'&&!Array.isArray(a[k]))une(a[k],b[k]);else a[k]=b[k]===undefined?null:clon(b[k])}return a};
const oye=(t,p,f)=>{const o={t,p,f};oyen.add(o);queueMicrotask(()=>f(t==='d'?fD(p):fC(p)));return()=>oyen.delete(o)};
const doc=p=>({id:p.split('/').pop(),path:p,get:async()=>fD(p),set:async d=>escribe(p,clon(d)),update:async d=>{const x=M.get(p);if(!x||x.b)throw{code:'invalid_argument'};return escribe(p,une(clon(x.d),d))},delete:async()=>{if(M.has(p))await escribe(p,null,true)},onSnapshot:f=>oye('d',p,f),collection:c=>col(p+'/'+c)});
const col=p=>({path:p,doc:id=>doc(p+'/'+(id||nid())),get:async()=>fC(p),onSnapshot:f=>oye('c',p,f)});
const db={doc,collection:col};

/* ---------- fotos ---------- */
const F=new Map();/* id → {u: dirección, s: copiada, n: tamaño}. En el almacén va {a: bytes, t: tipo, s}: Safari no siempre deja guardar un Blob */
const aBlobF=f=>f.a?new Blob([f.a],{type:f.t||'image/jpeg'}):f.b;
const foto=id=>F.get(id)?.u||'';
const assets={upload:async b=>{if(!(b instanceof Blob)||!/^image\//.test(b.type))throw{code:'unsupported_type'};const id=nid();try{await pone('fotos',id,{a:await b.arrayBuffer(),t:b.type,s:0})}catch(e){throw{code:e.code==='quota_exceeded'?'quota_or_state':e.code}}F.set(id,{u:URL.createObjectURL(b),s:0,n:b.size});prog();return{id,sizeBytes:b.size,contentType:b.type}},
  delete:async id=>{const f=F.get(id);if(f?.u)setTimeout(()=>URL.revokeObjectURL(f.u),30000);F.delete(id);await pone('fotos',id,{q:1});prog();return{deleted:!!f}},
  list:async()=>({assets:[...F.keys()].map(id=>({id})),usage:{files:F.size,bytes:[...F.values()].reduce((a,f)=>a+f.n,0),maxBytes:5e8,maxFiles:5000}})};
const fotosDe=()=>{const P=[],O=[];for(const[p,x]of M)if(!x.b&&/\/prendas\/[^/]+$/.test(p)){for(const k of['foto','foto2'])if(x.d[k])P.push(x.d[k]);for(const k of['fotoOrig','foto2Orig'])if(x.d[k])O.push(x.d[k])}return[...new Set([...P,...O])]};

/* ---------- copia cifrada ---------- */
let corre=false,otra=false,tim=0,copia={est:'',f:''},trae={n:0,t:0};
const prog=(ms=1500)=>{clearTimeout(tim);tim=setTimeout(sinc,ms)};
async function sinc(){if(!ses||ses.fuera||!bd)return;if(corre){otra=true;return}if(navigator.onLine===false){copia.est='sin';pintaCta();return}corre=true;copia.est='va';pintaCta();
  try{
    /* 1. lo nuevo de la nube (otro móvil, o este mismo recién instalado) */
    for(let mas=true;mas;){const r=await llama('baja',{desde:ses.n||0}),P=new Set(),G=[];
      for(const o of r.docs){let q;try{q=JSON.parse(D.decode(await abreB(ses.enc,deB64(o.dato),o.id)))}catch{continue}const a=M.get(q.p);if(a&&(a.m>q.m||(a.m===q.m&&a.s)))continue;const x={d:q.d,m:q.m,s:1,...(q.b?{b:1}:{})};G.push([q.p,x]);M.set(q.p,x);P.add(q.p)}
      const n=r.docs.length?r.docs[r.docs.length-1].n:ses.n||0;await tx(['docs','kv'],'readwrite',([a,k])=>{G.forEach(([p,x])=>a.put(x,p));k.put({...ses,n},'ses')});ses.n=n;if(P.size)avisa(P);mas=r.mas}
    /* 2. lo que falta por subir */
    for(;;){const L=[...M].filter(([,x])=>!x.s).slice(0,40);if(!L.length)break;const E=[];let pes=0;for(const[p,x]of L){const id=await nomDoc(p),dato=b64(await cifraB(ses.enc,T.encode(JSON.stringify({p,d:x.b?null:x.d,m:x.m,...(x.b?{b:1}:{})})),id));if(E.length&&pes+dato.length>1.5e6)break;pes+=dato.length;E.push({p,x,id,dato})}
      await llama('sube',{docs:E.map(({id,dato})=>({id,dato}))});const H=E.filter(({p,x})=>M.get(p)===x);H.forEach(({x})=>x.s=1);await tx('docs','readwrite',s=>H.forEach(({p,x})=>s.put(x,p)))}
    /* 3. fotos: quitar, subir y traer */
    const L=await todo('fotos'),Q=L.filter(([,f])=>f.q).map(([k])=>k);for(let i=0;i<Q.length;i+=100){await llama('quita',{ids:Q.slice(i,i+100)});await tx('fotos','readwrite',s=>Q.slice(i,i+100).forEach(k=>s.delete(k)))}
    for(const[id,f]of L)if((f.a||f.b)&&!f.s&&F.has(id)){const a=f.a||await f.b.arrayBuffer();await llama('foto',null,{bin:await cifraB(ses.enc,a,'foto:'+id),foto:id});if(F.has(id)){await pone('fotos',id,{a,t:f.t,s:1});F.get(id).s=1}pintaCta()}
    const N=fotosDe().filter(id=>!F.has(id)&&!(ses.no||=new Set()).has(id));trae={n:0,t:N.length};let hechas=0;
    const uno=async()=>{for(;;){const id=N.shift();if(!id)return;try{const r=await llama('trae',{id},{crudo:true}),a=(await abreB(ses.enc,new Uint8Array(await r.arrayBuffer()),'foto:'+id)).slice().buffer,b=new Blob([a],{type:'image/jpeg'});await pone('fotos',id,{a,t:'image/jpeg',s:1});F.set(id,{u:URL.createObjectURL(b),s:1,n:b.size})}catch(e){if(['sin_red','sesion','cancelled'].includes(e.code))throw e;ses.no.add(id)}trae.n++;if(++hechas%8===0)refresca();pintaCta()}};
    if(N.length){await Promise.all([uno(),uno(),uno()]);refresca()}
    copia={est:'ok',f:Date.now()};
  }catch(e){copia.est=e.code==='sin_red'?'sin':e.code==='sesion'?'fuera':'mal'}
  corre=false;trae={n:0,t:0};pintaCta();if(otra){otra=false;prog(500)}else if(copia.est==='mal'||copia.est==='sin')prog(60000)}
const refresca=()=>oyen.forEach(o=>{if(o.t==='c'&&/\/prendas$/.test(o.p))o.f(fC(o.p))});
addEventListener('online',()=>prog(300));document.addEventListener('visibilitychange',()=>{if(!document.hidden&&ses)prog(400)});

/* ---------- IA ---------- */
const COD={tope:'tope',ocupada:'rate_limited',sesion:'session_expired',largo:'prompt_too_large',foto:'image_rejected',sin_red:'sin_red',cancelled:'cancelled'};
async function aJpg(b){let bm;try{bm=await createImageBitmap(b)}catch{throw{code:'image_rejected'}}const k=Math.min(1,1500/Math.max(bm.width,bm.height));if(k===1&&b.type==='image/jpeg'&&b.size<9e5){bm.close?.();return b64(await b.arrayBuffer())}
  const c=document.createElement('canvas');c.width=Math.round(bm.width*k);c.height=Math.round(bm.height*k);const x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);x.drawImage(bm,0,0,c.width,c.height);bm.close?.();return b64(await(await new Promise(r=>c.toBlob(r,'image/jpeg',.88))).arrayBuffer())}
async function pideIA(mensajes,o){let r;try{r=await llama('ia',{nivel:{quick:'rapido',complex:'alto'}[o.modelTier]||'normal',mensajes,fotos:o.images?.length?await Promise.all([...o.images].map(aJpg)):[],web:!!o.webSearch},{signal:o.signal,crudo:true})}catch(e){if(!COD[e.code]&&e.code)throw{code:e.code==='image_rejected'?e.code:'upstream_error'};throw{code:COD[e.code]||'upstream_error'}}
  const L=r.body.getReader(),dec=new TextDecoder();let resto='',t='',fin='';const S=new Map();
  try{for(;;){const{done,value}=await L.read();if(done)break;resto+=dec.decode(value,{stream:true});const P=resto.split('\n');resto=P.pop();for(const l of P){if(!l)continue;const x=JSON.parse(l);if(x.t){t+=x.t;o.onText?.({text:t,delta:x.t})}if(x.f){x.f.forEach(s=>S.set(s.url,s));t=''}if(x.fin)fin=x.fin}}}catch(e){throw{code:o.signal?.aborted?'cancelled':'upstream_error',text:t}}
  if(fin==='refusal')throw{code:'refused',text:t};if(!fin||fin==='error')throw{code:'upstream_error',text:t};if(!t.trim())throw{code:'empty_completion'};
  prog2();return{text:t,truncated:fin==='max_tokens',modelTierApplied:o.modelTier||'default',sources:o.webSearch?[...S.values()].slice(0,25):undefined}}
const huellaIA=async(m,o)=>url64(await W.digest('SHA-256',T.encode(JSON.stringify([m,o.modelTier||'',!!o.webSearch,...(o.images?[...o.images].map(b=>b.size):[])]))));
async function conCache(input,o,fn){const m=typeof input==='string'?[{role:'user',content:input}]:input,c=o.cache===false?null:{gcTime:3e5,...(o.cache||{})};if(!c)return fn(m);const k=await huellaIA(m,o);if(!c.refresh){const v=await lee('ia',k).catch(()=>null);if(v&&v.h>Date.now()){o.onText?.({text:v.r.text||'',delta:''});return clon(v.r)}}const r=await fn(m);pone('ia',k,{r,h:Date.now()+c.gcTime}).catch(()=>{});return r}
const aJSON=t=>{t=t.replace(/```(?:json)?/gi,'');const i=t.search(/[{[]/),j=Math.max(t.lastIndexOf('}'),t.lastIndexOf(']'));if(i<0||j<i)throw 0;const x=t.slice(i,j+1);try{return JSON.parse(x)}catch{return JSON.parse(x.replace(/,\s*([}\]])/g,'$1'))}};
const sample=(i,o={})=>conCache(i,o,m=>pideIA(m,o));
sample.json=(i,o={})=>conCache(i,o,async m=>{for(let k=0;;k++){const r=await pideIA(k?[...m.slice(0,-1),{role:'user',content:m[m.length-1].content+'\n\nImportante: responde solo con el JSON completo y válido, sin texto alrededor.'}]:m,{...o,onText:undefined});try{return aJSON(r.text)}catch{if(k||r.truncated)throw{code:'invalid_json',text:r.text}}}});
sample.limits=async()=>({maxPromptBytes:300000,images:{maxCount:8,maxInputBytes:2e7,mediaTypes:['image/jpeg','image/png','image/webp']},webSearch:true});
let gasto=null,tg=0;const prog2=()=>{clearTimeout(tg);tg=setTimeout(miraGasto,2500)};async function miraGasto(){if(!ses||ses.fuera)return;try{gasto=await llama('estado');pintaCta()}catch{}}

/* ---------- el tiempo, de Open-Meteo ---------- */
const CIELO=[[0,'sol'],[2,'nubes y claros'],[3,'nublado'],[48,'niebla'],[57,'llovizna'],[67,'lluvia'],[77,'nieve'],[82,'chubascos'],[86,'nieve'],[99,'tormenta']],cielo=c=>(CIELO.find(([n])=>c<=n)||CIELO[2])[1];
const mira=async u=>{const c=new AbortController(),t=setTimeout(()=>c.abort(),9000);try{const r=await fetch(u,{signal:c.signal,referrerPolicy:'no-referrer'});if(!r.ok)throw 0;return await r.json()}finally{clearTimeout(t)}};
const sinT=t=>String(t||'').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').trim();
async function lugarDe(t){const[a,...z]=t.split(',').map(x=>x.trim()),q=a.replace(/^(el )?(centro|casco antiguo|casco hist[oó]rico|zona|provincia) de(l)? /i,'').replace(/^sierra de(l| la)? /i,'');const r=await mira('https://geocoding-api.open-meteo.com/v1/search?count=8&language=es&name='+encodeURIComponent(q)),L=(r.results||[]).filter(x=>sinT(x.name)===sinT(q)||sinT(x.name).startsWith(sinT(q)));if(!L.length)return null;
  const pista=z.map(sinT),pt=x=>(pista.length?pista.filter(p=>[x.admin1,x.admin2,x.country].some(y=>sinT(y).includes(p))).length*10:x.country_code==='ES'?6:0)+Math.log10((x.population||0)+1);return L.sort((x,y)=>pt(y)-pt(x))[0]}
const mas=(f,n)=>{const d=new Date(f+'T12:00:00Z');d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10)},entre=(a,b)=>Math.round((new Date(b+'T12:00:00Z')-new Date(a+'T12:00:00Z'))/864e5),red=Math.round;
async function tiempo({lugar,dia,hasta,h0,h1,horas,alt}){try{const g=await lugarDe(lugar);if(!g)return null;const hoy=new Date().toLocaleDateString('sv-SE'),fin=hasta||dia,U='latitude='+g.latitude+'&longitude='+g.longitude+'&timezone=auto'+(alt?'&elevation='+alt:''),fu=[{titulo:'Open-Meteo',url:'https://open-meteo.com/'}];
  if(entre(hoy,fin)>14||dia<hoy){/* lejos: la media de esas fechas en los tres últimos años */
    const Y=[1,2,3].map(n=>[dia,fin].map(f=>(+f.slice(0,4)-n)+f.slice(4).replace('02-29','02-28'))).filter(([a,b])=>b<mas(hoy,-6)&&a<=b);if(!Y.length)return null;
    const R=(await Promise.all(Y.map(([a,b])=>mira('https://archive-api.open-meteo.com/v1/archive?'+U+'&start_date='+a+'&end_date='+b+'&daily=temperature_2m_max,temperature_2m_min,precipitation_sum')))).map(r=>r.daily),x=k=>R.flatMap(d=>d[k]).filter(v=>v!=null),md=v=>v.reduce((a,b)=>a+b,0)/v.length,mx=x('temperature_2m_max'),mn=x('temperature_2m_min'),ll=x('precipitation_sum');if(!mx.length)return null;
    return{tipo:'Clima medio',resumen:'Lo normal en esas fechas: unos '+red(md(mx))+'° de máxima y '+red(md(mn))+'° de mínima.',tmin:red(md(mn)),tmax:red(md(mx)),lluvia:'llueve '+red(ll.filter(v=>v>=1).length/ll.length*100)+' de cada 100 días',extra:'En los tres últimos años ha ido de '+red(Math.min(...mn))+'° a '+red(Math.max(...mx))+'°.',fuentes:fu}}
  const r=await mira('https://api.open-meteo.com/v1/forecast?'+U+'&start_date='+dia+'&end_date='+(h1&&h0&&h1<h0||horas?mas(fin,1):fin)+'&hourly=temperature_2m,apparent_temperature,precipitation_probability,weather_code,wind_speed_10m&daily=temperature_2m_max,temperature_2m_min,precipitation_probability_max,weather_code,wind_speed_10m_max,sunrise,sunset'),h=r.hourly,d=r.daily;
  if(hasta&&!h0){const n=entre(dia,hasta)+1,A=d.temperature_2m_max.slice(0,n),I=d.temperature_2m_min.slice(0,n),P=d.precipitation_probability_max.slice(0,n),C=d.time.slice(0,n).map((f,i)=>new Date(f+'T12:00:00').toLocaleDateString('es-ES',{weekday:'short',day:'numeric'})+': '+cielo(d.weather_code[i])+', '+red(I[i])+'°/'+red(A[i])+'°');
    return{tipo:'Previsión',resumen:C.slice(0,7).join('; ')+'.',tmin:red(Math.min(...I)),tmax:red(Math.max(...A)),lluvia:'hasta un '+Math.max(...P)+' % de probabilidad',extra:'Viento de hasta '+red(Math.max(...d.wind_speed_10m_max.slice(0,n)))+' km/h.',fuentes:fu}}
  const i0=parseInt(h0||'9'),i1=horas?i0+Math.max(1,red(horas)):parseInt(h1||'21')+(h1&&h0&&h1<h0?24:0),K=[];for(let i=i0;i<=i1&&i<h.time.length;i++)K.push(i);if(!K.length)return null;const pa=Math.max(1,Math.ceil(K.length/6)),v=k=>K.map(i=>h[k][i]).filter(x=>x!=null),te=v('temperature_2m'),se=v('apparent_temperature'),pr=v('precipitation_probability'),vi=v('wind_speed_10m');if(!te.length)return null;
  const mxP=Math.max(0,...pr),cie=[...new Set(K.map(i=>cielo(h.weather_code[i])))].slice(0,3).join(', ');
  return{tipo:'Previsión',resumen:cie[0].toUpperCase()+cie.slice(1)+(mxP>=30?'; '+mxP+' % de probabilidad de lluvia':'')+(Math.max(...vi)>=25?'; viento de '+red(Math.max(...vi))+' km/h':'')+(Math.min(...te)<=1?'; posible helada':'')+'.',horas:K.filter((x,i)=>i%pa===0).slice(0,6).map(i=>({hora:h.time[i].slice(11),temp:red(h.temperature_2m[i]),sensacion:red(h.apparent_temperature[i]),cielo:cielo(h.weather_code[i]),viento:red(h.wind_speed_10m[i])+' km/h'})),tmin:red(Math.min(...te)),tmax:red(Math.max(...te)),lluvia:mxP+' %',viento:red(Math.max(...vi))+' km/h',sol:d.sunrise?.[0]?'Sol de '+d.sunrise[0].slice(11)+' a '+d.sunset[0].slice(11):'',fuentes:fu}}catch{return null}}

/* ---------- entrada ---------- */
let listo;const dentro=new Promise(r=>listo=r);
const MSJ={sin_red:'No hay conexión. Prueba otra vez cuando tengas internet.',clave:'El usuario o la contraseña no coinciden.',espera:'Demasiados intentos. Espera un cuarto de hora.',invitacion:'Esa invitación no vale o ya se ha usado. Pide otra a quien te pasó la app.',repetido:'Ese nombre ya está cogido. Prueba con otro.',usuario:'El nombre: de 3 a 30 letras, números, puntos o guiones, sin espacios ni eñes.',servidor:'Algo ha fallado. Prueba otra vez en un momento.'},msj=e=>MSJ[e?.code]||MSJ.servidor;
const caja=document.createElement('div');caja.id='puerta';caja.hidden=true;document.body.append(caja);
function pinta(h,o={}){caja.innerHTML='<div class="pu" role="dialog" aria-modal="true"'+(o.t?' aria-label="'+o.t+'"':'')+'>'+h+'</div>';caja.hidden=false;caja.className=o.fina?'fina':'';document.documentElement.classList.add('puerta');caja.scrollTop=0;caja.querySelector('[autofocus]')?.focus()}
function cierra(){caja.hidden=true;caja.innerHTML='';document.documentElement.classList.remove('puerta')}
const campo=(id,t,x='',p='')=>'<label>'+t+'<input id="'+id+'" '+x+'></label>'+(p?'<p class="muted">'+p+'</p>':''),err='<p class="warn" id="pu-e" role="alert" hidden></p>',di=t=>{const e=$('#pu-e');e.textContent=t;e.hidden=!t};
const ojo='<label class="ojo"><input type="checkbox" id="pu-ojo"> Ver la contraseña</label>';
caja.addEventListener('change',e=>{if(e.target.id==='pu-ojo')caja.querySelectorAll('[data-c]').forEach(i=>i.type=e.target.checked?'text':'password')});
const forma=(fn)=>{$('#pu-f').onsubmit=async e=>{e.preventDefault();const b=$('#pu-f [type=submit]'),t=b.textContent;di('');b.disabled=true;b.textContent='Un momento…';try{await espera(30);await fn()}catch(x){di(typeof x==='string'?x:msj(x));if(b.isConnected){b.disabled=false;b.textContent=t}}}};
const marca='<svg class="per" viewBox="0 0 48 48" aria-hidden="true"><path d="M24 11a4 4 0 1 1 4-4M24 11v4L6 28c-2 1.500-1 4 1.500 4h33c2.500 0 3.500-2.500 1.500-4L24 15" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>';
/* iPhone: la app instalada no comparte almacén con Safari, así que conviene instalarla antes de crear la cuenta. La invitación viaja en una cookie de una semana y, por si no llega, a la vista */
const iOS=/iP(hone|od|ad)/.test(navigator.userAgent)||navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1,puesta=navigator.standalone===true||matchMedia('(display-mode: standalone)').matches;
const gall=(v,d)=>{try{document.cookie='ella_inv='+v+'; path='+location.pathname.replace(/[^/]*$/,'')+'; max-age='+d+(location.protocol==='https:'?'; secure':'')+'; samesite=strict'}catch{}},deGall=()=>(document.cookie.match(/(?:^|; )ella_inv=([\w-]+)/)||[])[1]||'';
const invit=()=>ls.get('invita')||deGall(),sinInv=()=>{ls.set('invita',null);gall('',0)};
/* si la página ya estaba abierta, abrir el enlace de invitación solo cambia el final de la dirección: se recarga para leerla */
addEventListener('hashchange',()=>{if(/invita=[\w-]/.test(location.hash))location.reload()});
{const m=location.hash.match(/invita=([\w-]+)/);if(m){ls.set('invita',m[1].toUpperCase());if(iOS)gall(m[1].toUpperCase(),604800);history.replaceState(null,'',location.pathname+location.search)}}
function hola(){pinta(marca+'<h2>Mi armario</h2><p>Tu ropa, tus tallas y qué ponerte. Haz fotos a lo que tienes y la app te propone conjuntos, te dice tu talla en cada tienda y te prepara la maleta.</p>'+(iOS&&!puesta?'<div class="ios"><b>En iPhone, instálala primero</b><ol><li>Toca Compartir <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V3M8 7l4-4 4 4M6 11H5v10h14V11h-1"/></svg> en Safari.</li><li>Elige «Añadir a pantalla de inicio».</li><li>Abre la app desde el icono nuevo y crea ahí tu cuenta.</li></ol>'+(invit()?'<div class="inv"><b translate="no">'+invit()+'</b><button type="button" id="pu-ci2">Copiar</button></div><p class="muted" style="margin:6px 0 0">Es tu código de invitación, por si te lo pide.</p>':'')+'</div>':'')+'<ul><li><b>Es tuya.</b> La ropa, las fotos y las medidas se guardan en este móvil. La copia de la nube va cifrada con tu contraseña: nadie más puede abrirla, tampoco quien te ha pasado la app.</li><li><b>La IA.</b> Cuando la usas, lo que necesita para contestar (tus prendas, medidas o una foto) pasa por el servidor de la app, que no lo guarda, y llega a Claude, de Anthropic. La paga quien te ha pasado la app: ve cuánto se gasta, no lo que preguntas.</li></ul><div class="col"><button class="pri" id="pu-n">'+(iOS&&!puesta?'Seguir sin instalar':'Crear mi armario')+'</button><button id="pu-y">Ya tengo cuenta</button></div><p class="muted cr">© 2026 Alfonso Carrascosa Martínez<br>Todos los derechos reservados<br>Desarrollada con ayuda de Claude, de Anthropic</p>',{t:'Bienvenida'});$('#pu-n').onclick=crear;$('#pu-y').onclick=()=>entrar();const ci=$('#pu-ci2');if(ci){$('#pu-n').classList.remove('pri');ci.onclick=async()=>{try{await navigator.clipboard.writeText(invit());ci.textContent='Copiado'}catch{ci.textContent='Cópialo a mano'}}}}
function crear(){pinta('<h2>Crea tu cuenta</h2><form id="pu-f" novalidate>'+campo('pu-u','Nombre de usuario','autocomplete="username" autocapitalize="none" spellcheck="false" autofocus','Para entrar desde otro móvil. No hace falta que sea tu nombre de verdad.')+campo('pu-c','Contraseña','data-c type="password" autocomplete="new-password"','Diez letras o más. Un par de palabras que no olvides van bien.')+campo('pu-c2','Repítela','data-c type="password" autocomplete="new-password"')+ojo+(invit()?'':campo('pu-i','Código de invitación','autocapitalize="characters" autocomplete="off"','Va en el enlace que te han mandado.'))+err+'<div class="fil"><button type="button" id="pu-a">Atrás</button><button class="pri" type="submit">Crear cuenta</button></div></form>',{t:'Crear cuenta'});$('#pu-a').onclick=hola;
  forma(async()=>{const u=usuarioDe($('#pu-u').value),c=$('#pu-c').value,cod=(invit()||$('#pu-i')?.value||'').trim().toUpperCase();if(!/^[a-z0-9._-]{3,30}$/.test(u))throw MSJ.usuario;if(c.length<10)throw'La contraseña tiene que tener diez letras o más.';if(c!==$('#pu-c2').value)throw'Las dos contraseñas no son iguales.';if(!cod)throw'Falta el código de invitación.';
    const sal=hex(azar(16)),k=await deClave(c,sal),dk=azar(32),rec=nuevoCod(),kr=await deCodigo(rec);let r;try{r=await llama('alta',{codigo:cod,usuario:u,sal,pase:k.pase,llave:await envuelve(k.kek,dk),recPase:kr.pase,recLlave:await envuelve(kr.kek,dk)},{sin:true})}catch(e){if(e.code==='invitacion')sinInv();throw e}
    sinInv();enAlta=true;await abreSes({usuario:u,cuenta:r.cuenta,pase:k.pase},dk);codigo(rec,()=>gustos())})}
function codigo(rec,sigue){ls.set('cod','1');pinta('<h2>Guarda este código</h2><p>Si olvidas la contraseña, es la <b>única</b> forma de recuperar tu armario. Nadie puede dártelo después.</p><p class="cod" translate="no">'+lindo(rec)+'</p><div class="fil"><button type="button" id="pu-cp">Copiar</button><button type="button" id="pu-dl">Guardar en un archivo</button></div><label class="ojo"><input type="checkbox" id="pu-ok"> Lo he guardado en un sitio seguro</label><div class="col"><button class="pri" id="pu-s" disabled>Seguir</button></div>',{t:'Código de recuperación'});
  $('#pu-cp').onclick=async e=>{try{await navigator.clipboard.writeText(lindo(rec));e.target.textContent='Copiado'}catch{e.target.textContent='Cópialo a mano'}};$('#pu-dl').onclick=()=>baja('mi-armario-codigo.txt','Mi armario. Código de recuperación de «'+ses.usuario+'»:\n\n'+lindo(rec)+'\n\nGuárdalo bien: quien lo tenga puede abrir tu armario.\n');$('#pu-ok').onchange=e=>$('#pu-s').disabled=!e.target.checked;$('#pu-s').onclick=()=>{ls.set('cod',null);pintaCta();sigue()}}
/* tiendas de mujer: las del Nevada (directorio oficial, diciembre de 2026) y las de internet */
const TI={ropa:['Zara','Mango','H&M','Stradivarius','Bershka','Pull&Bear','Massimo Dutti','Lefties','Primark','Sfera','Springfield','Half Price','C&A','Kiabi','Cortefiel','Pedro del Hierro','Punt Roma','Encuentro','Marks & Spencer','Adolfo Domínguez','Bimba y Lola','Hoss Intropia','Slowlove','Bria','Lola Casademunt','Scalpers','Silbon','El Ganso','Álvaro Moreno','Benetton','New Yorker','Hollister','Koroshi','Guess','Tommy Hilfiger','Lacoste','Boss','Levi\'s','Salsa'],
 interior:['Oysho','Women\'secret','Calzedonia','Intimissimi','Tezenis','Etam','Gilly Hicks'],
 calzado:['Marypaz','Ulanka','Merkal','Deichmann','RKS','Skechers','Hoff','Vans','Courir'],
 complementos:['Parfois','Misako','Tous','Pandora','Singularu','Lovisa','Bijou Brigitte','Swarovski'],
 deporte:['Decathlon','Adidas','Nike','Sprinter','Décimas','JD Sports'],
 red:['Shein','Zalando','ASOS','Vinted','Amazon','Uniqlo','Desigual','El Corte Inglés']};
const GR=[['ropa','Ropa'],['interior','Ropa interior y pijamas'],['calzado','Zapatos'],['complementos','Bolsos y joyas'],['deporte','Deporte'],['red','Por internet y otras']],HAB=['Zara','Mango','H&M','Stradivarius','Bershka','Pull&Bear','Massimo Dutti','Lefties','Primark','Sfera','Springfield','Half Price','Oysho','Women\'secret','Parfois','Shein'];
const hE=t=>t.replace(/&/g,'&amp;').replace(/"/g,'&quot;'),fichas=(L,S)=>'<div class="chs">'+L.map(t=>'<button type="button" data-ti="'+hE(t)+'" aria-pressed="'+S.has(t)+'">'+hE(t)+'</button>').join('')+'</div>';
const grupos=(S,sin=[])=>GR.map(([k,t])=>'<p class="gti">'+t+'</p>'+fichas(TI[k].filter(x=>!sin.includes(x)),S)).join('');
/* en Medidas: la misma lista, que escribe en la casilla */
{const l=$('#p-lista'),c=$('#p-tiendas'),lee=()=>c.value.split(',').map(x=>x.trim()).filter(Boolean);if(l){l.addEventListener('toggle',()=>{if(l.open)l.lastElementChild.innerHTML=grupos(new Set(lee()))});
  l.addEventListener('click',e=>{const b=e.target.closest('[data-ti]');if(!b)return;const t=b.dataset.ti,L=lee(),hay=L.includes(t);c.value=(hay?L.filter(x=>x!==t):[...L,t]).join(', ');b.setAttribute('aria-pressed',String(!hay));c.dispatchEvent(new Event('input',{bubbles:true}))})}}
function gustos(){pinta('<h2>Tres cosas y listo</h2><p class="muted">Sirven para acertar más. Puedes saltarlo y cambiarlo cuando quieras en Medidas.</p><form id="pu-f"><fieldset><legend>¿Dónde sueles comprar?</legend><p class="muted">Es una pista de tu gusto y tu talla: te recomendaré ropa de otras tiendas también.</p>'+fichas(HAB,new Set())+'<details class="mas"><summary>Más tiendas: las del Nevada y por internet</summary>'+grupos(new Set(),HAB)+'</details></fieldset>'+campo('pu-ci','¿Dónde vives?','autocomplete="off" placeholder="Ej.: Granada"','Para mirar el tiempo.')+'<label>¿Cómo vistes para trabajar?<textarea id="pu-tr" rows="2" placeholder="Ej.: llevo uniforme y me cambio allí / arreglada pero cómoda"></textarea></label>'+err+'<div class="fil"><button type="button" id="pu-a">Saltar</button><button class="pri" type="submit">Empezar</button></div></form>',{t:'Tus gustos'});
  $('fieldset',caja).onclick=e=>{const b=e.target.closest('[data-ti]');if(b)b.setAttribute('aria-pressed',String(b.getAttribute('aria-pressed')!=='true'))};$('#pu-a').onclick=()=>pasa();
  forma(async()=>{const t=[...caja.querySelectorAll('[data-ti][aria-pressed=true]')].map(b=>b.dataset.ti).join(', '),v={ciudad:$('#pu-ci').value.trim(),trabajo:$('#pu-tr').value.trim(),tiendas:t};if(Object.values(v).some(Boolean))await escribe('data/users/yo/perfil',{...v,ts:Date.now()});pasa()})}
function entrar(o={}){const f=ses?.fuera;pinta((f?'':marca)+'<h2>'+(f?'Vuelve a entrar':'Entra en tu armario')+'</h2>'+(f?'<p>La contraseña se cambió en otro sitio. Pon la nueva para seguir haciendo la copia; lo de este móvil está intacto.</p>':'')+'<form id="pu-f" novalidate>'+campo('pu-u','Nombre de usuario','autocomplete="username" autocapitalize="none" spellcheck="false"'+(f?'':' autofocus'))+campo('pu-c','Contraseña','data-c type="password" autocomplete="current-password"')+ojo+err+'<div class="fil"><button type="button" id="pu-a">Atrás</button><button class="pri" type="submit">Entrar</button></div><div class="col"><button type="button" class="enl" id="pu-r">He olvidado la contraseña</button></div></form>',{t:'Entrar',fina:f});if(f)$('#pu-u').value=ses.usuario;$('#pu-a').onclick=f?cierra:hola;$('#pu-r').onclick=recuperar;
  forma(async()=>{const u=usuarioDe($('#pu-u').value),{sal}=await llama('sal',{usuario:u},{sin:true}),k=await deClave($('#pu-c').value,sal),r=await llama('entra',{usuario:u,pase:k.pase},{sin:true});await yaDentro(u,r,k,f)})}
async function yaDentro(u,r,k,f){const dk=await desenvuelve(k.kek,r.llave);if(f&&r.cuenta!==ses.cuenta)throw'Esa es otra cuenta. Cierra sesión antes para entrar con ella.';await abreSes({usuario:u,cuenta:r.cuenta,pase:k.pase,n:f?ses.n:0},dk);if(f){cierra();pintaCta();prog(200)}else pasa()}
function recuperar(){pinta('<h2>Contraseña nueva</h2><p>Con el código que guardaste al crear la cuenta.</p><form id="pu-f" novalidate>'+campo('pu-u','Nombre de usuario','autocomplete="username" autocapitalize="none" spellcheck="false" autofocus')+campo('pu-k','Código de recuperación','autocapitalize="characters" autocomplete="off" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"')+campo('pu-c','Contraseña nueva','data-c type="password" autocomplete="new-password"','Diez letras o más.')+ojo+err+'<div class="fil"><button type="button" id="pu-a">Atrás</button><button class="pri" type="submit">Cambiar y entrar</button></div></form>',{t:'Recuperar'});if(ses)$('#pu-u').value=ses.usuario;$('#pu-a').onclick=()=>entrar();const f=ses?.fuera;
  forma(async()=>{const u=usuarioDe($('#pu-u').value),c=$('#pu-c').value,cod=limpiaCod($('#pu-k').value);if(cod.length!==24)throw'El código tiene 24 letras y números. Revisa que no falte ninguno.';if(c.length<10)throw'La contraseña tiene que tener diez letras o más.';const kr=await deCodigo(cod);let r;try{r=await llama('recupera',{usuario:u,recPase:kr.pase},{sin:true})}catch(e){throw e.code==='clave'?'El usuario o el código no coinciden.':e}
    const dk=await desenvuelve(kr.kek,r.llave),sal=hex(azar(16)),k=await deClave(c,sal),ll=await envuelve(k.kek,dk);await llama('cambia',{usuario:u,recPase:kr.pase,nSal:sal,nPase:k.pase,nLlave:ll},{sin:true});await yaDentro(u,{cuenta:r.cuenta,llave:ll},k,f)})}
async function abreSes(s,dk){const nueva=!ses||ses.cuenta!==s.cuenta;Object.assign(s,await llavesDe(dk));ses={n:0,...s};if(nueva){M.clear();F.clear()}await pone('kv','ses',ses);navigator.storage?.persist?.().catch(()=>{})}
function pasa(){enAlta=false;cierra();listo();prog(100);miraGasto()}

/* ---------- tu cuenta, en Medidas ---------- */
const hace=t=>{const m=Math.round((Date.now()-t)/6e4);return m<1?'ahora mismo':m<60?'hace '+m+' min':'hoy a las '+new Date(t).toLocaleTimeString('es-ES',{hour:'2-digit',minute:'2-digit'})};
function pintaCta(){const e=$('#cta-est');if(!e||!ses)return;const fp=[...F.values()].filter(f=>!f.s).length,dp=[...M.values()].filter(x=>!x.s).length,fa=fp+dp;
  $('#cta-u').textContent=ses.usuario;$('#cta-ios').hidden=!(iOS&&!puesta);const av=$('#cta-aviso');av.hidden=!ls.get('cod');av.textContent=av.hidden?'':'No consta que hayas guardado el código de recuperación. Pide uno nuevo abajo y guárdalo: sin él, si olvidas la contraseña se pierde el armario.';const m=ses.fuera?'Hay que volver a entrar para seguir haciendo la copia.':trae.t?'Trayendo tus fotos: '+trae.n+' de '+trae.t+'…':copia.est==='va'&&fa?'Copiando'+(fp?': '+(fp>1?'quedan '+fp+' fotos':'queda 1 foto'):'')+'…':copia.est==='sin'?'Sin conexión. Está todo en el móvil y se copiará solo.':copia.est==='mal'?'La copia ha fallado; lo vuelvo a intentar solo.':fa?'Guardado en el móvil. Copiando en un momento…':copia.f?'Todo guardado. Copia cifrada al día ('+hace(copia.f)+').':'Todo guardado en este móvil.';if(e.textContent!==m)e.textContent=m;$('#cta-entra').hidden=!ses.fuera;
  const g=$('#cta-ia');g.textContent=gasto?'IA de este mes: '+(gasto.usd>=gasto.tope?'se ha acabado; vuelve el día 1.':Math.max(gasto.usd>0?1:0,Math.min(99,Math.round(gasto.usd/gasto.tope*100)))+' % usado.'):''}
const baja=async(n,d)=>{const a=document.createElement('a'),b=d instanceof Blob?d:new Blob([d],{type:/json$/.test(n)?'application/json':'text/plain;charset=utf-8'});
  if(iOS){const f=new File([b],n,{type:b.type});try{if(navigator.canShare?.({files:[f]})){await navigator.share({files:[f]});return'saved'}}catch(e){if(e.name==='AbortError')return'declined'}}
  a.href=URL.createObjectURL(b);a.download=n;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),60000);return'saved'};
const downloads={save:async r=>{const status=await baja(r.filename,r.data);if(status==='declined')throw{code:'declined'};return{status}}};
async function borraMovil(){clearTimeout(tim);clearTimeout(tg);ses=null;bd?.close();await new Promise(r=>{const q=indexedDB.deleteDatabase(BD);q.onsuccess=q.onerror=q.onblocked=r});try{Object.keys(localStorage).filter(k=>k.startsWith(PRE)).forEach(k=>localStorage.removeItem(k))}catch{}location.hash='';location.reload()}
const pideClave=(t,p,b,fn,mal)=>{pinta('<h2>'+t+'</h2>'+p+'<form id="pu-f" novalidate><input hidden autocomplete="username" value="'+ses.usuario+'">'+err+'<div class="fil"><button type="button" id="pu-a">Cancelar</button><button class="'+(mal?'danger':'pri')+'" type="submit">'+b+'</button></div></form>',{t,fina:true});$('#pu-a').onclick=cierra;return h=>{$('#pu-e').insertAdjacentHTML('beforebegin',h);forma(fn)}};
const llaveDe=async c=>{const{sal}=await llama('sal',{usuario:ses.usuario},{sin:true}),k=await deClave(c,sal),r=await llama('entra',{usuario:ses.usuario,pase:k.pase},{sin:true}).catch(e=>{throw e.code==='clave'?'Esa no es tu contraseña de ahora.':e});return{pase:k.pase,dk:await desenvuelve(k.kek,r.llave)}};
const renueva=async(a,nueva,rec)=>{const{pase,dk}=await llaveDe(a),sal=hex(azar(16)),k=await deClave(nueva,sal),kr=rec&&await deCodigo(rec);await llama('cambia',{usuario:ses.usuario,pase,nSal:sal,nPase:k.pase,nLlave:await envuelve(k.kek,dk),...(rec?{nRecPase:kr.pase,nRecLlave:await envuelve(kr.kek,dk)}:{})},{sin:true});ses.pase=k.pase;ses.fuera=false;await pone('kv','ses',ses)};
const hoyA=campo('pu-c0','Contraseña de ahora','data-c type="password" autocomplete="current-password" autofocus');
const CTA={'cta-entra':()=>entrar(),'cta-pin':()=>window.PinApp?.cambiar(),
 'cta-clave':()=>pideClave('Cambiar la contraseña','','Cambiar',async()=>{const c=$('#pu-c').value;if(c.length<10)throw'La nueva tiene que tener diez letras o más.';await renueva($('#pu-c0').value,c);cierra();aviso('Contraseña cambiada')})(hoyA+campo('pu-c','Contraseña nueva','data-c type="password" autocomplete="new-password"','Diez letras o más.')+ojo),
 'cta-cod':()=>pideClave('Código de recuperación nuevo','<p>El anterior dejará de valer.</p>','Dame uno nuevo',async()=>{const c=$('#pu-c0').value,r=nuevoCod();await renueva(c,c,r);codigo(r,cierra)})(hoyA),
 'cta-sal':()=>{const f=[...M.values()].filter(x=>!x.s).length+[...F.values()].filter(x=>!x.s).length;pideClave('Cerrar sesión',f?'<p class="warn">Quedan '+f+' cosas sin copiar en la nube. Si sales ahora, se pierden. Espera con internet a que ponga «Copia cifrada al día».</p>':'<p>Se borra todo de este móvil. Tu armario sigue en la copia cifrada: vuelve a entrar con tu usuario y tu contraseña y lo recuperas.</p>',f?'Salir y perderlas':'Cerrar sesión',borraMovil,!!f)('')},
 'cta-bor':()=>pideClave('Borrar mi cuenta','<p class="warn"><b>No se puede deshacer.</b> Se borra tu armario entero: de este móvil y de la nube, con las fotos.</p>','Borrar todo',async()=>{const c=$('#pu-c0').value,{pase}=await llaveDe(c);await llama('borratodo',{usuario:ses.usuario,pase});await borraMovil()},true)(hoyA)};
const aviso=t=>{const e=$('#toast');if(!e)return;e.textContent=t;e.hidden=false;setTimeout(()=>e.hidden=true,3500)};
let inst=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();inst=e;const b=$('#cta-inst');if(b)b.hidden=false});addEventListener('appinstalled',()=>{$('#cta-inst').hidden=true});
document.addEventListener('click',e=>{const i=e.target.id;if(CTA[i])CTA[i]();else if(i==='cta-inst'&&inst){inst.prompt();inst=null;e.target.hidden=true}});

/* ---------- PIN (pin.js): la contraseña de la cuenta lo desbloquea si se olvida ---------- */
/* mientras se crea la cuenta el PIN espera: si no, taparía el código de recuperación */
let enAlta=false;
function pinListo(){window.PinApp?.config({haySesion:()=>!!ses&&!enAlta,correo:()=>ses?.usuario||'',
  verificar:async c=>{try{await llaveDe(c);return true}catch(e){if(typeof e==='string')return false;throw new Error(e?.code==='sin_red'?'Sin conexión. Para comprobar la contraseña hace falta internet.':'No se ha podido comprobar. Inténtalo otra vez.')}}})}
/* ---------- arranque ---------- */
(async()=>{try{await abreBD()}catch{pinta('<h2>Aquí no se puede guardar</h2><p>Este navegador no deja guardar datos, seguramente por estar en modo incógnito. Abre el enlace en Chrome normal.</p>');return}
  const s=await lee('kv','ses');pinListo();if(!s){hola();return}ses=s;delete ses.no;(await todo('docs')).forEach(([k,v])=>M.set(k,v));(await todo('fotos')).forEach(([k,f])=>{const b=aBlobF(f);if(b)F.set(k,{u:URL.createObjectURL(b),s:f.s,n:b.size})});
  listo();prog(600);miraGasto();todo('ia').then(L=>L.forEach(([k,v])=>{if(v.h<Date.now())saca('ia',k)})).catch(()=>{})})();
const CAPS={db,assets,downloads,sample,user:{id:async()=>'yo',isOwner:async()=>true,canEdit:async()=>true}};
window.claude={use:n=>dentro.then(()=>CAPS[n]||null),foto,tiempo,pintaCta,TI};
if('serviceWorker'in navigator&&location.protocol==='https:')navigator.serviceWorker.register('sw.js').catch(()=>{});
})();
