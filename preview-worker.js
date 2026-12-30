'use strict';
const encoder=new TextEncoder();
async function importAccess(text){
 if(!/^[A-Za-z0-9_-]{43}$/.test(text))throw Error('link');
 const bytes=Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')+'='),c=>c.charCodeAt(0));
 return crypto.subtle.importKey('raw',bytes,'AES-GCM',false,['decrypt'])
}
async function readFile(name,key){
 const id=encoder.encode(name);
 const digest=await crypto.subtle.digest('SHA-256',id);
 const code=Array.from(new Uint8Array(digest,0,16),x=>x.toString(16).padStart(2,'0')).join('');
 const fresh=name==='index.html';
 const r=await fetch('./files/'+code+'.bin'+(fresh?'?v='+Date.now():''),{cache:fresh?'no-store':'default',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error'});
 if(!r.ok)throw Error('network');
 const bytes=await r.arrayBuffer();
 const data=await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(bytes,0,12),additionalData:id},key,new Uint8Array(bytes,12));
 if(/\.(html|js|json)$/.test(name)){
  return new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()
 }
 return data
}

const scope=self.registration.scope,clientsById=new Map();
const types={webp:'image/webp',jpg:'image/jpeg',png:'image/png',woff2:'font/woff2',ttf:'font/ttf',mp4:'video/mp4',gz:'application/octet-stream',bin:'application/octet-stream',js:'text/javascript; charset=utf-8',json:'application/json'};
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
async function access(id){
 const client=await self.clients.get(id);
 if(!client||!client.url.startsWith(scope))throw Error('scope');
 const secret=await new Promise((resolve,reject)=>{
  const channel=new MessageChannel();
  const timer=setTimeout(()=>{channel.port1.close();reject(Error('timeout'))},4000);
  channel.port1.onmessage=e=>{clearTimeout(timer);channel.port1.close();resolve(e.data)};
  client.postMessage('preview-access',[channel.port2])
 });
 return importAccess(secret)
}
function forTab(id){
 const now=Date.now();
 for(const [client,record] of clientsById)if(now-record.last>120000)clientsById.delete(client);
 if(!clientsById.has(id)){
  const key=access(id);
  clientsById.set(id,{key});
  key.catch(()=>clientsById.delete(id))
 }
 const tab=clientsById.get(id);
 tab.last=now;
 return tab
}
async function serve(event,name,mime){
 const tab=forTab(event.clientId),key=await tab.key;
 let bytes;
 if(mime==='video/mp4'){
  if(!tab.media)tab.media=readFile(name,key).catch(e=>{tab.media=null;throw e});
  bytes=await tab.media
 }else bytes=await readFile(name,key);
 const size=bytes.byteLength;
 const headers={'Content-Type':mime,'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Content-Length':String(size),'Accept-Ranges':'bytes','Cross-Origin-Resource-Policy':'same-origin'};
 const r=event.request.headers.get('Range');
 if(r){
  const range=/^bytes=(\d*)-(\d*)$/.exec(r);
  const a=range&&(range[1]?Number(range[1]):Math.max(0,size-Number(range[2])));
  const b=range&&range[1]&&range[2]?Math.min(size-1,Number(range[2])):size-1;
  if(!range||a>b)return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+size}});
  headers['Content-Range']='bytes '+a+'-'+b+'/'+size;
  headers['Content-Length']=String(b-a+1);
  return new Response(bytes.slice(a,b+1),{status:206,headers})
 }
 return new Response(bytes,{headers})
}
self.addEventListener('fetch',event=>{
 const req=event.request;
 if(!req.url.startsWith(scope+'assets/')||req.method!=='GET')return;
 const name=req.url.slice(scope.length).split('?')[0],type=types[name.split('.').pop()];
 if(!event.clientId||!type||req.mode==='navigate'){event.respondWith(new Response(null,{status:403}));return}
 event.respondWith(serve(event,name,type).catch(()=>new Response(null,{status:403})))
});
