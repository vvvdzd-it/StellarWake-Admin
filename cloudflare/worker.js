const enc = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers}});
const b64u = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function sign(payload, secret){
  const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const body=b64u(enc.encode(JSON.stringify(payload)));
  const sig=b64u(await crypto.subtle.sign('HMAC',key,enc.encode(body)));
  return `${body}.${sig}`;
}
async function verify(token, secret){
  if(!token || !token.includes('.')) return false;
  const [body,sig]=token.split('.'); const expected=await sign(JSON.parse(atob(body.replace(/-/g,'+').replace(/_/g,'/'))),secret);
  const expectedSig=expected.split('.')[1];
  if(sig.length!==expectedSig.length) return false;
  let diff=0; for(let i=0;i<sig.length;i++) diff|=sig.charCodeAt(i)^expectedSig.charCodeAt(i);
  if(diff) return false;
  const payload=JSON.parse(atob(body.replace(/-/g,'+').replace(/_/g,'/')));
  return payload.exp>Date.now();
}
function cors(origin, env){
  const allowed=env.ALLOWED_ORIGIN||'https://stellarwake.ru';
  return {'access-control-allow-origin':origin===allowed?allowed:allowed,'access-control-allow-methods':'GET,POST,PUT,OPTIONS','access-control-allow-headers':'content-type,authorization','vary':'Origin'};
}
export default {
 async fetch(request,env){
  const origin=request.headers.get('Origin')||''; const headers=cors(origin,env);
  if(request.method==='OPTIONS') return new Response(null,{status:204,headers});
  const url=new URL(request.url); const path=url.pathname;
  try {
   if(path==='/api/login' && request.method==='POST'){
    const body=await request.json(); if(!env.ADMIN_PASSWORD || body.password!==env.ADMIN_PASSWORD) return json({error:'Неверный пароль'},401,headers);
    const token=await sign({exp:Date.now()+8*60*60*1000},env.TOKEN_SECRET||env.ADMIN_PASSWORD);
    return json({token,expiresIn:28800},200,headers);
   }
   if(path==='/api/content' && request.method==='GET'){
    const row=await env.DB.prepare('SELECT payload, updated_at FROM site_content WHERE id=1').first();
    return json({content:row?JSON.parse(row.payload):{},updatedAt:row?.updated_at||null},200,{...headers,'cache-control':'public, max-age=60'});
   }
   const auth=request.headers.get('Authorization')||'';
   if(!auth.startsWith('Bearer ') || !await verify(auth.slice(7),env.TOKEN_SECRET||env.ADMIN_PASSWORD||'')) return json({error:'Требуется вход в админку'},401,headers);
   if(path==='/api/content' && request.method==='PUT'){
    const body=await request.json(); const payload=JSON.stringify(body.content||{});
    if(payload.length>2_000_000) return json({error:'Слишком большой объём данных'},413,headers);
    await env.DB.prepare('INSERT INTO site_content(id,payload,updated_at) VALUES(1,?,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,updated_at=CURRENT_TIMESTAMP').bind(payload).run();
    return json({ok:true},200,headers);
   }
   if(path==='/api/upload' && request.method==='POST'){
    const form=await request.formData(); const file=form.get('file');
    if(!file || typeof file==='string') return json({error:'Файл не получен'},400,headers);
    if(file.size>20*1024*1024) return json({error:'Максимальный размер файла — 20 МБ'},413,headers);
    const safe=(file.name||'upload').replace(/[^a-zA-Z0-9._-]/g,'_').slice(-100); const key=`${crypto.randomUUID()}-${safe}`;
    await env.ASSETS.put(key,file.stream(),{httpMetadata:{contentType:file.type||'application/octet-stream'}});
    return json({key,url:`https://api.stellarwake.ru/assets/${key}`},201,headers);
   }
   if(path.startsWith('/assets/') && request.method==='GET'){
    const key=decodeURIComponent(path.slice(8)); const obj=await env.ASSETS.get(key); if(!obj) return new Response('Not found',{status:404});
    const h=new Headers(); obj.writeHttpMetadata(h); h.set('cache-control','public, max-age=31536000, immutable'); return new Response(obj.body,{headers:h});
   }
   return json({error:'Not found'},404,headers);
  } catch(e){ return json({error:'Внутренняя ошибка API'},500,headers); }
 }
};
