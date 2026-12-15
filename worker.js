// Multiuser API prototype. Deploy only after schema, frontend and security tests.
const enc = new TextEncoder();
const hex = b => Array.from(new Uint8Array(b), x=>x.toString(16).padStart(2,'0')).join('');
const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const digest = async s => hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
// Workers limits each Web Crypto PBKDF2 call to 100,000 iterations.
// Versioned salts distinguish six sequential rounds from legacy PBKDF2.
const iterations = 600000;
const passwordSalt=()=> 'v2:'+random();
async function passwordHash(password,salt,n=iterations){
 let material=enc.encode(password);
 const rounds=salt.startsWith('v2:')||salt==='dummy-salt'?6:1;
 for(let i=0;i<rounds;i++){
 const key=await crypto.subtle.importKey('raw',material,'PBKDF2',false,['deriveBits']);
 material=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:n/rounds},key,256);
 }
 return hex(material);
}
function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const origin='https://wpm-git.github.io';
const headers={'Cache-Control':'no-store','Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':'Authorization, Content-Type','Access-Control-Allow-Methods':'GET, POST, PUT, OPTIONS','Vary':'Origin','X-Content-Type-Options':'nosniff'};
const reply=(data,status=200)=>Response.json(data,{status,headers});
const modules=['cronograma','oficios','fundo_rotativo','agenda','relatorios','boletim'];
const validPassword=p=>typeof p==='string'&&p.length>=12&&p.length<=128;
const emailOf=e=>typeof e==='string'?e.trim().toLowerCase():'';
async function session(db,request){
 const t=request.headers.get('Authorization')?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];if(!t)return null;
 return db.prepare("SELECT a.*, s.token_hash FROM account_sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=? AND s.expires_at>unixepoch() AND a.status='active'").bind(await digest(t)).first();
}
async function issue(db,id){const token=random();await db.prepare('INSERT INTO account_sessions(token_hash,account_id,expires_at) VALUES(?,?,unixepoch()+28800)').bind(await digest(token),id).run();return token}
async function audit(db,actor,target,action){await db.prepare('INSERT INTO account_audit(actor_id,target_id,action) VALUES(?,?,?)').bind(actor,target,action).run()}
export default {async fetch(request,env){
 const path=new URL(request.url).pathname, method=request.method, db=env.DB;
 const ownOrigin=new URL(request.url).origin;
 if(path==='/'&&method==='GET')return new Response("<!doctype html><html lang=\"pt-BR\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Cronograma — Contas (teste)</title><style>body{background:#101218;color:#eee;font:16px system-ui;max-width:850px;margin:40px auto;padding:20px}section{border:1px solid #444;padding:20px;border-radius:12px;margin:16px 0}input,button,select{font:inherit;padding:10px;margin:5px;border-radius:6px}button{background:#e0c276;color:#151515;cursor:pointer}label{display:block}pre{white-space:pre-wrap;overflow-wrap:anywhere} [hidden]{display:none!important}</style><h1>Cronograma — Contas</h1><p>Ambiente de teste. Não insira dados policiais reais.</p><p id=\"message\" role=\"status\"></p><section id=\"login\"><form id=\"loginForm\"><h2>Entrar</h2><label>E-mail <input name=\"email\" type=\"email\" required autocomplete=\"username\"></label><label>Senha <input name=\"password\" type=\"password\" required autocomplete=\"current-password\"></label><button>Entrar</button></form><form id=\"activateForm\"><h2>Primeiro acesso</h2><label>E-mail <input name=\"email\" type=\"email\" required></label><label>Convite <input name=\"invite\" required autocomplete=\"off\"></label><label>Nova senha <input name=\"password\" type=\"password\" required minlength=\"12\" maxlength=\"128\" placeholder=\"Mínimo de 12 caracteres\" autocomplete=\"new-password\"></label><button>Ativar conta</button><p role=\"status\" id=\"activationStatus\"></p></form></section><section id=\"verify\" hidden><form id=\"verifyForm\"><h2>Confirme seu e-mail</h2><label>Código de seis dígitos <input id=\"code\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required pattern=\"[0-9]{6}\" maxlength=\"6\"></label><button>Confirmar</button><button type=\"button\" onclick=\"location.reload()\">Voltar ao login</button></form></section><section id=\"account\" hidden><h2 id=\"identity\"></h2><button id=\"logout\">Sair</button><form id=\"passwordForm\"><h3>Alterar senha</h3><label>Senha atual <input name=\"current\" type=\"password\" required></label><label>Nova senha <input name=\"password\" type=\"password\" minlength=\"12\" required></label><button>Alterar</button></form></section><section id=\"admin\" hidden><h2>Administração</h2><form id=\"inviteForm\"><label>Nome <input name=\"name\" required></label><label>E-mail <input name=\"email\" type=\"email\" required></label><div id=\"permissions\"></div><button>Criar convite</button></form><pre id=\"secret\"></pre><button id=\"refresh\">Atualizar usuários</button><div id=\"users\"></div><button id=\"audit\">Histórico administrativo</button><pre id=\"events\"></pre></section><script>\n'use strict';\nconst API=''; // Same-origin test Worker; no external production endpoint.\nlet token='',me=null;\nconst $=id=>document.getElementById(id), modules=['cronograma','oficios','fundo_rotativo','agenda','relatorios','boletim'];\nfunction msg(t){$('message').textContent=t}\nasync function api(path,method='GET',data){const r=await fetch(API+'/api/'+path,{method,cache:'no-store',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},...(data?{body:JSON.stringify(data)}:{})});const j=await r.json();if(!r.ok)throw Error(j.error||'Falha');return j}\nfunction form(id,fn){$(id).onsubmit=async e=>{e.preventDefault();try{await fn(Object.fromEntries(new FormData(e.target)));e.target.reset()}catch(err){msg(err.message)}}}\nfunction checks(root,selected=[]){root.replaceChildren();for(const m of modules){const l=document.createElement('label'),i=document.createElement('input');i.type='checkbox';i.value=m;i.checked=selected.includes(m);l.append(i,m);root.append(l)}}\nfunction selected(root){return [...root.querySelectorAll('input:checked')].map(i=>i.value)}\nfunction button(root,label,fn){const b=document.createElement('button');b.textContent=label;b.onclick=async()=>{try{await fn()}catch(e){msg(e.message)}};root.append(b)}\nasync function show(){me=await api('me');$('identity').textContent=me.name+' — '+me.email;$('login').hidden=true;$('account').hidden=false;$('admin').hidden=me.role!=='master';if(me.role==='master')await users()}\nasync function users(){const {users}=await api('admin/users');$('users').replaceChildren();for(const u of users){const d=document.createElement('section'),p=document.createElement('p');p.textContent=u.name+' | '+u.email+' | '+u.status+' | '+(u.last_login?new Date(u.last_login*1000).toLocaleString():'Sem acesso');d.append(p);if(u.role!=='master'){for(const action of ['block','unblock','revoke'])button(d,({block:'Bloquear',unblock:'Desbloquear',revoke:'Revogar sessões'})[action],async()=>{await api('admin/manage','POST',{id:u.id,action});await users()});button(d,'Senha provisória',async()=>{$('secret').textContent=(await api('admin/reset','POST',{id:u.id})).temporary});const c=document.createElement('div');checks(c,u.permissions||[]);d.append(c);button(d,'Substituir permissões selecionadas',async()=>{if(!confirm('Substituir todas as permissões desta conta?'))return;await api('admin/manage','POST',{id:u.id,action:'permissions',permissions:selected(c)});msg('Permissões atualizadas')})}$('users').append(d)}}\nchecks($('permissions'));\nform('loginForm',async d=>{const r=await api('login','POST',d);challenge=r.challenge;$('login').hidden=true;$('verify').hidden=false;msg('Código enviado por e-mail. Válido por 10 minutos.');$('code').focus()});\nlet challenge='';\nform('verifyForm',async d=>{const r=await api('verify','POST',{challenge,code:d.code});challenge='';$('verify').hidden=true;msg('');token=r.token;if(r.mustChange){$('login').hidden=true;$('account').hidden=false;$('identity').textContent='Alteração obrigatória de senha';msg('Defina uma nova senha')}else await show()});\n$('activateForm').onsubmit=async e=>{\n e.preventDefault();\n const f=e.currentTarget,b=f.querySelector('button'),status=$('activationStatus');\n const d=Object.fromEntries(new FormData(f));\n d.invite=d.invite.trim();\n if(!/^[a-f0-9]{64}$/i.test(d.invite)){status.textContent='Cole o convite completo de 64 caracteres.';return}\n b.disabled=true;status.textContent='Ativando conta…';\n try{\n  await api('activate','POST',d);\n  f.reset();f.hidden=true;\n  $('loginForm').elements.email.value=d.email;\n  msg('Conta ativada. Entre com sua senha para receber o código por e-mail.');\n  $('loginForm').elements.password.focus();\n }catch(err){status.textContent=err.message}\n finally{b.disabled=false}\n};\nform('passwordForm',async d=>{token=(await api('password','POST',d)).token;await show();msg('Senha alterada')});\nform('inviteForm',async d=>{d.permissions=selected($('permissions'));const r=await api('admin/users','POST',d);$('secret').textContent='Convite válido por 24 horas: '+r.invite;await users()});\n$('logout').onclick=async()=>{try{await api('logout','POST',{})}catch{}finally{token='';location.reload()}};\n$('refresh').onclick=()=>users().catch(e=>msg(e.message));\n$('audit').onclick=async()=>{try{$('events').textContent=JSON.stringify((await api('admin/audit')).events,null,2)}catch(e){msg(e.message)}};\n</script></html>",{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'}});
 if(!path.startsWith('/api/'))return new Response('Not found',{status:404});
 const requestOrigin=request.headers.get('Origin');
 if(requestOrigin!==ownOrigin && !(method==='GET'&&!requestOrigin))return reply({error:'Origem não autorizada'},403);
 if(method==='OPTIONS')return new Response(null,{status:204,headers});
 try{
 let input={};if(method==='POST'||method==='PUT'){const raw=await request.text();if(raw.length>1000000)return reply({error:'Dados muito grandes'},413);try{input=JSON.parse(raw)}catch{return reply({error:'JSON inválido'},400)}if(!input||typeof input!=='object'||Array.isArray(input))return reply({error:'Dados inválidos'},400)}
 if(method==='POST'&&['/api/login','/api/activate','/api/verify'].includes(path)){
 const ip=request.headers.get('CF-Connecting-IP')||'unknown';
 const bucket=await digest(path+':'+ip);
 const limit=await db.prepare("INSERT INTO auth_limits(bucket,window_start,attempts) VALUES(?,unixepoch(),1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN window_start<=unixepoch()-900 THEN 1 ELSE attempts+1 END,window_start=CASE WHEN window_start<=unixepoch()-900 THEN unixepoch() ELSE window_start END RETURNING attempts").bind(bucket).first();
 if(limit.attempts>10)return reply({error:'Muitas tentativas. Aguarde 15 minutos.'},429);
 }
 if(path==='/api/activate'&&method==='POST'){
  if(!validPassword(input.password)||typeof input.invite!=='string'||input.invite.length!==64)return reply({error:'Dados inválidos'},400);
  const hash=await digest(input.invite), email=emailOf(input.email);
  const a=await db.prepare("SELECT a.id FROM accounts a JOIN account_invites i ON a.id=i.account_id WHERE a.email=? AND a.status='invited' AND i.token_hash=? AND i.expires_at>unixepoch()").bind(email,hash).first();
  if(!a)return reply({error:'Convite inválido'},403);
  const salt=passwordSalt(),ph=await passwordHash(input.password,salt);
  const result=await db.batch([db.prepare("UPDATE accounts SET status='active',password_hash=?,password_salt=?,password_iterations=? WHERE id=? AND status='invited' AND EXISTS(SELECT 1 FROM account_invites WHERE token_hash=? AND account_id=? AND expires_at>unixepoch())").bind(ph,salt,iterations,a.id,hash,a.id),db.prepare('DELETE FROM account_invites WHERE account_id=?').bind(a.id)]);
  if(!result[0].meta.changes)return reply({error:'Convite inválido'},403);return reply({ok:true});
 }
 if(path==='/api/login'&&method==='POST'){
  if(typeof input.password!=='string'||input.password.length>128)return reply({error:'Credenciais inválidas'},401);
  const a=await db.prepare("SELECT * FROM accounts WHERE email=? AND status='active'").bind(emailOf(input.email)).first();
  const computed=await passwordHash(input.password,a?.password_salt||'dummy-salt',a?.password_iterations||iterations);
  if(!a||!equal(computed,a.password_hash)||(a.must_change&&a.temporary_expires<=Date.now()/1000))return reply({error:'Credenciais inválidas'},401);
  if(!env.RESEND_API_KEY)return reply({error:'Envio de e-mail indisponível'},503);
  const challenge=random();
  let n;
  do { n=crypto.getRandomValues(new Uint32Array(1))[0] } while(n>=4294000000);
  const code=String(n%1000000).padStart(6,'0');
  const id=await digest(challenge);
  const sent=await db.prepare(`INSERT INTO login_codes(account_id,challenge_hash,code_hash,expires_at,attempts)
    SELECT id,?,?,unixepoch()+600,0 FROM accounts WHERE id=? AND password_hash=? AND status='active'
    ON CONFLICT(account_id) DO UPDATE SET challenge_hash=excluded.challenge_hash,
    code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0
    WHERE login_codes.expires_at<=unixepoch()+540`)
    .bind(id,await digest(challenge+code),a.id,a.password_hash).run();
  if(!sent.meta.changes)return reply({error:'Aguarde um minuto para solicitar outro código.'},429);
  try{
   const res=await fetch('https://api.resend.com/emails',{
    method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},
    body:JSON.stringify({from:env.RESEND_FROM||'Cronograma <onboarding@resend.dev>',to:[a.email],
     subject:'Código de acesso ao Cronograma',
     text:'Seu código de acesso é '+code+'. Ele vence em 10 minutos. Não compartilhe este código. Se não tentou entrar, altere sua senha.'})
   });
   if(!res.ok||!(await res.json()).id)throw Error();
  }catch{
   await db.prepare('DELETE FROM login_codes WHERE challenge_hash=?').bind(id).run();
   return reply({error:'Não foi possível enviar o código. Tente novamente.'},502);
  }
  return reply({challenge});
 }
 if(path==='/api/verify'&&method==='POST'){
  const {challenge,code}=input;
  const invalid=()=>reply({error:'Código inválido ou expirado. Após cinco tentativas, entre novamente.'},401);
  if(typeof challenge!=='string'||!/^[a-f0-9]{64}$/.test(challenge)||typeof code!=='string'||!/^\d{6}$/.test(code))return invalid();
  const id=await digest(challenge), hash=await digest(challenge+code), token=random();
  // D1 executes the batch atomically. Only a successful insert consumes the code.
  const result=await db.batch([
   db.prepare(`INSERT INTO account_sessions(token_hash,account_id,expires_at)
    SELECT ?,a.id,unixepoch()+28800 FROM accounts a JOIN login_codes c ON c.account_id=a.id
    WHERE c.challenge_hash=? AND c.code_hash=? AND c.expires_at>unixepoch() AND c.attempts<5
    AND a.status='active' AND (a.must_change=0 OR a.temporary_expires>unixepoch())`)
    .bind(await digest(token),id,hash),
   db.prepare('UPDATE login_codes SET attempts=attempts+1 WHERE challenge_hash=? AND code_hash<>? AND attempts<5').bind(id,hash),
   db.prepare('DELETE FROM login_codes WHERE challenge_hash=? AND code_hash=?').bind(id,hash),
   db.prepare('UPDATE accounts SET last_login=unixepoch() WHERE id=(SELECT account_id FROM account_sessions WHERE token_hash=?) RETURNING must_change').bind(await digest(token))
  ]);
  if(!result[0].meta.changes)return invalid();
  return reply({token,mustChange:!!result[3].results[0].must_change});
 }
 const a=await session(db,request);if(!a)return reply({error:'Não autorizado'},401);
 if(path==='/api/logout'&&method==='POST'){await db.prepare('DELETE FROM account_sessions WHERE token_hash=?').bind(a.token_hash).run();return reply({ok:true})}
 if(path==='/api/password'&&method==='POST'){
  if(!validPassword(input.password)||typeof input.current!=='string'||input.current.length>128||!equal(await passwordHash(input.current,a.password_salt,a.password_iterations),a.password_hash))return reply({error:'Senha inválida'},400);
  if(a.must_change&&a.temporary_expires<=Date.now()/1000)return reply({error:'Senha provisória expirada'},403);
  const salt=passwordSalt(),ph=await passwordHash(input.password,salt);
  const r=await db.batch([db.prepare('UPDATE accounts SET password_hash=?,password_salt=?,password_iterations=?,must_change=0,temporary_expires=NULL WHERE id=? AND password_hash=?').bind(ph,salt,iterations,a.id,a.password_hash),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(a.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(a.id)]);
  if(!r[0].meta.changes)return reply({error:'Senha alterada em outra sessão'},409);return reply({token:await issue(db,a.id)});
 }
 if(a.must_change)return reply({error:'Alteração obrigatória de senha'},403);
 const permissions=a.role==='master'?modules:(await db.prepare('SELECT module FROM account_permissions WHERE account_id=?').bind(a.id).all()).results.map(x=>x.module);
 if(path==='/api/me'&&method==='GET')return reply({id:a.id,email:a.email,name:a.name,role:a.role,permissions});
 if(path==='/api/admin/users'&&a.role==='master'){
  if(method==='GET'){
 const users=(await db.prepare('SELECT id,email,name,role,status,last_login FROM accounts').all()).results;
 const grants=(await db.prepare('SELECT account_id,module FROM account_permissions').all()).results;
 return reply({users:users.map(u=>({...u,permissions:u.role==='master'?modules:grants.filter(g=>g.account_id===u.id).map(g=>g.module)}))});
 }
  if(method==='POST'){
   const email=emailOf(input.email), name=typeof input.name==='string'?input.name.slice(0,120):'';
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254||!Array.isArray(input.permissions)||!input.permissions.every(x=>modules.includes(x)))return reply({error:'Dados inválidos'},400);
   const id=crypto.randomUUID(),invite=random();
   await db.batch([db.prepare("INSERT INTO accounts(id,email,name,role,status) VALUES(?,?,?,'user','invited')").bind(id,email,name),...Array.from(new Set(input.permissions),m=>db.prepare('INSERT INTO account_permissions(account_id,module) VALUES(?,?)').bind(id,m)),db.prepare('INSERT INTO account_invites(token_hash,account_id,expires_at) VALUES(?,?,unixepoch()+86400)').bind(await digest(invite),id)]);
   await audit(db,a.id,id,'invite');return reply({id,invite});
  }
 }
 if(path==='/api/admin/manage'&&method==='POST'&&a.role==='master'){
 const target=await db.prepare("SELECT id,status FROM accounts WHERE id=? AND role='user'").bind(String(input.id||'')).first();
 if(!target)return reply({error:'Conta inválida'},404);
 const ops=[];
 if(input.action==='block'){ops.push(db.prepare("UPDATE accounts SET status='blocked' WHERE id=?").bind(target.id),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(target.id));}
 else if(input.action==='unblock'){ops.push(db.prepare("UPDATE accounts SET status=CASE WHEN password_hash IS NULL THEN 'invited' ELSE 'active' END WHERE id=? AND status='blocked'").bind(target.id));}
 else if(input.action==='revoke'){ops.push(db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(target.id));}
 else if(input.action==='permissions'&&Array.isArray(input.permissions)&&input.permissions.every(x=>modules.includes(x))){
 ops.push(db.prepare('DELETE FROM account_permissions WHERE account_id=?').bind(target.id),...Array.from(new Set(input.permissions),m=>db.prepare('INSERT INTO account_permissions(account_id,module) VALUES(?,?)').bind(target.id,m)));
 }else return reply({error:'Ação inválida'},400);
 ops.push(db.prepare('INSERT INTO account_audit(actor_id,target_id,action) VALUES(?,?,?)').bind(a.id,target.id,input.action));
 await db.batch(ops);return reply({ok:true});
 }
 if(path==='/api/admin/audit'&&method==='GET'&&a.role==='master'){
 return reply({events:(await db.prepare('SELECT id,actor_id,target_id,action,created_at FROM account_audit ORDER BY id DESC LIMIT 200').all()).results});
 }
 if(path==='/api/admin/reset'&&method==='POST'&&a.role==='master'){
  const target=await db.prepare("SELECT id FROM accounts WHERE id=? AND role='user' AND status='active'").bind(String(input.id||'')).first();if(!target)return reply({error:'Conta inválida'},404);
  const temporary=random().slice(0,24),salt=passwordSalt(),ph=await passwordHash(temporary,salt);
  await db.batch([db.prepare('UPDATE accounts SET password_hash=?,password_salt=?,password_iterations=?,must_change=1,temporary_expires=unixepoch()+86400 WHERE id=?').bind(ph,salt,iterations,target.id),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(target.id)]);
  await audit(db,a.id,target.id,'temporary_password');return reply({temporary});
 }
 const match=path.match(/^\/api\/state\/([a-z_]+)$/);
 if(match&&(permissions.includes(match[1])||(match[1]==='workspace'&&a.role==='master'))){
  const module=match[1];
  if(method==='GET'){const row=await db.prepare('SELECT version,payload FROM account_state WHERE account_id=? AND module=?').bind(a.id,module).first();return reply(row?{version:row.version,data:JSON.parse(row.payload)}:{version:0,data:null})}
  if(method==='PUT'){
   if(!Number.isSafeInteger(input.version)||input.version<0||!Object.hasOwn(input,'data'))return reply({error:'Dados inválidos'},400);
   const payload=JSON.stringify(input.data);
   const r=input.version===0?await db.prepare('INSERT INTO account_state(account_id,module,version,payload) VALUES(?,?,1,?) ON CONFLICT DO NOTHING').bind(a.id,module,payload).run():await db.prepare('UPDATE account_state SET version=version+1,payload=? WHERE account_id=? AND module=? AND version=?').bind(payload,a.id,module,input.version).run();
   return r.meta.changes?reply({version:input.version+1}):reply({error:'Conflito de versão'},409);
  }
 }
 return reply({error:'Acesso não permitido'},403);
 }catch{return reply({error:'Não foi possível concluir a operação'},500)}
}};
