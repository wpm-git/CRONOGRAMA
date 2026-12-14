// Multiuser API prototype. Deploy only after schema, frontend and security tests.
const enc = new TextEncoder();
const hex = b => Array.from(new Uint8Array(b), x=>x.toString(16).padStart(2,'0')).join('');
const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const digest = async s => hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const iterations = 600000;
async function passwordHash(password,salt,n=iterations){
 const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);
 return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:n},key,256));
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
 if(!path.startsWith('/api/'))return new Response('Not found',{status:404});
 if(request.headers.get('Origin')!==origin)return reply({error:'Origem não autorizada'},403);
 if(method==='OPTIONS')return new Response(null,{status:204,headers});
 try{
 let input={};if(method==='POST'||method==='PUT'){const raw=await request.text();if(raw.length>1000000)return reply({error:'Dados muito grandes'},413);try{input=JSON.parse(raw)}catch{return reply({error:'JSON inválido'},400)}if(!input||typeof input!=='object'||Array.isArray(input))return reply({error:'Dados inválidos'},400)}
 if(method==='POST'&&['/api/login','/api/activate'].includes(path)){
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
  const salt=random(),ph=await passwordHash(input.password,salt);
  const result=await db.batch([db.prepare("UPDATE accounts SET status='active',password_hash=?,password_salt=?,password_iterations=? WHERE id=? AND status='invited' AND EXISTS(SELECT 1 FROM account_invites WHERE token_hash=? AND account_id=? AND expires_at>unixepoch())").bind(ph,salt,iterations,a.id,hash,a.id),db.prepare('DELETE FROM account_invites WHERE account_id=?').bind(a.id)]);
  if(!result[0].meta.changes)return reply({error:'Convite inválido'},403);return reply({ok:true});
 }
 if(path==='/api/login'&&method==='POST'){
  if(typeof input.password!=='string'||input.password.length>128)return reply({error:'Credenciais inválidas'},401);
  const a=await db.prepare("SELECT * FROM accounts WHERE email=? AND status='active'").bind(emailOf(input.email)).first();
  const computed=await passwordHash(input.password,a?.password_salt||'dummy-salt',a?.password_iterations||iterations);
  if(!a||!equal(computed,a.password_hash)||(a.must_change&&a.temporary_expires<=Date.now()/1000))return reply({error:'Credenciais inválidas'},401);
  await db.prepare('UPDATE accounts SET last_login=unixepoch() WHERE id=?').bind(a.id).run();
  return reply({token:await issue(db,a.id),mustChange:!!a.must_change});
 }
 const a=await session(db,request);if(!a)return reply({error:'Não autorizado'},401);
 if(path==='/api/logout'&&method==='POST'){await db.prepare('DELETE FROM account_sessions WHERE token_hash=?').bind(a.token_hash).run();return reply({ok:true})}
 if(path==='/api/password'&&method==='POST'){
  if(!validPassword(input.password)||typeof input.current!=='string'||input.current.length>128||!equal(await passwordHash(input.current,a.password_salt,a.password_iterations),a.password_hash))return reply({error:'Senha inválida'},400);
  if(a.must_change&&a.temporary_expires<=Date.now()/1000)return reply({error:'Senha provisória expirada'},403);
  const salt=random(),ph=await passwordHash(input.password,salt);
  const r=await db.batch([db.prepare('UPDATE accounts SET password_hash=?,password_salt=?,password_iterations=?,must_change=0,temporary_expires=NULL WHERE id=? AND password_hash=?').bind(ph,salt,iterations,a.id,a.password_hash),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(a.id)]);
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
 if(input.action==='block'){ops.push(db.prepare("UPDATE accounts SET status='blocked' WHERE id=?").bind(target.id),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id));}
 else if(input.action==='unblock'){ops.push(db.prepare("UPDATE accounts SET status=CASE WHEN password_hash IS NULL THEN 'invited' ELSE 'active' END WHERE id=? AND status='blocked'").bind(target.id));}
 else if(input.action==='revoke'){ops.push(db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id));}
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
  const temporary=random().slice(0,24),salt=random(),ph=await passwordHash(temporary,salt);
  await db.batch([db.prepare('UPDATE accounts SET password_hash=?,password_salt=?,password_iterations=?,must_change=1,temporary_expires=unixepoch()+86400 WHERE id=?').bind(ph,salt,iterations,target.id),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id)]);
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
