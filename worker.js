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
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const assets=/*ASSETS*/{};
async function deliver(env,email,subject,text){
 if(!env.RESEND_API_KEY)return false;
 try{
  const res=await fetch('https://api.resend.com/emails',{
   method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},
   body:JSON.stringify({from:env.RESEND_FROM||'Cronograma <onboarding@resend.dev>',to:[email],subject,text})
  });
  return res.ok && !!(await res.json()).id;
 }catch{return false}
}
const reply=(data,status=200)=>Response.json(data,{status,headers});
const modules=['cronograma','oficios','fundo_rotativo','agenda','relatorios','boletim'];
const validPassword=p=>typeof p==='string'&&p.length>=12&&p.length<=128;
const emailOf=e=>typeof e==='string'?e.trim().toLowerCase():'';
// The tab knows only the cookie selector. The browser retains the credential.
function sessionReply(tab,secret,mustChange=false){
 const cookie='__Host-crono-'+tab+'='+secret+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+(secret?28800:0);
 return Response.json(secret?{tab,mustChange}:{ok:true},{headers:{...headers,'Set-Cookie':cookie}});
}
async function session(db,request){
 const tab=request.headers.get('X-Cronograma-Tab');
 if(!/^[a-f0-9]{32}$/.test(tab||''))return null;
 const prefix='__Host-crono-'+tab+'=';
 const t=request.headers.get('Cookie')?.split(';').map(c=>c.trim()).find(c=>c.startsWith(prefix))?.slice(prefix.length);
 if(!/^[a-f0-9]{64}$/.test(t||''))return null;
 return db.prepare("SELECT a.*, s.token_hash FROM account_sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=? AND s.expires_at>unixepoch() AND a.status='active'").bind(await digest(t)).first();
}
async function issue(db,id){const token=random();await db.prepare('INSERT INTO account_sessions(token_hash,account_id,expires_at) VALUES(?,?,unixepoch()+28800)').bind(await digest(token),id).run();return token}
async function audit(db,actor,target,action){await db.prepare('INSERT INTO account_audit(actor_id,target_id,action) VALUES(?,?,?)').bind(actor,target,action).run()}
const fields={
 cronograma:['statusIps'],agenda:['agendaProvidencias'],boletim:['boletinsSemana'],
 fundo_rotativo:['fundoCotas','fundoFollowups','fundoRotativo']
};
const trashModule={registro:'cronograma',status:'cronograma',oficio:'oficios',fundo:'fundo_rotativo',fundoCota:'fundo_rotativo',boletimSemana:'boletim'};
function project(data,permissions,previous={}){
 const settings={...previous.settings},out={...previous,settings};
 const source=data.settings||{};
 for(const key of ['name','lastBackup'])if(typeof source[key]==='string')settings[key]=source[key];
 for(const [module,keys] of Object.entries(fields)){
  if(permissions.includes(module))for(const key of keys){
   if(Object.hasOwn(source,key))settings[key]=source[key];else delete settings[key];
  }
 }
 for(const [key,module] of [['records','cronograma'],['oficios','oficios']]){
  if(permissions.includes(module))out[key]=data[key]||[];
 }
 const allowed=x=>permissions.includes(trashModule[x?.kind]);
 settings.trash=[...(previous.settings?.trash||[]).filter(x=>!allowed(x)),...(source.trash||[]).filter(allowed)];
 return out;
}
async function workspace(db,a,permissions,method,input){
 const row=await db.prepare("SELECT version,payload FROM account_state WHERE account_id=? AND module='workspace'").bind(a.id).first();
 const state=row?JSON.parse(row.payload):{},version=row?.version||0;
 if(method==='GET')return reply({version,records:[],oficios:[],...project(state,permissions)});
 if(method!=='PUT'||!Array.isArray(input.records)||!Array.isArray(input.oficios)||!input.settings||typeof input.settings!=='object'||!Array.isArray(input.settings.trash||[]))return reply({error:'Formato inválido'},400);
 if(input.version!==version)return reply({error:'Conflito de versão'},409);
 const payload=JSON.stringify(project(input,permissions,state));
 if(payload.length>990000)return reply({error:'Backup grande demais'},413);
 const result=version===0?
  await db.prepare("INSERT INTO account_state(account_id,module,version,payload) VALUES(?,'workspace',1,?) ON CONFLICT DO NOTHING").bind(a.id,payload).run():
  await db.prepare("UPDATE account_state SET version=version+1,payload=? WHERE account_id=? AND module='workspace' AND version=?").bind(payload,a.id,version).run();
 return result.meta.changes?reply({version:version+1}):reply({error:'Conflito de versão'},409);
}

export default {async fetch(request,env){
 const path=new URL(request.url).pathname, method=request.method, db=env.DB;
 const ownOrigin=new URL(request.url).origin;
 if(method==='GET'&&Object.hasOwn(assets,path)){
  const [type,value]=assets[path];
  return new Response(type==='image/png'?Uint8Array.from(atob(value),c=>c.charCodeAt(0)):value,
   {headers:{...headers,'Content-Type':type}});
 }
 if(path==='/index.html')return Response.redirect(ownOrigin+'/',302);
 if(path==='/'&&method==='GET')return new Response(/*LOGIN*/"",{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'}});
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
  const plainHash=await digest(input.invite), email=emailOf(input.email);
  const linkHash='link:'+plainHash;
  const a=await db.prepare("SELECT a.id,i.token_hash FROM accounts a JOIN account_invites i ON a.id=i.account_id WHERE a.email=? AND a.status='invited' AND (i.token_hash=? OR (a.role='user' AND i.token_hash=?)) AND i.expires_at>unixepoch()").bind(email,plainHash,linkHash).first();
  if(!a)return reply({error:'Convite inválido'},403);
  const salt=passwordSalt(),ph=await passwordHash(input.password,salt);
  const direct=a.token_hash===linkHash;
  const ops=[db.prepare(`UPDATE accounts SET status='active',password_hash=?,password_salt=?,password_iterations=?
   WHERE id=? AND email=? AND status='invited' AND EXISTS(
    SELECT 1 FROM account_invites WHERE token_hash=? AND account_id=? AND expires_at>unixepoch())`)
   .bind(ph,salt,iterations,a.id,email,a.token_hash,a.id)];
  // Authorize only a successful one-time activation. Email ownership remains unverified.
  if(direct)ops.push(db.prepare(`INSERT INTO account_audit(actor_id,target_id,action)
   SELECT id,id,'link_activated' FROM accounts WHERE id=? AND role='user' AND password_hash=?`).bind(a.id,ph));
  ops.push(db.prepare('DELETE FROM account_invites WHERE account_id=? AND token_hash=?').bind(a.id,a.token_hash));
  const result=await db.batch(ops);
  if(!result[0].meta.changes)return reply({error:'Convite inválido'},403);
  return reply({ok:true,direct});
 }
 if(path==='/api/login'&&method==='POST'){
  if(typeof input.password!=='string'||input.password.length>128)return reply({error:'Credenciais inválidas'},401);
  const a=await db.prepare("SELECT * FROM accounts WHERE email=? AND status='active'").bind(emailOf(input.email)).first();
  const computed=await passwordHash(input.password,a?.password_salt||'dummy-salt',a?.password_iterations||iterations);
  if(!a||!equal(computed,a.password_hash)||(a.must_change&&a.temporary_expires<=Date.now()/1000))return reply({error:'Credenciais inválidas'},401);
  if(a.email_verified_at!=null || (a.role==='user' && await db.prepare("SELECT 1 FROM account_audit WHERE target_id=? AND action='link_activated' LIMIT 1").bind(a.id).first())){
   const token=random(),hash=await digest(token);
   const [session]=await db.batch([
    db.prepare(`INSERT INTO account_sessions(token_hash,account_id,expires_at)
      SELECT ?,id,unixepoch()+28800 FROM accounts
      WHERE id=? AND email=? AND password_hash=? AND status='active'
      AND (email_verified_at IS NOT NULL OR (role='user' AND EXISTS(
       SELECT 1 FROM account_audit WHERE target_id=accounts.id AND action='link_activated')))
      AND (must_change=0 OR temporary_expires>unixepoch())`)
      .bind(hash,a.id,a.email,a.password_hash),
    db.prepare('UPDATE accounts SET last_login=unixepoch() WHERE id=(SELECT account_id FROM account_sessions WHERE token_hash=?)').bind(hash)
   ]);
   if(!session.meta.changes)return reply({error:'Credenciais inválidas'},401);
   return sessionReply(random().slice(0,32),token,!!a.must_change);
  }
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
  if(!await deliver(env,a.email,'Código de acesso ao Cronograma',
    'Seu código de acesso é '+code+'. Ele vence em 10 minutos. Não compartilhe este código. Se não tentou entrar, altere sua senha.')){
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
   db.prepare('UPDATE accounts SET email_verified_at=COALESCE(email_verified_at,unixepoch()),last_login=unixepoch() WHERE id=(SELECT account_id FROM account_sessions WHERE token_hash=?) RETURNING must_change').bind(await digest(token))
  ]);
  if(!result[0].meta.changes)return invalid();
  return sessionReply(random().slice(0,32),token,!!result[3].results[0].must_change);
 }
 const a=await session(db,request);if(!a)return reply({error:'Não autorizado'},401);
 if(path==='/api/logout'&&method==='POST'){await db.prepare('DELETE FROM account_sessions WHERE token_hash=?').bind(a.token_hash).run();return sessionReply(request.headers.get("X-Cronograma-Tab"),"")}
 if(path==='/api/password'&&method==='POST'){
  if(!validPassword(input.password)||typeof input.current!=='string'||input.current.length>128||!equal(await passwordHash(input.current,a.password_salt,a.password_iterations),a.password_hash))return reply({error:'Senha inválida'},400);
  if(input.current===input.password)return reply({error:'Escolha uma senha diferente da atual'},400);
  if(a.must_change&&a.temporary_expires<=Date.now()/1000)return reply({error:'Senha provisória expirada'},403);
  const salt=passwordSalt(),ph=await passwordHash(input.password,salt);
  const r=await db.batch([db.prepare('UPDATE accounts SET password_hash=?,password_salt=?,password_iterations=?,must_change=0,temporary_expires=NULL WHERE id=? AND password_hash=?').bind(ph,salt,iterations,a.id,a.password_hash),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(a.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(a.id)]);
  if(!r[0].meta.changes)return reply({error:'Senha alterada em outra sessão'},409);return sessionReply(request.headers.get('X-Cronograma-Tab'),await issue(db,a.id));
 }
 if(a.must_change)return reply({error:'Alteração obrigatória de senha'},403);
 const permissions=a.role==='master'?modules:(await db.prepare('SELECT module FROM account_permissions WHERE account_id=?').bind(a.id).all()).results.map(x=>x.module);
 if(path==='/api/import-preview'&&method==='PUT'){
  if(!Array.isArray(input.records)||!Array.isArray(input.oficios)||!Array.isArray(input.settings?.trash||[]))
   return reply({error:'Backup inválido'},400);
  return reply({records:[],oficios:[],...project(input,permissions)});
 }
 if(path==='/api/workspace')return await workspace(db,a,permissions,method,input);
 if(path==='/api/app'&&method==='GET'){
  const bytes=Uint8Array.from(atob(/*APP*/""),c=>c.charCodeAt(0));
  const stream=new Response(bytes).body.pipeThrough(new DecompressionStream('gzip'));
  return reply({html:await new Response(stream).text()});
 }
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
   const existing=await db.prepare('SELECT id,status,role FROM accounts WHERE email=?').bind(email).first();
   if(existing&&(existing.status!=='invited'||existing.role!=='user'))return reply({error:'Conta já cadastrada'},409);
   const manual=input.delivery==='link';
   if(!manual&&(!env.RESEND_FROM?.trim()||/@resend\.dev>?$/i.test(env.RESEND_FROM.trim()))){
    return reply({error:'Convite não enviado. O remetente de teste do Resend só envia ao titular. Configure RESEND_FROM com um domínio verificado e tente novamente. Nenhum cadastro foi alterado.'},503);
   }
   const id=existing?.id||crypto.randomUUID(),invite=random();
   const inviteHash=(manual?'link:':'')+await digest(invite);
   const response=()=>reply(manual?{id,link:ownOrigin+'/#convite='+invite}:{id});
   if(!manual&&!await deliver(env,email,'Convite para o Cronograma',
    'Abra o primeiro acesso no Cronograma:\n'+ownOrigin+'/#primeiro-acesso\n\nInforme este endereço de e-mail, cole o convite abaixo e crie sua senha. O convite vale por 24 horas.\n\n'+invite+'\n\nDepois entre com sua senha para receber o código de confirmação. Não compartilhe o convite ou o código.'))
    return reply({error:'Não foi possível enviar o convite. Confira o remetente no Resend.'},502);
   if(existing){
    await db.batch([db.prepare('DELETE FROM account_invites WHERE account_id=?').bind(id),
     db.prepare('INSERT INTO account_invites(token_hash,account_id,expires_at) VALUES(?,?,unixepoch()+86400)').bind(inviteHash,id)]);
    await audit(db,a.id,id,manual?'renew_link':'reinvite');return response();
   }
   await db.batch([db.prepare("INSERT INTO accounts(id,email,name,role,status) VALUES(?,?,?,'user','invited')").bind(id,email,name),...Array.from(new Set(input.permissions),m=>db.prepare('INSERT INTO account_permissions(account_id,module) VALUES(?,?)').bind(id,m)),db.prepare('INSERT INTO account_invites(token_hash,account_id,expires_at) VALUES(?,?,unixepoch()+86400)').bind(inviteHash,id)]);
   await audit(db,a.id,id,manual?'invite_link':'invite');return response();
  }
 }
 if(path==='/api/admin/manage'&&method==='POST'&&a.role==='master'){
 const target=await db.prepare("SELECT id,status FROM accounts WHERE id=? AND role='user'").bind(String(input.id||'')).first();
 if(!target)return reply({error:'Conta inválida'},404);
 const ops=[];
 if(input.action==='block'){ops.push(db.prepare('DELETE FROM account_invites WHERE account_id=?').bind(target.id),db.prepare("UPDATE accounts SET status='blocked' WHERE id=?").bind(target.id),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(target.id));}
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
  const target=await db.prepare("SELECT id,email FROM accounts WHERE id=? AND role='user' AND status='active'").bind(String(input.id||'')).first();if(!target)return reply({error:'Conta inválida'},404);
  const temporary=random().slice(0,24),salt=passwordSalt(),ph=await passwordHash(temporary,salt);
  if(!await deliver(env,target.email,'Senha provisória do Cronograma',
   'Sua senha provisória vence em 24 horas e deve ser alterada ao entrar: '+temporary))
   return reply({error:'Falha no envio. A senha anterior foi mantida.'},502);
  await db.batch([db.prepare('UPDATE accounts SET password_hash=?,password_salt=?,password_iterations=?,must_change=1,temporary_expires=unixepoch()+86400 WHERE id=?').bind(ph,salt,iterations,target.id),db.prepare('DELETE FROM account_sessions WHERE account_id=?').bind(target.id),db.prepare('DELETE FROM login_codes WHERE account_id=?').bind(target.id)]);
  await audit(db,a.id,target.id,'temporary_password');return reply({ok:true});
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
