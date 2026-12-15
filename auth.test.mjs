import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {pbkdf2Sync} from 'node:crypto';
import assert from 'node:assert/strict';
import worker from './bundle.js';

const db=new DatabaseSync(':memory:');
db.exec(readFileSync('schema.sql','utf8'));
const DB={
 prepare(sql){return {all:()=>({results:db.prepare(sql).all()}),bind(...args){
  const stmt=db.prepare(sql);
  return {all:()=>({results:stmt.all(...args)}),first:()=>stmt.get(...args),run:()=>({meta:stmt.run(...args)}),
   batch:()=>stmt.columns().length?{results:stmt.all(...args)}:{meta:stmt.run(...args)}};
 }}},
 batch:list=>list.map(q=>q.batch())
};
const credentials={email:'test@example.org',password:'example-password'};
db.prepare("INSERT INTO accounts(id,email,role,status,password_hash,password_salt,password_iterations) VALUES('1',?,'user','active',?,'salt',1000)")
.run(credentials.email,pbkdf2Sync(credentials.password,'salt',1000,32,'sha256').toString('hex'));
let code,fail=false;
globalThis.fetch=async(url,opts)=>{
 assert.equal(url,'https://api.resend.com/emails');
 const mail=JSON.parse(opts.body);
 assert.deepEqual(mail.to,[credentials.email]);
 code=mail.text.match(/\d{6}/)[0];
 return Response.json({id:'mock'},{status:fail?403:200});
};
const origin='https://example.org';
const cookies=new Map();
function sessionHeaders(tab){
 return {origin,'X-Cronograma-Tab':tab,Cookie:cookies.get(tab)||''};
}
function remember(res,body){
 assert.equal(body.token,undefined);
 if(!body.tab)return;
 const cookie=res.headers.get('set-cookie');
 assert.match(cookie,/; Path=\/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800$/);
 assert.ok(cookie.startsWith('__Host-crono-'+body.tab+'='));
 cookies.set(body.tab,cookie.split(';')[0]);
}
async function post(path,data,status){
 const res=await worker.fetch(new Request(origin+'/api/'+path,{method:'POST',headers:{origin},body:JSON.stringify(data)}),{DB,RESEND_API_KEY:'mock'});
 const body=await res.json();
 assert.equal(res.status,status,body.error);
 remember(res,body);
 return body;
}
const html=await (await worker.fetch(new Request(origin),{DB})).text();
assert.equal(html,readFileSync('accounts-test.html','utf8').trim());
new Function(html.split('<script>')[1].split('</script>')[0]);
await post('login',{...credentials,password:'wrong'},401);
assert.equal(code,undefined);
fail=true;
await post('login',credentials,502);
fail=false;
const login=()=>post('login',credentials,200);
const first=await login();
assert.equal(first.tab,undefined);
await post('login',credentials,429);
for(let i=0;i<5;i++)await post('verify',{...first,code:code==='000000'?'111111':'000000'},401);
await post('verify',{...first,code},401);
assert.equal(db.prepare('SELECT count(*) n FROM account_sessions').get().n,0);
db.exec('UPDATE login_codes SET expires_at=0');
const second=await login();
db.exec('UPDATE login_codes SET expires_at=0');
await post('verify',{...second,code},401);
const third=await login();
const userToken=(await post('verify',{...third,code},200)).tab;assert.ok(userToken);
await post('verify',{...third,code},401);
assert.equal(db.prepare('SELECT count(*) n FROM account_sessions').get().n,1);

const invite='b'.repeat(64);
db.exec("INSERT INTO accounts(id,email,role,status) VALUES('2','admin@example.org','master','invited')");
db.prepare("INSERT INTO account_invites VALUES(?,'2',unixepoch()+86400)").run(
 Buffer.from(await crypto.subtle.digest('SHA-256',Buffer.from(invite))).toString('hex'));
credentials.email='admin@example.org';
await post('activate',{...credentials,invite},200);
await post('activate',{...credentials,invite},403);
const adminToken=(await post('verify',{...await login(),code},200)).tab;
async function state(token,body,status=200,path='workspace'){
 const res=await worker.fetch(new Request(origin+'/api/'+path,{
  method:body?'PUT':'GET',headers:sessionHeaders(token),body:JSON.stringify(body)
 }),{DB});
 assert.equal(res.status,status);
 return res.json();
}
const sample={version:0,settings:{agendaProvidencias:[{id:'secret'}]},records:[{id:'private'}],oficios:[{id:'doc'}]};
await state(adminToken,sample);
await state(adminToken,sample,409);
assert.deepEqual((await state(userToken)).records,[]);
db.exec("INSERT INTO account_permissions VALUES('1','cronograma')");
await state(userToken,{...sample,records:[{id:'user'}]});
db.exec("UPDATE account_permissions SET module='agenda' WHERE account_id='1'");
const limited=await state(userToken);
assert.deepEqual(limited.records,[]);
assert.equal(limited.settings.agendaProvidencias,undefined);
await state(userToken,{...limited,records:[{id:'denied'}]});
db.exec("UPDATE account_permissions SET module='cronograma' WHERE account_id='1'");
assert.equal((await state(userToken)).records[0].id,'user');
assert.equal((await state(adminToken)).records[0].id,'private');
await state('invalid',undefined,401,'app');
const app=(await state(adminToken,undefined,200,'app')).html;
new Function(app.split('<script>')[1].split('</script>')[0]);

// A verified account must work even if the mail provider is unavailable.
db.exec('DELETE FROM auth_limits');
fail=true;
code=undefined;
await post('login',{...credentials,password:'incorrect'},401);
const returning=await login();
assert.ok(returning.tab);
assert.equal(returning.challenge,undefined);
assert.equal(code,undefined);
assert.equal((await state(returning.tab)).records[0].id,'private');
credentials.email='test@example.org';
assert.ok((await login()).tab);
assert.equal(code,undefined);

for(const [path,type] of [['/manifest.webmanifest','application/manifest+json'],['/service-worker.js','text/javascript'],['/cronograma-192.png','image/png'],['/cronograma-512.png','image/png']]){
 const response=await worker.fetch(new Request(origin+path),{DB});
 assert.equal(response.headers.get('Content-Type'),type);
 if(path.includes('manifest'))assert.equal((await response.json()).start_url,'/');
}
async function withSession(token,path,data,status=200,from='Cronograma <app@example.org>'){
 const response=await worker.fetch(new Request(origin+'/api/'+path,{
  method:'POST',headers:sessionHeaders(token),body:JSON.stringify(data)
 }),{DB,RESEND_API_KEY:'mock',RESEND_FROM:from});
 assert.equal(response.status,status);
 const body=await response.json();
 remember(response,body);
 if(path==='logout')assert.match(response.headers.get('set-cookie'),/Max-Age=0$/);
 return body;
}
await state(userToken,undefined,403,'admin/users');
assert.equal((await state(adminToken,undefined,200,'admin/users')).users.length,2);
await withSession(userToken,'admin/reset',{id:'1'},403);
await withSession(adminToken,'admin/reset',{id:'1'},502);
assert.ok((await login()).tab);
const invited={email:'novo@example.org',name:'Novo',permissions:['agenda']};
let mail;
globalThis.fetch=async(url,opts)=>{
 mail=JSON.parse(opts.body);
 return Response.json({id:'mock'});
};
for(const from of ['', 'Cronograma <onboarding@resend.dev>']){
 const blocked=await withSession(adminToken,'admin/users',invited,503,from);
 assert.match(blocked.error,/domínio verificado/);
 assert.equal(mail,undefined);
 assert.equal(db.prepare('SELECT count(*) n FROM accounts WHERE email=?').get(invited.email).n,0);
}
const result=await withSession(adminToken,'admin/users',invited);
assert.ok(mail.text.includes(origin+'/#primeiro-acesso\n'));
assert.equal(mail.from,'Cronograma <app@example.org>');
assert.deepEqual(Object.keys(result),['id']);
assert.deepEqual(mail.to,[invited.email]);
const old=mail.text.match(/[a-f0-9]{64}/)[0];
await withSession(adminToken,'admin/users',invited);
const next=mail.text.match(/[a-f0-9]{64}/)[0];
await post('activate',{...invited,invite:old,password:credentials.password},403);
await post('activate',{...invited,invite:next,password:credentials.password},200);
assert.deepEqual(await withSession(adminToken,'admin/reset',{id:'1'}),{ok:true});
assert.deepEqual(mail.to,[credentials.email]);
await state(userToken,undefined,401);
await withSession(adminToken,'logout',{});
await state(adminToken,undefined,401,'app');
db.exec('UPDATE account_sessions SET expires_at=unixepoch()-1');
await state(returning.tab,undefined,401);

// A tab selector alone cannot authorize requests. The browser sends both
// cookies when two accounts are open in separate tabs.
db.exec('DELETE FROM auth_limits');
credentials.email='admin@example.org';
const master=(await login()).tab;
credentials.email='test@example.org';
const temporary=mail.text.split(' ').at(-1);
const forced=await post('login',{email:credentials.email,password:temporary},200);
assert.equal(forced.mustChange,true);
await state(forced.tab,undefined,403,'app');
await withSession(forced.tab,'password',{current:temporary,password:temporary},400);
const before=cookies.get(forced.tab);
await withSession(forced.tab,'password',{current:temporary,password:credentials.password});
assert.notEqual(cookies.get(forced.tab),before);
async function who(tab,cookie,status){
 const r=await worker.fetch(new Request(origin+'/api/me',{headers:{origin,Cookie:cookie,'X-Cronograma-Tab':tab}}),{DB});
 assert.equal(r.status,status);
 return (await r.json()).id;
}
const both=[cookies.get(master),cookies.get(forced.tab)].join('; ');
assert.equal(await who(master,both,200),'2');
assert.equal(await who(forced.tab,both,200),'1');
await who(master,'',401);
await who(forced.tab,before,401);
await who(master,cookies.get(forced.tab),401);
const preview=await state(forced.tab,sample,200,'import-preview');
assert.deepEqual(preview.oficios,[]);
assert.equal(preview.settings.agendaProvidencias,undefined);
assert.equal((await state(forced.tab)).records[0].id,'user');
await withSession(master,'admin/manage',{id:'1',action:'block'});
await state(forced.tab,undefined,401);
await withSession(master,'admin/manage',{id:'1',action:'unblock'});
await state(forced.tab,undefined,401);
assert.equal((await state((await login()).tab)).records[0].id,'user');

// Manual invitations must work without any mail provider.
db.exec('DELETE FROM auth_limits');
const manual={...invited,email:'manual@example.org',delivery:'link'};
const ordinary=(await login()).tab;
globalThis.fetch=async()=>{throw Error('Mail unavailable')};
await withSession(ordinary,'admin/users',manual,403,'');
const createLink=()=>withSession(master,'admin/users',manual,200,'');
const activateLink=(r,status,email=manual.email)=>post('activate',{
 email,invite:new URL(r.link).hash.slice('#convite='.length),password:credentials.password
},status);
const expired=await createLink();
db.prepare('UPDATE account_invites SET expires_at=unixepoch()-1 WHERE account_id=?').run(expired.id);
await activateLink(expired,403);
const replaced=await createLink();
const live=await createLink();
await activateLink(replaced,403);
await activateLink(live,403,'wrong@example.org');
assert.equal((await activateLink(live,200)).direct,true);
await activateLink(live,403);
assert.equal(db.prepare('SELECT email_verified_at FROM accounts WHERE id=?').get(live.id).email_verified_at,null);
const signed=await post('login',{...credentials,email:manual.email},200);
assert.deepEqual((await state(signed.tab,undefined,200,'me')).permissions,manual.permissions);
await withSession(master,'admin/users',manual,409,'');

// Without allow-forms Chromium blocks even JS-handled submit events.
const sandbox=html.match(/<iframe[^>]*sandbox="([^"]*)"/)[1].split(' ');
assert.ok(sandbox.includes('allow-forms'));
assert.ok(!sandbox.includes('allow-same-origin'));
assert.ok(app.includes("form-action 'none'"));
