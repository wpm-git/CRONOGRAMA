import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {pbkdf2Sync} from 'node:crypto';
import assert from 'node:assert/strict';
import worker from './worker.js';

const db=new DatabaseSync(':memory:');
db.exec(readFileSync('schema.sql','utf8'));
const DB={
 prepare(sql){return {bind(...args){
  const stmt=db.prepare(sql);
  return {first:()=>stmt.get(...args),run:()=>({meta:stmt.run(...args)}),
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
async function post(path,data,status){
 const res=await worker.fetch(new Request(origin+'/api/'+path,{method:'POST',headers:{origin},body:JSON.stringify(data)}),{DB,RESEND_API_KEY:'mock'});
 const body=await res.json();
 assert.equal(res.status,status,body.error);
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
assert.equal(first.token,undefined);
await post('login',credentials,429);
for(let i=0;i<5;i++)await post('verify',{...first,code:code==='000000'?'111111':'000000'},401);
await post('verify',{...first,code},401);
assert.equal(db.prepare('SELECT count(*) n FROM account_sessions').get().n,0);
db.exec('UPDATE login_codes SET expires_at=0');
const second=await login();
db.exec('UPDATE login_codes SET expires_at=0');
await post('verify',{...second,code},401);
const third=await login();
assert.ok((await post('verify',{...third,code},200)).token);
await post('verify',{...third,code},401);
assert.equal(db.prepare('SELECT count(*) n FROM account_sessions').get().n,1);

const invite='b'.repeat(64);
db.exec("INSERT INTO accounts(id,email,role,status) VALUES('2','admin@example.org','master','invited')");
db.prepare("INSERT INTO account_invites VALUES(?,'2',unixepoch()+86400)").run(
 Buffer.from(await crypto.subtle.digest('SHA-256',Buffer.from(invite))).toString('hex'));
credentials.email='admin@example.org';
await post('activate',{...credentials,invite},200);
await post('activate',{...credentials,invite},403);
assert.ok((await login()).challenge);
