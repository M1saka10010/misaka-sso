import {afterAll,beforeAll,beforeEach,expect,test,vi} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync,readdirSync} from 'node:fs';
import worker,{type Env} from '../src/index';
import * as cryptoHelpers from '../src/crypto';
import {ipRateLimit,userRateLimit} from '../src/rate-limit';

const issuer='https://sso.example.test',token='rate-test-session';
const paths=['/login','/register','/token','/account/avatar','/account/reauth','/account/password','/account/email','/account/email/confirm','/providers/github/start'];
const accountPaths=['/account/avatar','/account/reauth','/account/password'];
const binding=(success=true)=>({limit:vi.fn(async(_input:{key:string})=>({success}))});
const bindings=()=>({RATE_IP:binding(),RATE_TOKEN_IP:binding(),RATE_USER:binding(),RATE_AVATAR_USER:binding()});
let mf:Miniflare,db:D1Database,env:Env;
function post(path:string,fields:Record<string,string>={},headers:Record<string,string>={}) {
 return new Request(issuer+path,{method:'POST',headers:{Origin:issuer,'CF-Connecting-IP':'192.0.2.10',Cookie:'__Host-sso_session='+token+'; __Host-sso_csrf=csrf; __Host-sso_avatar_csrf=csrf; __Host-sso_reauth_csrf=csrf; __Host-sso_account_csrf=csrf',...headers},body:new URLSearchParams({csrf:'csrf',...fields})});
}
function securityHeaders(response:Response) {
 expect(response.headers.get('Cache-Control')).toBe('no-store');
 expect(response.headers.get('Pragma')).toBe('no-cache');
 expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
 expect(response.headers.get('X-Frame-Options')).toBe('DENY');
 expect(response.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
 expect(response.headers.get('Strict-Transport-Security')).toBe('max-age=31536000');
}
function noDatabase() {
 const access=vi.fn(()=>{throw new Error('database must not be accessed');});
 return {DB:new Proxy({},{get:access}) as D1Database,access};
}
beforeAll(async()=>{
 mf=new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-10-11'});
 db=await mf.getD1Database('DB') as unknown as D1Database;
 for(const name of readdirSync('migrations').filter(n=>n.endsWith('.sql')).sort()){
  const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
  for(const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g)||[]) await db.prepare(statement).run();
 }
},30000);
beforeEach(async()=>{
 vi.restoreAllMocks();
 env={DB:db,ISSUER:issuer,...bindings()} as Env;
 for(const table of ['reauth','sessions','avatars','users','rate_limits','write_guards','security_events']) await db.prepare('DELETE FROM '+table).run();
 for(const id of ['actor','target']) await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind(id,id+'@example.test',id,'pbkdf2$invalid',id,id,id==='actor'?'admin':'user').run();
 await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,'actor',unixepoch()+3600)").bind(await cryptoHelpers.hash(token)).run();
 await db.prepare("INSERT INTO avatars VALUES('actor','original',1)").run();
});
afterAll(async()=>{vi.restoreAllMocks();await mf?.dispose();});

test.each(paths)('IP denial on %s precedes all database access and body reads',async path=>{
 const {DB,access}=noDatabase(),limits=bindings();
 limits.RATE_IP=binding(false);limits.RATE_TOKEN_IP=binding(false);
 const request=post(path),body=vi.spyOn(request,'body','get');
 const response=await worker.fetch(request,{...env,...limits,DB});
 expect(response.status).toBe(429);expect(response.headers.get('Retry-After')).toBe('60');
 expect(access).not.toHaveBeenCalled();expect(body).not.toHaveBeenCalled();expect(request.bodyUsed).toBe(false);
 expect((path==='/token'?limits.RATE_TOKEN_IP:limits.RATE_IP).limit).toHaveBeenCalledTimes(1);
 securityHeaders(response);
});
test.each(paths.flatMap(path=>['missing','throws'].map(mode=>({path,mode}))))('HTTPS preflight fails closed: $path $mode',async({path,mode})=>{
 const {DB,access}=noDatabase();
 const unavailable=mode==='missing'?undefined:{limit:vi.fn(async()=>{throw new Error('unavailable');})};
 const request=post(path),body=vi.spyOn(request,'body','get');
 const response=await worker.fetch(request,{...env,DB,RATE_IP:unavailable,RATE_TOKEN_IP:unavailable});
 expect(response.status).toBe(503);expect(access).not.toHaveBeenCalled();expect(body).not.toHaveBeenCalled();securityHeaders(response);
});
test('IP keys separate routes and trusted IPs, ignore forwarded spoofing and hide identifiers',async()=>{
 const limits=bindings();limits.RATE_IP=binding(false);limits.RATE_TOKEN_IP=binding(false);
 const e={...env,...limits};
 for(const path of paths) await worker.fetch(post(path,{client_id:'private-client',password:'private-password'}),e);
 const keys=[...limits.RATE_IP.limit.mock.calls,...limits.RATE_TOKEN_IP.limit.mock.calls].map(([input])=>input.key);
 expect(new Set(keys).size).toBe(paths.length);
 await worker.fetch(post('/login',{}, {'X-Forwarded-For':'203.0.113.7'}),e);
 expect(limits.RATE_IP.limit.mock.lastCall![0].key).toBe(keys[0]);
 await worker.fetch(post('/login',{}, {'CF-Connecting-IP':'192.0.2.11'}),e);
 expect(limits.RATE_IP.limit.mock.lastCall![0].key).not.toBe(keys[0]);
 for(const key of keys){
  for(const secret of ['192.0.2.10','private-client','private-password',token]) expect(key).not.toContain(secret);
  expect(key).toMatch(/[A-Za-z0-9_-]{43,}/);
 }
});
test('token IP bucket is not a client-global bucket',async()=>{
 const limit=binding(false),e={...env,RATE_TOKEN_IP:limit};
 await worker.fetch(post('/token',{client_id:'shared-client'}),e);
 await worker.fetch(post('/token',{client_id:'other-client'}),e);
 await worker.fetch(post('/token',{client_id:'shared-client'},{'CF-Connecting-IP':'192.0.2.11'}),e);
 const keys=limit.limit.mock.calls.map(([input])=>input.key);
 expect(keys[0]).toBe(keys[1]);expect(keys[2]).not.toBe(keys[0]);
});
const fields={action:'save',base64:'not valid base64!',password:'current-password',current_password:'current-password',new_password:'Different1!Password',confirm_password:'Different1!Password'};
async function snapshot(){
 const result:Record<string,unknown>={};
 for(const table of ['users','sessions','avatars','reauth','codes','oauth_states','rate_limits','write_guards','security_events']) result[table]=(await db.prepare('SELECT * FROM '+table+' ORDER BY 1').all()).results;
 return result;
}
test.each(accountPaths)('user denial on %s precedes crypto, decoder and writes',async path=>{
 const before=await snapshot(),verify=vi.spyOn(cryptoHelpers,'verifyPassword'),derive=vi.spyOn(cryptoHelpers,'passwordHash');
 const deny=binding(false);
 const response=await worker.fetch(post(path,fields),{...env,RATE_USER:deny,RATE_AVATAR_USER:deny});
 expect(response.status).toBe(429);expect(response.headers.get('Retry-After')).toBe('60');
 expect(deny.limit).toHaveBeenCalledTimes(1);expect(verify).not.toHaveBeenCalled();expect(derive).not.toHaveBeenCalled();
 expect(await snapshot()).toEqual(before);securityHeaders(response);
});
test.each(accountPaths.flatMap(path=>['origin','csrf','session'].map(invalid=>({path,invalid}))))('user bucket follows authentication and CSRF: $path $invalid',async({path,invalid})=>{
 const deny=binding(false);
 const headers:Record<string,string>=invalid==='origin'?{Origin:'https://other.example.test'}:invalid==='session'?{Cookie:''}:{};
 const response=await worker.fetch(post(path,{...fields,...(invalid==='csrf'?{csrf:'wrong'}:{})},headers),{...env,RATE_USER:deny,RATE_AVATAR_USER:deny});
 expect([401,403]).toContain(response.status);expect(deny.limit).not.toHaveBeenCalled();
});
test('avatar user bucket follows actor, not target, IP or session token',async()=>{
 const deny=binding(false),e={...env,RATE_AVATAR_USER:deny};
 await worker.fetch(post('/account/avatar',fields),e);
 await worker.fetch(post('/account/avatar?id=target',fields,{'CF-Connecting-IP':'192.0.2.11'}),e);
 const second='another-session';
 await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,'actor',unixepoch()+3600)").bind(await cryptoHelpers.hash(second)).run();
 await worker.fetch(post('/account/avatar',fields,{Cookie:'__Host-sso_session='+second+'; __Host-sso_avatar_csrf=csrf'}),e);
 await db.prepare("UPDATE sessions SET user_id='target' WHERE token_hash=?").bind(await cryptoHelpers.hash(second)).run();
 await worker.fetch(post('/account/avatar',fields,{Cookie:'__Host-sso_session='+second+'; __Host-sso_avatar_csrf=csrf'}),e);
 const keys=deny.limit.mock.calls.map(([input])=>input.key);
 expect(keys).toHaveLength(4);expect(keys[1]).toBe(keys[0]);expect(keys[2]).toBe(keys[0]);expect(keys[3]).not.toBe(keys[0]);
 expect(keys[0]).not.toContain('actor');expect(keys[0]).not.toContain(token);
});
test('absent bindings retain explicit localhost fixture behavior',async()=>{
 const local='http://localhost:8787';
 const response=await worker.fetch(new Request(local+'/account/reauth',{method:'POST',headers:{Origin:local},body:new URLSearchParams()}),{DB:db,ISSUER:local} as Env);
 expect(response.status).toBe(401);
});
test.each(['/account/reauth','/account/password'])('existing D1 denial retains a 900-second retry on %s',async path=>{
 const key=path.endsWith('reauth')?'reauth:'+await cryptoHelpers.hash(token):'password-change:actor';
 await db.prepare('INSERT INTO rate_limits VALUES(?,10,unixepoch()+900)').bind(await cryptoHelpers.hash(key)).run();
 const response=await worker.fetch(post(path,fields),env);
 expect(response.status).toBe(429);expect(response.headers.get('Retry-After')).toBe('900');
});

test.each(accountPaths.flatMap(path=>['missing','throws'].map(mode=>({path,mode}))))('HTTPS user binding fails closed without mutations: $path $mode',async({path,mode})=>{
 const before=await snapshot();
 const unavailable=mode==='missing'?undefined:{limit:async()=>{throw new Error('unavailable');}};
 const response=await worker.fetch(post(path,fields),{...env,RATE_USER:unavailable,RATE_AVATAR_USER:unavailable});
 expect(response.status).toBe(503);expect(await snapshot()).toEqual(before);securityHeaders(response);
});

test('missing trusted IP never promotes X-Forwarded-For into an identity',async()=>{
 const deny=binding(false),e={...env,RATE_IP:deny};
 for(const forwarded of ['192.0.2.1','192.0.2.2']) {
  const request=post('/login',{}, {'X-Forwarded-For':forwarded});request.headers.delete('CF-Connecting-IP');
  expect((await worker.fetch(request,e)).status).toBe(429);
 }
 expect(deny.limit.mock.calls[0][0].key).toBe(deny.limit.mock.calls[1][0].key);
});

test.each([
 {name:'RATE_IP',path:'/login',max:120,user:false},
 {name:'RATE_TOKEN_IP',path:'/token',max:300,user:false},
 {name:'RATE_USER',path:'/account/reauth',max:20,user:true},
 {name:'RATE_AVATAR_USER',path:'/account/avatar',max:10,user:true}
])('deterministic fake $name honors denial and independent keys at $max',async({name,path,max,user})=>{
 // This counter checks application keying and response handling, not Cloudflare's distributed limiter.
 const counts=new Map<string,number>();
 const fake={limit:vi.fn(async({key}:{key:string})=>{
  const count=(counts.get(key)||0)+1;counts.set(key,count);return {success:count<=max};
 })};
 const e={...env,[name]:fake};
 const call=(route=path,identity='actor')=>user?userRateLimit(post(route),e,identity):ipRateLimit(post(route,{}, {'CF-Connecting-IP':identity==='actor'?'192.0.2.10':'192.0.2.11'}),e);
 for(let i=0;i<max;i++) expect(await call()).toBeNull();
 const denied=await call();expect(denied?.status).toBe(429);expect(denied?.headers.get('Retry-After')).toBe('60');
 expect(await call(path,'target')).toBeNull();
 if(name==='RATE_IP') expect(await call('/providers/github/start')).toBeNull();
 if(name==='RATE_USER') expect(await call('/account/password')).toBeNull();
 expect(counts.size).toBe(name==='RATE_IP'||name==='RATE_USER'?3:2);
});
