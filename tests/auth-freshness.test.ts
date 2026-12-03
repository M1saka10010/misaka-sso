import {afterAll, afterEach, beforeAll, beforeEach, expect, test, vi} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync, readdirSync} from 'node:fs';
import {decodeJwt, exportJWK, generateKeyPair} from 'jose';
import worker, {type Env} from '../src/index';
import {hash, now, passwordHash, random} from '../src/crypto';
import {providers} from '../src/providers';

const issuer='http://localhost:8787', redirect='http://localhost:3000/callback', password='freshness-test-password';
let mf:Miniflare, db:D1Database, env:Env, storedPassword:string, session:string, verifier:string;
const call=(path:string,init?:RequestInit)=>worker.fetch(new Request(issuer+path,init),env);
const post=(path:string,values:Record<string,string>,cookies='')=>call(path,{method:'POST',headers:{Origin:issuer,Cookie:cookies,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(values)});
const cookie=(r:Response,name:string)=>r.headers.getSetCookie().find(c=>c.startsWith(name+'='))!.split(';')[0];
const query=async(extra:Record<string,string>={})=>new URLSearchParams({client_id:'app',redirect_uri:redirect,response_type:'code',scope:'openid',state:'saved-state',nonce:'saved-nonce',code_challenge:await hash(verifier),code_challenge_method:'S256',...extra});
const authorize=(p:URLSearchParams)=>call('/authorize?'+p,{headers:{Cookie:session}});
async function exchange(r:Response) {
  expect(r.status).toBe(302);
  const target=new URL(r.headers.get('Location')!);
  expect(target.origin+target.pathname).toBe(redirect);
  expect(target.searchParams.get('state')).toBe('saved-state');
  const result=await post('/token',{grant_type:'authorization_code',client_id:'app',redirect_uri:redirect,code:target.searchParams.get('code')!,code_verifier:verifier});
  expect(result.status).toBe(200);
  const payload=decodeJwt((await result.json() as {id_token:string}).id_token);
  expect(payload.nonce).toBe('saved-nonce');
  return payload;
}
beforeAll(async()=>{
  mf=new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-10-11'});
  db=await mf.getD1Database('DB') as unknown as D1Database;
  for(const name of readdirSync('migrations').filter(n=>n.endsWith('.sql')).sort()) {
    const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
    for(const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g)||[])await db.prepare(statement).run();
  }
  const {privateKey}=await generateKeyPair('RS256',{extractable:true});
  env={DB:db,ISSUER:issuer,KEY_ID:'test',SIGNING_JWK:JSON.stringify(await exportJWK(privateKey)),GITHUB_CLIENT_ID:'test-client',GITHUB_CLIENT_SECRET:'test-only'};
  storedPassword=await passwordHash(password,random());
},30000);
beforeEach(async()=>{
  env.DB=db;
  for(const table of ['oauth_states','codes','reauth','sessions','identities','users','clients','rate_limits'])await db.prepare('DELETE FROM '+table).run();
  await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname) VALUES(?,?,?,?,?,?)').bind('user','test@example.com','Test',storedPassword,'tester','Test').run();
  await db.prepare('INSERT INTO clients(id,name,redirect_uris) VALUES(?,?,?)').bind('app','App',JSON.stringify([redirect])).run();
  const token=random(); session='sso_session='+token; verifier=random();
  await db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at,auth_time) VALUES(?,?,?,?)').bind(await hash(token),'user',now()+3600,now()-30).run();
});
afterEach(()=>{env.DB=db;vi.restoreAllMocks();});
afterAll(async()=>{await mf?.dispose();});

test.each(['abort','ignore'])('failed code insert %s preserves old session and leaves no new session',async behavior=>{
  const before=(await db.prepare('SELECT * FROM sessions').all()).results;
  const p=await query({max_age:'0'}),cc=cookie(await call('/authorize?'+p),'sso_csrf');
  await db.prepare(behavior==='abort'
    ? "CREATE TRIGGER fail_code BEFORE INSERT ON codes BEGIN SELECT RAISE(ABORT,'test failure'); END"
    : 'CREATE TRIGGER fail_code BEFORE INSERT ON codes BEGIN SELECT RAISE(IGNORE); END').run();
  try {
    const r=await post('/login',{authorization:p.toString(),csrf:cc.split('=')[1],email:'test@example.com',password},session+'; '+cc);
    expect(r.status).toBe(behavior==='abort'?500:401);
    expect(r.headers.get('Set-Cookie')).toBeNull();
    expect((await db.prepare('SELECT * FROM sessions').all()).results).toEqual(before);
    expect((await db.prepare('SELECT * FROM codes').all()).results).toHaveLength(0);
  } finally {await db.prepare('DROP TRIGGER fail_code').run();}
});

test.each(['','-1','+1','1.0','1e2',' 1','1 ','NaN','Infinity','9007199254740992'])('rejects malformed max_age %j',async value=>{
  expect((await authorize(await query({max_age:value}))).status).toBe(400);
});
test('rejects duplicate max_age',async()=>{
  const p=await query({max_age:'30'});p.append('max_age','0');
  expect((await authorize(p)).status).toBe(400);
});
test.each([null,now()-300,now()+300])('prompt none rejects unknown, stale or future auth_time %s without UI',async timestamp=>{
  await db.prepare('UPDATE sessions SET auth_time=?').bind(timestamp).run();
  const r=await authorize(await query({max_age:'60',prompt:'none'}));
  expect(r.status).toBe(302);
  expect(new URL(r.headers.get('Location')!).searchParams.get('error')).toBe('login_required');
  expect(await r.text()).toBe('');
});
test.each(['60','9007199254740991'])('fresh session satisfies max_age %s and snapshots authentication time',async max_age=>{
  const original=await db.prepare('SELECT auth_time FROM sessions').first<number>('auth_time');
  const r=await authorize(await query({max_age,prompt:'none'}));
  await db.prepare('UPDATE sessions SET auth_time=unixepoch()').run();
  const payload=await exchange(r);
  expect(payload.auth_time).toBe(original);
  expect(payload.auth_time).toBeLessThan(payload.iat!);
});
test.each([{}, {max_age:'0'}, {prompt:'login'}, {max_age:'60'}] as Record<string,string>[])('password login directly issues exact request and records authentication time %j',async extra=>{
  const p=await query(extra);
  const cc=cookie(await call('/authorize?'+p),'sso_csrf');
  const start=now();
  const r=await post('/login',{authorization:p.toString(),csrf:cc.split('=')[1],email:'test@example.com',password},cc);
  const payload=await exchange(r);
  expect(payload.auth_time).toBeGreaterThanOrEqual(start);
  expect(payload.auth_time).toBeLessThanOrEqual(payload.iat!);
  session=cookie(r,'sso_session');
  if(extra.max_age==='0' || extra.prompt==='login') {
    const again=await authorize(p);
    expect(again.status).toBe(200);
    expect(await again.text()).not.toContain('action="/providers/github/start"');
  }
});
test('max_age zero with prompt none never accepts even a same-second session',async()=>{
  await db.prepare('UPDATE sessions SET auth_time=unixepoch()').run();
  const r=await authorize(await query({max_age:'0',prompt:'none'}));
  expect(new URL(r.headers.get('Location')!).searchParams.get('error')).toBe('login_required');
});
test.each([null,now()-600])('stripped freshness parameters do not fabricate or refresh auth_time %s',async timestamp=>{
  await db.prepare('UPDATE sessions SET auth_time=?').bind(timestamp).run();
  const p=await query({max_age:'0',prompt:'login'});
  p.delete('max_age');p.delete('prompt');
  const payload=await exchange(await authorize(p));
  expect(payload.auth_time).toBe(timestamp??undefined);
  expect(typeof payload.auth_time==='number' && payload.auth_time>=now()-1).toBe(false);
});
test.each([{max_age:'0'},{max_age:'60'},{prompt:'login'}] as Record<string,string>[])('GitHub start and legacy callback reject freshness request %j before exchange',async extra=>{
  const spy=vi.spyOn(providers.get('github')!,'exchange');
  const p=await query(extra), cc=cookie(await call('/'),'sso_csrf');
  const start=await post('/providers/github/start',{mode:'login',authorization:p.toString(),csrf:cc.split('=')[1]},cc);
  expect(await start.json()).toEqual({error:'fresh_authentication_required'});
  const state=random(),browser=random();
  await db.prepare('INSERT INTO oauth_states(token_hash,browser_hash,provider,authorization,expires_at,generation) VALUES(?,?,?,?,?,0)').bind(await hash(state),await hash(browser),'github',p.toString(),now()+60).run();
  const callback=await call('/providers/github/callback?state='+state+'&code=test',{headers:{Cookie:'sso_oauth='+browser}});
  expect(await callback.json()).toEqual({error:'fresh_authentication_required'});
  expect(spy).not.toHaveBeenCalled();
});
test.each(['UPDATE sessions SET auth_time=unixepoch()-300','DELETE FROM sessions','UPDATE users SET disabled=1','UPDATE clients SET disabled=1','UPDATE clients SET auth_version=auth_version+1'])('code insert rechecks live conditions: %s',async mutation=>{
  const prepare=db.prepare.bind(db);
  env.DB=new Proxy(db,{get(target,key){
    if(key==='prepare')return (sql:string)=>{
      const statement=prepare(sql);
      if(!sql.startsWith('INSERT INTO codes'))return statement;
      return {bind(...args:unknown[]){const bound=statement.bind(...args);return {async first(){await prepare(mutation).run();return bound.first();}};}};
    };
    const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
  }});
  const r=await authorize(await query({max_age:'60',prompt:'none'}));
  expect(new URL(r.headers.get('Location')!).searchParams.get('error')).toBe('login_required');
  expect((await db.prepare('SELECT * FROM codes').all()).results).toHaveLength(0);
});
