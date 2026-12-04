import {afterEach,beforeEach,expect,test,vi} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync,readdirSync} from 'node:fs';
import worker,{type Env} from '../src/index';
import {sendMail} from '../src/mail';
import {decryptSecret,encryptSecret} from '../src/providers/config';
import {hash,random} from '../src/crypto';

const issuer='http://localhost:8787';
let mf:Miniflare,env:Env,db:D1Database,session:string,token:string;
const message={to:'user@example.test',subject:'测试邮件',text:'测试内容'};
const get=(path:string,cookies='')=>worker.fetch(new Request(issuer+path,{headers:{Cookie:cookies}}),env);
const post=(fields:Record<string,string>,cookies:string)=>worker.fetch(new Request(issuer+'/admin/mail',{method:'POST',headers:{Origin:issuer,Cookie:cookies},body:new URLSearchParams(fields)}),env);
const cookie=(response:Response,name:string)=>response.headers.getSetCookie().find(value=>value.startsWith(name+'='))!.split(';')[0];
async function form() {
  const response=await get('/admin/mail',session);
  expect(response.status).toBe(200);
  const html=await response.text(),cc=cookie(response,'sso_admin_csrf');
  return {html,csrf:cc.split('=')[1],cookies:session+'; '+cc};
}
async function mailConfig() {
  return env.DB.prepare('SELECT from_address,api_key_encrypted FROM mail_settings WHERE id=1').first<{from_address:string;api_key_encrypted:string}>();
}
function fetcher() {
  return vi.fn(async (_request:RequestInfo|URL,_init?:RequestInit)=>Response.json({id:'mail-id'}));
}

beforeEach(async()=>{
  mf=new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-11-01'});
  db=await mf.getD1Database('DB') as unknown as D1Database;
  for(const name of readdirSync('migrations').filter(name=>name.endsWith('.sql')).sort()) {
    const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
    for(const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g)||[]) await db.prepare(statement).run();
  }
  env={DB:db,ISSUER:issuer,CONFIG_ENCRYPTION_KEY:'ab'.repeat(32),RESEND_API_KEY:'environment-key',RESEND_FROM:'env@example.test'} as Env;
  await db.prepare("INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('owner','owner@example.test','Owner','!','owner','Owner','owner')").run();
  token=random();
  await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,'owner',unixepoch()+3600)").bind(await hash(token)).run();
  await db.prepare('INSERT INTO reauth VALUES(?,unixepoch()+300)').bind(await hash(token)).run();
  session='sso_session='+token;
},30000);
afterEach(async()=>{await mf?.dispose();});

test('environment settings remain a fallback and are not exposed as secrets',async()=>{
  const f=await form();
  expect(f.html).toContain('使用环境变量');
  expect(f.html).toContain('value="env@example.test"');
  expect(f.html).not.toContain('environment-key');
  expect(f.html).toContain('href="/admin/mail"');
  const request=fetcher();
  await sendMail(env,message,request);
  const [,init]=request.mock.lastCall!;
  expect(init?.redirect).toBe('manual');
  expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer environment-key');
  expect(JSON.parse(String(init?.body)).from).toBe('env@example.test');
});

test('admin saves encrypted Resend settings and blank keys preserve concurrent rotation',async()=>{
  let f=await form();
  await db.prepare('DELETE FROM reauth').run();
  const blocked=await post({csrf:f.csrf,from_address:'mail@example.test',api_key:'backend-secret'},f.cookies);
  expect(blocked.status).toBe(303);
  expect(blocked.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fmail');
  expect(await mailConfig()).toBeNull();
  await db.prepare('INSERT INTO reauth VALUES(?,unixepoch()+300)').bind(await hash(token)).run();

  expect((await post({csrf:f.csrf,from_address:'invalid',api_key:'not-echoed'},f.cookies)).status).toBe(400);
  expect((await post({csrf:f.csrf,from_address:'mail@example.test',api_key:''},f.cookies)).status).toBe(400);
  const saved=await post({csrf:f.csrf,from_address:'mail@example.test',api_key:'backend-secret'},f.cookies);
  expect(saved.status).toBe(303);
  expect(saved.headers.get('Location')).toBe('/admin/mail?saved=1');
  const initial=await mailConfig();
  expect(initial!.from_address).toBe('mail@example.test');
  expect(initial!.api_key_encrypted).not.toContain('backend-secret');
  expect(await decryptSecret(env,initial!.api_key_encrypted,'resend')).toBe('backend-secret');

  const rotated=await encryptSecret(env,'rotated-secret','resend');
  await db.prepare('UPDATE mail_settings SET api_key_encrypted=? WHERE id=1').bind(rotated).run();
  expect((await post({csrf:f.csrf,from_address:'new@example.test',api_key:''},f.cookies)).status).toBe(303);
  const updated=await mailConfig();
  expect(updated!.api_key_encrypted).toBe(rotated);
  expect(await decryptSecret(env,updated!.api_key_encrypted,'resend')).toBe('rotated-secret');

  f=await form();
  expect(f.html).toContain('value="new@example.test"');
  expect(f.html).toContain('后台配置（优先于环境变量）');
  expect(f.html).not.toContain('backend-secret');
  expect(f.html).not.toContain('rotated-secret');
  expect(f.html).not.toContain('environment-key');
  const request=fetcher();
  await sendMail(env,message,request);
  const [,init]=request.mock.lastCall!;
  expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer rotated-secret');
  expect(JSON.parse(String(init?.body)).from).toBe('new@example.test');
  const events=await db.prepare("SELECT action FROM security_events WHERE action='mail:resend'").all();
  expect(events.results).toHaveLength(2);
});

test('invalid encrypted settings fail closed instead of using the environment key',async()=>{
  await db.prepare("INSERT INTO mail_settings(id,from_address,api_key_encrypted) VALUES(1,'mail@example.test','broken')").run();
  const request=fetcher();
  await expect(sendMail(env,message,request)).rejects.toThrow('mail_failed');
  expect(request).not.toHaveBeenCalled();
  expect((await form()).html).toContain('配置不可用');
});

test('Resend rejection logs only safe status and error category',async()=>{
  const request=vi.fn(async()=>Response.json({name:'validation_error',message:'do not log user@example.test'},{status:422}));
  const log=vi.spyOn(console,'error').mockImplementation(()=>{});
  try {
    await expect(sendMail(env,message,request)).rejects.toThrow('mail_failed');
    const output=log.mock.calls.flat().join(' ');
    expect(output).toContain('422');
    expect(output).toContain('validation_error');
    expect(output).not.toContain('environment-key');
    expect(output).not.toContain(message.to);
    expect(output).not.toContain(message.subject);
    expect(output).not.toContain(message.text);
    expect(output).not.toContain('do not log');
    log.mockClear();
    request.mockRejectedValue(new TypeError('fetch failed'));
    await expect(sendMail(env,message,request)).rejects.toThrow('mail_failed');
    expect(log.mock.calls.flat().join(' ')).toContain('"stage":"request"');
    expect(log.mock.calls.flat().join(' ')).toContain('TypeError');
  } finally {log.mockRestore();}
});

test('saving requires the encryption root key',async()=>{
  delete env.CONFIG_ENCRYPTION_KEY;
  const f=await form();
  const response=await post({csrf:f.csrf,from_address:'mail@example.test',api_key:'backend-secret'},f.cookies);
  expect(response.status).toBe(503);
  expect(await mailConfig()).toBeNull();
});

test('mail settings recheck reauthentication in the final transaction',async()=>{
  const f=await form();
  const real=env.DB;
  let batches=0;
  env.DB=new Proxy(db,{get(target,key){
    if(key==='batch') return async(statements:D1PreparedStatement[])=>{
      if(++batches===2) await db.prepare('DELETE FROM reauth').run();
      return target.batch(statements);
    };
    const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
  }});
  try {
    const response=await post({csrf:f.csrf,from_address:'mail@example.test',api_key:'backend-secret'},f.cookies);
    expect(response.status).toBe(303);
    expect(response.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fmail');
    expect(batches).toBe(2);
    expect(await mailConfig()).toBeNull();
  } finally {env.DB=real;}
});
