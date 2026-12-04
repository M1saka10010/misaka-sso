import {afterAll,beforeAll,beforeEach,expect,test} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync,readdirSync} from 'node:fs';
import {encode} from 'jpeg-js';
import {avatar} from '../src/avatar';
import {account} from '../src/account';
import {hash} from '../src/crypto';
import type {Env,User} from '../src/index';

const issuer='http://localhost:8787',token='account-write-test-session';
let mf:Miniflare,db:D1Database,env:Env,actor:User;
const image=Buffer.from(encode({width:8,height:8,data:new Uint8Array(8*8*4).fill(180)},75).data).toString('base64');
const helpers={session:async()=>actor,cookie:(_r:Request,_e:Env,k:string)=>k==='session'?token:'csrf',setCookie:()=>{},form:async(r:Request)=>new URLSearchParams(await r.text()),limited:async()=>false};
const post=(path:string,fields:Record<string,string>)=>new Request(issuer+path,{method:'POST',headers:{Origin:issuer},body:new URLSearchParams({csrf:'csrf',...fields})});
const rows=async(table:string)=>(await db.prepare('SELECT * FROM '+table+' ORDER BY 1').all()).results;

beforeAll(async()=>{
 mf=new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-10-11'});
 db=await mf.getD1Database('DB') as unknown as D1Database;
 for(const name of readdirSync('migrations').filter(n=>n.endsWith('.sql')).sort()){
  const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
  for(const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g)||[]) await db.prepare(statement).run();
 }
},30000);
beforeEach(async()=>{
 env={DB:db,ISSUER:issuer} as Env;
 for(const table of ['reauth','sessions','avatars','users','write_guards']) await db.prepare('DELETE FROM '+table).run();
 for(const id of ['actor','target']) await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind(id,id+'@example.com',id,'!',id,id,'user').run();
 actor=(await db.prepare("SELECT * FROM users WHERE id='actor'").first()) as unknown as User;
 await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,'actor',unixepoch()+3600)").bind(await hash(token)).run();
 for(const id of ['actor','target']) await db.prepare('INSERT INTO avatars VALUES(?,?,1)').bind(id,'original').run();
});
afterAll(async()=>{await mf?.dispose();});

async function revoke(change:string){
 if(change==='logout') await db.prepare('DELETE FROM sessions').run();
 if(change==='disable') await db.prepare("UPDATE users SET disabled=1 WHERE id='actor'").run();
 if(change==='expiry') await db.prepare('UPDATE sessions SET expires_at=unixepoch()').run();
 if(change==='binding') await db.prepare("UPDATE sessions SET user_id='target'").run();
 if(change==='demotion') await db.prepare("UPDATE users SET role='user' WHERE id='actor'").run();
 if(change==='promoted target') await db.prepare("UPDATE users SET role='owner' WHERE id='target'").run();
 if(change==='address taken') await db.prepare("UPDATE users SET email='new@example.com' WHERE id='target'").run();
 if(change==='expired code') await db.prepare('UPDATE email_changes SET expires_at=unixepoch()').run();
 if(change==='no reauth') await db.prepare('DELETE FROM reauth').run();
 if(change==='expired reauth') await db.prepare('UPDATE reauth SET expires_at=unixepoch()').run();
}
function atBatch(number:number,change:string){
 let calls=0;
 env.DB=new Proxy(db,{get(target,key){
  if(key==='batch') return async(statements:D1PreparedStatement[])=>{if(++calls===number) await revoke(change);return target.batch(statements);};
  const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
 }});
 return ()=>calls;
}
async function admin(){
 actor.role='admin';
 await db.prepare("UPDATE users SET role='admin' WHERE id='actor'").run();
 await db.prepare('INSERT INTO reauth VALUES(?,unixepoch()+300)').bind(await hash(token)).run();
}
for(const action of ['save','remove']){
 test.each(['logout','disable','expiry','binding','none'])('own avatar '+action+': %s before final write',async change=>{
  const before=await rows('avatars'),calls=atBatch(1,change);
  const res=await avatar(post('/account/avatar',{action,base64:image}),env,helpers);
  expect(calls()).toBe(1);expect(res?.status).toBe(change==='none'?303:409);
  if(change==='none') expect(await rows('avatars')).not.toEqual(before);else expect(await rows('avatars')).toEqual(before);
  expect(await rows('write_guards')).toEqual([]);
 });
 test.each(['demotion','promoted target','no reauth','expired reauth','logout','disable','expiry','binding','none'])('admin avatar '+action+': %s after early check',async change=>{
  await admin();const before=await rows('avatars'),calls=atBatch(2,change);
  const res=await avatar(post('/account/avatar?id=target',{action,base64:image}),env,helpers);
  expect(calls()).toBe(2);expect(res?.status).toBe(change==='none'?303:403);
  if(change==='none') expect(await rows('avatars')).not.toEqual(before);else expect(await rows('avatars')).toEqual(before);
  expect(await rows('write_guards')).toEqual([]);
 });
 test.each(['demotion','no reauth','expired reauth'])('admin avatar '+action+': %s rejected before decoding',async change=>{
  await admin();await revoke(change);const before=await rows('avatars'),calls=atBatch(99,'none');
  const res=await avatar(post('/account/avatar?id=target',{action,base64:'not a jpeg'}),env,helpers);
  expect(res?.status).toBe(303);expect(calls()).toBe(1);expect(await rows('avatars')).toEqual(before);
  expect(res?.headers.get('Location')).toContain('/account/reauth');
  expect(await rows('write_guards')).toEqual([]);
 });
}
test.each(['logout','disable','binding','expired reauth','address taken','expired code'])('email confirmation: %s before final write',async change=>{
  const next='new@example.com',code='ExampleCode1',sessionHash=await hash(token);
  await db.prepare("UPDATE users SET password_hash='pbkdf2$test' WHERE id='actor'").run();
  actor.password_hash='pbkdf2$test';
  await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,'actor',unixepoch()+3600)").bind(sessionHash).run();
  await db.prepare('INSERT INTO reauth VALUES(?,unixepoch()+300)').bind(sessionHash).run();
  await db.prepare("INSERT INTO email_changes VALUES('actor',?,?,?,unixepoch()+600)").bind(sessionHash,next,await hash(code)).run();
  const calls=atBatch(1,change);
  const res=await account(post('/account/email/confirm',{code}),env,helpers);
  expect(calls()).toBe(1);expect([400,303]).toContain(res?.status);
  expect(await db.prepare("SELECT email,email_verified_at FROM users WHERE id='actor'").first()).toEqual({email:'actor@example.com',email_verified_at:null});
  expect(await rows('write_guards')).toEqual([]);
});

test.each(['logout','disable','expiry','binding','none'])('nickname: %s before final write',async change=>{
 const calls=atBatch(1,change);
 const res=await account(post('/account/profile',{nickname:'Changed'}),env,helpers);
 expect(calls()).toBe(1);expect(res?.status).toBe(change==='none'?303:409);
 expect(await db.prepare("SELECT name,nickname FROM users WHERE id='actor'").first()).toEqual(change==='none'?{name:'Changed',nickname:'Changed'}:{name:'actor',nickname:'actor'});
 expect(await rows('write_guards')).toEqual([]);
});
