import {afterAll,beforeAll,beforeEach,expect,test} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync,readdirSync} from 'node:fs';
import {encode} from 'jpeg-js';
import {avatar} from '../src/avatar';
import {admin} from '../src/admin';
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
 env={DB:db,ISSUER:issuer,CONFIG_ENCRYPTION_KEY:'ab'.repeat(32)} as Env;
 for(const table of ['security_events','provider_configs','provider_generations','reauth','sessions','avatars','users','write_guards']) await db.prepare('DELETE FROM '+table).run();
 for(const id of ['actor','target']) await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind(id,id+'@example.com',id,'!',id,id,id==='actor'?'admin':'user').run();
 actor=(await db.prepare("SELECT * FROM users WHERE id='actor'").first()) as unknown as User;
 await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,'actor',unixepoch()+3600)").bind(await hash(token)).run();
 await db.prepare('INSERT INTO reauth VALUES(?,unixepoch()+300)').bind(await hash(token)).run();
 for(const id of ['actor','target']) await db.prepare('INSERT INTO avatars VALUES(?,?,1)').bind(id,'original').run();
});
afterAll(async()=>{await mf?.dispose();});


const save=(fields:Record<string,string>)=>admin(post('/admin/providers/github',{client_id:'test-client',client_secret:'test-secret',enabled:'1',...fields}),env,helpers);
async function form(){
 const html=await (await admin(new Request(issuer+'/admin/providers'),env,helpers))!.text();
 return Object.fromEntries(['generation','config_present'].map(key=>[key,html.match(new RegExp('name="'+key+'" value="([^"]+)"'))![1]]));
}
test('stale re-enable rejected; fresh blank secret save succeeds',async()=>{
 expect(await form()).toEqual({generation:'0',config_present:'0'});
 expect((await save(await form()))?.status).toBe(303);
 const stale=await form(),before=await rows('provider_configs');
 expect((await save({...stale,enabled:'0',client_secret:''}))?.status).toBe(303);
 expect((await save({...stale,client_secret:''}))?.status).toBe(409);
 const disabled=await rows('provider_configs');
 expect(disabled[0].enabled).toBe(0);
 expect(disabled[0].secret_encrypted).toBe(before[0].secret_encrypted);
 expect((await save({...await form(),client_secret:''}))?.status).toBe(303);
});
test('initial and existing forms reject deletion/recreation epochs',async()=>{
 const initial=await form();await save(initial);const existing=await form();
 await db.prepare('DELETE FROM provider_configs').run();
 expect((await save(initial))?.status).toBe(409);
 const absent=await form();expect(Number(absent.generation)).toBeGreaterThan(0);
 expect((await save(absent))?.status).toBe(303);
 expect((await save(initial))?.status).toBe(409);
 expect((await save(existing))?.status).toBe(409);
});
test.each(['','-1','1.5','1e2','NaN','9007199254740992',' 0'])('invalid revision %s',async generation=>{
 expect((await save({generation,config_present:'0'}))?.status).toBe(400);
});
test('revision fields required',async()=>{
 expect((await save({}))?.status).toBe(400);
 expect((await save({generation:'0'}))?.status).toBe(400);
 expect((await save({config_present:'0'}))?.status).toBe(400);
});
test.each([false,true])('final CAS rejects post-snapshot race, present=%s',async present=>{
 if(present) await save(await form());
 const fields=await form();let batches=0;
 env.DB=new Proxy(db,{get(target,key){
  if(key==='batch') return async(statements:D1PreparedStatement[])=>{
   if(++batches===2){
    if(present) await db.prepare('UPDATE provider_configs SET enabled=0').run();
    else {
     await db.prepare("INSERT INTO provider_configs(provider,client_id,secret_encrypted,enabled) VALUES('github','other','fake',0)").run();
     await db.prepare('DELETE FROM provider_configs').run();
    }
   }
   return target.batch(statements);
  };
  const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
 }});
 expect((await save(fields))?.status).toBe(409);
});
test.each(['save','remove'])('admin avatar %s audits actor target outcome',async action=>{
 expect((await avatar(post('/account/avatar?id=target',{action,base64:image}),env,helpers))?.status).toBe(303);
 const events=await rows('security_events');expect(events).toHaveLength(1);
 expect(events[0]).toMatchObject({actor_id:'actor',target_id:'target',action:'avatar:'+action,outcome:'success'});
 expect(JSON.stringify(events)).not.toContain(image);
});
test.each(['save','remove'])('audit insertion failure rolls back avatar %s',async action=>{
 const before=await rows('avatars');
 await db.prepare("CREATE TRIGGER reject_avatar_audit BEFORE INSERT ON security_events WHEN NEW.action LIKE 'avatar:%' BEGIN SELECT RAISE(ABORT,'audit_unavailable'); END").run();
 try {
  await expect(avatar(post('/account/avatar?id=target',{action,base64:image}),env,helpers)).rejects.toThrow('audit_unavailable');
  expect(await rows('avatars')).toEqual(before);
  expect(await rows('security_events')).toEqual([]);
  expect(await rows('write_guards')).toEqual([]);
 } finally {
  await db.prepare('DROP TRIGGER reject_avatar_audit').run();
 }
});
test.each(['early','late','invalid','role'])('denied avatar %s has no success audit',async denial=>{
 if(denial==='early') await db.prepare('DELETE FROM reauth').run();
 if(denial==='role') actor.role='user';
 let batches=0;
 env.DB=new Proxy(db,{get(target,key){
  if(key==='batch') return async(statements:D1PreparedStatement[])=>{if(++batches===2 && denial==='late') await db.prepare('DELETE FROM reauth').run();return target.batch(statements);};
  const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
 }});
 const response=await avatar(post('/account/avatar?id=target',{action:'save',base64:denial==='invalid'?'bad':image}),env,helpers);
 expect(response?.status).toBe(denial==='invalid'?400:denial==='early'?303:403);
 if(denial==='early')expect(response?.headers.get('Location')).toContain('/account/reauth?return_to=');
 expect(await rows('security_events')).toEqual([]);
 expect((await rows('avatars')).find(row=>row.user_id==='target')!.base64).toBe('original');
});
