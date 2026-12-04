import {expect,test} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync,readdirSync} from 'node:fs';
import worker,{type Env} from '../src/index';

test('0019 preserves existing logins, cleans expired requests and follows session revocation',async()=>{
  const mf=new Miniflare({modules:true,script:'export default {fetch(){}}',d1Databases:['DB'],compatibilityDate:'2025-11-01'});
  try {
    const db=await mf.getD1Database('DB') as unknown as D1Database;
    const upgrade='0019_email_changes.sql';
    async function apply(name:string){
      const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
      for(const stmt of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g)||[]) await db.prepare(stmt).run();
    }
    for(const name of readdirSync('migrations').filter(n=>n.endsWith('.sql') && n<upgrade).sort()) await apply(name);
    await db.prepare("INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('u','old@example.test','n','!','user','n','user')").run();
    await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES('s','u',unixepoch()+600)").run();
    const snapshot=async()=>(await db.batch([db.prepare('SELECT * FROM users'),db.prepare('SELECT * FROM sessions')])).map(r=>r.results);
    const before=await snapshot();
    await apply(upgrade);
    expect(await snapshot()).toEqual(before);
    const insert=db.prepare("INSERT INTO email_changes VALUES('u','s','new@example.test','hash',unixepoch()+?)");
    const pending=()=>db.prepare('SELECT 1 FROM email_changes').first();
    await insert.bind(600).run();
    const clean=()=>worker.scheduled({} as ScheduledEvent,{DB:db} as Env);
    await clean();expect(await pending()).not.toBeNull();
    await db.prepare('UPDATE email_changes SET expires_at=unixepoch()').run();
    await clean();expect(await pending()).toBeNull();
    await insert.bind(600).run();
    await db.prepare("UPDATE users SET disabled=1 WHERE id='u'").run();
    expect(await pending()).toBeNull();
  } finally {await mf.dispose();}
},30000);
