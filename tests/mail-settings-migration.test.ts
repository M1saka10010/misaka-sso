import {expect,test} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync,readdirSync} from 'node:fs';

async function apply(db:D1Database,name:string) {
  const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
  for(const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g)||[]) await db.prepare(statement).run();
}

test('0017 adds empty encrypted mail settings without changing existing accounts',async()=>{
  const mf=new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-11-01'});
  try {
    const db=await mf.getD1Database('DB') as unknown as D1Database;
    const upgrade='0017_mail_settings.sql';
    for(const name of readdirSync('migrations').filter(name=>name.endsWith('.sql')&&name<upgrade).sort()) await apply(db,name);
    await db.prepare("INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('admin','admin@example.test','Admin','!','admin','Admin','admin')").run();
    const before=await db.prepare('SELECT * FROM users').all();
    expect(await db.prepare("SELECT name FROM sqlite_master WHERE name='mail_settings'").first()).toBeNull();
    await apply(db,upgrade);
    expect((await db.prepare('SELECT * FROM users').all()).results).toEqual(before.results);
    expect((await db.prepare('SELECT * FROM mail_settings').all()).results).toEqual([]);
    await expect(db.prepare("INSERT INTO mail_settings VALUES(1,'','encrypted')").run()).rejects.toThrow(/CHECK/);
    await expect(db.prepare("INSERT INTO mail_settings VALUES(1,'mail@example.test','')").run()).rejects.toThrow(/CHECK/);
    await db.prepare("INSERT INTO mail_settings VALUES(1,'mail@example.test','encrypted')").run();
    await expect(db.prepare("INSERT INTO mail_settings VALUES(2,'other@example.test','encrypted')").run()).rejects.toThrow(/CHECK/);
  } finally {
    await mf.dispose();
  }
},30000);
