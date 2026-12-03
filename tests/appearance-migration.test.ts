import {expect, test} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync, readdirSync} from 'node:fs';

async function apply(db:D1Database, name:string) {
  const sql=readFileSync('migrations/'+name, 'utf8').replace(/--[^\n]*/g, '');
  for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
}

test('0016 adds a default admin title without changing existing accounts', async () => {
  const mf=new Miniflare({modules:true, script:'export default {fetch(){return new Response("ok")}}', d1Databases:['DB'], compatibilityDate:'2025-11-01'});
  try {
    const db=await mf.getD1Database('DB') as unknown as D1Database;
    const upgrade='0016_appearance_settings.sql';
    for (const name of readdirSync('migrations').filter(name => name.endsWith('.sql') && name<upgrade).sort()) await apply(db,name);
    await db.prepare("INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('admin','admin@example.test','Admin','!','admin','Admin','admin')").run();
    const before=await db.prepare('SELECT * FROM users').all();
    expect(await db.prepare("SELECT name FROM sqlite_master WHERE name='appearance_settings'").first()).toBeNull();
    await apply(db,upgrade);
    expect((await db.prepare('SELECT * FROM users').all()).results).toEqual(before.results);
    expect(await db.prepare('SELECT title FROM appearance_settings WHERE id=1').first('title')).toBe('管理后台');
    await expect(db.prepare("UPDATE appearance_settings SET title='' WHERE id=1").run()).rejects.toThrow(/CHECK/);
    await db.prepare("UPDATE appearance_settings SET title='内部控制台' WHERE id=1").run();
    expect(await db.prepare('SELECT title FROM appearance_settings WHERE id=1').first('title')).toBe('内部控制台');
    await expect(db.prepare("INSERT INTO appearance_settings(id) VALUES(2)").run()).rejects.toThrow(/CHECK/);
  } finally {
    await mf.dispose();
  }
}, 30000);

test('0018 resets the former admin-only label to the default global site title', async () => {
  const mf=new Miniflare({modules:true, script:'export default {fetch(){return new Response("ok")}}', d1Databases:['DB'], compatibilityDate:'2025-11-01'});
  try {
    const db=await mf.getD1Database('DB') as unknown as D1Database;
    for (const name of readdirSync('migrations').filter(name => name.endsWith('.sql') && name<'0018_site_title.sql').sort()) await apply(db,name);
    await db.prepare("UPDATE appearance_settings SET title='旧后台名称' WHERE id=1").run();
    await db.prepare("INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('admin','admin@example.test','Admin','!','admin','Admin','admin')").run();
    const before=await db.prepare('SELECT * FROM users').all();
    await apply(db,'0018_site_title.sql');
    expect(await db.prepare('SELECT title FROM appearance_settings WHERE id=1').first('title')).toBe('Misaka SSO');
    expect((await db.prepare('SELECT * FROM users').all()).results).toEqual(before.results);
  } finally {
    await mf.dispose();
  }
}, 30000);
