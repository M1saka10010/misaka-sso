import {expect, test} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync, readdirSync} from 'node:fs';

async function apply(db:D1Database, name:string) {
  const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
  for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
}

test('0015 adds owner without changing existing administrator roles', async () => {
  const mf=new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-11-01'});
  try {
    const db=await mf.getD1Database('DB') as unknown as D1Database;
    const upgrade = '0015_owner_role.sql';
    for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql') && n < upgrade).sort()) await apply(db,name);
    const insert = (role:string) => db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)')
      .bind(role, role+'@example.test', role, '!', role, role, role).run();
    for (const role of ['admin','user','guest']) await insert(role);
    await expect(insert('owner')).rejects.toThrow(/CHECK/);
    await db.prepare("UPDATE users SET auth_version=7,email_verified_at=42 WHERE id='admin'").run();
    await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES('s','admin',1234)").run();
    await db.prepare("INSERT INTO reauth VALUES('s',1234)").run();
    await db.prepare("INSERT INTO identities VALUES('github','123','admin')").run();
    const snapshot = async () => (await db.batch(['users','sessions','reauth','identities'].map(table => db.prepare(`SELECT * FROM ${table} ORDER BY 1`)))).map(r => r.results);
    const before = await snapshot();
    await apply(db,upgrade);
    expect(await snapshot()).toEqual(before);
    expect((await db.prepare('PRAGMA foreign_key_check').all()).results).toEqual([]);
    await insert('owner');
    await expect(insert('invalid')).rejects.toThrow(/CHECK/);
    await db.prepare("INSERT INTO users(id,email,name,password_hash) VALUES('default','default@example.test','Default','!')").run();
    expect(await db.prepare("SELECT role FROM users WHERE id='default'").first('role')).toBe('user');
    await db.prepare("UPDATE users SET password_hash='changed' WHERE id='admin'").run();
    expect(await db.prepare("SELECT auth_version FROM users WHERE id='admin'").first('auth_version')).toBe(8);
    expect(await db.prepare("SELECT * FROM reauth WHERE session_hash='s'").first()).toBeNull();
  } finally { await mf.dispose(); }
},30000);
