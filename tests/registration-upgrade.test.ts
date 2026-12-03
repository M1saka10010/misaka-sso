import {readFileSync, readdirSync} from 'node:fs';
import {Miniflare} from 'miniflare';
import {expect, test} from 'vitest';
import worker, {type Env} from '../src/index';
import {hash, passwordHash, random} from '../src/crypto';

test('0012 keeps registration closed without interrupting an existing user or session', async () => {
  const mf = new Miniflare({modules:true, script:'export default { fetch() {} }', d1Databases:['DB'], compatibilityDate:'2025-11-01'});
  try {
    const db = await mf.getD1Database('DB') as unknown as D1Database;
    const env = {DB:db, ISSUER:'http://localhost:8787'} as Env;
    const call = (path:string, init?:RequestInit) => worker.fetch(new Request(env.ISSUER + path, init), env);
    async function apply(name:string) {
      const sql = readFileSync('migrations/' + name, 'utf8').replace(/--[^\n]*/g, '');
      for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
    }
    const upgrade = '0012_registration.sql';
    for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql') && n < upgrade).sort()) await apply(name);
    expect(await db.prepare("SELECT name FROM sqlite_master WHERE name='registration_settings'").first()).toBeNull();
    const password = 'old-local-test-password', oldSession = random();
    await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)')
      .bind('old','legacy@example.test','Legacy',await passwordHash(password, random()),'legacy','Legacy','user').run();
    await db.prepare("INSERT INTO identities(provider,subject,user_id) VALUES('github','123456','old')").run();
    await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,auth_time) VALUES(?,'old',unixepoch()+3600,unixepoch())").bind(await hash(oldSession)).run();
    const snapshot = () => db.batch([
      db.prepare('SELECT id,email,name,password_hash,username,nickname,role,disabled FROM users ORDER BY id'),
      db.prepare('SELECT * FROM identities ORDER BY 1'),
      db.prepare('SELECT * FROM sessions ORDER BY 1')
    ]).then(results => results.map(r => r.results));
    const before = await snapshot();
    await apply('0012_registration.sql');
    await apply('0013_account_recovery.sql');
    await apply('0014_email_verification_required.sql');
    expect(await snapshot()).toEqual(before);
    expect(await db.prepare('SELECT id,enabled FROM registration_settings').all().then(r => r.results)).toEqual([{id:1,enabled:0}]);
    expect(await db.prepare('SELECT email_verified_at,email_verification_required FROM users WHERE id=\'old\'').first()).toEqual({email_verified_at:null,email_verification_required:0});
    expect((await call('/register')).status).toBe(403);
    expect((await call('/register', {method:'POST',headers:{Origin:env.ISSUER}})).status).toBe(403);
    const account = await call('/', {headers:{Cookie:'sso_session=' + oldSession}});
    expect(account.status).toBe(200);
    expect(await account.text()).toContain('账号 ID：123456');
    const loginPage = await call('/');
    const csrf = loginPage.headers.getSetCookie().find(c => c.startsWith('sso_csrf='))!.split(';')[0];
    const login = await call('/login', {method:'POST',headers:{Origin:env.ISSUER,Cookie:csrf},body:new URLSearchParams({destination:'account',email:'legacy@example.test',password,csrf:csrf.split('=')[1]})});
    expect(login.status).toBe(302);
    const session = login.headers.getSetCookie().find(c => c.startsWith('sso_session='))!.split(';')[0];
    const profile = await call('/account/profile', {headers:{Cookie:session}});
    expect(profile.status).toBe(200);
    expect(await profile.text()).toContain('Legacy');
  } finally { await mf.dispose(); }
}, 30000);
