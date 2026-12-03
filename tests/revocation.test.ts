import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import { Miniflare } from 'miniflare';
import { readFileSync, readdirSync } from 'node:fs';
import { exportJWK, generateKeyPair } from 'jose';
import worker, { type Env } from '../src/index';
import { hash, now, passwordHash, random, verifyPassword } from '../src/crypto';
import { providers } from '../src/providers';
import { encryptSecret } from '../src/providers/config';

const issuer = 'http://localhost:8787', redirect = 'http://localhost:3000/callback';
let mf: Miniflare, env: Env, db: D1Database, session: string, sessionHash: string, storedPassword: string;
const call = (path: string, init?: RequestInit) => worker.fetch(new Request(issuer + path, init), env);
const post = (path: string, values: Record<string, string>, cookies = '') => call(path, {
  method: 'POST', headers: { Origin: issuer, Cookie: cookies, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(values),
});
const cookie = (r: Response, name: string) => r.headers.getSetCookie().find(c => c.startsWith(name + '='))!.split(';')[0];
async function providerRevision(page: Response) {
  expect(page.status).toBe(200);
  const html = await page.text();
  return Object.fromEntries(['generation', 'config_present'].map(name => {
    const match = html.match(new RegExp('name="' + name + '" value="([0-9]+)"'));
    expect(match).not.toBeNull();
    return [name, match![1]];
  }));
}
const rows = async (table: string) => (await db.prepare('SELECT * FROM ' + table + ' ORDER BY 1').all()).results;

beforeAll(async () => {
  mf = new Miniflare({ modules: true, script: 'export default {fetch(){return new Response("ok")}}', d1Databases: ['DB'], compatibilityDate: '2025-10-11' });
  db = await mf.getD1Database('DB') as unknown as D1Database;
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    const sql = readFileSync('migrations/' + name, 'utf8').replace(/--[^\n]*/g, '');
    for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
  }
  storedPassword = await passwordHash('revocation-test-password', random());
  const { privateKey } = await generateKeyPair('RS256', { extractable: true });
  env = { DB: db, ISSUER: issuer, KEY_ID: 'revocation-test', SIGNING_JWK: JSON.stringify(await exportJWK(privateKey)), CONFIG_ENCRYPTION_KEY: 'ab'.repeat(32) };
}, 30000);
beforeEach(async () => {
  env.DB = db;
  for (const table of ['oauth_states', 'codes', 'reauth', 'sessions', 'identities', 'avatars', 'users', 'clients', 'provider_configs', 'provider_generations', 'security_events', 'write_guards', 'rate_limits']) await db.prepare('DELETE FROM ' + table).run();
  for (const [id, role] of [['actor', 'admin'], ['target', 'user']]) await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind(id, id + '@example.com', id, storedPassword, id, id, role).run();
  const token = random(); session = 'sso_session=' + token; sessionHash = await hash(token);
  await db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(sessionHash, 'actor', now() + 3600).run();
  await db.prepare('INSERT INTO reauth VALUES(?,?)').bind(sessionHash, now() + 300).run();
  await db.prepare('INSERT INTO clients(id,name,redirect_uris) VALUES(?,?,?)').bind('app', 'App', JSON.stringify([redirect])).run();
  await db.prepare('INSERT INTO provider_configs(provider,client_id,secret_encrypted,enabled) VALUES(?,?,?,1)').bind('github', 'test-client', await encryptSecret(env, 'fake-test-secret')).run();
});
afterEach(() => { env.DB = db; vi.restoreAllMocks(); });
afterAll(async () => { await mf?.dispose(); });

const mutations = [
  { name: 'user creation', path: '/admin/users/create', table: 'users', fields: { email: 'new@example.com', username: 'new_user', nickname: 'New', role: 'user', password: 'TestApp1!' } },
  { name: 'user update', path: '/admin/users/save', table: 'users', fields: { id: 'target', email: 'target@example.com', username: 'target', nickname: 'Changed', role: 'guest', disabled: '1' } },
  { name: 'client creation', path: '/admin/clients/create', table: 'clients', fields: { id: 'new-app', name: 'New', redirect_uris: redirect, disabled: '0' } },
  { name: 'client update', path: '/admin/clients/save', table: 'clients', fields: { id: 'app', name: 'Changed', redirect_uris: redirect, disabled: '1' } },
  { name: 'provider update', path: '/admin/providers/github', table: 'provider_configs', fields: { client_id: 'changed-client', client_secret: 'changed-fake-secret', enabled: '0' } },
];
for (const mutation of mutations) {
  test.each(['demote', 'disable', 'delete session', 'expire reauth', 'none'])(mutation.name + ': %s immediately before final batch', async revocation => {
    const page = await call('/admin', { headers: { Cookie: session } });
    const cc = cookie(page, 'sso_admin_csrf'), before = await rows(mutation.table);
    const revision = mutation.table === 'provider_configs' ? await providerRevision(await call('/admin/providers', { headers: { Cookie: session } })) : {};
    let batches = 0;
    env.DB = new Proxy(db, { get(target, key) {
      if (key === 'batch') return async (statements: D1PreparedStatement[]) => {
        if (++batches === 2) {
          if (revocation === 'demote') await db.prepare("UPDATE users SET role='user' WHERE id='actor'").run();
          if (revocation === 'disable') await db.prepare("UPDATE users SET disabled=1 WHERE id='actor'").run();
          if (revocation === 'delete session') await db.prepare('DELETE FROM sessions WHERE token_hash=?').bind(sessionHash).run();
          if (revocation === 'expire reauth') await db.prepare('UPDATE reauth SET expires_at=? WHERE session_hash=?').bind(now() - 1, sessionHash).run();
        }
        return target.batch(statements);
      };
      const value = Reflect.get(target, key); return typeof value === 'function' ? value.bind(target) : value;
    } });
    const response = await post(mutation.path, { ...mutation.fields, ...revision, csrf: cc.split('=')[1] } as Record<string, string>, session + '; ' + cc);
    expect(batches).toBe(2);
    expect(response.status).toBe(revocation === 'none' ? 303 : 403);
    const after = await rows(mutation.table);
    if (revocation === 'none') expect(after).not.toEqual(before);
    else if (mutation.table === 'users') expect(after.filter(row => row.id !== 'actor')).toEqual(before.filter(row => row.id !== 'actor'));
    else expect(after).toEqual(before);
    expect(await rows('write_guards')).toEqual([]);
  });
}

test.each(['password','save','create'])('role hierarchy rechecked at commit: %s', async action => {
  if (action === 'create') await db.prepare("UPDATE users SET role='owner' WHERE id='actor'").run();
  const page = await call('/admin', {headers:{Cookie:session}}), cc=cookie(page,'sso_admin_csrf');
  let batches=0;
  env.DB=new Proxy(db,{get(target,key){
    if(key==='batch') return async (statements:D1PreparedStatement[])=>{
      if(++batches===2) await db.prepare(action==='create'
        ? "UPDATE users SET role='admin' WHERE id='actor'"
        : "UPDATE users SET role='owner' WHERE id='target'").run();
      return target.batch(statements);
    };
    const value=Reflect.get(target,key); return typeof value==='function'?value.bind(target):value;
  }});
  const fields={csrf:cc.split('=')[1],id:'target',email:'new@example.com',username:'new_user',nickname:'New',
    role:action==='create'?'admin':'user',password:'NewTarget1!',confirm_password:'NewTarget1!'};
  expect((await post('/admin/users/'+action,fields,session+'; '+cc)).status).toBe(403);
  expect(batches).toBe(2);
  expect(await db.prepare("SELECT 1 FROM users WHERE username='new_user'").first()).toBeNull();
  expect(await db.prepare("SELECT password_hash FROM users WHERE id='target'").first('password_hash')).toBe(storedPassword);
});

for (const mode of ['unbound login', 'legacy GitHub-only login', 'existing login', 'binding']) {
  const legacy = mode === 'legacy GitHub-only login';
  test.each(legacy ? ['none'] : ['disable', 'change config', 'none'])('provider ' + mode + ': %s during external exchange', async change => {
    const profile = { subject: 'external-subject', email: 'external@example.com', nickname: 'External' };
    if (legacy) await db.prepare("UPDATE users SET password_hash='!' WHERE id='target'").run();
    if (legacy || mode === 'existing login') await db.prepare('INSERT INTO identities VALUES(?,?,?)').bind('github', profile.subject, 'target').run();
    const usersBefore = await rows('users'), identitiesBefore = await rows('identities');
    const sessionsBefore = await rows('sessions'), reauthBefore = await rows('reauth');
    const page = await call('/', { headers: { Cookie: session } }), cc = cookie(page, 'sso_csrf');
    const started = await post('/providers/github/start', { mode: mode === 'binding' ? 'bind' : 'account', csrf: cc.split('=')[1] }, session + '; ' + cc);
    expect(started.status).toBe(302);
    const state = new URL(started.headers.get('Location')!).searchParams.get('state')!;
    const exchange = vi.spyOn(providers.get('github')!, 'exchange').mockImplementation(async () => {
      if (change === 'disable') await db.prepare("UPDATE provider_configs SET enabled=0 WHERE provider='github'").run();
      if (change === 'change config') await db.prepare("UPDATE provider_configs SET client_id='replacement-client' WHERE provider='github'").run();
      return profile;
    });
    const response = await call('/providers/github/callback?code=fake&state=' + state, { headers: { Cookie: cookie(started, 'sso_oauth') + '; ' + session } });
    expect(exchange).toHaveBeenCalledTimes(1);
    expect(await rows('oauth_states')).toEqual([]);
    expect(await rows('users')).toEqual(usersBefore);
    const loginDenied = legacy || mode === 'unbound login';
    if (loginDenied || change !== 'none') {
      if (loginDenied) {
        expect(response.status).toBe(403);
        expect(await response.json()).toEqual({ error: 'identity_not_bound' });
      } else {
        expect(response.status).toBe(409);
      }
      expect(await rows('identities')).toEqual(identitiesBefore);
      expect(await rows('sessions')).toEqual(sessionsBefore);
      expect(await rows('reauth')).toEqual(reauthBefore);
      expect(await rows('codes')).toEqual([]);
      expect(response.headers.get('Location')).toBeNull();
      expect(response.headers.getSetCookie().some(c => c.startsWith('sso_session='))).toBe(false);
      return;
    }
    expect(response.status).toBe(302);
    if (mode === 'binding') {
      const identity = await db.prepare('SELECT user_id FROM identities WHERE provider=? AND subject=?').bind('github', profile.subject).first();
      expect(identity).toEqual({ user_id: 'actor' });
      expect(await rows('sessions')).toEqual(sessionsBefore);
    } else {
      expect(await rows('identities')).toEqual(identitiesBefore);
      const token = cookie(response, 'sso_session').split('=')[1];
      expect(await db.prepare('SELECT user_id FROM sessions WHERE token_hash=?').bind(await hash(token)).first()).toEqual({ user_id: 'target' });
      expect(await db.prepare('SELECT * FROM sessions WHERE token_hash=?').bind(sessionHash).first()).toBeNull();
    }
  });
}

test.each(['success', 'wrong subject', 'binding removed during exchange', 'config changed before reset'])('GitHub-only recovery: %s', async outcome => {
  const entry = '/providers/github/recovery';
  await db.prepare("UPDATE users SET password_hash='!',username='local_user' WHERE id='target'").run();
  await db.prepare("INSERT INTO identities VALUES('github','123','target')").run();
  await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES('old','target',unixepoch()+600)").run();
  const identities = await rows('identities'), sessions = await rows('sessions');
  expect(await (await call('/')).text()).not.toContain(`href="${entry}">GitHub 账户恢复`);
  const page = await call(entry), csrfCookie = cookie(page, 'sso_github_recovery_csrf');
  expect(await page.text()).toContain('name="user_id"');
  const csrf = csrfCookie.split('=')[1];
  expect((await post(entry+'/start', {csrf, email:'target@example.com'}, csrfCookie)).status).toBe(400);
  expect((await post(entry+'/start', {csrf:'bad',user_id:'target'}, csrfCookie)).status).toBe(403);
  const start = await post(entry+'/start', {csrf,user_id:'local_user'}, csrfCookie);
  expect(start.status).toBe(302);
  const oauth = new URL(start.headers.get('Location')!), browser = cookie(start, 'sso_github_recovery');
  const registered = issuer + '/providers/github/callback';
  expect(oauth.searchParams.get('redirect_uri')).toBe(registered);
  expect(oauth.searchParams.get('scope')).not.toContain('email');
  const params = '?code=mock&state=' + oauth.searchParams.get('state');
  const callback = outcome === 'success' ? '/providers/github/callback' : entry+'/callback';
  const exchange = vi.spyOn(providers.get('github')!, 'exchange').mockImplementation(async () => {
    if (outcome === 'binding removed during exchange') await db.prepare("DELETE FROM identities WHERE user_id='target'").run();
    return {subject:outcome === 'wrong subject' ? '456' : '123'};
  });
  expect((await call(callback+params, {headers:{Cookie:browser.replace('sso_github_recovery=', 'sso_oauth=')}})).status).toBe(400);
  expect((await call(callback+params+'&code=extra', {headers:{Cookie:browser}})).status).toBe(400);
  expect(exchange).not.toHaveBeenCalled();
  const response = await call(callback+params, {headers:{Cookie:browser}});
  expect(exchange).toHaveBeenCalledWith(expect.anything(), registered, 'mock', 'recovery');
  expect((await call(callback+params, {headers:{Cookie:browser}})).status).toBe(400);
  expect(await rows('sessions')).toEqual(sessions);
  if (outcome === 'wrong subject' || outcome === 'binding removed during exchange') {
    expect(response.status).toBe(400);
    expect(await rows('account_action_tokens')).toEqual([]);
    return;
  }
  expect(response.status).toBe(302);
  const reset = response.headers.get('Location')!, token = new URL(reset,issuer).searchParams.get('token')!;
  expect(await rows('account_action_tokens')).toMatchObject([{purpose:'reset_github',token_hash:await hash(token),subject:'123'}]);
  const resetPage = await call(reset), resetCookie = cookie(resetPage,'sso_reset_password_csrf');
  const resetHtml = await resetPage.text();
  expect(resetHtml).toContain('确认新密码');
  expect(resetHtml).toContain('data-password-input');
  expect(resetHtml).toContain('data-password-strength');
  expect(resetHtml).toContain('<script src="/assets/account.js" defer></script>');
  const fields = {csrf:resetCookie.split('=')[1],token,password:'NewPass1!',confirm_password:'NewPass1!'};
  if (outcome === 'config changed before reset') await db.prepare("UPDATE provider_configs SET client_id='new-id' WHERE provider='github'").run();
  const done = await post('/reset-password',fields,resetCookie);
  expect(done.status).toBe(outcome === 'success' ? 200 : 400);
  if (outcome === 'success') {
    expect(await done.text()).toContain('密码已重置');
    const stored = await db.prepare("SELECT password_hash FROM users WHERE id='target'").first<string>('password_hash');
    expect(await verifyPassword(fields.password, stored!)).toBe(true);
    expect(await db.prepare("SELECT 1 FROM sessions WHERE user_id='target'").first()).toBeNull();
    expect(await rows('account_action_tokens')).toEqual([]);
    expect((await post('/reset-password',fields,resetCookie)).status).toBe(400);
  } else {
    expect(await db.prepare("SELECT password_hash FROM users WHERE id='target'").first('password_hash')).toBe('!');
    expect(await rows('sessions')).toEqual(sessions);
  }
  expect(await rows('identities')).toEqual(identities);
});

async function accessToken(redirectUri = redirect) {
  const verifier = random();
  const query = new URLSearchParams({ client_id: 'app', redirect_uri: redirectUri, response_type: 'code', scope: 'openid email profile', state: 'test-state', code_challenge: await hash(verifier), code_challenge_method: 'S256' });
  const authorized = await call('/authorize?' + query, { headers: { Cookie: session } });
  expect(authorized.status).toBe(302);
  const code = new URL(authorized.headers.get('Location')!).searchParams.get('code')!;
  expect(code).toBeTruthy();
  const exchanged = await post('/token', { grant_type: 'authorization_code', client_id: 'app', redirect_uri: redirectUri, code, code_verifier: verifier });
  expect(exchanged.status).toBe(200);
  return (await exchanged.json()).access_token as string;
}
const userinfo = (token: string) => call('/userinfo', { headers: { Authorization: 'Bearer ' + token } });

test('stale blank-secret provider save preserves concurrent rotation and pending OAuth state', async () => {
  const page = await call('/admin', { headers: { Cookie: session } }), cc = cookie(page, 'sso_admin_csrf');
  const revision = await providerRevision(await call('/admin/providers', { headers: { Cookie: session } }));
  const rotated = await encryptSecret(env, 'concurrently-rotated-fake-secret');
  let batches = 0;
  let configAfterRotation: unknown;
  let statesAfterRotation: unknown;
  env.DB = new Proxy(db, { get(target, key) {
    if (key === 'batch') return async (statements: D1PreparedStatement[]) => {
      if (++batches === 2) {
        await db.prepare("UPDATE provider_configs SET secret_encrypted=? WHERE provider='github'").bind(rotated).run();
        await db.prepare("INSERT INTO oauth_states(token_hash,browser_hash,provider,authorization,expires_at,generation) SELECT ?,?,'github','@account',?,generation FROM provider_configs WHERE provider='github'").bind(await hash('pending-test-state'), await hash('pending-test-browser'), now() + 600).run();
        configAfterRotation = await rows('provider_configs');
        statesAfterRotation = await rows('oauth_states');
      }
      return target.batch(statements);
    };
    const value = Reflect.get(target, key); return typeof value === 'function' ? value.bind(target) : value;
  } });
  const response = await post('/admin/providers/github', { ...revision, csrf: cc.split('=')[1], client_id: 'test-client', client_secret: '', enabled: '1' }, session + '; ' + cc);
  expect(batches).toBe(2);
  expect(response.status).toBe(409);
  expect(await rows('provider_configs')).toEqual(configAfterRotation);
  expect(await rows('oauth_states')).toEqual(statesAfterRotation);
  expect(await rows('write_guards')).toEqual([]);
});

test('client disable/re-enable never revives old access tokens, but fresh tokens work', async () => {
  const old = await accessToken();
  expect((await userinfo(old)).status).toBe(200);
  await db.prepare("UPDATE clients SET disabled=1 WHERE id='app'").run();
  expect((await userinfo(old)).status).toBe(401);
  await db.prepare("UPDATE clients SET disabled=0 WHERE id='app'").run();
  expect((await userinfo(old)).status).toBe(401);
  expect((await userinfo(await accessToken())).status).toBe(200);
  expect((await userinfo(old)).status).toBe(401);
});
test('client redirect changes revoke old tokens and permit fresh tokens for the new redirect', async () => {
  const old = await accessToken(), changed = redirect + '/changed';
  expect((await userinfo(old)).status).toBe(200);
  await db.prepare("UPDATE clients SET redirect_uris=? WHERE id='app'").bind(JSON.stringify([changed])).run();
  expect((await userinfo(old)).status).toBe(401);
  expect((await userinfo(await accessToken(changed))).status).toBe(200);
  await db.prepare("UPDATE clients SET redirect_uris=? WHERE id='app'").bind(JSON.stringify([redirect])).run();
  expect((await userinfo(old)).status).toBe(401);
});
