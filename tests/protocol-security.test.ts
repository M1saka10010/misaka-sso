import { afterAll, afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import { Miniflare } from 'miniflare';
import { readFileSync, readdirSync } from 'node:fs';
import { decodeJwt, exportJWK, generateKeyPair } from 'jose';
import worker, { type Env } from '../src/index';
import { hash, now, passwordHash, random } from '../src/crypto';
import { providers } from '../src/providers';
import { encryptSecret } from '../src/providers/config';

const issuer = 'http://localhost:8787', redirect = 'http://localhost:3000/callback';
const password = 'protocol-test-password';
let mf: Miniflare, env: Env, db: D1Database, session: string, sessionHash: string, storedPassword: string;
const call = (path: string, init?: RequestInit) => worker.fetch(new Request(issuer + path, init), env);
const post = (path: string, values: Record<string, string> | URLSearchParams, cookies = '') => call(path, {
  method: 'POST', headers: { Origin: issuer, Cookie: cookies, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(values),
});
const cookie = (response: Response, name: string) => response.headers.getSetCookie().find(c => c.startsWith(name + '='))!.split(';')[0];
const rows = async (table: string) => (await db.prepare('SELECT * FROM ' + table + ' ORDER BY 1').all()).results;
const query = async (verifier = random()) => new URLSearchParams({ client_id: 'app', redirect_uri: redirect, response_type: 'code', scope: 'openid email profile', state: 'client-state', nonce: 'client-nonce', code_challenge: await hash(verifier), code_challenge_method: 'S256' });
function duplicate(params: URLSearchParams, key: string) {
  const copy = new URLSearchParams(params);
  if (!copy.has(key)) copy.set(key, 'first');
  copy.append(key, copy.get(key)!);
  return copy;
}

beforeAll(async () => {
  mf = new Miniflare({ modules: true, script: 'export default {fetch(){return new Response("ok")}}', d1Databases: ['DB'], compatibilityDate: '2025-10-11' });
  db = await mf.getD1Database('DB') as unknown as D1Database;
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    const sql = readFileSync('migrations/' + name, 'utf8').replace(/--[^\n]*/g, '');
    for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
  }
  const { privateKey } = await generateKeyPair('RS256', { extractable: true });
  env = { DB: db, ISSUER: issuer, KEY_ID: 'protocol-test', SIGNING_JWK: JSON.stringify(await exportJWK(privateKey)), CONFIG_ENCRYPTION_KEY: 'ab'.repeat(32) };
  storedPassword = await passwordHash(password, random());
}, 30000);
beforeEach(async () => {
  env.DB = db;
  for (const table of ['oauth_states', 'codes', 'reauth', 'sessions', 'identities', 'avatars', 'users', 'clients', 'provider_configs', 'provider_generations', 'security_events', 'write_guards', 'rate_limits']) await db.prepare('DELETE FROM ' + table).run();
  for (const id of ['browser', 'target']) await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind(id, id + '@example.com', id, storedPassword, id, id, 'user').run();
  const token = random(); session = 'sso_session=' + token; sessionHash = await hash(token);
  await db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(sessionHash, 'browser', now() + 3600).run();
  await db.prepare('INSERT INTO clients(id,name,redirect_uris) VALUES(?,?,?)').bind('app', 'App', JSON.stringify([redirect])).run();
  await db.prepare('INSERT INTO provider_configs(provider,client_id,secret_encrypted,enabled) VALUES(?,?,?,1)').bind('github', 'test-client', await encryptSecret(env, 'fake-test-secret')).run();
});
afterEach(() => { env.DB = db; vi.restoreAllMocks(); });
afterAll(async () => { await mf?.dispose(); });

test.each(['client_id', 'redirect_uri', 'response_type', 'scope', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'prompt', 'unknown'])('authorize rejects duplicate %s without issuing a code', async key => {
  const params = await query();
  if (key === 'prompt') params.set('prompt', 'none');
  const before = await rows('codes');
  const response = await call('/authorize?' + duplicate(params, key), { headers: { Cookie: session } });
  expect(response.status).toBe(400);
  expect(response.headers.get('Location')).toBeNull();
  expect(await rows('codes')).toEqual(before);
  expect((await call('/authorize?' + params, { headers: { Cookie: session } })).status).toBe(302);
});

test.each(['grant_type', 'client_id', 'redirect_uri', 'code', 'code_verifier', 'unknown'])('token rejects duplicate %s without consuming the code', async key => {
  const verifier = random(), params = await query(verifier);
  const authorized = await call('/authorize?' + params, { headers: { Cookie: session } });
  expect(authorized.status).toBe(302);
  const code = new URL(authorized.headers.get('Location')!).searchParams.get('code')!;
  const values = new URLSearchParams({ grant_type: 'authorization_code', client_id: 'app', redirect_uri: redirect, code, code_verifier: verifier });
  const before = await rows('codes');
  expect(before).toHaveLength(1);
  expect((await post('/token', duplicate(values, key))).status).toBe(400);
  expect(await rows('codes')).toEqual(before);
  expect((await post('/token', values)).status).toBe(200);
  expect(await rows('codes')).toEqual([]);
});

test.each(['/login', '/logout', '/providers/github/start'])('%s rejects duplicate unknown form fields without mutation', async path => {
  const cc = cookie(await call('/'), 'sso_csrf');
  const values = new URLSearchParams({ csrf: cc.split('=')[1], destination: 'account', email: 'target@example.com', password, mode: 'account' });
  const before = await rows('sessions');
  expect((await post(path, duplicate(values, 'unknown'), session + '; ' + cc)).status).toBe(400);
  expect(await rows('sessions')).toEqual(before);
  expect(await rows('oauth_states')).toEqual([]);
  expect((await post(path, values, session + '; ' + cc)).status).toBe(302);
});

test('ID Token and UserInfo omit email claims without email scope, even for verified users', async () => {
  await db.prepare("UPDATE users SET email_verified_at=unixepoch() WHERE id='browser'").run();
  const verifier = random(), params = await query(verifier);
  params.set('scope', 'openid profile');
  const authorized = await call('/authorize?' + params, { headers: { Cookie: session } });
  const code = new URL(authorized.headers.get('Location')!).searchParams.get('code')!;
  const exchange = await post('/token', { grant_type: 'authorization_code', client_id: 'app', redirect_uri: redirect, code, code_verifier: verifier });
  expect(exchange.status).toBe(200);
  const tokens = await exchange.json() as { id_token: string; access_token: string };
  const info = await call('/userinfo', { headers: { Authorization: 'Bearer ' + tokens.access_token } });
  expect(info.status).toBe(200);
  for (const claims of [decodeJwt(tokens.id_token), await info.json()]) {
    expect(claims).not.toHaveProperty('email');
    expect(claims).not.toHaveProperty('email_verified');
  }
});

async function startGithub(params: URLSearchParams) {
  const page = await call('/authorize?' + params);
  expect(page.status).toBe(200);
  const cc = cookie(page, 'sso_csrf');
  return post('/providers/github/start', { mode: 'login', authorization: params.toString(), csrf: cc.split('=')[1] }, cc);
}
const profile = { subject: 'github-subject', email: 'external@example.com', nickname: 'External' };

test.each(['state', 'code', 'error', 'unknown'])('GitHub callback rejects duplicate %s before state consumption, then accepts a valid callback', async key => {
  await db.prepare('INSERT INTO identities(provider,subject,user_id) VALUES(?,?,?)').bind('github', profile.subject, 'target').run();
  const started = await startGithub(await query());
  expect(started.status).toBe(302);
  const state = new URL(started.headers.get('Location')!).searchParams.get('state')!;
  const params = new URLSearchParams({ state, code: 'fake-code' });
  const exchange = vi.spyOn(providers.get('github')!, 'exchange').mockResolvedValue(profile);
  const before = await rows('oauth_states'), sessions = await rows('sessions');
  expect(before).toHaveLength(1);
  const headers = { Cookie: cookie(started, 'sso_oauth') + '; ' + session };
  expect((await call('/providers/github/callback?' + duplicate(params, key), { headers })).status).toBe(400);
  expect(exchange).not.toHaveBeenCalled();
  expect(await rows('oauth_states')).toEqual(before);
  expect(await rows('sessions')).toEqual(sessions);
  const response = await call('/providers/github/callback?' + params, { headers });
  expect(response.status).toBe(302);
  expect(exchange).toHaveBeenCalledTimes(1);
  expect(await rows('oauth_states')).toEqual([]);
  const token = cookie(response, 'sso_session').split('=')[1];
  expect(await db.prepare('SELECT user_id FROM sessions WHERE token_hash=?').bind(await hash(token)).first()).toEqual({ user_id: 'target' });
  expect(new URL(response.headers.get('Location')!).pathname).toBe('/authorize');
});

test.each(['disable-reenable', 'password-change', 'none'])('password login final batch: %s', async change => {
  const cc = cookie(await call('/'), 'sso_csrf'), before = await rows('sessions');
  const version = await db.prepare("SELECT auth_version FROM users WHERE id='target'").first<{ auth_version: number }>();
  let batches = 0;
  env.DB = new Proxy(db, { get(target, key) {
    if (key === 'batch') return async (statements: D1PreparedStatement[]) => {
      batches++;
      if (change === 'disable-reenable') {
        await db.prepare("UPDATE users SET disabled=1 WHERE id='target'").run();
        await db.prepare("UPDATE users SET disabled=0 WHERE id='target'").run();
      }
      if (change === 'password-change') await db.prepare("UPDATE users SET password_hash='!' WHERE id='target'").run();
      return target.batch(statements);
    };
    const value = Reflect.get(target, key); return typeof value === 'function' ? value.bind(target) : value;
  } });
  const response = await post('/login', { destination: 'account', csrf: cc.split('=')[1], email: 'target@example.com', password }, session + '; ' + cc);
  expect(batches).toBe(1);
  expect(response.status).toBe(change === 'none' ? 302 : 409);
  if (change === 'none') {
    const token = cookie(response, 'sso_session').split('=')[1];
    expect(await db.prepare('SELECT user_id FROM sessions WHERE token_hash=?').bind(await hash(token)).first()).toEqual({ user_id: 'target' });
    expect(await db.prepare('SELECT * FROM sessions WHERE token_hash=?').bind(sessionHash).first()).toBeNull();
  } else {
    expect(await rows('sessions')).toEqual(before);
    expect(response.headers.getSetCookie().some(c => c.startsWith('sso_session='))).toBe(false);
    if (change === 'disable-reenable') {
      const current = await db.prepare("SELECT auth_version,disabled FROM users WHERE id='target'").first<{ auth_version: number; disabled: number }>();
      expect(current!.disabled).toBe(0);
      expect(current!.auth_version).toBeGreaterThan(version!.auth_version);
    }
  }
});

test('prompt=login hides GitHub login and rejects a direct provider start', async () => {
  const params = await query();
  expect(await (await call('/authorize?' + params)).text()).toContain('action="/providers/github/start"');
  params.set('prompt', 'login');
  const page = await call('/authorize?' + params, { headers: { Cookie: session } });
  expect(page.status).toBe(200);
  const html = await page.text();
  expect(html).toContain('action="/login"');
  expect(html).not.toContain('action="/providers/github/start"');
  const before = await rows('sessions');
  const started = await startGithub(params);
  expect(started.status).toBe(400);
  expect(await started.json()).toEqual({ error: 'fresh_authentication_required' });
  expect(await rows('oauth_states')).toEqual([]);
  expect(await rows('sessions')).toEqual(before);
});

test('legacy pending prompt=login is rejected before GitHub exchange', async () => {
  const params = await query(), started = await startGithub(params);
  expect(started.status).toBe(302);
  const state = new URL(started.headers.get('Location')!).searchParams.get('state')!;
  params.set('prompt', 'login');
  await db.prepare('UPDATE oauth_states SET authorization=? WHERE token_hash=?').bind(params.toString(), await hash(state)).run();
  const exchange = vi.spyOn(providers.get('github')!, 'exchange').mockResolvedValue(profile);
  const before = await rows('sessions'), users = await rows('users'), identities = await rows('identities');
  const response = await call('/providers/github/callback?' + new URLSearchParams({ state, code: 'fake-code' }), { headers: { Cookie: cookie(started, 'sso_oauth') + '; ' + session } });
  expect(response.status).toBe(400);
  expect(await response.json()).toEqual({ error: 'fresh_authentication_required' });
  expect(exchange).not.toHaveBeenCalled();
  expect(await rows('sessions')).toEqual(before);
  expect(await rows('users')).toEqual(users);
  expect(await rows('identities')).toEqual(identities);
  expect(response.headers.getSetCookie().some(c => c.startsWith('sso_session='))).toBe(false);
});
