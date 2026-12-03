import { beforeAll, afterAll, expect, test, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { Miniflare } from 'miniflare';
import { exportJWK, generateKeyPair } from 'jose';
import worker from '../src/index';
import { passwordHash, random } from '../src/crypto';
import { runStagingSmoke } from '../scripts/staging-smoke.mjs';

const issuer = 'https://staging.example.test';
const config = { issuer, confirmation: issuer, clientId: 'smoke', redirectUri: 'https://client.example.test/callback',
  email: 'smoke@example.test', password: 'local-test-only' };
let mf, env;
beforeAll(async () => {
  mf = new Miniflare({ modules: true, script: 'export default {}', d1Databases: ['DB'], compatibilityDate: '2025-10-11' });
  const db = await mf.getD1Database('DB');
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    const sql = readFileSync('migrations/' + name, 'utf8').replace(/--[^\n]*/g, '');
    for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
  }
  const { privateKey } = await generateKeyPair('RS256', { extractable: true });
  const limit = { limit: async () => ({ success: true }) };
  env = { DB: db, ISSUER: issuer, KEY_ID: 'test', SIGNING_JWK: JSON.stringify(await exportJWK(privateKey)), RATE_IP: limit, RATE_TOKEN_IP: limit };
  await db.prepare(`INSERT INTO users(id,email,name,password_hash,username,nickname,role,email_verified_at)
    VALUES('smoke',?,'Smoke',?,'smoke','Smoke','user',unixepoch())`).bind(config.email, await passwordHash(config.password, random())).run();
  await db.prepare('INSERT INTO clients(id,name,redirect_uris,disabled) VALUES(?,?,?,0)').bind(config.clientId, 'Smoke', JSON.stringify([config.redirectUri])).run();
}, 30000);
afterAll(async () => { await mf?.dispose(); });

function local(mutate = (_path, response) => response) {
  const paths = [];
  const request = async (url, init) => {
    const path = new URL(url).pathname;
    paths.push(path);
    expect(new URL(url).origin).toBe(issuer);
    expect(init.redirect).toBe('manual');
    const r = new Request(url, init);
    if (path === '/token' || path === '/userinfo') expect(r.headers.has('Cookie')).toBe(false);
    return mutate(path, await worker.fetch(r, env));
  };
  return { request, paths };
}

const noSession = async () => expect(await env.DB.prepare('SELECT COUNT(*) AS n FROM sessions').first('n')).toBe(0);

test.each([{ confirmation: '' }, { confirmation: 'https://other.example.test' },
  { issuer: 'http://staging.example.test', confirmation: 'http://staging.example.test' },
  { redirectUri: config.redirectUri + '?x=1' }])('requires explicit HTTPS staging configuration before network access: %#', async override => {
  const request = vi.fn();
  await expect(runStagingSmoke({ ...config, ...override }, request)).rejects.toThrow('configuration');
  expect(request).not.toHaveBeenCalled();
});

test('checks real Worker login, PKCE exchange, signed ID token, UserInfo and logout revocation locally', async () => {
  const f = local();
  await runStagingSmoke(config, f.request);
  expect(f.paths).toEqual(['/.well-known/openid-configuration', '/jwks.json', '/authorize', '/login', '/token', '/userinfo', '/', '/logout', '/userinfo']);
  await noSession();
});

test.each(['callback', 'state', 'iss', 'duplicate'])('rejects changed callback %s before exchange and logs out', async kind => {
  const f = local((path, response) => {
    if (path !== '/login') return response;
    const callback = new URL(response.headers.get('Location'));
    if (kind === 'callback') callback.pathname += '/wrong';
    else if (kind === 'duplicate') callback.searchParams.append('code', 'another-code');
    else callback.searchParams.set(kind, 'wrong');
    response.headers.set('Location', callback.href);
    return response;
  });
  await expect(runStagingSmoke(config, f.request)).rejects.toThrow(/^Staging smoke failed at callback$/);
  expect(f.paths).not.toContain('/token');
  await noSession();
});

test('rejects a bad ID token signature without exposing tokens and still logs out', async () => {
  const f = local(async (path, response) => {
    if (path !== '/token') return response;
    const tokens = await response.json();
    const [header, payload] = tokens.id_token.split('.');
    return Response.json({ ...tokens, id_token: `${header}.${payload}.AAAA` });
  });
  await expect(runStagingSmoke(config, f.request)).rejects.toThrow(/^Staging smoke failed at ID token$/);
  await noSession();
});

test('rejects a correctly signed token from a different nonce', async () => {
  const f = local();
  const request = (url, init) => {
    if (new URL(url).pathname === '/login') {
      const authorization = new URLSearchParams(init.body.get('authorization'));
      authorization.set('nonce', 'different-transaction');
      init.body.set('authorization', authorization.toString());
    }
    return f.request(url, init);
  };
  await expect(runStagingSmoke(config, request)).rejects.toThrow(/^Staging smoke failed at ID token$/);
  await noSession();
});

test('requires UserInfo to identify the same low-privilege verified account', async () => {
  const f = local(async (path, response) => path === '/userinfo'
    ? Response.json({ ...await response.json(), sub: 'other' }) : response);
  await expect(runStagingSmoke(config, f.request)).rejects.toThrow(/^Staging smoke failed at UserInfo$/);
  await noSession();
});

test('rejects a still-accepted access token after logout', async () => {
  let lookups = 0;
  const f = local((path, response) => path === '/userinfo' && ++lookups === 2 ? Response.json({}) : response);
  await expect(runStagingSmoke(config, f.request)).rejects.toThrow(/^Staging smoke failed at revocation$/);
  await noSession();
});
