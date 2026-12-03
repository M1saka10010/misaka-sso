import { describe, expect, it, vi } from 'vitest';
import { pbkdf2Sync } from 'node:crypto';
import { bootstrap } from '../scripts/bootstrap.mjs';
import { PASSWORD_RULE } from '../src/password-policy.mjs';

const env = { WORKER_NAME: 'test-sso', CONFIRM_WORKER: 'test-sso', D1_DATABASE_NAME: 'test-db', ISSUER: 'https://sso.example.test', CLOUDFLARE_ACCOUNT_ID: 'a'.repeat(32), CLOUDFLARE_API_TOKEN: 'test', BOOTSTRAP_ADMIN_EMAIL: 'ADMIN@example.test', BOOTSTRAP_ADMIN_PASSWORD: 'Test1!ab' };
const uuid = '11111111-1111-4111-8111-111111111111';
const success = result => Response.json({ success: true, result });
const missing = () => Response.json({ success: false, errors: [{ code: 10007 }] }, { status: 404 });
function fixture(responses) {
  return { request: vi.fn(async () => { if (!responses.length) throw new Error('unexpected request'); return responses.shift(); }), configure: vi.fn(), migrate: vi.fn(), deploy: vi.fn(), check: vi.fn(), log: vi.fn() };
}
describe('first deployment', () => {
  it('creates the first owner and deploys secrets only after migration and a second Worker check', async () => {
    const f = fixture([missing(), success([]), success({ uuid, name: 'test-db' }), success([{ success: true, meta: { changes: 1 } }]), missing()]);
    await bootstrap({...env, RESEND_API_KEY:'test-mail-key'}, f);
    expect(f.configure).toHaveBeenCalledWith(uuid);
    const calls = f.request.mock.calls;
    expect(calls.map(([, options]) => options.method)).toEqual(['GET', 'GET', 'POST', 'POST', 'GET']);
    expect(calls[3][0]).toContain(`/d1/database/${uuid}/query`);
    const { params: [, email, hash] } = JSON.parse(calls[3][1].body);
    expect(email).toBe('admin@example.test');
    expect(calls[3][1].body).toContain("'owner'");
    const [scheme, iterations, salt, digest] = hash.split('$');
    expect([scheme, iterations, digest]).toEqual(['pbkdf2', '100000', pbkdf2Sync(env.BOOTSTRAP_ADMIN_PASSWORD, salt, 100000, 32, 'sha256').toString('base64url')]);
    expect(calls[3][1].body).toContain('WHERE NOT EXISTS (SELECT 1 FROM users)');
    expect(f.migrate.mock.invocationCallOrder[0]).toBeLessThan(f.request.mock.invocationCallOrder[3]);
    const secrets = f.deploy.mock.calls[0][0];
    expect(secrets.RESEND_API_KEY).toBe('test-mail-key');
    expect(JSON.parse(secrets.SIGNING_JWK).d).toBeTruthy();
    expect(secrets.CONFIG_ENCRYPTION_KEY).toMatch(/^[a-f0-9]{64}$/);
    expect(f.check).toHaveBeenCalledWith(env.ISSUER);
  });
  it.each([
    ['existing worker', [success({})]], ['existing database', [missing(), success([{ uuid }])]],
    ['authorization error', [Response.json({ success: false }, { status: 403 })]],
    ['unrecognized 404', [Response.json({ success: false, errors: [{ code: 1 }] }, { status: 404 })]],
  ])('fails closed before mutation: %s', async (_, replies) => {
    const f = fixture(replies); await expect(bootstrap(env, f)).rejects.toThrow();
    expect(f.request.mock.calls.every(([, opts]) => opts.method === 'GET')).toBe(true);
    expect(f.configure).not.toHaveBeenCalled(); expect(f.deploy).not.toHaveBeenCalled();
  });
  it.each([{ EXISTING_D1_ID: uuid }, { CONFIRM_WORKER: 'another' }])('rejects unsafe inputs before connecting', async override => {
    const f = fixture([]); await expect(bootstrap({ ...env, ...override }, f)).rejects.toThrow(); expect(f.request).not.toHaveBeenCalled();
  });
  it.each([undefined, 'Test1!a', 'no-uppercase-123', 'NO-LOWERCASE-123', 'No-Digits-At-All', 'NoSymbolsHere123', 'Aa1!' + 'a'.repeat(253)])('rejects an invalid owner password before connecting: %#', async password => {
    const f = fixture([]);
    await expect(bootstrap({ ...env, BOOTSTRAP_ADMIN_PASSWORD: password }, f)).rejects.toThrow(PASSWORD_RULE);
    expect(f.request).not.toHaveBeenCalled();
  });
  it.each([[success([{ success: true, meta: { changes: 0 } }])], [success([{ success: true, meta: { changes: 1 } }]), success({})]])('does not deploy after a conflicting write or a late Worker discovery', async (...responses) => {
    const f = fixture([missing(), success([]), success({ uuid, name: 'test-db' }), ...responses]);
    await expect(bootstrap(env, f)).rejects.toThrow(); expect(f.deploy).not.toHaveBeenCalled();
  });
});
