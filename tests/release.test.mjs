import { expect, test, vi } from 'vitest';
import { checkSSO, release } from '../scripts/release.mjs';

const status = ['deployments', 'status', '--json'];
const info = ['d1', 'time-travel', 'info', 'DB', '--json'];
const migrate = ['d1', 'migrations', 'apply', 'DB', '--remote'];
const deploy = ['deploy', '--keep-vars'];
const rollback = ['rollback', 'old', '--message', 'Automatic Worker rollback after failed release', '--yes'];
const deployment = { versions: [{ version_id: 'old', percentage: 100 }] };
const preflight = [[status, deployment], [info, { bookmark: 'before' }]];

function fixture(commands, ...checks) {
  const record = vi.fn();
  const run = vi.fn(args => {
    const [expected, result] = commands.shift() ?? [];
    expect(args).toEqual(expected);
    if (result instanceof Error) throw result;
    return JSON.stringify(result);
  });
  const check = vi.fn(async () => {
    expect(checks.length).toBeGreaterThan(0);
    const error = checks.shift();
    if (error) throw error;
  });
  return { record, run, check, release: () => release({ run, check, record }),
    verify() { expect(commands).toEqual([]); expect(checks).toEqual([]); } };
}

test('records a recovery point before the first write; migrates, deploys keeping vars, then checks SSO', async () => {
  const f = fixture([...preflight, [migrate], [deploy]], null);
  await f.release();
  f.verify();
  expect(f.record.mock.calls[0][0]).toMatch(/Worker version old; D1 bookmark before/);
  expect(f.record.mock.invocationCallOrder[0]).toBeLessThan(f.run.mock.invocationCallOrder[2]);
  expect(f.check.mock.invocationCallOrder[0]).toBeGreaterThan(f.run.mock.invocationCallOrder[3]);
  expect(f.record).toHaveBeenLastCalledWith('Release succeeded.');
});

test.each([
  ['split traffic', [[status, { versions: [{ version_id: 'a', percentage: 50 }, { version_id: 'b', percentage: 50 }] }]]],
  ['no version', [[status, { versions: [] }]]],
  ['no deployment', [[status, new Error('no deployments')]]],
  ['partial traffic', [[status, { versions: [{ version_id: 'a', percentage: 90 }] }]]],
  ['missing bookmark', [preflight[0], [info, { bookmark: ' ' }]]],
])('preflight stops without mutations: %s', async (_label, commands) => {
  const f = fixture([...commands]);
  await expect(f.release()).rejects.toThrow();
  expect(f.run).toHaveBeenCalledTimes(commands.length);
  expect(f.record).not.toHaveBeenCalled();
  f.verify();
});

test('migration failure never attempts D1 restore and reports manual D1 handling', async () => {
  const f = fixture([...preflight, [migrate, new Error('migration failed with secret-token')]]);
  await expect(f.release()).rejects.toThrow(/D1 was not restored automatically/);
  expect(f.run).toHaveBeenCalledTimes(3);
  expect(f.run.mock.calls.flat(2)).not.toContain('restore');
  expect(f.record).toHaveBeenCalledWith(expect.stringContaining('Stop writes only with an approved maintenance decision'));
  expect(f.record.mock.calls.flat().join(' ')).not.toContain('secret-token');
  f.verify();
});

test('deployment failure rolls back and verifies the previous Worker without restoring D1', async () => {
  const failed = new Error('deploy failed with secret-token');
  const f = fixture([...preflight, [migrate], [deploy, failed], [rollback], [status, deployment]], null);
  await expect(f.release()).rejects.toThrow(/D1 was not restored automatically/);
  expect(f.check).toHaveBeenCalledTimes(1);
  expect(f.run.mock.calls.flat(2)).not.toContain('restore');
  expect(f.record).toHaveBeenCalledWith('Worker version old restored to 100% of traffic.');
  expect(f.record.mock.calls.flat().join(' ')).not.toContain('secret-token');
  f.verify();
});

test('health-check failure rolls back and verifies the previous Worker without restoring D1', async () => {
  const failed = new Error('health check failed with secret-token');
  const f = fixture([...preflight, [migrate], [deploy], [rollback], [status, deployment]], failed, null);
  await expect(f.release()).rejects.toThrow(/D1 was not restored automatically/);
  expect(f.check).toHaveBeenCalledTimes(2);
  expect(f.run.mock.calls.flat(2)).not.toContain('restore');
  expect(f.record.mock.calls.flat().join(' ')).not.toContain('secret-token');
  f.verify();
});

test('Worker rollback failure remains failed, avoids D1 restore, and reports sanitized manual handling', async () => {
  const f = fixture([...preflight, [migrate], [deploy, new Error('deploy secret-token')],
    [rollback, new Error('rollback secret-token')]], null);
  await expect(f.release()).rejects.toMatchObject({ name: 'AggregateError', message: expect.stringMatching(/manual intervention/) });
  expect(f.record).toHaveBeenCalledWith(expect.stringContaining('Worker rollback failed or could not be verified'));
  expect(f.run.mock.calls.flat(2)).not.toContain('restore');
  expect(f.record.mock.calls.flat().join(' ')).not.toContain('secret-token');
  f.verify();
});

test('wrong rollback version and failed post-check are reported without leaking failure details', async () => {
  const f = fixture([...preflight, [migrate], [deploy, new Error('deploy secret-token')], [rollback],
    [status, { versions: [{ version_id: 'wrong', percentage: 100 }] }]], new Error('unhealthy secret-token'));
  await expect(f.release()).rejects.toMatchObject({ name: 'AggregateError', message: expect.stringMatching(/manual intervention/),
    errors: [expect.any(Error), expect.any(Error)] });
  expect(f.record.mock.calls.flat().join(' ')).not.toContain('secret-token');
  f.verify();
});

const issuer = 'https://sso.example.test';
const metadata = { issuer, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token',
  userinfo_endpoint: issuer + '/userinfo', jwks_uri: issuer + '/jwks.json', id_token_signing_alg_values_supported: ['RS256'] };
const key = { kty: 'RSA', alg: 'RS256', use: 'sig', kid: 'test', n: 'AQID', e: 'AQAB' };
const discoveryUrl = issuer + '/.well-known/openid-configuration';

test('SSO checks retry propagation failures and fetch only the actual public routes', async () => {
  const request = vi.fn().mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json(metadata)).mockResolvedValueOnce(Response.json({ keys: [key] }));
  const sleep = vi.fn();
  await checkSSO(issuer, { request, sleep });
  expect(request.mock.calls.map(([url]) => url)).toEqual([discoveryUrl, discoveryUrl, issuer + '/jwks.json']);
  expect(sleep).toHaveBeenCalledTimes(1);
  for (const [, init] of request.mock.calls) expect(init).toMatchObject({ redirect: 'manual', cache: 'no-store', signal: expect.any(AbortSignal) });
});

test.each([
  ['wrong issuer', { ...metadata, issuer: issuer + '/wrong' }, null],
  ['untrusted JWKS URL', { ...metadata, jwks_uri: 'https://other.example.test/jwks.json' }, null],
  ['empty JWKS', metadata, { keys: [] }],
  ['wrong algorithm', metadata, { keys: [{ ...key, alg: 'none' }] }],
  ['missing RSA exponent', metadata, { keys: [{ ...key, e: '' }] }],
  ['malformed RSA modulus', metadata, { keys: [{ ...key, n: 'not base64url!' }] }],
  ['private key data', metadata, { keys: [{ ...key, d: 'not-public' }] }],
])('SSO checks fail closed: %s', async (_label, doc, jwks) => {
  const request = vi.fn(async url => Response.json(url === discoveryUrl ? doc : jwks));
  const sleep = vi.fn();
  await expect(checkSSO(issuer, { request, sleep })).rejects.toThrow(/Unexpected SSO metadata/);
  expect(sleep).toHaveBeenCalledTimes(5);
  expect(request.mock.calls.map(([url]) => url)).toEqual(jwks ? [discoveryUrl, ...Array(6).fill(issuer + '/jwks.json')] : Array(6).fill(discoveryUrl));
});

test.each(['http://sso.example.test', issuer + '/path', issuer + '/', 'https://user@sso.example.test'])('rejects invalid ISSUER %s before probing', async invalid => {
  const request = vi.fn();
  await expect(checkSSO(invalid, { request })).rejects.toThrow(/ISSUER/);
  expect(request).not.toHaveBeenCalled();
});
