import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isStrongPassword, PASSWORD_RULE } from '../src/password-policy.mjs';
import { checkSSO } from './release.mjs';

export async function bootstrap(env, { request = fetch, configure, migrate, deploy, check = checkSSO, log = console.log }) {
  const { WORKER_NAME: worker, D1_DATABASE_NAME: name, ISSUER: issuer, CLOUDFLARE_ACCOUNT_ID: account,
    CLOUDFLARE_API_TOKEN: token, BOOTSTRAP_ADMIN_PASSWORD: password, RESEND_API_KEY: resendKey } = env;
  const email = env.BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(worker ?? '') || env.CONFIRM_WORKER !== worker) throw new Error('Confirm the exact production Worker name');
  if (env.EXISTING_D1_ID || !/^[\w-]{1,64}$/.test(name ?? '')) throw new Error('Bootstrap requires a new database name and no configured D1_DATABASE_ID');
  if (!/^[\da-f]{32}$/i.test(account ?? '') || !token) throw new Error('Missing Cloudflare credentials or invalid account ID');
  if (new URL(issuer).origin !== issuer || !issuer.startsWith('https://')) throw new Error('Set ISSUER to the canonical HTTPS origin');
  if (!email || !/^[^\s@]+@[^\s@]+$/.test(email) || email.length > 254) throw new Error('Check the bootstrap administrator email');
  if (!isStrongPassword(password)) throw new Error(`BOOTSTRAP_ADMIN_PASSWORD: ${PASSWORD_RULE}`);

  async function api(path, body, allowMissingWorker = false) {
    const response = await request(`https://api.cloudflare.com/client/v4/accounts/${account}/${path}`, {
      method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(30000),
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body),
    });
    const data = await response.json();
    if (allowMissingWorker && response.status === 404 && data.success === false && data.errors?.length === 1 && data.errors[0].code === 10007) return null;
    if (!response.ok || data.success !== true || data.result == null) throw new Error(`Cloudflare API request failed (HTTP ${response.status}); check account, permissions and resource status`);
    return data.result;
  }
  async function requireNewWorker() {
    if (await api(`workers/scripts/${worker}/settings`, undefined, true) !== null) throw new Error('Worker already exists; refusing to deploy');
  }
  await requireNewWorker();
  const databases = await api(`d1/database?name=${encodeURIComponent(name)}`);
  if (!Array.isArray(databases) || databases.length) throw new Error('Database found or could not confirm absence; refusing to initialize');
  const db = await api('d1/database', { name });
  if (db.name !== name || !/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(db.uuid ?? '')) throw new Error('Unexpected D1 creation response; inspect Cloudflare before retrying');
  log('Created D1. Keep it on failure; obtain its ID from the Cloudflare dashboard for subsequent Deploy runs.');
  configure(db.uuid);
  migrate();
  const salt = randomBytes(32).toString('base64url');
  const hash = `pbkdf2$100000$${salt}$${pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('base64url')}`;
  const inserted = await api(`d1/database/${db.uuid}/query`, {
    sql: "INSERT INTO users(id,email,name,username,nickname,role,password_hash) SELECT ?,?,'Admin','admin','Admin','owner',? WHERE NOT EXISTS (SELECT 1 FROM users)",
    params: [randomUUID(), email, hash],
  });
  if (inserted[0]?.success !== true || inserted[0]?.meta?.changes !== 1) throw new Error('Could not confirm creation of the first administrator');
  await requireNewWorker();
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  deploy({ SIGNING_JWK: JSON.stringify(privateKey.export({ format: 'jwk' })), CONFIG_ENCRYPTION_KEY: randomBytes(32).toString('hex'), ...(resendKey ? { RESEND_API_KEY: resendKey } : {}) });
  await check(issuer);
  log('Bootstrap complete. Configure the D1_DATABASE_ID Environment Secret, then use Deploy.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (existsSync('wrangler.jsonc')) throw new Error('Run bootstrap only in a clean checkout');
  const env = { ...process.env };
  delete env.BOOTSTRAP_ADMIN_PASSWORD;
  delete env.RESEND_API_KEY;
  const run = (bin, args, extraEnv = {}) => execFileSync(bin, args, { env: { ...env, ...extraEnv }, stdio: 'inherit' });
  await bootstrap(process.env, {
    configure(id) {
      if (env.GITHUB_ACTIONS === 'true') console.log(`::add-mask::${id}`);
      run(process.execPath, ['scripts/release-config.mjs'], { D1_DATABASE_ID: id });
    },
    migrate: () => run('./node_modules/.bin/wrangler', ['d1', 'migrations', 'apply', 'DB', '--remote']),
    deploy(secrets) {
      const dir = mkdtempSync(join(tmpdir(), 'sso-bootstrap-'));
      try {
        const file = join(dir, 'secrets.json');
        writeFileSync(file, JSON.stringify(secrets), { mode: 0o600, flag: 'wx' });
        run('./node_modules/.bin/wrangler', ['deploy', '--keep-vars', '--strict', '--secrets-file', file]);
      } finally { rmSync(dir, { recursive: true, force: true }); }
    },
  });
}
