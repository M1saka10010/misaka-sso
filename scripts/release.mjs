import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const nonempty = value => typeof value === 'string' && value.trim().length > 0;
const base64url = value => typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value) && value.length % 4 !== 1;

function activeVersion(run) {
  const { versions } = JSON.parse(run(['deployments', 'status', '--json']));
  if (!Array.isArray(versions) || versions.length !== 1 || versions[0]?.percentage !== 100 || !nonempty(versions[0].version_id)) {
    throw new Error('Recovery requires an existing single Worker version serving 100% of traffic');
  }
  return versions[0].version_id;
}

export async function release({ run, record, check }) {
  const version = activeVersion(run);
  const { bookmark } = JSON.parse(run(['d1', 'time-travel', 'info', 'DB', '--json']));
  if (!nonempty(bookmark)) throw new Error('Missing D1 recovery bookmark');
  record(`Recovery point: Worker version ${version}; D1 bookmark ${bookmark}.`);

  let stage = 'migration';
  try {
    run(['d1', 'migrations', 'apply', 'DB', '--remote']);
    // A failed deploy command may already have shifted production traffic.
    stage = 'Worker deployment';
    run(['deploy', '--keep-vars']);
    stage = 'metadata check';
    await check();
  } catch {
    record(`Release failed during ${stage}. D1 was not restored automatically; inspect the migration state before retrying.`);
    record('Stop writes only with an approved maintenance decision, then inspect and handle D1 manually using the recorded recovery point.');

    const recoveryErrors = [];
    if (stage !== 'migration') {
      try {
        run(['rollback', version, '--message', 'Automatic Worker rollback after failed release', '--yes']);
        if (activeVersion(run) !== version) throw new Error('Worker recovery version mismatch');
        record(`Worker version ${version} restored to 100% of traffic.`);
      } catch {
        recoveryErrors.push(new Error('Worker rollback failed or could not be verified'));
        record('Worker rollback failed or could not be verified; keep writes paused and handle recovery manually.');
      }
      try {
        await check();
      } catch {
        recoveryErrors.push(new Error('Post-recovery SSO check failed'));
        record('Post-recovery SSO check failed; keep writes paused and handle recovery manually.');
      }
    }

    if (recoveryErrors.length) {
      throw new AggregateError(recoveryErrors, 'Release failed; manual intervention required');
    }
    throw new Error('Release failed; D1 was not restored automatically and manual intervention is required');
  }
  record('Release succeeded.');
}

function validateIssuer(issuer) {
  const url = new URL(issuer);
  if (url.protocol !== 'https:' || url.origin !== issuer) throw new Error('ISSUER must be a canonical HTTPS origin without a trailing slash');
}

export async function checkSSO(issuer, { request = fetch, sleep = delay } = {}) {
  validateIssuer(issuer);
  async function probe(path, validate) {
    for (let attempt = 1; ; attempt++) {
      try {
        const response = await request(issuer + path, {
          redirect: 'manual', cache: 'no-store', signal: AbortSignal.timeout(30_000),
          headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
        });
        if (response.status !== 200) {
          await response.body?.cancel();
          throw new Error(`HTTP ${response.status} for ${path}`);
        }
        // Don't include response bodies (potentially key material) in CI errors.
        const body = await response.json().catch(() => { throw new Error(`Invalid JSON for ${path}`); });
        if (!validate(body)) throw new Error(`Unexpected SSO metadata at ${path}`);
        return;
      } catch (error) {
        if (attempt === 6) throw error;
        await sleep(5_000);
      }
    }
  }
  await probe('/.well-known/openid-configuration', doc => doc?.issuer === issuer &&
    doc.jwks_uri === issuer + '/jwks.json' && doc.authorization_endpoint === issuer + '/authorize' &&
    doc.token_endpoint === issuer + '/token' && doc.userinfo_endpoint === issuer + '/userinfo' &&
    Array.isArray(doc.id_token_signing_alg_values_supported) && doc.id_token_signing_alg_values_supported.includes('RS256'));
  await probe('/jwks.json', doc => Array.isArray(doc?.keys) && doc.keys.length > 0 && doc.keys.every(key =>
    key?.kty === 'RSA' && key.alg === 'RS256' && key.use === 'sig' && nonempty(key.kid) && base64url(key.n) && base64url(key.e) &&
    !['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some(field => field in key)));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const name of ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID', 'WORKER_NAME', 'D1_DATABASE_NAME', 'D1_DATABASE_ID', 'ISSUER']) {
    if (!nonempty(process.env[name])) throw new Error(`Missing ${name}`);
  }
  const { ISSUER } = process.env;
  validateIssuer(ISSUER);
  await release({
    run(args) {
      try {
        return execFileSync('./node_modules/.bin/wrangler', [...args, '--config', 'wrangler.jsonc'], {
          encoding: 'utf8', env: { ...process.env, CI: 'true' }, stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 300_000, maxBuffer: 10 * 1024 * 1024,
        });
      } catch (error) {
        throw new Error(`Wrangler ${args.join(' ')} failed (${error.code ?? error.signal ?? error.status})`);
      }
    },
    check: () => checkSSO(ISSUER),
    record(message) {
      console.log(message);
      if (process.env.GITHUB_STEP_SUMMARY) {
        try { appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${message}\n\n`); }
        catch { console.warn('Could not write GitHub step summary; see release log.'); }
      }
    },
  });
}
