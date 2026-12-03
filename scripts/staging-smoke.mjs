import { createHash, randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { createLocalJWKSet, jwtVerify } from 'jose';

const random = () => randomBytes(32).toString('base64url');
const present = value => typeof value === 'string' && value.trim().length > 0;
const check = ok => { if (!ok) throw new Error(); };

function cookie(response, name) {
  const entries = response.headers.getSetCookie().filter(line => line.startsWith(name + '='));
  check(entries.length === 1);
  const value = entries[0].slice(name.length + 1).split(';')[0];
  check(/^[\w-]+$/.test(value));
  return value;
}

export async function runStagingSmoke({ issuer, confirmation, clientId, redirectUri, email, password }, request = fetch) {
  let stage = 'configuration';
  try {
    check([issuer, clientId, redirectUri, email, password].every(present) && confirmation === issuer);
    const origin = new URL(issuer), callback = new URL(redirectUri);
    check(origin.protocol === 'https:' && origin.origin === issuer);
    // Use a dedicated query-free callback; never visit it or any URL returned by the server.
    check(callback.protocol === 'https:' && !callback.username && !callback.password &&
      callback.origin + callback.pathname === redirectUri);

    const call = (path, init = {}) => request(issuer + path, {
      ...init, redirect: 'manual', cache: 'no-store', signal: AbortSignal.timeout(15_000),
    });
    async function json(path, init) {
      const response = await call(path, init);
      check(response.status === 200);
      return response.json();
    }
    const form = (fields, headers = {}) => ({ method: 'POST', headers,
      body: new URLSearchParams(fields) });

    stage = 'discovery';
    const doc = await json('/.well-known/openid-configuration');
    check(doc.issuer === issuer && doc.authorization_endpoint === issuer + '/authorize' &&
      doc.token_endpoint === issuer + '/token' && doc.userinfo_endpoint === issuer + '/userinfo' &&
      doc.jwks_uri === issuer + '/jwks.json');
    stage = 'public keys';
    const jwks = await json('/jwks.json');
    check(Array.isArray(jwks.keys) && jwks.keys.length && jwks.keys.every(k =>
      k?.kty === 'RSA' && k.alg === 'RS256' && k.use === 'sig' && present(k.kid) && present(k.n) && present(k.e) &&
      !['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some(f => f in k)));

    stage = 'authorization';
    const state = random(), nonce = random(), verifier = random();
    const authorization = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: redirectUri,
      scope: 'openid email profile', state, nonce, code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update(verifier).digest('base64url') }).toString();
    const page = await call('/authorize?' + authorization);
    check(page.status === 200);
    const csrfName = '__Host-sso_csrf', sessionName = '__Host-sso_session';
    const csrf = cookie(page, csrfName);
    await page.body?.cancel();
    stage = 'login';
    const login = await call('/login', form({ csrf, authorization, email, password }, {
      Origin: issuer, Cookie: csrfName + '=' + csrf,
    }));
    const session = sessionName + '=' + cookie(login, sessionName);
    let bearer;
    try {
      check(login.status === 302);
      stage = 'callback';
      const location = login.headers.get('Location');
      check(location?.startsWith(redirectUri + '?') && !location.includes('#'));
      const params = new URL(location).searchParams;
      check(params.size === 3 && params.get('state') === state && params.get('iss') === issuer && present(params.get('code')));

      stage = 'token exchange';
      const tokens = await json('/token', form({ grant_type: 'authorization_code', client_id: clientId,
        redirect_uri: redirectUri, code: params.get('code'), code_verifier: verifier }));
      check(tokens.token_type === 'Bearer' && present(tokens.access_token) && present(tokens.id_token));
      stage = 'ID token';
      const { payload } = await jwtVerify(tokens.id_token, createLocalJWKSet(jwks), {
        issuer, audience: clientId, algorithms: ['RS256'], typ: 'JWT', requiredClaims: ['sub', 'iat', 'exp', 'nonce'],
      });
      const correctAccount = claims => claims.role === 'user' && claims.email_verified === true && claims.email === email;
      check(payload.aud === clientId && present(payload.sub) && payload.nonce === nonce && correctAccount(payload));
      stage = 'UserInfo';
      bearer = { headers: { Authorization: 'Bearer ' + tokens.access_token } };
      const info = await json('/userinfo', bearer);
      check(info.sub === payload.sub && correctAccount(info));
    } finally {
      const previous = stage;
      stage = 'logout (session cleanup not confirmed)';
      const home = await call('/', { headers: { Cookie: session } });
      check(home.status === 200);
      const csrf = cookie(home, csrfName);
      await home.body?.cancel();
      const logout = await call('/logout', form({ csrf }, { Origin: issuer, Cookie: session + '; ' + csrfName + '=' + csrf }));
      check(logout.status === 302 && logout.headers.get('Location') === issuer + '/');
      stage = previous;
    }
    stage = 'revocation';
    const revoked = await call('/userinfo', bearer);
    check(revoked.status === 401 && (await revoked.json()).error === 'invalid_token');
  } catch {
    // Fetch/URL/JOSE errors may include inputs or key material; expose only the fixed stage name.
    throw new Error('Staging smoke failed at ' + stage);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const env = process.env;
    if (env.CI || env.GITHUB_ACTIONS || env.NODE_ENV === 'production' || env.NODE_TLS_REJECT_UNAUTHORIZED === '0' ||
        process.argv.length !== 4 || process.argv[2] !== '--confirm-staging') {
      throw new Error('Run manually with --confirm-staging <authorized HTTPS staging issuer>');
    }
    await runStagingSmoke({ issuer: env.STAGING_ISSUER, confirmation: process.argv[3],
      clientId: env.STAGING_CLIENT_ID, redirectUri: env.STAGING_REDIRECT_URI,
      email: env.STAGING_TEST_EMAIL, password: env.STAGING_TEST_PASSWORD });
    console.log('Staging OIDC smoke passed.');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
