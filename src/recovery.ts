import { isStrongPassword, PASSWORD_RULE, NEW_PASSWORD_ATTRS } from './password-policy.mjs';
import { equal, hash, passwordHash, random } from './crypto';
import type { Env } from './index';
import { sendMail, type MailEnv } from './mail';
import { renderPage, escape, safeReturnTo, passwordStrength } from './ui';
import { providers } from './providers';
import { resolveProviders } from './providers/config';
import { hasDuplicateParameters } from './parameters';
import { tooManyAttempts } from './rate-limit';

export type EmailPurpose = 'verify_email' | 'reset_email';
type RecoveryEnv = Env & MailEnv;
export interface RecoveryHelpers {
  cookie(r: Request, e: Env, kind: string): string;
  setCookie(res: Response, e: Env, kind: string, value: string, age: number): void;
  form(r: Request, max?: number): Promise<URLSearchParams>;
  limited(e: Env, key: string, max: number): Promise<boolean>;
  waitUntil(work: Promise<void>): void;
}

export function isEmailVerified(user: { email_verified_at?: number | null }): boolean {
  return typeof user.email_verified_at === 'number';
}

const tokenFormat = /^[A-Za-z0-9_-]{43}$/;
const emailFormat = /^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/;
const eligible = (purpose: EmailPurpose) => purpose === 'verify_email'
  ? 'u.email_verified_at IS NULL' : "u.email_verified_at IS NOT NULL AND u.password_hash != '!'";
const confirmPath = (purpose: EmailPurpose) => purpose === 'verify_email' ? '/verify-email' : '/reset-password';
const title = (purpose: EmailPurpose) => purpose === 'verify_email' ? '验证邮箱' : '重置密码';

/** Callers handling public requests must rate limit before scheduling this work. */
export async function sendRecoveryEmail(e: RecoveryEnv, purpose: EmailPurpose, address: string, returnTo = ''): Promise<void> {
  const email = address.trim().toLowerCase();
  const continuation = safeReturnTo(returnTo);
  if (email.length > 254 || !emailFormat.test(email)) return;
  const token = random(), digest = await hash(token);
  const recipient = await e.DB.prepare(`INSERT INTO account_action_tokens
    (token_hash,purpose,user_id,user_version,email_snapshot,issued_at,expires_at)
    SELECT ?,?,u.id,u.auth_version,u.email,unixepoch(),unixepoch()+? FROM users u
    WHERE u.email=? AND u.disabled=0 AND ${eligible(purpose)}
    ON CONFLICT(user_id,purpose) DO UPDATE SET token_hash=excluded.token_hash,user_version=excluded.user_version,
      email_snapshot=excluded.email_snapshot,issued_at=excluded.issued_at,expires_at=excluded.expires_at
    RETURNING email_snapshot`).bind(digest, purpose, purpose === 'verify_email' ? 3600 : 900, email).first<string>('email_snapshot');
  if (!recipient) return;
  const link = new URL(confirmPath(purpose), e.ISSUER);
  link.searchParams.set('token', token);
  if (continuation) link.searchParams.set('return_to', continuation);
  try {
    await sendMail(e, {to: recipient, subject: 'Misaka SSO · ' + title(purpose),
      text: `请打开以下链接${title(purpose)}：\n${link.href}\n如果不是你本人发起，请忽略此邮件，不要确认或转发链接。`});
  } catch (err) {
    await e.DB.prepare('DELETE FROM account_action_tokens WHERE token_hash=?').bind(digest).run();
    throw err;
  }
}

const githubGeneration = `COALESCE((SELECT generation FROM provider_generations WHERE provider='github'),0)`;
const githubEnabled = `NOT EXISTS (SELECT 1 FROM provider_configs WHERE provider='github' AND enabled=0)`;
// The row must still identify the same legacy account, not just the same GitHub subject.
const currentBinding = (row: 't' | 's') => `${row}.provider='github' AND ${row}.provider_generation=${githubGeneration} AND ${githubEnabled}
  AND EXISTS (SELECT 1 FROM users u JOIN identities i ON i.user_id=u.id WHERE u.id=${row}.user_id
    AND u.disabled=0 AND u.password_hash='!' AND u.auth_version=${row}.user_version AND i.provider='github' AND i.subject=${row}.subject)`;

// Audit before changing the user: the password-change trigger deletes the token.
async function consume(e: RecoveryEnv, purpose: EmailPurpose, token: string, password: string): Promise<boolean> {
  const digest = await hash(token);
  const verify = purpose === 'verify_email';
  const actualPurpose = verify ? purpose : await e.DB.prepare(`SELECT purpose FROM account_action_tokens
    WHERE token_hash=? AND purpose IN ('reset_email','reset_github') AND expires_at>unixepoch()`)
    .bind(digest).first<'reset_email' | 'reset_github'>('purpose');
  if (!actualPurpose) return false;
  let condition: string;
  if (actualPurpose === 'reset_github') {
    e = await resolveProviders(e);
    if (!providers.get('github')!.enabled(e)) return false;
    condition = `t.provider_generation=? AND ${currentBinding('t')}`;
  } else {
    condition = `u.email=t.email_snapshot AND ${eligible(actualPurpose)}`;
  }
  const target = `SELECT u.id FROM account_action_tokens t JOIN users u ON u.id=t.user_id
    WHERE t.token_hash=? AND t.purpose=? AND t.expires_at>unixepoch() AND u.disabled=0
    AND u.auth_version=t.user_version AND ${condition}`;
  const guard = crypto.randomUUID();
  try {
    await e.DB.batch([
      e.DB.prepare(`INSERT INTO write_guards(id,authorized) VALUES(?, EXISTS(${target}))`).bind(guard, digest, actualPurpose,
        ...(actualPurpose === 'reset_github' ? [e.GITHUB_CONFIG_GENERATION!] : [])),
      e.DB.prepare(`INSERT INTO security_events(actor_id,target_id,action,outcome,created_at)
        SELECT user_id,user_id,?,'success',unixepoch() FROM account_action_tokens WHERE token_hash=?`)
        .bind(verify ? 'email:verify' : 'password:' + actualPurpose, digest),
      e.DB.prepare(`UPDATE users SET ${verify ? 'email_verified_at=unixepoch()' : 'password_hash=?'}
        WHERE id=(SELECT user_id FROM account_action_tokens WHERE token_hash=?)`)
        .bind(...(verify ? [] : [await passwordHash(password, random())]), digest),
      e.DB.prepare('DELETE FROM account_action_tokens WHERE token_hash=?').bind(digest),
      e.DB.prepare('DELETE FROM write_guards WHERE id=?').bind(guard),
    ]);
    return true;
  } catch (err) {
    if (String(err).includes('CHECK constraint failed: admin_write_authorized')) return false;
    throw err;
  }
}

function page(e:RecoveryEnv,heading: string, body: string, status = 200) {
  const response = renderPage(heading, body, {layout: 'auth', status, siteTitle:e.SITE_TITLE});
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('Referrer-Policy', 'origin');
  return response;
}
const home = '<p class="footer-note"><a href="/">返回登录页</a></p>';
const homeFor = (returnTo: string) => '<p class="footer-note"><a href="' + escape(returnTo || '/') + '">返回登录页</a></p>';
const invalidLink = (e:RecoveryEnv) => page(e,'链接无效', '<p>链接无效或已过期，请重新申请。</p>' + home, 400);

const githubPath = '/providers/github/recovery';
const githubCallback = '/providers/github/callback'; // The OAuth App already uses this single registered redirect URI.
const githubCookie = 'github_recovery';
const githubCsrf = 'github_recovery_csrf';
const githubHeading = 'GitHub 账户恢复';
const go = (location: string) => new Response(null, {status: 302, headers: {
  Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
}});

async function githubRecovery(r: Request, e: RecoveryEnv, h: RecoveryHelpers, url: URL): Promise<Response> {
  const path = url.pathname, provider = providers.get('github')!;
  if (!provider.enabled(e)) return page(e,githubHeading, '<p>GitHub 恢复当前不可用。</p>' + home, 404);
  const generation = e.GITHUB_CONFIG_GENERATION!, callback = e.ISSUER + githubCallback;
  if (path === githubPath && r.method === 'GET') {
    const csrf = random();
    const res = page(e,githubHeading, `<p>如果你的账户只绑定过 GitHub、尚无本地密码，请使用原先绑定的 GitHub 账户验证身份。</p>
      <form method="post" action="${githubPath}/start"><input type="hidden" name="csrf" value="${csrf}">
      <label>本地账户 ID 或用户名（不是邮箱）<input name="user_id" autocomplete="username" maxlength="128" required></label>
      <button>前往 GitHub 验证</button></form>${home}`);
    h.setCookie(res, e, githubCsrf, csrf, 600);
    return res;
  }
  if (path === githubPath + '/start' && r.method === 'POST') {
    if (r.headers.get('Origin') !== e.ISSUER) return page(e,githubHeading, '<p>请求来源无效。</p>', 403);
    const p = await h.form(r), csrf = h.cookie(r, e, githubCsrf);
    if (!csrf || !equal(csrf, p.get('csrf') || '')) return page(e,githubHeading, '<p>请重新打开恢复页面。</p>', 403);
    const id = (p.get('user_id') || '').trim();
    if (!id || id.length > 128 || id.includes('@')) return page(e,githubHeading, '<p>请输入本地账户 ID 或用户名。</p>', 400);
    if (await h.limited(e, 'github-recovery-ip:' + (r.headers.get('CF-Connecting-IP') || 'local'), 30)) return tooManyAttempts(900,r,e.SITE_TITLE);
    const state = 'recovery.' + random(), browser = random();
    await e.DB.prepare(`WITH candidates AS (SELECT id,auth_version,disabled,password_hash FROM users WHERE id=? OR username=? COLLATE NOCASE)
        INSERT INTO github_recovery_states(token_hash,browser_hash,user_id,user_version,provider,subject,provider_generation,issued_at,expires_at)
        SELECT ?,?,u.id,u.auth_version,i.provider,i.subject,?,unixepoch(),unixepoch()+600 FROM candidates u JOIN identities i ON i.user_id=u.id
        WHERE (SELECT COUNT(*) FROM candidates)=1 AND u.disabled=0 AND u.password_hash='!' AND i.provider='github'
        AND ${githubGeneration}=? AND ${githubEnabled}`)
        .bind(id, id, await hash(state), await hash(browser), generation, generation).run();
    // Do not disclose whether this local identifier has a recoverable GitHub binding.
    const res = go(provider.authorize(e, callback, state, 'recovery'));
    h.setCookie(res, e, githubCookie, browser, 600);
    return res;
  }
  if (r.method !== 'GET' || (path !== githubCallback && path !== githubPath + '/callback')) {
    return new Response(null, {status: 405, headers: {Allow: path.endsWith('/start') ? 'POST' : 'GET'}});
  }
  const state = url.searchParams.get('state') || '', browser = h.cookie(r, e, githubCookie);
  if (hasDuplicateParameters(url.searchParams) || !/^recovery\.[A-Za-z0-9_-]{43}$/.test(state) || !tokenFormat.test(browser)) return invalidLink(e);
  const stateHash = await hash(state);
  const claimed = await e.DB.prepare(`UPDATE github_recovery_states AS s SET claimed_at=unixepoch()
    WHERE token_hash=? AND browser_hash=? AND claimed_at IS NULL AND expires_at>unixepoch()
    AND provider_generation=? AND ${currentBinding('s')} RETURNING subject`)
    .bind(stateHash, await hash(browser), generation).first<string>('subject');
  const code = url.searchParams.get('code');
  if (!claimed || !code || url.searchParams.has('error')) return invalidLink(e);
  let subject: string;
  try { ({subject} = await provider.exchange(e, callback, code, 'recovery')); }
  catch { return page(e,githubHeading, '<p>GitHub 验证失败，请重新发起恢复。</p>' + home, 502); }
  if (subject !== claimed) return invalidLink(e);
  const token = random();
  const [created] = await e.DB.batch([
    e.DB.prepare(`INSERT INTO account_action_tokens(token_hash,purpose,user_id,user_version,provider,subject,provider_generation,issued_at,expires_at)
      SELECT ?,'reset_github',s.user_id,s.user_version,s.provider,s.subject,s.provider_generation,unixepoch(),unixepoch()+900
      FROM github_recovery_states s WHERE s.token_hash=? AND s.claimed_at IS NOT NULL AND s.expires_at>unixepoch()
      AND s.subject=? AND s.provider_generation=? AND ${currentBinding('s')}
      ON CONFLICT(user_id,purpose) DO UPDATE SET token_hash=excluded.token_hash,user_version=excluded.user_version,
        subject=excluded.subject,provider_generation=excluded.provider_generation,issued_at=excluded.issued_at,expires_at=excluded.expires_at
      RETURNING token_hash`).bind(await hash(token), stateHash, subject, generation),
    e.DB.prepare('DELETE FROM github_recovery_states WHERE token_hash=?').bind(stateHash),
  ]);
  if (!created.results.length) return invalidLink(e);
  const res = go('/reset-password?token=' + token);
  h.setCookie(res, e, githubCookie, '', 0);
  return res;
}

function recoveryForm(e:RecoveryEnv,heading: string, path: string, kind: string, csrf: string, token: string | null, returnTo: string, email = '', message = '', field = '', status = 200) {
  const error = (name: string) => field === name ? ' aria-invalid="true" aria-describedby="recovery-' + name + '-error"' : '';
  const errorText = (name: string) => field === name ? '<span class="field-error" id="recovery-' + name + '-error">' + escape(message) + '</span>' : '';
  const fields = token === null
    ? '<label class="field" for="recovery-email">邮箱<input id="recovery-email" type="email" name="email" value="' + escape(email) + '" maxlength="254" autocomplete="email" required' + error('email') + '></label>' + errorText('email')
    : '<input type="hidden" name="token" value="' + escape(token) + '">' + (purposeFor(path) === 'verify_email'
      ? '<p class="muted">仅当你本人创建或使用此账号时才确认验证。</p>'
      : '<p class="muted" id="recovery-password-policy">' + PASSWORD_RULE + '</p><label class="field" for="recovery-password">新密码<input id="recovery-password" type="password" name="password" ' + NEW_PASSWORD_ATTRS + ' data-password-input aria-describedby="recovery-password-policy' + (field === 'password' ? ' recovery-password-error' : '') + '"' + (field === 'password' ? ' aria-invalid="true"' : '') + '></label>' + errorText('password') + '<label class="field" for="recovery-confirm">确认新密码<input id="recovery-confirm" type="password" name="confirm_password" ' + NEW_PASSWORD_ATTRS + error('confirm_password') + '></label>' + errorText('confirm_password') + passwordStrength('recovery-password'));
  const response = page(e,heading, '<section><p class="muted">' + (token === null ? '输入邮箱后，我们会发送一封包含下一步操作的邮件。' : '请按页面提示完成操作。') + '</p>' + (message ? '<p class="notice error" role="alert">' + escape(message) + '</p>' : '') + '<form method="post" action="' + path + '"><input type="hidden" name="csrf" value="' + escape(csrf) + '">' + (returnTo ? '<input type="hidden" name="return_to" value="' + escape(returnTo) + '">' : '') + fields + '<button type="submit">' + (token === null ? '发送邮件' : '确认' + heading) + '</button></form>' + homeFor(returnTo) + '</section>' + (token !== null && purposeFor(path) !== 'verify_email' ? '<script src="/assets/account.js" defer></script>' : ''), status);
  return response;
}
function purposeFor(path: string): EmailPurpose { return path === '/verify-email' ? 'verify_email' : 'reset_email'; }

export async function recovery(r: Request, e: RecoveryEnv, h: RecoveryHelpers): Promise<Response | null> {
  const url = new URL(r.url), path = url.pathname;
  // Social states contain only base64url characters, never a period. Do not route by cookie presence.
  if ([githubPath, githubPath + '/start', githubPath + '/callback'].includes(path) ||
      (path === githubCallback && url.searchParams.get('state')?.startsWith('recovery.'))) {
    return githubRecovery(r, e, h, url);
  }
  if (!['/verify-email', '/forgot-password', '/reset-password'].includes(path)) return null;
  if (url.origin !== e.ISSUER) return page(e,'请求无效', '<p>服务地址不匹配。</p>', 400);
  const purpose = purposeFor(path);
  const kind = path.slice(1).replace(/-/g, '_') + '_csrf';
  const heading = path === '/forgot-password' ? '找回密码' : title(purpose);
  if (r.method === 'GET') {
    const token = url.searchParams.get('token');
    if (url.searchParams.getAll('token').length > 1 || (token !== null && (!tokenFormat.test(token) || path === '/forgot-password')) ||
        (token === null && path === '/reset-password')) return invalidLink(e);
    const returnTo = safeReturnTo(url.searchParams.get('return_to'));
    if (token === null && path === '/verify-email') return page(e,'验证邮箱','<p>请使用注册邮箱和密码登录。若邮箱尚未验证，系统会重新发送验证邮件。</p>' + homeFor(returnTo));
    const csrf = random();
    const response = recoveryForm(e,heading, path, kind, csrf, token, returnTo);
    h.setCookie(response, e, kind, csrf, 600);
    return response;
  }
  if (r.method !== 'POST') return new Response(null, {status: 405, headers: {Allow: 'GET, POST'}});
  if (r.headers.get('Origin') !== e.ISSUER) return page(e,heading, '<p class="notice error" role="alert">请求来源无效，请从本站页面重新提交。</p>' + home, 403);
  let p: URLSearchParams;
  try { p = await h.form(r); } catch (err) {
    if (err instanceof Error && err.message === 'bad_form') return page(e,heading, '<p class="notice error" role="alert">表单格式无效，请重新填写。</p>' + home, 400);
    throw err;
  }
  const csrf = h.cookie(r, e, kind);
  const returnTo = safeReturnTo(p.get('return_to'));
  if (!csrf || !equal(csrf, p.get('csrf') || '')) return page(e,heading, '<p class="notice error" role="alert">表单已失效，请重新打开页面。</p>' + homeFor(returnTo), 403);
  if (path === '/verify-email' && !p.has('token')) return page(e,'验证邮箱','<p>请返回登录页，使用注册邮箱和密码登录以重新发送验证邮件。</p>' + homeFor(returnTo),400);
  if (await h.limited(e, 'recovery-ip:' + (r.headers.get('CF-Connecting-IP') || 'local'), 30)) {
    const response = page(e,heading, '<p class="notice warning" role="alert">请求过于频繁，请在 15 分钟后重试。</p>' + homeFor(returnTo), 429);
    response.headers.set('Retry-After', '900');
    return response;
  }
  const token = p.get('token');
  if (token === null && path !== '/reset-password') {
    const email = (p.get('email') || '').trim().toLowerCase();
    if (email.length > 254 || !emailFormat.test(email)) {
      const response = recoveryForm(e,heading, path, kind, csrf, null, returnTo, email, '请输入有效的邮箱地址。', 'email', 400);
      h.setCookie(response, e, kind, csrf, 600);
      return response;
    }
    if (!await h.limited(e, 'recovery-email:' + purpose + ':' + email, 3)) {
      h.waitUntil(sendRecoveryEmail(e, purpose, email, returnTo));
    }
    return page(e,heading, '<p class="notice success" role="status">如果此邮箱符合条件，我们会向它发送邮件。请检查收件箱和垃圾邮件文件夹。</p>' + homeFor(returnTo));
  }
  if (!token || !tokenFormat.test(token) || path === '/forgot-password') return invalidLink(e);
  const password = p.get('password') || '';
  if (purpose === 'reset_email' && !isStrongPassword(password)) {
    const response = recoveryForm(e,heading, path, kind, csrf, token, returnTo, '', PASSWORD_RULE, 'password', 400);
    h.setCookie(response, e, kind, csrf, 600);
    return response;
  }
  if (purpose === 'reset_email' && password !== p.get('confirm_password')) {
    const response = recoveryForm(e,heading, path, kind, csrf, token, returnTo, '', '两次输入的新密码不一致。', 'confirm_password', 400);
    h.setCookie(response, e, kind, csrf, 600);
    return response;
  }
  if (!await consume(e, purpose, token, password)) return invalidLink(e);
  const response = page(e,heading, '<p class="notice success" role="status">' + (purpose === 'verify_email' ? '邮箱已验证，请重新登录。' : '密码已重置，原有会话已失效。请使用新密码重新登录。') + '</p>' + homeFor(returnTo));
  h.setCookie(response, e, kind, '', 0);
  return response;
}
