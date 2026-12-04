import { isStrongPassword, PASSWORD_RULE, NEW_PASSWORD_ATTRS } from './password-policy.mjs';
import { equal, hash, passwordHash, random } from './crypto';
import type { Env } from './index';
import { sendMail, type MailEnv } from './mail';
import { renderPage, escape, safeReturnTo, passwordStrength } from './ui';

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
  ? 'u.email_verified_at IS NULL' : "u.email_verified_at IS NOT NULL AND u.password_hash LIKE 'pbkdf2$%'";
const confirmPath = (purpose: EmailPurpose) => purpose === 'verify_email' ? '/verify-email' : '/reset-password';
const title = (purpose: EmailPurpose) => purpose === 'verify_email' ? '验证邮箱' : '重置密码';
const verificationCooldown = 120;

export async function verificationEmailCoolingDown(e:Env,userId:string):Promise<boolean> {
  return Boolean(await e.DB.prepare("SELECT 1 FROM account_action_tokens WHERE user_id=? AND purpose='verify_email' AND issued_at>unixepoch()-? AND expires_at>unixepoch()").bind(userId,verificationCooldown).first());
}

/** Callers handling public requests must rate limit before scheduling this work. Returns true only when a message was sent. */
export async function sendRecoveryEmail(e: RecoveryEnv, purpose: EmailPurpose, address: string, returnTo = ''): Promise<boolean> {
  const email = address.trim().toLowerCase();
  const continuation = safeReturnTo(returnTo);
  if (email.length > 254 || !emailFormat.test(email)) return false;
  const token = random(), digest = await hash(token);
  const recipient = await e.DB.prepare(`INSERT INTO account_action_tokens
    (token_hash,purpose,user_id,user_version,email_snapshot,issued_at,expires_at)
    SELECT ?,?,u.id,u.auth_version,u.email,unixepoch(),unixepoch()+? FROM users u
    WHERE u.email=? AND u.disabled=0 AND ${eligible(purpose)}
    ON CONFLICT(user_id,purpose) DO UPDATE SET token_hash=excluded.token_hash,user_version=excluded.user_version,
      email_snapshot=excluded.email_snapshot,issued_at=excluded.issued_at,expires_at=excluded.expires_at
    WHERE account_action_tokens.purpose!='verify_email' OR account_action_tokens.issued_at<=unixepoch()-?
      OR account_action_tokens.expires_at<=unixepoch()
    RETURNING email_snapshot`).bind(digest, purpose, purpose === 'verify_email' ? 3600 : 900, email,verificationCooldown).first<string>('email_snapshot');
  if (!recipient) return false;
  const link = new URL(confirmPath(purpose), e.ISSUER);
  link.searchParams.set('token', token);
  if (continuation) link.searchParams.set('return_to', continuation);
  try {
    await sendMail(e, {to: recipient, subject: 'Misaka SSO · ' + title(purpose),
      text: `请打开以下链接${title(purpose)}：\n${link.href}\n如果不是你本人发起，请忽略此邮件，不要确认或转发链接。`});
    return true;
  } catch (err) {
    await e.DB.prepare('DELETE FROM account_action_tokens WHERE token_hash=?').bind(digest).run();
    throw err;
  }
}

// Audit before changing the user: the password-change trigger deletes the token.
async function consume(e: RecoveryEnv, purpose: EmailPurpose, token: string, password: string): Promise<boolean> {
  const digest = await hash(token);
  const verify = purpose === 'verify_email';
  const actualPurpose = verify ? purpose : await e.DB.prepare(`SELECT purpose FROM account_action_tokens
    WHERE token_hash=? AND purpose='reset_email' AND expires_at>unixepoch()`)
    .bind(digest).first<'reset_email'>('purpose');
  if (!actualPurpose) return false;
  const condition = `u.email=t.email_snapshot AND ${eligible(actualPurpose)}`;
  const target = `SELECT u.id FROM account_action_tokens t JOIN users u ON u.id=t.user_id
    WHERE t.token_hash=? AND t.purpose=? AND t.expires_at>unixepoch() AND u.disabled=0
    AND u.auth_version=t.user_version AND ${condition}`;
  const guard = crypto.randomUUID();
  try {
    await e.DB.batch([
      e.DB.prepare(`INSERT INTO write_guards(id,authorized) VALUES(?, EXISTS(${target}))`).bind(guard, digest, actualPurpose),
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
      h.waitUntil(sendRecoveryEmail(e, purpose, email, returnTo).then(()=>{}));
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
