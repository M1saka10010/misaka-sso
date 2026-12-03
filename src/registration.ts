import { isStrongPassword, PASSWORD_RULE, NEW_PASSWORD_ATTRS } from './password-policy.mjs';
import { equal, passwordHash, random } from './crypto';
import type { Env } from './index';
import { escape, renderPage, safeReturnTo, passwordStrength } from './ui';
import { sendRecoveryEmail } from './recovery';

type Helpers = {
  cookie(r: Request, e: Env, kind: string): string;
  setCookie(res: Response, e: Env, kind: string, value: string, age: number): void;
  form(r: Request, max?: number): Promise<URLSearchParams>;
  limited(e: Env, key: string, max: number): Promise<boolean>;
};
type Values = { email: string; username: string; nickname: string };

export async function registrationEnabled(e: Env): Promise<boolean> {
  const settings = await e.DB.prepare('SELECT enabled FROM registration_settings WHERE id=1').first<{enabled: number}>();
  return settings?.enabled === 1;
}

function failure(e:Env,message: string, status: number, retry = true) {
  const links = (retry ? '<a href="/register">返回注册页</a> · ' : '') + '<a href="/">返回登录页</a>';
  return renderPage('账号注册', `<section><p class="notice error" role="alert">${escape(message)}</p><p>${links}</p></section>`, {layout: 'auth', status, siteTitle:e.SITE_TITLE});
}

const closed = (e:Env) => failure(e,'当前未开放注册。已有账号可直接登录。', 403, false);

function input(label: string, name: keyof Values, value: string, type: string, attrs: string, error = '') {
  const id = 'register-' + name;
  const describedBy = error ? ' aria-describedby="' + id + '-error" aria-invalid="true"' : '';
  return '<label class="field" for="' + id + '">' + label + '<input id="' + id + '" name="' + name + '" value="' + escape(value) + '" type="' + type + '"' + attrs + describedBy + '>' + (error ? '<span class="field-error" id="' + id + '-error">' + escape(error) + '</span>' : '') + '</label>';
}

function registrationForm(e:Env,csrf: string, values: Values, returnTo: string, message = '', field = '', status = 200) {
  const error = (name: string) => field === name ? message : '';
  return renderPage('注册账号', '<section><p class="muted">创建一个访客账号。注册后需要先验证邮箱，才能登录。</p>' + (message ? '<p class="notice error" role="alert">' + escape(message) + '</p>' : '') + '<form class="registration-form" method="post" action="/register">' +
    '<input type="hidden" name="csrf" value="' + escape(csrf) + '">' + (returnTo ? '<input type="hidden" name="return_to" value="' + escape(returnTo) + '">' : '') +
    '<div class="registration-identity"><div class="form-field">' + input('邮箱', 'email', values.email, 'email', ' autocomplete="email" maxlength="254" required', error('email')) + '</div>' +
    '<div class="form-field">' + input('用户名', 'username', values.username, 'text', ' autocomplete="username" minlength="3" maxlength="64" pattern="[a-zA-Z0-9_-]{3,64}" required', error('username')) + '<span class="field-help">3–64 位字母、数字、下划线或连字符。</span></div>' +
    '<div class="form-field">' + input('昵称', 'nickname', values.nickname, 'text', ' autocomplete="nickname" maxlength="100" required', error('nickname')) + '</div></div>' +
    '<div class="registration-password"><p class="muted" id="register-password-policy">' + PASSWORD_RULE + '</p><div class="registration-password-grid">' +
    '<div class="form-field"><label class="field" for="register-password">密码<input id="register-password" name="password" type="password" ' + NEW_PASSWORD_ATTRS + ' data-password-input aria-describedby="register-password-policy' + (field === 'password' ? ' register-password-error' : '') + '"' + (field === 'password' ? ' aria-invalid="true"' : '') + '></label>' + (field === 'password' ? '<span class="field-error" id="register-password-error">' + escape(message) + '</span>' : '') + '</div>' +
    '<div class="form-field"><label class="field" for="register-confirm">确认密码<input id="register-confirm" name="confirm_password" type="password" ' + NEW_PASSWORD_ATTRS + (field === 'confirm_password' ? ' aria-invalid="true" aria-describedby="register-confirm-error"' : '') + '></label>' + (field === 'confirm_password' ? '<span class="field-error" id="register-confirm-error">' + escape(message) + '</span>' : '') + '</div></div>' + passwordStrength('register-password') + '</div>' +
    '<button type="submit">创建账号</button></form><p class="footer-note">已有账号？<a href="' + escape(returnTo || '/') + '">返回登录页</a></p></section><script src="/assets/account.js" defer></script>', {layout: 'auth', status, authWide: true, siteTitle:e.SITE_TITLE});
}

export async function register(r: Request, e: Env, h: Helpers): Promise<Response> {
  if (!(await registrationEnabled(e))) return closed(e);
  const url = new URL(r.url);
  if (r.method === 'GET') {
    const csrf = random();
    const response = registrationForm(e,csrf, {email: '', username: '', nickname: ''}, safeReturnTo(url.searchParams.get('return_to')));
    h.setCookie(response, e, 'register_csrf', csrf, 600);
    return response;
  }
  if (r.method !== 'POST') {
    const response = failure(e,'此页面仅支持打开注册表单或提交注册。', 405);
    response.headers.set('Allow', 'GET, POST');
    return response;
  }
  if (r.headers.get('Origin') !== e.ISSUER) return failure(e,'请求来源无效，请从本站注册页重新提交。', 403);
  let fields: URLSearchParams;
  try {
    fields = await h.form(r);
  } catch (err) {
    if (err instanceof Error && err.message === 'bad_form') return failure(e,'表单格式无效，请重新填写并提交。', 400);
    throw err;
  }
  const csrf = h.cookie(r, e, 'register_csrf');
  if (!csrf || !equal(csrf, fields.get('csrf') || '')) return failure(e,'注册表单已失效，请重新打开注册页。', 403);
  const returnTo = safeReturnTo(fields.get('return_to'));
  const values = {email: (fields.get('email') || '').trim().toLowerCase(), username: (fields.get('username') || '').trim(), nickname: (fields.get('nickname') || '').trim()};
  const invalid = (message: string, field = '', status = 400) => registrationForm(e,csrf, values, returnTo, message, field, status);
  if (await h.limited(e, 'register-ip:' + (r.headers.get('CF-Connecting-IP') || 'local'), 10)) {
    const response = failure(e,'注册尝试过于频繁，请在 15 分钟后重试。', 429);
    response.headers.set('Retry-After', '900');
    return response;
  }

  if (!/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(values.email) || values.email.length > 254) return invalid('请输入有效邮箱，最多 254 个字符。', 'email');
  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(values.username)) return invalid('用户名须为 3–64 位字母、数字、下划线或连字符。', 'username');
  if (!values.nickname || values.nickname.length > 100) return invalid('昵称不能为空，最多 100 个字符。', 'nickname');
  const password = fields.get('password') || '';
  if (!isStrongPassword(password)) return invalid(PASSWORD_RULE, 'password');
  if (password !== fields.get('confirm_password')) return invalid('两次输入的密码不一致。', 'confirm_password');

  const digest = await passwordHash(password, random());
  try {
    const inserted = await e.DB.prepare(`INSERT INTO users(id,email,name,password_hash,username,nickname,role,disabled,email_verification_required)
      SELECT ?,?,?,?,?,?,'guest',0,1 FROM registration_settings WHERE id=1 AND enabled=1
      RETURNING id`).bind(crypto.randomUUID(), values.email, values.nickname, digest, values.username, values.nickname).first();
    if (!inserted) return closed(e);
  } catch (err) {
    if (/UNIQUE constraint failed: users\.(email|username)\b/i.test(String(err))) {
      const key = String(err).includes('users.username') ? 'username' : 'email';
      return invalid(key === 'email' ? '邮箱已被使用，请更换后重试。' : '用户名已被使用，请更换后重试。', key, 409);
    }
    throw err;
  }
  try {
    await sendRecoveryEmail(e, 'verify_email', values.email, returnTo);
  } catch (err) {
    if (!(err instanceof Error) || err.message !== 'mail_failed') throw err;
    return renderPage('验证邮件未发送', '<p class="notice warning">账号已创建，但暂时无法发送验证邮件。请稍后使用注册邮箱和密码<a href="/">登录</a>，系统会重新发送验证邮件。</p>', {layout: 'auth', status: 503, siteTitle:e.SITE_TITLE});
  }
  const target = '/?registered=1' + (returnTo ? '&return_to=' + encodeURIComponent(returnTo) : '');
  const response = new Response(null, {status: 303, headers: {Location: target}});
  h.setCookie(response, e, 'register_csrf', '', 0);
  return response;
}
