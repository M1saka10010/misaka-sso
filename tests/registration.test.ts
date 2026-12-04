import {afterEach, beforeEach, expect, test, vi} from 'vitest';
import {Miniflare} from 'miniflare';
import {readFileSync, readdirSync} from 'node:fs';
import worker, {type Env} from '../src/index';
import {hash, random} from '../src/crypto';

const issuer = 'http://localhost:8787';
const settings = '/admin/registration';
const password = 'RegTest1!';
const applicant = {email:'new@example.com', username:'new_user', nickname:'新用户', password, confirm_password:password};
const lastMail = (path:string, subject:string) => {
  const [url, init] = mailFetch.mock.lastCall!;
  const headers = new Headers(init?.headers);
  expect(url).toBe('https://api.resend.com/emails');
  expect(init?.method).toBe('POST');
  expect(headers.get('Authorization')).toBe('Bearer test-key');
  expect(headers.get('Content-Type')).toBe('application/json');
  const body = JSON.parse(String(init?.body));
  expect(body).toEqual({from:env.RESEND_FROM, to:[applicant.email], subject:'Misaka SSO · '+subject, text:expect.any(String)});
  const link = new URL(body.text.match(/^https?:\/\/\S+$/m)![0]);
  expect(link.origin).toBe(issuer);
  expect(link.pathname).toBe(path);
  expect(link.searchParams.get('token')).toMatch(/^[A-Za-z0-9_-]{43}$/);
  return link;
};
let mf: Miniflare, env: Env, adminSession: string;
const mailFetch = vi.fn(async (_request:RequestInfo | URL, _init?:RequestInit) => Response.json({id:'49a3999c-0ce1-4ea6-ab68-afcd6dc2e794'}));

const get = (path:string, cookies='') => worker.fetch(new Request(issuer+path, {headers:{Cookie:cookies}}), env);
const post = (path:string, fields:Record<string,string>, cookies='', origin=issuer) => worker.fetch(new Request(issuer+path, {
  method:'POST', headers:{Cookie:cookies, Origin:origin}, body:new URLSearchParams(fields)
}), env);
const enabled = () => env.DB.prepare('SELECT enabled FROM registration_settings WHERE id=1').first<number>('enabled');
const users = async () => (await env.DB.prepare('SELECT * FROM users ORDER BY id').all()).results;

async function session(role:'admin'|'user') {
  const token = random(), tokenHash = await hash(token);
  await env.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)')
    .bind(role, role+'@example.com', role, '!', role, role, role).run();
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,unixepoch()+3600)').bind(tokenHash, role).run();
  await env.DB.prepare('INSERT INTO reauth VALUES(?,unixepoch()+300)').bind(tokenHash).run();
  return 'sso_session='+token;
}
beforeEach(async () => {
  mf = new Miniflare({modules:true, script:'export default {fetch(){return new Response("ok")}}', d1Databases:['DB'], compatibilityDate:'2025-10-11'});
  env = {DB:await mf.getD1Database('DB') as unknown as D1Database, ISSUER:issuer, RESEND_API_KEY:'test-key', RESEND_FROM:'no-reply@example.test'} as Env;
  vi.stubGlobal('fetch', mailFetch); mailFetch.mockClear();
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    const sql = readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
    for (const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await env.DB.prepare(statement).run();
  }
  adminSession = await session('admin');
}, 30000);
afterEach(async () => { vi.unstubAllGlobals(); await mf?.dispose(); });

async function form(path:string, action=path, sessionCookie='') {
  const page = await get(path, sessionCookie);
  expect(page.status).toBe(200);
  const pageHtml = await page.text();
  const html = pageHtml.match(/<form\b[^>]*>[\s\S]*?<\/form>/gi)?.find(f => {
    const tag = f.slice(0, f.indexOf('>'));
    return /\bmethod=["']post["']/i.test(tag) && (tag.match(/\baction=["']([^"']*)["']/i)?.[1] || path) === action;
  });
  expect(html, `POST form for ${action}`).toBeDefined();
  const input = html!.match(/<input\b[^>]*>/gi)?.find(tag => /\bname=["']csrf["']/i.test(tag));
  const csrf = input?.match(/\bvalue=["']([^"']+)["']/i)?.[1];
  expect(csrf, 'rendered CSRF token').toBeTruthy();
  const issued = page.headers.getSetCookie().map(c => c.split(';')[0]);
  return {html:html!, pageHtml, csrf:csrf!, issued, cookies:[sessionCookie,...issued].filter(Boolean).join('; ')};
}
async function toggle(value:'0'|'1') {
  const f = await form(settings, settings, adminSession);
  expect(f.html).toMatch(/\bname=["']enabled["']/);
  expect((await post(settings, {enabled:value, csrf:f.csrf}, f.cookies)).status).toBe(303);
  expect(await enabled()).toBe(Number(value));
}
async function verifyLatest() {
  const link = lastMail('/verify-email', '验证邮箱');
  const f = await form(link.pathname+link.search, link.pathname);
  const fields = {token:link.searchParams.get('token')!, csrf:f.csrf};
  expect((await post(link.pathname,fields,f.cookies)).status).toBe(200);
  expect((await post(link.pathname,fields,f.cookies)).status).toBe(400);
}
async function tryLogin(value:string) {
  const f = await form('/', '/login');
  return post('/login', {destination:'account', email:applicant.email, password:value, csrf:f.csrf}, f.cookies);
}
async function login(value=password) {
  const res = await tryLogin(value);
  expect(res.status).toBe(302);
  const sessionCookie = res.headers.getSetCookie().find(c => c.startsWith('sso_session='))?.split(';')[0];
  expect(sessionCookie).toBeTruthy();
  return sessionCookie!;
}

test('account email changes require local reauthentication and proof of the new address in the initiating session', async () => {
  const path='/account/email', confirm=path+'/confirm', email='changed@example.test';
  await toggle('1');
  const reg=await form('/register');
  await post('/register',{...applicant,csrf:reg.csrf},reg.cookies);
  await verifyLatest();
  const session=await login();
  expect(await (await get('/',session)).text()).toContain('href="/account/email"');
  expect((await get(path)).status).toBe(401);
  const gated=await get(path,session);
  expect(gated.status).toBe(303);
  expect(gated.headers.get('Location')).toBe('/account/reauth?return_to=%2Faccount%2Femail');
  const auth=await form(gated.headers.get('Location')!,'/account/reauth',session);
  const verified=await post('/account/reauth',{csrf:auth.csrf,password,return_to:path},auth.cookies);
  expect(verified.status).toBe(303);
  expect(verified.headers.get('Location')).toBe(path);
  const f=await form(path,path,session);
  const submit=(address:string)=>post(path,{email:address,csrf:f.csrf},f.cookies);
  expect((await post(path,{email,csrf:'wrong'},f.cookies)).status).toBe(403);
  const invalid=await submit('<bad>');
  expect(invalid.status).toBe(400);
  const invalidHtml=await invalid.text();
  expect(invalidHtml).toContain('value="&lt;bad&gt;"');
  expect(invalidHtml).toContain('class="notice error" role="alert"');
  expect(invalidHtml).toContain('aria-invalid="true" aria-describedby="new-email-error"');
  expect(invalidHtml).toContain('</label><span class="field-error" id="new-email-error">请输入有效的邮箱地址。</span>');
  const send=await submit(email.toUpperCase());
  expect(send.headers.get('Location')).toBe(confirm);
  const sentCode=()=>{
    const body=JSON.parse(String(mailFetch.mock.lastCall![1]?.body));
    expect(body.to).toEqual([email]);
    return body.text.match(/验证码：([\w-]{12})/)[1] as string;
  };
  const first=sentCode();
  const c=await form(confirm,confirm,session);
  for(const [page,action] of [[f,'发送验证码'],[c,'确认修改邮箱']] as const) {
    expect(page.pageHtml).toContain('<section class="panel account-editor"><p class="muted">');
    expect(page.html).toContain('<form class="stack account-form"');
    expect(page.html).toContain('<div class="form-field"><label class="field"');
    expect(page.html).toContain(`<div class="form-actions"><a class="button secondary" href="/">取消</a><button type="submit">${action}</button>`);
    expect(page.html).not.toContain('aria-invalid');
  }
  expect(c.html).toContain('autocomplete="one-time-code"');
  expect(c.html).toContain('autocapitalize="none"');
  expect(c.html).toContain('spellcheck="false"');
  expect(c.html).toContain('pattern="[A-Za-z0-9_-]{12}"');
  expect(c.html).toContain('<a href="/account/email">更换地址或重新申请验证码</a>');
  const retry=await form(path,path,session);
  expect(retry.html).toContain(`value="${email}"`);
  expect((await post(path,{email,csrf:retry.csrf},retry.cookies)).status).toBe(303);
  const code=sentCode();
  expect(await env.DB.prepare('SELECT code_hash FROM email_changes').first('code_hash')).toBe(await hash(code));
  expect(await env.DB.prepare('SELECT email FROM users WHERE username=?').bind(applicant.username).first('email')).toBe(applicant.email);
  const verify=(value:string)=>post(confirm,{csrf:c.csrf,code:value},c.cookies);
  const stale=await verify(first);
  expect(stale.status).toBe(400);
  const staleHtml=await stale.text();
  expect(staleHtml).toContain('aria-invalid="true" aria-describedby="email-code-error"');
  expect(staleHtml).toContain('</label><span class="field-error" id="email-code-error">');
  expect(staleHtml).not.toContain(first);
  const changed=await verify(code);
  expect(changed.status).toBe(303);
  expect(await (await get(changed.headers.get('Location')!)).text()).toContain('请使用新邮箱重新登录');
  expect((await verify(code)).status).toBe(401);
  expect(await env.DB.prepare('SELECT email,email_verified_at FROM users WHERE username=?').bind(applicant.username).first()).toEqual({email,email_verified_at:expect.any(Number)});
  expect(await env.DB.prepare('SELECT COUNT(*) AS n FROM email_changes').first('n')).toBe(0);
  expect((await tryLogin(password)).headers.get('Location')).toBeNull();
  const l=await form('/','/login');
  expect((await post('/login',{destination:'account',email,password,csrf:l.csrf},l.cookies)).status).toBe(302);
});

test('registration verification uses a 120-second resend cooldown and distinct one-time recovery links', async () => {
  expect(await (await get('/')).text()).not.toContain('重新发送验证邮件');
  await toggle('1');
  const reg = await form('/register');
  expect((await post('/register', {...applicant, csrf:reg.csrf}, reg.cookies)).status).toBe(303);
  const pending = await tryLogin(password);
  expect(pending.status).toBe(200);
  expect(await pending.text()).toContain('请在 2 分钟后重试');
  expect(pending.headers.getSetCookie().some(c => c.startsWith('sso_session='))).toBe(false);
  expect(mailFetch).toHaveBeenCalledTimes(1);
  await env.DB.prepare('UPDATE account_action_tokens SET issued_at=unixepoch()-121').run();
  const retries=await Promise.all([tryLogin(password),tryLogin(password)]);
  const retryText=await Promise.all(retries.map(response=>response.text()));
  expect(retryText.filter(text=>text.includes('验证邮件已重新发送'))).toHaveLength(1);
  expect(retryText.filter(text=>text.includes('请在 2 分钟后重试'))).toHaveLength(1);
  expect(mailFetch).toHaveBeenCalledTimes(2);
  const forgot = await form('/forgot-password');
  const requestReset = (email:string) => post('/forgot-password', {email, csrf:forgot.csrf}, forgot.cookies);
  const unknown = await requestReset('unknown@example.test');
  expect(unknown.status).toBe(200);
  const generic = await unknown.text();
  expect(await (await requestReset(applicant.email)).text()).toBe(generic);
  expect(mailFetch).toHaveBeenCalledTimes(2); // Neither unknown nor unverified accounts get a reset link.
  await verifyLatest();
  const oldSession = await login();
  expect(await (await requestReset(applicant.email)).text()).toBe(generic);
  expect(mailFetch).toHaveBeenCalledTimes(3);
  const link = lastMail('/reset-password','重置密码');
  const f = await form(link.pathname+link.search, link.pathname);
  expect(f.pageHtml).toContain('data-password-input');
  expect(f.pageHtml).toContain('data-password-strength');
  expect(f.pageHtml).toContain('for="recovery-password"');
  expect(f.pageHtml).toContain('<script src="/assets/account.js" defer></script>');
  const submit = (value:string) => post(link.pathname, {token:link.searchParams.get('token')!,csrf:f.csrf,password:value,confirm_password:value}, f.cookies);
  const weak = await submit('weakpassword');
  expect(weak.status).toBe(400);
  const weakHtml = await weak.text();
  expect(weakHtml).toContain('data-password-strength');
  expect(weakHtml).toContain('<script src="/assets/account.js" defer></script>');
  expect(weakHtml).not.toContain('value="weakpassword"');
  const changed='NewPass1!';
  expect(await (await submit(changed)).text()).toContain('密码已重置');
  expect((await submit(changed)).status).toBe(400);
  expect((await get('/account/profile', oldSession)).status).toBe(401);
  expect(await (await tryLogin(password)).text()).toContain('登录失败');
  await login(changed);
});

test('failed delivery removes the unusable verification token and correct-password login resends it', async () => {
  await toggle('1');
  const reg = await form('/register');
  mailFetch.mockResolvedValueOnce(Response.json({name:'validation_error',message:'Invalid sender'}, {status:403}));
  expect((await post('/register', {...applicant, csrf:reg.csrf}, reg.cookies)).status).toBe(503);
  expect(await env.DB.prepare('SELECT token_hash FROM account_action_tokens').first()).toBeNull();
  const legacy = await get('/verify-email'), legacyHtml = await legacy.text();
  expect(legacy.status).toBe(200);
  expect(legacyHtml).toContain('使用注册邮箱和密码登录');
  expect(legacyHtml).not.toContain('<form');
  expect(await (await tryLogin('WrongPass1!')).text()).toContain('邮箱或密码不正确');
  expect(mailFetch).toHaveBeenCalledTimes(1);
  const resend = await tryLogin(password);
  expect(resend.status).toBe(200);
  expect(await resend.text()).toContain('验证邮件已重新发送');
  expect(mailFetch).toHaveBeenCalledTimes(2);
  await verifyLatest();
  await login();
});

test('registration is closed on a freshly migrated database', async () => {
  expect(await enabled()).toBe(0);
  const before = await users();
  expect((await get('/register')).status).toBe(403);
  expect((await post('/register', applicant)).status).toBe(403);
  expect(await users()).toEqual(before);
});

test('only an administrator with a valid same-origin form can change the switch', async () => {
  const f = await form(settings, settings, adminSession);
  const normal = await session('user');
  const fields = {enabled:'1', csrf:f.csrf};
  expect((await get(settings, normal)).status).toBe(403);
  expect((await post(settings, fields, [normal,...f.issued].join('; '))).status).toBe(403);
  expect(await enabled()).toBe(0);
  expect((await post(settings, {...fields, csrf:'wrong'}, f.cookies)).status).toBe(403);
  expect((await post(settings, fields, f.cookies, 'https://other.example')).status).toBe(403);
  expect(await enabled()).toBe(0);
});

test('registered users keep their session and password login when registration closes; outstanding forms stop working', async () => {
  await toggle('1');
  const f = await form('/register');
  for (const key of Object.keys(applicant)) expect(f.html).toMatch(new RegExp(`\\bname=["']${key}["']`));
  expect((await post('/register', {...applicant, csrf:f.csrf}, f.cookies)).status).toBe(303);
  await verifyLatest();
  expect(await env.DB.prepare('SELECT email,username,nickname,role FROM users WHERE email=?').bind(applicant.email).first())
    .toEqual({email:applicant.email, username:applicant.username, nickname:applicant.nickname, role:'guest'});
  const originalSession = await login();
  const outstanding = await form('/register');
  await toggle('0');
  expect((await get('/register')).status).toBe(403);
  const before = await users();
  expect((await post('/register', {...applicant, email:'late@example.com', username:'late_user', csrf:outstanding.csrf}, outstanding.cookies)).status).toBe(403);
  expect(await users()).toEqual(before);
  for (const cookie of [originalSession, await login()]) {
    const account = await get('/account/profile', cookie);
    expect(account.status).toBe(200);
    expect(await account.text()).toContain(applicant.nickname);
  }
});

test('public registration checks CSRF and password confirmation before creating a user', async () => {
  await toggle('1');
  const f = await form('/register'), fields = {...applicant, csrf:f.csrf};
  expect(f.pageHtml).toContain('data-password-input');
  expect(f.pageHtml).toContain('class="auth-wide"');
  expect(f.pageHtml).toContain('class="auth-main auth-main-wide"');
  expect(f.pageHtml).toContain('class="registration-form"');
  expect(f.pageHtml).toContain('class="registration-identity"');
  expect(f.pageHtml).toContain('class="registration-password-grid"');
  expect(f.pageHtml).toContain('<button type="submit">创建账号</button>');
  expect(f.pageHtml).toContain('data-password-strength');
  expect(f.pageHtml).toContain('for="register-password"');
  expect(f.pageHtml).toContain('<script src="/assets/account.js" defer></script>');
  const before = await users();
  expect((await post('/register', fields)).status).toBe(403);
  expect((await post('/register', {...fields, csrf:'wrong'}, f.cookies)).status).toBe(403);
  expect((await post('/register', fields, f.cookies, 'https://other.example')).status).toBe(403);
  const invalid = await post('/register', {...fields, confirm_password:'different-password'}, f.cookies);
  expect(invalid.status).toBeGreaterThanOrEqual(400);
  expect(invalid.status).toBeLessThan(500);
  const invalidHtml = await invalid.text();
  expect(invalidHtml).toContain('value="new@example.com"');
  expect(invalidHtml).toContain('value="new_user"');
  expect(invalidHtml).toContain('value="新用户"');
  expect(invalidHtml).not.toContain('value="RegTest1!"');
  expect(invalidHtml).not.toContain('id="register-email-error" aria-describedby');
  expect(await users()).toEqual(before);
});

test.each(['user','admin','owner'])('a supplied %s role cannot elevate a public registration', async role => {
  await toggle('1');
  const f = await form('/register'), before = await users();
  const res = await post('/register', {...applicant, role, csrf:f.csrf}, f.cookies);
  if (res.status === 303) {
    expect(await env.DB.prepare('SELECT role FROM users WHERE email=?').bind(applicant.email).first('role')).toBe('guest');
    await verifyLatest();
    expect((await get(settings, await login())).status).toBe(403);
  } else {
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.status).toBeLessThan(500);
    expect(await users()).toEqual(before);
  }
});

test.each(['email','username'] as const)('duplicate %s does not replace the account or its password', async key => {
  await toggle('1');
  const first = await form('/register');
  expect((await post('/register', {...applicant, csrf:first.csrf}, first.cookies)).status).toBe(303);
  await verifyLatest();
  const before = await users(), f = await form('/register');
  const duplicate = {email:'other@example.com', username:'other_user', nickname:'Other', password:'different-long-password', confirm_password:'different-long-password', [key]:applicant[key], csrf:f.csrf};
  const res = await post('/register', duplicate, f.cookies);
  expect(res.status).toBeGreaterThanOrEqual(400);
  expect(res.status).toBeLessThan(500);
  expect(await users()).toEqual(before);
  await login();
});
