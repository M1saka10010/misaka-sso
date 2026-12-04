import {expect, test} from 'vitest';
import {escape, renderPage, safeReturnTo} from '../src/ui';
import {tooManyAttempts} from '../src/rate-limit';
import {avatarImage} from '../src/avatar';
import {account} from '../src/account';
import {reauthRequired} from '../src/reauth';

test('safe return targets stay on known local GET pages', () => {
  expect(safeReturnTo('/admin/users/edit?id=u1')).toBe('/admin/users/edit?id=u1');
  expect(safeReturnTo('/admin/appearance')).toBe('/admin/appearance');
  expect(safeReturnTo('/admin/mail')).toBe('/admin/mail');
  expect(safeReturnTo('/authorize?client_id=app&state=state')).toBe('/authorize?client_id=app&state=state');
  for (const value of ['https://evil.example/', '//evil.example/', '/\\evil.example', '/unknown', '/account/reauth']) {
    expect(safeReturnTo(value)).toBe('');
  }
  expect(safeReturnTo('https://evil.example/', '/')).toBe('/');
});

test('reauthentication redirects once and retains only a safe destination', () => {
  const response = reauthRequired('/admin/appearance');
  expect(response.status).toBe(303);
  expect(response.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fappearance');
  expect(reauthRequired('https://evil.example/').headers.get('Location')).toBe('/account/reauth?return_to=%2F');
});

test('shared layouts use concise Chinese copy and reliable navigation styles', async () => {
  const html = renderPage('用户管理', '<section class="panel">内容</section>', {layout: 'admin', active: 'users'});
  expect(html).toBeInstanceOf(Response);
  const text = await html.text();
  expect(text).toContain('class="sidebar-account"><a href="/">我的账户</a></div>');
  expect(text).toContain('.sidebar nav .sidebar-account { margin-top: 20px; padding-top: 8px; border-top: 1px solid var(--line); }');
  expect(text).toContain('.sidebar nav .sidebar-account { margin: 0 0 0 6px; padding: 0; border-top: 0; border-left: 1px solid var(--line); }');
  expect(text).toContain('href="/admin/appearance"');
  expect(text).toContain('href="/admin/mail"');
  expect(text).not.toContain('<header class="topbar"><span>管理后台</span><a');
  expect(text).toContain('.brand { user-select: none; }');
  expect(text).toContain('.brand, .brand:hover { text-decoration: none; }');
  expect(text).not.toContain('box-shadow: 0 0 0 3px');
  expect(text).not.toContain('我的账户 / 退出');
  expect(text).toContain('[hidden] { display: none !important; }');
  expect(text).toContain('scrollbar-width: thin');
  expect(text).toContain('*::-webkit-scrollbar { width: 10px; height: 10px; }');
  expect(text).toContain('*::-webkit-scrollbar-thumb:hover');
  expect(text).toContain('background-clip: padding-box');
  expect(text).toContain('id="main" tabindex="-1"');
  expect(text).toContain('aria-current="page"');
  expect(text).not.toContain('IDENTITY CONSOLE');
  expect(text).not.toContain('brand-sub');

  const auth = await renderPage('登录', '<section>登录表单</section>', {layout: 'auth'}).text();
  expect(auth).not.toContain('IDENTITY & ACCESS');
  expect(auth).not.toContain('auth-aside');
  expect(auth).not.toContain('由 Misaka SSO 提供统一身份认证');

  const account = await renderPage('修改昵称', '<section>资料表单</section>', {layout: 'account'}).text();
  expect(account).toContain('<div class="account-top-actions"><a class="button secondary small" href="/">返回账户中心</a></div>');
});

test('browser rate limits are readable while protocol responses remain JSON', async () => {
  const browser = tooManyAttempts(60, new Request('http://localhost:8787/login', {headers: {Accept: 'text/html'}}),'内部SSO');
  expect(browser.status).toBe(429);
  expect(browser.headers.get('Retry-After')).toBe('60');
  expect(browser.headers.get('Content-Type')).toContain('text/html');
  const browserHtml=await browser.text();
  expect(browserHtml).toContain('请求过于频繁');
  expect(browserHtml).toContain('aria-label="内部SSO 首页"');

  const api = tooManyAttempts(60, new Request('http://localhost:8787/token', {headers: {Accept: 'text/html'}}));
  expect(api.headers.get('Content-Type')).toContain('application/json');
  expect(await api.json()).toEqual({error: 'too_many_attempts'});
});

test('dynamic text is escaped and list avatars are decorative', async () => {
  const response = renderPage('< unsafe >', '<p>' + escape('<img src=x>') + '</p>', {layout: 'auth'});
  const html = await response.text();
  expect(html).toContain('&lt; unsafe &gt;');
  expect(html).toContain('&lt;img src=x&gt;');
  expect(avatarImage('u/1')).toContain('alt=""');
  expect(avatarImage('u/1')).toContain('/avatars/u%2F1');
});

test('password strength feedback updates with each input', async () => {
  const response = await account(new Request('http://localhost:8787/assets/account.js'), {} as any, {} as any);
  expect(response).toBeInstanceOf(Response);
  const script = await response!.text();
  const listeners: Record<string, () => void> = {};
  const input = {value: '', addEventListener: (name: string, callback: () => void) => {listeners[name] = callback;}};
  const meter = {attributes: {} as Record<string, string>, setAttribute(name: string, value: string) {this.attributes[name] = value;}};
  const bar = {style: {width: ''}};
  const label = {textContent: ''};
  const rules = ['length', 'upper', 'lower', 'number', 'symbol'].map(name => {
    const state = {textContent: ''};
    const classes = new Set<string>();
    return {
      dataset: {rule: name}, state, classes,
      classList: {toggle(className: string, enabled: boolean) {if (enabled) classes.add(className); else classes.delete(className);}},
      querySelector: (selector: string) => {expect(selector).toBe('.rule-state'); return state;}
    };
  });
  const strength = {
    hidden: true, dataset: {} as Record<string, string>,
    querySelector(selector: string) {
      if (selector === '[role="meter"]') return meter;
      if (selector === '#password-strength-bar') return bar;
      if (selector === '#password-strength-text') return label;
      throw new Error('Unexpected selector: ' + selector);
    },
    querySelectorAll(selector: string) {expect(selector).toBe('[data-rule]'); return rules;}
  };
  const document = {querySelector(selector: string) {
    if (selector === '[data-password-input]') return input;
    if (selector === '[data-password-strength]') return strength;
    return null;
  }};

  new Function('document', script)(document);
  expect(strength.hidden).toBe(false);
  expect(strength.dataset.level).toBe('empty');
  expect(bar.style.width).toBe('0%');
  expect(label.textContent).toBe('未输入');
  expect(rules.every(rule => rule.state.textContent === '未验证')).toBe(true);

  input.value = 'Abcdef1!';
  listeners.input();
  expect(strength.dataset.level).toBe('strong');
  expect(bar.style.width).toBe('100%');
  expect(meter.attributes['aria-valuenow']).toBe('5');
  expect(meter.attributes['aria-valuetext']).toBe('符合要求');
  expect(label.textContent).toBe('符合要求');
  expect(rules.every(rule => rule.classes.has('is-met') && rule.state.textContent === '已满足')).toBe(true);

  input.value = 'abc';
  listeners.input();
  expect(strength.dataset.level).toBe('weak');
  expect(bar.style.width).toBe('20%');
  expect(meter.attributes['aria-valuenow']).toBe('1');
  expect(label.textContent).toBe('较弱');
  expect(rules.find(rule => rule.dataset.rule === 'length')!.state.textContent).toBe('未满足');
  expect(rules.find(rule => rule.dataset.rule === 'lower')!.state.textContent).toBe('已满足');
});
