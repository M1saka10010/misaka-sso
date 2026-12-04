import { afterAll, beforeAll, expect, test, vi } from 'vitest';
import { Miniflare } from 'miniflare';
import { readFileSync, readdirSync } from 'node:fs';
import { generateKeyPair, exportJWK, importJWK, jwtVerify } from 'jose';
import worker, {type Env} from '../src/index';
import {hash,passwordHash,random} from '../src/crypto';
import {decodeAvatar} from '../src/avatar';
let mf: Miniflare; let env: Env;
const issuer = 'http://localhost:8787';
const verifier = random();
const call = (path: string, init?: RequestInit) => worker.fetch(new Request(issuer+path,init),env);
const post = (path: string, values: Record<string,string>, cookies='') => call(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Origin:issuer,Cookie:cookies},body:new URLSearchParams(values)});
const cookie = (r: Response, name: string) => r.headers.getSetCookie().find(c=>c.startsWith(name+'='))!.split(';')[0];
async function providerRevision(page: Response) {
  expect(page.status).toBe(200);
  const html = await page.text();
  return Object.fromEntries(['generation', 'config_present'].map(name => {
    const match = html.match(new RegExp('name="' + name + '" value="([0-9]+)"'));
    expect(match).not.toBeNull();
    return [name, match![1]];
  }));
}
let query: URLSearchParams;
beforeAll(async()=>{
  mf = new Miniflare({modules:true,script:'export default {fetch(){return new Response("ok")}}',d1Databases:['DB'],compatibilityDate:'2025-10-11'});
  const db = await mf.getD1Database('DB');
  for(const name of readdirSync('migrations').filter(n=>n.endsWith('.sql')).sort()) {
    const sql=readFileSync('migrations/'+name,'utf8').replace(/--[^\n]*/g,'');
    for(const statement of sql.match(/\s*CREATE TRIGGER[\s\S]*?END;|[^;]+;/g) || []) await db.prepare(statement).run();
  }
  const {privateKey} = await generateKeyPair('RS256',{extractable:true});
  env = {DB:db as unknown as D1Database,ISSUER:issuer,KEY_ID:'test',SIGNING_JWK:JSON.stringify(await exportJWK(privateKey))};
  await db.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind('u1','test@example.com','Test',await passwordHash('a-long-test-password',random()),'tester','Test','owner').run();
  await db.prepare('INSERT INTO clients(id,name,redirect_uris,disabled) VALUES(?,?,?,0)').bind('app','App',JSON.stringify(['http://localhost:3000/callback'])).run();
  query = new URLSearchParams({client_id:'app',redirect_uri:'http://localhost:3000/callback',response_type:'code',scope:'openid email profile',state:'state123',nonce:'nonce123',code_challenge:await hash(verifier),code_challenge_method:'S256'});
},30000);
afterAll(async()=>{await mf?.dispose()});
test('admin login, user and client management, authorization and CSRF',async()=>{
  const login=await call('/admin'); expect(await login.clone().text()).toContain('管理员登录');
  expect(login.headers.get('Referrer-Policy')).toBe('same-origin');
  const loginCsrf=cookie(login,'sso_csrf');
  const signed=await post('/login',{destination:'admin',csrf:loginCsrf.split('=')[1],email:'test@example.com',password:'a-long-test-password'},loginCsrf);
  expect(signed.status).toBe(302); expect(signed.headers.get('Location')).toBe(issuer+'/admin');
  const sessionCookie=cookie(signed,'sso_session');
  await env.DB.prepare('INSERT INTO reauth VALUES(?,?)').bind(await hash(sessionCookie.split('=')[1]),Math.floor(Date.now()/1000)+300).run();
  const dashboard=await call('/admin',{headers:{Cookie:sessionCookie}}); expect(dashboard.status).toBe(200);
  const listHtml=await dashboard.clone().text();
  expect(listHtml).toContain('<table'); expect(listHtml).not.toContain('action="/admin/users/save"');
  const filtered=await (await call('/admin/users?q=tester&role=owner&status=0',{headers:{Cookie:sessionCookie}})).text();
  expect(filtered).toContain('共 1 条');
  const empty=await (await call('/admin/users?q=not-a-user',{headers:{Cookie:sessionCookie}})).text();
  expect(empty).toContain('没有符合条件');
  expect((await call('/admin/users/new',{headers:{Cookie:sessionCookie}})).status).toBe(200);
  const edit=await (await call('/admin/users/edit?id=u1',{headers:{Cookie:sessionCookie}})).text();
  expect(edit).toContain('action="/admin/users/save"'); expect(edit).toContain('value="tester"');
  const csrfCookie=cookie(dashboard,'sso_admin_csrf'), csrf=csrfCookie.split('=')[1], cookies=sessionCookie+'; '+csrfCookie;
  const fields={id:'u1',email:'test@example.com',username:'tester',nickname:'Test',role:'user',disabled:'0',csrf};
  expect((await post('/admin/users/save',{...fields,csrf:'bad'},cookies)).status).toBe(403);
  expect((await post('/admin/users/save',fields,cookies)).status).toBe(409);
  expect((await post('/admin/users/save',{...fields,role:'owner',disabled:'1'},cookies)).status).toBe(409);
  const created=await post('/admin/users/create',{csrf,email:'managed@example.com',username:'managed',nickname:'<script>alert(1)</script>',role:'guest',password:'Managed9!Test'},cookies);
  expect(created.status).toBe(303);
  const row=await env.DB.prepare('SELECT * FROM users WHERE username=?').bind('managed').first<any>();
  const guestToken=random(); await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(guestToken),row.id,Math.floor(Date.now()/1000)+1000).run();
  const authorized=await call('/authorize?'+query,{headers:{Cookie:'sso_session='+guestToken}});
  const code=new URL(authorized.headers.get('Location')!).searchParams.get('code')!;
  const exchange=await post('/token',{grant_type:'authorization_code',client_id:'app',redirect_uri:query.get('redirect_uri')!,code,code_verifier:verifier});
  expect(exchange.status).toBe(200);
  const tokens=await exchange.json();
  const jwk=(await (await call('/jwks.json')).json()).keys[0];
  const {payload}=await jwtVerify(tokens.id_token,await importJWK(jwk,'RS256'),{issuer,audience:'app'});
  expect(payload).toMatchObject({email:'managed@example.com',email_verified:false});
  const info=await call('/userinfo',{headers:{Authorization:'Bearer '+tokens.access_token}});
  expect(await info.json()).toMatchObject({email:'managed@example.com',email_verified:false});
  expect((await call('/admin',{headers:{Cookie:'sso_session='+guestToken}})).status).toBe(403);
  expect((await post('/admin/users/save',{...fields,role:'admin'},'sso_session='+guestToken+'; '+csrfCookie)).status).toBe(403);
  const html=await (await call('/admin',{headers:{Cookie:sessionCookie}})).text(); expect(html).not.toContain('<script>alert'); expect(html).toContain('&lt;script&gt;');
  const client={csrf,id:'managed-app',name:'Managed',redirect_uris:'https://app.example/callback',disabled:'0'};
  expect((await post('/admin/clients/create',{...client,redirect_uris:'https://app.example/*'},cookies)).status).toBe(400);
  expect((await post('/admin/clients/create',client,cookies)).status).toBe(303);
  expect((await post('/admin/clients/save',{...client,disabled:'1'},cookies)).status).toBe(303);
  expect((await post('/admin/users/save',{csrf,id:row.id,email:row.email,username:row.username,nickname:'Managed',role:'guest',disabled:'1'},cookies)).status).toBe(303);
  expect(await env.DB.prepare('SELECT * FROM sessions WHERE user_id=?').bind(row.id).first()).toBeNull();
  expect((await call('/admin/providers',{headers:{Cookie:sessionCookie}})).status).toBe(200);
});
test('site title is configurable, escaped and protected by reauthentication',async()=>{
  const token=random();
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(token),'u1',Math.floor(Date.now()/1000)+1000).run();
  const session='sso_session='+token;
  const dashboard=await call('/admin',{headers:{Cookie:session}}),cc=cookie(dashboard,'sso_admin_csrf'),csrf=cc.split('=')[1],cookies=session+'; '+cc;
  const gated=await call('/admin/appearance',{headers:{Cookie:session}});
  expect(gated.status).toBe(303);
  expect(gated.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fappearance');
  await env.DB.prepare('INSERT INTO reauth VALUES(?,?)').bind(await hash(token),Math.floor(Date.now()/1000)+300).run();
  const initial=await call('/admin/appearance',{headers:{Cookie:session}});
  expect(initial.status).toBe(200);
  expect(await initial.text()).toContain('value="Misaka SSO"');
  await env.DB.prepare('DELETE FROM reauth WHERE session_hash=?').bind(await hash(token)).run();
  const blocked=await post('/admin/appearance',{csrf,title:'未授权标题'},cookies);
  expect(blocked.status).toBe(303);
  expect(blocked.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fappearance');
  expect(await env.DB.prepare('SELECT title FROM appearance_settings WHERE id=1').first('title')).toBe('Misaka SSO');
  await env.DB.prepare('INSERT INTO reauth VALUES(?,?)').bind(await hash(token),Math.floor(Date.now()/1000)+300).run();
  expect((await post('/admin/appearance',{csrf,title:'   '},cookies)).status).toBe(400);
  const saved=await post('/admin/appearance',{csrf,title:'<统一身份>'},cookies);
  expect(saved.status).toBe(303);
  expect(saved.headers.get('Location')).toBe('/admin/appearance?saved=1');
  for(const path of ['/admin/appearance','/','/register','/forgot-password','/account/password']) {
    const html=await (await call(path,{headers:{Cookie:session}})).text();
    expect(html).toContain('aria-label="&lt;统一身份&gt; 首页"',path);
    expect(html).toContain('<span class="brand-text">&lt;统一身份&gt;</span>',path);
    expect(html).toContain(' · &lt;统一身份&gt;</title>',path);
    expect(html).not.toContain('<统一身份>',path);
  }
  const badForm=await call('/login',{method:'POST',headers:{Origin:issuer,Accept:'text/html','Content-Type':'application/x-www-form-urlencoded'},body:'csrf=one&csrf=two'});
  expect(badForm.status).toBe(400);
  expect(await badForm.text()).toContain('aria-label="&lt;统一身份&gt; 首页"');
  const adminHtml=await (await call('/admin/appearance',{headers:{Cookie:session}})).text();
  expect(adminHtml).toContain('value="&lt;统一身份&gt;"');
  expect(adminHtml).toContain('<header class="topbar"><span>管理后台</span></header>');
  expect(await env.DB.prepare('SELECT title FROM appearance_settings WHERE id=1').first('title')).toBe('<统一身份>');
  expect((await post('/admin/appearance',{csrf,title:'Misaka SSO'},cookies)).status).toBe(303);
});
test('avatar storage, access control, validation, public image and removal',async()=>{
  const jpeg='/9j/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAb/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFQEBAQAAAAAAAAAAAAAAAAAABgf/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIRAxEAPwCMAUsef//Z';
  expect((await call('/account/avatar')).status).toBe(401);
  const token=random(); await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(token),'u1',Math.floor(Date.now()/1000)+1000).run();
  const session='sso_session='+token;
  const page=await call('/account/avatar',{headers:{Cookie:session}});
  expect(await page.clone().text()).not.toContain('aria-label="管理导航"');
  const csrfCookie=cookie(page,'sso_avatar_csrf'),csrf=csrfCookie.split('=')[1],cookies=session+'; '+csrfCookie;
  expect((await post('/account/avatar',{action:'save',base64:jpeg,csrf:'wrong'},cookies)).status).toBe(403);
  expect((await post('/account/avatar',{action:'save',base64:btoa('<svg/>'),csrf},cookies)).status).toBe(400);
  expect((await post('/account/avatar',{action:'save',base64:'A'.repeat(90000),csrf},cookies)).status).toBe(400);
  expect((await post('/account/avatar',{action:'save',base64:jpeg,csrf},cookies)).status).toBe(303);
  const sanitized=Buffer.from(decodeAvatar(jpeg)).toString('base64');
  expect((await env.DB.prepare('SELECT base64 FROM avatars WHERE user_id=?').bind('u1').first<any>()).base64).toBe(sanitized);
  const image=await call('/avatars/u1'); expect(image.headers.get('Content-Type')).toBe('image/jpeg');
  expect(Buffer.from(await image.arrayBuffer()).toString('base64')).toBe(sanitized);
  await env.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind('avatar-user','avatar@example.com','Avatar','!','avatar_user','Avatar','user').run();
  const normal=random(); await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(normal),'avatar-user',Math.floor(Date.now()/1000)+1000).run();
  expect((await call('/account/avatar?id=u1',{headers:{Cookie:'sso_session='+normal}})).status).toBe(403);
  expect((await post('/account/avatar?id=u1',{action:'remove',csrf},'sso_session='+normal+'; '+csrfCookie)).status).toBe(403);
  expect((await post('/account/avatar',{action:'remove',csrf},cookies)).status).toBe(303);
  expect(await (await call('/account/avatar?id=u1&removed=1',{headers:{Cookie:session}})).text()).toContain('头像已移除');
  expect(await env.DB.prepare('SELECT * FROM avatars WHERE user_id=?').bind('u1').first()).toBeNull();
  expect((await call('/avatars/u1')).headers.get('Content-Type')).toBe('image/svg+xml');
});
test('ordinary users log in from home without OAuth client and cannot access admin',async()=>{
  await env.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind('home-user','home@example.com','Home',await passwordHash('home-test-password',random()),'home_user','Home','user').run();
  const home=await call('/'); expect(await home.clone().text()).toContain('登录账户');
  expect(await home.clone().text()).not.toContain('管理员入口');
  const csrfCookie=cookie(home,'sso_csrf');
  const fields={destination:'account',email:'home@example.com',password:'home-test-password',csrf:csrfCookie.split('=')[1]};
  expect((await post('/login',{...fields,csrf:'bad'},csrfCookie)).status).toBe(403);
  const wrong=await post('/login',{...fields,password:'wrong'},csrfCookie);
  expect(wrong.headers.getSetCookie()).toHaveLength(0); expect(await wrong.text()).toContain('返回登录');
  const signed=await post('/login',fields,csrfCookie); expect(signed.headers.get('Location')).toBe(issuer+'/');
  const session=cookie(signed,'sso_session');
  const accountHome=await call('/',{headers:{Cookie:session}});
  const accountHtml=await accountHome.text();
  expect(accountHtml).toContain('个人资料');
  expect(accountHtml).toContain('class="panel profile-panel"');
  expect(accountHtml).toContain('class="panel account-security"');
  expect(accountHtml).toContain('class="account-top-actions"');
  expect(accountHtml).toContain('<button class="secondary small" type="submit">退出登录</button>');
  expect(accountHtml).not.toContain('href="/admin">管理后台</a>');
  expect((await call('/admin',{headers:{Cookie:session}})).status).toBe(403);
  const ownAvatar=await call('/account/avatar',{headers:{Cookie:session}}); expect(ownAvatar.status).toBe(200); expect(await ownAvatar.text()).not.toContain('aria-label="管理导航"');
  await env.DB.prepare('UPDATE users SET disabled=1 WHERE id=?').bind('home-user').run();
  expect((await post('/login',fields,csrfCookie)).headers.getSetCookie()).toHaveLength(0);
});
test('self-service nickname and password changes enforce ownership and revoke sessions',async()=>{
 const original='original-test-password',next='NewPass1!';
 await env.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind('settings-user','settings@example.com','Settings',await passwordHash(original,random()),'settings_user','Settings','user').run();
 const token=random(),other=random();
 for(const value of [token,other]) await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(value),'settings-user',Math.floor(Date.now()/1000)+1000).run();
 const session='sso_session='+token;
 expect((await call('/account/profile')).status).toBe(401);
 const profile=await call('/account/profile',{headers:{Cookie:session}}); const csrfCookie=cookie(profile,'sso_account_csrf'),csrf=csrfCookie.split('=')[1],cookies=session+'; '+csrfCookie;
 const passwordPage=await call('/account/password',{headers:{Cookie:session}});
 expect(passwordPage.headers.get('Content-Security-Policy')).toContain("form-action 'self';");
 const passwordHtml=await passwordPage.text();
 expect(passwordPage.status).toBe(200);
 expect(passwordHtml).toContain('class="panel account-editor"');
 expect(passwordHtml).toContain('id="password-strength"');
 expect(passwordHtml).toContain('data-password-strength');
 expect(passwordHtml).toContain('data-password-input');
 expect(passwordHtml).toContain('role="meter"');
 expect(passwordHtml).toContain('data-rule="symbol"');
 expect(passwordHtml).toContain('aria-describedby="password-policy"');
 expect(passwordHtml).toContain('<div class="form-actions"><a class="button secondary" href="/">取消</a><button type="submit">保存新密码</button>');
 expect(passwordHtml).toContain('<script src="/assets/account.js" defer></script>');
 expect(await (await call('/assets/account.js')).text()).toContain("passwordInput.addEventListener('input',update)");
 expect((await post('/account/profile',{csrf:'bad',nickname:'No'},cookies)).status).toBe(403);
 expect((await post('/account/profile',{csrf,nickname:'   '},cookies)).status).toBe(400);
 expect((await post('/account/profile',{csrf,nickname:'新昵称',id:'u1',role:'admin'},cookies)).status).toBe(303);
 const updated=await env.DB.prepare('SELECT nickname,role FROM users WHERE id=?').bind('settings-user').first<any>();
 expect(updated).toEqual({nickname:'新昵称',role:'user'});
 expect((await env.DB.prepare('SELECT nickname FROM users WHERE id=?').bind('u1').first<any>()).nickname).toBe('Test');
 const fields={csrf,current_password:original,new_password:next,confirm_password:next};
 expect((await post('/account/password',{...fields,current_password:'wrong'},cookies)).status).toBe(400);
 expect((await post('/account/password',{...fields,confirm_password:'different'},cookies)).status).toBe(400);
 const weak=await post('/account/password',{...fields,new_password:'short',confirm_password:'short'},cookies);
 expect(weak.status).toBe(400);
 const weakHtml=await weak.text();
 expect(weakHtml).toContain('id="password-strength"');
 expect(weakHtml).toContain('aria-describedby="password-policy account-new_password-error"');
 const changed=await post('/account/password',fields,cookies);expect(changed.status).toBe(303);
 expect(changed.headers.get('Location')).toBe('/?password_changed=1');
 expect(await env.DB.prepare('SELECT * FROM sessions WHERE user_id=?').bind('settings-user').first()).toBeNull();
 expect((await call('/account/profile',{headers:{Cookie:session}})).status).toBe(401);
 const home=await call('/'),loginCsrf=cookie(home,'sso_csrf');
 const loginFields={destination:'account',csrf:loginCsrf.split('=')[1],email:'settings@example.com',password:original};
 expect((await post('/login',loginFields,loginCsrf)).headers.getSetCookie()).toHaveLength(0);
 expect((await post('/login',{...loginFields,password:next},loginCsrf)).status).toBe(302);
});
test('admin config encrypts GitHub secret, preserves blank and overrides environment',async()=>{
 env.CONFIG_ENCRYPTION_KEY='ab'.repeat(32);
 const token=random(); await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(token),'u1',Math.floor(Date.now()/1000)+1000).run();
 const session='sso_session='+token;
 await env.DB.prepare('INSERT INTO reauth VALUES(?,?)').bind(await hash(token),Math.floor(Date.now()/1000)+300).run();
  const page=await call('/admin/providers',{headers:{Cookie:session}});
 const csrfCookie=cookie(page,'sso_admin_csrf'),csrf=csrfCookie.split('=')[1],cookies=session+'; '+csrfCookie;
 const fields={...await providerRevision(page),csrf,client_id:'test-github-app',client_secret:'test-secret-never-render',enabled:'1'};
 expect((await post('/admin/providers/github',{...fields,csrf:'bad'},cookies)).status).toBe(403);
 expect((await post('/admin/providers/github',fields,'')).status).toBe(401);
 expect((await post('/admin/providers/github',fields,cookies)).status).toBe(303);
 const row=await env.DB.prepare('SELECT * FROM provider_configs').first<any>();
 expect(row.secret_encrypted).not.toContain(fields.client_secret);
 expect(await (await call('/admin/providers',{headers:{Cookie:session}})).text()).not.toContain(fields.client_secret);
 expect(await (await call('/',{headers:{Cookie:session}})).text()).toContain('绑定 GitHub 账号');
 Object.assign(fields,await providerRevision(await call('/admin/providers',{headers:{Cookie:session}})));
 expect((await post('/admin/providers/github',{...fields,client_secret:''},cookies)).status).toBe(303);
 expect((await env.DB.prepare('SELECT * FROM provider_configs').first<any>()).secret_encrypted).toBe(row.secret_encrypted);
 Object.assign(fields,await providerRevision(await call('/admin/providers',{headers:{Cookie:session}})));
 expect((await post('/admin/providers/github',{...fields,client_id:'changed',client_secret:''},cookies)).status).toBe(400);
 env.GITHUB_CLIENT_ID='env-id';env.GITHUB_CLIENT_SECRET='env-secret';
 expect((await post('/admin/providers/github',{...fields,enabled:'0',client_secret:''},cookies)).status).toBe(303);
 expect(await (await call('/')).text()).not.toContain('/providers/github/start');
 await env.DB.prepare('DELETE FROM provider_configs').run();
 delete env.GITHUB_CLIENT_ID;delete env.GITHUB_CLIENT_SECRET;
});
test('old password login cannot create session after concurrent credential change',async()=>{
 const oldHash=await passwordHash('race-old-password',random());
 const newHash=await passwordHash('race-new-password',random());
 await env.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind('race-user','race@example.com','Race',oldHash,'race_user','Race','user').run();
 const home=await call('/'),cc=cookie(home,'sso_csrf');
 const original=env.DB;let intercepted=false;
 const wrapped=new Proxy(original,{get(target,key){
  if(key==='prepare')return (sql:string)=>{
   const stmt=target.prepare(sql);
   if(!sql.startsWith('SELECT * FROM users WHERE email=? AND disabled=0'))return stmt;
   return {bind(...args:any[]){const bound=stmt.bind(...args);return {async first(){const user=await bound.first();intercepted=true;await original.prepare('UPDATE users SET password_hash=? WHERE id=?').bind(newHash,'race-user').run();return user;}};}};
  };
  const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
 }});
 env.DB=wrapped;
 try{const result=await post('/login',{destination:'account',csrf:cc.split('=')[1],email:'race@example.com',password:'race-old-password'},cc);expect(result.status).toBe(409);}finally{env.DB=original;}
 expect(intercepted).toBe(true);expect(await original.prepare('SELECT * FROM sessions WHERE user_id=?').bind('race-user').first()).toBeNull();
});
test('reauth required for admin writes; password verification unlocks only current session',async()=>{
 const token=random();await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(token),'u1',Math.floor(Date.now()/1000)+1000).run();
 const session='sso_session='+token;
 const dashboard=await call('/admin',{headers:{Cookie:session}}),cc=cookie(dashboard,'sso_admin_csrf');
 const fields={csrf:cc.split('=')[1],id:'unused',name:'No',redirect_uris:'https://example.com/cb'};
 const editor=await call('/admin/clients/new',{headers:{Cookie:session}});
 expect(editor.status).toBe(303);
 expect(editor.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fclients%2Fnew');
 const blocked=await post('/admin/clients/create',fields,session+'; '+cc);
 expect(blocked.status).toBe(303);
 expect(blocked.headers.get('Location')).toBe('/account/reauth?return_to=%2Fadmin%2Fclients%2Fnew');
 const page=await call(editor.headers.get('Location')!,{headers:{Cookie:session}}),rc=cookie(page,'sso_reauth_csrf');
 const wrong=await post('/account/reauth',{csrf:rc.split('=')[1],password:'wrong',return_to:'/admin/clients/new'},session+'; '+rc);
 expect(wrong.status).toBe(400);
 expect(await wrong.text()).toContain('name="return_to" value="/admin/clients/new"');
 const verified=await post('/account/reauth',{csrf:rc.split('=')[1],password:'a-long-test-password',return_to:'/admin/clients/new'},session+'; '+rc);
 expect(verified.status).toBe(303);
 expect(verified.headers.get('Location')).toBe('/admin/clients/new');
 const fresh=await call(editor.headers.get('Location')!,{headers:{Cookie:session}});
 expect(fresh.status).toBe(303);
 expect(fresh.headers.get('Location')).toBe('/admin/clients/new');
 expect((await call('/admin/clients/new',{headers:{Cookie:session}})).status).toBe(200);
 expect((await post('/admin/clients/create',fields,session+'; '+cc)).status).toBe(303);
 const insecure=await worker.fetch(new Request('http://192.168.3.55:8787/'),{...env,ISSUER:'http://192.168.3.55:8787',DEV_HTTP_ORIGIN:'http://192.168.3.55:8787'});expect(insecure.status).toBe(500);
});
test('authorization cannot mint a code after its session is concurrently revoked',async()=>{
 const token=random(),digest=await hash(token);await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(digest,'u1',Math.floor(Date.now()/1000)+1000).run();
 const original=env.DB;
 env.DB=new Proxy(original,{get(target,key){
  if(key==='prepare')return(sql:string)=>{const stmt=target.prepare(sql);if(!sql.startsWith('SELECT u.* FROM sessions s'))return stmt;return{bind(...args:any[]){const bound=stmt.bind(...args);return{async first(){const user=await bound.first();await original.prepare('DELETE FROM sessions WHERE token_hash=?').bind(digest).run();return user;}};}};};
  const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
 }});
 try{expect((await call('/authorize?'+query,{headers:{Cookie:'sso_session='+token}})).status).toBe(401);}finally{env.DB=original;}
 expect(await original.prepare('SELECT * FROM codes WHERE session_hash=?').bind(digest).first()).toBeNull();
});
test('discovery and public JWKS contain no private key',async()=>{
  expect((await (await call('/.well-known/openid-configuration')).json()).issuer).toBe(issuer);
  const jwks = await (await call('/jwks.json')).json(); expect(jwks.keys[0].n).toBeTruthy(); expect(jwks.keys[0].d).toBeUndefined();
});
test('failed logins from one IP do not lock the email for other IPs',async()=>{
 const home=await call('/'),cc=cookie(home,'sso_csrf');
 const request=(ip:string,password:string)=>call('/login',{method:'POST',headers:{Origin:issuer,Cookie:cc,'Content-Type':'application/x-www-form-urlencoded','CF-Connecting-IP':ip},body:new URLSearchParams({destination:'account',csrf:cc.split('=')[1],email:'test@example.com',password})});
 for(let i=0;i<10;i++)await request('192.0.2.1','incorrect');
 expect((await request('192.0.2.1','a-long-test-password')).status).toBe(429);
 expect((await request('192.0.2.2','a-long-test-password')).status).toBe(302);
});
test('reject unsafe redirect and missing PKCE',async()=>{
  const q = new URLSearchParams(query); q.set('redirect_uri','https://evil.example/callback');
  expect((await call('/authorize?'+q)).status).toBe(400);
  q.set('redirect_uri',query.get('redirect_uri')!); q.delete('code_challenge');
  expect((await call('/authorize?'+q)).status).toBe(400);
});
test('prompt none returns login_required with state',async()=>{
  const res = await call('/authorize?'+query+'&prompt=none');
  expect(new URL(res.headers.get('Location')!).searchParams.get('error')).toBe('login_required');
});
test('login, SSO, PKCE, token validation, replay prevention, logout',async()=>{
  const login = await call('/authorize?'+query); expect(login.status).toBe(200);
  const csrfCookie = cookie(login,'sso_csrf'); const csrf = csrfCookie.split('=')[1];
  expect((await post('/login',{csrf:'wrong',authorization:query.toString(),email:'test@example.com',password:'a-long-test-password'},csrfCookie)).status).toBe(403);
  const signed = await post('/login',{csrf,authorization:query.toString(),email:'test@example.com',password:'a-long-test-password'},csrfCookie);
  expect(signed.status).toBe(302); const session = cookie(signed,'sso_session');
  const target = new URL(signed.headers.get('Location')!);
  expect(target.origin+target.pathname).toBe(query.get('redirect_uri'));
  expect(target.searchParams.get('state')).toBe('state123');
  expect(target.searchParams.get('code')).toBeTruthy();
  const authorized = await call('/authorize?'+query,{headers:{Cookie:session}});
  expect(authorized.status).toBe(302);
  const ssoTarget = new URL(authorized.headers.get('Location')!);
  expect(ssoTarget.origin+ssoTarget.pathname).toBe(query.get('redirect_uri'));
  expect(ssoTarget.searchParams.get('state')).toBe('state123');
  expect(ssoTarget.searchParams.get('code')).toBeTruthy();
  expect(ssoTarget.searchParams.get('code')).not.toBe(target.searchParams.get('code'));
  const fields = {grant_type:'authorization_code',client_id:'app',redirect_uri:query.get('redirect_uri')!,code:target.searchParams.get('code')!,code_verifier:verifier};
  expect((await post('/token',{...fields,code_verifier:random()})).status).toBe(400);
  expect((await post('/token',{...fields,redirect_uri:'https://evil.example'})).status).toBe(400);
  const exchanges = await Promise.all([post('/token',fields),post('/token',fields)]);
  expect(exchanges.map(r=>r.status).sort()).toEqual([200,400]);
  const tokens = await exchanges.find(r=>r.status===200)!.json();
  const jwk = (await (await call('/jwks.json')).json()).keys[0];
  const {payload} = await jwtVerify(tokens.id_token,await importJWK(jwk,'RS256'),{issuer,audience:'app'});
  expect(payload.nonce).toBe('nonce123'); expect(payload.sub).toBe('u1');
  expect(payload.picture).toBe(issuer+'/avatars/u1');
  expect(payload.role).toBe('owner'); expect(payload.preferred_username).toBe('tester'); expect(payload.nickname).toBe('Test');
  expect(payload.email_verified).toBe(false);
  const info = await call('/userinfo',{headers:{Authorization:'Bearer '+tokens.access_token}}); expect(await info.json()).toMatchObject({email:'test@example.com',email_verified:false,role:'owner'});
  expect((await call('/userinfo',{headers:{Authorization:'Bearer '+tokens.id_token}})).status).toBe(401);
  const home = await call('/',{headers:{Cookie:session}}); const logoutCsrf = cookie(home,'sso_csrf');
  expect((await post('/logout',{csrf:logoutCsrf.split('=')[1]},session+'; '+logoutCsrf)).status).toBe(302);
  const after = await call('/authorize?'+query+'&prompt=none',{headers:{Cookie:session}});
  expect(new URL(after.headers.get('Location')!).searchParams.get('error')).toBe('login_required');
  expect((await call('/userinfo',{headers:{Authorization:'Bearer '+tokens.access_token}})).status).toBe(401);
});
test('GitHub plugin: account and OIDC login require an explicitly bound identity',async()=>{
  env.GITHUB_CLIENT_ID='test-client'; env.GITHUB_CLIENT_SECRET='test-secret';
  let githubId=123; let githubEmail='github@example.com';
  vi.stubGlobal('fetch',vi.fn(async(input: string)=>{
    if (input.includes('access_token')) return Response.json({access_token:'upstream-token',token_type:'bearer'});
    if (input.endsWith('/emails')) return Response.json([{email:githubEmail,primary:true,verified:true}]);
    return Response.json({id:githubId,login:'octocat',name:'GitHub Nick'});
  }));
  try {
    async function start(mode='login',sessionCookie='') {
      if(mode==='bind')await env.DB.prepare('INSERT OR REPLACE INTO reauth VALUES(?,?)').bind(await hash(sessionCookie.split('=')[1]),Math.floor(Date.now()/1000)+300).run();
      const page = await call(mode==='login'?'/authorize?'+query:'/',{headers:{Cookie:sessionCookie}});
      expect(page.headers.get('Content-Security-Policy')).toContain("form-action 'self' https://github.com;");
      const csrfCookie=cookie(page,'sso_csrf');
      const res=await post('/providers/github/start',{csrf:csrfCookie.split('=')[1],mode,...(mode==='login'?{authorization:query.toString()}:{})},csrfCookie+'; '+sessionCookie);
      expect(res.status).toBe(302);
      expect(new URL(res.headers.get('Location')!).searchParams.get('scope')).toBe('read:user user:email');
      const state=new URL(res.headers.get('Location')!).searchParams.get('state')!;
      return {path:'/providers/github/callback?code=mock&state='+state,cookies:cookie(res,'sso_oauth')+'; '+sessionCookie};
    }
    const counts=()=>env.DB.prepare(`SELECT (SELECT COUNT(*) FROM users) AS users,
      (SELECT COUNT(*) FROM identities) AS identities, (SELECT COUNT(*) FROM sessions) AS sessions,
      (SELECT COUNT(*) FROM codes) AS codes`).first();
    const before=await counts();
    for(const email of ['github@example.com','test@example.com']) {
      githubEmail=email;
      for(const mode of ['account','login']) {
        const flow=await start(mode);
        const denied=await call(flow.path,{headers:{Cookie:flow.cookies}});
        expect(denied.status).toBe(403);
        expect(await denied.json()).toMatchObject({error:'identity_not_bound'});
        expect(denied.headers.getSetCookie().some(c=>c.startsWith('sso_session='))).toBe(false);
        expect(await counts()).toEqual(before);
      }
    }
    const token=random(); await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(await hash(token),'u1',Math.floor(Date.now()/1000)+1000).run();
    const sessionCookie='sso_session='+token;
    githubEmail='different@example.com';
    const changed=await start('bind',sessionCookie);
    expect((await call(changed.path,{headers:{Cookie:changed.cookies.split(';')[0]}})).status).toBe(403);
    const explicit=await start('bind',sessionCookie);
    expect((await call(explicit.path,{headers:{Cookie:explicit.cookies}})).status).toBe(302);
    expect(await env.DB.prepare('SELECT user_id FROM identities WHERE provider=? AND subject=?').bind('github',String(githubId)).first()).toEqual({user_id:'u1'});

    for(const mode of ['account','login']) {
      const flow=await start(mode);
      expect((await call(flow.path)).status).toBe(400);
      const logged=await call(flow.path,{headers:{Cookie:flow.cookies}});
      expect(logged.status).toBe(302);
      expect((await call(flow.path,{headers:{Cookie:flow.cookies}})).status).toBe(400);
      const session=cookie(logged,'sso_session');
      expect(await env.DB.prepare('SELECT user_id FROM sessions WHERE token_hash=?').bind(await hash(session.split('=')[1])).first()).toEqual({user_id:'u1'});
      const location=logged.headers.get('Location');
      if(mode==='account') expect(location).toBe(issuer+'/');
      else {
        expect(location).toBe(issuer+'/authorize?'+query);
        const authorized=await call('/authorize?'+query,{headers:{Cookie:session}});
        expect(authorized.status).toBe(302);
        const target=new URL(authorized.headers.get('Location')!);
        expect(target.origin+target.pathname).toBe(query.get('redirect_uri'));
        expect(target.searchParams.get('state')).toBe(query.get('state'));
        expect(target.searchParams.get('code')).toBeTruthy();
      }
    }
    githubId=456;
    const conflict=await start('bind',sessionCookie);
    expect((await call(conflict.path,{headers:{Cookie:conflict.cookies}})).status).toBe(409);
    // Revoke after the final session read, before the identity INSERT.
    const raceToken=random(),raceHash=await hash(raceToken);
    await env.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES(?,?,?,?,?,?,?)').bind('bind-race','bindrace@example.com','Race',await passwordHash('bind-race-password',random()),'bind_race','Race','user').run();
    await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(raceHash,'bind-race',Math.floor(Date.now()/1000)+1000).run();
    githubId=789;githubEmail='bindrace-external@example.com';
    const racing=await start('bind','sso_session='+raceToken);
    const originalDb=env.DB;let reads=0;
    env.DB=new Proxy(originalDb,{get(target,key){
      if(key==='prepare')return(sql:string)=>{const stmt=target.prepare(sql);if(!sql.startsWith('SELECT u.* FROM sessions s'))return stmt;return{bind(...args:any[]){const bound=stmt.bind(...args);return{async first(){const user=await bound.first();if(++reads===2)await originalDb.prepare('DELETE FROM sessions WHERE token_hash=?').bind(raceHash).run();return user;}};}};};
      const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;
    }});
    try{expect((await call(racing.path,{headers:{Cookie:racing.cookies}})).status).toBe(409);}finally{env.DB=originalDb;}
    expect(await env.DB.prepare('SELECT * FROM identities WHERE subject=?').bind('789').first()).toBeNull();
  } finally {vi.unstubAllGlobals();}
});
