import { importJWK, jwtVerify, SignJWT } from 'jose';
import { equal, hash, now, random, verifyPassword } from './crypto';
import {providers, type ProviderEnv} from './providers';
import {social} from './social';
import {admin} from './admin';
import {isStaff,roleLabel,type Role} from './roles';
import {avatar,avatarImage,avatarUrl} from './avatar';
import {renderPage,safeReturnTo,renderErrorPage} from './ui';
import {account} from './account';
import {register,registrationEnabled} from './registration';
import {resolveProviders} from './providers/config';
import {reauthenticate} from './reauth';
import {hasDuplicateParameters} from './parameters';
import {ipRateLimit,tooManyAttempts,type RateLimitEnv} from './rate-limit';
import type {MailEnv} from './mail';
import {isEmailVerified,recovery,sendRecoveryEmail,verificationEmailCoolingDown} from './recovery';
export interface Env extends ProviderEnv, RateLimitEnv, MailEnv { DB: D1Database; ISSUER: string; KEY_ID: string; SIGNING_JWK: string; DEV_HTTP_ORIGIN?: string; CONFIG_ENCRYPTION_KEY?:string; GITHUB_CONFIG_GENERATION?:number; SITE_TITLE?:string }
export type User = { id: string; email: string; name: string; password_hash: string; username:string; nickname:string; role:Role; auth_version:number; email_verified_at:number|null; email_verification_required:number };
type Client = { id: string; name: string; redirect_uris: string; auth_version:number };
type Code = { user_id: string; client_id: string; redirect_uri: string; challenge: string; nonce: string | null; scope: string; session_hash:string; client_version:number; auth_time:number|null };
const esc = (s: string) => s.replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]!));
const json = (data: unknown, status = 200) => Response.json(data, {status});
const error = (name: string, status = 400) => json({error: name}, status);
const redirect = (url: string) => new Response(null, {status: 302, headers: {Location: url}});
function providerForms(e:Env, csrf:string, mode:'login'|'bind'|'account', auth='') {
  if(mode==='login' && (new URLSearchParams(auth).get('prompt')==='login' || new URLSearchParams(auth).has('max_age'))) return '<p class="notice">此应用要求重新验证身份，请使用本地密码登录；GitHub 登录无法保证本次重新认证。</p>';
  const forms=[...providers.values()].filter(p=>p.enabled(e)).map(p=>'<form method="post" action="/providers/'+esc(p.id)+'/start"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><input type="hidden" name="mode" value="'+mode+'"><input type="hidden" name="authorization" value="'+esc(auth)+'"><button class="secondary" type="submit">'+ (mode==='bind'?'绑定 ':'使用 ') +esc(p.label)+(mode==='bind'?' 账号':' 登录')+'</button></form>').join('');
  return forms?'<div class="auth-providers">'+forms+'</div>':'';
}
function cookieName(e: Env, kind: string) { return `${e.ISSUER.startsWith('https:') ? '__Host-' : ''}sso_${kind}`; }
function cookie(r: Request, e: Env, kind: string) {
  return (r.headers.get('Cookie') || '').split(';').map(v => v.trim()).find(v => v.startsWith(cookieName(e, kind) + '='))?.split('=')[1] || '';
}
function setCookie(res: Response, e: Env, kind: string, value: string, age: number) {
  res.headers.append('Set-Cookie', `${cookieName(e, kind)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${e.ISSUER.startsWith('https:') ? '; Secure' : ''}`);
}
function page(e:Env,title: string, body: string, status = 200) {
  return renderPage(title,body,{layout:'auth',status,siteTitle:e.SITE_TITLE});
}
function loginForm(csrf:string,email='',authorization='',destination='account') {
  return '<form method="post" action="/login"><input type="hidden" name="csrf" value="'+esc(csrf)+'">'+(authorization?'<input type="hidden" name="authorization" value="'+esc(authorization)+'">':'<input type="hidden" name="destination" value="'+esc(destination)+'">')+'<label class="field" for="login-email">邮箱<input id="login-email" name="email" type="email" autocomplete="username" required maxlength="254" value="'+esc(email)+'"></label><label class="field" for="login-password">密码<input id="login-password" name="password" type="password" autocomplete="current-password" required maxlength="256"></label><button type="submit">'+(authorization?'登录并继续':destination==='admin'?'登录后台':'登录账户')+'</button></form>';
}
function loginBack(authorization:string,adminLogin:boolean,accountLogin:boolean) {
  return accountLogin?'/':adminLogin?'/admin':'/authorize?'+authorization;
}
async function session(r: Request, e: Env) {
  const token = cookie(r, e, 'session');
  if (!token) return null;
  return e.DB.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0 AND (u.email_verification_required=0 OR u.email_verified_at IS NOT NULL)').bind(await hash(token), now()).first<User>();
}
function bindingCards(e:Env,csrf:string,identities:{provider:string;subject:string}[]) {
  return '<div class="provider-list">'+[...providers.values()].map(p=>{
    const linked=identities.find(i=>i.provider===p.id);
    return '<div class="provider-card"><h3>'+esc(p.label)+'</h3>'+(linked?'<p><span class="badge success">已绑定</span></p><p class="mono">账号 ID：'+esc(linked.subject)+'</p>':'<p class="muted">未绑定'+(p.enabled(e)?'':' · 管理员尚未启用此渠道')+'</p>'+(p.enabled(e)?'<form method="post" action="/providers/'+esc(p.id)+'/start"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><input type="hidden" name="mode" value="bind"><button class="secondary" type="submit">绑定 '+esc(p.label)+' 账号</button></form>':''))+'</div>';
  }).join('')+'</div>';
}
function sameOrigin(r: Request, e: Env) { return r.headers.get('Origin') === e.ISSUER; }
async function form(r: Request, max = 8192) {
  if (!r.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded')) throw new Error('bad_form');
  const reader = r.body?.getReader();
  let text = ''; let size = 0; const decoder = new TextDecoder();
  if (reader) while (true) {
    const {done, value} = await reader.read(); if (done) break;
    size += value.byteLength; if (size > max) { await reader.cancel(); throw new Error('bad_form'); }
    text += decoder.decode(value, {stream:true});
  }
  text += decoder.decode();
  const params=new URLSearchParams(text);
  if(hasDuplicateParameters(params)) throw new Error('bad_form');
  return params;
}
async function limited(e: Env, key: string, max: number) {
  const t = now();
  const row = await e.DB.prepare('INSERT INTO rate_limits(key,count,expires_at) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires_at<=? THEN 1 ELSE count+1 END, expires_at=CASE WHEN expires_at<=? THEN excluded.expires_at ELSE expires_at END RETURNING count').bind(await hash(key), t+900, t, t).first<{count:number}>();
  return !row || row.count > max;
}
async function authorization(p: URLSearchParams, e: Env) {
  if(hasDuplicateParameters(p)) return null;
  const client = await e.DB.prepare('SELECT * FROM clients WHERE id=? AND disabled=0').bind(p.get('client_id') || '').first<Client>();
  if (!client || !(JSON.parse(client.redirect_uris) as string[]).includes(p.get('redirect_uri') || '')) return null;
  const scopes = (p.get('scope') || '').split(' ');
  if (p.get('response_type') !== 'code' || !scopes.includes('openid') || scopes.some(s => !['openid','email','profile'].includes(s)) || p.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(p.get('code_challenge') || '') || !p.get('state') || p.get('state')!.length > 1024 || (p.get('nonce') || '').length > 512) return null;
  if (p.has('prompt') && !['none','login'].includes(p.get('prompt')!)) return null;
  if (p.has('max_age') && (!/^[0-9]+$/.test(p.get('max_age')!) || !Number.isSafeInteger(Number(p.get('max_age'))))) return null;
  if (['request','request_uri','response_mode'].some(k => p.has(k))) return null;
  return client;
}
async function issueCode(p:URLSearchParams,e:Env,client:Client,sessionHash:string,userId:string,justAuthenticated=false,rotation?:{create:D1PreparedStatement;oldHash:string}):Promise<Response|null> {
  if(p.get('prompt')==='login' && !justAuthenticated)return null;
  const maxAge=p.has('max_age')?Number(p.get('max_age')):null;
  const code=random();
  const codeHash=await hash(code);
  const statement=e.DB.prepare(`INSERT INTO codes(token_hash,user_id,client_id,redirect_uri,challenge,nonce,scope,expires_at,session_hash,client_version,auth_time)
    SELECT ?,s.user_id,c.id,?,?,?,?,unixepoch()+60,s.token_hash,c.auth_version,s.auth_time
    FROM sessions s JOIN users u ON u.id=s.user_id JOIN clients c ON c.id=?
    WHERE s.token_hash=? AND s.user_id=? AND s.expires_at>unixepoch() AND u.disabled=0 AND (u.email_verification_required=0 OR u.email_verified_at IS NOT NULL)
    AND c.disabled=0 AND c.auth_version=? AND EXISTS(SELECT 1 FROM json_each(c.redirect_uris) WHERE value=?)
    AND (? IS NULL OR (s.auth_time IS NOT NULL AND s.auth_time<=unixepoch() AND ((?=0 AND ?=1) OR (? > 0 AND unixepoch()-s.auth_time<=?))))
    RETURNING token_hash`).bind(codeHash,p.get('redirect_uri'),p.get('code_challenge'),p.get('nonce'),p.get('scope'),client.id,sessionHash,userId,client.auth_version,p.get('redirect_uri'),maxAge,maxAge,justAuthenticated?1:0,maxAge,maxAge);
  let inserted;
  if(rotation) {
    const results=await e.DB.batch([
      rotation.create,
      statement,
      e.DB.prepare('DELETE FROM sessions WHERE token_hash=? AND EXISTS(SELECT 1 FROM codes WHERE token_hash=?)').bind(rotation.oldHash,codeHash),
      e.DB.prepare('DELETE FROM sessions WHERE token_hash=? AND NOT EXISTS(SELECT 1 FROM codes WHERE token_hash=?)').bind(sessionHash,codeHash)
    ]);
    inserted=results[1].results.length>0;
  } else inserted=await statement.first();
  if(!inserted)return null;
  const target=new URL(p.get('redirect_uri')!); target.searchParams.set('code',code); target.searchParams.set('state',p.get('state')!); target.searchParams.set('iss',e.ISSUER);
  return redirect(target.href);
}
async function publicJwk(e: Env) {
  const { kty, n, e: exponent } = JSON.parse(e.SIGNING_JWK);
  return {kty, n, e: exponent, alg:'RS256', use:'sig', kid:e.KEY_ID};
}
async function readSiteTitle(e:Env) {
  // Protocol-only requests may have no database; appearance also defaults during staged upgrades.
  try {return (await e.DB.prepare('SELECT title FROM appearance_settings WHERE id=1').first<{title:string}>())?.title || 'Misaka SSO';}
  catch {return 'Misaka SSO';}
}
async function route(r: Request, e: Env, ctx?: ExecutionContext): Promise<Response> {
  const u = new URL(r.url);
  const issuer = new URL(e.ISSUER);
  if (issuer.origin !== e.ISSUER || (issuer.protocol !== 'https:' && !(issuer.protocol==='http:' && ['localhost','127.0.0.1'].includes(issuer.hostname)))) return error('invalid_server_configuration', 500);
  if (u.origin !== e.ISSUER) return error('invalid_host', 400);
  const rateResponse=await ipRateLimit(r,e);
  if(rateResponse) return rateResponse;
  if(!['/token','/userinfo','/jwks.json','/.well-known/openid-configuration'].includes(u.pathname) && !u.pathname.startsWith('/assets/') && !u.pathname.startsWith('/avatars/')) e={...e,SITE_TITLE:await readSiteTitle(e)};
  if(u.pathname==='/register') return register(r,e,{cookie,setCookie,form,limited});
  if(u.pathname==='/verify-email/resend' && r.method==='GET') return redirect('/');
  if(u.pathname==='/' || u.pathname==='/authorize' || u.pathname.startsWith('/providers/')) e=await resolveProviders(e);
  let pending:Promise<void>|undefined;
  const recoveryResponse=await recovery(r,e,{cookie,setCookie,form,limited,waitUntil(work){
    if(ctx) ctx.waitUntil(work); else pending=work.catch(()=>{});
  }});
  if(recoveryResponse) { await pending; return recoveryResponse; }
  const accountResponse=await account(r,e,{session,cookie,setCookie,form,limited});
  if(accountResponse) return accountResponse;
  const reauthResponse=await reauthenticate(r,e,{session,cookie,setCookie,form,limited});
  if(reauthResponse)return reauthResponse;
  const avatarResponse = await avatar(r,e,{session,cookie,setCookie,form});
  if (avatarResponse) return avatarResponse;
  const adminResponse = await admin(r,e,{session,cookie,setCookie,form});
  if (adminResponse) return adminResponse;
  const socialResponse = await social(r,e,{session,cookie,setCookie,authorization,form,limited});
  if (socialResponse) return socialResponse;
  if (r.method === 'GET' && u.pathname === '/.well-known/openid-configuration') return json({
    issuer:e.ISSUER, authorization_endpoint:e.ISSUER+'/authorize', token_endpoint:e.ISSUER+'/token', userinfo_endpoint:e.ISSUER+'/userinfo', jwks_uri:e.ISSUER+'/jwks.json',
    response_types_supported:['code'], grant_types_supported:['authorization_code'], subject_types_supported:['public'], id_token_signing_alg_values_supported:['RS256'], scopes_supported:['openid','email','profile'], token_endpoint_auth_methods_supported:['none'], code_challenge_methods_supported:['S256'], claims_supported:['sub','iss','aud','exp','iat','auth_time','nonce','email','email_verified','name']
  });
  if (r.method === 'GET' && u.pathname === '/jwks.json') return json({keys:[await publicJwk(e)]});
  if (r.method === 'GET' && u.pathname === '/') {
    const user = await session(r,e); const csrf = random();
    const requestedReturnTo=safeReturnTo(u.searchParams.get('return_to'));
    const returnTo=requestedReturnTo.startsWith('/authorize?')?requestedReturnTo:'';
    const auth=returnTo.startsWith('/authorize?')?new URLSearchParams(returnTo.slice('/authorize?'.length)).toString():'';
    let body=loginForm(csrf,'',auth,'account')+'<p class="footer-note"><a href="/forgot-password'+(returnTo?'?return_to='+encodeURIComponent(returnTo):'')+'">忘记密码？</a></p>'+providerForms(e,csrf,auth?'login':'account',auth);
    let topActions='';
    if (user) {
      const identities = await e.DB.prepare('SELECT provider,subject FROM identities WHERE user_id=?').bind(user.id).all<{provider:string;subject:string}>();
      topActions=(isStaff(user.role)?'<a class="button secondary small" href="/admin">管理后台</a>':'')+'<form method="post" action="/logout"><input type="hidden" name="csrf" value="'+csrf+'"><button class="secondary small" type="submit">退出登录</button></form>';
      body='<section class="panel profile-panel"><div class="profile-head">'+avatarImage(user.id)+'<div><h2>'+esc(user.nickname)+'</h2><p class="muted">'+esc(user.email)+'</p><span class="badge">'+esc(roleLabel(user.role))+'</span></div></div><a class="button secondary" href="/account/avatar">更换头像</a></section><div class="account-grid"><section class="panel"><h2>个人资料</h2><dl class="details-grid"><dt>用户名</dt><dd>'+esc(user.username)+'</dd><dt>昵称</dt><dd><div class="nickname-editor"><span id="nickname-value">'+esc(user.nickname)+'</span><a id="nickname-edit" class="inline-edit" href="/account/profile" aria-controls="nickname-form" aria-expanded="false">编辑</a><form id="nickname-form" method="post" action="/account/profile" hidden><input type="hidden" name="csrf" value="'+csrf+'"><label class="visually-hidden" for="nickname-input">昵称</label><input id="nickname-input" name="nickname" value="'+esc(user.nickname)+'" required maxlength="100" autocomplete="nickname"><button type="submit" class="small">保存</button><button id="nickname-cancel" type="button" class="small secondary">取消</button></form></div></dd><dt>邮箱</dt><dd>'+esc(user.email)+' <a class="inline-edit" href="/account/email">修改邮箱</a></dd></dl></section><section class="panel"><h2>关联身份</h2><p class="muted">绑定后，可使用第三方账户登录本站。</p>'+bindingCards(e,csrf,identities.results)+'</section></div><section class="panel account-security"><div><h2>密码与登录</h2><p class="muted">修改密码后，所有中央登录会话都会失效，需要重新登录。</p></div><a class="button secondary" href="/account/password">修改密码</a></section>';
    }
    if(!user && await registrationEnabled(e)) body+='<div class="auth-links"><p>还没有账号？<a href="/register'+(returnTo?'?return_to='+encodeURIComponent(returnTo):'')+'">注册账号</a></p></div>';
    if(!user && u.searchParams.get('registered')==='1') body='<p class="notice success" role="status">注册成功。请查收验证邮件，确认邮箱后再登录；如未收到，使用注册邮箱和密码登录即可重新发送。</p>'+body;
    if(!user && u.searchParams.get('email_changed')==='1') body='<p class="notice success" role="status">邮箱已修改。请使用新邮箱重新登录。</p>'+body;
    if(user && u.searchParams.has('profile_saved')) body='<p class="notice success" role="status">昵称已保存。</p>'+body;
    if(!user && u.searchParams.has('password_changed')) body='<p class="notice success" role="status">密码已修改，请使用新密码重新登录。</p>'+body;
    if(user) body+='<script src="/assets/account.js" defer></script>';
    const res=renderPage(user?'账户中心':'登录账户',body,{layout:user?'account':'auth',description:user?'管理个人资料、密码和关联身份。':'',topActions:user?topActions:undefined,siteTitle:e.SITE_TITLE});
    setCookie(res,e,'csrf',csrf,600); if(user) setCookie(res,e,'account_csrf',csrf,600); return res;
  }
  if (r.method === 'GET' && u.pathname === '/authorize') {
    const client = await authorization(u.searchParams,e); if (!client) return error('invalid_request');
    const user = await session(r,e);
    const issued=user?await issueCode(u.searchParams,e,client,await hash(cookie(r,e,'session')),user.id):null;
    if(issued)return issued;
    {
      if (u.searchParams.get('prompt') === 'none') {
        const target = new URL(u.searchParams.get('redirect_uri')!); target.searchParams.set('error','login_required'); target.searchParams.set('state',u.searchParams.get('state')!); return redirect(target.href);
      }
      if(user && !u.searchParams.has('max_age') && u.searchParams.get('prompt')!=='login')return error('login_required',401);
      const csrf = random();
      const authorizationValue=u.searchParams.toString();
      const returnTo='/authorize?'+authorizationValue;
      const recoveryLink='/forgot-password?return_to='+encodeURIComponent(returnTo);
      const res = page(e,'登录', '<section><p class="notice">继续访问 <strong>'+esc(client.name)+'</strong></p>'+loginForm(csrf,'',authorizationValue)+'<p class="footer-note"><a href="'+esc(recoveryLink)+'">忘记密码？</a></p></section>');
      const html = await res.text();
      const signup = !user && await registrationEnabled(e) ? '<p class="footer-note"><a href="/register?return_to='+encodeURIComponent(returnTo)+'">注册账号</a> · 注册后需验证邮箱，再继续登录。</p>' : '';
      const enriched = new Response(html.replace('</main>',providerForms(e,csrf,'login',authorizationValue)+signup+'</main>'),{headers:res.headers});
      setCookie(enriched,e,'csrf',csrf,600); return enriched;
    }
  }
  if (r.method === 'POST' && u.pathname === '/login') {
    if (!sameOrigin(r,e)) return renderErrorPage('登录未完成','请求来源无效，请从本站登录页重新提交。',403,'/','返回登录页',e.SITE_TITLE);
    const p = await form(r); const csrf = cookie(r,e,'csrf');
    if (!csrf || !equal(csrf,p.get('csrf') || '')) return renderErrorPage('登录表单已过期','请重新打开登录页，再输入邮箱和密码。',403,'/','重新打开登录页',e.SITE_TITLE);
    const auth = new URLSearchParams(p.get('authorization') || '');
    const adminLogin = p.get('destination') === 'admin';
    const accountLogin = p.get('destination') === 'account';
    const client=!adminLogin && !accountLogin?await authorization(auth,e):null;
    if (!adminLogin && !accountLogin && !client) return error('invalid_request');
    const email = (p.get('email') || '').trim().toLowerCase(); const password = p.get('password') || '';
    if (email.length > 254 || password.length > 256 || !password) return page(e,'登录失败','<section><p class="notice error" role="alert">请输入有效的邮箱和密码。</p>'+loginForm(csrf,email,auth.toString(),adminLogin?'admin':'account')+'</section>');
    if (await limited(e,'ip:'+(r.headers.get('CF-Connecting-IP') || 'local'),50) || await limited(e,'login-pair:'+(r.headers.get('CF-Connecting-IP') || 'local')+':'+email,10)) return tooManyAttempts(900,r,e.SITE_TITLE);
    const user = await e.DB.prepare('SELECT * FROM users WHERE email=? AND disabled=0').bind(email).first<User>();
    const ok = await verifyPassword(password,user?.password_hash || 'pbkdf2$100000$dummy$0000000000000000000000000000000000000000000');
    const authenticatedAt=now();
    if (!user || !ok) return page(e,'登录失败','<section><p class="notice error" role="alert">邮箱或密码不正确，请检查后重试。</p>'+loginForm(csrf,email,auth.toString(),adminLogin?'admin':'account')+'<p class="footer-note"><a href="'+esc(loginBack(auth.toString(),adminLogin,accountLogin))+'">返回登录</a></p></section>');
    if (adminLogin && !isStaff(user.role)) return renderErrorPage('无法进入管理后台','只有主人或管理员可以登录后台。你的账户仍可访问个人账户中心。',403,'/','返回账户中心',e.SITE_TITLE);
    if (user.email_verification_required===1 && user.email_verified_at===null) {
      const continuation=client?'/authorize?'+auth.toString():adminLogin?'/admin':'/';
      let message='验证邮件已发送。请检查收件箱；如需重新发送，请在 2 分钟后重试。',status=200;
      if(!await verificationEmailCoolingDown(e,user.id)) {
        if(await limited(e,'recovery-email:verify_email:'+email,3)) {message='邮箱尚未验证。验证邮件发送过于频繁，请稍后再登录重试。';status=429;}
        else {
          try {
            if(await sendRecoveryEmail(e,'verify_email',user.email,continuation)) message='邮箱尚未验证，验证邮件已重新发送。请查收邮件并完成验证后再登录。';
          }
          catch(err) {
            if(!(err instanceof Error) || err.message!=='mail_failed') throw err;
            message='邮箱尚未验证，验证邮件暂时发送失败。请稍后重新登录重试。';status=503;
          }
        }
      }
      const tone=status===200?'':status===429?' warning':' error';
      const res=page(e,'邮箱待验证','<section><p class="notice'+tone+'" role="'+(status===200?'status':'alert')+'">'+esc(message)+'</p><p class="footer-note"><a href="'+esc(loginBack(auth.toString(),adminLogin,accountLogin))+'">返回登录</a></p></section>',status);
      if(status===429)res.headers.set('Retry-After','900');
      return res;
    }
    const token = random(); const old = cookie(r,e,'session');
    const tokenHash=await hash(token);
    const create=e.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at,auth_time) SELECT ?,id,?,? FROM users WHERE id=? AND password_hash=? AND auth_version=? AND disabled=0 AND (email_verification_required=0 OR email_verified_at IS NOT NULL) RETURNING token_hash').bind(tokenHash,now()+28800,authenticatedAt,user.id,user.password_hash,user.auth_version);
    let res:Response|null;
    if(client) {
      res=await issueCode(auth,e,client,tokenHash,user.id,true,{create,oldHash:await hash(old)});
      if(!res)return error('login_required',401);
    } else {
      const created=await e.DB.batch([
        create,
        e.DB.prepare('DELETE FROM sessions WHERE token_hash=? AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=?)').bind(await hash(old),tokenHash)
      ]);
      if(!created[0].results.length)return error('credentials_changed',409);
      res=redirect(adminLogin?e.ISSUER+'/admin':e.ISSUER+'/');
    }
    setCookie(res,e,'session',token,28800); setCookie(res,e,'csrf','',0); return res;
  }
  if (r.method === 'POST' && u.pathname === '/token') {
    const p = await form(r); if (p.get('grant_type') !== 'authorization_code') return error('unsupported_grant_type');
    if (r.headers.has('Authorization') || p.has('client_secret')) return error('invalid_client',401);
    const verifier = p.get('code_verifier') || ''; if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return error('invalid_grant');
    const client = await e.DB.prepare('SELECT id FROM clients WHERE id=? AND disabled=0').bind(p.get('client_id') || '').first();
    if (!client) return error('invalid_client',401);
    // DELETE RETURNING consumes the code atomically, including during concurrent exchanges.
    const code = await e.DB.prepare('DELETE FROM codes WHERE token_hash=? AND client_id=? AND redirect_uri=? AND challenge=? AND expires_at>? AND EXISTS(SELECT 1 FROM sessions s WHERE s.token_hash=codes.session_hash AND s.expires_at>?) AND EXISTS(SELECT 1 FROM clients c,json_each(c.redirect_uris) j WHERE c.id=codes.client_id AND c.auth_version=codes.client_version AND c.disabled=0 AND j.value=codes.redirect_uri) RETURNING *').bind(await hash(p.get('code') || ''),p.get('client_id'),p.get('redirect_uri'),await hash(verifier),now(),now()).first<Code>();
    if (!code) return error('invalid_grant');
    const user = await e.DB.prepare('SELECT * FROM users WHERE id=? AND disabled=0 AND (email_verification_required=0 OR email_verified_at IS NOT NULL)').bind(code.user_id).first<User>(); if (!user) return error('invalid_grant');
    const key = await importJWK(JSON.parse(e.SIGNING_JWK),'RS256');
    const claims: Record<string,unknown> = {};
    if(code.auth_time!==null)claims.auth_time=code.auth_time;
    if (code.scope.split(' ').includes('email')) { claims.email=user.email; claims.email_verified=isEmailVerified(user); }
    if (code.scope.split(' ').includes('profile')) { claims.name=user.nickname; claims.nickname=user.nickname; claims.preferred_username=user.username; claims.role=user.role; claims.picture=avatarUrl(e,user.id); }
    const id = await new SignJWT({...claims,...(code.nonce ? {nonce:code.nonce} : {})}).setProtectedHeader({alg:'RS256',kid:e.KEY_ID,typ:'JWT'}).setIssuer(e.ISSUER).setAudience(code.client_id).setSubject(user.id).setIssuedAt().setExpirationTime('5m').sign(key);
    const access = await new SignJWT({scope:code.scope,client_id:code.client_id,cv:code.client_version,ver:user.auth_version,sid:code.session_hash}).setProtectedHeader({alg:'RS256',kid:e.KEY_ID,typ:'at+jwt'}).setIssuer(e.ISSUER).setAudience(e.ISSUER+'/userinfo').setSubject(user.id).setIssuedAt().setExpirationTime('5m').sign(key);
    return json({access_token:access,id_token:id,token_type:'Bearer',expires_in:300,scope:code.scope});
  }
  if (r.method === 'GET' && u.pathname === '/userinfo') {
    try {
      const bearer = r.headers.get('Authorization') || ''; if (!bearer.startsWith('Bearer ')) throw new Error();
      const key = await importJWK(await publicJwk(e),'RS256');
      const {payload} = await jwtVerify(bearer.slice(7),key,{issuer:e.ISSUER,audience:e.ISSUER+'/userinfo',algorithms:['RS256'],typ:'at+jwt',requiredClaims:['sub','exp','iat']});
      const user = await e.DB.prepare('SELECT u.* FROM users u WHERE u.id=? AND u.disabled=0 AND (u.email_verification_required=0 OR u.email_verified_at IS NOT NULL) AND u.auth_version=? AND EXISTS(SELECT 1 FROM sessions s WHERE s.token_hash=? AND s.user_id=u.id AND s.expires_at>?) AND EXISTS(SELECT 1 FROM clients WHERE id=? AND auth_version=? AND disabled=0)').bind(payload.sub,payload.ver,payload.sid,now(),payload.client_id,payload.cv).first<User>(); if (!user) throw new Error();
      const scope = String(payload.scope).split(' '); return json({sub:user.id,...(scope.includes('email') ? {email:user.email,email_verified:isEmailVerified(user)} : {}),...(scope.includes('profile') ? {name:user.nickname,nickname:user.nickname,preferred_username:user.username,role:user.role,picture:avatarUrl(e,user.id)} : {})});
    } catch { const res = error('invalid_token',401); res.headers.set('WWW-Authenticate','Bearer error="invalid_token"'); return res; }
  }
  if (r.method === 'POST' && u.pathname === '/logout') {
    if (!sameOrigin(r,e)) return error('forbidden',403); const p = await form(r); const csrf = cookie(r,e,'csrf');
    if (!csrf || !equal(csrf,p.get('csrf') || '')) return error('forbidden',403);
    await e.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await hash(cookie(r,e,'session'))).run();
    const res = redirect(e.ISSUER+'/'); setCookie(res,e,'session','',0); setCookie(res,e,'csrf','',0); return res;
  }
  return error('not_found',404);
}
export default {
  async fetch(r: Request, e: Env, ctx?: ExecutionContext): Promise<Response> {
    let res: Response;
    try { res = await route(r,e,ctx); } catch (err) {
      const badForm=err instanceof Error && err.message === 'bad_form';
      if (badForm && r.headers.get('Accept')?.includes('text/html') && new URL(r.url).pathname!=='/token') {
        res=renderErrorPage('表单无效','表单格式无效或内容过大，请返回页面重新填写。',400,'/','返回首页',await readSiteTitle(e));
      } else res = error(badForm ? 'invalid_request' : 'server_error',badForm ? 400 : 500);
    }
    res.headers.set('Cache-Control','no-store'); res.headers.set('Pragma','no-cache');
    // Browsers can enforce the submitting document's form-action across the OAuth redirect.
    const githubFormPage = r.method==='GET' && res.status===200 && ['/', '/authorize'].includes(new URL(r.url).pathname);
    const formAction = githubFormPage ? "'self' https://github.com" : "'self'";
    res.headers.set('Content-Security-Policy',`default-src 'none'; img-src 'self' data: blob:; script-src 'self'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`);
    // no-referrer makes browser navigation POSTs send Origin: null, breaking our origin check.
    // same-origin preserves same-site form origins without leaking referrers cross-origin.
    if(!res.headers.has('Referrer-Policy')) res.headers.set('Referrer-Policy','same-origin');
    res.headers.set('X-Content-Type-Options','nosniff'); res.headers.set('X-Frame-Options','DENY');
    if (e.ISSUER.startsWith('https:')) res.headers.set('Strict-Transport-Security','max-age=31536000');
    return res;
  },
  async scheduled(_event: ScheduledEvent, e: Env) {
    await e.DB.batch(['sessions','codes','rate_limits','oauth_states','account_action_tokens','email_changes'].map(t => e.DB.prepare(`DELETE FROM ${t} WHERE expires_at<=?`).bind(now())));
  }
};
