import type {Env,User} from './index';
import {hash,now,random,equal,verifyPassword} from './crypto';
import {escape,renderPage,safeReturnTo} from './ui';
import {isStaff} from './roles';
import {userRateLimit,tooManyAttempts} from './rate-limit';

export async function recentlyVerified(e:Env,sessionToken:string) {
 return Boolean(await e.DB.prepare('SELECT 1 FROM reauth r JOIN sessions s ON s.token_hash=r.session_hash JOIN users u ON u.id=s.user_id WHERE r.session_hash=? AND r.expires_at>? AND s.expires_at>? AND u.disabled=0').bind(await hash(sessionToken),now(),now()).first());
}

function form(csrf:string,returnTo:string,error='') {
 return '<section class="panel"><p class="muted">为保护账户安全，敏感操作前需要再次输入当前密码。验证后 5 分钟内可继续操作。</p>'+(error?'<p class="notice error" role="alert">'+escape(error)+'</p>':'')+'<form class="stack" method="post" action="/account/reauth"><input type="hidden" name="csrf" value="'+escape(csrf)+'">'+(returnTo?'<input type="hidden" name="return_to" value="'+escape(returnTo)+'">':'')+'<label class="field">当前密码<input name="password" type="password" autocomplete="current-password" required maxlength="256" autofocus></label><div class="form-actions"><button type="submit">验证并继续</button><a class="button secondary" href="'+escape(returnTo || '/')+'">取消</a></div></form></section>';
}

export const reauthRequired=(returnTo='',siteTitle?:string)=>{
 const target=safeReturnTo(returnTo,'/');
 const href='/account/reauth?return_to='+encodeURIComponent(target);
 return renderPage('需要再次验证身份','<section class="panel account-editor"><p>此操作需要验证当前密码，验证后 5 分钟内可执行敏感操作。仅第三方登录且无本地密码的账号暂不支持此操作。</p><div class="page-actions"><a class="button" href="'+escape(href)+'">验证身份</a><a class="button secondary" href="'+escape(target)+'">返回原页面</a></div></section>',{layout:'account',status:403,siteTitle});
};

interface Helpers {session(r:Request,e:Env):Promise<User|null>;cookie(r:Request,e:Env,k:string):string;setCookie(r:Response,e:Env,k:string,v:string,age:number):void;form(r:Request):Promise<URLSearchParams>;limited(e:Env,key:string,max:number):Promise<boolean>}

export async function reauthenticate(r:Request,e:Env,h:Helpers):Promise<Response|null> {
 const url=new URL(r.url);
 if(url.pathname!=='/account/reauth') return null;
 const user=await h.session(r,e);
 if(!user)return renderPage('请先登录','<section class="panel"><p>登录状态已失效，请重新登录后再进行敏感操作。</p><a class="button" href="/">前往登录</a></section>',{layout:'auth',status:401,siteTitle:e.SITE_TITLE});
 if(r.method==='POST'){
  if(r.headers.get('Origin')!==e.ISSUER)return renderPage('验证未完成','<section class="panel"><p class="notice error" role="alert">请求来源校验失败，请从本站页面重新提交。</p><a class="button secondary" href="/account/reauth">重新验证</a></section>',{layout:'account',status:403,siteTitle:e.SITE_TITLE});
  const p=await h.form(r),csrf=h.cookie(r,e,'reauth_csrf');
  const returnTo=safeReturnTo(p.get('return_to'),'/');
  if(!csrf || !equal(csrf,p.get('csrf') || '')) {
   const nextCsrf=random();
   const res=renderPage('验证未完成',form(nextCsrf,returnTo,'表单已过期，请重新输入当前密码。'),{layout:'account',status:403,siteTitle:e.SITE_TITLE});
   h.setCookie(res,e,'reauth_csrf',nextCsrf,600);
   return res;
  }
  const token=h.cookie(r,e,'session'),password=p.get('password') || '';
  const rateResponse=await userRateLimit(r,e,user.id);
  if(rateResponse) return rateResponse;
  if(await h.limited(e,'reauth:'+await hash(token),10))return tooManyAttempts(900,r,e.SITE_TITLE);
  if(!password || password.length>256 || !await verifyPassword(password,user.password_hash)) {
   const res=renderPage('验证身份',form(csrf,returnTo,'密码不正确或此账号没有本地密码，请重试。'),{layout:'account',status:400,siteTitle:e.SITE_TITLE});
   return res;
  }
  const row=await e.DB.prepare('INSERT INTO reauth(session_hash,expires_at) SELECT s.token_hash,? FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND u.id=? AND u.password_hash=? AND u.disabled=0 AND s.expires_at>? ON CONFLICT(session_hash) DO UPDATE SET expires_at=excluded.expires_at RETURNING session_hash').bind(now()+300,await hash(token),user.id,user.password_hash,now()).first();
  if(!row)return renderPage('验证未完成','<section class="panel"><p class="notice error" role="alert">登录状态已变化，请重新登录。</p><a class="button" href="/">返回登录</a></section>',{layout:'account',status:409,siteTitle:e.SITE_TITLE});
  return renderPage('身份已验证','<section class="panel"><p class="notice success" role="status">身份已验证。接下来 5 分钟内可以进行敏感操作。</p><p>为避免重复提交，请返回原页面确认并再次点击操作。</p><div class="form-actions"><a class="button" href="'+escape(returnTo)+'">返回并继续</a>'+(returnTo==='/'&&isStaff(user.role)?'<a class="button secondary" href="/admin">管理后台</a>':'')+'</div></section>',{layout:'account',siteTitle:e.SITE_TITLE});
 }
 if(r.method!=='GET')return new Response(null,{status:405});
 const returnTo=safeReturnTo(url.searchParams.get('return_to'),'/');
 const csrf=random();
 const res=renderPage('验证身份',form(csrf,returnTo),{layout:'account',siteTitle:e.SITE_TITLE});
 h.setCookie(res,e,'reauth_csrf',csrf,600);return res;
}
