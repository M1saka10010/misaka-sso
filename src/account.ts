import {isStrongPassword,PASSWORD_RULE,NEW_PASSWORD_ATTRS} from './password-policy.mjs';
import type {Env,User} from './index';
import {accountEmail} from './account-email';
import {equal,hash,passwordHash,random,verifyPassword} from './crypto';
import {guardedSessionWrite,WriteGuardRejected} from './write-guard';
import {escape,renderPage,passwordStrength} from './ui';
import {userRateLimit,tooManyAttempts} from './rate-limit';

const profileScript=String.raw`
const value=document.querySelector('#nickname-value');
const edit=document.querySelector('#nickname-edit');
const form=document.querySelector('#nickname-form');
const cancel=document.querySelector('#nickname-cancel');
if(value&&edit&&form&&cancel){
 edit.addEventListener('click',event=>{
  event.preventDefault();
  value.hidden=true;edit.hidden=true;form.hidden=false;
  edit.setAttribute('aria-expanded','true');
  form.querySelector('input[name="nickname"]').focus();
 });
 cancel.addEventListener('click',()=>{
  form.hidden=true;value.hidden=false;edit.hidden=false;
  edit.setAttribute('aria-expanded','false');edit.focus();
 });
 form.addEventListener('submit',()=>{
  const submit=form.querySelector('button[type="submit"]');
  if(submit){submit.disabled=true;submit.textContent='保存中…';}
 });
}
const passwordInput=document.querySelector('[data-password-input]');
const passwordStrength=document.querySelector('[data-password-strength]');
if(passwordInput&&passwordStrength){
 const meter=passwordStrength.querySelector('[role="meter"]');
 const bar=passwordStrength.querySelector('#password-strength-bar');
 const label=passwordStrength.querySelector('#password-strength-text');
 const rules=passwordStrength.querySelectorAll('[data-rule]');
 const update=()=>{
  const password=passwordInput.value;
  const checks={
   length:password.length>=8&&password.length<=256,
   upper:/[A-Z]/.test(password),
   lower:/[a-z]/.test(password),
   number:/[0-9]/.test(password),
   symbol:/[\p{P}\p{S}]/u.test(password)
  };
  const score=Object.values(checks).filter(Boolean).length;
  const level=!password?'empty':score<=2?'weak':score===3?'fair':score===4?'good':'strong';
  const text=!password?'未输入':score<=2?'较弱':score===3?'一般':score===4?'良好':'符合要求';
  passwordStrength.hidden=false;
  passwordStrength.dataset.level=level;
  bar.style.width=(password?Math.max(score,1)*20:0)+'%';
  meter.setAttribute('aria-valuenow',String(score));
  meter.setAttribute('aria-valuetext',text);
  label.textContent=text;
  rules.forEach(rule=>{
   const met=checks[rule.dataset.rule];
   rule.classList.toggle('is-met',met);
   rule.classList.toggle('is-unmet',Boolean(password)&&!met);
   rule.querySelector('.rule-state').textContent=!password?'未验证':met?'已满足':'未满足';
  });
 };
 passwordInput.addEventListener('input',update);
 update();
}
`;
export interface AccountHelpers {
 session(r:Request,e:Env):Promise<User|null>;
 cookie(r:Request,e:Env,k:string):string;
 setCookie(r:Response,e:Env,k:string,v:string,age:number):void;
 form(r:Request):Promise<URLSearchParams>;
 limited(e:Env,key:string,max:number):Promise<boolean>;
}

function accountForm(e:Env,path:string,csrf:string,user:User,password:boolean,message='',field='',status=200) {
 const error=(name:string,description='')=>{
  const ids=[description,field===name?'account-'+name+'-error':''].filter(Boolean).join(' ');
  return (field===name?' aria-invalid="true"':'')+(ids?' aria-describedby="'+ids+'"':'');
 };
 const errorText=(name:string)=>field===name?'<span class="field-error" id="account-'+name+'-error">'+escape(message)+'</span>':'';
 const strength=passwordStrength('account-new_password');
 const fields=password
  ? '<p class="notice">修改后所有中央登录会话将失效，需要重新登录。第三方应用自身的会话可能仍有效。</p><div class="form-field"><label class="field" for="account-current_password">当前密码<input id="account-current_password" name="current_password" type="password" autocomplete="current-password" required maxlength="256"'+error('current_password')+'></label>'+errorText('current_password')+'</div><div class="form-field"><p class="muted" id="password-policy">'+PASSWORD_RULE+'</p><label class="field" for="account-new_password">新密码<input id="account-new_password" name="new_password" type="password" data-password-input '+NEW_PASSWORD_ATTRS+error('new_password','password-policy')+'></label>'+errorText('new_password')+strength+'</div><div class="form-field"><label class="field" for="account-confirm_password">确认新密码<input id="account-confirm_password" name="confirm_password" type="password" '+NEW_PASSWORD_ATTRS+error('confirm_password')+'></label>'+errorText('confirm_password')+'</div>'
  : '<div class="form-field"><label class="field" for="account-nickname">昵称<input id="account-nickname" name="nickname" value="'+escape(user.nickname)+'" required maxlength="100" autocomplete="nickname"'+error('nickname')+'></label>'+errorText('nickname')+'</div><p class="muted">用户名和角色由管理员管理。</p>';
 return renderPage(password?'修改密码':'修改昵称','<section class="panel account-editor"><p class="muted">'+(password?'定期更新密码，保护你的统一身份。':'昵称会显示在账户中心和接入应用中。')+'</p>'+(message?'<p class="notice error" role="alert">'+escape(message)+'</p>':'')+'<form class="stack account-form" method="post" action="'+path+'"><input type="hidden" name="csrf" value="'+escape(csrf)+'">'+fields+'<div class="form-actions"><a class="button secondary" href="/">取消</a><button type="submit">保存'+(password?'新密码':'昵称')+'</button></div></form></section>'+(password?'<script src="/assets/account.js" defer></script>':''),{layout:'account',status,siteTitle:e.SITE_TITLE});
}

export async function account(r:Request,e:Env,h:AccountHelpers):Promise<Response|null> {
 const url=new URL(r.url), path=url.pathname;
 if(r.method==='GET' && path==='/assets/account.js') return new Response(profileScript,{headers:{'Content-Type':'text/javascript; charset=utf-8'}});
 if(!['/account/profile','/account/password','/account/email','/account/email/confirm'].includes(path)) return null;
 const user=await h.session(r,e);
 const fail=(message:string,status:number)=>renderPage('操作未完成','<section class="panel"><p class="notice error" role="alert">'+escape(message)+'</p><a class="button secondary" href="'+path+'">返回重试</a></section>',{layout:'account',status,siteTitle:e.SITE_TITLE});
 if(!user) return renderPage('请先登录','<section class="panel"><p>登录状态已失效，请重新登录。</p><a class="button" href="/">前往登录</a></section>',{layout:'auth',status:401,siteTitle:e.SITE_TITLE});
 if(path.startsWith('/account/email')) return accountEmail(r,e,h,user);
 const password=path.endsWith('/password');
 if(r.method==='POST') {
  if(r.headers.get('Origin')!==e.ISSUER) return fail('请求来源校验失败',403);
  const p=await h.form(r),csrf=h.cookie(r,e,'account_csrf');
  if(!csrf || !equal(csrf,p.get('csrf') || '')) return fail('表单已过期，请重新打开后提交',403);
  if(!password) {
   const nickname=(p.get('nickname') || '').trim();
   if(!nickname || nickname.length>100 || /[\u0000-\u001F\u007F]/.test(nickname)) return accountForm(e,path,csrf,{...user,nickname},false,'昵称须为 1–100 个字符，不能包含控制字符。','nickname',400);
   try {
    await guardedSessionWrite(e.DB,user.id,h.cookie(r,e,'session'),[
     e.DB.prepare('UPDATE users SET nickname=?,name=? WHERE id=? AND disabled=0').bind(nickname,nickname,user.id)
    ]);
   } catch(err) {
    if(err instanceof WriteGuardRejected) return fail('账户或会话已变化，请重新登录后重试',409);
    throw err;
   }
   return new Response(null,{status:303,headers:{Location:'/?profile_saved=1'}});
  }
  const rateResponse=await userRateLimit(r,e,user.id);
  if(rateResponse) return rateResponse;
  const current=p.get('current_password') || '',next=p.get('new_password') || '',confirm=p.get('confirm_password') || '';
  if(!current || current.length>256) return accountForm(e,path,csrf,user,true,'请输入有效的当前密码。','current_password',400);
  if(!isStrongPassword(next)) return accountForm(e,path,csrf,user,true,PASSWORD_RULE,'new_password',400);
  if(next!==confirm) return accountForm(e,path,csrf,user,true,'两次输入的新密码不一致。','confirm_password',400);
  if(current===next) return accountForm(e,path,csrf,user,true,'新密码不能与当前密码相同。','new_password',400);
  if(await h.limited(e,'password-change:'+user.id,10)) return tooManyAttempts(900,r,e.SITE_TITLE);
  if(!await verifyPassword(current,user.password_hash)) return accountForm(e,path,csrf,user,true,'当前密码不正确。','current_password',400);
  const nextHash=await passwordHash(next,random());
  const sessionHash=await hash(h.cookie(r,e,'session'));
  // Compare-and-swap and revocations execute in one D1 transaction.
  const results=await e.DB.batch([
   e.DB.prepare('UPDATE users SET password_hash=? WHERE id=? AND password_hash=? AND disabled=0 AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND user_id=? AND expires_at>unixepoch()) RETURNING id').bind(nextHash,user.id,user.password_hash,sessionHash,user.id),
   ...['sessions','codes','oauth_states'].map(table=>e.DB.prepare(`DELETE FROM ${table} WHERE user_id=? AND EXISTS(SELECT 1 FROM users WHERE id=? AND password_hash=?)`).bind(user.id,user.id,nextHash))
  ]);
  if(!results[0].results.length) return fail('账户或会话已变化，请重新登录后重试',409);
  const res=new Response(null,{status:303,headers:{Location:'/?password_changed=1'}});
  for(const kind of ['session','csrf','account_csrf','admin_csrf','avatar_csrf','oauth']) h.setCookie(res,e,kind,'',0);
  return res;
 }
 if(r.method!=='GET') return fail('不支持的请求方法',405);
 const csrf=random();
 const res=accountForm(e,path,csrf,user,password);
 h.setCookie(res,e,'account_csrf',csrf,600);return res;
}
