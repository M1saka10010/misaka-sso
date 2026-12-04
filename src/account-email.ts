import type {Env,User} from './index';
import {equal,hash,random} from './crypto';
import {sendMail} from './mail';
import {recentlyVerified,reauthRequired} from './reauth';
import {tooManyAttempts,userRateLimit} from './rate-limit';
import {escape,renderPage} from './ui';
import {guardedSessionWrite,WriteGuardRejected} from './write-guard';
import type {AccountHelpers} from './account';

const requestPath='/account/email', confirmPath='/account/email/confirm';

function editor(e:Env,user:User,confirm:boolean,csrf:string,email:string,message='',status=200,fieldError=false) {
  const id=confirm?'email-code':'new-email';
  const hint=confirm?`请输入 ${escape(email)} 收到的验证码，验证码 10 分钟内有效。`:`当前邮箱：${escape(user.email)}。新邮箱验证成功前，仍可使用当前邮箱。`;
  const invalid=fieldError?` aria-invalid="true" aria-describedby="${id}-error"`:'';
  const field=confirm
    ? `<label class="field" for="${id}">验证码<input id="${id}" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" minlength="12" maxlength="12" pattern="[A-Za-z0-9_-]{12}" required${invalid}></label>`
    : `<label class="field" for="${id}">新邮箱<input id="${id}" name="email" type="email" autocomplete="email" maxlength="254" value="${escape(email)}" required${invalid}></label>`;
  return renderPage('修改邮箱',`<section class="panel account-editor"><p class="muted">${hint}</p>
    ${message?`<p class="notice error" role="alert">${escape(message)}</p>`:''}
    <form class="stack account-form" method="post" action="${confirm?confirmPath:requestPath}">
      <input type="hidden" name="csrf" value="${escape(csrf)}">
      <p class="notice">修改后所有中央登录会话将失效，请使用新邮箱重新登录。第三方应用自身的会话可能仍有效。</p>
      <div class="form-field">${field}${fieldError?`<span class="field-error" id="${id}-error">${escape(message)}</span>`:''}${confirm?`<p class="field-help"><a href="${requestPath}">更换地址或重新申请验证码</a></p>`:''}</div>
      <div class="form-actions"><a class="button secondary" href="/">取消</a><button type="submit">${confirm?'确认修改邮箱':'发送验证码'}</button></div>
    </form></section>`,{layout:'account',siteTitle:e.SITE_TITLE,status});
}

export async function accountEmail(r:Request,e:Env,h:AccountHelpers,user:User):Promise<Response> {
  const path=new URL(r.url).pathname,confirm=path===confirmPath;
  const kind=confirm?'email_confirm_csrf':'email_change_csrf';
  const session=h.cookie(r,e,'session'),sessionHash=await hash(session);
  const fail=(message:string,status:number)=>renderPage('修改邮箱',`<section class="panel account-editor"><p class="notice error" role="alert">${escape(message)}</p><div class="form-actions"><a class="button secondary" href="/">返回账户中心</a><a class="button" href="${requestPath}">返回修改邮箱</a></div></section>`,{layout:'account',siteTitle:e.SITE_TITLE,status});
  if(!await recentlyVerified(e,session)) return reauthRequired(path,e.SITE_TITLE);
  if(r.method!=='GET' && r.method!=='POST') return new Response(null,{status:405,headers:{Allow:'GET, POST'}});
  const pending=confirm || r.method==='GET'
    ? await e.DB.prepare('SELECT email FROM email_changes WHERE user_id=? AND session_hash=? AND expires_at>unixepoch()').bind(user.id,sessionHash).first<string>('email')
    : null;
  if(confirm && !pending) return fail('没有待确认的修改，或验证码已过期。请重新申请。',400);
  if(r.method==='GET') {
    const csrf=random(),res=editor(e,user,confirm,csrf,pending || '');
    h.setCookie(res,e,kind,csrf,600);return res;
  }
  if(r.headers.get('Origin')!==e.ISSUER) return fail('请求来源校验失败。',403);
  const fields=await h.form(r),csrf=h.cookie(r,e,kind);
  if(!csrf || !equal(csrf,fields.get('csrf') || '')) return fail('表单已过期，请重新打开后提交。',403);
  const rate=await userRateLimit(r,e,user.id);
  if(rate) return rate;
  if(await h.limited(e,`email-change:${path}:${user.id}`,confirm?10:3)) return tooManyAttempts(900,r,e.SITE_TITLE);
  try {
    if(!confirm) {
      const email=(fields.get('email') || '').trim().toLowerCase();
      const invalid=(msg:string)=>editor(e,user,false,csrf,email,msg,400,true);
      if(email.length>254 || /[\x00-\x1f\x7f]/.test(email) || !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(email)) return invalid('请输入有效的邮箱地址。');
      if(email===user.email.toLowerCase()) return invalid('新邮箱不能与当前邮箱相同。');
      if(await h.limited(e,'email-change-recipient:'+await hash(email),3)) return tooManyAttempts(900,r,e.SITE_TITLE);
      const code=random().slice(0,12),digest=await hash(code);
      const [insert]=await guardedSessionWrite(e.DB,user.id,session,[e.DB.prepare(`INSERT INTO email_changes(user_id,session_hash,email,code_hash,expires_at)
        SELECT ?,?,?,?,unixepoch()+600 WHERE NOT EXISTS(SELECT 1 FROM users WHERE email=?)
        ON CONFLICT(user_id) DO UPDATE SET session_hash=excluded.session_hash,email=excluded.email,code_hash=excluded.code_hash,expires_at=excluded.expires_at
        RETURNING user_id`).bind(user.id,sessionHash,email,digest,email)],true);
      if(!insert.results.length) return invalid('无法使用此邮箱，请选择其他地址。');
      try {
        await sendMail(e,{to:email,subject:'Misaka SSO · 修改邮箱',text:`你正在将账户邮箱修改为此地址。请在原账户页面输入验证码：${code}\n验证码 10 分钟内有效。如果不是你本人操作，请忽略邮件，不要转发验证码。`});
      } catch {
        await e.DB.prepare('DELETE FROM email_changes WHERE user_id=? AND code_hash=?').bind(user.id,digest).run();
        return editor(e,user,false,csrf,email,'验证码发送失败，邮箱未修改。请稍后重试。',503);
      }
      return new Response(null,{status:303,headers:{Location:confirmPath}});
    }
    const code=(fields.get('code') || '').trim();
    const badCode=()=>editor(e,user,true,csrf,pending!,'验证码无效或已过期，或此邮箱已不可用。请检查验证码或重新申请。',400,true);
    if(!/^[A-Za-z0-9_-]{12}$/.test(code)) return badCode();
    const [update]=await guardedSessionWrite(e.DB,user.id,session,[
      e.DB.prepare(`UPDATE users SET email=? WHERE id=? AND EXISTS(SELECT 1 FROM email_changes WHERE user_id=? AND session_hash=? AND email=? AND code_hash=? AND expires_at>unixepoch())
        AND NOT EXISTS(SELECT 1 FROM users WHERE email=?) RETURNING id`).bind(pending,user.id,user.id,sessionHash,pending,await hash(code),pending),
      // The email-change trigger clears verification and revokes sessions before this statement runs.
      e.DB.prepare('UPDATE users SET email_verified_at=unixepoch() WHERE changes()=1 AND id=? AND email=?').bind(user.id,pending),
      e.DB.prepare("INSERT INTO security_events(actor_id,target_id,action,outcome,created_at) SELECT ?,?,'email:change','success',unixepoch() WHERE changes()=1").bind(user.id,user.id),
    ],true);
    if(!update.results.length) return badCode();
    const res=new Response(null,{status:303,headers:{Location:'/?email_changed=1'}});
    for(const name of ['session','email_change_csrf','email_confirm_csrf']) h.setCookie(res,e,name,'',0);
    return res;
  } catch(err) {
    if(err instanceof WriteGuardRejected) return reauthRequired(path,e.SITE_TITLE);
    throw err;
  }
}
