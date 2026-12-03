import {isStrongPassword,PASSWORD_RULE,NEW_PASSWORD_ATTRS} from './password-policy.mjs';
import type {Env, User} from './index';
import {equal, random, passwordHash} from './crypto';
import {providers} from './providers';
import {avatarImage} from './avatar';
import {escape, renderPage,passwordStrength} from './ui';
import {encryptSecret,decryptSecret} from './providers/config';
import {reauthRequired,recentlyVerified} from './reauth';
import {guardedAdminWrite,WriteGuardRejected} from './write-guard';
import {canManageRole,isRole,isStaff,roleNames} from './roles';
interface Helpers {
  session(r:Request,e:Env):Promise<User|null>;
  cookie(r:Request,e:Env,k:string):string;
  setCookie(r:Response,e:Env,k:string,v:string,age:number):void;
  form(r:Request):Promise<URLSearchParams>;
}
const hidden = (k:string,v:string) => `<input type="hidden" name="${k}" value="${escape(v)}">`;
const providerSnapshot=(e:Env)=>e.DB.prepare("SELECT c.client_id,c.secret_encrypted,c.enabled,c.provider IS NOT NULL AS config_present,COALESCE(g.generation,0) AS generation FROM (SELECT 1) LEFT JOIN provider_configs c ON c.provider='github' LEFT JOIN provider_generations g ON g.provider='github'").first<{client_id:string;secret_encrypted:string;enabled:number;config_present:number;generation:number}>();
const input = (label:string,k:string,v='',type='text',error='') => {
  const id='admin-'+k;
  const attrs=k==='email'?' autocomplete="email" maxlength="254"':k==='username'?' autocomplete="username" minlength="3" maxlength="64" pattern="[a-zA-Z0-9_-]{3,64}"':k==='nickname'?' autocomplete="nickname" maxlength="100"':k==='name'?' maxlength="100"':k==='id'?' maxlength="100" pattern="[a-zA-Z0-9_-]{1,100}"':'';
  const autocomplete=type==='password'?' current-password':'';
  return '<label class="field" for="'+id+'">'+label+'<input id="'+id+'" name="'+k+'" value="'+escape(v)+'" type="'+type+'"'+attrs+(autocomplete?' autocomplete="'+autocomplete.trim()+'"':'')+(error?' aria-invalid="true" aria-describedby="'+id+'-error"':'')+' required>'+(error?'<span class="field-error" id="'+id+'-error">'+escape(error)+'</span>':'')+'</label>';
};
const roles = (role='user',actor='admin') => {
  const allowed=Object.entries(roleNames).filter(([k])=>canManageRole(actor,k));
  return '<label class="field">角色<select name="role">'+allowed.map(([k,v])=>`<option value="${k}" ${k===role?'selected':''}>${v}</option>`).join('')+'</select></label>';
};
const status = (disabled=0) => `<label class="field">状态<select name="disabled"><option value="0" ${!disabled?'selected':''}>启用</option><option value="1" ${disabled?'selected':''}>禁用</option></select></label>`;
type Client = {id:string;name:string;redirect_uris:string;disabled:number};
const badge = (disabled:number) => '<span class="badge '+(disabled?'warning':'success')+'">'+(disabled?'禁用':'启用')+'</span>';
const reauthPages=new Set(['/admin/users/new','/admin/users/edit','/admin/clients/new','/admin/clients/edit','/admin/providers','/admin/mail','/admin/registration','/admin/appearance']);
function editor(kind:'users'|'clients',creating:boolean,p:URLSearchParams,csrf:string,actor='admin',error='',errorField='') {
  const get=(key:string)=>p.get(key) || '';
  const base='/admin/'+kind;
  let fields=creating?'':hidden('id',get('id'))+'<p class="mono full">ID：'+escape(get('id'))+'</p>';
  if (kind==='users') fields+=input('邮箱','email',get('email'),'email',errorField==='email'?error:'')+input('用户名','username',get('username'),'text',errorField==='username'?error:'')+input('昵称','nickname',get('nickname'),'text',errorField==='nickname'?error:'')+(creating?'<label class="field" for="admin-password">初始密码<input id="admin-password" name="password" value="" type="password" data-password-input '+NEW_PASSWORD_ATTRS+(errorField==='password'?' aria-invalid="true"':'')+' aria-describedby="admin-password-policy"><small id="admin-password-policy">'+PASSWORD_RULE+'</small></label><label class="field" for="admin-confirm-password">确认初始密码<input id="admin-confirm-password" name="confirm_password" value="" type="password" '+NEW_PASSWORD_ATTRS+(errorField==='confirm_password'?' aria-invalid="true"':'')+'></label><div class="full">'+passwordStrength('admin-password')+'</div>':'')+roles(get('role') || 'user',actor)+status(Number(get('disabled')));
  else fields+=(creating?input('Client ID','id',get('id'),'text',errorField==='id'?error:''):'')+input('应用名称','name',get('name'),'text',errorField==='name'?error:'')+'<label class="field full">回调 URL（每行一个，最多 10 个）<textarea name="redirect_uris" required'+(errorField==='redirect_uris'?' aria-invalid="true"':'')+'>'+escape(get('redirect_uris'))+'</textarea><small>只允许已登记的精确 HTTPS 地址；本机开发可使用 localhost 或 127.0.0.1。</small></label>'+status(Number(get('disabled')));
  return '<section class="panel"><h2>'+(creating?'填写基本信息':'编辑基本信息')+'</h2><p class="muted">'+(kind==='users'?'保存后会立即应用资料、角色和启用状态。禁用用户会撤销其中央会话和待处理授权。':'修改应用名称、回调地址或状态会影响后续登录授权，请确认后继续。')+'</p>'+(error?'<p class="notice error" role="alert">'+escape(error)+'</p>':'')+'<form class="form-grid" method="post" action="'+base+(creating?'/create':'/save')+'">'+hidden('csrf',csrf)+fields+'<div class="form-actions"><button type="submit">'+(creating?'创建':'保存')+'</button><a class="button secondary" href="'+base+'">取消</a></div></form></section>'+(kind==='users'?'<script src="/assets/account.js" defer></script>':'');
}
async function userDetails(e:Env,id:string,csrf:string) {
  const ids=await e.DB.prepare('SELECT provider,subject FROM identities WHERE user_id=?').bind(id).all<{provider:string;subject:string}>();
  return '<section class="panel"><h2>头像与第三方绑定</h2><div class="identity">'+avatarImage(id)+'<a class="button secondary small" href="/account/avatar?id='+escape(encodeURIComponent(id))+'">修改头像</a></div><dl class="details-grid">'+(ids.results.map(i=>'<dt>'+escape(providers.get(i.provider)?.label || i.provider)+'</dt><dd class="mono">'+escape(i.subject)+'</dd>').join('') || '<dt>第三方绑定</dt><dd>无</dd>')+'</dl></section><section class="panel danger-zone"><h2>设置新密码</h2><p class="muted">直接设置新密码，不会向管理员显示或发送原密码。保存后，该用户的登录会话、授权代码和进行中的授权状态都会失效。</p><form class="form-grid" method="post" action="/admin/users/password">'+hidden('csrf',csrf)+hidden('id',id)+'<label class="field" for="admin-password">新密码<input id="admin-password" name="password" type="password" data-password-input '+NEW_PASSWORD_ATTRS+' aria-describedby="admin-password-policy"><small id="admin-password-policy">'+PASSWORD_RULE+'</small></label><label class="field" for="admin-confirm-password">确认新密码<input id="admin-confirm-password" name="confirm_password" type="password" '+NEW_PASSWORD_ATTRS+'></label><div class="full">'+passwordStrength('admin-password')+'</div><div class="form-actions"><button class="danger" type="submit">直接设置新密码</button></div></form></section>';
}
export async function admin(r:Request,e:Env,h:Helpers):Promise<Response|null> {
  const url=new URL(r.url); if (url.pathname!=='/admin' && !url.pathname.startsWith('/admin/')) return null;
  const active=url.pathname.startsWith('/admin/clients')?'clients':url.pathname.startsWith('/admin/providers')?'providers':url.pathname==='/admin/mail'?'mail':url.pathname==='/admin/registration'?'registration':url.pathname==='/admin/appearance'?'appearance':'users';
  const page=(title:string,body:string,status=200,actions='')=>renderPage(title,body,{layout:'admin',active,status,actions,siteTitle:e.SITE_TITLE});
  const user=await h.session(r,e);
  const fail=(text:string,code=400)=>{
    const href=user && !isStaff(user.role)?'/':'/admin';
    return page('操作未完成','<section class="panel"><p class="notice error" role="alert">'+escape(text)+'</p><a class="button secondary" href="'+href+'">'+(href==='/'?'返回账户中心':'返回后台')+'</a></section>',code);
  };
  if (!user) {
    if (r.method!=='GET') return fail('请先登录',401);
    const csrf=random();
    const res=renderPage('管理员登录','<section><form method="post" action="/login">'+hidden('csrf',csrf)+hidden('destination','admin')+input('邮箱','email','','email')+input('密码','password','','password')+'<button>登录后台</button></form><p>使用已有管理员账号；普通用户和访客无法访问后台。</p></section>',{layout:'auth',siteTitle:e.SITE_TITLE});
    h.setCookie(res,e,'csrf',csrf,600); return res;
  }
  if (!isStaff(user.role)) return fail('只有主人或管理员可以访问管理后台',403);
  if(r.method==='GET' && reauthPages.has(url.pathname) && !await recentlyVerified(e,h.cookie(r,e,'session'))) return reauthRequired(url.pathname+url.search,e.SITE_TITLE);
  if (r.method==='POST') {
    if (r.headers.get('Origin')!==e.ISSUER) return fail('请求来源校验失败',403);
    const p=await h.form(r); const csrf=h.cookie(r,e,'admin_csrf');
    if (!csrf || !equal(csrf,p.get('csrf') || '')) return fail('表单已过期，请刷新后重试',403);
    const write=(statements:D1PreparedStatement[],scope:{targetId?:string;assignRole?:string}={})=>guardedAdminWrite(e.DB,user.id,h.cookie(r,e,'session'),statements,scope);
    try {
    await write([e.DB.prepare('INSERT INTO security_events(actor_id,action,created_at) VALUES(?,?,unixepoch())').bind(user.id,'attempt:'+url.pathname)]);
    if (url.pathname==='/admin/appearance') {
      const values=p.getAll('title');
      if (values.length!==1) return fail('主标题无效');
      const title=values[0].trim();
      if (!title || title.length>40 || /[\u0000-\u001F\u007F]/.test(title)) return fail('主标题须为 1–40 个字符，且不能包含控制字符');
      const [saved]=await write([
        e.DB.prepare('UPDATE appearance_settings SET title=? WHERE id=1 RETURNING id').bind(title),
        e.DB.prepare("INSERT INTO security_events(actor_id,action,outcome,created_at) SELECT ?,?,'success',unixepoch() WHERE changes()=1").bind(user.id,'appearance:title')
      ]);
      if (!saved.results.length) return fail('界面设置不可用',503);
      return new Response(null,{status:303,headers:{Location:'/admin/appearance?saved=1'}});
    }
    if (url.pathname==='/admin/registration') {
      const values=p.getAll('enabled');
      if (values.length!==1 || !['0','1'].includes(values[0])) return fail('注册状态必须为 0 或 1');
      const enabled=Number(values[0]);
      const [saved]=await write([
        e.DB.prepare('UPDATE registration_settings SET enabled=? WHERE id=1 RETURNING id').bind(enabled),
        e.DB.prepare("INSERT INTO security_events(actor_id,action,outcome,created_at) SELECT ?,?,'success',unixepoch() WHERE changes()=1").bind(user.id,enabled?'registration:enable':'registration:disable')
      ]);
      if (!saved.results.length) return fail('注册设置不可用',503);
      return new Response(null,{status:303,headers:{Location:'/admin/registration?saved=1'}});
    }
    if (url.pathname==='/admin/mail') {
      const from=(p.get('from_address') || '').trim(),secret=p.get('api_key') || '';
      if (!/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(from) || from.length>254 || secret.length>512 || (secret.length>0 && /\s/.test(secret))) return fail('发件地址或 Resend API Key 无效');
      if(!e.CONFIG_ENCRYPTION_KEY || !/^[0-9a-f]{64}$/i.test(e.CONFIG_ENCRYPTION_KEY)) return fail('请先配置 CONFIG_ENCRYPTION_KEY（64 位十六进制 Workers Secret），再保存邮件配置',503);
      const existing=await e.DB.prepare('SELECT id FROM mail_settings WHERE id=1').first();
      if(!existing && !secret) return fail('首次保存到后台时必须填写 Resend API Key');
      let statement:D1PreparedStatement;
      if(secret) {
        const encrypted=await encryptSecret(e,secret,'resend');
        statement=e.DB.prepare("INSERT INTO mail_settings(id,from_address,api_key_encrypted) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET from_address=excluded.from_address,api_key_encrypted=excluded.api_key_encrypted RETURNING id").bind(from,encrypted);
      } else statement=e.DB.prepare('UPDATE mail_settings SET from_address=? WHERE id=1 RETURNING id').bind(from);
      const [saved]=await write([
        statement,
        e.DB.prepare("INSERT INTO security_events(actor_id,action,outcome,created_at) SELECT ?,'mail:resend','success',unixepoch() WHERE changes()=1").bind(user.id)
      ]);
      if (!saved.results.length) return fail('邮件配置已变化，请刷新后重试',409);
      return new Response(null,{status:303,headers:{Location:'/admin/mail?saved=1'}});
    }
    if(url.pathname==='/admin/providers/github') {
      const revision=p.get('generation'),present=p.get('config_present');
      if(revision===null || !/^(0|[1-9][0-9]*)$/.test(revision) || !Number.isSafeInteger(Number(revision)) || !['0','1'].includes(present || '')) return fail('配置版本无效，请刷新后重试');
      const generation=Number(revision);
      const clientId=(p.get('client_id') || '').trim(),secret=p.get('client_secret') || '',enabled=p.get('enabled');
      if(!/^[A-Za-z0-9._-]{1,200}$/.test(clientId) || !['0','1'].includes(enabled || '') || secret.length>1024 || /[\s]/.test(secret)) return fail('Client ID、Secret 或状态无效');
      if(!e.CONFIG_ENCRYPTION_KEY || !/^[0-9a-f]{64}$/i.test(e.CONFIG_ENCRYPTION_KEY)) return fail('请先配置 CONFIG_ENCRYPTION_KEY（64 位十六进制 Workers Secret），再保存渠道配置',503);
      const snapshot=(await providerSnapshot(e))!;
      if(snapshot.generation!==generation || String(snapshot.config_present)!==present) return fail('渠道配置已被修改，请刷新后重试',409);
      const old=snapshot.config_present?snapshot:null;
      if(old && old.client_id!==clientId && !secret) return fail('更换 Client ID 时必须同时填写新的 Client Secret');
      let encrypted=old?.secret_encrypted;
      if(secret) encrypted=await encryptSecret(e,secret);
      else if(!old && e.GITHUB_CLIENT_SECRET && clientId===e.GITHUB_CLIENT_ID) encrypted=await encryptSecret(e,e.GITHUB_CLIENT_SECRET);
      if(!encrypted) return fail('首次配置必须填写 Client Secret');
      if(enabled==='1') {try{await decryptSecret(e,encrypted);}catch{return fail('现有密钥无法解密，请重新填写 Client Secret');}}
      const [saved]=await write([
        old
          ? e.DB.prepare("UPDATE provider_configs SET client_id=?,secret_encrypted=?,enabled=? WHERE provider='github' AND generation=? AND COALESCE((SELECT generation FROM provider_generations WHERE provider='github'),0)=? RETURNING provider").bind(clientId,encrypted,Number(enabled),generation,generation)
          : e.DB.prepare("INSERT INTO provider_configs(provider,client_id,secret_encrypted,enabled) SELECT 'github',?,?,? WHERE COALESCE((SELECT generation FROM provider_generations WHERE provider='github'),0)=? AND NOT EXISTS(SELECT 1 FROM provider_configs WHERE provider='github') ON CONFLICT(provider) DO NOTHING RETURNING provider").bind(clientId,encrypted,Number(enabled),generation),
        // changes() counts the preceding config write, excluding its generation triggers.
        e.DB.prepare("DELETE FROM oauth_states WHERE provider='github' AND changes()=1")
      ]);
      if (!saved.results.length) return fail('渠道配置已被修改，请刷新后重试',409);
      return new Response(null,{status:303,headers:{Location:'/admin/providers?saved=1'}});
    }
    const id=p.get('id') || '';
    const formFail=async(text:string,code=400,field='')=>{
      const kind=url.pathname.startsWith('/admin/clients/')?'clients':'users';
      const creating=url.pathname.endsWith('/create');
      return page(creating?(kind==='users'?'新增用户':'新增应用'):(kind==='users'?'编辑用户':'编辑应用'),editor(kind,creating,p,csrf,user.role,text,field)+(kind==='users'&&!creating?await userDetails(e,id,csrf):''),code);
    };
    try {
      if (url.pathname==='/admin/users/save' || url.pathname==='/admin/users/password') {
        const target=await e.DB.prepare('SELECT id,email,username,nickname,role,disabled FROM users WHERE id=?').bind(id).first<User & {disabled:number}>();
        if (!target) return fail('用户不存在',404);
        if (!canManageRole(user.role,target.role)) return fail('只有主人可以管理主人或管理员账号',403);
        if (url.pathname==='/admin/users/password') for (const [key,value] of Object.entries(target)) p.set(key,String(value));
      }
      if (url.pathname==='/admin/users/password') {
        const password=p.get('password') || '',confirm=p.get('confirm_password') || '';
        if (!isStrongPassword(password)) return formFail(PASSWORD_RULE);
        if (password!==confirm) return formFail('两次输入的新密码不一致');
        const nextHash=await passwordHash(password,random());
        const [result]=await write([
          e.DB.prepare('UPDATE users SET password_hash=? WHERE id=? RETURNING id').bind(nextHash,id),
          ...['sessions','codes','oauth_states'].map(table=>e.DB.prepare(`DELETE FROM ${table} WHERE user_id=? AND EXISTS(SELECT 1 FROM users WHERE id=? AND password_hash=?)`).bind(id,id,nextHash)),
          e.DB.prepare("INSERT INTO security_events(actor_id,target_id,action,outcome,created_at) SELECT ?,id,'admin:user_password_set','success',unixepoch() FROM users WHERE id=? AND password_hash=?").bind(user.id,id,nextHash)
        ],{targetId:id});
        if (!result.results.length) return formFail('用户不存在或已被删除',409);
        return new Response(null,{status:303,headers:{Location:'/admin/users/edit?id='+encodeURIComponent(id)+'&password_saved=1'}});
      }
      if (url.pathname==='/admin/users/save' || url.pathname==='/admin/users/create') {
        const email=(p.get('email') || '').trim().toLowerCase(), username=(p.get('username') || '').trim(), nickname=(p.get('nickname') || '').trim(), role=p.get('role') || '', disabled=p.get('disabled') || '0';
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254) return formFail('请输入有效邮箱，最多 254 个字符。',400,'email');
        if (!/^[a-zA-Z0-9_-]{3,64}$/.test(username)) return formFail('用户名须为 3–64 位字母、数字、下划线或连字符。',400,'username');
        if (!nickname || nickname.length>100) return formFail('昵称不能为空，最多 100 个字符。',400,'nickname');
        if (!isRole(role) || !['0','1'].includes(disabled)) return formFail('角色或状态无效，请重新选择。');
        if (!canManageRole(user.role,role)) return fail('只有主人可以授予管理角色',403);
        if (url.pathname.endsWith('/create')) {
          const password=p.get('password') || '';
          if (!isStrongPassword(password)) return formFail(PASSWORD_RULE,400,'password');
          if (p.has('confirm_password') && password!==p.get('confirm_password')) return formFail('两次输入的初始密码不一致。',400,'confirm_password');
          await write([e.DB.prepare('INSERT INTO users(id,email,name,password_hash,username,nickname,role,disabled) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),email,nickname,await passwordHash(password,random()),username,nickname,role,Number(disabled))],{assignRole:role});
        } else {
          // Check for another enabled owner in the UPDATE so concurrent demotions cannot remove both.
          const [result]=await write([
            e.DB.prepare("UPDATE users SET email=?,username=?,nickname=?,name=?,role=?,disabled=? WHERE id=? AND (role!='owner' OR disabled!=0 OR (?='owner' AND ?=0) OR EXISTS(SELECT 1 FROM users other WHERE other.role='owner' AND other.disabled=0 AND other.id!=users.id)) RETURNING id").bind(email,username,nickname,nickname,role,Number(disabled),id,role,Number(disabled)),
            ...(disabled==='1'?['sessions','codes','oauth_states'].map(t=>e.DB.prepare(`DELETE FROM ${t} WHERE user_id=? AND EXISTS(SELECT 1 FROM users WHERE id=? AND disabled=1)`).bind(id,id)):[])
          ],{targetId:id,assignRole:role});
          if (!result.results.length) return formFail('此操作会移除最后一名启用的主人',409);
        }
      } else if (url.pathname==='/admin/clients/save' || url.pathname==='/admin/clients/create') {
        const name=(p.get('name') || '').trim(); const disabled=p.get('disabled') || '0';
        const uris=(p.get('redirect_uris') || '').split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
        if (!/^[a-zA-Z0-9_-]{1,100}$/.test(id) || !name || name.length>100 || !['0','1'].includes(disabled) || !uris.length || uris.length>10) return formFail('应用字段无效（回调最多 10 个）');
        for (const uri of uris) {
          let u:URL; try {u=new URL(uri);} catch {return formFail('回调 URL 无效');}
          if (uri.length>2048 || uri.includes('#') || uri.includes('*') || u.username || u.password || (u.protocol!=='https:' && !(u.protocol==='http:' && ['localhost','127.0.0.1'].includes(u.hostname)))) return formFail('回调必须是 HTTPS（本机可 HTTP），不允许通配符、fragment 或凭据');
        }
        if (url.pathname.endsWith('/create')) await write([e.DB.prepare('INSERT INTO clients(id,name,redirect_uris,disabled) VALUES(?,?,?,?)').bind(id,name,JSON.stringify([...new Set(uris)]),Number(disabled))]);
        else {
          const [result]=await write([
            e.DB.prepare('UPDATE clients SET name=?,redirect_uris=?,disabled=? WHERE id=? RETURNING id').bind(name,JSON.stringify([...new Set(uris)]),Number(disabled),id),
            e.DB.prepare('DELETE FROM codes WHERE client_id=?').bind(id)
          ]);
          if (!result.results.length) return formFail('应用不存在',404);
        }
      } else return fail('未找到操作',404);
    } catch (err) {
      if (String(err).includes('UNIQUE constraint')) return formFail('邮箱、用户名或应用 ID 已存在',409);
      throw err;
    }
    return new Response(null,{status:303,headers:{Location:url.pathname.startsWith('/admin/clients/')?'/admin/clients?saved=1':'/admin?saved=1'}});
    } catch (err) {
      if (err instanceof WriteGuardRejected) {
        const targetId=p.get('id') || '';
        const target=url.pathname==='/admin/users/create'?'/admin/users/new':url.pathname==='/admin/clients/create'?'/admin/clients/new':url.pathname==='/admin/users/save'||url.pathname==='/admin/users/password'?'/admin/users/edit?id='+encodeURIComponent(targetId):url.pathname==='/admin/clients/save'?'/admin/clients/edit?id='+encodeURIComponent(targetId):url.pathname==='/admin/providers/github'?'/admin/providers':url.pathname==='/admin/appearance'?'/admin/appearance':url.pathname==='/admin/mail'?'/admin/mail':'/admin/registration';
        return reauthRequired(target,e.SITE_TITLE);
      }
      throw err;
    }
  }
  if (r.method!=='GET') return fail('不支持的请求方法',405);
  const csrf=h.cookie(r,e,'admin_csrf') || random();
  let body=url.searchParams.has('password_saved')?'<p class="notice success" role="status">已设置新密码，目标用户的会话和授权状态已撤销。</p>':url.searchParams.has('saved')?'<p class="notice success" role="status">已保存。</p>':'';
  let title='用户管理', actions='';
  const kind=active==='clients'?'clients':'users';
  const base='/admin/'+kind;
  if (url.pathname==='/admin' || url.pathname===base) {
    const clients=kind==='clients'; title=clients?'应用管理':'用户管理';
    actions='<a class="button" href="'+base+'/new">'+(clients?'新增应用':'新增用户')+'</a>';
    const q=(url.searchParams.get('q') || '').trim();
    const role=url.searchParams.get('role') || '', state=url.searchParams.get('status') || '';
    const conditions:string[]=[], values:(string|number)[]=[];
    if (q) {
      const columns=clients?['id','name']:['email','username','nickname'];
      conditions.push('('+columns.map(c=>c+" LIKE ? ESCAPE '\\'").join(' OR ')+')');
      const term='%'+q.replace(/[\\%_]/g,c=>'\\'+c)+'%';
      values.push(...columns.map(()=>term));
    }
    if (!clients && isRole(role)) {conditions.push('role=?');values.push(role);}
    if (['0','1'].includes(state)) {conditions.push('disabled=?');values.push(Number(state));}
    const where=conditions.length?' WHERE '+conditions.join(' AND '):'';
    const count=await e.DB.prepare('SELECT COUNT(*) AS total FROM '+kind+where).bind(...values).first<{total:number}>();
    const total=count!.total, pages=Math.max(1,Math.ceil(total/25));
    const raw=Number(url.searchParams.get('page') || 1);
    const current=Number.isSafeInteger(raw)&&raw>0?Math.min(raw,pages):1;
    body+='<section class="panel"><form class="toolbar" method="get" action="'+base+'"><label class="field">'+(clients?'搜索应用 ID / 名称':'搜索邮箱 / 用户名 / 昵称')+'<input type="search" name="q" value="'+escape(q)+'"></label>';
    if (!clients) body+='<label class="field">角色<select name="role"><option value="">全部角色</option>'+Object.entries(roleNames).map(([k,v])=>'<option value="'+k+'" '+(role===k?'selected':'')+'>'+v+'</option>').join('')+'</select></label>';
    body+='<label class="field">状态<select name="status"><option value="">全部状态</option><option value="0" '+(state==='0'?'selected':'')+'>启用</option><option value="1" '+(state==='1'?'selected':'')+'>禁用</option></select></label><button type="submit">筛选</button><a class="button secondary" href="'+base+'">重置</a></form></section>';
    let rows='';
    if (clients) {
      const result=await e.DB.prepare('SELECT id,name,redirect_uris,disabled FROM clients'+where+' ORDER BY id LIMIT 25 OFFSET ?').bind(...values,(current-1)*25).all<Client>();
      rows=result.results.map(c=>'<tr><th scope="row">'+escape(c.name)+'</th><td class="mono">'+escape(c.id)+'</td><td class="url-list">'+(JSON.parse(c.redirect_uris) as string[]).map(uri=>'<div>'+escape(uri)+'</div>').join('')+'</td><td>'+badge(c.disabled)+'</td><td><a href="'+base+'/edit?id='+escape(encodeURIComponent(c.id))+'" aria-label="编辑应用 '+escape(c.name)+'">编辑<span class="visually-hidden"> '+escape(c.name)+'</span></a></td></tr>').join('');
    } else {
      const result=await e.DB.prepare('SELECT id,email,username,nickname,role,disabled FROM users'+where+' ORDER BY id LIMIT 25 OFFSET ?').bind(...values,(current-1)*25).all<User & {disabled:number}>();
      rows=result.results.map(u=>'<tr><th scope="row"><div class="identity">'+avatarImage(u.id)+'<span>'+escape(u.nickname)+'</span></div></th><td>'+escape(u.username)+'</td><td>'+escape(u.email)+'</td><td><span class="badge">'+escape(roleNames[u.role])+'</span></td><td>'+badge(u.disabled)+'</td><td>'+(canManageRole(user.role,u.role)?'<a href="'+base+'/edit?id='+escape(encodeURIComponent(u.id))+'" aria-label="编辑用户 '+escape(u.nickname)+'">编辑<span class="visually-hidden"> '+escape(u.nickname)+'</span></a>':'<span class="muted">仅主人可编辑</span>')+'</td></tr>').join('');
    }
    body+='<section class="panel table-panel"><div class="table-wrap" tabindex="0" role="region" aria-label="'+title+'表格，可横向滚动"><table class="data-table"><caption>'+title+' · 共 '+total+' 条</caption><thead><tr>'+(clients?['应用名称','Client ID','回调 URL','状态','操作']:['昵称','用户名','邮箱','角色','状态','操作']).map(t=>'<th scope="col">'+t+'</th>').join('')+'</tr></thead><tbody>'+(rows || '<tr><td class="empty-state" colspan="'+(clients?5:6)+'">没有符合条件的记录，请调整筛选条件或新增记录。</td></tr>')+'</tbody></table></div>'+pagination(base,url.searchParams,current,pages,total)+'</section>';
    if (clients) body+='<p class="muted">仅注册你信任的第一方应用。所有应用强制 PKCE S256，不使用 client secret。</p>';
  } else if (url.pathname===base+'/new' || url.pathname===base+'/edit') {
    const creating=url.pathname.endsWith('/new');
    title=kind==='users'?(creating?'新增用户':'编辑用户'):(creating?'新增应用':'编辑应用');
    actions='<a class="button secondary" href="'+base+'">返回列表</a>';
    let p=new URLSearchParams();
    if (!creating) {
      const id=url.searchParams.get('id') || '';
      const row=kind==='users'?await e.DB.prepare('SELECT id,email,username,nickname,role,disabled FROM users WHERE id=?').bind(id).first<User & {disabled:number}>():await e.DB.prepare('SELECT id,name,redirect_uris,disabled FROM clients WHERE id=?').bind(id).first<Client>();
      if (!row) return fail(kind==='users'?'用户不存在':'应用不存在',404);
      if (kind==='users' && !canManageRole(user.role,(row as User).role)) return fail('只有主人可以管理主人或管理员账号',403);
      for (const [k,v] of Object.entries(row)) p.set(k,String(v));
      if (kind==='clients') p.set('redirect_uris',(JSON.parse(p.get('redirect_uris')!) as string[]).join('\n'));
    }
    body+=editor(kind,creating,p,csrf,user.role);
    if (kind==='users'&&!creating) body+=await userDetails(e,p.get('id')!,csrf);
  } else if (url.pathname==='/admin/appearance') {
    title='界面设置';
    body+='<section class="panel"><h2>全站主标题</h2><p class="muted">主标题显示在所有页面的品牌链接和浏览器标签页中，默认是“Misaka SSO”。后台顶栏的“管理后台”是固定区域名称。</p><form class="stack" method="post" action="/admin/appearance">'+hidden('csrf',csrf)+'<label class="field" for="appearance-title">主标题<input id="appearance-title" name="title" value="'+escape(e.SITE_TITLE || 'Misaka SSO')+'" required minlength="1" maxlength="40" autocomplete="off" aria-describedby="appearance-title-help"><small id="appearance-title-help">1–40 个字符，不能包含控制字符。</small></label><div class="form-actions"><button type="submit">保存主标题</button></div></form></section>';
  } else if (url.pathname==='/admin/mail') {
    title='邮件设置';
    const settings=await e.DB.prepare('SELECT from_address,api_key_encrypted FROM mail_settings WHERE id=1').first<{from_address:string;api_key_encrypted:string}>();
    let usable=Boolean(e.RESEND_API_KEY?.trim() && e.RESEND_FROM?.trim());
    if(settings) {try{usable=Boolean((await decryptSecret(e,settings.api_key_encrypted,'resend')).trim());}catch{usable=false;}}
    const state=settings?(usable?'配置可读取':'配置不可用'):(usable?'使用环境变量':'未配置');
    body+='<section class="panel"><h2>Resend</h2><p><span class="badge '+(usable?'success':'warning')+'">'+state+'</span></p><p class="muted">配置来源：'+(settings?'后台配置（优先于环境变量）':'环境变量 / 尚未配置')+'</p><form method="post" action="/admin/mail" class="form-grid">'+hidden('csrf',csrf)+'<label class="field" for="mail-from">发件地址<input id="mail-from" name="from_address" type="email" value="'+escape(settings?.from_address || e.RESEND_FROM || '')+'" autocomplete="email" maxlength="254" required><small>使用 Resend 已验证域名下的固定发件地址。</small></label><label class="field" for="mail-key">Resend API Key<input id="mail-key" name="api_key" type="password" autocomplete="new-password" maxlength="512"><small>'+(settings?'已保存 API Key 不会回显；留空保持不变，填写新值则轮换。':e.RESEND_API_KEY?'当前 API Key 来自环境变量；首次保存到后台时需要重新填写。':'首次配置必须填写 API Key。密钥仅以 AES-GCM 密文保存，不会回显。')+'</small></label><div class="form-actions"><button type="submit">保存邮件配置</button></div></form><p class="muted">保存后应用于之后发送的验证和找回密码邮件。这里只检查配置能否读取，不验证 Resend 账户或实际投递。</p><p class="muted">加密根密钥：'+(e.CONFIG_ENCRYPTION_KEY?'已配置':'未配置，请设置 CONFIG_ENCRYPTION_KEY Workers Secret')+'</p></section>';
  } else if (url.pathname==='/admin/registration') {
    title='注册设置';
    const settings=await e.DB.prepare('SELECT enabled FROM registration_settings WHERE id=1').first<{enabled:number}>();
    if (!settings) return fail('注册设置不可用',503);
    body+=`<section class="panel"><h2>公开注册</h2><p class="muted">控制访客是否可以自行创建账号。关闭后，已有账号仍可登录，已打开的注册表单也不能再创建账号。</p><form class="form-grid" method="post" action="/admin/registration">${hidden('csrf',csrf)}
      <label class="field">注册状态<select name="enabled"><option value="0"${settings.enabled===0?' selected':''}>关闭（推荐内部实例）</option><option value="1"${settings.enabled===1?' selected':''}>开放注册</option></select><small>公开注册始终创建访客账号，并不要求管理员审核。</small></label>
      <div class="form-actions"><button type="submit">保存注册设置</button></div></form></section>`;
  } else if (url.pathname==='/admin/providers') {
    title='第三方渠道';
    const snapshot=(await providerSnapshot(e))!;
    const config=snapshot.config_present?snapshot:null;
    let usable=Boolean(e.GITHUB_CLIENT_ID && e.GITHUB_CLIENT_SECRET);
    if(config) {try{usable=Boolean(config.enabled && await decryptSecret(e,config.secret_encrypted));}catch{usable=false;}}
    const providerState=config ? (config.enabled ? (usable?'已启用':'配置不可用') : '已停用') : (usable?'已启用（环境变量）':'未配置');
    const callback=e.ISSUER+'/providers/github/callback';
    body+='<section class="panel"><h2>GitHub</h2><p><span class="badge '+(usable?'success':'warning')+'">'+providerState+'</span></p><p class="muted">配置来源：'+(config?'后台配置（优先于环境变量）':'环境变量 / 尚未配置')+'</p><h3>1. 登记 OAuth 回调</h3><p>在 GitHub 创建 OAuth App，并将 Authorization callback URL 设置为：</p><code class="callback-box">'+escape(callback)+'</code><p class="field-help">复制上方完整地址，不要添加末尾斜杠。</p><h3>2. 保存登录凭据</h3><form method="post" action="/admin/providers/github" class="form-grid">'+hidden('csrf',csrf)+hidden('generation',String(snapshot.generation))+hidden('config_present',String(snapshot.config_present))+input('Client ID','client_id',config?.client_id || e.GITHUB_CLIENT_ID || '')+'<label class="field">Client Secret<input name="client_secret" type="password" autocomplete="new-password" maxlength="1024"><small>'+(config || e.GITHUB_CLIENT_SECRET?'已保存 Secret 不会回显；留空保持不变。更换 Client ID 时必须填写新的 Secret。':'首次配置必须填写 Secret。Secret 只会加密保存，不会回显。')+'</small></label><label class="field">渠道状态<select name="enabled"><option value="0" '+(!(config?config.enabled:usable)?'selected':'')+'>停用</option><option value="1" '+((config?config.enabled:usable)?'selected':'')+'>启用</option></select><small>停用只影响新的 GitHub 授权，不会注销已有会话。</small></label><div class="form-actions"><button type="submit">保存 GitHub 配置</button></div></form><p class="muted">修改配置会使进行中的 GitHub 授权失效，需要重新发起。</p><p class="notice">启用后，用户须先登录本站账号并绑定 GitHub，之后才能用 GitHub 登录。不会通过 GitHub 创建本站账号。生产必须使用 HTTPS。</p><p class="muted">加密密钥：'+(e.CONFIG_ENCRYPTION_KEY?'已配置':'未配置，请设置 CONFIG_ENCRYPTION_KEY Workers Secret')+'</p></section>';
  } else return fail('页面不存在',404);
  const res=page(title,body,200,actions); h.setCookie(res,e,'admin_csrf',csrf,3600); return res;
}
function pagination(path:string,params:URLSearchParams,current:number,pages:number,total:number) {
  const link=(n:number)=>{const p=new URLSearchParams();for(const k of ['q','role','status']) if(params.has(k)) p.set(k,params.get(k)!);p.set('page',String(n));return escape(path+'?'+p.toString());};
  return '<nav class="pagination" aria-label="分页">'+(current>1?'<a class="button secondary" href="'+link(current-1)+'">上一页</a>':'')+'<span>共 '+total+' 条 · 第 '+current+' / '+pages+' 页</span>'+(current<pages?'<a class="button secondary" href="'+link(current+1)+'">下一页</a>':'')+'</nav>';
}
