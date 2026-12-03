import type { Env, User } from './index';
import { providers } from './providers';
import {hash,now,random,equal} from './crypto';
import {recentlyVerified,reauthRequired} from './reauth';
import {hasDuplicateParameters} from './parameters';
import {tooManyAttempts} from './rate-limit';
import {renderErrorPage} from './ui';
const providerCurrent = `COALESCE((SELECT generation FROM provider_generations WHERE provider=?),0)=? AND NOT EXISTS (SELECT 1 FROM provider_configs WHERE provider=? AND enabled=0)`;
interface Helpers {
  session(r:Request,e:Env):Promise<User|null>;
  cookie(r:Request,e:Env,kind:string):string;
  setCookie(r:Response,e:Env,kind:string,value:string,age:number):void;
  authorization(p:URLSearchParams,e:Env):Promise<unknown>;
  form(r:Request):Promise<URLSearchParams>;
  limited(e:Env,key:string,max:number):Promise<boolean>;
}
export async function social(r:Request,e:Env,h:Helpers):Promise<Response|null> {
  const url = new URL(r.url);
  const match = new RegExp('^/providers/([a-z0-9_-]+)/(start|callback)$').exec(url.pathname);
  if (!match) return null;
  const provider = providers.get(match[1]);
  const fail = (message:string,status=400) => {
    if (r.headers.get('Accept')?.includes('text/html')) {
      const text=message==='identity_not_bound'?'此 GitHub 身份尚未绑定可用的本站账号，请先登录本站并完成绑定。':message==='fresh_authentication_required'?'此应用要求使用本地密码重新验证身份，请返回并选择密码登录。':message==='provider_exchange_failed'?'GitHub 暂时无法完成验证，请返回后重试。':'第三方登录或绑定未完成，请返回后重试。';
      return renderErrorPage('第三方身份验证未完成',text,status,'/','返回账户中心',e.SITE_TITLE);
    }
    return Response.json({error:message},{status});
  };
  const go = (location:string) => new Response(null,{status:302,headers:{Location:location}});
  if (!provider?.enabled(e)) return fail('provider_unavailable',404);
  const generation=e.GITHUB_CONFIG_GENERATION ?? 0;
  const generationArgs=[provider.id,generation,provider.id];
  const callback = e.ISSUER+'/providers/'+provider.id+'/callback';
  if (match[2] === 'start' && r.method === 'POST') {
    if (r.headers.get('Origin') !== e.ISSUER) return fail('forbidden',403);
    const p = await h.form(r); const csrf = h.cookie(r,e,'csrf');
    if (!csrf || !equal(csrf,p.get('csrf') || '')) return fail('forbidden',403);
    const binding = p.get('mode') === 'bind';
    const accountLogin = p.get('mode') === 'account';
    if (!binding && !accountLogin && p.get('mode') !== 'login') return fail('invalid_request');
    const user = await h.session(r,e);
    if (binding && !user) return fail('login_required',401);
    if(binding && !await recentlyVerified(e,h.cookie(r,e,'session')))return reauthRequired('/',e.SITE_TITLE);
    if(await h.limited(e,'oauth-start:'+(r.headers.get('CF-Connecting-IP') || 'local'),30))return tooManyAttempts(900,r,e.SITE_TITLE);
    const auth = accountLogin ? '@account' : p.get('authorization') || '';
    if (!binding && !accountLogin && !await h.authorization(new URLSearchParams(auth),e)) return fail('invalid_request');
    // GitHub OAuth supplies no upstream authentication timestamp.
    if(!binding && !accountLogin && (new URLSearchParams(auth).get('prompt')==='login' || new URLSearchParams(auth).has('max_age'))) return fail('fresh_authentication_required');
    const state = random(); const browser = random();
    const inserted=await e.DB.prepare(`INSERT INTO oauth_states(token_hash,browser_hash,provider,user_id,session_hash,authorization,expires_at,generation) SELECT ?,?,?,?,?,?,?,? WHERE ${providerCurrent} RETURNING token_hash`).bind(await hash(state),await hash(browser),provider.id,binding?user!.id:null,binding?await hash(h.cookie(r,e,'session')):null,binding?'':auth,now()+600,generation,...generationArgs).first();
    if(!inserted)return fail('provider_changed',409);
    const res = go(provider.authorize(e,callback,state)); h.setCookie(res,e,'oauth',browser,600); return res;
  }
  if (match[2] !== 'callback' || r.method !== 'GET') return fail('not_found',404);
  if(hasDuplicateParameters(url.searchParams)) return fail('invalid_request');
  const state = url.searchParams.get('state') || ''; const browser = h.cookie(r,e,'oauth');
  if (!state || !browser) return fail('invalid_state');
  const pending = await e.DB.prepare('DELETE FROM oauth_states WHERE token_hash=? AND browser_hash=? AND provider=? AND expires_at>? RETURNING *').bind(await hash(state),await hash(browser),provider.id,now()).first<{user_id:string|null;session_hash:string|null;authorization:string;generation:number}>();
  if (!pending) return fail('invalid_state');
  if(pending.generation!==generation)return fail('provider_changed',409);
  // Also reject states issued before this restriction was deployed.
  if(!pending.user_id && pending.authorization!=='@account') {
    const auth=new URLSearchParams(pending.authorization);
    if(hasDuplicateParameters(auth)) return fail('invalid_request');
    if(auth.get('prompt')==='login' || auth.has('max_age')) return fail('fresh_authentication_required');
  }
  if (url.searchParams.has('error') || !url.searchParams.get('code')) return fail('provider_authorization_failed');
  // Binding must finish in exactly the session which initiated it.
  if (pending.user_id) {
    const user = await h.session(r,e);
    if (!user || user.id !== pending.user_id || await hash(h.cookie(r,e,'session')) !== pending.session_hash) return fail('session_changed',403);
  }
  let profile;
  try { profile = await provider.exchange(e,callback,url.searchParams.get('code')!); }
  catch { return fail('provider_exchange_failed',502); }
  const identity = await e.DB.prepare('SELECT user_id FROM identities WHERE provider=? AND subject=?').bind(provider.id,profile.subject).first<{user_id:string}>();
  if (pending.user_id) {
    const currentUser=await h.session(r,e);
    if(!currentUser || currentUser.id!==pending.user_id || await hash(h.cookie(r,e,'session'))!==pending.session_hash) return fail('session_changed',403);
    if (identity && identity.user_id !== pending.user_id) return fail('identity_already_bound',409);
    try {
      const inserted=await e.DB.prepare(`INSERT INTO identities(provider,subject,user_id) SELECT ?,?,u.id FROM users u JOIN sessions s ON s.user_id=u.id JOIN reauth a ON a.session_hash=s.token_hash WHERE u.id=? AND u.disabled=0 AND s.token_hash=? AND s.expires_at>? AND a.expires_at>? AND ${providerCurrent} ON CONFLICT(provider,subject) DO NOTHING RETURNING user_id`).bind(provider.id,profile.subject,pending.user_id,pending.session_hash,now(),now(),...generationArgs).first();
      if(!inserted)return fail('session_changed_or_already_bound',409);
    }
    catch { return fail('provider_already_bound',409); }
    const bound = await e.DB.prepare('SELECT user_id FROM identities WHERE provider=? AND subject=?').bind(provider.id,profile.subject).first<{user_id:string}>();
    if (bound?.user_id !== pending.user_id) return fail('identity_already_bound',409);
    const res = go(e.ISSUER+'/'); h.setCookie(res,e,'oauth','',0); return res;
  }
  const auth = new URLSearchParams(pending.authorization);
  const accountLogin = pending.authorization === '@account';
  if (!accountLogin && !await h.authorization(auth,e)) return fail('invalid_request');
  if (!identity) return fail('identity_not_bound',403);
  const userId = identity.user_id;
  const active = await e.DB.prepare("SELECT auth_version,password_hash!='!' AS has_password FROM users WHERE id=? AND disabled=0 AND (email_verification_required=0 OR email_verified_at IS NOT NULL)").bind(userId).first<{auth_version:number;has_password:number}>();
  if (!active) return fail('identity_not_bound',403);
  // Legacy GitHub-only accounts have an identity row without a local password.
  if (!active.has_password) return fail('identity_not_bound',403);
  auth.delete('prompt'); const token = random();
  const tokenHash=await hash(token);
  try {
    const [created]=await e.DB.batch([
      e.DB.prepare(`INSERT INTO sessions(token_hash,user_id,expires_at) SELECT ?,id,? FROM users WHERE id=? AND auth_version=? AND disabled=0 AND (email_verification_required=0 OR email_verified_at IS NOT NULL) AND password_hash!='!' AND EXISTS (SELECT 1 FROM identities WHERE provider=? AND subject=? AND user_id=users.id) AND ${providerCurrent} RETURNING token_hash`).bind(tokenHash,now()+28800,userId,active.auth_version,provider.id,profile.subject,...generationArgs),
      e.DB.prepare('DELETE FROM sessions WHERE token_hash=? AND EXISTS (SELECT 1 FROM sessions WHERE token_hash=?)').bind(await hash(h.cookie(r,e,'session')),tokenHash)
    ]);
    if(!created.results.length)return fail('account_or_provider_changed',409);
  } catch { return fail('account_conflict_retry_login',409); }
  const res = go(accountLogin ? e.ISSUER+'/' : e.ISSUER+'/authorize?'+auth); h.setCookie(res,e,'session',token,28800); h.setCookie(res,e,'oauth','',0); h.setCookie(res,e,'csrf','',0); return res;
}
