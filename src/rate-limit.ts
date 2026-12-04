import {hash} from './crypto';
import {renderErrorPage} from './ui';

export interface RateLimiter {
  limit(options:{key:string}):Promise<{success:boolean}>;
}
export interface RateLimitEnv {
  ISSUER:string;
  RATE_IP?:RateLimiter;
  RATE_TOKEN_IP?:RateLimiter;
  RATE_USER?:RateLimiter;
  RATE_AVATAR_USER?:RateLimiter;
  SITE_TITLE?:string;
}

export function tooManyAttempts(seconds:number,request?:Request,siteTitle?:string):Response {
  if(request?.headers.get('Accept')?.includes('text/html') && new URL(request.url).pathname!=='/token') {
    const response=renderErrorPage('请求过于频繁','请稍后再试。频繁失败可能会暂时限制登录或账户操作。',429,'/','返回登录页',siteTitle);
    response.headers.set('Retry-After',String(seconds));
    return response;
  }
  return Response.json({error:'too_many_attempts'},{status:429,headers:{'Retry-After':String(seconds)}});
}

async function enforce(e:RateLimitEnv,binding:RateLimiter|undefined,path:string,scope:'ip'|'user',identity:string,request:Request):Promise<Response|null> {
  const unavailable=()=>{
    if(request.headers.get('Accept')?.includes('text/html') && path!=='/token') {
      const response=renderErrorPage('暂时无法完成操作','安全限流服务暂时不可用，请稍后重试。',503,'/','返回登录页',e.SITE_TITLE);
      response.headers.set('Retry-After','60');
      return response;
    }
    return Response.json({error:'rate_limit_unavailable'},{status:503,headers:{'Retry-After':'60'}});
  };
  if(!binding) {
    // Dev-only fallback for isolated local tests without native bindings; never applies to a binding failure.
    const issuer=new URL(e.ISSUER);
    if(issuer.origin===e.ISSUER && issuer.protocol==='http:' && ['localhost','127.0.0.1'].includes(issuer.hostname)) return null;
    return unavailable();
  }
  try {
    const result=await binding.limit({key:`${e.ISSUER}:${path}:${scope}:${await hash(identity)}`});
    return result.success ? null : tooManyAttempts(60,request,e.SITE_TITLE);
  } catch {return unavailable();}
}

export async function ipRateLimit(r:Request,e:RateLimitEnv):Promise<Response|null> {
  const path=new URL(r.url).pathname;
  if(r.method!=='POST' || !['/login','/register','/token','/account/avatar','/account/reauth','/account/password','/account/email','/account/email/confirm','/providers/github/start'].includes(path)) return null;
  return enforce(e,path==='/token'?e.RATE_TOKEN_IP:e.RATE_IP,path,'ip',r.headers.get('CF-Connecting-IP') || 'unknown',r);
}

export async function userRateLimit(r:Request,e:RateLimitEnv,actorId:string):Promise<Response|null> {
  const path=new URL(r.url).pathname;
  if(r.method!=='POST' || !['/account/avatar','/account/reauth','/account/password','/account/email','/account/email/confirm'].includes(path)) return null;
  return enforce(e,path==='/account/avatar'?e.RATE_AVATAR_USER:e.RATE_USER,path,'user',actorId,r);
}
