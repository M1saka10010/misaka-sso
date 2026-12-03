import type { IdentityProvider } from './index';
export const github: IdentityProvider = {
  id:'github', label:'GitHub',
  enabled: e => Boolean(e.GITHUB_CLIENT_ID && e.GITHUB_CLIENT_SECRET),
  authorize(e, callback, state, mode) {
    const url = new URL('https://github.com/login/oauth/authorize');
    url.search = new URLSearchParams({client_id:e.GITHUB_CLIENT_ID!,redirect_uri:callback,state,scope:mode === 'recovery' ? 'read:user' : 'read:user user:email'}).toString();
    return url.href;
  },
  async exchange(e, callback, code, mode) {
    const response = await fetch('https://github.com/login/oauth/access_token',{
      method:'POST',headers:{Accept:'application/json','Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({client_id:e.GITHUB_CLIENT_ID!,client_secret:e.GITHUB_CLIENT_SECRET!,redirect_uri:callback,code}),signal:AbortSignal.timeout(10000)
    });
    const token = await response.json() as {access_token?:string; token_type?:string};
    if (!response.ok || !token.access_token || token.token_type?.toLowerCase() !== 'bearer') throw new Error('provider_error');
    const headers = {Authorization:'Bearer '+token.access_token,Accept:'application/vnd.github+json','User-Agent':'misaka-sso','X-GitHub-Api-Version':'2022-11-28'};
    const profileResponse = await fetch('https://api.github.com/user',{headers,signal:AbortSignal.timeout(10000)});
    if (!profileResponse.ok) throw new Error('provider_error');
    const profile = await profileResponse.json() as {id:number; login:string; name?:string};
    if (!Number.isSafeInteger(profile.id) || profile.id<=0) throw new Error('provider_error');
    if (mode === 'recovery') return {subject:String(profile.id)};
    const emailResponse = await fetch('https://api.github.com/user/emails',{headers,signal:AbortSignal.timeout(10000)});
    if (!emailResponse.ok) throw new Error('provider_error');
    const emails = await emailResponse.json() as {email:string;primary:boolean;verified:boolean}[];
    const email = emails.find(v=>v.primary && v.verified);
    if (!email || !email.email.includes('@') || email.email.length>254) throw new Error('provider_error');
    return {subject:String(profile.id),email:email.email.toLowerCase(),nickname:(profile.name || profile.login).slice(0,100)};
  }
};
