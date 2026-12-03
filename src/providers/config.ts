import type {Env} from '../index';
export interface GithubConfig {client_id:string;secret_encrypted:string;enabled:number;generation:number}
type ConfigEnv={CONFIG_ENCRYPTION_KEY?:string};
async function key(e:ConfigEnv) {
 if(!e.CONFIG_ENCRYPTION_KEY || !/^[0-9a-f]{64}$/i.test(e.CONFIG_ENCRYPTION_KEY)) throw new Error('config_key_required');
 return crypto.subtle.importKey('raw',Uint8Array.from(e.CONFIG_ENCRYPTION_KEY.match(/../g)!,v=>parseInt(v,16)),{name:'AES-GCM'},false,['encrypt','decrypt']);
}
export async function encryptSecret(e:ConfigEnv,value:string,purpose='github') {
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const encrypted=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:new TextEncoder().encode(purpose)},await key(e),new TextEncoder().encode(value)));
 return btoa(String.fromCharCode(...iv))+'.'+btoa(String.fromCharCode(...encrypted));
}
export async function decryptSecret(e:ConfigEnv,value:string,purpose='github') {
 const [iv,data]=value.split('.');
 return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:Uint8Array.from(atob(iv),c=>c.charCodeAt(0)),additionalData:new TextEncoder().encode(purpose)},await key(e),Uint8Array.from(atob(data),c=>c.charCodeAt(0))));
}
export const readGithubConfig=(e:Env)=>e.DB.prepare("SELECT client_id,secret_encrypted,enabled,generation FROM provider_configs WHERE provider='github'").first<GithubConfig>();
export async function resolveProviders(e:Env):Promise<Env> {
 const row=(await e.DB.prepare("SELECT c.client_id,c.secret_encrypted,c.enabled,COALESCE(g.generation,0) AS generation FROM (SELECT 1) LEFT JOIN provider_configs c ON c.provider='github' LEFT JOIN provider_generations g ON g.provider='github'").first<Omit<GithubConfig,'enabled'> & {enabled:number|null}>())!;
 e={...e,GITHUB_CONFIG_GENERATION:row.generation};
 if(row.enabled===null) return e;
 if(!row.enabled) return {...e,GITHUB_CLIENT_ID:undefined,GITHUB_CLIENT_SECRET:undefined};
 try{return {...e,GITHUB_CLIENT_ID:row.client_id,GITHUB_CLIENT_SECRET:await decryptSecret(e,row.secret_encrypted)};}
 catch{return {...e,GITHUB_CLIENT_ID:undefined,GITHUB_CLIENT_SECRET:undefined};}
}
