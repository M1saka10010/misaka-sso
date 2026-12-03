import type {Env,User} from './index';
import {canManageRole,isStaff,type Role} from './roles';
import {escape,renderPage} from './ui';
import {equal,random} from './crypto';
import {decode,encode} from 'jpeg-js';
import {Buffer} from 'buffer';
import {guardedAdminWrite,guardedSessionWrite,WriteGuardRejected} from './write-guard';
import {reauthRequired,recentlyVerified} from './reauth';
import {userRateLimit} from './rate-limit';
interface Helpers {
 session(r:Request,e:Env):Promise<User|null>;
 cookie(r:Request,e:Env,k:string):string;
 setCookie(r:Response,e:Env,k:string,v:string,age:number):void;
 form(r:Request,max?:number):Promise<URLSearchParams>;
}
const esc=(s:string)=>s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!));
export const avatarUrl=(e:Env,id:string)=>e.ISSUER+'/avatars/'+encodeURIComponent(id);
export function avatarImage(id:string) {
 return '<img alt="" width="64" height="64" class="avatar" src="/avatars/'+encodeURIComponent(id)+'">';
}
// Restrict decoding to a single baseline scan: bounded CPU as well as bounded pixels.
export function decodeAvatar(value:string):Uint8Array<ArrayBuffer> {
 if (!value || value.length>87384 || value.length%4!==0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error('invalid_avatar');
 const raw=atob(value); if (btoa(raw)!==value || raw.length>65536) throw new Error('invalid_avatar');
 const bytes=Uint8Array.from(raw,c=>c.charCodeAt(0));
 if (bytes[0]!==255 || bytes[1]!==216 || bytes.at(-2)!==255 || bytes.at(-1)!==217) throw new Error('invalid_avatar');
 let pos=2,frame=false,scan=false,width=0,height=0;
 const components=new Set<number>();
 while(pos<bytes.length-2) {
  if(bytes[pos++]!==255) throw new Error('invalid_avatar');
  while(bytes[pos]===255) pos++;
  const marker=bytes[pos++];
  if(pos+2>bytes.length-2) throw new Error('invalid_avatar');
  const length=(bytes[pos]<<8)|bytes[pos+1];
  if(length<2 || pos+length>bytes.length-2) throw new Error('invalid_avatar');
  if(marker===0xc0) {
   height=(bytes[pos+3]<<8)|bytes[pos+4];width=(bytes[pos+5]<<8)|bytes[pos+6];
   const count=bytes[pos+7];
   if(frame || length!==8+3*count || bytes[pos+2]!==8 || ![1,3].includes(count) || !height || !width || height>256 || width>256) throw new Error('invalid_avatar');
   let blocks=0;
   for(let i=0;i<count;i++) {
    const at=pos+8+3*i,id=bytes[at],h=bytes[at+1]>>4,v=bytes[at+1]&15;
    if(components.has(id) || h<1 || h>4 || v<1 || v>4 || bytes[at+2]>3) throw new Error('invalid_avatar');
    components.add(id);blocks+=h*v;
   }
   if(blocks>10) throw new Error('invalid_avatar');
   frame=true;
  }else if(marker===0xda) {
   const count=bytes[pos+2],seen=new Set<number>();
   if(!frame || count!==components.size || length!==6+2*count || bytes[pos+length-3]!==0 || bytes[pos+length-2]!==63 || bytes[pos+length-1]!==0) throw new Error('invalid_avatar');
   for(let i=0;i<count;i++) {
    const id=bytes[pos+3+2*i],table=bytes[pos+4+2*i];
    if(!components.has(id) || seen.has(id) || (table>>4)>3 || (table&15)>3) throw new Error('invalid_avatar');
    seen.add(id);
   }
   pos+=length;
   const start=pos;
   while(pos<bytes.length-2) {
    if(bytes[pos++]===255 && bytes[pos++]!==0) throw new Error('invalid_avatar');
   }
   if(pos!==bytes.length-2 || pos===start) throw new Error('invalid_avatar');
   scan=true;break;
  }else if(marker===0xdb) {
   let at=pos+2;
   while(at<pos+length) {
    const spec=bytes[at++];
    if(spec>3 || at+64>pos+length) throw new Error('invalid_avatar');
    for(let i=0;i<64;i++) if(bytes[at++]===0) throw new Error('invalid_avatar');
   }
  }else if(marker===0xc4) {
   let at=pos+2;
   while(at<pos+length) {
    const spec=bytes[at++];
    if((spec>>4)>1 || (spec&15)>3 || at+16>pos+length) throw new Error('invalid_avatar');
    let count=0,slots=1;
    for(let i=0;i<16;i++) {const n=bytes[at++];count+=n;slots=slots*2-n;if(slots<0) throw new Error('invalid_avatar');}
    if(!count || count>256 || at+count>pos+length) throw new Error('invalid_avatar');
    at+=count;
   }
  }else if(!(marker>=0xe0 && marker<=0xef) && marker!==0xfe) throw new Error('invalid_avatar');
  pos+=length;
 }
 if(!frame || !scan) throw new Error('invalid_avatar');
 try {
  const image=decode(bytes,{useTArray:true,formatAsRGBA:true,tolerantDecoding:false,maxResolutionInMP:0.065536,maxMemoryUsageInMB:8});
  if(image.width!==width || image.height!==height || image.data.length!==width*height*4) throw new Error('invalid_avatar');
  // jpeg-js's CommonJS encoder needs Buffer even in Workers without nodejs_compat.
  // Keep the shim synchronous and restore the host global before returning.
  const host=globalThis as typeof globalThis & {Buffer?:typeof Buffer};
  const previous=host.Buffer;
  try {
   if(!previous) host.Buffer=Buffer;
   const output=encode({width,height,data:image.data},80).data;
   if(output.length>65536) throw new Error('invalid_avatar');
   return Uint8Array.from(output);
  }finally {if(!previous) delete host.Buffer;}
 }catch {throw new Error('invalid_avatar');}
}
const script=String.raw`
const form=document.querySelector('#avatar-form');
const file=document.querySelector('#file');
const preview=document.querySelector('#preview');
const data=document.querySelector('#data');
const message=document.querySelector('#message');
const save=document.querySelector('#save');
let generation=0;
function show(text,error=false){message.textContent=text;message.className='notice '+(error?'error':'');}
file.addEventListener('change',async()=>{
 const current=++generation; save.disabled=true; data.value='';
 const source=file.files[0]; if(!source){show('请选择要上传的图片。');return;}
 if(!['image/jpeg','image/png','image/webp'].includes(source.type)||source.size>5*1024*1024){show('请选择不超过 5 MiB 的 JPEG、PNG 或 WebP 图片。',true);return;}
 show('正在处理图片…');
 try {
  const bitmap=await createImageBitmap(source);
  if(current!==generation){bitmap.close();return;}
  const canvas=document.createElement('canvas'); canvas.width=256;canvas.height=256;
  const ctx=canvas.getContext('2d'); ctx.fillStyle='#fff';ctx.fillRect(0,0,256,256);
  const side=Math.min(bitmap.width,bitmap.height);
  ctx.drawImage(bitmap,(bitmap.width-side)/2,(bitmap.height-side)/2,side,side,0,0,256,256);bitmap.close();
  let encoded='';
  for(const quality of [0.82,0.7,0.55,0.4]) {encoded=canvas.toDataURL('image/jpeg',quality);if(encoded.split(',')[1].length<=87380) break;}
  const base64=encoded.split(',')[1];if(!encoded.startsWith('data:image/jpeg;')||base64.length>87380) throw new Error();
  data.value=base64;preview.src=encoded;save.disabled=false;show('已裁剪为 256 × 256 并压缩，约 '+Math.ceil(base64.length*3/4/1024)+' KiB。点击保存上传。');
 }catch{show('图片无法处理，请选择其他图片。',true);}
});
form.addEventListener('submit',event=>{if(!data.value){event.preventDefault();show('请先选择并处理一张图片。',true);return;}save.disabled=true;show('正在保存…');});
`;

async function avatarPage(e:Env,id:string,target:{nickname:string;role:Role},csrf:string,adminTarget:boolean,options:{message?:string;status?:number;error?:boolean;removed?:boolean}={}) {
 const action='/account/avatar?id='+encodeURIComponent(id);
 const message=options.message || '';
 const feedback=message?'<p id="message" class="notice '+(options.error?'error':options.removed?'warning':'success')+'" role="'+(options.error?'alert':'status')+'" aria-live="polite">'+esc(message)+'</p>':'<p id="message" role="status" aria-live="polite"></p>';
 const body='<section class="panel avatar-editor"><p class="muted">头像会显示在账户中心和接入应用中。</p><img id="preview" src="/avatars/'+encodeURIComponent(id)+'" width="128" height="128" alt="'+esc(target.nickname)+'的头像预览"><p class="muted" id="avatar-help">选择 JPEG、PNG 或 WebP（最多 5 MiB）。自动居中裁剪为 256×256 并压缩，透明背景填白。</p><div class="notice">头像链接可公开访问，请勿上传敏感图片。</div>'+feedback+'<noscript><p class="notice warning">上传新头像需要启用 JavaScript 来完成裁剪和压缩；移除头像无需 JavaScript。</p></noscript><form id="avatar-form" action="'+action+'" method="post"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><input type="hidden" name="action" value="save"><input id="data" type="hidden" name="base64"><label class="field" for="file">上传新头像<input id="file" type="file" accept="image/jpeg,image/png,image/webp" aria-describedby="avatar-help" required></label><button id="save" type="submit" disabled>保存头像</button></form><details class="avatar-remove"><summary>移除当前头像</summary><p class="muted">移除后会显示默认头像，原头像不再公开展示。</p><form action="'+action+'" method="post"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><input type="hidden" name="action" value="remove"><button class="danger" type="submit">确认移除头像</button></form></details></section><script src="/assets/avatar.js" defer></script>';
 return renderPage('修改头像',body,{layout:adminTarget?'admin':'account',active:adminTarget?'users':undefined,description:target.nickname+'的个人头像',siteTitle:e.SITE_TITLE,status:options.status || 200,actions:'<a class="button secondary" href="'+(adminTarget?'/admin/users/edit?id='+encodeURIComponent(id):'/')+'">返回资料</a>'});
}
function avatarError(title:string,message:string,status:number,back='/',siteTitle?:string) {
 return renderPage(title,'<section class="panel"><p class="notice error" role="alert">'+escape(message)+'</p><a class="button secondary" href="'+escape(back)+'">返回</a></section>',{layout:'account',status,siteTitle});
}

export async function avatar(r:Request,e:Env,h:Helpers):Promise<Response|null> {
 const url=new URL(r.url);
 if(r.method==='GET' && url.pathname==='/assets/avatar.js') return new Response(script,{headers:{'Content-Type':'text/javascript; charset=utf-8'}});
 if(r.method==='GET' && url.pathname.startsWith('/avatars/')) {
  let id:string;try{id=decodeURIComponent(url.pathname.slice(9));}catch{return new Response(null,{status:400});}
  const row=await e.DB.prepare('SELECT a.base64 FROM avatars a JOIN users u ON u.id=a.user_id WHERE a.user_id=? AND a.sanitized=1 AND u.disabled=0').bind(id).first<{base64:string}>();
  if(row) return new Response(Uint8Array.from(atob(row.base64),c=>c.charCodeAt(0)),{headers:{'Content-Type':'image/jpeg','Content-Disposition':'inline; filename=avatar.jpg'}});
  // Static fallback contains no user-controlled SVG content. Uploaded SVG is never accepted.
  return new Response('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" rx="32" fill="#e1e7f5"/><circle cx="32" cy="24" r="11" fill="#61749e"/><path d="M12 58a20 20 0 0 1 40 0" fill="#61749e"/></svg>',{headers:{'Content-Type':'image/svg+xml'}});
 }
 if(url.pathname!=='/account/avatar') return null;
 const user=await h.session(r,e); if(!user) return renderPage('请先登录','<section class="panel"><p>登录状态已失效，请重新登录。</p><a class="button" href="/">前往登录</a></section>',{layout:'auth',status:401,siteTitle:e.SITE_TITLE});
 const id=url.searchParams.get('id') || user.id;
 if(id!==user.id && !isStaff(user.role)) return avatarError('无法修改头像','你没有权限修改此账号的头像。',403,'/',e.SITE_TITLE);
 const target=await e.DB.prepare('SELECT nickname,role FROM users WHERE id=?').bind(id).first<{nickname:string;role:Role}>();
 if(!target) return avatarError('账号不存在','找不到要修改的账号。',404,'/',e.SITE_TITLE);
 if(id!==user.id && !canManageRole(user.role,target.role)) return avatarError('无法修改头像','你没有权限修改此账号的头像。',403,'/',e.SITE_TITLE);
 const adminTarget=id!==user.id;
 const selfPath='/account/avatar?id='+encodeURIComponent(id);
 if(r.method==='GET' && adminTarget && !await recentlyVerified(e,h.cookie(r,e,'session'))) return reauthRequired(selfPath,e.SITE_TITLE);
 if(r.method==='POST') {
  if(r.headers.get('Origin')!==e.ISSUER) return avatarError('头像未保存','请求来源校验失败，请重新打开头像页面。',403,selfPath,e.SITE_TITLE);
  const p=await h.form(r,280000); const csrf=h.cookie(r,e,'avatar_csrf');
  if(!csrf || !equal(csrf,p.get('csrf') || '')) return avatarError('头像表单已过期','请重新打开头像页面后再试。',403,selfPath,e.SITE_TITLE);
  const token=h.cookie(r,e,'session');
  const rateResponse=await userRateLimit(r,e,user.id);
  if(rateResponse) return rateResponse;
  if(adminTarget) {
   try {await guardedAdminWrite(e.DB,user.id,token,[],{targetId:id});}
   catch(err) {
    if(err instanceof WriteGuardRejected) return reauthRequired(selfPath,e.SITE_TITLE);
    throw err;
   }
  }
  let statement:D1PreparedStatement;
  if(p.get('action')==='remove') statement=e.DB.prepare('DELETE FROM avatars WHERE user_id=?').bind(id);
  else if(p.get('action')==='save') {
   let value:string;
   try{value=btoa(Array.from(decodeAvatar(p.get('base64') || ''),b=>String.fromCharCode(b)).join(''));}catch{return avatarPage(e,id,target,csrf,adminTarget,{message:'图片无法处理或格式不符合要求，请重新选择 JPEG、PNG 或 WebP 图片。',status:400,error:true});}
   statement=e.DB.prepare('INSERT INTO avatars(user_id,base64,sanitized) VALUES(?,?,1) ON CONFLICT(user_id) DO UPDATE SET base64=excluded.base64,sanitized=1').bind(id,value);
  }else return avatarPage(e,id,target,csrf,adminTarget,{message:'请选择保存或移除头像操作。',status:400,error:true});
  const statements=[statement];
  if(adminTarget) statements.push(e.DB.prepare("INSERT INTO security_events(actor_id,action,target_id,outcome,created_at) VALUES(?,?,?,?,unixepoch())").bind(user.id,'avatar:'+p.get('action'),id,'success'));
  try {
   if(adminTarget) await guardedAdminWrite(e.DB,user.id,token,statements,{targetId:id});
   else await guardedSessionWrite(e.DB,user.id,token,statements);
  }
  catch(err) {
   if(err instanceof WriteGuardRejected) return avatarPage(e,id,target,csrf,adminTarget,{message:'账户或会话已变化，请重新登录后重试。',status:adminTarget?403:409,error:true});
   throw err;
  }
  const removed=p.get('action')==='remove';
  return new Response(null,{status:303,headers:{Location:selfPath+(removed?'&removed=1':'&saved=1')}});
 }
 if(r.method!=='GET') return new Response(null,{status:405});
 const csrf=random();
 const res=await avatarPage(e,id,target,csrf,adminTarget,{message:url.searchParams.has('removed')?'头像已移除。':url.searchParams.has('saved')?'头像已保存。':'',removed:url.searchParams.has('removed')});
 h.setCookie(res,e,'avatar_csrf',csrf,600);return res;
}
