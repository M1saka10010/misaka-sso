import {expect,test,vi} from 'vitest';
import {encode,decode} from 'jpeg-js';
import {build} from 'esbuild';
import {Miniflare} from 'miniflare';
import {avatar,decodeAvatar} from '../src/avatar';
import type {Env,User} from '../src/index';

const base64=(bytes:Uint8Array)=>Buffer.from(bytes).toString('base64');
const jpeg=(width=16,height=16)=>encode({width,height,data:new Uint8Array(width*height*4).fill(180)},75).data;
const segment=(marker:number,text:string)=>{
 const data=Buffer.from(text);return Buffer.concat([Buffer.from([255,marker,(data.length+2)>>8,(data.length+2)&255]),data]);
};
const decorated=()=>{const image=jpeg();return Buffer.concat([image.subarray(0,2),segment(0xe1,'Exif\0\0private GPS'),segment(0xe2,'ICC_PROFILE private'),segment(0xfe,'private comment'),image.subarray(2)]);};
const marker=(bytes:Uint8Array,value:number)=>bytes.findIndex((b,i)=>b===255 && bytes[i+1]===value);

test('fully decodes and re-encodes pixels without EXIF, ICC or comments',()=>{
 const input=decorated(),output=decodeAvatar(base64(input));
 expect(base64(output)).not.toBe(base64(input));
 expect(Buffer.from(output).includes(Buffer.from('private'))).toBe(false);
 const image=decode(output,{useTArray:true,tolerantDecoding:false});
 expect([image.width,image.height]).toEqual([16,16]);
 expect(image.comments).toBeUndefined();
 expect(output.length).toBeLessThanOrEqual(65536);
 expect(decodeAvatar(base64(jpeg(256,256))).length).toBeLessThanOrEqual(65536);
});

test('rejects oversized, noncanonical, non-JPEG and malformed input',()=>{
 const image=jpeg(),sof=marker(image,0xc0),sos=marker(image,0xda);
 const mutations:Array<Uint8Array>=[new Uint8Array(65537),Buffer.from('<svg/>'),image.subarray(0,-1),Buffer.concat([image,Buffer.from([0])]),jpeg(257,1),jpeg(1,257)];
 for(const [offset,value] of [[sof+5,0xff],[sof+6,0xff],[sof+11,0xff],[sof+1,0xc2],[sos+4,0],[sos+2,0xff]] ) {
   const copy=Uint8Array.from(image);copy[offset]=value;mutations.push(copy);
 }
 const entropy=sos+2+(image[sos+2]<<8|image[sos+3]);
 mutations.push(Buffer.concat([image.subarray(0,entropy),Buffer.from([255,217])]));
 mutations.push(Buffer.concat([image.subarray(0,entropy+1),Buffer.from([255,217])]));
 mutations.push(Buffer.concat([image.subarray(0,sof),image.subarray(sof,sof+19),image.subarray(sof)]));
 for(const input of mutations) expect(()=>decodeAvatar(base64(input))).toThrow('invalid_avatar');
 for(const input of ['',base64(image)+String.fromCharCode(10),'A'.repeat(90000),'AB==']) expect(()=>decodeAvatar(input)).toThrow();
});

test('stores only sanitized base64, rejects corrupt uploads without writes',async()=>{
 let stored='';const run=vi.fn();
 const db={async batch(statements:{run():Promise<unknown>}[]){
   const results=[];for(const statement of statements){await statement.run();results.push({success:true,results:[]});}return results;
 },prepare(sql:string){let values:unknown[]=[];const statement={
   bind(...args:unknown[]){values=args;return statement;},
   async first(){return sql.includes('SELECT a.base64')?{base64:stored}:{nickname:'Test'};},
   async run(){if(sql.startsWith('INSERT INTO avatars')){stored=values[1] as string;run();}}
 };return statement;}};
 const env={DB:db,ISSUER:'http://localhost:8787'} as unknown as Env;
 const helpers={session:async()=>({id:'u1',role:'user'} as User),cookie:()=> 'csrf',setCookie:vi.fn(),form:async(r:Request)=>new URLSearchParams(await r.text())};
 const upload=(value:string)=>avatar(new Request(env.ISSUER+'/account/avatar',{method:'POST',headers:{Origin:env.ISSUER},body:new URLSearchParams({action:'save',csrf:'csrf',base64:value})}),env,helpers);
 const input=base64(decorated());
 expect((await upload(input))?.status).toBe(303);
 expect(stored).toBe(base64(decodeAvatar(input)));expect(stored).not.toBe(input);
 const response=await avatar(new Request(env.ISSUER+'/avatars/u1'),env,helpers);
 expect(response?.headers.get('Content-Type')).toBe('image/jpeg');
 expect(Buffer.from(await response!.arrayBuffer()).includes(Buffer.from('private'))).toBe(false);
 expect((await upload('AAAA'))?.status).toBe(400);expect(run).toHaveBeenCalledTimes(1);
});

test('runs the actual bundle in Workers without Node compatibility or a database',async()=>{
 const result=await build({stdin:{contents:"import {decodeAvatar} from './src/avatar';export default {async fetch(r){return new Response(decodeAvatar(await r.text()))}}",resolveDir:process.cwd()},bundle:true,write:false,format:'esm',platform:'browser'});
 const mf=new Miniflare({modules:true,script:result.outputFiles[0].text,compatibilityDate:'2025-11-01'});
 try {
   const response=await mf.dispatchFetch('http://localhost/avatar',{method:'POST',body:base64(decorated())});
   expect(response.status).toBe(200);
   const bytes=new Uint8Array(await response.arrayBuffer());
   expect(decode(bytes,{useTArray:true}).width).toBe(16);
   expect(Buffer.from(bytes).includes(Buffer.from('private'))).toBe(false);
 }finally {await mf.dispose();}
},30000);
