import {expect,test} from 'vitest';
import {readFileSync} from 'node:fs';
import {build} from 'esbuild';
import {Miniflare} from 'miniflare';

test('actual Worker bundle uses native local rate-limit bindings before login work',async()=>{
  const config=JSON.parse(readFileSync('wrangler.jsonc','utf8'));
  expect(config.ratelimits.map((r:any)=>[r.name,r.simple.limit,r.simple.period])).toEqual([
    ['RATE_IP',120,60],['RATE_TOKEN_IP',300,60],['RATE_USER',20,60],['RATE_AVATAR_USER',10,60]
  ]);
  expect(new Set(config.ratelimits.map((r:any)=>r.namespace_id)).size).toBe(4);
  const bundle=await build({entryPoints:['src/index.ts'],bundle:true,write:false,format:'esm',platform:'browser'});
  const ratelimits=Object.fromEntries(config.ratelimits.map((r:any)=>[r.name,{namespace_id:r.namespace_id,simple:{limit:2,period:60}}]));
  const mf=new Miniflare({modules:true,script:bundle.outputFiles[0].text,compatibilityDate:'2025-11-01',bindings:{ISSUER:'https://sso.example.com'},ratelimits});
  try {
    // No DB or signing key: invalid Origin is rejected after the native IP gate.
    const request=(path:string)=>mf.dispatchFetch('https://sso.example.com'+path,{method:'POST',headers:{'CF-Connecting-IP':'192.0.2.1',Origin:'https://wrong.example'},body:''});
    expect((await request('/login')).status).toBe(403);
    expect((await request('/login')).status).toBe(403);
    const denied=await request('/login');
    expect(denied.status).toBe(429);
    expect(denied.headers.get('Retry-After')).toBe('60');
    expect(denied.headers.get('Cache-Control')).toBe('no-store');
    // Token uses its own binding; malformed body is rejected before DB access.
    expect((await request('/token')).status).toBe(400);
    expect((await request('/token')).status).toBe(400);
    expect((await request('/token')).status).toBe(429);
  } finally {await mf.dispose();}
},30000);
