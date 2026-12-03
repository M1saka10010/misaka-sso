import {expect, test, vi} from 'vitest';
import {admin} from '../src/admin';
vi.mock('../src/reauth',()=>({recentlyVerified:async()=>true,reauthRequired:()=>new Response(null,{status:403})}));
import type {Env, User} from '../src/index';

const user={id:'u1',email:'test@example.com',username:'tester',nickname:'<Test>',role:'user',disabled:0};
function fixture(total=26,actorRole:'owner'|'admin'='admin',targetRole='user') {
  const actor={...user,id:'actor',email:'actor@example.com',username:'actor',nickname:'Actor',role:actorRole};
  const target={...user,role:targetRole};
  const queries:{sql:string;values:unknown[]}[]=[];
  const db={async batch(statements:{first():Promise<unknown>}[]) {
    return Promise.all(statements.map(async statement=>{const row=await statement.first();return {results:row?[row]:[],success:true};}));
  },prepare(sql:string) {
    const query={sql,values:[] as unknown[]}; if(!sql.includes('appearance_settings')) queries.push(query);
    const statement={
      bind(...values:unknown[]) {query.values=values;return statement;},
      async first() {return sql.includes('appearance_settings')?{title:'自定义后台'}:sql.includes('COUNT(*)')?{total}:sql.startsWith('UPDATE')?null:sql.includes('FROM clients')?{id:'app',name:'App',redirect_uris:'["https://app.example/callback"]',disabled:0}:target;},
      async all() {return {results:sql.includes('identities')?[{provider:'github',subject:'subject-1'}]:sql.includes('FROM clients')?[{id:'app',name:'App',redirect_uris:'["https://app.example/callback"]',disabled:0}]:total?[target]:[]};},
      run:vi.fn()
    };return statement;
  }};
  const env={DB:db,ISSUER:'http://localhost:8787'} as unknown as Env;
  const helpers={session:async()=>actor as User,cookie:()=> 'token',setCookie:vi.fn(),form:async(r:Request)=>new URLSearchParams(await r.text())};
  const call=async(path:string,values?:Record<string,string>)=> (await admin(new Request(env.ISSUER+path,values?{method:'POST',headers:{Origin:env.ISSUER},body:new URLSearchParams({csrf:'token',...values})}:undefined),env,helpers))!;
  return {queries,call};
}
test('users table searches all identity fields and retains filters in pagination without editing forms',async()=>{
  const {call,queries}=fixture();
  const html=await (await call('/admin/users?q=Test&role=admin&status=0')).text();
  expect(html).toContain('<table'); expect(html).toContain('table-wrap');
  expect(html).toContain('&lt;Test&gt;'); expect(html).not.toContain('action="/admin/users/save"');
  expect(html).not.toContain('name="password"'); expect(html).toContain('/admin/users/new');
  expect(html).toContain('q=Test&amp;role=admin&amp;status=0&amp;page=2');
  expect(html).toContain('aria-label="编辑用户 &lt;Test&gt;"');
  expect(html).toContain('tabindex="0" role="region"');
  expect(html).toContain('共 26 条');
  expect(queries).toHaveLength(2);
  expect(queries[0].sql).toContain('email LIKE'); expect(queries[0].sql).toContain('username LIKE'); expect(queries[0].sql).toContain('nickname LIKE');
  expect(queries[0].values).toEqual(['%Test%','%Test%','%Test%','admin',0]);
});
test('empty lists and out-of-range pages remain usable',async()=>{
  const {call,queries}=fixture(0);
  const html=await (await call('/admin?page=999')).text();
  expect(html).toContain('没有符合条件的记录'); expect(html).toContain('第 1 / 1 页');
  expect(queries[1].values).toEqual([0]);
});
test('user editors are separate and only edit includes avatar and identity details',async()=>{
  const {call}=fixture();
  const create=await (await call('/admin/users/new')).text();
  expect(create).toContain('action="/admin/users/create"'); expect(create).toContain('name="password"');
  const edit=await (await call('/admin/users/edit?id=u1')).text();
  expect(edit).toContain('action="/admin/users/save"'); expect(edit).toContain('action="/admin/users/password"'); expect(edit).toContain('name="confirm_password"');
  for(const html of [create,edit]) {
    expect(html).toContain('data-password-input');
    expect(html).toContain('data-password-strength');
    expect(html).toContain('for="admin-password"');
    expect(html).toContain('<script src="/assets/account.js" defer></script>');
  }
  expect(edit).toContain('/account/avatar?id=u1'); expect(edit).toContain('subject-1'); expect(edit).toContain('action="/admin/users/password"'); expect(edit).toContain('直接设置新密码');
});
test('validation errors retain escaped safe fields and never echo passwords',async()=>{
  const {call}=fixture();
  const response=await call('/admin/users/create',{email:'test@example.com',username:'tester',nickname:'<Test>',role:'user',password:'secret'});
  expect(response.status).toBe(400);
  const html=await response.text();
  expect(html).toContain('value="test@example.com"'); expect(html).toContain('value="&lt;Test&gt;"');
  expect(html).toContain('name="password" value=""'); expect(html).not.toContain('secret');
  expect(html).toContain('data-password-strength');
  expect(html).toContain('<script src="/assets/account.js" defer></script>');
});
test('last-owner rejection keeps the atomic guard and displays editor error',async()=>{
  const {call,queries}=fixture(26,'owner','owner');
  const response=await call('/admin/users/save',{id:'u1',email:user.email,username:user.username,nickname:'Test',role:'user',disabled:'0'});
  expect(response.status).toBe(409); expect(await response.text()).toContain('最后一名启用的主人');
  expect(queries.some(q=>q.sql.includes('EXISTS(SELECT 1 FROM users other'))).toBe(true);
});
test('admin cannot open staff editors while owner can manage every role',async()=>{
  const adminStaff=await (await fixture(26,'admin','admin').call('/admin/users/edit?id=u1')).text();
  expect(adminStaff).toContain('只有主人可以管理主人或管理员账号');
  const owner=await (await fixture(26,'owner','admin').call('/admin/users/edit?id=u1')).text();
  expect(owner).toContain('value="owner"'); expect(owner).toContain('value="admin"'); expect(owner).toContain('value="user"'); expect(owner).toContain('value="guest"');
});
test('client table, search and dedicated editors',async()=>{
  const {call,queries}=fixture();
  const html=await (await call('/admin/clients?q=App&status=1')).text();
  expect(html).toContain('<table'); expect(html).toContain('/admin/clients/new');
  expect(html).not.toContain('action="/admin/clients/save"');
  expect(queries[0].values).toEqual(['%App%','%App%',1]);
  expect(await (await call('/admin/clients/new')).text()).toContain('action="/admin/clients/create"');
  expect(await (await call('/admin/clients/edit?id=app')).text()).toContain('https://app.example/callback');
  const invalid=await call('/admin/clients/create',{id:'app',name:'App',redirect_uris:'invalid'});
  expect(invalid.status).toBe(400); expect(await invalid.text()).toContain('>invalid</textarea>');
});
