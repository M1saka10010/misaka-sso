# AGENTS.md

本文件面向后续修改本项目的 AI 与开发者。先遵守本文件，再参考 `README.md` 的部署和协议细节；不要为了 UI 便利绕过认证、授权或撤销检查。

## 项目定位

- Misaka SSO 是第一方单点登录服务，运行于 **Cloudflare Workers + D1**，使用 TypeScript ESM 和 Web Standard `Request`/`Response`。
- 实现的是受限 OIDC 授权码流程，不是经过 OIDC 认证或完整安全审计的身份平台。
- 没有 React/Vue/Svelte、模板引擎或独立前端构建目录。页面由服务端字符串模板生成。
- 运行时避免 Node 服务器 API；`jose` 负责 JWT/JWK，Web Crypto 负责密码学，`jpeg-js`/`buffer` 用于头像处理。

## 常用命令

建议使用 Node.js 24 和 npm：

```sh
npm ci
npm run check       # tsc --noEmit
npm test            # Vitest + 本地 Miniflare D1
npm run build       # wrangler deploy --dry-run，不发布
```

本地初始化和数据库命令见 `README.md`。在干净 CI 工作区可复制 `wrangler.example.jsonc` 为 `wrangler.jsonc`；不要覆盖已有本机配置。

- `npm run setup`、`scripts/config-key.mjs`、`scripts/demo.mjs` 等可能写本地文件，执行前确认工作区和用户意图。
- `npm run db:remote`、`npm run deploy`、远程 Wrangler 命令会接触共享/生产资源，必须获得明确授权。
- 不要把 `.dev.vars`、`.wrangler.env`、`bootstrap.sql`、`*.private.jwk` 或生产数据提交、打印到日志或上传到第三方工具。
- 没有 ESLint/Prettier 命令；不要虚构 lint 结果。

## 目录与模块职责

| 路径 | 职责 |
| --- | --- |
| `src/index.ts` | 主路由、Issuer/Host 校验、中央会话、登录、OIDC、logout、安全响应头、cron |
| `src/ui.ts` | HTML escaping、三种页面布局、共享 CSS、站内返回路径校验、通用错误页 |
| `src/account.ts` | 自己的昵称/密码修改及 `/assets/account.js` |
| `src/reauth.ts` | 当前会话的 5 分钟本地密码重认证 |
| `src/admin.ts` | 用户、应用、GitHub 渠道、Resend 邮件、注册与全站主标题设置的 SSR 表单和受保护写入 |
| `src/avatar.ts` | 头像公开读取、客户端裁剪、严格 JPEG 清理和受保护写入 |
| `src/registration.ts` | 默认关闭的公开注册；始终创建 `guest`，不自动登录 |
| `src/recovery.ts`、`src/mail.ts` | 邮箱验证、密码重置、GitHub 恢复、Resend 邮件 |
| `src/social.ts`、`src/providers/` | 统一 OAuth state/绑定/会话事务及编译时 provider 适配器 |
| `src/write-guard.ts`、`src/roles.ts` | 最终事务权限检查、角色层级 |
| `src/rate-limit.ts` | Workers 原生限流与既有 D1 限流协作 |
| `migrations/` | 递增 D1 schema、触发器和撤销相关结构 |
| `tests/` | 协议、权限竞态、迁移、限流、UI SSR、Workers bundle 和发布脚本测试 |
| `scripts/` | 初始化、Bootstrap、发布配置、发布/恢复辅助脚本 |

## 请求管线与后端约定

1. `route()` 先验证 `ISSUER` 是规范 origin，生产仅 HTTPS；HTTP 仅允许 `localhost`/`127.0.0.1`，请求 origin 必须精确匹配。
2. 敏感 POST 先执行原生 IP 限流，再访问 D1 或读取请求体；不要随意调整这个顺序。
3. 各模块 handler 不匹配时返回 `null`，匹配时返回 `Response`。需要数据库 GitHub 配置的流程必须显式经过 `resolveProviders()`。
4. 表单只接受 `application/x-www-form-urlencoded`，有流式大小限制；所有重复字段（包括未知字段）都拒绝。OAuth/OIDC 查询和回调同样要拒绝重复参数，并在消费 state/code 前拒绝。
5. SQL 使用 `prepare(...).bind(...)`；动态表名/列名只能来自代码白名单，不得直接拼接请求输入。
6. 浏览器修改使用 POST，并精确校验 `Origin === ISSUER` 与该表单独有的 CSRF Cookie + hidden field。成功写入通常用 303 PRG；OAuth 跳转使用现有 302 语义。
7. `/token` 是 public-client 协议端点，不要机械添加浏览器 CSRF Cookie 要求；它依赖 PKCE、精确 client/redirect 校验、授权码原子消费和 IP 限流。
8. 新功能放入对应模块，沿用 ESM、`import type`、附近代码风格，避免引入只为 UI 服务的后端框架。

## 前端与 SSR 规范

- 所有页面通过 `renderPage()` 输出，布局为 `auth`、`account`、`admin`。页面标题、描述、操作区和主导航保持一致。
- `renderPage` 的 `body` 是可信模板，调用者负责模板内动态值。文本、属性、URL 进入 HTML 前使用 `escape()`；URL path/query 分别使用 `encodeURIComponent`/`URLSearchParams`。不要把密码、Secret、token 或图片 Base64 回显到页面。
- CSS 集中在 `src/ui.ts` 的内联样式中。沿用现有蓝灰品牌、token、panel、button、field、notice、badge、table 和分页模式；新增样式优先复用类，不为单页复制一套视觉语言。
- 界面文案使用清晰、简洁的中文，不添加装饰性英文副标题、英文口号或无信息量的营销文案。Misaka SSO、GitHub、Client ID 等品牌、协议字段和必要技术专名可以保留。
- 客户端 JS 只作为渐进增强，放在对应模块的 `String.raw` 中，通过同源 `/assets/account.js`、`/assets/avatar.js` 提供，并用 `defer` 引入。CSP 是 `script-src 'self'`，禁止内联事件、内联脚本和第三方 CDN。
- 表单必须有明确 label、合理的 `autocomplete`/约束、提交按钮和取消/返回路径。错误应尽量回到原表单，保留非敏感字段，密码和 Secret 永远留空；用 `aria-invalid`、`aria-describedby`、`role="alert"`/`status` 表达错误和结果。
- 保持 `[hidden]`、键盘焦点、跳转主内容链接、移动端单列、触控目标和表格横向滚动可用。装饰性头像使用空 `alt`，独立头像预览使用有意义的替代文本。
- 昵称编辑等增强功能必须有无 JS 的独立页面/链接降级；头像上传可要求 JS 完成裁剪，但移除等原生操作不能依赖 JS。服务端仍须完整解码并重编码头像。
- 所有设置新密码的表单必须复用 `passwordStrength()`、`data-password-input` 和 `/assets/account.js`，提供相同的实时强度与五项规则反馈；登录、重认证、当前密码和 API Secret 不添加。服务端 `isStrongPassword` 始终是权威校验，密码不得回显。
- `safeReturnTo()` 只允许固定站内 GET 路径。重认证后返回对应 GET 页面，不自动重放敏感 POST。OIDC continuation 只能回到经过现有授权校验的 `/authorize` 请求，不接受任意外部 return URL。
- 浏览器 HTML 错误页与协议/API JSON 响应分开：可通过 `Accept: text/html` 做内容协商；`/token`、UserInfo、Discovery、JWKS 等协议端点保持 JSON/协议契约。
- 不要全局改成 `Referrer-Policy: no-referrer`；现有 `same-origin` 选择避免导航 POST 的 Origin 变成 `null`，特定恢复跳转有单独策略。

## D1、迁移与撤销

- 新 migration 使用下一个四位序号，不改写已部署迁移；发布顺序是先迁移再部署 Worker，schema 要兼容切换期间旧代码。
- `bootstrap.sql` 只用于首次种子导入，不是日常迁移。测试加载器对复杂 SQL/触发器有特殊分割逻辑，新增迁移要验证升级路径和测试加载器。
- `DB.batch()` 是最终事务边界。自助写入使用 `guardedSessionWrite()`，后台写入使用 `guardedAdminWrite()`；最终事务必须重新检查会话、启用状态、操作者角色、目标角色、拟授予角色和近期重认证，不能只信请求开始时的用户快照。
- 保留密码、禁用状态、客户端版本、provider generation 和触发器的撤销语义。禁用用户/修改密码/修改客户端回调等操作产生的会话、授权码和 OAuth state 清理不能被 UI 改动绕过。
- 新增带 `expires_at` 的临时凭据表时，同时考虑索引和 `scheduled()` 清理白名单。
- 角色只有 `owner/admin/user/guest`：admin 只能管理 user/guest，owner 才能管理管理角色；最后一名启用 owner 的原子保护必须保留。Token 中的 role 只是身份属性，下游仍须自行授权。

## 认证与安全不可变量

- 仅 public client、Authorization Code + PKCE S256；`state` 必填，回调精确匹配登记值。禁止通配符、fragment、URL 凭据、开放重定向和不受支持的 prompt/request 参数。
- 授权码短时有效且原子单次消费；浏览器 session token、授权码、恢复 token 只保存哈希。Access Token audience 仅为 UserInfo；ID Token 不能当业务 API Access Token。
- 中央会话约 8 小时；HTTPS Cookie 使用 `__Host-`、`Secure`、`HttpOnly`、`SameSite=Lax`、`Path=/`。重新登录轮换旧会话，logout/禁用不等于撤销下游应用自己的会话。
- 本地密码登录记录真实 `auth_time`；`max_age=0`/`prompt=login` 必须本地重新认证。GitHub 不得绕过新鲜度要求，也不得按邮箱自动开户、合并或绑定。
- 所有后台写入和 GitHub 绑定要求当前会话 5 分钟内的本地密码重认证；后台敏感表单在打开前先验证，最终写入仍须事务内复核，纯第三方且无本地密码的账号不能绕过。
- 原生限流缺失/异常在 HTTPS 必须 fail closed 503；仅本机 HTTP 测试可有明确例外。原生 IP 限流先于 D1/body，用户限流在认证、Origin、CSRF 后且在 PBKDF2/JPEG/写入前。只信任 `CF-Connecting-IP`，不信任 `X-Forwarded-For`。
- 邮件链接只从 `ISSUER` 构造，恢复响应避免账号枚举；公开调用调度邮件前必须限流。独立验证邮件申请入口已取消，未验证注册用户只有在登录密码校验通过后才自动重发，不得创建会话；`/verify-email` 仅确认有效邮件令牌。头像只接受受限制图片并服务端清理，不接受 SVG；头像属于公开资料。
- `SIGNING_JWK`、私钥、`CONFIG_ENCRYPTION_KEY`、`RESEND_API_KEY`、Cloudflare token 不得写入模板、日志、GitHub Variables 或公开 JWKS。后台 GitHub/Resend Secret 只能保存为带独立 AES-GCM 上下文的密文且不回显；未配置后台记录时才兼容环境变量。加密根密钥不能直接更换；签名密钥轮换需另行设计新旧公钥重叠。

## 测试与变更映射

- 修改登录/OIDC：补重复参数、PKCE、重放、精确回调、auth_time 和撤销测试。
- 修改权限/后台写入：补最终 batch 前状态改变的竞态测试，不只测顺序 happy path。
- 修改 migration：补升级测试，确认旧 Worker 兼容、触发器和 cron 清理行为。
- 修改头像或原生限流：保留真实 esbuild Worker bundle/Miniflare 测试，避免只用 Node 单测。
- 修改页面：补 SSR 断言，覆盖表单 action、CSRF/hidden 字段、错误状态、非敏感输入保留、密码不回显、导航出口和可访问名称。真实浏览器验证需要用户许可；历史 `output/playwright/` 截图不是当前视觉基线。
- 完成前至少运行 `npm run check`、`npm test`、`npm run build`，并如实报告未做的浏览器/屏幕阅读器验证。

## 部署边界与提交前检查

- PR/CI 只做本地类型检查、测试和 Wrangler dry-run，不接触生产凭据。日常发布由现有 Deploy 流程执行 migrate → deploy → Discovery/JWKS 健康检查。
- Bootstrap 只用于全新实例；已有实例不得重跑。发布在维护窗口进行，避免并行手动部署、迁移或修改 Secrets。
- D1 Time Travel 恢复会撤销 bookmark 后的所有写入，Worker/D1 恢复也不是原子操作；不要为规避失败而擅自回滚或重置生产资源。
- 提交前自问：路由是否进入正确管线？动态 HTML 是否 escaping？是否有最终事务授权和重认证？是否保留撤销、限流、provider generation、CSRF 和恢复防枚举？是否更新迁移/cron/测试？是否运行三条验证命令？是否意外写入或泄露秘密？
- 不主动 git commit、push、部署、创建 PR 或删除用户文件；这些操作需用户明确请求和授权。
