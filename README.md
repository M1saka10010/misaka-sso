# Misaka SSO

运行于 Cloudflare Workers + D1 的第一方单点登录基础服务，TypeScript 实现，无传统服务器。实现 OIDC 授权码流程的受限子集，**不是经过 OIDC 认证或安全审计的完整身份平台**。

## 许可证与安全报告

项目代码使用 [MIT 许可证](LICENSE)，版权署名为 Misaka SSO contributors。第三方依赖保留各自的许可证；若另行分发打包后的 Worker，需要保留相应依赖的版权和许可声明。报告漏洞请参阅 [SECURITY.md](SECURITY.md)。

## 已实现

- 邮箱/密码登录、8 小时中央登录会话；多个应用通过跳转复用登录状态。
- Discovery、JWKS、RS256 ID Token、5 分钟 Access Token、UserInfo。
- 仅 public client（`token_endpoint_auth_method=none`），强制 Authorization Code + PKCE S256。服务端 Web 应用也可按 public client 接入。
- 授权码有效期 60 秒、D1 原子单次消费；授权码和会话 token 仅保存 SHA-256 哈希。
- HttpOnly / SameSite=Lax Cookie，HTTPS 使用 Secure + __Host-；CSRF、精确回调白名单、登录限流、定时清理。
- 禁用用户/应用后，不允许新的授权/换取 token，UserInfo 也会拒绝。

## 本地启动

建议与 CI 一致使用 Node.js 24 和 npm。在全新工作目录执行（已有本地配置不要覆盖）：

```sh
npm ci
cp -n wrangler.example.jsonc wrangler.jsonc
npm run setup
npm run db:local
npx wrangler d1 execute DB --local --file=bootstrap.sql
npm run dev
```

初始化脚本交互填写用户、密码和应用回调，例如 `http://localhost:3000/callback`，产生本地签名密钥与初始化 SQL。密码须为 8–256 个字符，且同时包含大写字母（A–Z）、小写字母（a–z）、数字（0–9）和符号（如 `!`）。密码输入可见，请使用私密终端。脚本拒绝覆盖已有文件。访问 `http://localhost:8787/` 可以查看状态；登录须由应用发起授权。

## 部署 Cloudflare

首次可在 GitHub Actions 手动运行 **Bootstrap**，也可用本地 Wrangler（二选一）。后续合并到 `main` 后由 **Deploy** 自动发布，沿用 [misaka-blog](https://github.com/M1saka10010/misaka-blog) 的发布方式。已有实例直接配置 Deploy，不要运行 Bootstrap。

### 首次上线（GitHub Actions，无需本地 Wrangler）

1. 在仓库 **Settings → Environments** 创建 `production`，将部署分支限制为 `main`。在 Cloudflare 激活账户的 `workers.dev` 子域，并选定尚未使用的 Worker 和 D1 名称。
2. 配置这个 Environment：

   | 位置 | 名称 | 内容 |
   | --- | --- | --- |
   | Secrets | `CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_API_TOKEN` | 目标账户和部署令牌，权限同下方本地部署 |
   | Secrets | `BOOTSTRAP_ADMIN_PASSWORD` | 首个主人账号的独立随机密码，8–256 个字符，须同时包含 A–Z、a–z、0–9 和符号；不要作为工作流输入 |
   | Variables | `BOOTSTRAP_ADMIN_EMAIL` | 主人登录邮箱（沿用原变量名） |
   | Variables | `WORKER_NAME`、`D1_DATABASE_NAME`、`ISSUER` | 新资源的名称、公开 HTTPS 源；最简单是 `https://<Worker 名>.<账户子域>.workers.dev`，无末尾 `/` |
   | Variables | `KEY_ID` | 可选，默认 `key-1` |

   **此时不要设置 `D1_DATABASE_ID`**。如需自定义域名，须自行把它绑定到 Worker；Bootstrap 不修改 DNS 或域名，健康检查要能通过 `ISSUER` 访问新实例。
3. 工作流进入默认分支后，打开 **Actions → Bootstrap → Run workflow**，选择 `main`，输入与 `WORKER_NAME` 完全一致的名称。流程创建 D1、迁移、写入首个主人账号，同时生成并随 Worker 首次部署 `SIGNING_JWK` 和 `CONFIG_ENCRYPTION_KEY`，最后检查 OIDC Discovery 和 JWKS。不会把私钥上传为构件或保存回 GitHub；如需保留独立的密钥备份，请改用下方本地初始化方式。
4. 从 Cloudflare 控制台复制新数据库的 UUID，存入 `production` 的 **Secret `D1_DATABASE_ID`**，供下次 Deploy 使用。使用主人邮箱和密码登录 `/admin`，登记业务应用和 HTTPS 回调。确认登录后移除 GitHub 中的 `BOOTSTRAP_ADMIN_PASSWORD`；这不会更改主人账号的登录密码。

Bootstrap 与 Deploy 不会同时运行。若目标 Worker 或同名数据库已存在，或无法确认它们不存在，流程拒绝初始化。首次没有旧版可回滚：若创建资源后失败，不自动删除资源，也不允许重跑覆盖；请根据失败步骤，在 Cloudflare 检查已创建的数据库、迁移、主人账号及 Worker 状态，仅补上缺失步骤。若只是自定义域名未绑定，完成绑定并手动验证即可，不要重置管理员或密钥。初始化期间不要在控制台或其他仓库并行创建同名资源。

### 首次上线（本地备选）

1. 在独立、受保护的生产工作目录安装依赖，复制模板。`wrangler.jsonc` 是本机配置；`.wrangler.env` 仅存 CLI 凭据（`CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_API_TOKEN`），与 `.dev.vars`、Worker Secrets 分开。令牌只授权目标账户，需 Workers Scripts Edit、D1 Edit 及 Wrangler 查询账户所需的读取权限。

   ```sh
   npm ci
   cp -n wrangler.example.jsonc wrangler.jsonc
   cp -n .wrangler.env.example .wrangler.env
   # 填好 .wrangler.env 后，先核对账户，再创建数据库
   npm run cf:whoami
   npx wrangler d1 create sso --env-file .wrangler.env
   ```

2. 在 `wrangler.jsonc` 中设置 Worker `name`、D1 的 `database_name` 和 `database_id`，保留绑定名 `DB`、四个限流绑定及 cron。把 `vars.ISSUER` 改为对外服务的 HTTPS 源（如 `https://sso.example.com`，不含路径或末尾 `/`）；`vars.KEY_ID` 必须与期望的生产签名密钥标识一致。使用自定义域名时在 Cloudflare 配置该域名指向此 Worker。

3. `npm run setup` 在当前目录生成独立的生产密钥、`.dev.vars` 和 `bootstrap.sql`。首个管理账号请选择 `owner`（主人），应用回调填生产 HTTPS URL。核对 SQL 中的用户和回调后，执行以下命令。**导入 SQL 仅限首次，不是日常迁移步骤。**

   ```sh
   npm run db:remote
   npx wrangler d1 execute DB --remote --file=bootstrap.sql --env-file .wrangler.env
   npx wrangler secret put SIGNING_JWK --env-file .wrangler.env < signing.private.jwk
   npm run deploy
   ```

   若 Wrangler 提示 Worker 不存在，核对名称后允许创建。需要在管理后台配置 GitHub 登录时，再设置 Worker Secret `CONFIG_ENCRYPTION_KEY`（见下文）。签名私钥和加密根密钥须安全备份，不写入配置模板、GitHub 或日志。

4. 从公开域名打开 `/.well-known/openid-configuration` 核对 `issuer`，检查 `/jwks.json` 中的公钥 `kid`，再用已登记的应用完成一次登录。自动发布依赖已有单版本、100% 流量的 Worker 和可用的 D1 Time Travel，不能替代首次上线。

### GitHub Actions 日常发布

在仓库 **Settings → Environments** 创建 `production`，限制部署分支为 `main`，按下表配置。若希望合并后无人值守发布，不设置人工审批。

| 位置 | 名称 | 用途 |
| --- | --- | --- |
| Environment Secrets | `CLOUDFLARE_API_TOKEN`、`CLOUDFLARE_ACCOUNT_ID`、`D1_DATABASE_ID` | 与首次上线相同的目标账户和 D1 |
| Environment Variables | `WORKER_NAME`、`D1_DATABASE_NAME`、`ISSUER` | 与首次上线保持一致；`ISSUER` 是完整 HTTPS 源 |
| Environment Variables | `KEY_ID` | 生产 JWKS 的 `kid`，未设置使用模板的 `key-1` |

PR 使用占位配置做类型检查、测试及 Wrangler 打包，不接触生产凭据。建议为 `main` 启用分支保护并要求 PR 检查通过。合并后工作流生成临时生产配置，记录当前 Worker 版本与 D1 bookmark，然后迁移 `DB`、发布 Worker、验证公开 Discovery 和 JWKS。工作流不会执行 `bootstrap.sql`，也不需要读取 `SIGNING_JWK`。在 Actions 的 **Deploy** 运行摘要中查看恢复点及结果。

日常发布失败时，若已尝试部署，工作流会尝试回滚 Worker，但**不会自动回溯 D1**。维护者操作见[发布验收与故障恢复指南](docs/release.md)。

## 应用接入

配置支持 OIDC/PKCE 的客户端库：

| 配置 | 值 |
| --- | --- |
| issuer | `https://sso.example.com` |
| discovery | `https://sso.example.com/.well-known/openid-configuration` |
| client_id | 数据库登记的应用 ID |
| client authentication | `none`，不发送 client_secret |
| response_type | `code` |
| scope | `openid profile email` |
| PKCE | `S256`，每次生成随机 verifier |

1. 应用生成并在自己的会话中保存随机 `state`、`nonce`、`code_verifier`。计算 `code_challenge=BASE64URL(SHA256(code_verifier))`。
2. 浏览器跳转到 `/authorize?response_type=code&client_id=...&redirect_uri=...&scope=openid%20profile%20email&state=...&nonce=...&code_challenge=...&code_challenge_method=S256`。所有参数必须 URL 编码。
3. 回调先验证 `state` 与 `iss`，再由应用后端 POST `/token`，Content-Type 为 `application/x-www-form-urlencoded`，传入 `grant_type=authorization_code`、`client_id`、`redirect_uri`、`code`、`code_verifier`。
4. 使用 JWKS 验证 ID Token 签名、RS256、issuer、audience、有效期和 nonce，建立应用自己的会话。不要把 ID Token 当作 API Access Token。
5. 用 `Authorization: Bearer <access_token>` GET `/userinfo`。Access Token 的 audience 仅为 UserInfo，不可直接当业务 API 授权凭据。

默认不提供浏览器跨域 CORS：建议应用后端换取 token（BFF 架构），纯 SPA 需另行设计精确 Origin 白名单。`state` 是必需参数；支持 `prompt=none`、本地密码重新认证的 `prompt=login`，以及非负整数秒的 `max_age`。其他 prompt、自定义 response_mode、request/request_uri 等不支持。授权查询、表单及 OAuth 回调中的重复字段一律拒绝，重复回调参数在消费 state 前拒绝。

### 下游强制重新认证

`max_age` 限制距认证时刻的最大秒数；`max_age=0` 要求本次重新输入本地密码。超过期限或认证时间未知时，`prompt=none` 返回 `login_required`，其他请求进入本地密码登录。GitHub OAuth 无法证明上游真实认证时间，因此带 `max_age` 或 `prompt=login` 的流程不提供 GitHub 登录，并在服务端拒绝直接发起和旧回调。符合下文绑定和本地密码要求的账号仍可使用 GitHub 普通登录，但其 ID token 不包含 `auth_time`。历史会话同样不伪造认证时间，需要本地密码重新登录才能满足新鲜度要求。

本地密码登录记录真实认证时刻，授权码保存该时刻的快照，ID token 的 `auth_time`（Unix 秒）从该快照生成，不使用换令牌时的 `iat` 代替。已知认证时间即使请求没有 `max_age` 也会返回，以便下游发现浏览器删除了新鲜度参数。

**下游必须自行验证认证时间，单独发送 `prompt=login` 或 `max_age` 不够。** 在下游服务端保存本次登录的 state、nonce、发起时间及预期 max_age，不能从回调或浏览器重新读取安全要求。先验证 ID token 签名、issuer、audience、有效期和 nonce，再验证：

- `auth_time` 必须存在且是非负整数；缺失（包括 GitHub/历史会话）时拒绝敏感操作。
- 拒绝超出允许时钟偏差的未来认证时间。
- 对正数 max_age，在授权发起时核对 `auth_time >= 发起时间 - max_age - 允许时钟偏差`；如敏感操作本身要求操作时仍足够新，则还要在操作时检查年龄。
- 对 `max_age=0` 或必须本次重新认证的要求，核对 `auth_time >= 本次授权发起时间 - 允许时钟偏差`，并限制整个授权事务有效期。时间戳只有秒级精度，时钟偏差会扩大可接受窗口；不要把它解释为密码输入事件与请求之间的毫秒级严格绑定。

验证失败应拒绝敏感操作并重新发起授权，不得退回到仅检查签名或 `iat`。本项目不控制接入应用；只有下游落实这些检查后，参数被删改才不会被误当成满足新鲜度要求的登录。

所有登记的应用都视为可信第一方，不显示授权同意页。不要注册不受信任的第三方应用。新增用户应使用与初始化脚本相同的随机 salt + PBKDF2 格式；新增应用向 clients 写入精确 redirect_uris JSON 数组，禁止通配符、fragment、非 HTTPS（localhost 除外）和开放重定向地址。当前无在线管理 API，使用受控 D1 管理流程。

## 退出与安全边界

访问 SSO 首页点击退出，POST 带 CSRF 删除中央会话。不实现 OIDC RP-Initiated/Back-Channel Logout，不会同步销毁应用侧会话；已签发 token 最长仍可存活 5 分钟。接入应用需提供自己的退出并按业务需要控制会话时长。

登录限流按 IP（50 次/15 分钟）及 IP+邮箱组合（10 次/15 分钟），不会因其他 IP 的失败尝试锁定整个邮箱。GitHub 授权发起按 IP 限制为 30 次/15 分钟。成功尝试也计数。公网前仍应配置 Cloudflare WAF/Rate Limiting、必要时增加 Turnstile；同一 NAT 下用户仍共享 IP 配额，D1 限流不是抗大规模 DDoS 方案。

### Workers 原生流量保护

`wrangler.jsonc` 的 `ratelimits` 绑定为敏感 POST 请求提供额外的原生限流。先执行 IP 检查，再读取数据库和请求体；身份相关检查在会话、Origin 和 CSRF 验证后执行。已有 D1 密码尝试限制仍保留，不用原生近似计数替代。

| 入口 | IP 阈值（每条路由独立） | 已认证操作者阈值 |
| --- | --- | --- |
| `/login` | 120 次/60 秒 | 保留 D1 的 IP＋邮箱尝试限制 |
| `/register` | 120 次/60 秒 | 另有 D1 每 IP 10 次/15 分钟的注册尝试限制 |
| `/token` | 300 次/60 秒 | 不设置公开 client_id 的全局共享桶 |
| `/account/avatar` | 120 次/60 秒 | 每用户 10 次/60 秒，保存和删除共享，JPEG 解码前检查 |
| `/account/reauth` | 120 次/60 秒 | 每用户 20 次/60 秒，另保留 D1 会话尝试限制 |
| `/account/password` | 120 次/60 秒 | 每用户 20 次/60 秒，另保留 D1 用户尝试限制 |
| `/providers/github/start` | 120 次/60 秒 | 另保留 D1 的 IP 授权发起限制 |

原生限流返回 `429` 和 `Retry-After: 60`；D1 尝试限流返回 `429` 和 `Retry-After: 900`。这些重试时间是保守等待建议，不是计数器精确剩余秒数。原生绑定调用异常时返回 `503`，不绕过保护。HTTPS 环境缺少所需绑定也返回 `503`；仅 HTTP localhost/127.0.0.1 的无绑定测试环境允许跳过原生层，正常 `wrangler dev` 使用配置中的本地绑定。

IP 只取 Cloudflare 提供的 `CF-Connecting-IP`，不信任 `X-Forwarded-For`；缺失时使用共享 unknown 桶。仅适合通过 Cloudflare 或可信本机开发入口访问，不要在接受任意客户端伪造该头的代理后直接暴露服务。用户限流使用认证后的操作者 ID，不使用请求中的目标用户 ID。计数键包括 issuer、路由和身份摘要，不记录密码、令牌、图片或明文身份。

原生绑定在 Worker 启动后执行，**不是 WAF 的入站拦截，也不是严格全球计数**；不同 Cloudflare 地点分别近似计数，短时可能超出阈值。生产应另配置账户侧 WAF，按实际 NAT/BFF 流量调整阈值，严格全球额度需 Durable Objects 等协调机制。四个 `namespace_id`（12001–12004）在同一账户内应避免与其他项目意外复用；切换 Wrangler 环境时也需显式配置这些绑定。

密码使用 Web Crypto PBKDF2-SHA256 100,000 次（考虑 Workers Web Crypto 迭代上限），不等同于当前通用高强度密码存储推荐。必须使用长随机密码，并在生产上线前评估平台 CPU 成本、MFA/Passkey 或外部身份源方案。ID Token 与 UserInfo 仅在请求了 `email` scope 时返回 `email_verified`，其值取自本地邮箱验证记录，不取决于账号是否可以登录。旧账号未被自动标记为已验证。若从曾固定返回 `true` 的版本升级，请核查下游依据旧声明建立的会话、账号关联及权限；升级不会自动收回这些授权。

尚不包含 MFA、SAML、Refresh Token、业务权限执行、审计日志和密钥平滑轮换。更换签名密钥会使旧 token 无法验证；生产轮换应扩展为新旧公钥重叠发布。上线前需完成安全评审、备份恢复演练、负载测试与监控。

## 密码找回与账户恢复

密码找回使用 Resend 发送邮件。推荐在后台 `/admin/mail` 配置发件地址和 Resend API Key：发件地址必须使用 Resend 已验证域名，API Key 仅以 AES-GCM 密文存入 D1，页面不回显；首次从环境变量迁移到后台时需要重新填写 Key，之后留空保留、填写新值轮换。未保存后台配置时仍兼容 Worker Secret `RESEND_API_KEY` 和变量 `RESEND_FROM`，保存后后台配置优先，密文无法解密时不会回退到环境密钥。邮件链接使用 `ISSUER` 生成，不从请求 Host 或转发头生成。公开注册创建的账号必须先完成邮箱验证才能登录，验证邮件 1 小时有效；旧账号和管理员手动创建的账号不会被自动标记为已验证，但保留原有登录资格，验证状态仍按实际记录返回。

登录页提供“忘记密码”，重置邮件只发送给已验证邮箱。一次性令牌只保存 SHA-256 哈希，重置成功后会撤销该用户的中央会话、授权码、OAuth 状态和其他恢复令牌。管理员可在用户编辑页经过近期密码验证后直接设置新密码，不会显示或发送原密码，并会撤销目标用户的会话。历史纯 GitHub 账号可从“GitHub 账户恢复”使用本地账户 ID 或用户名验证已绑定的 GitHub 身份后设置本站密码；此流程不会创建会话、自动绑定或按邮箱合并账号。

新增公开注册账号后，若 Resend 未配置或发送失败，账号仍会保留但不能登录。使用注册邮箱和正确密码登录时会自动重新发送验证邮件，不再提供独立申请入口；错误密码不会触发邮件，重发仍受每邮箱限流且不会创建会话。GitHub 恢复不提供解绑或换绑。

已有部署需依次应用 `0013_account_recovery.sql`、`0014_email_verification_required.sql` 和 `0017_mail_settings.sql`，再部署 Worker。不要把明文 `RESEND_API_KEY` 写入 `wrangler.jsonc`、GitHub Variables 或日志；使用后台加密配置时仍需妥善保护 `CONFIG_ENCRYPTION_KEY`。

## 自助注册

邮箱和密码注册默认关闭。管理员在后台 `/admin/registration` 完成近期密码验证后可开启或关闭，无需重新部署。开启后，访客可从登录页进入 `/register`，填写邮箱、用户名、昵称和密码。公开注册只创建访客账号，不自动登录；验证邮箱后才能登录，角色仍为访客；关闭开关后，已打开的表单也不能新建账号，但不影响已有账号登录或管理员手动建号。GitHub 仍然只能用于登录已绑定的账号，不提供注册。

升级已有实例时，先应用 `0012_registration.sql`，再发布新版 Worker。仅供内部成员使用的实例应保持注册关闭；开放注册时，下游不能仅凭邮箱地址或域名授予权限。

## 管理后台

普通用户可直接访问首页 `/`，通过邮箱和密码登录账户中心，无需应用授权参数。启用 GitHub 后，首页也显示 GitHub 登录入口，供已设置本地密码且已绑定 GitHub 的启用账号使用。首页登录对所有启用角色开放，但不会授予后台权限；`/admin` 仅对主人和管理员开放。账户中心可修改自己的头像、昵称和密码。

`/account/profile` 修改昵称（去除首尾空格后 1–100 字符）；`/account/password` 修改密码，要求当前密码、新密码及确认密码，新密码须为 8–256 个字符，同时包含大写字母（A–Z）、小写字母（a–z）、数字（0–9）和符号，且不能与原密码相同。密码验证每账号最多 10 次/15 分钟。成功后事务性清除该用户中央会话、未消费授权码和绑定事务，要求重新登录；已签发 Token 和接入应用自己的会话不会立即撤销。仅第三方登录、没有本地密码的账号不能使用此入口直接设置密码。所有修改校验 Origin、CSRF 和当前登录身份，不能修改其他人的资料、邮箱、用户名或角色。

注册、账户修改密码、邮箱或 GitHub 恢复重置密码、后台新增用户和直接设置新密码均复用实时密码强度与五项组成规则反馈；前端提示不替代服务端校验，所有密码保持不回显。

主人和管理员可用已有中央会话访问 `/admin`，不需要先配置业务应用。用户、访客和被禁用账号不能操作后台。首次初始化 `npm run setup` 时请选择 `owner`。

**从三角色升级：** 先运行 `npm run db:remote` 应用 `0015_owner_role.sql`，再部署新版 Worker。迁移保留所有账号的原角色，不自动指定主人。由数据库维护者核实一个启用管理员的身份和 ID 后，在受控的 D1 控制台执行以下 SQL（替换占位 ID）。确认返回的正是预期账号后，再用该账号登录后台分配其他管理角色。不要重新导入 `bootstrap.sql`。

```sql
UPDATE users SET role='owner' WHERE id='<已核实的用户 ID>' AND role='admin' AND disabled=0 RETURNING id, role;
```

- `/admin` 或 `/admin/users`：用户表格列表，支持邮箱/用户名/昵称搜索、角色与状态筛选、每页 25 条和总数显示。列表不嵌入编辑表单。
- `/admin/users/new`、`/admin/users/edit?id=...`：独立新增/编辑页面；编辑资料、角色、启用状态，查看第三方绑定和修改头像。初始密码须为 8–256 个字符，同时包含大写字母（A–Z）、小写字母（a–z）、数字（0–9）和符号，不回显或保存明文。
- `/admin/clients`：应用表格列表，支持 ID/名称搜索和状态筛选；通过 `/admin/clients/new`、`/admin/clients/edit?id=...` 新增和编辑，回调每行一个（最多 10 个）。
- `/admin/providers`：配置 GitHub Client ID、Client Secret 和启用状态，显示回调 URL。Secret 以 AES-GCM 密文存入 D1，页面不回显；留空保留现有值，更换 Client ID 必须填写新 Secret。
- `/admin/mail`：配置 Resend 发件地址和 API Key。Key 使用与 GitHub 配置相同根密钥的独立 AES-GCM 上下文加密，不回显；留空保留当前密文，更新发件地址不会覆盖并发轮换的 Key。

所有修改使用 POST、Origin 检查、CSRF 和事务内权限校验。最后一名启用的主人不能被降级或禁用，该保护在单条 SQL 更新内执行。禁用用户会清理中央会话、未消费授权码和绑定事务；编辑应用会清理其未消费授权码。已签发 Token 和业务侧会话仍遵循原有有效期，不能依靠后台禁用立即撤销所有业务侧访问。

后台敏感表单会在打开前要求近期密码验证，验证仅对当前会话有效，成功后返回原编辑页面，避免填写完成提交时才跳转；最终写入仍在事务中重新检查 5 分钟验证状态。纯第三方账号没有本地密码时无法执行这些敏感操作，需先通过 GitHub 账户恢复设置本站密码，不能只凭现有第三方会话放行。`security_events` 表记录后台操作尝试的操作者、路由和时间，不记录表单或密钥；尚无审计查询界面。当前不提供删除用户、解绑或 MFA，生产建议额外部署 Cloudflare Access。管理员可在用户编辑页直接设置新密码。

主人和管理员可在“界面设置”中自定义**全站主标题**，默认是“Misaka SSO”。该标题用于登录、注册、恢复、账户和后台等页面的品牌链接及浏览器标签页；后台顶栏“管理后台”只是固定区域名称，不随主标题变化。主标题为 1–40 个字符并统一转义，不影响 OIDC issuer、客户端配置或协议参数。已有部署需先依次应用 `0016_appearance_settings.sql`、`0018_site_title.sql`，再发布支持该设置的 Worker；0018 会将此前错误的后台专属标题重置为默认全站主标题。

### 安全更新与升级

应用 `0005_security.sql` 后，密码/禁用状态变化通过数据库触发器递增认证版本，撤销会话和待处理凭据。登录及绑定、授权码签发采用条件写入，避免撤销后在途请求产生新凭据；授权码绑定来源会话，注销会级联撤销授权码。UserInfo 验证认证版本及会话，拒绝已撤销的 Access Token。业务应用已有会话和离线验签的 ID Token 无法被此机制强制删除。升级会清空已有授权码和 OAuth state，用户需重新发起相关流程。

HTTP 仅允许 `localhost` 或 `127.0.0.1`，已取消局域网 HTTP 豁免。开发服务器必须绑定 `127.0.0.1`，远程开发用 SSH 转发，例如 `ssh -L 8787:127.0.0.1:8787 user@server`。局域网或公网直连必须使用 HTTPS；生产不运行 Wrangler dev。

`0006_avatar_sanitized.sql` 为头像增加服务端清理标记，历史记录保留但不直接展示，用户重新上传即可恢复。读取已清理头像仅做 Base64 解码，不重复执行高成本 JPEG 编码。部署前先应用全部迁移，再更新 Worker。

## 用户资料与角色

### 头像

登录后访问 `/account/avatar` 上传或移除头像；主人可修改任意账号的头像，管理员可修改用户和访客的头像。支持选择最大 5 MiB 的 JPEG、PNG、WebP，浏览器 Canvas 居中裁剪为 256×256，填白透明背景，并压缩为最大 64 KiB 的 JPEG。Base64 是编码而非压缩：实际压缩在 JPEG 编码阶段完成，随后 Base64（最多约 85.4 KiB 文本）保存在 D1 `avatars` 表，不使用 R2。

服务端检查登录权限、Origin、CSRF、请求体大小、Base64 和尺寸，并完整解码后重新编码 JPEG，清除上传元数据；不接受 SVG 或畸形 JPEG。解码受像素和内存限制。头像通过 `/avatars/<用户ID>` 提供，属于公开资料，不应上传敏感图片。未设置或账号禁用时返回默认头像。`profile` 的 `picture` 返回 URL，不把 Base64 塞入 Token。

已有部署需执行 `npm run db:remote` 应用 `0003_avatars.sql` 后再部署。当前支持手动上传，尚未自动导入 GitHub 头像。

用户存储邮箱、密码哈希、唯一用户名 `username`、昵称 `nickname` 和角色 `role`。支持以下四个角色：

| 角色 | SSO 权限 |
| --- | --- |
| 主人 `owner` | 可管理所有角色的账号，授予或收回管理权限，并操作全部后台设置。 |
| 管理员 `admin` | 可管理用户和访客、应用、身份渠道、邮件及注册设置；不能通过后台修改主人或管理员账号，也不能授予管理角色。 |
| 用户 `user` | 可登录、管理自己的资料、授权接入应用；不能进入后台。 |
| 访客 `guest` | 公开注册固定为此角色。有账号，可登录和管理自己的资料；不能进入后台。接入应用可按 `guest` 角色限制业务功能。 |

通过 GitHub 登录时，角色取自已绑定的本地账号，不能通过请求提权。`name` 为兼容旧数据保留，显示与 OIDC 输出使用 nickname。旧用户迁移后用户名为 `user_` 加 ID，昵称继承 name。

请求 `profile` scope 时，ID Token 和 UserInfo 返回 `preferred_username`、`nickname`、`name`（昵称）和自定义 `role`。角色是身份属性，不会自动替接入应用执行访问控制；业务后端必须验证 Token 后自行检查角色。角色变更不会修改已经签发的 ID Token。访客也是有账号的用户，不代表匿名访问。

## GitHub 插件与账号绑定

1. 在 GitHub Settings → Developer settings → OAuth Apps 创建 OAuth App。生产回调填 `https://sso.example.com/providers/github/callback`，本地开发使用独立 OAuth App，回调填 `http://localhost:8787/providers/github/callback`。
2. 推荐从后台“身份渠道”配置 GitHub。先应用 `0004_provider_config.sql` 迁移，配置 `CONFIG_ENCRYPTION_KEY`：32 个随机字节的 64 位十六进制字符串。生产通过 `npx wrangler secret put CONFIG_ENCRYPTION_KEY` 保存，不要放 vars。本地可运行 `node scripts/config-key.mjs` 将专用随机密钥加入已有 `.dev.vars`，脚本不会打印或覆盖密钥。然后在后台填写 Client ID、Client Secret 并启用。只能通过 HTTPS 提交生产密钥；HTTP 测试实例仅使用测试凭据。

   未保存后台配置时，仍兼容环境变量 `GITHUB_CLIENT_ID` 和 `GITHUB_CLIENT_SECRET`；保存后后台配置优先，包括停用状态。密钥加密根密钥必须妥善备份，不能直接更换，否则现存 Secret 无法解密，需重新填写。配置变更会清除进行中的 GitHub 授权事务，用户需要重新发起授权。
3. 执行数据库迁移（已有部署也必须执行 `npm run db:remote`），部署后应用发起的登录页面会出现 GitHub 登录按钮。
4. 先用本地账号登录 SSO，在 `/account/reauth` 验证当前密码，再从首页点击“绑定 GitHub 账号”并完成授权。绑定是带 CSRF 的 POST，回调校验 OAuth state、浏览器 Cookie 和原始登录会话。

账户中心的“关联身份”始终显示 GitHub 状态：未启用时提示联系管理员，启用且未绑定时显示“绑定 GitHub 账号”，已绑定时显示 GitHub 不可变账号 ID，不再显示重复绑定按钮。绑定失败不会更改原账号归属。当前不提供解绑。

**只有已绑定 GitHub、已设置本地密码且已启用的账号才能通过 GitHub 登录。** 插件使用不可变的 GitHub 数字 ID 查找绑定，要求 GitHub 提供已验证的主邮箱，但不按邮箱匹配本地账号，也不存储 GitHub access token。未绑定的 GitHub 身份，即使邮箱与本地账号相同，也不会自动开户或绑定。登录回调对未绑定身份和虽有绑定但没有本地密码（`password_hash='!'`）的旧版纯 GitHub 账号均返回 HTTP 403 `identity_not_bound`，不创建登录会话。

每个用户每个渠道最多一个绑定，每个第三方身份只属于一个用户。目前没有解绑/换绑接口。本次策略变更不迁移或删除已有用户和绑定，也不撤销现有会话。已设置本地密码且已有绑定的启用账号无需重新绑定。不能根据旧记录可靠区分旧版自动创建的绑定与用户手动建立的绑定。

插件接口位于 `src/providers/index.ts`：实现 `IdentityProvider` 的 `enabled`、`authorize`、`exchange`，然后登记到 providers。`src/social.ts` 统一处理 state、绑定归属及 SSO 会话，渠道适配器只负责与上游交互。此处“插件”是编译时模块，不加载远程任意代码。不同渠道必须在适配器内验证上游身份真实性及邮箱来源，OAuth/OIDC 渠道按其要求补充上游 PKCE、nonce 和签名校验。

## 撤销边界与升级

部署本轮版本前先应用全部迁移（新增 0007–0009），再更新 Worker。迁移会清除尚未使用的授权码与 OAuth state，正在登录的用户需要重新发起授权；不会删除用户、绑定或已有会话。旧版本 access token 缺少客户端版本字段，会被新版 UserInfo 拒绝，需要重新授权。

后续认证时间与头像审计更新还需应用 `0010_auth_time.sql`、`0011_avatar_audit.sql`。这两份迁移仅新增字段，不清除用户、会话、授权码或审计记录。历史会话/授权码的认证时间为未知，不用迁移时刻填充；涉及强制重新认证的请求需重新输入本地密码。升级前已打开的渠道配置表单没有版本字段，提交将被拒绝，刷新页面后再操作。

- 后台写入在同一 D1 事务内校验操作者当前角色、启用状态、会话及近期密码验证；管理账号时还会校验其目标角色和拟授予的角色；校验失败会回滚该批写入。不能只依赖请求开始时的权限快照。
- 客户端禁用/启用或回调地址变化会递增授权版本并清除授权码。旧 access token 不会因客户端重新启用而恢复可用。
- GitHub 配置表单携带打开页面时的版本与配置是否存在的状态，提交时和最终事务都校验；旧页面返回 409，不会覆盖新配置。配置删除后的版本历史也会保留，旧的首次配置页面不能跨越删除/重建周期。
- 管理员修改他人头像的成功记录与实际头像保存/移除在同一受保护事务内提交，记录操作者、目标用户、操作和结果；失败或权限被撤销的操作不会留下成功记录，不存储图片或密钥。
- GitHub 数据库配置使用递增 generation，OAuth state 与最终的绑定、会话写入都检查该版本。停用或更换配置会阻止旧流程的后续提交；删除后重建配置也不会复用旧版本。环境变量凭据的部署变更不属于数据库版本事务，紧急停用应使用后台配置。已经提交的登录会话不会因停用渠道而被自动注销，必要时另行禁用对应用户。

Token 签发以授权码的原子消费作为授权提交点；并发撤销无法保证已经获准的在途响应不再返回。ID token 有效期为 5 分钟，离线验签不会获知账号、角色或客户端的即时撤销。需要严格撤销的接入应用必须使用在线状态校验并管理自身会话，不能仅依赖 ID token；SSO 注销也不等于下游应用会话注销。

## 验证

账户写入同样有撤销保护：昵称和自己的头像在最终数据库事务中检查会话仍有效、用户仍启用；修改他人头像还要求操作者有权管理目标账号，并已在当前会话中进行近期密码验证。密码登录创建会话时同时比较密码哈希和用户授权版本，防止在途请求跨越禁用/重新启用周期。

同一浏览器重新登录会轮换并撤销旧中央会话，因此其他标签页尚未兑换的旧授权码可能返回 `invalid_grant`，旧会话关联的 access token 也会失效。接入方应提示重新发起授权，不要重试消费同一个失效授权码；此行为保留会话撤销语义。

```sh
npm run check
npm test
npx wrangler deploy --dry-run
```

测试使用本地 Miniflare D1，不访问 Cloudflare 远程资源。
