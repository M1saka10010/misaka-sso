# Misaka SSO

Misaka SSO 让你的多个应用共用一个登录入口。用户在 SSO 登录后，再打开另一个已接入的应用，通常不必重新输入密码。每个应用仍然负责自己的会话、权限和退出。

服务使用 TypeScript，运行在 Cloudflare Workers 上，账户、会话和应用配置保存在 D1。它面向**同一组织控制的第一方应用**：只实现 OIDC 授权码流程的一个子集，不提供第三方应用同意页，也未经过 OIDC 认证或完整安全审计。

[本地启动](#本地启动) · [接入应用](#接入应用) · [部署到-cloudflare](#部署到-cloudflare) · [配置账号与登录方式](#配置账号与登录方式)

## 本地启动

准备 **Node.js 24** 和 npm，在一份全新检出的仓库根目录运行：

```sh
npm ci
cp -n wrangler.example.jsonc wrangler.jsonc
npm run setup
npm run db:local
npx wrangler d1 execute DB --local --file=bootstrap.sql
npm run dev -- --ip 127.0.0.1
```

`setup` 会询问首个用户和应用的信息。初次使用可选角色 `owner`、应用 ID `demo-app`、回调 `http://localhost:3000/callback`。密码为 8–256 个字符，须包含大小写字母、数字和符号；输入时可见，请使用私密终端。生成的 `.dev.vars`、`signing.private.jwk` 和 `bootstrap.sql` 不要提交或分享。

打开 **`http://localhost:8787/`**，用刚创建的邮箱和密码登录账户中心；进入 **`/admin`** 可以管理应用。只体验账户中心时，不需要启动回调地址上的应用。下次启动只需运行最后一条命令，不要重复初始化或导入种子数据。

## 接入应用

在 `/admin/clients` 登记应用的 **Client ID** 和完整回调地址。本地初始化时填写的应用已登记，可直接使用。下面以有后端的 Web 应用为例，将这些值填入应用的 OIDC 客户端库：

| 配置项 | 本地示例或要求 |
| --- | --- |
| Issuer | `http://localhost:8787`；生产替换为自己的 HTTPS 源 |
| Discovery | `{ISSUER}/.well-known/openid-configuration` |
| Client ID / 回调 | `demo-app` / `http://localhost:3000/callback`，须与登记值完全一致 |
| 流程 | Authorization Code，`response_type=code`，PKCE `S256` |
| 客户端认证 | `none`（public client），不发送 Client Secret |
| Scope | `openid` 必填；需要昵称或角色时加 `profile`，需要邮箱时加 `email` |

1. **发起登录。** 应用为本次登录生成随机 `state`、`nonce` 和 `code_verifier`，保存在自己的服务端会话中，浏览器携带 `state`、`nonce` 和由 verifier 算出的 `code_challenge` 跳转到 `/authorize`。
2. **处理回调。** 核对返回的 `state` 和 `iss`，再由应用后端向 `/token` 提交授权码、原回调地址、Client ID 和 verifier。授权码仅可使用一次，60 秒后过期。默认没有供纯前端 SPA 跨域换码的 CORS 配置。
3. **建立应用会话。** 使用 `/jwks.json` 验证 ID Token 的 RS256 签名、issuer、audience、有效期和 nonce；用 `(iss, sub)` 标识用户。需要在线读取资料时，用 Access Token 调用 `/userinfo`。**Access Token 只用于 UserInfo，不是业务 API 的访问凭据。**

**接入方的安全边界：** `role` 是身份属性，不替应用做授权；`email_verified` 来自本站验证记录，不等于“能登录”。敏感操作如要求重新输入密码，应在发起请求时保存新鲜度要求，并在验签后按发起时间核对 `auth_time`，不能用 `iat` 代替。`max_age=0` 和 `prompt=login` 要求本地密码认证，GitHub 登录不能满足此要求。

中央会话有效期为 8 小时，ID Token 和 Access Token 的有效期均为 5 分钟。SSO 退出会撤销中央会话，UserInfo 会拒绝关联的旧 Access Token；已有的业务会话和离线验证的 ID Token 不会同步失效。当前不提供 Refresh Token、跨应用统一退出或内置 MFA。

## 部署到 Cloudflare

推荐用仓库自带的 GitHub Actions。**全新实例用 Bootstrap；已有实例用 Deploy。** 两者不要混用，`bootstrap.sql` 也不是升级脚本。

### 首次部署

在 GitHub 仓库的 **Settings → Environments** 创建 `production`，将部署分支限制为 `main`。以下配置都放在这个环境中：

| 位置 | 名称 | 如何填写 |
| --- | --- | --- |
| Variable | `WORKER_NAME` | 新 Worker 名，例如 `misaka-sso`。1–63 位，小写字母或数字开头，可含 `-`，不可含 `_` |
| Variable | `D1_DATABASE_NAME` | 尚未使用的 D1 名称，例如 `misaka_sso` |
| Variable | `ISSUER` | 浏览器和应用实际使用的 HTTPS 源，例如 `https://sso.example.com`，不含路径、查询参数或末尾 `/` |
| Variable | `BOOTSTRAP_ADMIN_EMAIL` | 首个 `owner` 的登录邮箱 |
| Variable（可选） | `KEY_ID` | 公开的签名密钥标识 `kid`，默认 `key-1`；不是私钥 |
| Secret | `CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_API_TOKEN` | 限定到目标账户；令牌需 Workers Scripts Edit、D1 Edit 及 Wrangler 查询账户所需的读取权限 |
| Secret | `BOOTSTRAP_ADMIN_PASSWORD` | 首个 `owner` 的独立随机密码，满足与本地初始化相同的密码规则 |

1. 选定长期使用的 `ISSUER`。用 `workers.dev` 时应先激活账户子域；用自定义域名时，须在 Cloudflare 将域名绑定到该 Worker。工作流不会替你配置 DNS。**此时不要设置 `D1_DATABASE_ID`。**
2. 在 **Actions → Bootstrap → Run workflow** 选 `main`，确认框中逐字填写 `WORKER_NAME`。工作流创建 D1、应用迁移、写入首个主人账号，并生成 `SIGNING_JWK` 和 `CONFIG_ENCRYPTION_KEY` 作为 Worker Secrets。此方式不会留下独立的私钥备份。
3. 在 Cloudflare 控制台复制新 D1 的 UUID，保存为 `production` 的 **Secret `D1_DATABASE_ID`**，供后续 Deploy 使用。通过正式域名登录 `/admin`。确认可以登录后，移除 GitHub 中的 `BOOTSTRAP_ADMIN_PASSWORD`；这不会修改账号密码。

如果日志已经显示 Worker 部署成功，最后才报自定义域名 `ENOTFOUND`，先完成域名绑定并检查 DNS，再访问 `{ISSUER}/.well-known/openid-configuration` 确认 `issuer`。**不要因为这一步失败而重跑 Bootstrap、重建 D1 或更换密钥。**

<details>
<summary>备选：用本地 Wrangler 初始化并自行保管密钥</summary>

在独立、受保护的生产工作目录安装依赖，从 `wrangler.example.jsonc` 和 `.wrangler.env.example` 分别复制出本地配置。`.wrangler.env` 仅放 Cloudflare CLI 凭据。用 `npm run cf:whoami` 确认账户后，执行 `npx wrangler d1 create sso --env-file .wrangler.env` 创建新库。在 `wrangler.jsonc` 中填写实际 Worker 名、D1 名称和 UUID、HTTPS `ISSUER` 与 `KEY_ID`，保留 `DB`、四个限流绑定和 cron。

运行 `npm run setup`，选择 `owner` 并填写生产应用的 HTTPS 回调。安全备份签名私钥，核对生成的种子数据。以下命令**仅用于首次初始化这套新实例**：

```sh
npm run db:remote
npx wrangler d1 execute DB --remote --file=bootstrap.sql --env-file .wrangler.env
npx wrangler secret put SIGNING_JWK --env-file .wrangler.env < signing.private.jwk
npm run deploy
```

使用后台 GitHub 或邮件配置前，另生成并安全备份一个 32 字节随机根密钥，将其 64 位十六进制表示设为 Worker Secret `CONFIG_ENCRYPTION_KEY`。不要把私钥、根密钥或初始化文件提交到 Git，也不要把真实值放进 GitHub Variables。

</details>

### 更新已有实例

保留原有的 Worker、D1、Issuer 和 Worker Secrets。在配置好 `production` 后，推送到 `main` 会触发 Deploy：先运行本地检查和测试，再应用 D1 迁移、发布 Worker、检查 Discovery 和 JWKS。发布失败时可能回滚 Worker，**不会自动回溯 D1**。维护者的预发布验收和故障处置见[发布指南](docs/release.md)。

从旧的三角色版本升级时，迁移不会自动产生 `owner`，需由数据库维护者核实身份后提升一名已启用的管理员。若旧版本曾固定返回 `email_verified=true`，还应核查下游根据旧声明建立的关联和授权；升级不会自动收回它们。

## 配置账号与登录方式

- **用户与权限**（`/admin/users`）：`owner` 可管理所有角色；`admin` 可管理 `user`、`guest` 和应用设置，但不能授予管理角色或修改其他管理账号。普通用户在账户中心修改昵称、头像和密码。后台敏感写入需要当前会话在 5 分钟内完成本地密码重认证。
- **修改邮箱**（账户中心 → 个人资料 → 修改邮箱）：需要已配置邮件服务和近期本地密码验证。在发起修改的会话中输入新邮箱收到的验证码（10 分钟有效）。确认前仍使用旧邮箱；成功后中央会话和旧恢复链接失效，请用新邮箱重新登录。
- **GitHub 登录**（`/admin/providers`）：所有账号均需设置本地密码，GitHub 仅作为绑定后的额外登录方式。创建 GitHub **OAuth App**，把后台显示的 `{ISSUER}/providers/github/callback` 原样填入 GitHub 的 *Authorization callback URL*。这不是业务应用的 OIDC 回调。将 GitHub Client ID 和 Client Secret 保存到后台并启用。用户先用本地密码登录，完成近期密码验证，再从账户中心点击「绑定 GitHub 账号」。不会按 GitHub 邮箱自动开户、合并账号或建立绑定。
- **验证邮件与找回密码**（`/admin/mail`）：填写 Resend API Key 和已验证域名下的发件地址。模板的 `no-reply@example.test` 不是生产发件地址。重置邮件只发给已验证邮箱。后台保存的 GitHub 和 Resend 密钥在 D1 中加密；不要直接更换 `CONFIG_ENCRYPTION_KEY`，否则已有密文无法解密。
- **公开注册**（`/admin/registration`）：默认关闭。需要开放时先配好邮件；注册只创建 `guest`，不自动登录。用户必须验证邮箱才能登录，未收到验证邮件可用注册邮箱和正确密码登录以触发重发。

本地测试 GitHub 或邮件后台配置时，可在 `npm run setup` 后运行 `node scripts/config-key.mjs` 为 `.dev.vars` 生成加密密钥。只使用测试凭据，本地与生产不要共用 OAuth App。

## 开发与许可

```sh
npm run check   # TypeScript 类型检查
npm test        # Vitest + 本地 Miniflare D1
npm run build   # Wrangler dry-run，不部署
```

项目采用 [MIT 许可证](LICENSE)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告，不要在公开 issue 中粘贴 Cookie、令牌或密钥。
