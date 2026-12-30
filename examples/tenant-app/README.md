# Pero 可运行的业务端接入模板

面向服务端 Web（Confidential + BFF），演示 **OIDC 授权码 + PKCE → 登录身份校验 → 租户选择/切换 → 在线撤销判断 → RP 退出 → 账户和成员增量同步/全量对账**。所有 OAuth 凭据保存在 Redis 服务端；浏览器仅保存 HttpOnly 不透明会话 ID。模板按 OIDC issuer 和客户端 ID 隔离 Cookie 名称及 Redis 键，包括会话、登录流程和同步投影。

## 配置

1. 在 Pero 创建支持 `personal` / `organization` / `both` 的业务应用。
2. 创建 **confidential** OAuth Client，开启 `authorization_code,refresh_token`、S256 PKCE 和 `openid,profile,email` scopes；添加回调 `http://127.0.0.1:8092/callback`。生产环境请改为 HTTPS。
3. 全量对账需要超级管理员为客户端开启账户、租户和成员查询授权。如需接收 Pero 推送的事件，将同步地址配置为此模板经 **HTTPS** 公开的 `/account-sync`。公网接收端可参考仓库内 `examples/account-sync`。
4. 确保 Redis 可用，配置密钥并启动：

```bash
pip install -r examples/tenant-app/requirements.txt
export PERO_ISSUER=https://auth.example.com
export PERO_CLIENT_ID=your-client-id
export PERO_CLIENT_SECRET=your-secret
export PERO_REDIRECT_URI=http://127.0.0.1:8092/callback
export REDIS_URL=redis://127.0.0.1:6379/0
python examples/tenant-app/app.py
```

访问 `http://127.0.0.1:8092/login`。使用 HTTPS 回调地址时，会话和登录流程 Cookie 自动启用 `Secure` 和 `__Host-` 前缀。HTTP 回调仅限本机回环地址。

模板按线程复用发往 Pero 的 HTTP 连接，每次调用前清空上游 Cookie。Requests 不读取环境代理、`.netrc` 或环境中的 CA 路径。需要企业代理或私有 CA 时，在 `issuer_http()` 中显式配置。

## 集成契约

- **登录**：从中心取得 code、校验一次性 state、PKCE、OIDC ID Token 的签名/iss/aud/nonce，然后使用 introspection 在线验证 Access Token 和实际租户上下文。
- **注册**可从 `/register` 发起。为 OAuth Client 登记经 HTTPS 访问的 `/login` 作为 `login_uri`。该入口处理注册取消、授权过期及组织邀请的 `tenant_id`，续接时生成新的授权请求。
- **租户切换**：使用 Bearer Token 查询 `/api/tenants/choices`，通过携带 CSRF Token 的 POST 表单发起全新的授权码流程。每次登录生成新的随机业务会话 ID，成功切换后清理旧会话；不要修改现有 Token 的 `tenant_id`。
- **受保护请求**：调用 introspection 校验 `active`、`sub`、`tenant_id`；依赖返回 503 时不当作用户已注销。真实应用还需基于当前租户强制校验其业务资源的数据隔离。
- **续签**。每个本地会话独立加锁。最多提前 30 秒轮换，短令牌按剩余时长缩短提前量，Redis 更新使用 `XX KEEPTTL`。已撤销、切换或过期的本地会话不会被续签结果重新创建。明确的 `503 temporarily_unavailable` 保留刷新凭据，响应丢失时不重用可能已被消费的旧凭据。旧访问令牌失效后重新登录。
- **补验**。从 `POST /step-up` 发起 `prompt=mfa`，验证用户和空间。MFA 记录须在本轮发起后产生，回调时仍有效且距今不足五分钟。需要两端时钟同步。模板只演示验证完成，业务写入应在新会话中由用户再次确认。
- **退出**。`POST /local-logout` 清除当前应用会话。`POST /logout` 等待正在进行的令牌轮换，取出最新凭据并结束本地会话，然后撤销本客户端授权，由用户在中心确认退出 SSO。远端请求失败时仍清除本地 Cookie，返回 503 提示用户直接前往 Pero 退出。两者均需 CSRF。客户端可登记 HTTPS `/backchannel-logout` 接收后台注销。模板按已验证的 `sid` 登记单个当前本地会话，按 `jti` 去重，并保留两天撤销标记，防止迟到的回调重新登记。
- **查询与同步**。`python examples/tenant-app/app.py reconcile` 可用服务端客户端凭据遍历三个游标接口执行全量对账，无需配置事件回调。配置回调后，`/account-sync` 校验事件签名，核对快照中的账户和租户后写入 Redis，按事件 ID 去重 3 天。账户、组织和成员快照及对账版本标记从最后一次写入起保留 7 天。事件和全量对账都用完整快照替换旧值，清除失效账户的资料。`active` 必须是布尔值，否则拒绝写入。需要持续保留演示数据时，在到期前重新对账。上线时请按业务保留策略写入自己的数据库。

**前提**：本示例只有一台服务进程和一个 Redis；没有业务角色、订单、文件等业务层 ACL。生产应用应使用自己的数据库事务处理账户投影与事件 jti，并根据业务资源的租户归属实现严格隔离。短信/邮件注册、组织申请均由 Pero 用户中心页面处理，无须业务端复制认证逻辑。

## 验收

使用 Python 3.11+、独立回环 Redis、已迁移的 PostgreSQL 18 测试库。先按仓库说明设置 `PERO_TEST_DATABASE_URL` 和 `PERO_TEST_REDIS_URL`，并安装前端依赖及 Chromium。

```sh
python3 -m venv /tmp/pero-rp-test
/tmp/pero-rp-test/bin/pip install -r examples/tenant-app/requirements.txt
/tmp/pero-rp-test/bin/python examples/tenant-app/test_acceptance.py -v
pnpm --dir frontend build
PERO_BROWSER_TEST=1 PERO_RP_PYTHON=/tmp/pero-rp-test/bin/python \
  cargo test --locked -p user-center --test logout -- --ignored browser_oauth_roundtrip
```

第一组使用本地固定测试密钥、模拟协议响应和真实 Redis，覆盖一次性回调、并发续签、超时不重放、503、身份不匹配、后台注销和同步快照。第二组由 Rust 的隔离发布测试启动真实身份服务和浏览器，通过私有管道把授权请求及回调交给 Flask 测试客户端，验证令牌兑换、在线校验、刷新、TOTP 补验和撤销。补验后还会检查原会话失效及用户、空间保持一致。程序只输出固定阶段，不输出用户名、授权码和令牌。

部署到业务服务器前另行验证 HTTPS 域名、反向代理、Cookie 属性和实际回调路径。使用正式 WSGI 服务、隔离的 Redis、受控密钥注入和不含回调查询串的日志。示例中的本地 Flask 开发服务器仅供联调。
