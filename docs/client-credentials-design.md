# Client Credentials 与服务身份

**当前实现。** [TokenService](../services/user-center/src/service/token/mod.rs) 支持授权码、刷新令牌、设备授权和服务调用。已有的账户同步和对账接口直接认证客户端，继续沿用原有契约。服务客户端通过已有令牌端点获取机器访问令牌，遵循 [RFC 6749 第 4.4 节](https://www.rfc-editor.org/rfc/rfc6749#section-4.4)、[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) 和 [OAuth 安全最佳实践](https://www.rfc-editor.org/rfc/rfc9700)。

超级管理员从应用详情的“接入向导与诊断”选择服务调用模板，默认有效期 300 秒，必须显式填写最小 `svc.` 权限。选择已建客户端后，检查类型、授权、密钥状态、签名密钥与期限，复制不含密钥的配置。`IntegrationView.data.grant_checks` 缺失时升级服务端并刷新，不改变原客户端。检查不依赖新表、内部浏览器诊断票据或用户授权。

[独立 Python 服务端](../examples/oauth-clients/README.md) 从服务环境读取密钥，检查受信 Discovery 并完成最小授权、自查、单枚撤销和失效验证。核对 `service:<客户端 UUID>`、应用受众、实际 scope 和 TTL。网络或内省故障一律不按成功处理，先排查再手工发起。

## 接入边界

以游戏结算为例，赛季结算任务需要读取对局结果并写入奖励队列。超级管理员在游戏应用下为该任务单独创建服务客户端，只授予 `svc.matches.read` 和 `svc.rewards.enqueue`。任务用自己的密钥取令牌，奖励 API 只接受本应用、指定服务主体以及包含写队列权限的令牌。API 自行校验赛季、区服和可操作的数据范围。玩家登录继续走授权码或[设备授权](device-authorization-design.md)。

- 每个环境、工作负载各用一个 confidential 客户端。以不可变的客户端内部 UUID 识别服务，重建后重新授权。无需创建用户、密码、个人空间、组织成员、SSO 会话或虚拟管理员。
- 首版以一个普通应用作为一个 API 受众。多个 API 共享受众时须使用各自的 scope 和主体白名单。需要访问另一个应用时，由目标应用侧为该工作负载单独配置凭据。暂不接受调用者指定的其他受众、用户代理、跨租户委托或任意平台 API 权限。
- 只允许服务端保管密钥。游戏包、SPA、移动端和分发给用户的 CLI 均不得内置服务密钥。账号注册策略、公开应用开通、组织自动准入、用户 MFA 和设备配额不参与机器授权。

## 客户端配置与共用约束

沿用 [oauth_clients](../services/user-center/migrations/001_init.sql)、[ClientInput](../services/user-center/src/service/client.rs) 和现有客户端增改、启停、轮换入口。新增 `purpose text NOT NULL DEFAULT 'user'`，只允许 `user`、`service`，创建后不可修改。创建和修改外部标识时保留机器受众前缀 `urn:pero:app:`，迁移时检查存量冲突。用户与机器两条验证路径都须校验各自的主体格式，避免仅凭受众识别令牌。`type` 仍表示客户端能否保密。现有客户端全部保留 `user` 用途和原 grant 列表，任何升级都不自动扩权。

| 用途 | type | 允许的 grant | 回调和附加能力 |
| --- | --- | --- | --- |
| 浏览器授权 | user 用途的 public 或 confidential | `authorization_code`，可选 `refresh_token` | 至少一条有效回调，保留 PKCE、登录入口、注销和现有同步规则 |
| 设备授权 | user 用途的 public 或 confidential | `urn:ietf:params:oauth:grant-type:device_code`，可选 `refresh_token`，可与授权码共用 | 纯设备客户端可无回调，混用时仍须满足授权码全部约束 |
| 服务调用 | service 用途的 confidential | 仅 `client_credentials` | 空回调数组，无登录、注销、账户同步、设备授权、PKCE、授权响应或刷新 |

统一替换 `ck_oauth_clients_redirect_uris_not_empty`。`service` 必须满足上表，`user` 禁用机器 grant，只有明确登记的纯设备组合可省略回调。旧版有回调但已移除授权码的客户端保持原状，不能从刷新权限推导新的初始授权。数据库中 `grant_types` 为 `citext[]`，校验改以 `text[]` 作大小写精确对照，禁止空元素、重复、混合用途与 grant 别名。迁移前检查历史异常值，列出受影响 ID 供修正，不静默补授权。服务端和数据库均实施组合约束，必填但不使用的 ID / Refresh TTL 保留原正数默认值。

管理页在「新建客户端」选择“服务调用”后，填写服务名称、标识、机器权限和 Access Token 有效期，保存后在接入向导查看受众。后端校验目标应用有效且非系统应用。`access_token_ttl_seconds` 默认 300，范围 60–900。scope 使用 `svc.` 前缀和非空分段，例如 `svc.inventory.read`，每段仅允许小写 ASCII 字母、数字、下划线和连字符。禁止通配符、重复、空集合、用户 scope 和 `tenant.manage`。创建或修改服务客户端时忽略浏览器模板的默认值，要求明确选择机器权限。应用 API 文档定义每个 scope 的实际操作。该前缀与用户令牌靠主体类型和受众共同隔离，已有用户自定义同名 scope 不获得机器权限。

服务客户端和下文的内省授权涉及无人值守权限。首版由超级管理员在原有 `clients.manage`、`clients.secret.rotate` 权限校验路径上管理，含创建、编辑、启停、重置、轮换、提前停用旧密钥。沿用后台 MFA、近期再认证、CSRF、并发编辑检查和审计。所有修改入口按数据库中的用途检查，不能通过普通表单更改用途或给服务客户端单独开启账户同步。密钥由后端生成，仅成功响应展示一次。管理前端更新 `management-form.tsx`、`management-detail.tsx`、`contracts.ts` 和中英文文案。接入诊断显示可复制的受众、scope、期限和端点配置，跳过浏览器授权诊断。

## 申请与使用

Discovery 的 `grant_types_supported` 增加 `client_credentials`，沿用 `token_endpoint`。每个客户端允许的机器 scope 由管理页面提供。下面的请求只申请读取权限，线上要求 HTTPS。

```http
POST /api/oauth2/token HTTP/1.1
Host: auth.example.com
Authorization: Basic <编码后的客户端凭据>
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=svc.matches.read
```

优先 `client_secret_basic`，兼容 `client_secret_post`。复用 [api/client_auth.rs](../services/user-center/src/api/client_auth.rs) 的表单解码与认证冲突校验。Basic 中 ID 和密钥分别按表单规则编码后拼接并进行 Base64 编码。一个请求只能使用一种认证方法。按参数名拒绝重复字段，忽略未知扩展参数，空值按缺省处理。明确拒绝其他流程的非空 `code`、`device_code`、`refresh_token`、`redirect_uri`、`code_verifier`，以及 `resource`、`audience`、`tenant_id` 和指定用户的参数。

本配置不设默认机器权限。调用者须显式请求至少一个 scope。使用 [scope::parse / allowed](../services/user-center/src/service/scope.rs) 解析单空格分隔的集合，精确匹配客户端配置并去重，任一越界即拒绝整次请求。成功返回 HTTP 200，使用现有 `TokenSuccessBody`，省略 `refresh_token` 和 `id_token`。

```json
{
  "access_token": "<签名 JWT>",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "svc.matches.read"
}
```

所有响应含 `Cache-Control: no-store` 和 `Pragma: no-cache`。调用方按 issuer、客户端、受众、实际 scope 集合隔离缓存，在到期前约 10% 时间加随机抖动重新申请，合并同一进程的并发取令牌请求。401 时最多强制重取一次，只自动重试幂等业务请求。令牌仅通过 TLS 下的 Authorization Bearer 请求头发送。

| HTTP | OAuth 错误 | 情形与处理 |
| --- | --- | --- |
| 400 | `invalid_request` | 表单缺项、重复或混用流程参数，修正请求 |
| 401 | `invalid_client` | 客户端不存在、禁用、密钥错误或认证冲突，沿用 Basic challenge，外部不区分原因 |
| 400 | `unauthorized_client` | 已识别但用途、类型、grant 或应用状态不允许。public 提交密钥仍按认证失败处理 |
| 400 | `invalid_scope` | 未请求权限、格式错误或超出允许集合 |
| 400 | `unsupported_grant_type` | 服务不认识该 grant。已支持但客户端未获准时返回 `unauthorized_client` |
| 503 | `temporarily_unavailable` | 限流、Redis、数据库或签名依赖暂不可用。按 Retry-After 或带抖动退避，限制重试次数 |

## 签发和验证

在 `service/token/client_credentials.rs` 增加处理分支，沿用 `TokenService::authenticate_endpoint` 来源限制和 `authenticate_client` 的双密钥校验。认证后按客户端再限制签发频率，首版每分钟 60 次，使用单独 Redis 键。来源限制与授权码、设备轮询分桶，避免后台任务挤占登录配额。未经认证的输入无法耗尽目标客户端配额。`api/token.rs` 只负责表单和协议响应，`service/client.rs` 统一维护支持的 grant，Discovery 与客户端表单使用同一目录。

1. 在事务中按客户端、应用、签名密钥顺序加锁。复用 `revalidate_client`，额外复核认证时使用的旧密钥在当前时刻仍有效。核对应用、客户端状态、版本、授权组合、scope 和 TTL。任一并发策略变化要求重新认证。
2. 复用 `require_active_signing_key`、签名缓存和 `record_issuance`。在 [JWT 工具](../crates/utils/src/oauth/jwt.rs) 定义独立的 `ServiceAccessTokenClaims` 与签验方法。签名、记录最晚验签时间和必要审计成功后提交，提交成功才返回。失败回滚，不产生用户授权码、会话、同意、租户历史或刷新数据。
3. 资源服务验证令牌后对每个操作单独授权。未知主体、缺少 scope 或仅凭用户角色访问机器专用路由均拒绝。普通用户的 `sub` 仍为用户 UUID，`aud` 仍为 OAuth 客户端 identifier。

| 机器令牌字段 | 约定 |
| --- | --- |
| JOSE | `typ=at+jwt`、`alg=RS256`、活动 `kid`，使用原 JWKS |
| `iss`、`aud` | `oidc.issuer` 和唯一字符串 `urn:pero:app:<应用 UUID>`，由服务端计算 |
| `sub`、`client_id` | `service:<oauth_clients.id>` 和外部 `identifier`，API 按 `(iss, sub)` 绑定工作负载 |
| `principal_type`、`scope` | 固定 `service`，实际授权的空格分隔字符串 |
| `iat`、`exp`、`jti` | Unix 秒，`exp=iat+TTL`，每次签发独立随机 UUIDv4 |
| `client_version`、`app_version` | 分别取客户端 `token_version` 和新增 `apps.service_token_version bigint NOT NULL DEFAULT 0` |

服务客户端不能出现在授权码、设备授权、刷新、授权诊断或登录入口候选中。令牌不包含 `sid`、用户资料、角色、MFA、`tenant_id`、成员或用户应用授权版本。多租户 API 只能使用业务端预先绑定到该机器主体的资源范围。需要用户授权的操作必须走用户流程。

`service/token_status.rs` 保留 `ActiveAccess` 用户校验。内省和撤销在 `service/token/client_credentials.rs` 单独验证服务令牌。未验签字段只能用作本地查找提示，严格限制令牌长度、算法和 key 来源。根据受信配置重新计算受众，验签并检查所有必填字段、期限、主体与客户端对应关系、版本、当前授权与撤销状态。线上校验须在同一数据库快照或同一条查询中确认两端授权、应用和客户端状态、版本及撤销记录，避免分别读取不同时间的策略。格式冲突或验签失败直接拒绝，禁止回退到其他主体。UserInfo、租户管理、账户接口、登录和注销 hint 均只接受各自原有凭证。账户同步端点继续校验原客户端凭据及 `account_sync_enabled`。

## 在线校验、撤销和轮换

- `POST /api/oauth2/introspect` 复用客户端认证。签发给该服务客户端的令牌允许其自查。同应用的用户用途 confidential 后端经超级管理员显式开启 `oauth_clients.service_introspection_enabled boolean NOT NULL DEFAULT false` 才可查询本应用的机器令牌。仅普通应用可开，类型变 public 时清除，开启期间按现有账户同步的保护方式限制密钥与配置修改。机器客户端无权沿用同应用后端查询 public 用户令牌的例外。
- 校验成功返回 `active=true`、`token_type=Bearer` 和上表的主体、受众、客户端、权限、时间与 `jti`，不需要暴露内部版本。无权、过期、撤销、类型不符或未知令牌仅返回 `{"active":false}`。依赖异常返回 503，资源方暂停受保护操作。需要即时撤销的 API 每次在线校验，额外核对预期受众、主体、scope。离线校验需接受最长剩余 TTL 的撤销延迟并按 JWKS 轮换规则更新密钥。
- `POST /api/oauth2/revoke` 仅允许原服务客户端撤销自己的单枚令牌。验证归属和签名后在 PostgreSQL 写入 `revoked_service_tokens(jti uuid PRIMARY KEY, client_id uuid REFERENCES oauth_clients(id) ON DELETE CASCADE, expires_at timestamptz, revoked_at timestamptz)`，字段均非空。冲突忽略，未知、过期或越权的令牌同样返回空的 200。数据库不可用返回 503。按 `expires_at` 建索引，沿用清理任务在验签容差结束后分批删除。无须持久化全部已发令牌。
- 修改授权范围、TTL、紧急重置密钥、停用或重新启用时，同事务推进 `token_version`。服务用途的 `client::update` 已包含 TTL 比较。应用停用推进 `service_token_version`，恢复后旧令牌仍失效。用户退组、退出应用和普通 SSO 登出不影响机器令牌。平滑轮换沿用现有 1 小时、24 小时、7 天重叠窗口，提前停用旧密钥只停止旧凭据取新令牌。疑似泄露使用紧急重置并立即在线复核。
- 管理操作审计仅列允许的配置差异和操作人。机器签发、单枚撤销沿用 `audit_events` 中系统事件的零 UUID 与专用 `actor_username=system/client-credentials`，目标记录应用与客户端内部 ID、结果、请求 ID 和 scope。失败限流按聚合指标观察，避免按每个匿名请求入库。禁止记录认证头、表单、密钥、完整 JWT 或密钥摘要。监控签发量、延迟、认证失败、限流、签名异常及撤销清理积压。

## 交付和验收

服务与设备授权共用 [002 迁移](../services/user-center/migrations/002_account_portal_and_oauth_grants.sql) 的客户端约束和结构验收。先升级全部验证和管理节点，再开放创建及 Discovery。紧急下线先停用服务客户端、停止签发，保留验签与撤销直至最长 TTL 及容差过去；保留迁移记录和数据，使用兼容新结构的版本修复。

| 验收层次 | 必测结果 |
| --- | --- |
| 单元与契约 | 组合矩阵、大小写、空值、错误码、Basic 编码、scope 子集、签名字段和响应头。更新 [security_followup.rs](../services/user-center/tests/security_followup.rs) 的已知 grant 预期，保留真正未知 grant 的分支 |
| PostgreSQL 18 + Redis | 两应用各建服务和用户客户端。覆盖同应用授权内省、未获授权的同应用客户端、跨应用、用户和机器互换、UserInfo/租户/同步隔离、单枚撤销幂等、停用恢复、密钥交叠及到期 |
| 并发与故障 | 签发与缩权、停用、重置竞争。变更提交后的旧令牌在线校验失败。数据库提交失败、Redis 中断、签名失败都不能返回可用结果。校验零用户会话和授权副作用 |
| 管理与实接 | 浏览器覆盖普通管理员绕过表单被拒、一次性密钥和诊断展示。用独立任务进程访问示例 API，验证正确权限成功、错误主体或 scope 拒绝、撤销后立刻失效。按预计峰值测试取令牌和内省吞吐 |
