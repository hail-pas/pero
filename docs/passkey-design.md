# Passkey 无密码登录

**当前实现**　`/account/security` 提供通行密钥的添加、重命名、移除、最近使用时间。管理操作使用 `POST /account/passkeys` 和 `action=start|finish|rename|remove`。账户及 OAuth 登录共用 `POST /sso/passkey/start` 和 `/sso/passkey/finish`。采用 `webauthn-rs`、Redis 一次性挑战和原 SSO 会话流程。RP ID 从 `sso.base_url` 主机派生，支持 HTTPS 域名及本地 localhost，无独立配置。

### 敏感操作再认证（当前契约）

主身份过期且已有通行密钥时，`/account/reauth` 的 `SecurityView.passkey_reauth=true` 启用“使用通行密钥验证”。它只替代密码或绑定的 OIDC 身份，不替代验证器。两项均过期时，在通行密钥选项内填写动态码再进行设备验证；仅 MFA 过期时仍只补验 MFA。待完成登录 MFA、恢复中的会话不能走此路径。取消、浏览器不支持或设备丢失时可选原有方式；没有可用备用身份时按账户恢复流程处理。验证成功后只返回原页面，由本人重新确认，不重放原操作。

- 两个接口都用表单 POST 和 `csrf_token`。`/account/reauth/passkey/start` 提交 `redirect`，需要 MFA 时提交页面原有的 `mfa_challenge`。返回 `data.ceremony_id` 和 `data.publicKey`。`/account/reauth/passkey/finish` 提交 `ceremony_id`、`credential`（WebAuthn JSON 字符串）及必要的 `code`；站内返回目标只取开始时服务端校验的值。单段 `POST /account/reauth/{provider}` 不变。
- `passkey:reauth:v1` 与绑定、登录分开，Redis 原子取出并删除，最长 120 秒；验证器挑战按页面签发时的 `sso.mfa_challenge_ttl_seconds`（默认 300 秒）独立过期，不随重试延长。开始每用户每 5 分钟最多 10 次，完成沿用验证器操作限流。失败重试总是新开通行密钥挑战，动态码挑战超时应刷新验证页。
- 账户和会话锁内复核状态、凭据所有者及允许列表，使用最新公钥和计数器验证来源、签名和用户验证结果。凭据使用记录、必要的动态码防重用标记、`security:reauth` 审计、清除待用 OIDC 证明、会话轮换和旧授权撤销同事务提交。浏览器交互期间不持锁。认证监控分别记录主身份和 MFA 决策；主身份验证通过不表示整个操作已获授权。
- 无新增数据库迁移或配置。先发布服务再切换前端；旧页面继续使用原入口，新页面没有显式能力时不显示按钮。仅密钥查询故障时 `passkey_reauth=null` 提示暂不可用，保留其余方式。旧挑战不转换用途；切换服务导致挑战不可读时重新开始，Redis 故障恢复前不放宽验证。原登录与绑定流程的缓存格式不变。
- 独立 PostgreSQL、Redis 和已构建前端上按 README 的 `PERO_BROWSER_TEST=1` 运行 `account_features` 中的 `passkey_sensitive_actions`；Chromium 虚拟认证器不代表实际用户等待时间。测试分列服务端 `x-process-time-ms` 和浏览器 `navigator.credentials.get` 耗时，输出样本数和 P95，不输出凭据材料。

---

以下为完整设计提案。尚未落地的接口不作为当前接入契约。

已有 Pero 账户可以绑定多把通行密钥。登录时用户选择“使用通行密钥”，通过系统提供的指纹、面容、设备 PIN 或安全密钥完成主身份验证。生物特征和私钥留在认证器或用户选择的密钥管理服务中。业务应用继续使用原有 OAuth2 / OIDC 接入方式。

## 用户路径和安全边界

| 入口 | 用户操作 | 完成条件 |
| --- | --- | --- |
| 账户安全 → 通行密钥 | 添加、命名、查看最近使用时间、移除丢失的密钥 | 本人完整会话，写入需近期认证，保留独立的恢复方式 |
| `/account/login` | 无需输入用户名，系统选择凭据 | 校验签名和账户状态，回到安全的站内目标 |
| `/sso/login` | 从业务应用进入，选择凭据 | 校验当前授权请求及预期账户，恢复原授权 |
| `/sso/register/login` | 既有账户登录以继续办理 | 复核原办理流程和账户匹配条件，不凭签名接受邀请或创建用户 |
| `/account/reauth` | 用已绑定密钥重新验证主身份 | 必须是当前账户，缺少近期 MFA 时仍要提交验证器动态码 |

首版支持可发现凭据和显式按钮，保留密码及第三方登录。新用户先按[注册与邀请流程](registration-invitation-design.md)完成开户。Passkey 不参与邮箱匹配、第三方关联确认或首次开户审批。系统跨设备扫码由浏览器负责，Pero 不签发扫码登录链接。暂不做自动弹窗、平台专属设备白名单或将 Passkey 计作 TOTP。

**一次成功的 Passkey 验证只更新主身份凭据时间。** 即使认证器完成了用户验证（UV），也不能据此写入 `mfa_verified_at`。管理员、个人中心、应用各自沿用现有 [MFA 策略](../README.md#mfa再认证与管理员角色)。用户对普通应用开启的 MFA、应用设备上限、同意页和租户选择均继续生效。

例如，小林使用同一把密钥进入普通应用和管理后台。应用未要求 MFA 时，完成主身份验证后继续授权。进入后台时仍须完成验证器验证。丢失手机时，可用其他已绑定的密钥证明主身份，再按现有规则提交恢复码并重新绑定验证器。

## WebAuthn 与站点地址

`user-center` 作为依赖方（RP）执行 [WebAuthn 注册和断言验证](https://www.w3.org/TR/webauthn-3/#sctn-rp-operations)。服务启动时根据 `sso.base_url` [初始化 WebAuthn](../services/user-center/src/service/passkey.rs#L17)，使用其中的域名作为 RP ID，使用协议、主机和端口确定允许的 Origin。初始化成功后自动启用通行密钥。

- 生产环境使用 HTTPS 域名。浏览器访问地址的 Origin 必须与 `sso.base_url` 一致。
- 本地开发可使用 `http://localhost:8080`。使用其他端口时同步调整 `sso.base_url`。IP 地址（包括 `127.0.0.1`）无法用于初始化通行密钥。
- Origin 取自可信配置。Host、转发头、OIDC 客户端地址及 CORS 列表都不能扩充允许范围。创建和断言均要求同源顶层页面，拒绝 `crossOrigin=true` 和不匹配的上层来源。沿用现有禁止嵌入的响应头。
- 在工作区统一引入受维护的 Rust WebAuthn 库，优先验证 `webauthn-rs` 对可发现凭据、强制 UV、可序列化服务端状态和备份标志的支持。先用测试认证器验证所选版本的实际选项和验签策略，再锁定依赖并检查构建、许可与依赖审计。协议校验封装于 `service/passkey.rs`，禁止自行实现 COSE、CBOR 或签名算法。需要序列化的库内部状态只保存在受信的服务端缓存。

### 创建与验证参数

| 项目 | 选择 |
| --- | --- |
| challenge | 每轮由密码学安全随机源生成至少 32 字节，浏览器超时 60 秒，服务端最多 120 秒 |
| 账户标识 | 每个账户独立生成稳定的 16 字节随机 user handle，使用 UUIDv4 的原始字节。显示名用现有用户名和昵称，不把邮箱、手机号放入 handle |
| 创建 | `residentKey=required`，`requireResidentKey=true`，`userVerification=required`，`attestation=none`，不限认证器类型，排除本账户当前 RP 下已登记的凭据 |
| 算法 | 首选 ES256，可接受库端已启用并验证过的 RS256。仅接受发起时列出的算法。此处与 OIDC 签名密钥配置独立 |
| 登录 | `userVerification=required`，省略 `allowCredentials`，不按用户名预查凭据。再认证可限定当前账户的有效凭据 |
| 完成 | 校验 `type`、challenge、Origin、RP ID 哈希、UP、UV、凭据 ID、算法、认证数据和签名。创建时验证 attestation 结构和公钥，断言时只用服务端登记的公钥 |

二进制字段统一使用无填充 base64url。校验 `id` 和 `rawId` 解码一致、凭据类型为 `public-key`。无用户名登录必须提供匹配的 `userHandle`。指定凭据的再认证若返回 handle 也必须匹配。用户选择器显示的名称、传输方式、扩展结果和前端传入的 ID 都不能证明身份。

## 数据和生命周期

新增两张表，凭据归全局账户所有，多租户之间不复制。沿用 [identities 与会话结构](../services/user-center/migrations/001_init.sql) 的密码和上游身份约束，Passkey 单独存储。

| 表 | 关键列与约束 |
| --- | --- |
| `passkey_users` | `user_id uuid PK → users`，`handle uuid UNIQUE NOT NULL`。首次添加时在用户锁下创建，取消注册可保留映射。软注销时清除 |
| `user_passkeys` | `id uuid PK DEFAULT uuidv7()`，`user_id → passkey_users(user_id)`，`rp_id text`，`credential_id bytea`，`credential jsonb`，`format_version smallint`，`name text`，`created_at`、`last_used_at`、`updated_at` 均用 `timestamptz`，首次使用前 `last_used_at` 为空 |
| 约束与索引 | `UNIQUE(rp_id,credential_id)` 防跨账户重复绑定，凭据 ID 为 1–1023 字节。索引 `(user_id,rp_id,created_at,id)`。两个外键物理删除级联，账户软注销仍显式清理 |

`credential` 保存库校验后的可持久化公钥凭据，包含公钥、算法、签名计数、备份资格与状态及必要传输提示。只有库封装层负责读写，索引列必须与结构内 ID 一致。记录格式升级先验证旧样本能解析，先读兼容格式再迁移。禁止存储原始签名应答、认证器证书链、challenge、私钥或生物特征。单个账户最多 10 把，名称去空白后 1–64 字符，禁止控制字符。不从 UA 推断实体设备数量。

**计数与同步凭据。** 锁定最新凭据后由库校验并更新计数和备份状态。新旧计数都为零可接受。非备份凭据出现非递增的非零计数或从正数回零时拒绝本次登录并提示改用备用方式。同步凭据可能在多个设备间交错使用，按库支持的备份策略处理，计数不得回退，异常写脱敏安全记录。库明确拒绝时禁止绕过。备份资格改变或状态与资格矛盾时拒绝。计数异常不自动删除凭据或锁死账户。

### 一次性挑战

在 [cache/key.rs](../services/user-center/src/cache/key.rs) 定义有类型、带 TTL 的 `passkey:v1:{hash}`。客户端仅拿到随机 `ceremony_id`、过期时间和 WebAuthn 公共选项。缓存键摘要绑定用途、随机 ID 和浏览器 CSRF Cookie 的服务端摘要，防止错误浏览器消耗他人挑战。值包含库内部状态、截止、RP 配置指纹及下表上下文。

| 用途 | 必须绑定和复核的信息 |
| --- | --- |
| 注册 | 账户、当前 SSO 会话 ID、handle、名称 |
| 账户登录 | 经 `safe_redirect` 处理的返回目标、办理 flow 摘要、开始时浏览器会话标识或无会话状态。恢复入口另绑预期用户和原会话 |
| OAuth 登录 | 授权请求 ID、浏览器 nonce 摘要、`PendingReqStep::Login` 中的 `expected_user` 和 `select_account`、开始时浏览器会话标识 |
| 再认证 | 当前用户、会话、允许的凭据、站内返回目标、需要补验的 MFA 挑战及其独立截止 |

每个标签页可同时持有独立挑战。先验证请求大小、Origin、CSRF 和限流，再通过 [RedisCacheStore::take](../crates/cache-redis/src/cache.rs) 的 `GETDEL` 一次取走。检查版本、过期和上下文后验签。取出后任何失败都从新挑战开始，数据库回滚也不恢复 challenge。取消时终止浏览器请求，缓存自然过期。部署期间无法解析旧版本状态时要求重新点击。RP ID 或会话变化后旧挑战失效。

## 接口与事务

新增 `web/account/passkey.rs` 与 `web/sso/passkey.rs`。页面路由沿用 [Web 路由](../services/user-center/src/web/mod.rs) 和 `no-store`。所有 POST 使用表单和 `csrf_token`，JSON 对象作为单个表单字段编码。开始接口返回 `{code:0,data:{ceremony_id,expires_at,publicKey}}`，完成提交 `ceremony_id` 和 `credential`。服务端限制请求为全局上限与 128 KiB 中较小者，先限长后解析。

| 方法和路径 | 补充参数与结果 |
| --- | --- |
| `GET /account/passkeys` | `AccountPasskeysView`，返回 `layout,csrf_token,enabled,can_register,blocking_reason,limit,rows`。行只含内部 ID、名称、创建和最近使用时间 |
| `POST /account/passkeys/register/start`、`.../finish` | 开始提交 `name`，完成后返回成功并刷新列表 |
| `POST /account/passkeys/{id}/rename`、`.../remove` | 重命名提交 `name`。移除确认提交 `confirmation=remove`，成功清理 Cookie 并返回登录入口 |
| `POST /sso/passkey/login/start`、`.../finish` | 开始提交 `entry=account` 或 `entry=sso`。前者携带 `redirect,flow,mfa_recovery`，后者携带 `auth_request_id`。完成仅用已绑定上下文，按现有约定返回 `{redirect}` |
| `POST /account/reauth/passkey/start`、`.../finish` | 开始提交站内 `redirect`，结果另含 `mfa_required`。需要时完成表单携带动态码，成功返回轮换后的 Cookie 与安全目标 |

`security_gate` 仅将两个精确的登录路径加入主登录例外，允许从恢复流程重新验证。再认证路径沿用现有专用门禁并在服务内检查当前会话。将注册、移除和重命名纳入 `reauth_return_to`，回到 `/account/passkeys` 后由用户重新操作，不缓存或重放 POST。列表和管理使用 `AccountContext`，恢复受限会话不得增删密钥。

### 绑定

1. 开始和完成都校验账户启用、会话有效、`RecentAuthPolicy::allows_sensitive`、备用方式及数量。要求保留本地密码或可用于再认证的已绑定启用 OIDC 身份。仅有 OAuth2 / 微信的用户先按现有流程设置密码。沿用解绑最后一种身份及最后一个可再认证身份的限制。
2. 在页面交互前提交创建 handle 的短事务。用户调用 `navigator.credentials.create` 时不持数据库锁。完成验证后按用户、当前会话顺序加锁，重新校验并插入凭据，以唯一约束解决并发重复注册。重复凭据统一提示无法添加，不显示归属。
3. 凭据、审计、可用外部安全通知和已启用的站内消息在同一事务提交。数据库失败时提示本次尚未在 Pero 登记，系统密钥管理器中可能留有本地记录，允许删除本地记录后重试。

### 登录

1. 从服务端签发的登录页面上下文区分账户登录、OAuth、办理及 MFA 恢复，并校验表单参数。该上下文与 CSRF Cookie 摘要和短时截止绑定，使用现有签名 JSON 工具并独立标明用途，不能通过篡改入口或省略字段解除预期用户限制。复用 [账户登录](../services/user-center/src/web/account/login.rs) 的安全返回、`force`、`flow_matches` 和 `mfa_recovery` 判断。OAuth 入口复用 [pending_authorization](../services/user-center/src/web/sso/login.rs)，开始、完成两次核对当前 nonce、请求、步骤和预期账户。失配返回 `authorization_flow_changed`，不得落回另一个请求。无交互的 `prompt=none` 不启动 WebAuthn。
2. 用户调用 `navigator.credentials.get` 后，以 RP、凭据 ID 和 handle 查找候选。签名有效前不得把候选用户作为已认证主体。事务内锁用户，再锁同一凭据并基于最新记录验证，复核用户为 active、未注销、凭据归属及预期账户。并发移除时，移除先提交则拒绝登录，登录先提交则后续移除会撤销会话。
3. 将 [SessionService::create_checked](../services/user-center/src/service/session.rs) 的事务内逻辑抽出给已验证凭据调用，避免先提交凭据更新再另起事务建会话。更新最近使用、写登录事件和创建 SSO 会话一起提交。Passkey 登录的 `identity_id`、`provider_id` 为空，`login_events.detail.method=passkey`，前后台活动页据此标识方式。以验证成功的服务端时间填 `reauthenticated_at`，沿用管理员和验证器判断设置 `mfa_required`。
4. 提交后复用 [finish_login](../services/user-center/src/web/login_flow.rs)。OAuth 通过 `authorization_resume_target` 和新会话的 `ContinuationSession::token` 恢复。保留 PKCE、state、nonce、租户和客户端绑定。授权端再次检查 `prompt=login`、`max_age`、应用资格及 MFA，ID Token 沿用 `auth_time`。不增加 scope、令牌或业务端凭据。

### 再认证和失窃处置

- 复用 [mfa::change](../services/user-center/src/service/mfa.rs) 的用户锁、有效会话锁、因子检查和轮换。已有未完成的登录 MFA 时先完成该挑战。仅 MFA 过期时走原补验页。主身份过期时可选 Passkey，若两项都过期，在同一完成事务内按原挑战验证 TOTP 并复核期限，任一失败均不提高会话权限。清除待用 OIDC 证明，成功轮换会话并撤销旧授权。密钥验证时间不得伪装成 OIDC 证明。
- 丢失设备后用备用方式登录。移除前明确提示“所有设备将退出登录”，检查仍有独立备用方式。若上游刚停用导致备用方式缺失，先引导设置本地密码或恢复 OIDC。移除时删除凭据、公钥和名称，撤销本人全部 SSO 及关联授权，包含用该密钥再认证过的会话。设备端保存的副本需由用户自行删除。
- 常规本人改密保留密钥。忘记密码重置和管理员重置按疑似凭据失窃处理，同事务清除全部密钥并明确通知用户，管理员重置前显示影响。停用账户沿用撤销全部会话和拒绝登录，恢复后保留未删除的密钥。注销在 [close_account](../services/user-center/src/service/account_security.rs) 清理映射和凭据。管理员不能代用户注册、读取凭据或跳过 MFA。
- MFA 恢复仍要求最近 5 分钟内验证主身份、恢复码和重新绑定。Passkey 可完成该次主身份验证，不能代替恢复码。验证器和恢复码均丢失时沿用现有管理员辅助恢复流程。因子恢复和通行密钥清理在页面上分别说明。

## 前端、错误与审计

在 `LoginView`、`AccountLoginView` 的 DTO 增加 `passkey_enabled` 和不透明的 `passkey_context`，开启时由开始表单原样提交上下文，不能充当登录凭据。再认证页只对有可用密钥的当前账户展示入口。

在 `auth.tsx`、`security-overview.tsx` 和 `security-center.tsx` 接入，新增通行密钥列表与共享浏览器适配器。更新 `contracts.ts`、`page-content.tsx`、`messages.json` 和中英文文案。检测安全上下文、`PublicKeyCredential` 和所需方法，优先用浏览器 JSON 转换接口，缺失时显式转换二进制字段。平台认证器不可用时仍允许外接安全密钥。不支持时显示其他登录方式。

按钮等待期间防重复点击，切换账号、路由、尝试方式时中止旧交互并忽略迟到结果。取消或超时返回原页并保留表单，提供“重试”和“使用其他方式”。仅在内存保留本轮数据，不在 URL、浏览器持久存储或前端遥测中记录签名、挑战与动态码。

| 情况 | 服务和用户反馈 |
| --- | --- |
| 无效、已移除、跨用户、账户停用、签名不匹配 | 匿名端统一 `invalid_credentials`，提示改用其他登录方式。不得返回账户存在性或密钥数量 |
| 挑战过期、已消费、上下文变化 | `passkey_challenge_expired` 或既有流程冲突码，重新开始。管理其他人的密钥返回 404 |
| 超过配额或并发重复 | 管理页返回 `passkey_limit` 或 `passkey_registration_failed`，重读列表 |
| 频率限制、依赖故障 | 429 或 503，禁止绕过验证或回退到进程内 challenge |

匿名开始共用 `check_login_start_rate_limit` 的来源 IP 配额，每分钟 60 次。完成另限每 IP 每分钟 60 次。已登录的添加和再认证按用户每 5 分钟各 10 轮，动态码失败仍计原 MFA 限额。独立于密码错误计数，Passkey 不清除密码临时锁。记录登录成败，匿名失败不得凭未验证的 handle 归责受害账户。增删改及再认证写安全审计，白名单仅含动作、内部记录 ID、操作者、结果和请求编号。新增 `passkey_added`、`passkey_removed`、`passkeys_reset` 的中英文通知模板和 HTTPS 网关契约，对接[站内消息](inbox-design.md)。禁止记录设备名、凭据材料或请求体。

## 交付与验收

1. 按[数据库迁移规则](database-migrations.md)添加表、约束和 `verify.sql` 验收，更新缓存键、依赖和测试。上线前验证生产域名与网关消息类型，使用内部账户验证绑定、备用登录和 OAuth 登录。已有用户无需迁移。
2. RP 域名变更前通知用户保留备用登录方式，以便在新域重新绑定。旧域凭据不得在新域验签。发生安全事件时，另行撤销受影响的会话。
3. 统计开始、成功、用户取消、挑战失效、拒绝、重复登记、计数异常与耗时。限定维度为用途和结果类别，禁止以用户或凭据标识作为指标标签。

| 验收层次 | 必须覆盖 |
| --- | --- |
| Rust 单元与协议样本 | 错 Origin / 端口、错误 RP 哈希、缺 UP / UV、算法不符、handle 互换、伪造签名、备份标志和零计数、过大输入 |
| 专用 PostgreSQL 18 与 Redis | 同一挑战并发仅一次成功、重放与超时、两次绑定竞争、并发撤销、会话轮换、密码重置、注销、恢复受限、通知或审计失败回滚 |
| OAuth 集成 | 普通应用与管理后台、指定用户、选择账户、多标签错配、注册返回、`prompt=none/login`、`max_age`、`auth_time`、MFA 和租户隔离 |
| Playwright 与真机 | Chromium 虚拟认证器跑真实注册、登录、补验和删除。覆盖取消、无支持、仅键盘、中英文及移动布局。上线前用 Safari / iOS、Android 和硬件密钥验证跨设备体验 |
