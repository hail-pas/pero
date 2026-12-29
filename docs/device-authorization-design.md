# 设备授权与扫码登录（RFC 8628）

**当前实现。** 适用于电视、游戏机、游戏启动器和无浏览器 CLI。用户在目标设备上发起登录，在另一台可信设备的浏览器中核对短码和权限。只有持有原始 `device_code` 的客户端能领取令牌。能可靠唤起系统浏览器并接收回调的客户端仍可使用授权码与 S256 PKCE。

协议依据为 [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) 和 [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)。文中的空间选择、应用开通、逻辑设备、ID Token 和会话管理为 Pero 的接入约定。与 [Client Credentials](client-credentials-design.md) 共用客户端配置校验与令牌端点，两类凭证不可互换。

超级管理员从应用详情进入“接入向导与诊断”，选择设备授权模板。默认公开客户端、`openid` 和可轮换刷新，纯设备不需要回调。新设备授权配置需包含可用的用户权限，不得申请 `svc.`。混合客户端保留独立的授权码与 S256 检查。`IntegrationView.data.grant_checks` 表示支持分用途检查，返回由 `sso.base_url` 构造的验证入口；未提供时仅使用原向导，升级后刷新。新检查不需要迁移，也不签发设备凭据。

[独立 Python 设备端](../examples/oauth-clients/README.md) 支持配置检查、真实登录及撤销。先核对 issuer、验证地址与专用测试账号。Discovery 通过不代表用户有准入资格；真实领取可能占用名额，请勿在生产试跑。中断后检查本次设备会话；不要重复领码或复用内部诊断票据。

## 登录过程

```mermaid
sequenceDiagram
    participant D as 游戏机或 CLI
    participant P as Pero
    participant B as 用户浏览器
    D->>P: POST /api/oauth2/device_authorization
    P-->>D: device_code、user_code、验证地址、剩余时间和间隔
    D->>D: 展示短码、地址和二维码
    B->>P: 打开 /device，输入或核对短码
    D->>P: POST /api/oauth2/token
    P-->>D: authorization_pending
    B->>P: 登录、完成 MFA、选择空间
    P-->>B: 显示账号、客户端、短码、权限和设备接管影响
    B->>P: POST 明确同意或拒绝
    P-->>B: 提示返回原设备
    D->>P: 按规定间隔轮询
    P-->>D: 一次性领取令牌或返回终态错误
```

例如用户在游戏机上选择“扫码登录”，手机已登录 Pero。扫码后仍须核对屏幕上的 `WDJB-MJHT`，确认当前账号和目标游戏。游戏仅允许一台设备时，页面列出将退出的旧设备。用户同意后，只有游戏机成功领取令牌才会占用设备名额、替换旧设备。手机不接收游戏令牌。

## 注册与发现

- 在应用客户端表单中增加“设备授权”。普通应用的用户用途 public 和 confidential 客户端可显式开启，默认关闭。客户端管理沿用 `clients.manage`、对象保护、密钥轮换权限、近期认证、MFA、CSRF 与审计。系统应用和服务用途拒绝。零售硬件、下载包和 CLI 使用 public，不能依靠安装包里的共享密钥识别一台设备。
- 完整 grant 值为 `urn:ietf:params:oauth:grant-type:device_code`。可单独登记或与 `authorization_code` 共存，按需追加 `refresh_token`。纯设备客户端允许空 `redirect_uris`，不填 `login_uri` 和浏览器退出回调。可配置已有的 Back-channel Logout 接收端。混合客户端沿用授权码回调和 PKCE，设备流程没有回调、授权码或 PKCE 参数。两种用途的约束见[客户端配置](client-credentials-design.md#客户端配置与共用约束)。
- 在 [web/open.rs](../services/user-center/src/web/open.rs) 增加 `device_authorization_endpoint`，由与 `token_endpoint` 相同的 issuer 基址拼接 `/api/oauth2/device_authorization`。`grant_types_supported` 增加完整 URN。`response_types_supported` 仍为 `code`。验证页面由受信的 `sso.base_url` 生成，不能从 Host、客户端输入、转发头或返回地址生成。生产环境所有连接使用 HTTPS。
- 接入诊断针对纯设备客户端检查授权模式、scope、应用可用性和验证地址，隐藏回调与授权码测试。真实测试使用独立客户端和测试账号，明确提示将登录真实设备并可能替换现有会话。现有 `diagnostic_session_id` 流程不能触发设备授权或首次开通。

## 设备端协议

两个 POST 都使用 UTF-8 表单和 JSON 响应，带 `Cache-Control: no-store`、`Pragma: no-cache`。只支持 POST，不从 URL、浏览器 Cookie 或 JSON 读取设备凭证。空字段视同省略，重复字段返回 `invalid_request`，忽略未知扩展字段。public 两次均提供 `client_id` 且不传密钥。confidential 两次均使用 `client_secret_basic` 或 `client_secret_post`，禁止混合认证。轮换窗口和旧密钥到期复核与令牌端点一致。

### 第一步，设备请求授权

```http
POST /api/oauth2/device_authorization HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded

client_id=living-room&scope=openid%20profile
```

用户点击登录时才发起。`scope` 可省略，缺省请求最小集合 `openid`，客户端不允许该 scope 时须显式提供其他允许的范围。使用 `service::scope` 的精确解析、子集校验和去重。禁止服务用途权限。设备不能指定审批人或锁定用户空间。对于已知的其他流程字段如 `redirect_uri`、`code_challenge`、`prompt`、`tenant_id`，不采纳其值，不派生跳转或静默授权。登记的客户端、应用、grant、scope 通过校验后返回 HTTP 200。

```json
{
  "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS_w",
  "user_code": "WDJB-MJHT",
  "verification_uri": "https://auth.example.com/device",
  "verification_uri_complete": "https://auth.example.com/device#user_code=WDJB-MJHT",
  "expires_in": 600,
  "interval": 5
}
```

| 字段 | 生成、保存和展示 |
| --- | --- |
| `device_code` | 加密安全随机源产生 32 字节，无填充 base64url。设备只在内存保留，服务端只存 SHA-256 摘要。禁止展示给用户、放入二维码或写入日志 |
| `user_code` | 从 `BCDFGHJKLMNPQRSTVWXZ` 等概率抽取 8 个字符，约 34.6 位熵。展示为两组四位。仅接受 ASCII，去掉空格、连字符并转大写后严格校验字符与长度。用独立用途的 HMAC-SHA256 摘要查找，禁止低熵明文入库 |
| `verification_uri` | 设备始终同时显示可手输地址和短码，便于无法扫码的用户使用 |
| `verification_uri_complete` | 只把短码放在 URL fragment，前端读取后立刻用 `history.replaceState` 清除，再经同源表单提交。二维码在设备本地生成，不发送给外部制图服务。失去 fragment 时可手输 |
| `expires_in`、`interval` | 单位为秒，首版 600 和 5。以数据库生成的到期时刻为准，登录、换账号、扫码和轮询均不续期 |

短码使用 `sso.cookie_signing_secret` 做 HMAC-SHA256，消息带固定用途前缀 `pero/device/user-code/v1/`。所有实例使用同一密钥。更换密钥后未办理的短码需重新申请。检测唯一键冲突时重新生成，最多 5 次，失败返回 503。签发前校验来源配额，响应丢失时由用户重新发起。

### 第二步，设备轮询令牌

```http
POST /api/oauth2/token HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS_w&client_id=living-room
```

首次轮询和每次后续轮询都要等待当前间隔。请求不接受重新指定的 scope、租户或其他 grant 的凭证。服务端先验证客户端和代码归属，再判断是否过期、拒绝、已消费或过快。错误响应为 `{"error":"authorization_pending"}` 等 OAuth JSON，沿用 [TokenEndpointError](../services/user-center/src/service/token/mod.rs)。扩展 [OAuth2ErrorCode](../crates/error/src/protocol/oauth.rs) 和相应序列化测试。

| HTTP | 错误或结果 | 设备行为 |
| --- | --- | --- |
| 400 | `authorization_pending` | 尚待用户决定。保持当前间隔，未提供初始间隔时采用 5 秒 |
| 400 | `slow_down` | 在当前间隔上再加 5 秒，本次等待及所有后续轮询均按新间隔执行。每次收到都累加 |
| 400 | `access_denied` | 已拒绝、用户撤回或确认的授权条件已失效。停止轮询 |
| 400 | `expired_token` | 已超过原 600 秒截止时间，包含已同意但未领取。提示用户重新开始 |
| 400 | `invalid_grant` | 代码未知、其他客户端持有或已经消费。停止，不披露真实归属 |
| 400 / 401 | `invalid_request`、`invalid_scope`、`unauthorized_client`、`invalid_client` | 两端共用参数、范围、模式和认证错误。客户端认证失败使用 401 与 Basic challenge，其余 400 |
| 503 | `temporarily_unavailable` | 数据库、签名、限流依赖不可用或达到保护上限。收到该 OAuth 错误即停止本轮，告知稍后再试 |
| 200 | `TokenSuccessBody` | 清除设备码，安全保存令牌，停止轮询 |

仅 `authorization_pending` 与 `slow_down` 允许收到 OAuth 错误后继续轮询。连接超时且没有协议响应时，按 RFC 8628 降低频率，建议间隔翻倍，至少保留已累计的退避。不得超过本地倒计时，不并发轮询，用户取消或离开时停止并丢弃设备码。过期、拒绝和网络故障后均禁止自动无限领新码。设备无法判断成功响应是否丢失时重新发起，不重放成功响应。

### 浏览器确认

1. 新增 `GET /device` 与 `POST /device`，沿用 Axum 页面入口、React `view` 契约、同源表单、CSRF、禁止嵌入和禁止缓存。GET 只显示输入页。扫码可以预填短码，必须由用户主动继续。POST `action=lookup` 校验短码和限流，错误、过期或已办理的短码统一提示“代码无效或已过期”，不返回用户信息。禁用第三方资源及分析埋点，设置 `Referrer-Policy: no-referrer`。
2. 先通过已有 `/account/login?redirect=%2Fdevice` 完成登录和必要的 MFA，返回验证页后核对短码。扫码跳转登录时，浏览器在当前标签页的 sessionStorage 暂存待填短码，最长 10 分钟有效。通过 `lookup` 后，服务端签发绑定设备请求、用户、浏览器会话、候选空间、策略版本和接管目标的确认票据。切换账号后重新核对。申请访问或注册完成后可重新输入尚有效的短码。
3. 复核账号未停用或注销、未处于恢复限制、主认证有效和目标应用 MFA 要求。切换账号或再认证轮换会话后重新选择和签发确认票据。无资格时提供已有申请或邀请入口。公开应用可按[首次开通规则](registration-invitation-design.md#公开应用首次登录自动开通)合并确认。组织资格按现有组织成员和应用准入判定，选中组织后才能激活该来源。多空间必须选择，唯一空间也须展示名称。浏览器提交的空间 ID 必须属于服务端候选集。
4. 确认页展示短码、应用、客户端登记名称和标识、账号、空间、权限、是否保持登录、发起时间及设备接管影响。设备名、IP 和地点只能作为提示。提醒“只允许你正在操作且显示相同代码的设备登录。不要批准他人发来的代码”。已有同意记录不能跳过此页。拒绝始终可用，接管须单独明确确认。
5. POST `action=allow|allow_takeover|deny` 带 CSRF 和短期签名确认票据。按票据验证客户端与版本、所选空间和接管目标，权限和截止时间从对应的不可变请求读取。拒绝不依赖用户有开通资格。仅允许一次有效决议。其他标签页或账号后提交时展示“已处理”，绝不覆盖。成功页只提示“已同意，请回到设备完成登录”，不显示令牌或自动跳回设备指定网址。

## 数据模型和状态机

PostgreSQL 保存最终授权状态，Redis 用于限流，浏览器使用绑定用户和会话的签名确认票据。追加迁移新增 `device_authorizations`，统一使用 `uuidv7()`、`timestamptz` 和数据库时钟。设备请求没有合法的回调地址，独立于 `authorization_requests` 和 `authorization_codes`，不填占位回调。

| 记录组 | 字段和约束 |
| --- | --- |
| 请求 | `id uuid PK`、`client_id uuid`、`app_id uuid`、`client_version bigint`、`scopes text[]` 非空，由复合外键保证客户端和应用匹配。`device_code_hash`、`user_code_mac` 均唯一且非空，以 `bytea` 保存 32 字节摘要 |
| 生命周期 | `status` 只允许 `pending / approved / denied / consumed / expired`，`created_at`、`expires_at`、`next_poll_at`、`interval_seconds integer >= 5`。`expires_at > created_at`。`decided_at`、`consumed_at` 按状态填写 |
| 批准快照 | `user_id`、`approval_session_id`、`tenant_id` 为用户、审批浏览器 SSO、空间外键。`access_version`、`access_until`、`tenant_version`、`tenant_member_version` 取已锁定的实际准入结果。`evict_app_session_id` 仅在明确批准接管时填写，空值不允许替换 |
| 核销 | `issued_client_session_id` 记录已签发的 RP 会话 ID。批准和已消费行必须有批准快照，已消费才有核销时间和 RP 会话 ID。后者与淘汰目标只留内部 UUID 快照，不阻碍会话清理 |

按 `expires_at` 清理，按 `client_id` 支持客户端级联删除。应用状态变更仅使尚未过期的 pending 和 approved 请求失效，对这两类请求建立 `(app_id,expires_at)` 部分索引。用户、审批会话和空间外键分别只索引非空值。短期请求可随引用对象物理删除而级联清理，禁止反向删除会话。已领取的会话独立存续。清理按 [db/helper/cleanup.rs](../services/user-center/src/db/helper/cleanup.rs) 的批次删除超过到期时刻 1 小时的记录，保留窗口便于客户端拿到明确的过期错误。过期判定始终实时执行。

| 当前状态 | 事件 | 提交结果 |
| --- | --- | --- |
| pending | 扫码、登录、切换空间、正常轮询 | 保持 pending，仅读取流程或更新轮询时间 |
| pending | 有效同意或拒绝 | 原子变为 approved 或 denied，首个决定生效 |
| approved | 按时领取且所有检查通过 | 创建会话并签发令牌，变为 consumed |
| pending / approved | 到期或授权被撤销 | expired 或 denied，不能恢复 |
| denied / expired / consumed | 再确认或重复领取 | 终态保持不变。重复领取不签发、不返回历史令牌、不撤销其他会话 |

### 轮询并发

- 初次 `next_poll_at = created_at + 5 秒`。先用摘要和客户端 ID 无锁定位，再在事务内复验。对待定请求短事务锁定本行，以锁后数据库时钟判断。提前轮询原子累加 5 秒并设 `next_poll_at = now + 新间隔`，正常待定请求按当前间隔推进。即使返回 400 也要提交退避状态。未知或跨客户端请求不得改变节奏。
- 已批准时同样执行间隔检查。待定短事务若发现已批准，先释放请求行锁，再按下面的完整次序重入领取事务。禁止持有设备请求锁再去锁客户端、用户或会话。终态及到期检查优先于退避。多实例并发只有一笔领取可提交。
- 设备轮询从现有 `TokenService::token` 的每来源每分钟 60 次通用配额中分离，保留客户端认证逻辑和独立来源保护。当前按来源限制领码每分钟 30 次、轮询每分钟 600 次、浏览器办理每分钟 20 次。按已认证客户端设置配额，生产部署建议增加全站失败告警。设并发有效短码数为 N，窗口内猜测次数为 Q，任一命中的概率上界为 `min(1, N × Q / 20^8)`。按峰值校准全站预算，必要时增加码长并做共享出口压测。设备协议端点超过来源保护返回 503，验证页面提示限流，单码过快才返回 `slow_down`。Redis 故障拒绝继续，不能把一个未经验证的 public ID 当作共享限流键。

### 批准与领取的事务边界

**批准。** 先预读请求定位上下文。涉及首次开通时先取得相应策略锁，再按客户端、应用、用户应用资格、用户、审批 SSO、租户及成员、应用设备、设备请求行的次序加锁。组织首次激活复用 `ensure_oauth_app_access` 的事务内版本，避免单独提交。复用现有授权决策，必要时在同一事务内创建资格，重读 `tenant_context::active`。最后核对请求仍待处理、确认票据所见内容、版本、MFA、有效期及接管目标。写入决议、准入快照和审计后提交。若任何一步失败，整笔回滚。拒绝只校验流程、用户、会话与待定请求，不触发开通或设备入场。设备批准仅同意本次设备请求，不写 `user_consents`，混合客户端后续浏览器登录仍走正常同意流程。

**领取。** 复用 [authorization_code.rs](../services/user-center/src/service/token/authorization_code.rs) 的锁顺序和 [app_session.rs](../services/user-center/src/service/app_session.rs) 的设备锁。锁内重新验证客户端及凭据有效期、应用、实际用户与资格版本、审批 SSO 当前仍可用于应用、租户成员和版本、范围、准入期限、设备名额、批准快照和截止时间。审批会话已退出、授权期限已过、组织成员退出再加入、权限缩减等均不得继续。失效的业务条件终结请求，数据库或签名故障回滚并返回 503。撤销路径在 `SessionService::revoke_app_grants`、`revoke_client_grants` 和审批会话撤销时使相关未消费请求失效，整应用停用还须覆盖无用户的 pending 行，恢复后不复活。

将 `app_session::admit` 的授权码专用入参抽取为通用准入参数，保留原授权码的设备历史和重放检查。领取事务内创建独立设备会话、占用配额、按确认结果撤销旧设备、建立 RP 会话，调用 `TokenIssuer` 签发并记录签名密钥使用期限。最后按 `status='approved' AND expires_at>clock_timestamp()` 条件核销，必须恰好更新一行。刷新摘要、审计、接管引发的注销出箱和核销同事务提交。提交后才写 HTTP 响应。失败不踢掉旧设备，成功响应丢失也不能第二次领取。

## 设备会话与令牌生命周期

当前 `app_sessions` 按 `(user_id,app_id,sso_session_id)` 计算逻辑设备。若复用审批手机的 SSO，两台电视会共用一个设备名额，手机退出还会连带电视。为每次成功领取建立独立的会话链。

```text
浏览器 SSO ──确认──> 设备请求 ──一次性领取──> 设备 SSO
                                              └─ app_sessions
                                                  └─ client_sessions (sid)
                                                      └─ 刷新令牌轮换链
```

- `sso_sessions` 新增 `session_kind text NOT NULL DEFAULT 'browser'`，限定 `browser / device`。设备行的 `token_hash` 取一次性随机值的 SHA-256 摘要，立即销毁原文，不签发浏览器 Cookie。所有 Cookie 解析、站内登录和后台认证入口显式限定 `browser`。在线令牌状态与刷新按 `sid` 反查时可使用 `device`。设备行只允许一个应用、一个客户端和一个已批准空间，禁止换租户、发起浏览器授权或恢复中心登录。
- 从批准会话保存真实主认证时间、身份来源、MFA 完成时间与认证要求，不把扫码或领取时间当成重新认证。禁止从恢复态复制会话。IP 和 User-Agent 记录领取设备经可信代理解析后的信息，与审批端分开展示。设备活动从成功领取计算。沿用 `sso.session_ttl_seconds`、`session_idle_ttl_seconds` 和 `session_touch_interval_seconds`。成功刷新或在线验证设备 Access Token 才可按间隔更新设备活动时间，必须在确认调用方有权校验之后执行，不能刷新已过期或撤销会话。仅离线验签不续期，接入方应在空闲到期前刷新或在线验证。
- `max_sessions=0` 不限，正数沿用最早加入优先淘汰。领取时在用户应用锁下重算有效设备。满额且未同意接管，或实际需要替换的设备与同意时不同，终止本次领取并要求重新确认。已腾出空位时不再淘汰。设备被撤销或仅有的 RP 会话结束后不再占名额，关联设备 SSO 到期后由清理任务回收。个人和管理员会话页区分“扫码授权设备”和浏览器，支持单独退出。
- 批准后、领取前手机退出使本次批准失效。领取后单独退出审批手机不影响已领取设备。退出全部设备、账号停用、密码重置、解绑对应身份、应用撤权、禁用客户端或租户失效，沿用原范围撤销，触发刷新失效与 Back-channel Logout。设备主动退出调用 `/api/oauth2/revoke` 并清空本地凭证。核销后设备码重试和刷新令牌重放分开处理，后者继续撤销对应 RP 会话。
- 令牌保持用户的 `sub`、客户端 `aud`、RP `sid`、租户和授权版本。返回 `access_token`、`token_type=Bearer`、`expires_in`、`scope`。允许 `refresh_token` 时返回轮换刷新令牌。请求 `openid` 时按 Pero 扩展返回 ID Token，沿用用户声明、`auth_time` 和 `at_hash`，没有授权码，省略 `c_hash`。首版不接收设备 nonce，不生成虚构 nonce。扩展 [TokenIssuer](../services/user-center/src/service/token/token_issuer.rs) 区分授权码和设备来源。各令牌期限不得越过原客户端 TTL、设备会话绝对到期和有效临时授权上限，刷新时仍执行该限制。保留现有 UserInfo、同应用 confidential 后端内省和版本校验。

## 实施、运维与验收

| 分层 | 改动 |
| --- | --- |
| 存储与缓存 | [002 迁移](../services/user-center/migrations/002_account_portal_and_oauth_grants.sql) 统一建表，协调客户端回调约束，更新 SeaORM、`verify.sql`、清理任务和 Redis 键目录。存量会话均为 browser |
| 协议与服务 | `api/mod.rs`、`api/token.rs` 接领码表单，`TokenRequest` 增加可选 `device_code` 并更新所有构造点。`service/device.rs` 负责决议，`service/token/device_code.rs` 负责领取。复用 `api/client_auth.rs`、`service/tenant_context.rs`、`service/access.rs` 和会话服务 |
| 浏览器与管理 | `web/oauth2/mod.rs` 与新增 `web/oauth2/device.rs` 注册页面及操作。同步更新前端路由、`contracts.ts`、中英文文案、登录恢复、客户端表单、会话管理和接入诊断。短码可粘贴，键盘可完成全程，错误聚焦输入框，倒计时以服务器截止时间计算 |
| 审计与观测 | 批准、拒绝、核销、设备接管和撤销记录操作者、应用、客户端、空间、决议、内部请求 ID 和关联请求编号。未登录的领码和轮询按指标聚合。禁止记录短码、完整验证 URL、摘要、授权头、令牌或请求体。监控待处理量、轮询速率、退避率、确认到领取延迟、过期率、锁等待和清理积压 |

先部署数据库、所有读取新会话类型的路径和撤销逻辑，再开启端点、Discovery 与首批普通应用。停用单个客户端设备 grant 时，沿用客户端策略版本更新并提示混合客户端可能需要重新登录。全局暂停时先关闭新领码和发现，已有请求可按原有效期排空，紧急停用则直接作废。保留刷新、内省、撤销和会话清理，使用兼容新结构的版本回退。

验收使用隔离的 PostgreSQL 18、Redis、真实服务和两个独立浏览器或设备进程。

1. **协议**。验证 Discovery、public 和 confidential、无回调纯设备、混合授权码 PKCE、重复参数、未知扩展、scope 越界、正常发令牌和跨客户端兑换拒绝。检查短码字符集、冲突重试、到期边界和脱敏。
2. **轮询**。可控时钟验证 5 → 10 → 15 秒及后续保持、超时指数退避、截止时间不延长、错误终止。多实例同时核销只有一个成功结果，断开成功响应也不能领取第二次。共享 IP 按目标活跃设备数除以轮询间隔估算 QPS 后压测。
3. **浏览器**。覆盖扫码和手输、空 fragment、GET 无副作用、CSRF、不同标签页、换账号、Passkey、MFA、恢复态、过期和拒绝。测试设备码诱导提示、组织选择、首次开通、已有审批以及授权期间角色或域名变化。
4. **会话**。同一手机批准两台设备，分别测试 0、1、2 个名额，名额变化、旧设备接管和取消。手机在领取前后退出、单设备撤销、全端退出、有限期授权、刷新重放和回传注销均符合上述边界。
5. **故障**。模拟 Redis 中断、签名失败、数据库回滚、用户退组、临时授权到期、客户端重置和停用再恢复。不能留下半条设备链或误撤销旧设备。回归授权码、普通刷新、第三方回调和现有注销流程。
