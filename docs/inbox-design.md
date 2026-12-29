# 站内消息中心

**当前实现**　页面可见时，顶栏铃铛每 30 秒刷新本人未读数。收件箱支持查看、未读筛选、全部已读、归档及恢复。安全变更由服务事务写入，组织邀请和审批决定由数据库触发器写入，限期授权由到期任务生成提醒。数据以 `inbox_messages` 和 `account_messages` 视图为准，采用 UUIDv7 游标和 90 天保留期。列表与操作共用 `/account/messages`，POST 提交 `id` 和 `action=read|read_all|read_snapshot|archive|restore`。摘要只返回计数和账户范围标记。站内到期提醒通过 `user_app_access.inbox_reminded_until` 跟踪已通知的截止时间，和外部通知分开去重。改期后重新判断，恢复到曾通知过的截止时间时复用原消息。无需独立配置。

### 直达与兼容升级

[迁移 004](../services/user-center/migrations/004_application_portal_and_inbox.sql) 记录应用或组织恢复启用、限期资格重新生效的事务。恢复可见的旧提醒或邀请不会被恢复前的“全部已读”误标。升级前打开的签名确认需要刷新，原 `read_all` 表单仍按原语义处理。

- 列表保留 `current`（业务是否仍有效）和 `unread`，增加 `target` 和 `target_id`。仅当前消息提供固定入口：`invitation` → `/account/requests?invitation=<邀请 ID>`，`request` → `/account/requests?request=<原申请 ID>`，`application` → `/account/applications?app=<应用 ID>&reminder=<消息 ID>`。安全事件指向会话、身份、个人资料、改密或账户安全设置。未知类型无入口；已失效事件保留历史，不再返回业务标识、名称和期限。退组后组织申请结果和对应未读数不可见。
- 定位查询只返回当前收件人的原记录，不按名称匹配，不加载其他申请或邀请；不带参数仍为原列表。原页确认接受邀请或申请续期。从提醒申请使用 `reminder_renew`、`reminder_direct` 或 `reminder_join` 并携带 `reminder_id`，旧服务无法误当普通申请；服务端在资格锁内重新核对截止，已改期返回 `409 reminder_changed`。查看列表、定位、已读和归档不会触发办理。已读写入失败时可选“继续查看”，返回时保留原消息筛选与游标。
- 有内容的非归档首页增加 `snapshot`。新页面提交 `action=read_snapshot`、第一条消息 `id`、`snapshot` 及 CSRF。签名绑定会话和游标，有效一小时；失效后刷新再操作。写入同时检查当前可见性、游标和发布事务在列表快照中的可见性，即使更早分配 UUID 的消息较晚提交也保持未读。旧版 `read_all` 不带快照，仍按当前可见性与 UUID 上界处理；新页面遇到旧服务保留旧操作，不根据消息种类猜测记录。
- 铃铛摘要包含未读数及用于核对当前账户的 `inbox_scope`，不含消息内容，不刷新空闲时限。可见页面每 30 秒、重新聚焦和操作后更新；跨标签只发送刷新信号。问号表示未知，临时故障保留同一会话的上次数字并给出警示，恢复后自动更新。
- 迁移 004 在同一事务中对 `inbox_messages`、`tenant_members`、`apps`、`tenants` 和 `user_app_access` 短暂加排他锁，分步增加可空发布事务号和新行默认值，另由触发器记录加入或重新加入组织的事务。旧确认不会误读重新入组后才可见的消息。存量行不改写；保留原消息、已读、归档和去重状态。先完成迁移再切换服务和静态资源；旧二进制拒绝新历史，不混跑。按[迁移恢复步骤](database-migrations.md)优先向前修复，不删除迁移或重置消息。

---

以下为完整设计提案。尚未落地的接口和配置不作为当前接入契约。

登录后的用户可以从个人中心和管理后台的顶栏看到自己的未读消息，了解账户安全变更、组织邀请、申请结果和访问期限。即使用户没有已验证的联系方式或部署未启用外部投递，站内消息也能正常产生。

## 一个完整的办理过程

1. 组织管理员邀请小林加入研发中心。邀请绑定小林的用户 ID。邀请和站内消息同事务提交。有可用渠道时继续发送原来的邮件或短信。
2. 小林看到铃铛增加 1 条未读。展开摘要不会标记已读。点击“查看邀请”后标记该消息已读，并进入“我的申请与邀请”。此时邀请仍为待接受。
3. 小林在原页面确认加入。服务端复核当前用户、邀请人权限、组织状态、名额、截止时间和适用的认证要求。接受成功后再看这条消息，显示“已接受”，不再提供办理按钮。
4. 如果管理员在第 2 步后替换了邀请，旧邀请显示“已失效”。新邀请拥有新的 ID 和独立消息。旧消息不会选择新邀请或替用户确认。

### 与现有模块的分工

| 入口 | 数据和权限 |
| --- | --- |
| 新增 `/account/messages` | 本人收到的事件、已读状态与归档记录。管理员登录时也只看本人的消息 |
| [我的申请与邀请](registration-invitation-design.md) | 保留办理进度、重发、撤回和接受邀请。申请是否仍有效以当前业务记录为准 |
| [我的应用](application-portal-design.md) | 展示当前访问来源、截止与可执行的操作。站内消息中的期限是事件发生时的值 |
| `/dashboard/approvals` 与 `/dashboard/pending-approvals` | 继续按当前管理权限查询待办。管理员失去权限后不能从消息中心看到他人申请、审批理由或待办数 |
| [后台通知投递](../README.md#通知投递运维) | 保留脱敏收件人、失败类型及重试。投递权限不授予读取个人消息的能力 |

首版只允许 Pero 内部服务生成结构化消息。暂不开放用户私信、外部应用发信、富文本、任意跳转地址或全量广播。安全审计、外部通知、登录记录和账户同步保留各自的存储与保留期。

## 事件、收件人和去重

在 `service/inbox.rs` 定义有类型的事件枚举与 `publish(txn, recipient, event)`。调用者负责确定业务事实和收件人，事件实现负责生成稳定去重键、允许保存的字段和目标类型。服务方法只接收已有数据库事务，禁止在业务提交之后另起异步写入。

| 事件 | 收件人与落点 | 生产位置与去重依据 |
| --- | --- | --- |
| `tenant_invitation` | `invitee_id` → 我的申请与邀请 | [tenant::invite](../services/user-center/src/service/tenant.rs) 插入时返回邀请 ID。来自管理页面和租户 API 的操作共用该路径，按邀请 ID 唯一 |
| `app_request_approved`、`app_request_rejected` | 申请人 → 我的申请与邀请 | [application_request::review](../services/user-center/src/service/application_request.rs) 在实际决定及授予成功后，按 `application_access_requests.id` 唯一。区分加入和续期 |
| `tenant_app_approved`、`tenant_app_rejected` | 发起申请的 `requested_by` → 我的申请与邀请 | [tenant_admin](../services/user-center/src/service/tenant_admin.rs) 正常审批及直接开通结清待审的路径，按 `tenant_app_requests.request_id` 唯一。发起人已退出时不发送组织详情 |
| `app_access_expiring` | 资格持有人 → 我的应用 | 复用[到期任务](../services/user-center/src/task/access_expiry.rs)的 24 小时窗口，按应用 ID 和显式合并截止时间唯一 |
| `password_changed`、`password_reset_completed`、`admin_password_reset`、`contact_changed` | 账户本人 → 账户安全 | 本人改密、找回、管理员变更和联系方式确认的成功事务。一次操作一个事件 ID，联系方式变更向旧、新渠道投递时复用同一个 ID |
| `identity_linked`、`identity_unlinked`、`mfa_enabled`、`mfa_changed`、`mfa_recovery`、`sessions_revoked` | 账户本人 → 登录方式、账户安全或设备列表 | 绑定、解绑、验证器变更、恢复和管理员处置的成功事务，使用操作 ID |
| `passkey_added`、`passkey_removed`、`passkeys_reset` | 账户本人 → 通行密钥 | 按 [Passkey 方案](passkey-design.md) 的操作 ID，功能不可见时回到账户安全 |

同一审批决定只发一条结果。用户主动撤回、无审批自助开通、组预览回滚、续期自然关闭均不生成“审批通过”。同一用户对同一应用再次申请会产生新申请 ID。组织邀请按现有 `invitee_id` 定位，禁止根据邮箱或手机号推断归属。无确定账户的注册申请和开户邀请留在原办理流程。

站内消息只记录成功发生的事实。验证码、重置密码链接、开户和邀请令牌、恢复码、一次性密钥、授权码、外部回调载荷不得进入消息。审批理由和用户提交的说明只在原业务页面按权限显示。安全事件不提供“撤销此次更改”之类的直接写操作。

## 存储与事务

### 消息表

新增 `inbox_messages` 和每个收件人一行的 `inbox_heads`，后者按需创建。数据库时间使用 `timestamptz`，输出 RFC3339。前端收到的 bigint 序号使用十进制字符串。

| 字段 | 说明 |
| --- | --- |
| `id uuid PK DEFAULT uuidv7()`、`user_id uuid NOT NULL` | 消息 ID 和收件人，`user_id` 外键引用 `users`，物理删除级联 |
| `seq bigint NOT NULL` | 收件人内部递增序号，唯一约束 `(user_id,seq)`，作为翻页和全部已读的边界 |
| `category text`、`kind text`、`event_key text` | 必填。分类固定为 `security`、`invitation`、`application`。唯一约束 `(user_id,event_key)`，事件键包含命名空间，限 160 字符 |
| `subject_id uuid`、`app_id uuid`、`tenant_id uuid` | 可空的业务引用，按类型校验组合。保留事件时允许业务记录已清理，不靠引用授予权限 |
| `intent text`、`deadline_at timestamptz` | 仅申请或期限类填写。意图限制为 `join` 或 `renew`。应用名、组织名读取时按实时权限解析 |
| `created_at`、`read_at`、`archived_at` | 创建时间必填，后两项可空。约束归档必已读。所有状态时间由服务端写入 |

`inbox_heads(user_id uuid PK → users, last_seq bigint NOT NULL DEFAULT 0)` 与消息同生命周期。索引覆盖收件箱 `(user_id,seq DESC) WHERE archived_at IS NULL`、未读 `(user_id,seq DESC) WHERE read_at IS NULL` 和清理 `(created_at,id)`。归档和分类先复用用户序号索引，以实际查询计划决定是否增补。

### 发布与故障

1. 先按原服务的锁顺序完成业务状态变更和审计，再写消息。对业务事件用“邀请 ID”“申请 ID”“应用 ID 加 UTC 微秒截止”构造键。安全操作在操作边界分配 UUID，所有接收渠道共享该值。重试同一业务操作须沿用同一事件标识，只有真实的新变更才生成新标识。
2. 使用 `INSERT ... ON CONFLICT ... DO UPDATE ... RETURNING last_seq` 在事务中递增收件人序号。取得该行锁后用新语句确认用户未软注销，再插入消息，重复事件用唯一约束忽略。序号允许空洞。多收件人时按用户 UUID 升序锁定，取得序号锁后不再反向锁定业务对象。到期任务先选定并锁定整批资格，随后按收件人顺序写入。
3. 账户注销在 [close_account](../services/user-center/src/service/account_security.rs) 的同一事务内按相同规则确保并锁住序号行，清理本人消息及序号。并发发布须在收件人锁和用户状态复核下完成，若用户已软注销则跳过该收件人，删除本次新建的空序号行，禁止注销后重新留下个人数据。停用账户保留未过保留期的消息，禁止读取。
4. 业务、审计、需要的外部通知入队和站内写入一并提交。首版启用的事件出现数据库写入故障时整笔回滚并返回 503，尤其不能在消息尚未提交时显示审批成功。外部网关发送仍在事务外进行，其超时、重试、过期或取消均不撤销站内消息。消息中心查询失败只影响消息区域。审批、密码重置等业务写入出现连续的站内发布错误时，运维可统一关闭站内消息开关恢复原流程，记录故障时间段和遗漏事件范围。
5. [security::notify](../services/user-center/src/service/security.rs) 会遍历已验证渠道，联系方式变更还会对旧、新接收方分别调用它。站内发布放在上层业务操作完成处，外部发信继续走 [notify::enqueue](../services/user-center/src/service/notify.rs)。禁止从加密 outbox、网关响应或 `notification_deliveries` 反推用户消息。未验证联系方式也能收到安全提醒。

### 到期提醒

现有 `send_reminders` 在没有外部渠道时直接返回，`user_app_access.reminder_id` 还用于投递取消和补发。在同一个 `access_expiry::run` 中单独执行站内提醒批次，入口放在任何渠道可用性判断之外，不修改 `reminder_id`。

- 使用数据库语句时间选择 `now < explicit_until <= now + 24h` 且用户和普通应用启用、未注销、显式资格有效的记录。按截止、应用和用户排序，以 `NOT EXISTS` 排除已通知键后再取 50 行，避免前 50 条阻塞后续任务。复用策略读锁、`FOR UPDATE SKIP LOCKED` 和批次追赶机制。
- 锁定后复查截止和资格，生成 `access-expiry/{app_id}/{utc_microseconds}`。新旧截止不同时区分事件，无需等外部通知送达。提醒记录在到期前不得因为归档或清理被物理删除。
- 按[用户组与临时访问](group-and-temporary-access-design.md)计算合并截止。存在永久显式来源时不提醒。仅组织准入继续有效时文案为“显式访问资格即将到期”，避免断言用户将失去全部空间的访问。
- 例如，直接授权周三结束，组资格周五结束，首次提醒在周四进入窗口时发出。周四完成续期至下周后，旧消息显示“期限已变更”，未读数随即扣除。下一次按新截止独立提醒。任务短暂停止后，只补仍在窗口内的记录。

## 读取和状态变更

每条消息同时有阅读状态和业务状态。未读、已读和归档由本人控制。待办理、已处理、已失效由服务端根据业务对象实时派生。归档时设 `read_at=COALESCE(read_at,now())`，恢复归档仍为已读。首版不提供手动改回未读或永久删除。

| 场景 | 列表和摘要规则 |
| --- | --- |
| 安全事件 | 始终对本人显示。点击进入对应的固定站内页 |
| 组织邀请 | 复用 [received_invitations](../services/user-center/src/service/tenant.rs) 的收件人和状态规则。接受、撤销、替换或过期后保留历史，取消办理按钮并从未读数排除。原记录已清理时用通用文案 |
| 个人或组织审批结果 | 以 `id` 或 `request_id` 精确关联，复用 [for_applicant](../services/user-center/src/service/application_request.rs) 的归属和成员过滤。原申请被下一次申请覆盖时只保留历史结果，不能误指新申请。失去组织成员资格或组织解散时隐藏相关消息和数量 |
| 显式资格提醒 | 只在当前有效截止仍等于消息截止且未到期时可办理。改期、禁止访问、停用或到期后仅显示历史。申请续期资格由目标页单独判断 |

采用同一个按收件人过滤的 SQL 查询片段，为列表、筛选、详情、未读计数与批量已读提供 `visible`、`attention` 和 `target`。未读计数为当前可见、未归档、未读且仍需关注的行数。过时消息显示“已失效”而非未读红点。列表只对当前页批量读取展示信息，禁止每行单独访问数据库。展示名称使用纯文本，生成时间按当前语言和时区格式化。

### 服务端接口

在 `web/account/inbox.rs` 实现并注册到 [account::routes](../services/user-center/src/web/account/mod.rs)。页面使用 `AccountContext`。全部读写以当前用户为条件，不接收目标用户参数。写入使用表单、`csrf_token` 和有效会话，归档与已读无需额外近期认证。业务办理继续经过原页面和服务门禁。

| 方法与地址 | 参数和结果 |
| --- | --- |
| `GET /account/messages` | `box=inbox\|archived`、`category=all\|security\|invitation\|application`、`unread=true/false`、可选 `before`。返回 `AccountMessagesView`，包含 `layout,csrf_token,rows,filters,next_before,unread_count,through` |
| `GET /account/messages/summary` | 仅返回 `{code:0,data:{unread_count,through,latest}}`，最多 5 条未归档且需关注的未读消息。后台轮询使用 `extract_account(state,jar,false)`，禁止延长空闲会话 |
| `POST /account/messages/{id}` | `action=read\|archive\|restore`，按收件人和消息 ID 更新。重复请求保持原时间，越权、隐藏或不存在统一 404 |
| `POST /account/messages/read-all` | 提交确认时的 `through`，只处理本人的当前收件箱，返回影响行数及最新未读数。筛选页面明确显示“全部收件箱标为已读” |

列表按 `seq DESC` 每页 20 条，`before` 为上一页最后一条序号，下一页严格小于该值。首次响应在同一数据库快照中读取 `inbox_heads.last_seq` 作为 `through`，空箱为 0。批量操作拒绝非法、溢出和大于当前序号的值。按 `seq <= through` 更新，重复提交不影响之后到达的消息。单条和批量成功沿用 `json_ok_with_data`。GET 永远不改变已读状态。

行 DTO 仅含 `id,category,kind,created_at,read_at,archived_at,state,params,target`，其中 `params` 按类型提供安全名称、意图和期限。目标使用枚举及允许的业务 ID，前端固定映射到 `/account/requests`、`/account/applications?app={id}`、`/account/security`、`/account/passkeys`、`/account/identities` 或 `/account/sessions`。门户尚未升级时可忽略定位参数。服务端不下发任意 URL。旧客户端遇到未知类型仅显示通用提示，不提供跳转。

## 前端和交互

- 在 `layout.tsx` 的个人和管理工作区共用一个铃铛，未读超过 99 显示“99+”，辅助文本提供准确数值。弹层按时间展示最近未读、分类、相对时间和“全部消息”。管理员审批徽标继续使用独立的 `pending-approvals.ts`。
- 新增 `inbox.tsx`、`use-inbox-summary.ts`，在 `contracts.ts`、`page-content.tsx` 注册页面。使用已有 MUI、`Panel`、`DataList`、`useAction` 和确认弹窗。移动端使用单列，筛选写入地址栏。支持键盘焦点、Esc 关闭和语言即时切换。中英文模板按 `kind` 渲染，未知业务名称回退为通用文案。
- 用户点击消息后展示详情并显式 POST 标记已读。请求失败时提示重试，不假装已读，仍可从固定入口办理。查看列表、预取和浏览器返回均不触发业务写入。归档和恢复后刷新当前页，最后一条移走时回到上一页。
- 参考[待办刷新](../frontend/src/pending-approvals.ts)，可见时每 30 秒轮询，重新获得焦点、完成变更时立即刷新。隐藏时暂停，同一工作区只保留一个请求。多标签只广播“重新拉取”信号，不广播内容。会话切换、退出、401/403 或 `redirect` 立即清空缓存并中止旧请求。短暂 503 保留同一会话的最近结果并标为暂不可用，初次失败不显示虚假零值。
- 认证、恢复、授权同意页和匿名首页不查询消息。所有返回使用 `no-store`，浏览器不持久化正文。门户可复用同一摘要，消息接口失败不妨碍打开应用。

## 发布与验收

拟增加 `[inbox].enabled` 和 `retention.inbox_message_days`，首发默认关闭，保留期默认 90 天，设置 0 停止定期清理。按[迁移规则](database-migrations.md)创建表、索引并更新 `verify.sql`。先升级所有写入实例，再同时打开生产和读取。仅处理生效后的事件及仍处于提醒窗口的资格，不解密历史通知做回填。关闭开关停止发布、轮询和提醒，保留原业务入口、已存记录及注销清理。

[清理任务](../services/user-center/src/task/cleanup.rs)按 `created_at,id` 分批清除超过保留期且已结束办理的消息，保留未到期邀请和有效提醒到其截止。序号不回收。观察按类型统计的写入量、重复量、失败、提醒延迟、摘要耗时和清理积压。日志只保留请求编号、类型、错误类别和耗时，禁止记录消息内容及收件人资料。

| 验收 | 预期 |
| --- | --- |
| 无邮件短信、同一事件同时投递两个渠道、外部投递反复重试 | 每个收件人始终只有一条对应消息。外部重试不会恢复已读或归档状态 |
| 两个管理员并发审批、授权变更回滚、申请再次提交 | 只有提交成功的决定产生消息。新旧申请 ID 相互独立 |
| 组织邀请换人、撤回、过期、成员退出、账号改名或注销 | 旧入口无法办理，跨账户读取和写入均失败，名称与数量不泄露 |
| 多来源截止、改期、50 条以上积压、多实例并发 | 最晚显式截止正确、无重复或饥饿，旧提醒不误导用户 |
| 全部已读与新消息并发、翻页及多标签切换 | 新消息仍未读，游标无重复，旧账号响应不能覆盖新账号 |
| 专用 PostgreSQL 18、Redis 和真实浏览器 | 检查事务、索引、空闲过期、恢复门禁、CSRF、语言、键盘操作、网关故障及开关回退。另用前端 fixture 覆盖空列表与错误状态 |
