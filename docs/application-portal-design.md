# 应用门户增强

**当前实现**　登录默认进入 `/account/applications`。`AdmissionView` 统一分页，使用 `page`（从 1 开始，每页 24 条，`has_next`）、`tab=all|active|available|pending|favorites|recent`、`q`（名称、标识、描述，字面搜索最多 100 字）、`category`（分类 UUID 或 `none`）。按名称、ID 排序，最近打开优先按时间倒排。目录仅包含启用的普通应用。`app` 指定 UUID 时独立返回 `selected_app` 和可用空间，不受当前分页和筛选限制。来自消息的 `reminder` 还须与本人当前提醒一致。

- 在选中应用的详情返回本人空间的 `guidance`，并支持来源邀请和已批准申请的继续入口。查看详情不创建资格，首次进入仍由 OAuth 决策。详见[访问指引](access-and-governance.md#1-从邀请申请到登录)。
- 在应用详情管理申请、临时访问、续期、撤回、个人应用 MFA 和退出。待审不取消有效资格。需要审批时，已关闭的申请等待 10 秒，被拒的申请等待 5 分钟。详情返回 `request_retry_at` 并在到期时刷新。提醒使用合并后的有效显式截止，未来 24 小时内显示；仍有已激活且有效的组织来源时单独说明。注销账户在账户安全页。
- 分页结果的 `observed_at` 是数据库读取目录的时间。可见页面按此时间安排公告、申请和资格的下一次刷新；隐藏时暂停，重新可见时读取当前页面。自动刷新的目录请求带 `X-Pero-Portal-Refresh: 1`，仍验证当前登录，但不延长空闲期限。主动访问、搜索和翻页照常记录活动。
- `POST /account/applications/{id}/preferences` 支持 `action=favorite|unfavorite`、`save_space`（附 `tenant_id`）、`clear_space`。`POST /account/applications/{id}/open` 仅接受 CSRF、可选 `tenant_id` 与 `remember=true`。原生表单返回 303；JSON 请求返回 `redirect`。首次组织开通仍走业务应用原 OAuth 流程，不在门户隐式开通。历史独立限时写入，失败不影响已确认跳转。
- 目录仅展示已校验的入口域名。未绑定时打开主页，保留路径和查询，不追加身份或空间。主页查询和片段不得含授权码、令牌、客户端密钥等凭据。超管通过应用详情 → 门户设置绑定同一应用支持授权码、启用且已登记 HTTPS `login_uri` 的用户客户端；先确认业务系统支持 `tenant_id` 并能在已有本地会话时重新发起授权。绑定后仅超管可修改该客户端的 `login_uri`，其他字段沿用原客户端权限。绑定失效停止跳转，修复客户端或显式切换回主页后再打开。
- `user_portal_spaces` 独立于收藏、近 30 天历史。空间不可用时须重选或清除，物理删除空间保留待重选记录。明确禁止、退出应用和注销清理空间偏好。
- 超级管理员在「应用管理 → 应用分类」维护分类（`/dashboard/portal/categories`），最多 200 个，名称 1–40 字。应用管理和我的应用均显示启用的分类名。停用后显示为未分类，重新启用可恢复原关联。删除分类会解除关联。
- 新建应用或以 `apps.manage` 权限编辑应用时，可选择一个启用的分类。应用名称最多 512 个字符，确保多字节名称也可以按名称和 ID 建立目录索引。超级管理员也可在下拉框旁直接新建分类。应用资料与分类选择一次保存。省略 `category_id` 保留原关联，空字符串解除关联，提交时始终携带表单返回的 `portal_revision`。
- 应用详情的「门户设置」用于配置登录入口和最多 300 字的纯文本公告。`/dashboard/apps/{id}/portal` 只保存公告与启动配置。分类由应用资料表单维护。起止为带时区的 RFC3339，按服务端时间左闭右开，提交时始终传入 `notice`、`notice_from` 和 `notice_until`，三项同时为空表示撤下公告。写入携带 `revision` 和 CSRF 并复核近期认证、MFA，冲突返回 409，刷新核对后重试。以上配置不更新令牌版本。
- 选择空间登录客户端时，表单同时提交 `launch_client_id` 和页面展示的 `expected_login_uri`。服务端在配置锁内核对地址，地址已变化时返回 409，刷新并重新核对后保存。跳转只使用数据库登记的地址。应用主页变更审计省略查询参数和片段。
- 客户端与服务端使用同一页面契约。应用卡片只提供域名，启动一律提交表单，由服务端复核当前权限和目标地址。

---

以下为完整设计提案。尚未落地的接口和配置不作为当前接入契约。

在现有 `/account/applications` 上提供收藏、最近打开、分类检索、按应用记忆常用空间及维护公告。访问资格、申请、续期、个人 MFA 和退出操作继续使用原流程。业务应用仍负责登录回调、业务角色和数据隔离。

## 从现有页面演进

改造前，应用页面将同一批应用分别展示为“已开通的应用”和“应用访问资格”。[当前查询](../services/user-center/src/web/account/admission.rs)加载所有启用的普通应用，联接注册策略、当前申请和有效访问资格。前端在已开通列表中本地搜索，按 `homepage_url` 打开业务站点。

增强后保留原 URL、`AdmissionView`、首页入口和登录后的默认落点。把打开、查看来源和管理资格集中到同一个应用详情中。每个分区按应用 ID 去重。个人中心入口不依赖 `UserLayout.has_visible_apps`，该字段表达管理后台的应用读取权限。

### 页面结构

| 区域 | 内容与操作 |
| --- | --- |
| 页头 | “我的应用”、跨目录搜索、类别筛选、“我的申请与邀请”。显示本人待接受邀请和即将到期数量，点击进入对应列表 |
| 常用入口 | “我的收藏”按用户指定顺序显示，最多 24 个。“最近打开”按最近一次从门户发起跳转显示前 6 个，和收藏重复时继续向后补足。空分区收起 |
| 应用目录 | “已开通”“可申请”“待审批”“全部应用”四个筛选项，显示各自命中数。支持卡片和紧凑列表。首次无任何资格时默认进入全部应用 |
| 详情面板 | 名称、描述、分类、标签、维护公告、可用空间、资格来源与期限、当前申请、访问操作和 MFA 设置。危险操作单独分组，保留退出确认 |
| 账户操作 | 保留现有注销账户入口、用户名确认和近期认证。将其放在目录之后独立的账户设置区域，避免与“退出应用”混淆 |

无筛选时展示常用入口。有搜索、类别或标签时收起常用入口，筛选整个对应目录。卡片的主操作只有一个，收藏、详情使用独立按钮。支持拖拽排序、键盘上下移动和移动端菜单，移动后播报新位置。卡片没有嵌套的可点击链接。Logo 缺失、加载失败或被 CSP 拦截时回退到应用首字，应用名和状态始终可读。

打开详情使用 `?app={uuid}`，允许从[站内消息](inbox-design.md)或申请记录直达。服务端独立读取该应用，不要求它恰好在当前页。关闭恢复之前的关键词、分页、滚动和焦点。目标不可见时统一提示“当前应用不可用”，其他目录仍可使用。

### 两个使用例子

**已开通但有待办。** 小林通过研发组获得知识库访问资格，还提交了独立临时授权申请。知识库同时符合“已开通”和“待审批”，在“全部应用”只显示一次。主操作保留“打开”，详情可撤回那条申请。组到期时重新判断其余来源，不能因为曾经收藏就继续打开。

**多个空间。** 小林有个人空间和两个组织。某客户端支持 `tenant_id`，用户为该应用记住组织甲。退出组织甲后再次点击，门户提示“常用空间已不可用，请重新选择”。即使只剩组织乙，也要让用户确认，避免在用户不知情的情况下切换数据范围。

## 资格、状态与操作

### 统一判断

将 `web/account/admission.rs` 中用于展示的查询抽到 `service/applications/portal/mod.rs`。在同一数据库快照下先确定目录范围，再计算资格、申请、空间、配置和个人偏好。结果用于组织页面，所有业务写入及 OAuth 请求继续在各自事务内复核。

1. 基础范围保持 `apps.status='active' AND NOT apps.system`。站内消息、收藏、历史、搜索建议和计数都无法扩大范围。超级管理员在个人门户也遵循相同条件。
2. 使用 `effective_user_app_access` 和 `pero_access_summary(u,false)` 得到实时状态、直接来源、匿名的组来源、组织自动准入与合并截止。沿用[用户组和临时访问规则](group-and-temporary-access-design.md)，不向普通用户披露组名。系统按数据库语句时间判断过期，不等待后台清理。
3. 复用 [application_request](../services/user-center/src/service/admission/application_request.rs) 中的准入模式、域名、紧急停止、申请期限和冷却规则，获取 `current_app_requests`。仅返回本人可理解的错误码和可用动作，不返回域名白名单、其他申请人的资料。
4. 按 [tenant_context](../services/user-center/src/service/organizations/tenant_context.rs) 的实际空间查询检查用户、租户、成员、应用模式、组织准入以及激活的应用来源。目录批量判断是否存在可用空间，打开详情才加载具体名单。禁止在循环中为每张卡片发起独立查询。
5. 应用访问资格和可用空间分开展示。组织专用应用即使已有显式资格，也可能暂时没有符合条件的组织。未激活的组织自动准入只能由现有交互式 OAuth 流程开通。浏览目录、收藏和更改偏好均不调用 `ensure_oauth_app_access`。

| 实时情况 | 页面和处理 |
| --- | --- |
| 应用停用、系统应用、已删除 | 不进入目录和统计。直接访问详情、变更偏好或打开均返回 404 |
| 明确禁止或本人主动退出，即 `disabled + explicit` | 全部应用中标记“访问已停用”，仅提示联系管理员。不能通过自助申请、收藏或组织自动准入恢复 |
| 直接或组资格有效，存在可访问空间 | 已开通，可打开、收藏、查看来源和管理 MFA。有限期直接授权按策略显示续期，仅组资格可申请独立临时授权 |
| 显式资格过期，仍有已激活的有效组织来源 | 保留已开通状态，仅返回可访问的组织。个人默认空间失效时要求重选。显示“仅组织空间” |
| 具备显式资格但无可用空间 | 保留资格说明和管理操作，禁用打开。引导查看组织或联系组织 Owner |
| 无有效资格，但现有交互式 OAuth 可以首次激活组织来源 | 提供“通过组织登录”入口，明确仍须业务应用发起授权。启用前不计已开通、不产生隐式个人授权 |
| 无有效来源且可自助申请 | 区分“立即开通”和“申请访问”。域名不符、缺验证或冷却中给出补救入口。组织专用应用引导至组织管理 |
| 存在待审申请或续期 | 显示意图、申请期限、撤回入口。不得因待审屏蔽现有的有效资格。已批准的历史记录不保证当前可用 |
| 缺少主页或指定客户端失效 | 保留详情、申请和资格管理，提示联系管理员修复入口，不使用任意回调地址替代 |

“已开通”依据有效资格，“可申请”依据当前可发起的首次个人准入，“待审批”依据本人当前待审申请，三者可交叉。续期和独立申请放在详情。分类及标签计数应用同样的可见性约束。超管初次自动开通仅沿用原 OAuth 交互，不作为门户特权。

原 `POST /account/applications/{id}` 的 `join`、`direct`、`renew`、`withdraw`、`leave` 及 `/{id}/mfa` 保持不变。申请使用 `requested_until` 和 `request_note`，撤回必须带当前 `request_id`。申请期限与显式合并截止分别标注。保留无验证器时的设置引导，变更个人应用 MFA 沿用近期认证与授权撤销。成功后重新请求当前视图。

## 打开应用与默认空间

在应用管理中增加“门户入口”配置。缺少配置的存量应用默认使用主页。每个应用至多指定一个登录客户端，防止从多个客户端随意挑选。配置时展示目标域名和入口方式，用户打开前也能查看域名。

| 入口模式 | 打开行为 |
| --- | --- |
| `homepage` | 由服务端重新读取并按现有 `validate_public_http_url` 校验 `apps.homepage_url`，原样跳转。保留已有查询和路径，不附加租户或凭据。空间选择由应用登录流程处理 |
| `client_login` | 仅允许属于该应用、启用、支持授权码和已配置合法 HTTPS `login_uri` 的客户端。管理员确认业务入口能处理 `tenant_id`。复用 [client_login_target](../services/user-center/src/web/login_flow.rs) 构造地址 |

### 指定空间的流程

1. 用户选择“打开”。若配置为 `client_login`，服务端仅向具备资格的本人返回当前可用空间。无默认且仅一个可选空间时可直接打开。多个空间时显示选择器和“下次使用此空间”。明确选择其他空间只影响本次，除非重新勾选记住。
2. `POST /account/applications/{id}/open` 只接收应用路径 ID、CSRF、可选空间 ID 及记忆意图。服务端重读应用、入口和当前资格。指定空间必须通过 `tenant_context::active`，传入无权访问的空间时不返回其名称。默认空间失效时清除旧空间 ID 并设置待重选标记。仅在用户显式确认新空间或主动清空偏好后解除标记，不能因清理任务提前删掉旧值而自动切换。主页模式拒绝附加指定空间。
3. 尚未激活的组织首登单独标识为 `intent=organization_login`。复用 `tenant_context::auto_eligible`，排除明确禁止、平台紧急停止或没有合格组织的账户。此时只启动已登记的应用入口，不保存默认空间，不以候选组织列表推断已有资格，不发起后台代登录。由业务应用创建新的 OAuth 请求并完成空间选择。
4. 业务应用按照[租户接入协议](tenant-integration.md)生成新的 state、nonce 和 PKCE 参数。应用已有其他租户的本地会话时，也必须为目标空间重新授权。以验证后的令牌中 `tenant_id` 为准。请求的空间与返回空间不一致时业务应用终止切换并提示用户。门户不向地址添加 Token、授权码、用户标识或会话标识。
5. 成功解析目标后浏览器作顶层导航。默认沿用“新标签打开”，使用原生 POST 表单、`target="_blank"` 和 `rel="noopener noreferrer"`，由服务端返回 303。HTML 模式下需重选或发生错误时回到固定的门户详情页，只带白名单错误码。使用 JSON 的同页导航走现有 `{redirect}` 协议。前端不跨域 fetch，不把第三方地址作为可回传的参数。

仅向已校验目标跳转。禁止客户端提交 `url`、`redirect_uri` 或替换 `client_id`。指定的客户端停用、移除或地址失效时停止该入口，管理员显式改为主页后才重新使用主页。展示维护公告不影响访问控制。页面打开后即使发生资格撤销，最终授权、令牌和在线校验仍依赖原服务，门户成功跳转不代表业务系统登录成功。

## 个人偏好和使用记录

### 收藏与排序

- 收藏和默认空间按账户及应用保存，跨设备同步。已开通的普通应用才能加入收藏。取消收藏不会退出应用。失去资格、应用停用时即时隐藏收藏，重获资格后不自动恢复已清理的偏好。
- 收藏时追加到末尾。调整顺序提交完整有效收藏 ID 数组及 `revision`，不允许重复、越权、遗漏或超出 24 个。仅在无筛选的收藏区允许排序。服务端按提交顺序一次写完。版本或可见集合变化返回 409，前端撤销本地预览并重新加载。
- 用户主动退出应用或被明确禁止时，在原事务内清理相应收藏、默认空间和个人打开历史。组到期、组织变更或停用时不依赖额外的大规模同步写入。读取时即时过滤，偏好操作在锁内先处理失效项，清理任务再分批删除旧项并保留待重选标记。短暂停用期间恢复且偏好尚未清理时可保留原收藏，仍须复核当前资格。

### 最近打开与频率

“最近打开”只统计用户通过门户成功解析目标并发起的跳转。授权码兑换、令牌刷新、第三方直接登录、接入诊断、爬虫预取和卡片曝光均不计入。页面按最近打开时间排序，也可以选择“近 30 天常用”按打开次数、最后打开时间、应用 ID 排序。统计仅供本人，不作为业务应用的活跃用户数据。

按用户、应用、UTC 日期聚合，展示最近 30 个 UTC 自然日。单个用户对同一应用 30 秒内的重复提交仅计一次，在用户偏好行锁内用服务端时间与最近一次计数比较，包括首次并发创建和跨午夜。默认只展示仍有有效资格的应用。用户可关闭个人历史记录或清空历史，关闭时同步清空，收藏和默认空间不受影响。清空与记录按同一用户锁串行。历史写入使用独立短事务，失败仅记录脱敏错误，不阻断已校验的跳转。用户明确要求保存默认空间但保存失败时必须提示，不宣称保存成功。

## 平台配置与数据模型

新增表采用 UUID、`timestamptz` 和数据库约束，引用用户和应用的关系物理删除级联。配置与资格分开维护，禁止因调整分类、收藏或公告推进令牌版本。

| 表 | 主要字段和约束 |
| --- | --- |
| `portal_categories` | `id`、唯一 `code citext`、`name`、`position`、`enabled`、`revision`。未配置或已停用归到虚拟“未分类”。名称 1–40 字符 |
| `app_portal_settings` | `app_id PK`、`category_id`、`tags text[]`、`launch_mode`、`launch_client_id`、`notice`、`notice_from`、`notice_until`、`revision`。主页模式无客户端，客户端模式必须指定同应用的客户端 |
| `user_portal_settings` | `user_id PK`、`revision bigint`、`view_mode=grid/list`、`history_enabled`。无记录时按卡片模式、开启个人历史、版本 0 读取 |
| `user_portal_apps` | `(user_id,app_id) PK`、可空的 `favorite_position`、`default_tenant_id`、布尔值 `space_reselection_required`、`updated_at`。收藏位置限 1–24，`UNIQUE(user_id,favorite_position) DEFERRABLE`。两项均空且无需重选时删除行 |
| `portal_daily_opens` | `(user_id,app_id,day) PK`、`open_count`、`last_opened_at`。索引 `(user_id,last_opened_at DESC,app_id)` 和 `(day,user_id,app_id)` 用于最近排序和过期清理 |

- 以 `oauth_clients(id,app_id)` 的联合唯一键约束入口归属，新增前检查现有索引。被引用的客户端需先解除配置才能物理删除。允许直接停用，停用立即阻断该入口。默认空间外键仅保证对象存在，仍需校验有效成员关系。服务端按用户在偏好行上串行化更新，使用可延迟唯一约束交换收藏位置。
- 授权路径先按现有应用、资格、账户及会话的次序加锁，最后处理偏好。排序、历史等独立写入先在事务内校验并锁定有效账户和会话，再按需创建并锁定偏好行，用普通查询重新检查有效集合，不反向获取授权写锁。历史计数不增加用户偏好版本。账户注销在 [close_account](../services/user-center/src/service/accounts/account_security.rs) 中显式删除三张用户表的记录，历史落库前再次排除已注销及已失去资格用户。
- 一应用一个分类，最多 8 个标签，每个 1–24 字符，去空白、去重，按纯文本展示。公告最多 300 字，必须同时有起止时间且开始早于结束，按 `from <= now < until` 显示。不得包含可执行 HTML。管理界面提醒公告可被目录内所有登录用户看到，不填写内部故障细节。
- 首版维护公告只在对应应用显示，不群发站内消息。停用应用仍需原管理权限和确认。分类名、标签、公告等管理员输入保持原文，界面状态、时间、筛选项提供中英文。

### 管理入口

| 路由 | 权限和操作 |
| --- | --- |
| `GET /dashboard/portal/categories`、同路径 POST | 超级管理员维护分类、启停和排序。删除前提示受影响应用数，确认后将引用置空，以“未分类”展示 |
| `GET /dashboard/apps/{id}` | 沿用 `apps.read`。应用详情增加门户预览和配置摘要，无权读取客户端的管理员只看到入口类型及可用状态 |
| `POST /dashboard/apps/{id}/portal` | `apps.manage` 可改目标普通应用的分类、标签和公告。入口模式和绑定客户端仅超级管理员可改。对普通管理员提交的受保护字段明确拒绝 |

复用 [AdminContext](../services/user-center/src/web/dashboard/guard.rs)、[permissions::authorize](../services/user-center/src/service/administration/permissions.rs)、应用范围检查、近期认证、CSRF 和后台写审计。配置更新须提交 `revision`，在事务内复核应用与客户端状态。审计保留分类 ID、标签数量、公告时间、入口模式及受影响对象 ID，不记录完整 URL、公告原文或个人搜索和访问明细。门户偏好不授予新的后台权限。

## 个人端接口与前端落点

页面仍由 [account::routes](../services/user-center/src/web/account/mod.rs) 提供。所有写操作使用 `AccountContext`、表单和 `csrf_token`，偏好不要求额外再认证。时间以 RFC3339 传输。列表参数由服务端校验，布尔值使用 `true/false`。新增写路由的认证回跳统一返回 `/account/applications`，禁止把 POST 当作 GET 重放。

| 方法与地址 | 契约 |
| --- | --- |
| `GET /account/applications` | `tab=active\|available\|pending\|all`、`q`、`category`、`tag`、`sort=name\|frequent`、`page`、`app`。扩展 `AdmissionView` |
| `GET /account/applications/{id}/spaces` | 返回 `{code:0,data:{rows,default_tenant_id,space_reselection_required}}`，仅包含本人对此应用当前可用的空间 ID、名称和类型。配置为主页时不提供空间选择 |
| `POST /account/applications/{id}/open` | `intent=open\|organization_login`、可选 `tenant_id`、`remember`。保存默认空间时携带偏好版本。跳转契约见上文 |
| `POST /account/applications/{id}/preferences` | `action=favorite\|unfavorite\|clear_space`、`revision`。操作目标明确，重复加入同一应用不产生多条收藏 |
| `POST /account/applications/preferences` | `action=reorder\|view\|history\|clear_history`、`revision`，按操作提交 JSON 编码的 `app_ids`、`view_mode` 或 `history_enabled` |

`AdmissionView` 保留 `layout,csrf_token,username,mfa_enabled,rows`，增加 `filters,page,total_pages,counts,categories,favorites,recent,preferences,selected_app`。行保留原资格与申请字段，扩展 `category,tags,notice,is_favorite,launch_mode,launch_state,allowed_actions,last_opened_at,open_count`。`launch_state` 枚举为 `ready`、`select_space`、`organization_login`、`no_space`、`missing_entry` 或 `unavailable`。服务端计算 `allowed_actions` 与不可用原因，前端不得反推授权。个人偏好变更返回新版本并刷新相关区块。新增 `portal_revision_conflict`、`portal_space_changed` 对应 409，非法输入返回 400，无权限返回 403，不可见资源返回 404，依赖失败返回 503。

关键词最多 100 字符，去首尾空格，按名称、标识、描述、标签做不区分大小写的字面匹配，参数化查询并转义通配符。每页 24 个，默认按名称、ID 排序，排序和计数均在分页前完成。收藏、最近、当前页及指定详情合并应用 ID 后批量获取来源摘要，使用同一可见性规则。空搜索、筛选无结果、暂无资格、加载失败分别展示，不把依赖错误当成空数据。

在[应用门户](../frontend/src/features/applications/application-portal.tsx)拆出目录、收藏区和详情组件，复用[资格来源](../frontend/src/features/access/sources.tsx)和[期限字段](../frontend/src/features/access/fields.ts)。更新页面契约、页面分发、管理详情、应用表单及语言目录。搜索延迟 250 毫秒并取消过期请求，切换账号立即清空本地数据。沿用 MUI 主题、列表、确认弹窗和移动端断点。窗口重新获得焦点、资格到期、公告开始或结束以及操作完成时刷新页面数据，保留尚未提交的申请内容。

门户待办按 [received_invitations](../services/user-center/src/service/organizations/tenant/invitation.rs) 的待接受状态和资格查询的未来 24 小时显式截止计算。站内消息角标由[消息中心](inbox-design.md)独立提供。标记消息已读、归档均不改变业务待办数。消息模块未启用或暂时不可用时保留“我的申请与邀请”。

## 上线与验收

1. 用[数据库基线](database-migrations.md)初始化，确认应用默认未分类、无公告，未绑定客户端时仅能打开校验通过的主页。
2. 验证目录分页、按条件搜索、跨页定位、重选空间和消息提醒。直接访问和刷新使用相同查询契约。
3. 通过应用启动表单验证回调和租户切换。仅成功校验的目标可写入最近打开记录。
4. [清理任务](../services/user-center/src/task/cleanup.rs)移除 30 天窗口外的访问时间并保留收藏。观察列表延迟、入口失败及清理积压。

| 验收层次 | 关键场景 |
| --- | --- |
| Rust 与专用 PostgreSQL 18 | 混合来源、自然过期未清理、只有组织来源、明确禁止、紧急停止、申请冷却、普通管理员越权、分类删除和客户端归属 |
| 并发与隐私 | 双标签排序冲突、同时移除收藏和授权、跨午夜去重、历史开关与并发打开、账户注销时清理。个人偏好和统计不能被其他账户读取 |
| 真实 OAuth 与租户应用 | 主页兼容、多客户端、首次组织开通、默认租户被移除、目标空间与原 Cookie 不同、变更 MFA、回调拒绝与在线撤销。使用[租户应用模板](../examples/tenant-app/README.md)验证完整链路 |
| 浏览器 | 新标签跳转、移动端筛选、键盘排序、深链详情、无主页、图片加载失败、双语、依赖故障、原有临时授权和注销流程 |
| 查询性能 | 用大量启用应用、多个组织和用户组做 `EXPLAIN (ANALYZE, BUFFERS)`。检查列表和统计无逐应用查询，分页顺序稳定，历史记录失败不阻断导航 |
