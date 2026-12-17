# 数据库迁移与失败恢复

服务启动、首次初始化（bootstrap）和独立 `migrate` 工具共用 Rust 迁移器。迁移 SQL 和验收规则编译进发布二进制。服务和 bootstrap 使用环境配置中的数据库连接，独立工具通过 `DATABASE_URL` 连接。源码目录可用 `scripts/migrate.sh` 调用当前版本的迁移工具。

## 启动流程

1. 连接数据库后启动事务并获取迁移锁，检查 PostgreSQL 版本是否为 18 或以上。
2. 核对 `schema_migrations`。已应用的文件名必须依次匹配发布版本开头的迁移，且每个文件的 SHA-256 必须一致。
3. 按文件名顺序执行所有未应用迁移，与版本记录一同写入当前事务。
4. 按 `verify.sql` 检查必要表和字段、关键唯一索引、约束、注销和通知触发器、pgcrypto 及种子数据。每次启动均执行验收。
5. 提交成功后，服务绑定 HTTP 端口并启动后台任务。`/ready` 检查数据库和 Redis 的运行状态。

锁等待上限为 60 秒，SQL 语句超时为 120 秒。并行启动的副本串行执行检查，后续副本确认历史后跳过已应用迁移。发版验收仍需覆盖业务登录和实际应用接入。

## 初始基线与后续升级

首次部署在空库按序执行全部迁移。`001_init.sql` 包含组织邀请、用户组和限期授权。[002_account_portal_and_oauth_grants.sql](../services/user-center/migrations/002_account_portal_and_oauth_grants.sql) 增加通行密钥、站内消息、应用偏好、服务客户端与撤销记录、设备授权与会话类型、首次登录自动开通策略。空库完成迁移后，全局注册策略为仅限邀请（`invite_only`），应用列表为空。bootstrap 随后创建本地身份源、签名密钥和首个超级管理员。

已有 001 的数据库启动时自动应用 002，无需重建。现有客户端用途为 `user`，存量会话类型为 `browser`，自动开通默认关闭。

基线将 `pgcrypto` 和 `citext` 安装在数据库的 `public` schema，应用表位于当前 schema。使用自定义 `search_path` 时，将应用 schema 放在 `public` 之前。

首次发布后保留已发布文件及其校验和。后续结构变更从 `003` 起按三位编号递增，并同步更新 [数据库验收规则](../services/user-center/src/db/verify.sql)。构建自动收集 `migrations/*.sql`，发布前在专用测试库验证。迁移文件仅包含可在迁移事务中执行的 SQL，大规模维护或独立事务操作单独安排。

## 验收失败与恢复

### 开发库已执行过早期 002

本次 002 在发布前同时变更了文件名和 SQL。执行过早期 002 的开发库会在核对历史时停止。只验证新版本时，请另建空库。需要保留数据时，按下节在备份副本上比较结构并演练补迁，重点核对设备码摘要从十六进制文本到 32 字节的转换、门户空记录、授权视图与消息约束。仅更改历史表的版本或校验和会遗漏实际结构变更。不要删除历史记录重跑建表语句。

### 首发前保留本地开发数据

开发库运行过早期基线时，先用 `pg_dump -Fc` 完整备份，并用 `pg_restore` 将备份恢复到临时库。另建空库执行当前基线，用同一版本的 `pg_dump --schema-only --no-owner --no-privileges` 比较业务结构，单独核对 `schema_migrations` 和受种子数据变更影响的记录。

根据实际差异在备份副本上演练补迁。补迁事务先取得与迁移器相同的事务锁，核对原迁移历史和校验和，再补齐缺失结构与数据、执行 `verify.sql`，最后将历史对齐到实际已完成的各迁移文件名及其 SHA-256。确认副本与空库基线的业务结构一致后，在目标开发库执行同一事务，并通过 `scripts/migrate.sh` 复验。

### 本地 `make dev` 提示 history/checksum mismatch

如果出现 `Migration history/checksum mismatch at 001_init.sql`，先确认 `local.toml` 指向的数据库及其迁移历史。需要保留开发数据时按上一节处理。若只需验证首次部署，可保留原库，另建空库：

```bash
# 将 pero 替换为 local.toml 中的数据库角色；新库名必须尚未存在。
createdb --owner=pero pero_dev_v2
cp -p services/user-center/config/local.toml services/user-center/config/local.toml.before-baseline
# 编辑 local.toml，仅将 database.url 中的库名改为 pero_dev_v2，保留连接凭据和加密密钥。
# 确认 bootstrap.toml 与 config/keys 已就绪，再初始化这个新库。
make bootstrap
make dev
```

新库的管理员使用 `bootstrap.toml` 中的凭据。旧库用户、OAuth 客户端和业务数据需显式导入。恢复旧环境时，使用备份配置和与旧迁移历史匹配的软件版本。保留 `schema_migrations` 及其校验和。

### 运行环境恢复

SQL、历史核对或验收失败时，当前事务回滚，进程以失败状态退出。执行 `docker compose logs --tail=100 pero` 查看原因。数据库权限、锁冲突或配置问题修复后可重启，迁移器会重新核对并重试。

升级前保存数据库备份及配套镜像和配置。回退时核对目标镜像的迁移历史。如果新版本已提交旧镜像无法识别的迁移，恢复与旧版本匹配的数据库备份后再启动，并处理备份后的业务写入。部署操作见 [Linux Docker 部署指南](../deploy/pero/README.md)。

## 验证

[迁移测试](../tests/migrations_test.sh) 在专用数据库的隔离 schema 验证首次迁移、并发启动和重复执行，并检查校验和不匹配、未知版本、设备轮询字段或清理索引缺失和停用安全触发器时的失败行为。[Rust 迁移回归](../services/user-center/src/db/migrate.rs) 覆盖 SQL 或验收失败后的事务回滚，以及修复后重试。
