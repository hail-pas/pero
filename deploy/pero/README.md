# Pero Docker 部署

构建机需要 Docker Buildx。生产环境需要 x86_64 Linux、Docker Compose V2、PostgreSQL 18+ 和 Redis。应用通过 host 网络访问存储，现有 Nginx 将生产域名转发到应用端口 `8080`。

反向代理需向 `/sso/register` 和 `/sso/reset-password` 透传 `Authorization`、`X-Pero-Reset-Flow` 和 Cookie，禁用这些路径的响应缓存。访问日志排除认证头、Cookie 和查询串。联调邮件或短信渠道时，验证注册、邀请和密码重置链接在转发后仍保留完整的 `#token=…` 片段。

## GitHub Actions 自动发布

推送到 `main` 会触发 CI 检查。隔离的浏览器业务验收通过后，GitHub Actions 复用已构建前端，构建一次 Linux amd64 镜像，通过 SSH 传到阿里云 ECS。服务器在运行目录持有排他锁，先校验制品、镜像和生产配置，再切换并执行只读验收。运行目录需已完成下文的初始化部署，服务启动时按现有流程执行数据库迁移。涉及迁移的发布必须先登记备份。

### 一次性配置

1. 确认安全组允许发布 runner 连接 SSH 端口。发布账户需要能直接运行 `docker compose`，独占可信的运行目录，能读取 `config/default.toml` 和 `config/production.toml`。服务器需要 Python 3.9+、curl、Docker Compose V2（含 `--wait`）、tar 和 sha256sum，且有足够空间保留归档和镜像。不要在同一主机不同目录重复部署固定容器名；手动调整配置、迁移或维护容器时暂停自动发布。
2. 生成专用 SSH 密钥，将公钥加入服务器发布账户的 `~/.ssh/authorized_keys`。工作流以非交互模式连接，使用无口令的专用密钥。

   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/pero_github_actions -C pero-github-actions -N ''
   ```

3. 在 ECS 控制台或现有可信 SSH 会话中执行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 获取主机指纹。在本地用实际主机和端口生成 `known_hosts`，确认指纹匹配后再存入 GitHub。

   ```bash
   ssh-keyscan -t ed25519 -p 22 ecs.example.com > pero_known_hosts
   ssh-keygen -lf pero_known_hosts
   ```

4. 在 GitHub 仓库的 **Settings → Environments** 创建 `production`，将部署分支限制为 `main`。如果希望全程自动发布，保持审核人为空。在该环境中添加以下配置。

   | 类型 | 名称 | 值 |
   | --- | --- | --- |
   | Variable | `PERO_SSH_HOST` | ECS 公网 IP 或域名，与 `known_hosts` 中的地址一致 |
   | Variable | `PERO_SSH_USER` | ECS 上的发布账户 |
   | Variable | `PERO_SSH_PORT` | SSH 端口，省略时用 `22` |
   | Variable | `PERO_DEPLOY_DIR` | 包含 `compose.yaml`、`.env`、`config/` 和 `logs/` 的绝对路径，例如 `/root/projects/pero/runtime` |
   | Secret | `PERO_SSH_PRIVATE_KEY` | `~/.ssh/pero_github_actions` 的完整内容 |
   | Secret | `PERO_SSH_KNOWN_HOSTS` | 验证过指纹的 `pero_known_hosts` 的完整内容 |

5. 工作流合入 `main` 后会随推送自动触发，也可在 **Actions → Checks → Run workflow** 选择 `main` 手动触发。部署日志位于 **Deploy to Alibaba Cloud ECS** 步骤。

自动发布沿用服务器现有的 `config/` 和 `logs/`。回退和人工发布均使用下文的同一 SSH 入口，不手工拼接文件或直接执行旧镜像。

## 构建与加载

在仓库根目录构建镜像。首次部署、清空重部署或重装配置时，按[服务配置指南](../../services/user-center/config/README.md)准备私有文件，再执行配置打包。

```bash
bash scripts/build-docker-image.sh
bash scripts/package-production-config.sh  # 需要安装生产配置时执行
```

更新现网直接使用下文的 SSH 命令。仅首次安装时手工传送 `deploy/` 下的镜像归档、对应的 `.sha256`、`pero-image.env` 和 `pero/compose.yaml`（保留相对路径）。需要安装配置时，一并传送 `pero-config.tar.gz` 和对应的 `.sha256`。配置包含凭据和私钥，使用 SSH 等受保护的方式传输。

在服务器的发布文件目录校验并加载镜像。

```bash
sha256sum -c pero-user-center-linux-amd64.tar.gz.sha256 &&
  docker load -i pero-user-center-linux-amd64.tar.gz
sha256sum -c pero-config.tar.gz.sha256  # 需要安装生产配置时执行
```

校验通过后选择部署场景。运行目录自行选定，Compose 命令在对应的运行目录执行。

## 初始化部署

初始化需要空 PostgreSQL 库和空的专用 Redis 逻辑库。以下以容器 `postgres`、`redis`、数据库及角色 `pero` / `postgres`、Redis DB 0 为例，按实际配置调整。

只对新建空库执行以下操作；已有环境升级或恢复禁止清库、清 Redis 或重新 bootstrap。

### 安装并初始化

创建数据库。已备好空库时跳过此命令。

```bash
docker exec postgres psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 \
  -c "CREATE DATABASE pero OWNER postgres TEMPLATE template0 ENCODING 'UTF8';"
```

将 `compose.yaml` 放入运行目录，并将 `pero-image.env` 在运行目录下安装为 `.env`，在运行目录解包。权限示例对应容器 UID/GID `10001:10001`。

```bash
tar -xzf ./pero-config.tar.gz &&
  chown -R root:10001 config &&
  find config -type d -exec chmod 750 {} + &&
  find config -type f -exec chmod 640 {} + &&
  install -d -o 10001 -g 10001 -m 750 logs logs/prd &&
  docker compose config --quiet &&
  docker compose run --rm --no-deps -T --entrypoint python3 pero initialize.py
```

看到 `Initialization complete` 后进入启动与验收。初始化失败时先检查错误和数据库状态。

## 更新现有部署

1. **当前版本使用全新的 [001 基线](../../docs/database-migrations.md)。** 自动发布只接受与当前清单匹配的数据库。不同基线不能直接覆盖部署。
2. 备份数据库、配置、加密密钥和镜像，在隔离副本验证能恢复。涉及新迁移时，在服务器运行目录用 `umask 077` 创建或更新 `.pero-backup-ref`（权限 `0600`，仅写入已验收的备份目录编号，1–128 位字母、数字、`_ . : -`；不要填 URL 或凭据）。每次升级前更新编号，人工确认时间点、WAL 和配置配套。脚本会拒绝复用已记录的上次升级编号。迁移尚未提交时，恢复发布也要核对已登记的编号。脚本不创建或证明外部备份。
3. 用可信构建机和同一次构建的文件。使用上表的 SSH 环境变量，保持主机验证。校验和防损坏，不代替受信的构建和发布权限。对新增迁移在隔离副本演练后，再安排停写、排空流量的单实例窗口。
4. 下列命令按情形**任选一条**，均在仓库根执行。互斥冲突立即失败。首次登记要求容器健康、镜像 ID 和标签一致。未通过发布验收的镜像没有可用的回退记录。

```bash
python3 scripts/deploy-docker-over-ssh.py deploy      # 发布或用修复版本向前切换
python3 scripts/deploy-docker-over-ssh.py --check      # 只读检查，未完成切换返回失败
python3 scripts/deploy-docker-over-ssh.py --resume     # 重新校验并完整安装未完成的目标
python3 scripts/deploy-docker-over-ssh.py --rollback   # 中断时恢复最近成功版，否则回到上一版
```

发布使用宿主机网络和固定容器名，不并跑两版。预检只启动不监听端口的镜像内 `migrate --release-check`，使用相同配置与数据库搜索路径，先以 2 秒超时检查 Redis PING，再在只读事务中核对迁移历史。清单完整匹配时还会执行启动时的结构验收；有待执行迁移时，结构验收留到迁移事务内。预检失败不停止服务。切换从停止现有容器开始，重新核对提交后的历史，成对重写文件，再启动目标。迁移提交后不能只回退镜像。回退前、停服后及启动后均要求实际文件名、SHA-256 和目标镜像内清单完全一致，生产配置摘要不得漂移。配置变更应单独备份并用新发布登记，禁止为通过检查临时更换数据库。

镜像检查还在只读事务内用生产 `database.encrypt_key` 解密当前有效签名私钥，在内存中验证公私钥配对，不签发业务令牌、不推进签发记录。验收要求 JWKS 中该 `kid` 唯一，且公钥参数与预检得到的有效签名公钥完全一致。请勿在工单中上传配置、密钥或原始响应。
`.pero-release/state.json` 存最近成功、上一成功和至多一个未完成目标（含 Compose、`.env`、镜像 ID、配置摘要、迁移清单及升级备份引用）；目录 `0700`，文件 `0600`。保留对应 `pero-release:` 镜像标签，清理仅限该专用命名空间；业务文件、原构建标签及外部数据库备份由管理员管理。不要执行镜像全量 prune。断连或异常先用 `--check` 看容器和文件分别匹配哪一版；有未完成记录时不要裸跑 Compose。修复依赖后 `--resume`，或按[恢复决策](../../docs/database-migrations.md#运行环境恢复)处理。失败不会自动降级。

镜像 ID、Compose、`.env` 或配置摘要任一变化，验收通过后都会保留切换前的版本；重复发布完全相同的版本不会挤掉上一版。摘要不能还原生产配置，配置不匹配时禁止回退。若向前修复再次中断，脚本还会暂留实际容器所用的镜像标签，待切换成功后清理。

`/ready` 仍只检查 PostgreSQL 和 Redis。只读验收核对运行镜像、健康状态、已提交历史、Discovery 的 issuer 与端点、JWKS、公有登录页 JSON、HTML 和入口脚本（含 JSON、HTML 与脚本的响应类型）；不代表真实登录或公网代理通过。每个 HTTP 请求最多 3 秒（进程 4 秒），最多 3 轮，退避 1、2 秒，6 项总预算 75 秒。远端从取锁起总计 600 秒，含上传、加载（120 秒）、停服（55 秒）、Compose（150 秒，内部健康等待 120 秒）和复验；SSH 总计 635 秒。阶段日志为累计秒数，超时后可能仍有 Docker 守护进程操作，先核实实际状态再继续。

### 隔离演练

`python3 tests/docker_deploy_test.py ProductionDeployTest` 在临时目录模拟 SSH、Docker、curl，覆盖前置失败、文件中断、提交竞态、回退及复验失败。可用 `PERO_DRILL_TIMINGS=1 python3 tests/docker_deploy_test.py ProductionDeployTest.test_compatible_rollback_after_failed_candidate_and_reused_tag` 记录各阶段用时；模拟不替代真实主机演练。另在独占测试主机、独立 PostgreSQL 18 和 Redis 上初始化测试实例，使用仅指向该主机的 SSH 变量依次发布两个同清单的不同镜像，执行 `--rollback`、`--check` 并记录阶段时间；再用增加迁移的版本确认 `--rollback` 在停服前拒绝。不要在现网演练。

真实业务验收独立运行：按仓库 README 准备专用回环数据库、Redis、前端构建产物和 Chromium，执行 `PERO_BROWSER_TEST=1 cargo test -p user-center --locked --test logout -- --ignored --exact release_acceptance::browser_oauth_roundtrip`。CI 的 `logout` 浏览器测试用临时账号、独立客户端与回调监听器完成登录、同意、PKCE、ID Token 验签、刷新、在线撤销和 SSO 退出，任何阶段失败均阻断部署。

## 启动与验收

```bash
docker compose up -d --no-build --wait --wait-timeout 120 pero
docker compose ps pero
curl -fsS http://127.0.0.1:8080/ready
```

上述手工启动仅用于首次初始化。访问 `/dashboard` 验证管理员登录。首次进入后台需绑定 TOTP 并保存恢复码。

启动失败时只在受控终端查看必要的脱敏日志，不复制配置、HTTP 响应或含凭据的原始日志。
