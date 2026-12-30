# Pero Docker 部署

构建机需要 Docker Buildx。生产环境需要 x86_64 Linux、Docker Compose V2、PostgreSQL 18+ 和 Redis。应用通过 host 网络访问存储，现有 Nginx 将生产域名转发到应用端口 `8080`。

反向代理需向 `/sso/register` 和 `/sso/reset-password` 透传 `Authorization`、`X-Pero-Reset-Flow` 和 Cookie，禁用这些路径的响应缓存。访问日志排除认证头、Cookie 和查询串。联调邮件或短信渠道时，验证注册、邀请和密码重置链接在转发后仍保留完整的 `#token=…` 片段。

## GitHub Actions 自动发布

推送到 `main` 会触发 CI。检查通过后，GitHub Actions 构建 Linux amd64 镜像并通过 SSH 发送发布包。服务器根据项目密钥执行固定命令 `github-action-deploy pero`，校验并加载镜像，使用服务器上的 `compose.yaml` 启动服务，等待健康检查通过后更新 `.env`。

**推送前由发布人确认数据库、配置和备份已就绪。** 当前 [001 基线](../../docs/database-migrations.md) 与旧版迁移历史不兼容。服务器不会在替换容器前预检数据库，旧库直接部署会导致新服务启动失败。

### 一次性配置

1. 确认 ECS 已配置项目接收程序和运行目录，已完成下文的初始化部署，且允许发布 runner 连接 SSH 端口。服务器维护运行目录、Compose 文件、`config/` 和 `logs/`。
2. 为 Pero 生成专用密钥，由服务器管理员将公钥绑定到 `github-action` 账户的 Pero 固定部署命令。工作流仅需发送文件，无需交互式登录或直接访问 Docker。

   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/pero_github_actions -C pero-github-actions -N ''
   ```

3. 在 ECS 控制台或现有可信 SSH 会话中执行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 获取主机指纹。在本地用实际主机和端口生成 `known_hosts`，确认指纹匹配后再存入 GitHub。

   ```bash
   ssh-keyscan -t ed25519 -p 22 ecs.example.com > pero_known_hosts
   ssh-keygen -lf pero_known_hosts
   ```

4. 在 GitHub 仓库的 **Settings → Environments** 创建 `production`，将部署分支限制为 `main`。在该环境中添加以下配置。

   | 类型 | 名称 | 值 |
   | --- | --- | --- |
   | Variable | `PERO_SSH_HOST` | ECS 公网 IP 或域名，与 `known_hosts` 中的地址一致 |
   | Variable | `PERO_SSH_USER` | 绑定项目部署命令的账户 `github-action` |
   | Variable | `PERO_SSH_PORT` | SSH 端口，省略时用 `22` |
   | Secret | `PERO_SSH_PRIVATE_KEY` | `~/.ssh/pero_github_actions` 的完整内容 |
   | Secret | `PERO_SSH_KNOWN_HOSTS` | 验证过指纹的 `pero_known_hosts` 的完整内容 |

5. 工作流合入 `main` 后会随推送自动触发，也可在 **Actions → Checks → Run workflow** 选择 `main` 手动触发。部署日志位于 **Deploy to Alibaba Cloud ECS** 步骤。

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

人工发布和 CI 使用同一入口。确认数据库基线兼容、生产配置与备份已准备好后，在仓库根目录使用上表的 SSH 环境变量执行以下命令。参数 `deploy` 是本地构建产物目录。旧构建若包含多条校验记录，请先运行 `bash scripts/build-docker-image.sh` 重新构建。

```bash
python3 scripts/deploy-docker-over-ssh.py deploy
```

脚本先在本机临时目录生成未压缩的 tar 包，打包成功后才通过 SSH 发送。临时空间需略大于镜像归档，脚本退出时自动清理。发布包只包含以下四个文件。

- `pero-user-center-linux-amd64.tar.gz`
- `pero-user-center-linux-amd64.tar.gz.sha256`，仅含镜像归档的一条校验记录
- `pero-image.env`
- `pero/compose.yaml`，始终取自当前检出的仓库版本 `deploy/pero/compose.yaml`，即使指定了其他构建产物目录

现有 ECS 接收程序读取包内的 Compose 文件后将其丢弃，仍使用运行目录中的 `compose.yaml`。若仓库中的 Compose 有更新，发布前由管理员确认服务器已同步。SSH 入口只发送发布包，不执行自动回退。

发布失败时查看 **Deploy to Alibaba Cloud ECS** 步骤中的 SSH 和服务器报错。连接中断或健康检查失败时，运行中的镜像可能已变更。先在运行目录用 `docker compose ps pero` 和 `docker inspect --format '{{.Config.Image}}' pero-user-center` 核对实际状态，再按[恢复指南](../../docs/database-migrations.md#运行环境恢复)处理。

### 隔离演练

`python3 tests/docker_deploy_test.py ProductionDeployTest` 需要 Python 3.11+。测试在临时目录中模拟 Docker 和 SSH，验证发布包格式与失败处理，不连接服务器。

真实业务验收独立运行：按仓库 README 准备专用回环数据库、Redis、前端构建产物和 Chromium，执行 `PERO_BROWSER_TEST=1 cargo test -p user-center --locked --test logout -- --ignored --exact release_acceptance::browser_oauth_roundtrip`。CI 的 `logout` 浏览器测试用临时账号、独立客户端与回调监听器完成登录、同意、PKCE、ID Token 验签、刷新、在线撤销和 SSO 退出，任何阶段失败均阻断部署。

## 启动与验收

```bash
docker compose up -d --no-build --wait --wait-timeout 120 pero
docker compose ps pero
curl -fsS http://127.0.0.1:8080/ready
```

上述手工启动仅用于首次初始化。访问 `/dashboard` 验证管理员登录。首次进入后台需绑定 TOTP 并保存恢复码。

启动失败时只在受控终端查看必要的脱敏日志，不复制配置、HTTP 响应或含凭据的原始日志。
