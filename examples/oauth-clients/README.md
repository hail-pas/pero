# 设备与服务接入联调

Linux 或 macOS、Python 3.11+，只用标准库，无需安装包。示例是单线程命令行程序，独占进程的 POSIX 实时计时器。从仓库根目录运行。仅在隔离环境使用专用应用、账号、客户端。超级管理员在应用详情 → 接入向导与诊断选择设备授权或服务调用。创建后选择该客户端，核对状态和配置，将 JSON 保存到受控目录。不要把凭据、真实配置、测试日志或终端录屏提交到仓库。

[设备配置样例](device.json) 与 [服务配置样例](service.json) 使用保留示例域名，不含密钥。下列命令假定已将向导导出的两份配置保存为 `device-lab.json` 和 `service-lab.json`。手工核对受信 issuer、客户端、服务主体与应用 UUID、验证地址（可独立部署在受信 SSO 基址）和权限，不能从来历不明的文件、令牌或扫描结果获取。HTTPS 必须验证系统信任链，仅本机回环允许 HTTP。配置是信任锚，Discovery 不能改变它。

## 设备

```sh
unset PERO_CLIENT_SECRET
python3 examples/oauth-clients/device.py device-lab.json --check
python3 examples/oauth-clients/device.py device-lab.json
```

默认公开客户端，禁止传密钥。机密设备仅在能安全保密的服务端注入 `PERO_CLIENT_SECRET`。`--check` 仅检查配置和实际 Discovery，不领取凭据。正式运行仅显示验证地址与短码；另开浏览器登录，核对短码、应用、账号和权限，选择空间并确认。可能首次开通、占用设备名额或替换旧会话。成功显示 `device: refreshed, revoked` 或 `device: revoked`，分别表示轮换刷新后或直接提交了撤销。公开设备不能内省，需核对账户会话；撤销接口的 200 本身不证明之前的令牌有效。

一次运行只领一次码，设备凭据只留在进程内。首次和后续轮询等待服务端间隔（未给出时 5 秒）；pending 保持间隔，slow_down 每次累加 5 秒。每次 HTTP 请求总时限 5 秒，轮询还受剩余领码有效期约束（从领码请求开始，最长 600 秒）。拒绝、过期、已领取、超时或依赖故障不自动重试。

## 服务

先在隔离服务端用密钥管理系统注入一次展示的 `PERO_CLIENT_SECRET`，不要写入文件、命令、浏览器或日志。

```sh
python3 examples/oauth-clients/service.py service-lab.json --check
python3 examples/oauth-clients/service.py service-lab.json --scope svc.jobs.read
```

示例权限须替换为实际授权子集；两种程序若不传 `--scope` 均只申请配置中的第一项。每次服务运行只签发一次，再自查、撤销、复查，共 1 次 Discovery 和 4 次 POST。成功显示 `service: active, revoked, inactive`。验证基于受信的在线内省，不把机器当用户，不创建用户会话，不接受 ID 或刷新令牌。

## 故障与验收

每进程单请求串行，连接和套接字操作超时 5 秒，响应上限 64 KiB，不跟随重定向。`invalid_scope` 请检查大小写与子集；`invalid_client` 检查类型及密钥轮换；`invalid_service_identity` 检查时钟、主体和受众；Discovery 不匹配先核对部署与缓存。网络异常、503、中断或撤销结果不明时停止，在隔离环境核对本次会话并按需撤销，机器凭据等到短期令牌失效再手工重启。无后台重试或批量清理。

```sh
python3 -m unittest discover -s examples/oauth-clients
# 按根 README 准备专用 PostgreSQL、独立 Redis、前端构建和 Chromium 后：
PERO_BROWSER_TEST=1 cargo test -p user-center --locked --test account_features -- --ignored client_examples::
```

前者使用本机 HTTP 和受控协议响应覆盖退避、期限、错误身份和网络故障，CI 的 `management_workflows` 也运行这套检查。后者由 `account_features` 启动隔离服务，用 Chromium 创建两种客户端并驱动独立 Python 进程，验证组织选择、同意、拒绝、刷新、撤销、机器身份与监控。并发领取由 `management_workflows` 的真库协议测试覆盖。
