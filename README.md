# ikuai-agent

跨网络边缘代理：部署在分支网络的 Linux/macOS 主机上，对接本地 iKuai v4 路由器，
通过 CloudWeGo Kitex 双向流连接中心 `ikuai-tools-service` 的 AgentGateway（9898），
承担遥测上报、离线补传、按需指令执行（权限分级 `report_only` / `read_proxy` / `full_control`）。

## 构建

```bash
make build               # 本机
make build-linux-amd64   # 交叉编译
make test
```

## 配置

`etc/agent.yaml`（严格模式：未知键拒载），支持 `AGENT_SERVER_ADDR`、`IKUAI_ROUTER_BASE_URL`、
`IKUAI_ROUTER_TOKEN`、`NACOS_ADDR` 等环境变量覆盖（env 优先于文件）。完整项见
[`etc/agent.yaml.example`](etc/agent.yaml.example)。关键项：

| 项 | 说明 |
|----|------|
| `agent.server_addr` | 中心 AgentGateway 地址（`host:port`）；也是 Nacos 发现的静态兜底 |
| `agent.service_name` | 服务发现名，默认 `ikuai-agent-gateway` |
| `agent.enrollment_token` | 一次性配对令牌（中心 Web UI 生成） |
| `agent.permission_mode` | 本地权限上限，中心侧再收紧 |
| `router.*` | 本地 iKuai 路由器（凭据不出本机） |
| `nacos.addr` | 设置后启用 Nacos 服务发现（oekit registry/nacos + NNS） |

## Nacos 服务发现

配置 `nacos.addr` 后，agent 通过 oekit NNS 解析 `agent.service_name` 从注册中心选健康实例
连接（中心侧 `ikuai-tools-service` 与 `ikuai-agent-gateway` 会注册到 Nacos）；
注册中心故障或未配置时自动回退 `agent.server_addr` 直连，不阻断接入。

同时支持 `nacos.data_id` 远程配置：启动期经 oekit `registry/nacos.LoadAndMerge` 将 Nacos
配置合并覆盖本地文件（远端优先；拉取失败中止启动）。

## 部署

- Docker：仓库根 `deploy/agent/docker-compose.yml`
- systemd：`deploy/agent/ikuai-agent.service`
