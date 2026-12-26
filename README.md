# Veydeck 协议仿真套件

本仓库维护协议仿真套件的 API、引擎与控制台。套件交付清单及发布由 `veydeck-suites` 仓库维护。

## 目录

| 路径 | 说明 |
| --- | --- |
| `crates/protocol-simulation` | 套件 API 服务，负责规则库、实例状态、PCAP 记录和 Agent suite workload API 调用。 |
| `crates/protocol-simulation-engine` | 协议仿真 workload 进程，由 Agent 按规则拉起独立容器。 |
| `crates/protocol-simulation-common` | API 与 engine 共享模型。 |
| `frontend` | 套件控制台前端。 |
| `assets` | 套件图标等源资产。 |
| `scripts` | 镜像构建与协议验收工具。 |

## 本地开发

```bash
pnpm -C frontend install
pnpm -C frontend dev
cargo run -p protocol-simulation
cargo run -p protocol-simulation-engine
```

API 服务默认监听 `8080`，数据目录为 `/data`，可通过 `VEYDECK_SUITE_DATA_DIR` 覆盖。engine 只读取 Agent 注入的 `VEYDECK_WORKLOAD_CONFIG_JSON` v1 启动描述，并按其中的具名端点监听固定容器端口。

## 镜像构建

```bash
./scripts/build-image.sh
./scripts/build-engine-image.sh
```

根目录 `Cargo.toml` 中的 `[workspace.package]` 统一定义套件版本。使用 Python 3.11 或更高版本运行 `./set-version.sh --print` 查看版本，运行 `./set-version.sh <版本号>` 更新工作区版本和 `Cargo.lock` 中的成员版本。版本号不带 `v` 前缀。

设置版本时会同步更新管理镜像和引擎镜像的 GitHub Actions 运行名称（`Publish 镜像仓库:版本`）。发布前自动执行 `./set-version.sh --check`，版本不一致时停止发布。

两个镜像仍可独立构建和发布。构建脚本和发布工作流自动读取工作区版本，无需手动填写标签。

默认镜像名：

- `veydeck/protocol-simulation`
- `veydeck/protocol-simulation-engine`

## 运行边界

套件 API 容器只维护套件状态和调用 Agent。协议仿真实例由 Agent 通过 suite workload API 拉起 engine 容器，容器生命周期和 PCAP 取证归属当前节点 Agent。

规则包导入、实例部署、下线和取证接口由套件 API 提供；主控负责安装套件、代理入口、注入运行配置、展示统一通知和协调跨套件打开文件。

当前 v1 能力目录覆盖 HTTP、Redis、SMTP、POP3、IMAP、SSH、FTP、RDP、Telnet、MySQL、PostgreSQL、SMB、LDAP、DNS、MongoDB、Memcached、SNMP、MQTT 和 VNC。DNS 规则同时声明 53/TCP 与 53/UDP 容器端点；SNMP 声明 161/UDP 端点。实例、Agent workload、整工作负载 PCAP、engine 启动描述和审计事件均使用具名端点。

每种协议提供一条 `<协议> 蜜罐服务` 基础规则。HTTP、邮件、SSH、FTP、Telnet、数据库、SMB、LDAP、MQTT 和 VNC 支持相应认证交互；Redis 按配置控制认证。服务数据为合成数据。RDP 仅提供 X.224 协商，VNC 提供静态虚拟画面。

HTTP、邮件、FTP、LDAP、MQTT、Redis、MongoDB 支持可选 TLS 端点；MySQL 与 PostgreSQL 在主端口协商 TLS。

Veydeck 会把 `/run/veydeck-agent/runtime.json` 及实例令牌以只读方式注入套件。套件 API 根据描述自动连接本地 UDS 或节点 mTLS HTTPS，不读取 Agent mode，也不接受客户端自行指定套件实例身份。

套件后端通过 Suite Runtime SDK 使用 `operation-logs.write` 能力记录规则、仿真实例和抓包生命周期；查询、进度和内部引擎事件不进入平台操作日志。

## 流量取证

在「实例部署」的「流量取证」列选择本次时长，点击「开启取证」。每个实例可独立选择 30 秒、1 分钟、3 分钟、5 分钟、10 分钟、15 分钟或 30 分钟，默认 5 分钟。开始后可提前停止，不能中途修改时长。

- 实例列表每 5 秒批量查询取证进度。达到时限或手动停止后显示「正在结束」，领取文件时显示「正在保存」，这两个阶段每秒查询一次。全部取证结束后停止轮询。
- 单次 PCAP 文件上限为 512 MiB，包含文件头和记录头。下一条记录无法完整写入时提前停止，保留此前的完整记录。空包不生成文件。
- Agent 临时文件和套件数据卷分块交接，领取期间两份文件可能同时存在。单次满额抓包应预留合计约 1 GiB 空间，多个实例并发时需分别计算。领取时连续 60 秒未收到数据会报错并清理未完成文件。
- 下载由浏览器直接接收，可在浏览器下载列表查看进度。主控使用文件传输通道，下载时限为 24 小时。
- 关闭页面不影响后台取证。套件重启后按原会话时间继续检查尚未领取的取证结果。Agent 在结束后保留结果 5 分钟，每份文件只能领取一次。保存过程中套件重启或写盘失败时，需要重新取证。
- 同一节点安装并启用流量解析后，点击「流量解析」即可在后台导入。未安装时隐藏入口，停用或暂不可用时禁用入口。Agent 在节点内传输文件，可在任务中心查看进度或在提交前取消。导入期间不能删除成品或下线该实例。
- 已导入的成品点击「查看解析」会定位到原文件。重新抓包会产生新成品，即使文件名相同也会独立导入。
- 「删除」只移除当前实例已保存的 PCAP 文件，已下载和已导入的副本不受影响。删除后时长恢复为 5 分钟。
- 更新时先升级 Veydeck 主控和所在节点的 Agent，再升级流量解析和协议仿真套件镜像。

## HTTP 自定义响应头

在新建 HTTP 规则的引导表单中添加全局响应头，或在某条路由中设置单独的响应头。规则详情分别列出这两组配置。高级 JSON 的等价示例如下。

```json
{
  "server_header": "Example",
  "headers": {
    "Content-Type": "text/plain",
    "X-Environment": "demo"
  },
  "exploit_paths": [
    {
      "path": "/status",
      "trigger_method": "GET",
      "response_status": 200,
      "response_headers": { "content-type": "application/json" },
      "response_body": "{}"
    }
  ]
}
```

默认页面返回 `text/plain`。请求 `GET /status` 时，路由将内容类型覆盖为 `application/json`，同时继承 `X-Environment`。内置认证响应保留自身设置的内容类型、缓存策略、认证挑战和会话等字段，其余字段继承全局配置。

- 全局和每条路由各支持最多 128 个响应头。名称不区分大小写，同组内不能重复。值为单行字符串，可以为空，不可包含控制字符。
- `Server` 使用独立的 `server_header` 字段。不能自定义 `Content-Length`、`Transfer-Encoding`、`Connection`、`Keep-Alive`、`Proxy-Connection`、`TE`、`Trailer` 和 `Upgrade`。
- 若高级 JSON 包含引导表单无法表示的字段，切换时会提示并保留 JSON 草稿。

## 协议识别验收

服务识别与客户端复测见 [协议服务识别与认证验收规范](docs/protocol-discovery.md)。设计与跨仓库契约见 [Veydeck 文档仓库](https://github.com/veydeck/veydeck-docs#协议仿真文档)。
