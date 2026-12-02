# 协议服务识别与认证验收规范

本文规定协议服务识别、认证交互和平台联调的验收要求及工具入口。协议能力与规则包契约见 [协议仿真套件设计规范](https://github.com/veydeck/veydeck-docs/blob/main/simulation/Veydeck协议仿真模块设计规范.md)。

## 验收矩阵

每种协议分别测试默认配置、自定义配置、标准容器端口和映射主机端口。端口映射不得改变启动描述中的容器端口。

| 协议 | 客户端检查 | 服务识别 |
| --- | --- | --- |
| HTTP | Server Header、页面、Basic/表单认证、会话退出、HTTPS | Nmap 服务探测 |
| Redis | RESP、PING、INFO、AUTH、分包与连续命令、TLS | 匿名服务探测；开启认证时使用携带合成凭据的 `redis-info` NSE |
| SMTP | 欢迎语、EHLO、AUTH、STARTTLS、隐式 TLS | Nmap 服务探测 |
| POP3 | 欢迎语、CAPA、USER/PASS、STLS、隐式 TLS | Nmap 服务探测 |
| IMAP | 欢迎语、CAPABILITY、LOGIN、STARTTLS、隐式 TLS | Nmap 服务探测 |
| SSH | 版本行、加密密码/交互式认证、虚拟命令、转发拒绝 | Nmap 服务探测 |
| FTP | 欢迎语、FEAT、USER/PASS、AUTH TLS、隐式 TLS | Nmap 服务探测 |
| RDP | X.224 分包、Standard RDP Security 协商、TLS/NLA 拒绝 | Nmap 服务探测 |
| Telnet | IAC 协商、欢迎语、登录提示、认证与虚拟命令 | Nmap 服务探测 |
| MySQL | 握手、两种认证插件、TLS、版本及合成查询 | Nmap 服务探测 |
| PostgreSQL | SSLRequest、密码/SCRAM-SHA-256 认证、版本及合成查询 | Nmap 服务探测 |
| SMB | SMB 2.0.2/2.1、NTLMv2、签名、目录枚举、文件读取、写入与重放拒绝 | 官方 `smb-protocols` NSE |
| LDAP | BER 分包、匿名 RootDSE、具名 Bind、合成目录查询、StartTLS | 官方 `ldap-rootdse` NSE |
| DNS | TCP/UDP A 查询、`version.bind`、`id.server` | TCP/UDP 服务探测 |
| MongoDB | OP_QUERY/OP_MSG、匿名发现、SCRAM-SHA-256、受保护查询、TLS | Nmap 服务探测 |
| Memcached | VERSION/STATS、分包与连续请求 | Nmap 服务探测 |
| SNMP | v1/v2c 查询、Community 校验 | UDP 服务探测 |
| MQTT | CONNECT/CONNACK、匿名及具名认证、心跳、TLS | Nmap 服务探测 |
| VNC | RFB 协商、挑战响应认证、重放拒绝、静态画面 | Nmap 服务探测 |

Nmap 基线版本为 7.94SVN。先执行 `--version-light`，对未识别端点追加 `--version-all`。仅接受主动探测或官方 NSE 的识别结果，按端口查表得到的服务名不计为通过。产品指纹与规则配置值分别核对。

## 认证与状态检查

- 具名认证覆盖正确密码、错误密码、未知用户、重复认证及失败后的授权撤销。匿名访问策略不得接受已提交的错误凭据。
- TLS 升级后清除原认证状态；握手失败关闭连接。MySQL、PostgreSQL 在主端口协商 TLS，其他支持隐式 TLS 的协议同时检查独立端点。
- HTTP 检查表单会话、Basic 独立请求、退出、Cookie 属性及漏洞路径优先级。
- SMB 检查 MIC、会话签名、消息重放与退出后的句柄失效；共享内容限定为固定合成只读数据。
- VNC 检查随机挑战及响应，不将挑战响应作为明文密码展示。
- 认证事件必须包含连接标识、尝试标识、机制和结果。已提交材料按原始字节或协议交换文本保存；不完整请求允许材料为空。
- 凭据不得出现在事件概要、普通运行日志或平台操作日志中。

## 构建与协议复测

依赖：Docker、Python 3.11+、OpenSSL、OpenSSH 客户端。UDP 扫描需要原始套接字权限。

```bash
cargo build -p protocol-simulation-engine
docker build -f scripts/Dockerfile.probe -t veydeck-protocol-discovery:7.94 .
docker run --rm \
  -v "$PWD:/workspace" -w /workspace \
  veydeck-protocol-discovery:7.94
```

仅检查自定义配置及客户端交互：

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace \
  veydeck-protocol-discovery:7.94 \
  python3 scripts/probe-protocols.py --skip-nmap --profile custom
```

认证专项工具：

| 脚本 | 范围 |
| --- | --- |
| `scripts/probe-authentication.py` | 邮件、FTP、LDAP、Redis、MQTT 的认证/TLS，以及 VNC 挑战响应与画面 |
| `scripts/probe-database-authentication.py` | PostgreSQL、MySQL、MongoDB 客户端认证与查询 |
| `scripts/probe-http-authentication.py` | HTTP/HTTPS、表单、Basic、会话及输入边界 |
| `scripts/probe-smb-authentication.py` | NTLMv2、MIC、签名、重放与退出 |
| `scripts/probe-smb-client.py` | SMB 原生客户端的登录、共享、目录与文件操作 |

数据库及 SMB 客户端依赖分别固定在 `scripts/requirements-db-probes.txt` 和 `scripts/requirements-smb-probes.txt`。安装到独立目录后通过 `PYTHONPATH` 指定：

```bash
python3 -m pip install --target target/db-auth-client -r scripts/requirements-db-probes.txt
python3 -m pip install --target target/smb-auth-client -r scripts/requirements-smb-probes.txt
PYTHONPATH=target/db-auth-client python3 -S scripts/probe-database-authentication.py
```

需绑定低端口的专项脚本在独立容器中运行；客户端依赖目录挂载至容器。宿主机 Nmap 验收需只读挂载其二进制和探针目录。

```bash
docker run --rm --network none \
  --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  --user "$(id -u):$(id -g)" \
  -v "$PWD:/workspace" -w /workspace \
  -v /usr/bin/nmap:/usr/bin/nmap:ro \
  -v /usr/share/nmap:/usr/share/nmap:ro \
  -e PYTHONPATH=/workspace/target/smb-auth-client \
  veydeck-protocol-discovery:7.94 \
  python3 scripts/probe-smb-client.py
```

OpenSSH 端到端测试：

```bash
cargo test -p protocol-simulation-engine openssh_client_authenticates_and_executes_virtual_command -- --ignored
```

## 平台联调

| 脚本 | 范围 |
| --- | --- |
| `scripts/probe-platform-lifecycle.py` | 套件安装、规则导入、实例部署、认证审计、规则更新、操作日志、PCAP 与清理 |
| `scripts/platform-protocol-probes.py` | 生命周期脚本调用的协议客户端检查模块 |
| `scripts/probe-platform-discovery.py` | 根据部署状态文件扫描实际映射端口 |

平台联调使用独立套件实例和测试签名。导入或更新规则包后核对规则库存、运行实例归属和端点；签名篡改必须导致导入失败，且不改变当前规则与运行实例。

PCAP 流量从外部客户端访问测试机的映射端口，覆盖主端点及已公开的 TLS 端点。按 PCAP 头部链路类型解析报文。清理仅作用于状态文件登记的实例及套件资源。

## 验收产物

结果、原始扫描输出、结构化事件、日志和 PCAP 保存到 `target/`，不纳入版本控制。报告应记录引擎哈希、客户端版本、Nmap 版本及探针哈希。
