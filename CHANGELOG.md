# Changelog

## [Unreleased]

### Added

- HTTP 规则支持在引导表单中配置全局和路由响应头，并在规则详情中查看。切换到高级 JSON 后修改的响应头可带回表单。

### Fixed

- 新建规则时，点击窗口外的遮罩不再关闭窗口，避免误操作丢失已填写的配置。
- 修复 HTTP 自定义路由未继承全局响应头的问题。同名字段不区分大小写，路由配置优先。
- 保存 HTTP 规则时提示无效、重复或由引擎管理的响应头，避免配置后未生效。

## [0.1.0-alpha.5] - 2026-12-24

### Changed

- 界面统一使用浅色和深色纯色主题。独立打开时跟随系统，在主控中打开时跟随主控切换。
- 实例、规则和审计日志刷新时保留已有内容，首次读取失败可以重试。独立打开时也能看到操作通知。

### Fixed

- 修复读取失败误显示为空列表、实例刷新丢失勾选、英文标题及窄窗口表格显示问题。

## [0.1.0-alpha.4] - 2026-12-20

### Changed

- 管理入口改用 HTTPS 并校验平台入口凭据，需要支持套件 HTTPS 代理的主控和 Agent。仿真引擎上报事件时也会校验管理服务证书。
- 前端组件、图标、主题和套件 SDK 已升级至 0.1.0 正式版，后端运行时 SDK 同步升级至 0.1.0。

## [0.1.0-alpha.3] - 2026-12-02

### Added

- 支持 SSH 加密登录与虚拟命令、VNC 挑战响应认证、SMB 签名会话及只读共享。
- 支持 PostgreSQL、MySQL、MongoDB 的凭据认证和合成查询。
- 支持 HTTP 表单与 Basic 登录、会话保持及退出。
- 支持可选 TLS 端点及邮件、FTP、LDAP、数据库的主端口 TLS 协商。

### Changed

- 统一各协议认证审计，记录认证结果、会话关联和实际认证材料。
- 认证事件概要可直接打开结构化详情，默认显示认证材料，并改善液态玻璃下的可读性。

## [0.1.0-alpha.2] - 2026-11-02

### Changed

- 明确协议身份配置契约，移除 Redis banner、RDP 无效参数、SMB shares 与 LDAP 目录/凭据配置，不保留 alpha 历史配置兼容。
- 修复邮件欢迎语重复状态前缀、Redis 主动响应及版本重复、Memcached 版本重复、Telnet 欢迎语边界和 VNC 安全握手。
- 补齐 SMB2/NTLM 身份握手、LDAP RootDSE 和 DNS CHAOS TXT 身份查询；完善 RDP 协商与 PostgreSQL 启动错误响应。
- 新增 19 种协议的客户端/Nmap 验收脚本、固定 Nmap 版本的容器和协议验收矩阵。

## [0.1.0-alpha.1] - 2026-10-14

### Added

- 创建 Veydeck 协议仿真套件全新仓库。
- 支持导入签名 `.vprp` 规则包，并部署 HTTP、Redis、邮件、远程访问、数据库、企业、网络及消息协议仿真实例。
- 支持 TCP/UDP 具名多端点、Agent workload 生命周期、整实例 PCAP 和结构化审计事件。
- 提供基于 Veydeck UI、VDL Token 与 Suite Runtime SDK 的 Vue 3 管理界面。
- 提供规则管理、自定义规则、实例批量操作、诱捕审计和安全 HTML 预览能力。
- 提供 `veydeck/protocol-simulation:0.1.0-alpha.1` 与 `veydeck/protocol-simulation-engine:0.1.0-alpha.1` 镜像构建及手动发布流程。
- 支持跟随 Veydeck 主控实时同步主题与液态玻璃开关，实例部署和规则整编界面支持公共 Liquid Glass 材质。
