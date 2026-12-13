# NetRelay PC 桌面代理客户端

基于 Android 版 `bugbycode/agent_app` (NetRelay) 核心协议与业务架构移植构建的 **跨平台 PC 代理客户端**，支持 **Windows / macOS / Linux** 编译与安装包分发。

## 核心功能

- **多协议隧道支持**：
  - `mTLS 加密复用隧道 (MTLS_MUX)`：完整实现 BugByCode 二进制私有帧协议（`HEARTBEAT`、`CONNECTION`、`CONNECTION_SUCCESS`、`CONNECTION_ERROR`、`TRANSFER_DATA`、`CLOSE_CONNECTION`），支持导入 PKCS12 (`.p12` / `.pfx`) 客户端证书与 CA 证书。
  - `SOCKS5` 与 `HTTP CONNECT` 上游代理支持，含账号密码认证与真实延迟测速握手。
- **本地混合代理引擎 (`127.0.0.1:10808`)**：
  - 同时监听 HTTP/HTTPS (`CONNECT` + 普通 HTTP) 与 SOCKS5 本地入站请求。
  - 启动后自动配置系统代理并在断开/退出时自动恢复（Windows 注册表、macOS `networksetup`、Linux GNOME `gsettings`）。
- **智能路由与分流探测引擎**：
  - 支持「优先本地直连，不可达自动走代理」「全量远程转发」「全量本地直连」三种全局策略。
  - 支持域名、泛域名 (`*.example.com`)、端口 (`example.com:443`)、IPv4 与 CIDR 网段规则；自动探测本地不可达站点并锁定强制远程规则。
- **实时遥测与协议流**：
  - 实时上行/下行速率、累计流量、活跃会话数、DNS 查询计数、分流命中记录与结构化协议日志。

## 本地开发运行

```bash
npm install
npm run dev
```

服务默认监听 `http://0.0.0.0:3000`。

## 跨平台桌面端编译与安装包构建

安装依赖后，安装桌面运行时与打包工具（请使用官方 `npm`，勿用 `cnpm`；如在国内网络环境建议先配置 `ELECTRON_MIRROR`）：

- **Windows CMD**：
  ```cmd
  set ELECTRON_MIRROR=https://npmmirror.com/mirrors/electron/
  npm install
  npm install --no-save electron electron-builder
  ```
- **Windows PowerShell**：
  ```powershell
  $env:ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"
  npm install
  npm install --no-save electron electron-builder
  ```
- **macOS / Linux**：
  ```bash
  export ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/"
  npm install
  npm install --no-save electron electron-builder
  ```

编译前后端并启动桌面预览（命令内会自动执行 `npm run build:pc`）：

```bash
npm run electron:dev
```

按平台编译安装包（输出至 `release/` 目录）：

- **Windows**（NSIS 安装包 + Portable 便携版，`x64` / `arm64`）：
  ```bash
  npm run dist:win
  ```
- **macOS**（`.dmg` + `.zip`，Intel `x64` / Apple Silicon `arm64`）：
  ```bash
  npm run dist:mac
  ```
- **Linux**（`.AppImage` + `.deb`，`x64` / `arm64`）：
  ```bash
  npm run dist:linux
  ```

同时仓库内置 `.github/workflows/build-desktop.yml`，可在 GitHub Actions 中一键对 Windows、macOS、Linux 三平台并行编译安装包产物。
