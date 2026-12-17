# QQ餐厅抓包 / **QQMiniCode-restaurant**

![License](https://img.shields.io/badge/License-huojiujian%20OPEN%20SOURCE-green)

![Android](https://img.shields.io/badge/Android-11%2B%20%28API%2030%2B%29-blue)

![Version](https://img.shields.io/badge/Version-2.0.0-orange)

---

## 项目介绍 / Introduction

QQ餐厅抓包（QQMiniCode-restaurant）是一个 **Android 本地抓包工具**，二改自 [huojiujian2/QQMiniCode-gid](https://github.com/huojiujian2)。本项目针对 `release.moe.qq.com`，通过 VPN 引流 + 本地 MITM 解密，从 HTTP 请求行里提取登录凭证 `token` 及会话参数 `account_value`、`hash_key`，并展示在界面上供复制。

A local Android packet-capture tool forked from huojiujian2/QQMiniCode-gid. It targets `release.moe.qq.com`, decrypts TLS traffic via VPN + on-device MITM, and extracts the login credential `token` together with session parameters `account_value` and `hash_key` from the HTTP request line.

**全程本地运行，不上传任何数据 / Fully local — no data is uploaded anywhere.**

核心特点 / Highlights:

- **三值抓取**：一次抓包同时提取 `token`、`account_value`、`hash_key`（Three credentials captured in one run）
- **免 root**：用 Android `VpnService` 引流，不需要 root 权限（No root required, uses VpnService）
- **本地 CA**：自动生成用户 CA 证书，仅解密目标域名（Locally generated CA, decrypts only the target host）
- **一键复制**：每个值独立复制，另有「复制全部」（Per-field copy buttons plus copy-all）
- **实时日志**：App 内日志面板 + `adb logcat` 双通道（On-screen log panel and adb logcat）



---

## 项目图片 / Screenshots

![真机运行界面：凭证卡片、复制按钮与日志面板 / On-device screenshot: credential card, copy buttons and log panel](docs/screenshot.png)

---

## 功能介绍 / Features

| 功能 Feature                  | 说明 Description                                                                                                                                   |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| 凭证抓取 / Credential capture   | 从 `release.moe.qq.com` 首个 HTTP 请求提取 `token` / `account_value` / `hash_key` / Extracts the three values from the first request to the target host |
| 复制 / Copy                   | 每个值独立「复制」按钮 + 底部「复制全部」/ Per-field copy buttons and a copy-all button                                                                             |
| 证书自检 / Certificate check    | 启动时校验本地 CA 是否安装、信任链是否有效 / Verifies CA installation and trust chain at startup                                                                    |
| 证书下载 / Certificate download | 导出 PEM 供手动安装（Android 11+ 必需）/ Exports PEM for manual installation (required on Android 11+)                                                      |
| VPN 抓包 / VPN capture        | 点「启动抓包」授权 VPN 即可，无需 root / Tap "Start Capture" and grant VPN permission; no root needed                                                          |
| 白名单接管 / Allowlist           | 覆盖 `com.tencent.mobileqq`、`com.tencent.qqfarm`、`com.tencent.qqfarmminer` / Covers QQ main app and both farm packages                             |
| 日志 / Logging                | App 内日志面板 + `adb logcat \| grep QQMC` 实时输出 / On-screen panel and live adb logcat output                                                          |

三个参数的含义 / What the three values mean:

- **`token`**：一次性登录票据，32 位十六进制，等价于原版的 `code` / One-time login ticket, 32-hex, equivalent to the original `code`
- **`account_value`**：登录后的账号/会话标识，32 位十六进制大写，后续连接复用 / Account/session identifier, uppercase 32-hex, reused in later connections
- **`hash_key`**：配套校验/签名值，15 位十进制数字，与 `account_value` 成对出现 / Companion signature value, 15-digit decimal, paired with `account_value`

---

## 原理介绍 / How It Works

```
QQ / 餐厅小程序
    │  原始流量 / raw traffic
    ▼
Android VpnService（TUN 虚拟网卡）
    │  tun2proxy（Rust 用户态 TCP/IP 栈）
    ▼
本地 SOCKS5 代理 127.0.0.1:1080
    │  读 ClientHello 的 SNI，命中 release.moe.qq.com 才继续
    ▼
MITM 隧道
    ├─ 本地 CA 动态签发叶子证书，与客户端完成 TLS 握手
    ├─ 另起 TLS 连接真实服务器（trust-all，仅转发）
    └─ 解密后的首个 HTTP 请求，正则提取三个参数
    ▼
CodeBus 跨进程广播 → 主界面展示 / Cross-process broadcast → UI
```

关键点 / Key points:

1. **引流 / Routing**：`VpnService` 建 TUN，`tun2proxy` 转成 SOCKS5；拒绝 UDP ASSOCIATE，逼 QUIC/HTTP3 回落 TCP+TLS / TUN to SOCKS5 via tun2proxy; UDP ASSOCIATE is rejected to force QUIC/HTTP3 fallback to TCP+TLS
2. **分流 / Filtering**：`LocalProxyServer` 按 TLS SNI 命中目标域名；SNI 缺失时用 SOCKS5 CONNECT 的域名兜底（兼容 Fake-IP），其它域名透传 / Matches by SNI, falling back to the CONNECT hostname for Fake-IP setups; other domains pass through
3. **解密 / Decryption**：`MitmTunnel` 用本地 CA 签假证书完成客户端握手，同时连上游真实服务器，双向转发明文 / Signs a leaf cert with the local CA for the client and opens a parallel TLS connection upstream
4. **提取 / Extraction**：首个请求行 `GET /?account_type=4099&account_value=&appid=28960&token=<32位hex> HTTP/1.1`，正则取三个参数；响应 `101 Switching Protocols` 后升级 WebSocket，本工具不解析其内容 / Regex-extracts from the first request line; ignores the WebSocket traffic after the 101 upgrade

源码入口 / Source entry points:

| 文件 File                     | 职责 Role                                                         |
| --------------------------- | --------------------------------------------------------------- |
| `vpn/CaptureVpnService.kt`  | VPN 建立与应用白名单 / VPN setup and allowlist                          |
| `proxy/LocalProxyServer.kt` | SOCKS5 协议与域名分流 / SOCKS5 and domain filtering                    |
| `proxy/MitmTunnel.kt`       | MITM 隧道与参数提取 / MITM tunnel and field extraction                 |
| `proxy/TlsEndpoint.kt`      | TLS 读写封装 / TLS endpoint wrapper                                 |
| `crypto/`                   | CA 生成、证书签发与信任链自检 / CA generation, cert issuing and trust checks |
| `util/CaptureConfig.kt`     | 目标域名与端口配置 / Target host and port config                         |

---

## 测试用的版本 / Tested Versions

| 项 / Item                | 版本 / Version                                    |
| ----------------------- | ----------------------------------------------- |
| 手机 / Device             | vivo V2520A（PD2520）                             |
| 系统 / Android            | 17（API 37）                                      |
| QQ餐厅小程序 / QQ Restaurant | 20261218                                        |
| 本 App                   | 2.0.0（versionCode 200）                          |
| 构建环境 / Build toolchain  | Temurin JDK 17 + Android SDK build-tools 37.0.0 |
| 编译配置 / Compile config   | compileSdk 37 / minSdk 30 / targetSdk 37        |

验证方式 / Verification: 真机 adb 连接，启动抓包后打开 QQ 餐厅，logcat 可见 `>>> 捕获 token / account_value / hash_key`，界面三值正常显示 / On a real device via adb — after starting capture and opening QQ Restaurant, the log shows the three captures and the UI displays them.

---

## 使用方法 / Usage

1. 安装 APK / Install the APK
2. 按提示下载并安装本地 CA 证书（MITM 解密必需，一次性）/ Download and install the local CA certificate (required once for MITM)
3. 点「启动抓包」并授权 VPN / Tap "Start Capture" and grant the VPN permission
4. 打开一次 QQ 餐厅小程序触发登录 / Open QQ Restaurant once to trigger login
5. 回到 App：凭证卡片显示三个值，可单独复制或「复制全部」/ Return to the app: copy the three values individually or all at once

> Android 11+ 需手动从下载目录安装 PEM 证书 / On Android 11+ the PEM certificate must be installed manually from the Downloads folder.

---

## 构建方法 / Building from Source

环境要求：JDK 17+、Android SDK（compileSdk 37）；release 变体还需要 NDK。

Requirements: JDK 17+, Android SDK (compileSdk 37); NDK is needed for the release variant.

```bash
# 1. 写入本机 SDK 路径（该文件已加入 .gitignore，勿提交）
#    Write your local SDK path (gitignored — never commit it)
echo "sdk.dir=/path/to/android-sdk" > local.properties

# 2. 构建 debug 版 / Build the debug APK
./gradlew assembleDebug       # Windows: gradlew.bat assembleDebug

# 3. 产物 / Output
#    app/build/outputs/apk/debug/QQMiniCode-restaurant.apk
```

AGP 9.2 兼容性 / AGP 9.2 compatibility：SDK 仓库里 API 37 的实际包名是 `platforms;android-37.0`，而 AGP 9.2 需要 `platforms/android-37` 目录，用 junction / 软链兼容：

```bash
# Windows
mklink /J "%ANDROID_HOME%\platforms\android-37" "%ANDROID_HOME%\platforms\android-37.0"
```

也可设置环境变量 `ANDROID_HOME` 代替 `local.properties` / You may set `ANDROID_HOME` instead of writing `local.properties`.

---

## 代码语言比例及代码类型 / Language Breakdown

| 语言 / Language        | 文件数 Files | 行数 Lines | 占比 Share | 类型 Type                                                                         |
| -------------------- | --------- | -------- | -------- | ------------------------------------------------------------------------------- |
| Kotlin               | 18        | 3256     | 67.8%    | 核心逻辑：VPN、SOCKS5 代理、MITM、证书、UI / Core logic: VPN, SOCKS5 proxy, MITM, crypto, UI |
| XML                  | 13        | 994      | 20.7%    | 布局与资源：界面、drawable、values / Layouts and resources                                |
| Gradle / 配置 / Config | 8         | 497      | 10.3%    | 构建脚本与属性 / Build scripts and properties                                          |
| 其它文本 / Other         | 2         | 55       | 1.1%     | 文档与规则 / Docs and rules                                                          |

文本合计 4802 行 / 4,802 lines of text in total. 二进制资源另计 / Binary assets counted separately:

| 类型 Type | 数量 Count | 说明 Description                                      |
| ------- | -------- | --------------------------------------------------- |
| `.so`   | 3        | `libtun2proxy.so`（arm64-v8a / armeabi-v7a / x86_64） |
| `.jar`  | 1        | `gradle-wrapper.jar`                                |

代码类型分布 / Code categories:

- **VPN / 网络层 / Network**：`CaptureVpnService.kt`、`Tun2proxy.kt`、`LocalProxyServer.kt`
- **TLS / MITM**：`TlsEndpoint.kt`、`MitmTunnel.kt`
- **密码学 / Crypto**：`CaManager.kt`、`CertBuilder.kt`、`CaTrustChecker.kt`、`Base64.kt`
- **UI / 交互 / Interaction**：`MainActivity.kt` + 2 套 `activity_main.xml`（main / debug）
- **工具 / Utilities**：`CodeBus.kt`（跨进程通信 / IPC）、`AppLogger.kt`、`FileLog.kt`、`LogcatReader.kt`、`CertExporter.kt`、`CertInstallerGuide.kt`、`CrashReporter.kt`、`CaptureConfig.kt`

代码风格 / Code style: Kotlin 原生 Android；`:vpn` 独立进程负责抓包，主进程负责展示，通过 `CodeBus` 广播通信 / Native Kotlin Android; capture runs in a separate `:vpn` process and talks to the main process via `CodeBus` broadcasts.

---

## 协议相关 / Protocols & Licensing

**网络协议 / Network protocols**

- **SOCKS5（RFC 1928）**：本地代理只实现 `CONNECT`（TCP）；`UDP ASSOCIATE` 一律回复不支持，诱导客户端从 QUIC/HTTP3 回落到 TCP+TLS / Only `CONNECT` is implemented; `UDP ASSOCIATE` is rejected to force fallback from QUIC/HTTP3
- **TLS 1.2/1.3**：解析 ClientHello 的 SNI 做分流；本地 CA 动态签叶子证书做 MITM；上游 trust-all，仅转发不校验证书 / Parses SNI from ClientHello; signs leaf certs with the local CA; upstream uses trust-all forwarding
- **HTTP/1.1**：从首个请求行提取参数 / Extracts fields from the first request line：
  ```
  GET /?account_type=4099&account_value=&appid=28960&token=<32位hex> HTTP/1.1
  GET /?account_type=4099&account_value=<32位hex>&appid=28960&token=&hash_key=<数字> HTTP/1.1
  ```
- **WebSocket**：响应 `101 Switching Protocols` 后升级，本工具不解析帧内容 / Upgrades after the 101 response; frame contents are not parsed

**证书 / Certificates**

- 本地自签 CA / Local self-signed CA：`CN=QQMiniCodeCapture Local CA, O=QQMiniCodeCapture, C=CN`
- Android 7+ 需把用户 CA 装入信任链；Android 11+ 需手动从下载目录安装 PEM / Android 7+ requires the user CA in the trust store; Android 11+ needs manual PEM installation

**开源协议 / License**

继承自原项目，详见 [LICENSE](LICENSE) / Inherited from the original project, see [LICENSE](LICENSE)：

- ✅ 允许 / Allowed：免费使用、学习研究、二次开发（保留来源声明）/ Free use, study and modification with attribution retained
- ❌ 禁止 / Forbidden：商用贩卖、闭源分发、抹除来源声明后再发布 / Commercial resale, closed-source redistribution, or removing attribution

二改请保留来源 / Forks must keep attribution：<https://github.com/huojiujian2>

---


## 项目开发者与贡献者 / Developers & Contributors

- **huojiujian** — 原作者，QQMiniCode-gid 原始项目与 MITM 抓包框架 / Original author of QQMiniCode-gid and the MITM framework：[GitHub](https://github.com/huojiujian2)
- **psi-bit** — 本版二改：目标域名切换、凭证提取、UI 重写、真机验证 / Fork maintainer: host switch, credential extraction, UI rewrite and on-device verification：[GitHub](https://github.com/psi-bit)

---
