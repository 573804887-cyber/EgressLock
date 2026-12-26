# 放弃虚拟机和全局代理：我用 macOS 原生内核防火墙写了一个单 IP 出口锁（EgressLock）

> 项目开源地址：[https://github.com/573804887-cyber/EgressLock](https://github.com/573804887-cyber/EgressLock)  
> 协议：MIT（源码） / 内置官方 `sing-box` 二进制遵循 GPLv3

---

## 一、背景：Mac 上锁死单个桌面 App 的出口 IP，为什么这么难？

如果你是 macOS 重度 AI 开发者（日常同时开着 Claude Desktop、Cursor、终端和浏览器），大概率经历过这个极其折磨人的两难局面：

- **一方面**，部分桌面端 AI 应用对登录环境、出口 IP 一致性非常敏感——日常写代码看文档难免频繁切换小火箭 / Clash 节点，一不小心就导致目标 App 跟着 **IP 漂移**，甚至在代理崩溃或切换瞬间静默直连，直接暴露本地真实 IP；
- **另一方面**，传统隔离方案几乎都有绕不开的硬伤：

| 方案路线 | 典型做法 | 核心短板 |
|---|---|---|
| **路线 1：虚拟机 / 云桌面隔离** | 单独跑一套虚拟机系统来运行目标 App | 吃掉大量内存与磁盘空间，**最致命的是把 App 和宿主机本地项目文件、Git 仓库、工具链彻底割裂**，日常开发协作极其痛苦 |
| **路线 2：应用层代理参数 / 全局 TUN** | 传 `--proxy-server`、配 `HTTP_PROXY`，或靠全局代理分流规则 | 代理崩溃/重启会静默回退直连；WebRTC / UDP / 孤儿辅助进程极易逃逸；且全局规则与日常手动切节点互相打架 |
| **路线 3：原生内核级单应用出口锁（本文方案）** | **EgressLock**：XNU 内核 `pf` 双向组锁 + 零直连 `sing-box` | **留在你自己的 macOS 主系统里直接读写本地项目**，0 虚拟机开销、0 直连回退、与小火箭 / Clash 零冲突共存 |

核心目标非常纯粹：**不碰虚拟机、不破坏目标 App 原本签名和内部沙箱、不干扰日常代理工具，只用 macOS 内核自带的能力，把指定桌面 App 及其全部子进程硬锁在唯一一条固定住宅 IP 上。**

---

## 二、核心架构：N1-v2 双向内核组锁

**EgressLock** 采用原生 LaunchDaemon 守护进程 + macOS XNU 内核 Packet Filter（`pf`）实现真正的 **Fail-Closed（异常即断网，绝不回退直连）** 隔离：

```text
  受控应用整棵进程树（Claude Desktop / Cursor / 任意 Apple 签名 .app）
    │  主组 gid = _egressnet（由特权辅助器 drop_privs 降权注入）
    │  子进程、渲染器、GPU 进程、甚至被 launchd(PID 1) 领养的孤儿孙进程全部不可逆继承
    │
    ├──[✗] 任何 IPv4 / IPv6 TCP 或 UDP 直连 ──▶ 内核 PF_OUT 硬阻断（block return out quick）
    │
    └──[✓] 127.0.0.1:1989（PF_OUT 放行 + PF_IN 强制校验监听者属于 _egressproxy 组）
              │
              ▼
        零直连 sing-box（独立主组 gid = _egressproxy）
          │  配置严格经由 /dev/stdin 内存管道注入（硬盘零明文凭据）
          │  彻底移除 DIRECT / freedom 出站，节点断线或停机时严格拒绝流量
          │  通过 bind_interface 直绑当前物理网卡（如 Wi-Fi en0）
          │
          └──▶ 唯一固定住宅节点（彻底绕过小火箭 / Clash 的 utun 虚拟网卡）
```

### 为什么这套架构是真正的「只断不漏」？

1. **进程组身份由内核强制遗传**：一旦目标应用在 `_egressnet` 主组下启动，后续派生的所有 Electron Helper、Renderer、Crashpad，哪怕父进程退出被 `launchd (PID 1)` 领养，内核凭证里的主组 GID 依然锁死在 `_egressnet`，无法靠「换壳开子进程」逃逸。
2. **专用代理自身也被内核上锁**：`sing-box` 运行在另一个独立组 `_egressproxy` 下，PF 规则只允许它连接当前已解析出的**唯一节点真实 IP + 端口**，其余一切出站直连同样全部阻断。
3. **无 `DIRECT` 出站**：`sing-box` 配置里只保留唯一 1 个节点出站，`route.final` 写死为 `"node"`。无论是代理进程意外退出、网络波动，还是用户主动按下「**紧急断网锁**」，受控应用只会瞬间断网，**绝不会回退到本机真实 IP**。
4. **物理网卡直出防套娃**：通过 `bind_interface: "en0"` 直接绑定宿主机物理网卡，彻底绕开 Shadowrocket / Clash / Surge 创建的 `utun` 虚拟隧道。你日常随便开/关/切换小火箭节点，受控应用的出口 IP 纹丝不动。

---

## 三、实机踩出来的 4 个 macOS 底层硬核细节

把概念跑通很容易，但在真实 macOS 15 + Apple Silicon + Shadowrocket + Electron 45 环境下做到稳定零事故，真正决定成败的是下面 4 个实机深水坑：

### 1. 为什么单向 `PF_OUT` 不够，必须加双向 `PF_IN` 防端口抢占？

在常规思路里，大家只写出站规则 `pass out on lo0 to 127.0.0.1 port 1989 group _egressnet`。但实测发现一个隐蔽漏洞：
> 如果专用代理（`127.0.0.1:1989`）意外退出，普通用户进程虽然直接绑定 `127.0.0.1:1989` 可能会受限，但在 macOS 上通过通配地址 `0.0.0.0%lo0:1989` 或 `[::]%lo0:1989` 可以成功抢占监听该端口！

因此 EgressLock 在同一个内核锚点 `com.apple/000.egresslock` 中补上了 **双向 `PF_IN` 组身份锁**：
```pf
pass in quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port = 1989 group _egressproxy flags any no state
block return in quick inet proto tcp from any to any port = 1989
block return in quick inet6 proto tcp from any to any port = 1989
```
只要监听 `1989` 端口的套接字不属于 `_egressproxy` 组，内核在入站阶段直接拒绝握手（实测 `accepted_v4=0, accepted_v6=0`），彻底堵死本地端口劫持。

### 2. macOS XNU `NGROUPS_MAX = 16` 静默陷阱

在编写 C 语言特权降权启动器（`egress-launch`）时，需要让目标应用在主组设为 `_egressnet` 的同时保留用户的附加组（如 `staff` 等）以正常读写本机项目文件和 Keychain。

但在真实 macOS 用户账户中，用户默认归属的附加组数量很容易达到 **17 个甚至更多**，而 XNU 内核对 `setgroups(2)` 强制施加了 `NGROUPS_MAX = 16` 的硬上限——只要多传 1 个组，`setgroups()` 就会直接返回 `EINVAL` 导致应用启动前静默失败！

解决方案是在 `egress_launch.c` 中严格将组数组截断在 `NGROUPS_MAX`（16）以内，优先放入 `primary_gid (_egressnet)` 与 `staff (20)`，并用 `FD_CLOEXEC` 管道把 `execve` 前的任何底层错误准确回传给守护进程。

### 3. 绕开小火箭 Fake-IP 的物理网卡原生 DNS 解析

当用户开着小火箭且导入的是**域名型节点**时，如果守护进程直接调用系统 `getaddrinfo()`，拿到的大概率是 `198.18.0.0/15`（Fake-IP）。一旦把 Fake-IP 写进 PF 放行规则，直绑 `en0` 的 `sing-box` 就会彻底连不上远端服务器。

EgressLock 的守护进程会通过 `scutil` 读取当前物理网卡对应的真实 DNS 服务器，并用 `IP_BOUND_IF` 套接字选项**直接从物理网卡 `en0` 发送原生 UDP DNS 查询**，同时自动过滤 `198.18.0.0/15` 和 Fake-IPv6 段，确保解析出来的永远是节点服务器的真实公网 IP。

### 4. 实用彩蛋：解决开小火箭时 Claude 内置浏览器报错 `ERR_BLOCKED_BY_CLIENT (-20)`

很多同时开小火箭和 Claude Desktop 的同学可能遇到过一个玄学问题：聊天和外部 Chrome 操控都正常，唯独 **Claude 内置预览浏览器打开网页直接报 `ERR_BLOCKED_BY_CLIENT (-20)`**。

排查源码后的真实原因非常清楚：Electron/Claude 内置浏览器的 `PreviewContext` 在加载前会调用 `session.resolveHost` 做防 SSRF 检查，一旦域名被小火箭 Fake-IP 解析为 `198.18.0.0/15`（RFC 2544 非公网保留段），内置浏览器就会直接拦掉请求。

**一行配置解决**：打开小火箭 → 配置 → 纯文本编辑，在 `[General]` 下加上：
```ini
always-real-ip = *
```
保存重连小火箭后，域名解析恢复真实公网 IP，内置预览浏览器立刻恢复正常，且不影响小火箭原本的规则分流。

---

## 四、设计克制：为什么不做「多节点一键切换」与「TLS 抓包」？

在做产品取舍时，EgressLock 刻意砍掉了两个看似很酷、实则有害的功能：

1. **只做单 IP 固定节点，不做多节点切换**：目标应用最怕 IP 频繁变动，单节点锁定 + 一键识别剪贴板/二维码截图（调用 macOS 原生 Vision 离线识图，支持 10 种常见协议），密钥只存 macOS 钥匙串（`io.egresslock.node`），硬盘零明文配置。
2. **零侵入、零抓包 MITM**：绝不修改目标 App 的 Apple 签名、绝不破坏 Chromium 内部沙箱、绝不注入 dylib、绝不解密 TLS 流量，只对 Chromium/Electron 应用传递最干净的标准 `--proxy-server=http://127.0.0.1:1989`，将客户端异常指纹风险降到最低。
3. **支持自定义扩展其他 Mac 应用**：除内置 Claude Desktop（带 37 组件签名与权限基线复核门禁）外，你可以随时从 `/Applications` 添加 Cursor、ChatGPT 等任何具备有效 Apple Developer `TeamIdentifier` 签名的应用，统一纳入 root 独占白名单共享同一个内核出口锁。

---

## 五、界面预览与一键 7 项实时内核自检

整个桌面端用纯原生 SwiftUI 打造，采用极简深空黑硬件玻璃风格：顶部完整显示实测出口 IP（旁边附带一颗眼睛图标，发截图时一键隐藏后两段），底部提供**一键紧急断网锁**与**实时 7 项内核自检**。

| 保护中主界面 | 绕过红警提醒 | 7 项实时内核自检 |
| :---: | :---: | :---: |
| ![保护中](images/main-protected.png) | ![绕过红警](images/main-alert.png) | ![内核自检](images/sheet-selftest.png) |

点击「**运行 7 项实时内核自检**」，守护进程会在 2 秒内纯离线实测：
1. 前置正对照（确认普通软件联网正常）；
2. `com.apple/000.egresslock` 锚点及 `PF_IN` 1989 防抢占规则完整；
3. 拉起真实三代 `_egressnet` 进程树（父 → 子 → 被 `launchd` 领养的孤儿孙进程），向本机 IPv4/IPv6 TCP & UDP 对照监听发起直连，验证送达严格为 `0` 且 PF 规则计数精确命中；
4. 拉起 `_egressproxy` 探针验证代理自身直连送达为 `0`；
5. 校验内置 `sing-box` SHA-256 摘要与 1989 端口归属；
6. 离线复核已登记应用 Apple 签名与 Claude 37 组件基线；
7. 后置正对照（确认测试无任何副作用，不牵连小火箭及其他软件）。

---

## 六、诚实防护边界（绝不夸大宣传）

任何安全工具都应该如实说明自己的能力边界。EgressLock **不是魔法「防封神器」**，它所做的是在操作系统内核层彻底消除 **IP 漂移、直连泄漏和虚拟机割裂**：

| 防护对象 | 实际机制 |
|---|---|
| 受控 App 及其全部子进程/渲染器/孤儿进程的 IPv4 & IPv6 TCP/UDP 直连 | **内核 PF 硬阻断** |
| 专用代理进程向非授权节点以外的任何直连 | **内核 PF 硬阻断** |
| 代理停止期间本地 1989 端口被通配抢占 | **内核 `PF_IN` 硬阻断** |
| 代理崩溃 / 主动断网锁 / 开关小火箭 | **Fail-Closed（只断不漏）** |
| 用户误从 Dock / 访达直接打开原版图标，或软件自动更新从外部重启 | **实时红警提醒**（需按 `⌘Q` 退出后从 EgressLock 启动） |
| Chrome 独立拉起的 `chrome-native-host`、系统代查 DNS、点击链接外跳浏览器 | **不在单应用拦截范围**（进程面板如实标注） |

---

## 七、3 步从源码编译安装

```bash
# 1. 克隆仓库
git clone https://github.com/573804887-cyber/EgressLock.git
cd EgressLock

# 2. 一键自动拉取并校验 sing-box、编译 C 辅助器、生成图标并打包
chmod +x build.sh
./build.sh

# 3. 安装到「应用程序」并启动
ditto -x -k Release/EgressLock-1.0.0.zip /Applications/
xattr -cr /Applications/EgressLock.app
open /Applications/EgressLock.app
```

卸载同样零残留：在软件里点 **自检 → 彻底卸载并还原 PF**，或执行 `sudo /Library/Application\ Support/EgressLock/bin/uninstall-daemon.sh`，即可完整清除锚点、释放 `pfctl -E` 引用计数并删除本软件创建的专用系统组。

---

如果这个项目帮你省掉了沉重的虚拟机、或者解决了日常切节点串 IP 的烦恼，欢迎去 GitHub 点一颗 ⭐ **Star** 支持一下：

👉 **[https://github.com/573804887-cyber/EgressLock](https://github.com/573804887-cyber/EgressLock)**
