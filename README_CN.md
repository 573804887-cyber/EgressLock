<p align="center">
  <img src="docs/images/icon.png" width="112" height="112" alt="EgressLock 图标" />
</p>

<h1 align="center">EgressLock（出口锁）</h1>

<p align="center">
  <strong>macOS 原生应用级单 IP 内核出口锁。</strong><br/>
  基于 XNU 内核 PF 双向组锁 + 零直连 <code>sing-box</code> 专用暗门 —— 零虚拟机开销，与小火箭（Shadowrocket）/ Clash / Surge 零冲突共存。
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> ·
  <a href="docs/ARCHITECTURE_CN.md"><strong>深度技术原理文章</strong></a> ·
  <a href="#为什么做-egresslock">工作原理</a> ·
  <a href="#诚实防护边界">安全边界</a> ·
  <a href="#源码编译与安装">编译安装</a> ·
  <a href="SECURITY.md">安全声明</a>
</p>

---

## 演示视频

https://github.com/user-attachments/assets/f49a378a-8b36-446c-85cf-f601bd516138

## 界面实拍

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/images/main-protected.png" alt="保护中主界面" width="100%" /><br/>
      <sub><b>安全运行中</b> · 完整出口 IP + 一键截图打码</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/images/main-alert.png" alt="绕过红警界面" width="100%" /><br/>
      <sub><b>绕过红警</b> · 实时发现外部 Dock/自动更新拉起</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/images/main-lockdown.png" alt="紧急断网锁" width="100%" /><br/>
      <sub><b>紧急断网锁</b> · 主动停代理仍保持零泄漏</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>展开更多截图：固定单节点导入 · 多应用白名单 · 实时进程核验 · 7 项内核自检</strong></summary>
<br/>
<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/sheet-node.png" alt="固定单节点" width="100%" /><br/>
      <sub><b>固定住宅单节点</b> · 剪贴板一键识别与离线二维码识图</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/sheet-apps.png" alt="受保护应用白名单" width="100%" /><br/>
      <sub><b>多应用白名单</b> · 自动离线校验 Apple 签名扩展保护</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/sheet-processes.png" alt="实时进程核验" width="100%" /><br/>
      <sub><b>实时进程清单</b> · 直读内核 GID、签名哈希与 1989 套接字</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/sheet-selftest.png" alt="7 项内核自检" width="100%" /><br/>
      <sub><b>7 项内核自检</b> · 实测三代进程双栈直连送达为 0</sub>
    </td>
  </tr>
</table>
</details>

---

## 为什么做 EgressLock？

想让 macOS 桌面应用（例如 Claude Desktop、Cursor 等）长期稳定锁定在**唯一一条固定住宅 IP** 上，传统方案都有硬伤：
- **虚拟机方案**：动辄吃掉 8 GB 内存和几十 GB 硬盘，还把应用和宿主机项目文件彻底割裂；
- **纯代理参数方案**（`--proxy-server` / `HTTP_PROXY`）：一旦代理崩溃、系统开关 VPN、或子进程/UDP 绕行，极易静默回退直连暴露真实 IP；
- **全局 TUN 代理**：日常看网页/开发需要频繁切节点，但受保护应用需要死锁在固定单 IP，两者互相打架。

**EgressLock** 直接利用 macOS 原生内核能力实现了 **N1-v2 双向内核组锁架构**：

```text
  受控应用整棵进程树（Claude Desktop / Cursor / 任意 Apple 签名应用）
    │  主组 gid = _egressnet（子进程、渲染进程、被 launchd 领养的孤儿进程全部强制继承）
    │
    ├──[✗] 任何 IPv4 / IPv6 TCP 或 UDP 直连 ──▶ 被内核 PF_OUT 硬阻断
    │
    └──[✓] 127.0.0.1:1989（PF_OUT 放行 + PF_IN 仅允许 _egressproxy 监听防抢占）
              │
              ▼
        专用零直连 sing-box（主组 gid = _egressproxy）
          │  配置严格通过 /dev/stdin 内存注入（硬盘零明文凭据）
          │  彻底移除 DIRECT / freedom 出站，异常即断网绝不回退
          │  通过 bind_interface 直绑物理网卡（如 en0）
          │
          └──▶ 唯一固定住宅节点（彻底绕过小火箭 / Clash 虚拟网卡，零套娃零冲突）
```

### 核心特性

- **真正 Fail-Closed（异常即断网）**：无论是代理崩溃、点击「**紧急断网锁**」，还是你随意开关小火箭/Clash，`_egressnet` 组内应用都只断不漏，绝不回退真实 IP。
- **双向 `PF_IN` 端口防抢占锁**：即使专用代理退出，内核入站规则仍拦截非 `_egressproxy` 组对 `1989` 端口的通配监听接管（`0.0.0.0%lo0:1989` / `[::]%lo0:1989`）。
- **与小火箭 / Clash / Surge 零冲突**：专用代理直出物理网卡 `en0`，并通过物理网卡原生 UDP DNS 解析节点域名（自动屏蔽 `198.18.0.0/15` Fake-IP）。
- **零侵入、零抓包 MITM**：不修改任何目标应用签名、不破坏 Chromium 内部沙箱、不做任何 TLS 解密抓包。
- **固定单 IP + 10 协议纯离线导入**：支持剪贴板一键识别、拖入二维码截图（macOS 原生 Vision 离线识图）或粘贴链接，覆盖 `vless`（含 Reality）、`vmess`（标准 V2RayN 与小火箭原生）、`trojan`、`ss`、`hysteria`（v1）、`hysteria2`、`tuic`、`anytls`、`socks5`、`http/https`。节点凭据仅存 macOS 钥匙串（`io.egresslock.node`）。
- **自定义多应用白名单**：内置 **Claude Desktop**（含严格 37 组件签名/权限基线门禁），并支持从 `/Applications` 自由添加其他通过 Apple Developer 签名的 Mac 应用共享同一内核锁。
- **一键 7 项实时内核自检**：不到 2 秒真实拉起三代 `_egressnet` 进程树与 `_egressproxy` 探针，实测本机双栈 TCP/UDP 直连送达严格为 `0` 且 PF 拦截计数精确命中。

---

## 诚实防护边界

| 范围 | 防护方式 |
|---|---|
| 受控应用及全部子进程、渲染器、孤儿进程的 IPv4/IPv6 TCP·UDP 直连 | **内核 PF 硬阻断** |
| 专用代理（`_egressproxy`）访问非授权节点以外的任何目标 | **内核 PF 硬阻断** |
| 代理停止期间本地 `1989` 端口被普通进程通配抢占 | **内核 `PF_IN` 硬阻断** |
| 代理异常 / 触发紧急断网 / 开关小火箭 | **Fail-Closed（只断不漏）** |
| 从 Dock / 访达直接点开原版图标，或软件自动更新从外部重启 | **实时红警提醒**（每 5 秒核验，按 `⌘Q` 退出后从本软件重开） |
| Chrome 独立拉起的 `chrome-native-host` 桥接、系统 `mDNSResponder`、点击外链跳转外部浏览器 | **不在单应用拦截范围**（界面如实监测并标注） |

---

## 源码编译与安装

### 环境要求
- macOS 14+（Apple Silicon `arm64`，已在 macOS 15.7 实机完整验证）
- Xcode Command Line Tools（`xcode-select --install`）

### 编译打包

```bash
git clone https://github.com/573804887-cyber/EgressLock.git
cd EgressLock
chmod +x build.sh
./build.sh
```

`build.sh` 会自动下载并按 SHA-256 校验官方 `sing-box v1.14.11`（`darwin-arm64`）、生成应用图标、编译 C 辅助程序、写入内嵌 SHA-256 校验清单、编译 `EgressLock.app`、运行单元测试并输出干净的 `Release/EgressLock-1.0.0.zip`。

### 安装到「应用程序」

```bash
ditto -x -k Release/EgressLock-1.0.0.zip /Applications/
xattr -cr /Applications/EgressLock.app
open /Applications/EgressLock.app
```

> **关于开源版未公证提示**：自行编译的开源版本使用临时签名（ad-hoc signing）。如首次打开遇到系统拦截，执行一次 `xattr -cr /Applications/EgressLock.app` 即可；首次访问钥匙串 `io.egresslock.node` 时选择「**始终允许**」。

---

## 常见问题

### 开着小火箭时，Claude 内置预览浏览器打不开网页（提示 `ERR_BLOCKED_BY_CLIENT -20`）？
小火箭默认 Fake-IP 模式会把域名解析成 `198.18.0.0/15` 保留地址段，触发 Claude 内置浏览器的防 SSRF 非公网 IP 拦截。

**解决方法**：打开小火箭 → 配置 → 纯文本编辑，在 `[General]` 下方加上一行：
```ini
always-real-ip = *
```
保存并重连小火箭即可恢复正常。

### 如何彻底卸载并还原系统 PF 防火墙？
在软件里点击「**自检 → 彻底卸载并还原 PF**」，或在终端执行：
```bash
sudo /Library/Application\ Support/EgressLock/bin/uninstall-daemon.sh
rm -rf /Applications/EgressLock.app
```
卸载脚本会停止守护进程、清空 `com.apple/000.egresslock` 锚点、释放 `pfctl -E` 引用计数，并仅按安装清单记录的 `GeneratedUID` 删除本软件创建的 `_egressnet` / `_egressproxy` 组，绝不误删系统配置。

---

## 开源协议

- EgressLock 源码：[MIT License](LICENSE)
- 编译期拉取并内嵌的 `sing-box` 二进制：GNU GPLv3（上游项目：[SagerNet/sing-box](https://github.com/SagerNet/sing-box)）
