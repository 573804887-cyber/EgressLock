<p align="center">
  <img src="docs/images/icon.png" width="112" height="112" alt="EgressLock Icon" />
</p>

<h1 align="center">EgressLock</h1>

<p align="center">
  <strong>Kernel-level single-IP egress lock for macOS desktop apps.</strong><br/>
  Native XNU PF group isolation + zero-DIRECT <code>sing-box</code> tunnel — zero VM overhead, zero conflict with Shadowrocket / Clash / Surge.
</p>

<p align="center">
  <a href="README_CN.md"><strong>简体中文</strong></a> ·
  <a href="docs/ARCHITECTURE_CN.md"><strong>技术深度解析 (CN)</strong></a> ·
  <a href="#why-egresslock">Architecture</a> ·
  <a href="#honest-protection-boundaries">Security Model</a> ·
  <a href="#build-from-source">Build &amp; Install</a> ·
  <a href="SECURITY.md">Security Policy</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon-0d1117?style=flat-square&logo=apple" alt="macOS 14+ Apple Silicon" />
  <img src="https://img.shields.io/badge/Isolation-XNU%20PF%20Bidirectional%20Lock-10b981?style=flat-square" alt="XNU PF Lock" />
  <img src="https://img.shields.io/badge/Fallback-Zero%20DIRECT%20%2F%20Fail--Closed-f59e0b?style=flat-square" alt="Fail Closed" />
  <img src="https://img.shields.io/badge/License-MIT-3b82f6?style=flat-square" alt="MIT License" />
</p>

---

## Demo Video

https://github.com/user-attachments/assets/f49a378a-8b36-446c-85cf-f601bd516138

## Preview

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/images/main-protected.png" alt="Protected State" width="100%" /><br/>
      <sub><b>Protected</b> · Full exit IP + 1-click screenshot mask</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/images/main-alert.png" alt="Unmanaged Bypass Alert" width="100%" /><br/>
      <sub><b>Bypass Alert</b> · Flags direct Dock/updater launches</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/images/main-lockdown.png" alt="Fail-Closed Kill Switch" width="100%" /><br/>
      <sub><b>Kill-Switch</b> · Fail-closed lockdown, zero IP leak</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>More screenshots: Single Node Import · Multi-App Allowlist · Live Processes · 7-Check Kernel Self-Test</strong></summary>
<br/>
<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/sheet-node.png" alt="Single Pinned Node" width="100%" /><br/>
      <sub><b>Single Pinned Node</b> · Offline clipboard &amp; QR Vision decode</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/sheet-apps.png" alt="Protected Apps Allowlist" width="100%" /><br/>
      <sub><b>Multi-App Allowlist</b> · Apple-signed macOS apps</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/sheet-processes.png" alt="Live Process Inspector" width="100%" /><br/>
      <sub><b>Process Inspector</b> · Kernel GID, cdhash &amp; :1989 sockets</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/sheet-selftest.png" alt="7-Check Kernel Self-Test" width="100%" /><br/>
      <sub><b>7-Check Self-Test</b> · Live IPv4/IPv6 TCP &amp; UDP verification</sub>
    </td>
  </tr>
</table>
</details>

---

## Why EgressLock?

Keeping a macOS desktop app pinned to a fixed residential IP is surprisingly hard:
- **Virtual Machines** eat 8+ GB of RAM and tens of GB of disk space while isolating your local files and workflow.
- **Plain proxy flags** (`--proxy-server`, `HTTP_PROXY`) can leak via WebRTC/UDP, child processes, proxy crashes, or system VPN toggles.
- **TUN-mode VPNs** apply globally and often clash when you want one app pinned to a fixed residential IP while your daily VPN (Shadowrocket / Clash / Surge) switches regions freely.

**EgressLock** solves this natively on macOS using the **N1-v2 Bidirectional Kernel Group Lock**:

```text
  Confined App Tree (Claude Desktop / Cursor / any signed macOS .app)
    │  primary gid = _egressnet (inherited by all helpers, renderers & launchd orphans)
    │
    ├──[✗] Any direct IPv4 / IPv6 TCP or UDP ──▶ BLOCKED by XNU PF_OUT
    │
    └──[✓] 127.0.0.1:1989 (PF_OUT allow + PF_IN group=_egressproxy port-hijack lock)
              │
              ▼
        Zero-DIRECT sing-box (primary gid = _egressproxy)
          │  config piped strictly via /dev/stdin (zero credentials on disk)
          │  no DIRECT / freedom outbound — strict fail-closed on disconnect
          │  bound directly to physical NIC (e.g. en0) via bind_interface
          │
          └──▶ Single Pinned Residential IP Node (bypasses Shadowrocket / Clash utun)
```

### Core Capabilities

- **True Fail-Closed Lockdown**: If the proxy exits, crashes, or you trigger the **Kill-Switch**, `_egressnet` processes stay cleanly disconnected — never falling back to your real IP.
- **Bidirectional `PF_IN` Port-Hijack Defense**: Kernel `PF_IN` rules reject connections to port `1989` unless the listening socket is owned by `_egressproxy`, defeating wildcard `0.0.0.0%lo0:1989` / `[::]%lo0:1989` hijacking.
- **Zero Conflict with Daily VPNs**: `sing-box` binds directly to your physical interface (`en0`) and resolves node hostnames via physical-interface UDP DNS (automatically rejecting `198.18.0.0/15` Fake-IPs). Toggle Shadowrocket / Clash freely without affecting locked apps.
- **Zero Anti-Tamper / MITM Footprint**: Original Apple code signatures and Chromium internal sandboxes remain untouched. Zero TLS decryption/MITM.
- **Single Pinned Node (10 Protocols, 100% Offline)**: Built for IP stability. Import from clipboard, drag-and-drop QR screenshot (Apple Vision offline decode), or paste share URI for `vless` (incl. Reality), `vmess` (V2RayN & Shadowrocket native), `trojan`, `ss`, `hysteria` (v1), `hysteria2`, `tuic`, `anytls`, `socks5`, and `http/https`. Secrets live only in macOS Keychain (`io.egresslock.node`).
- **Custom Multi-App Allowlist**: Built-in **Claude Desktop** (with strict 37-component static update/entitlement gating) plus any `/Applications/*.app` verified offline via `codesign --verify --strict` + Apple Developer `TeamIdentifier`.
- **1-Click Live 7-Check Kernel Self-Test**: Spawns real `_egressnet` 3-generation process trees (including `launchd`-adopted orphans) and `_egressproxy` probes against local IPv4/IPv6 TCP & UDP listeners to verify zero delivery + exact PF counter hits in <2 seconds.

---

## Honest Protection Boundaries

| Scope | Enforcement |
|---|---|
| Confined app + all child, renderer & orphan processes (IPv4 & IPv6 TCP/UDP direct) | **Kernel PF Hard Block** |
| Proxy process (`_egressproxy`) direct egress to non-node hosts | **Kernel PF Hard Block** |
| Local port `1989` wildcard hijack while proxy is down | **Kernel `PF_IN` Hard Block** |
| Proxy crash / Kill-Switch / Shadowrocket or Clash toggle | **Fail-Closed (Zero Fallback)** |
| Launching an app directly from Dock, Finder, or external updater | **Live Red Alert** (polls every 5s; quit with `⌘Q` & relaunch via EgressLock) |
| Chrome's independent `chrome-native-host`, system `mDNSResponder` DNS, external browser links | **Outside single-app scope** (monitored & surfaced transparently) |

---

## Build from Source

### Requirements
- macOS 14+ (Apple Silicon `arm64`, tested on macOS 15.7)
- Xcode Command Line Tools (`xcode-select --install`)

### Build & Install

```bash
git clone https://github.com/573804887-cyber/EgressLock.git
cd EgressLock
chmod +x build.sh
./build.sh
```

`build.sh` automatically downloads and SHA-256-verifies official `sing-box v1.14.11` (`darwin-arm64`), generates `AppIcon.icns`, compiles hardened C helpers (`-Wall -Wextra -Werror`), embeds a SHA-256 integrity manifest, builds `EgressLock.app`, runs unit tests, and creates `Release/EgressLock-1.0.0.zip`.

Install the clean bundle to `/Applications`:

```bash
ditto -x -k Release/EgressLock-1.0.0.zip /Applications/
xattr -cr /Applications/EgressLock.app
open /Applications/EgressLock.app
```

> **Note on unsigned / ad-hoc builds**: Open-source builds are ad-hoc signed (`codesign --sign -`). If macOS Gatekeeper blocks first launch, run `xattr -cr /Applications/EgressLock.app`. When macOS prompts for Keychain access to `io.egresslock.node`, choose **Always Allow**.

---

## FAQ

### Built-in preview browser in Claude Desktop shows `ERR_BLOCKED_BY_CLIENT (-20)` while Shadowrocket is ON?
Shadowrocket's Fake-IP mode maps domains to `198.18.0.0/15`, which triggers Electron/Claude's built-in SSRF filter for non-public IPs.

**Fix**: In Shadowrocket -> Config -> Edit Plain Text -> under `[General]`, add:
```ini
always-real-ip = *
```
Save and reconnect Shadowrocket.

### How do I completely uninstall EgressLock?
Open **Self-Test (自检) -> Uninstall & Restore PF**, or run:
```bash
sudo /Library/Application\ Support/EgressLock/bin/uninstall-daemon.sh
rm -rf /Applications/EgressLock.app
```
This cleanly stops `io.egresslock.daemon`, flushes `com.apple/000.egresslock`, releases the `pfctl -E` reference token, deletes only the `_egressnet` / `_egressproxy` groups created by EgressLock (matched by recorded `GeneratedUID`), and removes `/Library/Application Support/EgressLock`.

---

## License

- EgressLock source code: [MIT License](LICENSE)
- Bundled `sing-box` binary (downloaded at build time): GNU GPLv3 ([SagerNet/sing-box](https://github.com/SagerNet/sing-box))
