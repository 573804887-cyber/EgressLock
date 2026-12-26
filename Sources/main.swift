import AppKit
import Foundation
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    var status: NSStatusItem!
    var window: NSWindow!
    var timer: Timer?
    var head = NSMenuItem()
    var info = NSMenuItem()
    var launchItem = NSMenuItem()
    let model = Model()

    func applicationDidFinishLaunching(_ note: Notification) {
        NSApp.appearance = NSAppearance(named: .darkAqua)

        let menu = NSMenu()
        status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        head = NSMenuItem(title: "EgressLock  ·  初始化中", action: nil, keyEquivalent: "")
        menu.addItem(head)
        info = NSMenuItem(title: "正在检查内核状态…", action: nil, keyEquivalent: "")
        menu.addItem(info)
        menu.addItem(.separator())
        launchItem = menu.addItem(withTitle: "安全启动受保护应用", action: #selector(launchSelectedApp), keyEquivalent: "")
        launchItem.target = self
        menu.addItem(withTitle: "打开主面板", action: #selector(show), keyEquivalent: "").target = self
        menu.addItem(withTitle: "固定住宅节点 / 二维码", action: #selector(showNode), keyEquivalent: "").target = self
        menu.addItem(withTitle: "管理受保护应用", action: #selector(showApps), keyEquivalent: "").target = self
        menu.addItem(withTitle: "实时进程与连接", action: #selector(showProcesses), keyEquivalent: "").target = self
        menu.addItem(withTitle: "运行 7 项内核自检", action: #selector(runSelfTest), keyEquivalent: "").target = self
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出 EgressLock（内核规则保持生效）",
                     action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        status.menu = menu

        let hosting = NSHostingController(rootView: Panel(model: model))
        window = NSWindow(contentViewController: hosting)
        window.title = "EgressLock"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.styleMask = [.titled, .closable, .miniaturizable, .fullSizeContentView]
        window.backgroundColor = NSColor(red: 0.055, green: 0.068, blue: 0.095, alpha: 1.0)
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: .darkAqua)
        window.center()
        window.delegate = self

        model.changed = { [weak self] in
            self?.syncMenuBar()
        }
        syncMenuBar()
        show()

        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            guard let self, !self.model.testing else { return }
            self.model.refresh()
        }

        if CommandLine.arguments == [CommandLine.arguments[0], "--window-check"] {
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                let ok = self.window.isVisible && self.status.button != nil && self.model.data != nil
                print(ok ? "window, menu item, snapshot ready" : "window check incomplete")
                NSApp.terminate(nil)
            }
        }
    }

    private func syncMenuBar() {
        let lvl = model.data?.level ?? .needsDaemon
        let icon = NSImage(systemSymbolName: lvl.symbol, accessibilityDescription: "EgressLock \(lvl.badgeText)")
        if lvl == .unmanagedAlert {
            let cfg = NSImage.SymbolConfiguration(paletteColors: [.systemRed])
            status.button?.image = icon?.withSymbolConfiguration(cfg)
            status.button?.contentTintColor = .systemRed
        } else if lvl == .protected {
            let cfg = NSImage.SymbolConfiguration(paletteColors: [.systemTeal])
            status.button?.image = icon?.withSymbolConfiguration(cfg)
            status.button?.contentTintColor = .systemTeal
        } else if lvl == .failClosedLocked {
            let cfg = NSImage.SymbolConfiguration(paletteColors: [.systemOrange])
            status.button?.image = icon?.withSymbolConfiguration(cfg)
            status.button?.contentTintColor = .systemOrange
        } else {
            icon?.isTemplate = true
            status.button?.image = icon
            status.button?.contentTintColor = nil
        }
        status.button?.toolTip = "EgressLock · \(lvl.badgeText)"
        head.title = "EgressLock  ·  \(lvl.badgeText)"
        if let d = model.data {
            info.title = "上次核验 \(d.timeText) · 已锁 \(d.coverage.confinedCount) / 未受控 \(d.coverage.unconfinedDesktopRows.count)"
        }
        launchItem.title = "安全启动 \(model.selectedApp.name)"
        launchItem.isEnabled = (lvl == .readyToLaunch || lvl == .protected) && !model.actionBusy
    }

    @objc func show() {
        model.refresh()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func showNode() {
        model.activeSheet = .node
        show()
    }

    @objc func showApps() {
        model.activeSheet = .apps
        show()
    }

    @objc func showProcesses() {
        model.activeSheet = .processes
        show()
    }

    @objc func runSelfTest() {
        show()
        model.runSelfTest()
    }

    @objc func launchSelectedApp() {
        show()
        model.launchApp(model.selectedApp)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        show()
        return true
    }

    func applicationWillTerminate(_ note: Notification) {
        timer?.invalidate()
        if let status { NSStatusBar.system.removeStatusItem(status) }
    }
}

// MARK: - Embedded Unit Tests

private func runUnitTests() {
    // 1. UpdateCompatibility 19.x / 20.x baseline & pause rules
    let validLayout = "058ec30b0b91926fb66ddee86576f70d82cb5cb4f5f2eb670aa8dafbcb290ff1"
    let validPerms = "b68279d0ccfc0f15250e905e5f6090a2af61fcef1737e05368dc0ee4bfb5f69b"
    let s20 = UpdateCompatibility.Sample(
        version: "20.3155.1", build: "20.3155.1", engine: "45.8.2",
        layout: validLayout, permissions: validPerms,
        codeHash: Data(repeating: 0x11, count: 20), componentHashes: String(repeating: "a", count: 64)
    )
    precondition(s20.verdict == .candidate)
    var s20Patch = s20; s20Patch.version = "20.3200.0"; s20Patch.build = "20.3200.0"
    precondition(s20Patch.verdict == .candidate)
    var s21 = s20; s21.version = "21.0.0"; s21.build = "21.0.0"
    precondition(s21.verdict == .version)
    var sBadLayout = s20; sBadLayout.layout = String(repeating: "0", count: 64)
    precondition(sBadLayout.verdict == .layout)
    var sBadPerms = s20; sBadPerms.permissions = String(repeating: "f", count: 64)
    precondition(sBadPerms.verdict == .permissions)
    var sBadEngine = s20; sBadEngine.engine = "46.0.0"
    precondition(sBadEngine.verdict == .engine)
    print("PASS UpdateCompatibility 19.x/20.x gate & structural/permission pause rules")

    // 2. All 10 single-node protocols + zero-DIRECT invariants
    func assertZeroDirect(_ parsed: ParsedNode) {
        let obs = parsed.singBoxConfig["outbounds"] as? [[String: Any]]
        precondition(obs?.count == 1)
        let ob = obs![0]
        let t = (ob["type"] as? String) ?? ""
        precondition(NodeConfig.allowedProtocols.contains(t) && t != "direct" && t != "freedom")
        let route = parsed.singBoxConfig["route"] as? [String: Any]
        precondition((route?["final"] as? String) == "node")
        let inbs = parsed.singBoxConfig["inbounds"] as? [[String: Any]]
        precondition(inbs?.count == 1 && (inbs?[0]["listen"] as? String) == "127.0.0.1" && (inbs?[0]["listen_port"] as? Int) == 1989)
    }

    let vless = try! NodeConfig.parse(uri: "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&sni=example.com&pbk=PUBKEY123&sid=abcd&fp=chrome&flow=xtls-rprx-vision#US%20Res")
    precondition(vless.proto == "vless" && vless.port == 443 && vless.summary.tlsLabel == "REALITY" && vless.remark == "US Res")
    assertZeroDirect(vless)

    let vmessJSON = Data(#"{"v":"2","ps":"VMess-US","add":"us.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","host":"us.example.com","path":"/ws","tls":"tls"}"#.utf8).base64EncodedString()
    let vmess1 = try! NodeConfig.parse(uri: "vmess://\(vmessJSON)")
    precondition(vmess1.proto == "vmess" && vmess1.summary.transport == "WebSocket" && vmess1.remark == "VMess-US")
    assertZeroDirect(vmess1)

    let srVmessB64 = Data("auto:11111111-1111-1111-1111-111111111111@198.51.100.20:8443".utf8).base64EncodedString()
    let vmess2 = try! NodeConfig.parse(uri: "vmess://\(srVmessB64)?remarks=SR-Home&tls=1&peer=home.example.com&obfs=websocket&path=/ray")
    precondition(vmess2.proto == "vmess" && vmess2.port == 8443 && vmess2.remark == "SR-Home" && vmess2.summary.transport == "WebSocket")
    assertZeroDirect(vmess2)

    let trojan = try! NodeConfig.parse(uri: "trojan://secretpass@198.51.100.30:443?peer=t.example.com#Trojan-US")
    precondition(trojan.proto == "trojan" && trojan.remark == "Trojan-US")
    assertZeroDirect(trojan)

    let ssCred = Data("aes-256-gcm:mypw".utf8).base64EncodedString()
    let ss1 = try! NodeConfig.parse(uri: "ss://\(ssCred)@198.51.100.40:8388#SS1")
    precondition(ss1.proto == "shadowsocks" && ss1.needsUDP)
    assertZeroDirect(ss1)

    let ssLegacy = Data("chacha20-ietf-poly1305:pw2@198.51.100.41:8389".utf8).base64EncodedString()
    let ss2 = try! NodeConfig.parse(uri: "ss://\(ssLegacy)#SS2")
    precondition(ss2.proto == "shadowsocks" && ss2.port == 8389)
    assertZeroDirect(ss2)

    let hy1 = try! NodeConfig.parse(uri: "hysteria://198.51.100.49:36712?protocol=udp&auth=myauth&peer=hy1.example.com&insecure=1&upmbps=100&downmbps=200&alpn=hysteria&obfs=xplus&obfsParam=obfspw#HY1-US")
    precondition(hy1.proto == "hysteria" && hy1.port == 36712 && hy1.needsUDP && hy1.remark == "HY1-US")
    assertZeroDirect(hy1)

    let hy2 = try! NodeConfig.parse(uri: "hy2://pass123@198.51.100.50:443?sni=h.example.com&obfs=salamander&obfs-password=obpw#HY2")
    precondition(hy2.proto == "hysteria2" && hy2.needsUDP)
    assertZeroDirect(hy2)

    let tuic = try! NodeConfig.parse(uri: "tuic://11111111-1111-1111-1111-111111111111:pw@198.51.100.51:443?sni=t.example.com&alpn=h3#TUIC")
    precondition(tuic.proto == "tuic" && tuic.needsUDP)
    assertZeroDirect(tuic)

    let anytls = try! NodeConfig.parse(uri: "anytls://pw@198.51.100.52:443?sni=a.example.com#AnyTLS")
    precondition(anytls.proto == "anytls")
    assertZeroDirect(anytls)

    let srSocks = Data("user1:pass1@198.51.100.60:1080".utf8).base64EncodedString()
    let socks = try! NodeConfig.parse(uri: "socks://\(srSocks)?remarks=ResSocks")
    precondition(socks.proto == "socks" && socks.port == 1080 && socks.remark == "ResSocks")
    assertZeroDirect(socks)

    let httpNode = try! NodeConfig.parse(uri: "https://u:p@198.51.100.61:8443#ResHTTPS")
    precondition(httpNode.proto == "http" && httpNode.summary.transport == "HTTPS")
    assertZeroDirect(httpNode)

    do {
        _ = try NodeConfig.parse(uri: "direct://1.1.1.1:80")
        preconditionFailure("must reject direct scheme")
    } catch {}
    print("PASS Single-node link parser (all 10 protocols + zero-DIRECT invariants)")

    // 3. Multi-App Coverage _egressnet confinement & unmanaged bypass alert
    let claudeId = RegisteredApp.defaultClaude.bundle_id
    let cursorId = "com.todesktop.230313mzl4w4u92"
    let r1 = CoverageRow(id: 100, appBundleId: claudeId, appName: "Claude", name: "Claude", relation: "root", signed: true, viaProxy: 5, nonLocal: 0, otherLocal: 0, gid: 502, confined: true)
    let r2 = CoverageRow(id: 200, appBundleId: cursorId, appName: "Cursor", name: "Cursor", relation: "root", signed: true, viaProxy: 0, nonLocal: 2, otherLocal: 0, gid: 20, confined: false)
    let rep = CoverageReport(rows: [r1, r2], stable: true, unknownCount: 0, externalChildren: 0, egressnetGID: 502)
    precondition(rep.confinedCount(for: claudeId) == 1 && !rep.hasUnmanaged(for: claudeId))
    precondition(rep.confinedCount(for: cursorId) == 0 && rep.hasUnmanaged(for: cursorId))
    precondition(rep.hasUnmanagedDesktop)
    print("PASS Multi-app _egressnet confinement & unmanaged alert logic")
}

// MARK: - Headless Preview Renderer

private func renderPreviewPNG(args: [String]) -> Never {
    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)
    app.appearance = NSAppearance(named: .darkAqua)

    let mode = args.dropFirst().first ?? "ok"
    let m = Model(previewMode: mode)
    let rootView: AnyView
    switch mode {
    case "node": rootView = AnyView(NodeSheetView(model: m))
    case "apps": rootView = AnyView(AppsSheetView(model: m))
    case "procs": rootView = AnyView(ProcessesSheetView(model: m))
    case "tests": rootView = AnyView(SelfTestSheetView(model: m))
    default: rootView = AnyView(Panel(model: m))
    }

    let hosting = NSHostingView(rootView: rootView.environment(\.colorScheme, .dark))
    let size = hosting.fittingSize
    hosting.setFrameSize(size)
    hosting.layoutSubtreeIfNeeded()
    guard let bitmap = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds) else { exit(1) }
    hosting.cacheDisplay(in: hosting.bounds, to: bitmap)
    guard let png = bitmap.representation(using: .png, properties: [:]) else { exit(1) }
    FileHandle.standardOutput.write(png)
    exit(0)
}

// MARK: - CLI Dispatch

let args = Array(CommandLine.arguments.dropFirst())
if args == ["--check-update"] {
    let r = UpdateCompatibility.report()
    print("\(r.label) · \(r.verdict.rawValue)。\(r.note)")
    exit(r.verdict == .candidate ? 0 : 1)
}
if args == ["--read-only"] {
    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .iso8601
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    FileHandle.standardOutput.write(try encoder.encode(Snapshot.read()))
    print()
    exit(0)
}
if args == ["--unit"] {
    runUnitTests()
    exit(0)
}
if args.first == "--preview" {
    renderPreviewPNG(args: args)
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.setActivationPolicy(.accessory)
app.delegate = delegate
app.run()
