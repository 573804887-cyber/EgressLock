import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum SheetRoute: String, Identifiable {
    case apps
    case node
    case processes
    case tests

    var id: String { rawValue }
}

final class Model: ObservableObject {
    @Published var data: Snapshot?
    @Published var activeSheet: SheetRoute? = nil
    @Published var selectedBundleId: String = RegisteredApp.defaultClaude.bundle_id
    @Published var savedSummary: NodeSummary?
    @Published var bypassVPNTunnel: Bool = true
    @Published var uriInput: String = ""
    @Published var banner: (ok: Bool, text: String)?
    @Published var actionBusy = false
    @Published var testing = false
    @Published var testReport: SelfTestReport?
    @Published var lastProbe: ExitProbeResult?
    @Published var hideIP: Bool = false
    @Published var staticPreview = false

    private let workQueue = DispatchQueue(label: "io.egresslock.worker", qos: .userInitiated)
    private var autoSynced = false
    var changed: (() -> Void)?

    init(previewMode: String? = nil) {
        if let mode = previewMode {
            self.staticPreview = true
            self.data = Snapshot.previewFixture(mode: mode)
            self.savedSummary = NodeSummary(
                proto: "HYSTERIA",
                maskedHost: "198.51.*.*",
                port: 36712,
                remark: "US Residential",
                transport: "QUIC/UDP",
                tlsLabel: "TLS",
                insecureTLS: false,
                isDomain: false
            )
            self.lastProbe = self.data?.daemon?.last_probe
            if mode == "tests" {
                self.testReport = SelfTestReport(
                    ok: true,
                    checks: EgressCheckDefinition.all.map {
                        SelfTestItem(id: $0.id, ok: true, detail: "内核实时验证通过（0 泄漏 / 规则完整）")
                    },
                    error: nil
                )
            }
            return
        }
        if let raw = NodeKeychain.load(), let parsed = try? NodeConfig.parse(uri: raw) {
            savedSummary = parsed.summary
        }
        refresh()
    }

    var apps: [RegisteredApp] {
        data?.apps ?? [.defaultClaude]
    }

    var selectedApp: RegisteredApp {
        if let found = apps.first(where: { $0.bundle_id == selectedBundleId }) {
            return found
        }
        return apps.first ?? .defaultClaude
    }

    func refresh() {
        guard !staticPreview else { return }
        workQueue.async {
            let snap = Snapshot.read()
            DispatchQueue.main.async {
                self.data = snap
                if let p = snap.daemon?.last_probe { self.lastProbe = p }
                if let bp = snap.daemon?.bypass_vpn_tunnel { self.bypassVPNTunnel = bp }
                if !snap.apps.contains(where: { $0.bundle_id == self.selectedBundleId }),
                   let first = snap.apps.first {
                    self.selectedBundleId = first.bundle_id
                }
                self.changed?()
                self.syncSavedNodeIfNeeded(snap)
            }
        }
    }

    private func syncSavedNodeIfNeeded(_ snap: Snapshot) {
        guard !autoSynced, !actionBusy,
              let d = snap.daemon, d.pf_active, !d.node_configured, d.proxy_paused != true,
              let raw = NodeKeychain.load(),
              let parsed = try? NodeConfig.parse(uri: raw) else { return }
        autoSynced = true
        applyParsedNode(parsed, saveToKeychain: false, silentSuccess: true)
    }

    func installDaemon() {
        runAction("正在安装内核防护服务…") {
            let msg = try DaemonClient.installDaemon()
            if let raw = NodeKeychain.load(), let parsed = try? NodeConfig.parse(uri: raw) {
                _ = try? DaemonClient.applyNode(parsed, bypassVPNTunnel: self.bypassVPNTunnel)
            }
            return msg.isEmpty ? "内核防护服务已安装并激活。" : msg
        }
    }

    func uninstallDaemon() {
        runAction("正在彻底卸载内核防护服务…") {
            let msg = try DaemonClient.uninstallDaemon()
            DispatchQueue.main.async {
                self.lastProbe = nil
                self.testReport = nil
            }
            return msg.isEmpty ? "内核防护服务已卸载并还原 PF。" : msg
        }
    }

    func importURIString(_ raw: String) {
        do {
            let parsed = try NodeConfig.parse(uri: raw)
            uriInput = ""
            applyParsedNode(parsed, saveToKeychain: true, silentSuccess: false)
        } catch {
            banner = (false, error.localizedDescription)
        }
    }

    func importFromClipboard() {
        let pb = NSPasteboard.general
        if let str = pb.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines),
           str.contains("://") {
            importURIString(str)
            return
        }
        if let img = NSImage(pasteboard: pb) {
            importQRImage(img)
            return
        }
        if let urls = pb.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
           let first = urls.first {
            importQRFile(first)
            return
        }
        banner = (false, "剪贴板中未检测到节点链接或二维码图片。")
    }

    func importQRImage(_ image: NSImage) {
        do {
            let uri = try NodeConfig.decodeQR(from: image)
            importURIString(uri)
        } catch {
            banner = (false, error.localizedDescription)
        }
    }

    func importQRFile(_ url: URL) {
        do {
            let uri = try NodeConfig.decodeQR(fromFile: url)
            importURIString(uri)
        } catch {
            banner = (false, error.localizedDescription)
        }
    }

    func pickQRImage() {
        let panel = NSOpenPanel()
        panel.title = "选择包含节点二维码的图片"
        panel.allowedContentTypes = [.png, .jpeg, .tiff, .bmp, .heic, .webP]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            importQRFile(url)
        }
    }

    func pickMacAppToProtect() {
        let panel = NSOpenPanel()
        panel.title = "选择要加入内核出口锁保护的 Mac 应用"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.treatsFilePackagesAsDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            registerApp(path: url.path)
        }
    }

    func registerApp(path: String) {
        runAction("正在离线校验签名并登记应用…") {
            let res = try DaemonClient.registerApp(path: path)
            if let app = res.app {
                DispatchQueue.main.async { self.selectedBundleId = app.bundle_id }
                return "已核验 Apple 签名（\(app.team_id)），\(app.name) 已加入内核出口锁。"
            }
            return "应用已加入内核出口锁。"
        }
    }

    func removeApp(_ app: RegisteredApp) {
        runAction("正在移除 \(app.name)…") {
            _ = try DaemonClient.removeApp(bundleId: app.bundle_id)
            return "已从受保护列表中移除 \(app.name)。"
        }
    }

    func toggleBypassVPN(_ newValue: Bool) {
        bypassVPNTunnel = newValue
        guard let raw = NodeKeychain.load(), let parsed = try? NodeConfig.parse(uri: raw) else { return }
        applyParsedNode(parsed, saveToKeychain: false, silentSuccess: false)
    }

    private func applyParsedNode(_ parsed: ParsedNode, saveToKeychain: Bool, silentSuccess: Bool) {
        actionBusy = true
        if !silentSuccess { banner = nil }
        workQueue.async {
            if saveToKeychain { _ = NodeKeychain.save(parsed.rawURI) }
            do {
                let status = try DaemonClient.applyNode(parsed, bypassVPNTunnel: self.bypassVPNTunnel)
                let probe = try? DaemonClient.probeExit()
                let snap = Snapshot.read()
                DispatchQueue.main.async {
                    self.actionBusy = false
                    self.savedSummary = parsed.summary
                    self.data = snap
                    self.lastProbe = probe ?? status.last_probe
                    if !silentSuccess {
                        if let probe {
                            let ipText = probe.displayIP(hideSensitive: self.hideIP)
                            self.banner = (true, "固定出口已激活：\(probe.country) · \(ipText)（\(probe.latency_ms) ms）")
                        } else {
                            self.banner = (true, "节点已载入专用零直连代理（127.0.0.1:1989）。")
                        }
                    }
                    self.changed?()
                }
            } catch {
                let snap = Snapshot.read()
                DispatchQueue.main.async {
                    self.actionBusy = false
                    self.savedSummary = parsed.summary
                    self.data = snap
                    self.banner = (false, error.localizedDescription)
                    self.changed?()
                }
            }
        }
    }

    func clearSavedNode() {
        runAction("正在清除固定节点并锁定断网…") {
            NodeKeychain.clear()
            _ = try? DaemonClient.stopProxy(clearNode: true)
            DispatchQueue.main.async {
                self.savedSummary = nil
                self.lastProbe = nil
            }
            return "已清除固定节点，内核 PF 继续封死全部直连。"
        }
    }

    func engageKillSwitch() {
        runAction("正在切断专用代理（保持断网锁）…") {
            _ = try DaemonClient.stopProxy(clearNode: false)
            return "已触发紧急断网锁：专用代理已切断，内核 PF 持续阻断直连，零真实 IP 泄漏。"
        }
    }

    func resumeFromKillSwitch() {
        runAction("正在恢复固定住宅出口…") {
            do {
                _ = try DaemonClient.resumeProxy()
            } catch {
                if let raw = NodeKeychain.load(), let parsed = try? NodeConfig.parse(uri: raw) {
                    _ = try DaemonClient.applyNode(parsed, bypassVPNTunnel: self.bypassVPNTunnel)
                } else {
                    throw error
                }
            }
            if let probe = try? DaemonClient.probeExit() {
                DispatchQueue.main.async { self.lastProbe = probe }
                let ipText = probe.displayIP(hideSensitive: self.hideIP)
                return "专用出口已恢复：\(probe.country) · \(ipText)（\(probe.latency_ms) ms）"
            }
            return "专用代理已恢复运行。"
        }
    }

    func probeExit() {
        runAction("正在经由 1989 暗门复测真实出口…") {
            let res = try DaemonClient.probeExit()
            DispatchQueue.main.async { self.lastProbe = res }
            let ipText = res.displayIP(hideSensitive: self.hideIP)
            return "出口校验正常：\(res.country) · \(ipText)（延迟 \(res.latency_ms) ms）"
        }
    }

    func launchApp(_ app: RegisteredApp) {
        runAction("正在核验签名并受控启动 \(app.name)…") {
            let res = try DaemonClient.launchApp(bundleId: app.bundle_id)
            let name = res.name ?? app.name
            if res.already_running == true {
                return "\(name) 已在 _egressnet 组中受控运行（PID \(res.pid ?? 0)）。"
            }
            return "已安全启动 \(name)（PID \(res.pid ?? 0)），全进程树锁定在 _egressnet 组。"
        }
    }

    func runSelfTest() {
        testing = true
        activeSheet = .tests
        banner = nil
        workQueue.async {
            do {
                let rep = try DaemonClient.runSelfTest()
                let snap = Snapshot.read()
                DispatchQueue.main.async {
                    self.testing = false
                    self.testReport = rep
                    self.data = snap
                    self.banner = rep.ok
                        ? (true, "7 项内核 PF 与防泄漏自检全部通过。")
                        : (false, "部分自检项未通过，请展开查看详情。")
                    self.changed?()
                }
            } catch {
                DispatchQueue.main.async {
                    self.testing = false
                    self.banner = (false, error.localizedDescription)
                }
            }
        }
    }

    func copyRedactedSummary() {
        guard let d = data else { return }
        var lines = [
            "EgressLock 1.0.0 · N1-v2 脱敏状态摘要",
            "时间: \(d.timeText)",
            "状态: \(d.level.headline) (\(d.level.eyebrow))",
            "受保护应用数: \(d.apps.count) (\(d.apps.map(\.name).joined(separator: ", ")))",
            "PF 锚点: \(d.daemon?.pf_active == true ? "已激活 (\(d.daemon?.pf_rule_count ?? 0) 条)" : "未激活")",
            "专用零直连代理: \(d.daemon?.proxy_running == true ? "运行中 (127.0.0.1:1989)" : "未运行")",
            "防套娃物理网卡: \(d.daemon?.bound_interface ?? d.daemon?.physical_interface ?? "未知")",
            "受控进程: \(d.coverage.confinedCount) · 未受控桌面进程: \(d.coverage.unconfinedDesktopRows.count)"
        ]
        if let p = lastProbe ?? d.daemon?.last_probe {
            lines.append("出口回执: \(p.country) · \(p.masked_ip) · \(p.latency_ms)ms")
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
        banner = (true, "已复制脱敏摘要到剪贴板（不含任何节点密钥或完整 IP）。")
    }

    private func runAction(_ statusNote: String, _ work: @escaping () throws -> String) {
        actionBusy = true
        banner = nil
        workQueue.async {
            do {
                let msg = try work()
                let snap = Snapshot.read()
                DispatchQueue.main.async {
                    self.actionBusy = false
                    self.data = snap
                    self.banner = (true, msg)
                    self.changed?()
                }
            } catch {
                let snap = Snapshot.read()
                DispatchQueue.main.async {
                    self.actionBusy = false
                    self.data = snap
                    self.banner = (false, error.localizedDescription)
                    self.changed?()
                }
            }
        }
    }
}

// MARK: - Main Dark Glass Panel (Style 2 · Apple Hardware Minimal Glass)

struct Panel: View {
    @ObservedObject var model: Model

    var body: some View {
        let level = model.data?.level ?? .needsDaemon
        let accent = ObsidianTheme.accent(for: level)

        ZStack {
            AmbientAuraBackdrop(tint: accent)

            VStack(alignment: .leading, spacing: 20) {
                topHeader(level: level, accent: accent)
                heroSection(level: level, accent: accent)
                SignalBeamTrack(
                    tint: accent,
                    active: level == .protected || level == .readyToLaunch || level == .unmanagedAlert,
                    staticMode: model.staticPreview
                )
                alertSlot(level: level)
                framelessMetrics(level: level)
                appPillBar
                actionCapsules(level: level)
                whisperFooter(level: level)
            }
            .padding(.horizontal, 24)
            .padding(.top, 36)
            .padding(.bottom, 18)
        }
        .frame(width: 408)
        .preferredColorScheme(.dark)
        .sheet(item: $model.activeSheet) { route in
            sheetContent(for: route)
        }
    }

    // 1. Minimal Top Brand & Monospace Exit Pill (full IP by default + 1-click screenshot privacy mask)
    private func topHeader(level: ProtectionLevel, accent: Color) -> some View {
        let probe = model.lastProbe ?? model.data?.daemon?.last_probe
        let pillLabel: String = {
            if level == .unmanagedAlert { return "需退出重开" }
            if level == .failClosedLocked { return "零泄漏锁定" }
            if let probe { return "\(probe.country) · \(probe.displayIP(hideSensitive: model.hideIP))" }
            return level.badgeText
        }()

        return HStack(spacing: 6) {
            HStack(spacing: 6) {
                Circle()
                    .fill(accent)
                    .frame(width: 8, height: 8)
                    .shadow(color: accent.opacity(0.85), radius: 5)
                Text("EgressLock")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(ObsidianTheme.inkPrimary)
                    .fixedSize()
                Text("出口锁")
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundColor(ObsidianTheme.inkMuted)
                    .fixedSize()
            }
            Spacer(minLength: 6)
            HStack(spacing: 5) {
                Button {
                    if level == .needsNode {
                        model.activeSheet = .node
                    } else if model.data?.daemon?.proxy_running == true {
                        model.probeExit()
                    } else {
                        model.refresh()
                    }
                } label: {
                    Text(pillLabel)
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundColor(accent)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(Capsule().fill(accent.opacity(0.15)))
                        .overlay(Capsule().strokeBorder(accent.opacity(0.28), lineWidth: 0.6))
                }
                .buttonStyle(.plain)
                .disabled(model.actionBusy)
                .help(probe?.exit_ip ?? pillLabel)

                if probe != nil {
                    Button {
                        model.hideIP.toggle()
                    } label: {
                        Image(systemName: model.hideIP ? "eye.slash" : "eye")
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundColor(ObsidianTheme.inkMuted)
                            .frame(width: 24, height: 24)
                            .background(Circle().fill(ObsidianTheme.surfaceGlass))
                            .overlay(Circle().strokeBorder(ObsidianTheme.hairline, lineWidth: 0.6))
                    }
                    .buttonStyle(.plain)
                    .help(model.hideIP ? "显示完整出口 IP" : "截图模式：隐藏出口 IP 后两段")
                }
            }
        }
    }

    // 2. Big Quiet Apple-Style Typography Hero
    private func heroSection(level: ProtectionLevel, accent: Color) -> some View {
        let summaryText = heroDescription(level: level)
        return VStack(alignment: .leading, spacing: 6) {
            Text(level.eyebrow)
                .font(.system(size: 10.5, weight: .semibold))
                .tracking(1.3)
                .foregroundColor(accent)
            Text(level.headline)
                .font(.system(size: 29, weight: .bold))
                .foregroundColor(ObsidianTheme.inkPrimary)
                .tracking(-0.4)
            Text(summaryText)
                .font(.system(size: 12.5))
                .foregroundColor(ObsidianTheme.inkSecondary)
                .lineSpacing(3)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 2)
        }
    }

    private func heroDescription(level: ProtectionLevel) -> String {
        let d = model.data
        let iface = d?.daemon?.bound_interface ?? d?.daemon?.physical_interface ?? "en0"
        let viaCount = d?.links?.proxy ?? 0
        switch level {
        case .protected:
            let activeNames = Set(d?.coverage.rows.filter { $0.confined && $0.name != "chrome-native-host" }.map(\.appName) ?? []).sorted()
            let who = activeNames.isEmpty ? model.selectedApp.name : activeNames.joined(separator: "、")
            return "\(who) 的 \(viaCount) 条出站连接经由 1989 暗门直出物理网卡 \(iface)，零直连、零小火箭套娃。"
        case .readyToLaunch:
            return "内核 PF 双向组锁与 1989 固定住宅暗门已就绪，点击下方按钮即可安全启动受保护应用。"
        case .unmanagedAlert:
            let bad = d?.coverage.unconfinedDesktopRows.first
            return "检测到外部直接打开的 \(bad?.appName ?? "应用")（PID \(String(bad?.id ?? 0))）未进入 _egressnet 组，请先按 ⌘Q 退出。"
        case .failClosedLocked:
            return "专用代理已主动切断，内核 PF 持续封死所有直连与 DNS 逃逸，绝不回退本机真实 IP。"
        case .needsNode:
            return "内核锁已激活。粘贴或拖入一条住宅节点链接/二维码，锁定唯一固定出口后即可启动。"
        case .needsDaemon:
            return "首次使用需授权安装轻量内核守护（com.apple/000.egresslock），与小火箭零冲突。"
        case .degraded:
            return d?.daemon?.last_error ?? "内核锚点或进程状态待复核，建议打开自检面板核对。"
        }
    }

    // 3. Dynamic Alert / Feedback Slot
    @ViewBuilder
    private func alertSlot(level: ProtectionLevel) -> some View {
        if level == .unmanagedAlert {
            HStack(alignment: .top, spacing: 9) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 13))
                    .foregroundColor(.white)
                    .padding(.top, 1)
                Text("该实例由外部启动（如 Dock 或自动更新），不受 PF 拦截！请完全退出后从本软件重开。")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(.white)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 13)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(Color(red: 0.84, green: 0.16, blue: 0.18))
            )
        } else if let banner = model.banner {
            HStack(spacing: 8) {
                Image(systemName: banner.ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                    .font(.system(size: 12.5))
                    .foregroundColor(banner.ok ? ObsidianTheme.emerald : ObsidianTheme.red)
                Text(banner.text)
                    .font(.system(size: 11.5))
                    .foregroundColor(ObsidianTheme.inkPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 4)
                Button { model.banner = nil } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundColor(ObsidianTheme.inkMuted)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .fill((banner.ok ? ObsidianTheme.emerald : ObsidianTheme.red).opacity(0.14))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder((banner.ok ? ObsidianTheme.emerald : ObsidianTheme.red).opacity(0.30), lineWidth: 0.7)
            )
        }
    }

    // 4. Frameless Key-Value Telemetry List
    private func framelessMetrics(level: ProtectionLevel) -> some View {
        let d = model.data
        let nonLocal = d?.links?.otherNetwork ?? 0
        let leakText: String = {
            if level == .unmanagedAlert { return "检测到 \(nonLocal) 条未受控外连" }
            if d?.daemon?.pf_active == true { return "0 字节（PF 硬阻断）" }
            return "待启用内核锁"
        }()
        let leakColor: Color = level == .unmanagedAlert
            ? ObsidianTheme.red
            : (d?.daemon?.pf_active == true ? ObsidianTheme.emerald : ObsidianTheme.inkSecondary)

        let protoText: String = {
            if let p = d?.daemon?.node_proto?.uppercased() {
                let lat = (model.lastProbe ?? d?.daemon?.last_probe).map { " · \($0.latency_ms)ms" } ?? ""
                return "\(p) · 单 IP 锁定\(lat)"
            }
            if let s = model.savedSummary {
                return "\(s.proto) · 已存钥匙串"
            }
            return "未导入"
        }()

        let nicText: String = {
            let iface = d?.daemon?.bound_interface ?? d?.daemon?.physical_interface
            if d?.daemon?.bypass_vpn_tunnel == true, let iface {
                let vpn = d?.daemon?.vpn_tunnel_active == true ? " · 小火箭零冲突" : " · 物理直出"
                return "\(iface)\(vpn)"
            }
            return iface ?? "自动探测中"
        }()

        return VStack(spacing: 10) {
            GlassMetricRow(
                label: "直连泄漏",
                value: leakText,
                valueColor: leakColor,
                monospaced: true
            )
            GlassMetricRow(
                label: "固定住宅出口",
                value: protoText,
                valueColor: ObsidianTheme.inkPrimary,
                monospaced: true
            )
            GlassMetricRow(
                label: "防套娃物理网卡",
                value: nicText,
                valueColor: ObsidianTheme.inkSecondary,
                monospaced: true
            )
        }
    }

    // 5. Compact Multi-App Pill Selector (+ Quick Add Mac App)
    private var appPillBar: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text("受保护应用")
                    .font(.system(size: 11.5))
                    .foregroundColor(ObsidianTheme.inkMuted)
                Spacer()
                Text("共享 _egressnet · :1989")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(ObsidianTheme.inkMuted)
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 7) {
                    ForEach(model.apps) { app in
                        let selected = app.bundle_id == model.selectedApp.bundle_id
                        let count = model.data?.coverage.confinedCount(for: app.bundle_id) ?? 0
                        let bad = model.data?.coverage.hasUnmanaged(for: app.bundle_id) ?? false
                        Button {
                            model.selectedBundleId = app.bundle_id
                        } label: {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(bad ? ObsidianTheme.red : (count > 0 ? ObsidianTheme.emerald : ObsidianTheme.inkMuted))
                                    .frame(width: 6, height: 6)
                                Text(app.name)
                                    .font(.system(size: 12, weight: selected ? .semibold : .medium))
                                    .foregroundColor(selected ? ObsidianTheme.inkPrimary : ObsidianTheme.inkSecondary)
                                if count > 0 {
                                    Text("\(count)")
                                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                        .foregroundColor(ObsidianTheme.teal)
                                }
                            }
                            .padding(.horizontal, 11)
                            .padding(.vertical, 6.5)
                            .background(
                                Capsule().fill(selected ? ObsidianTheme.surfaceElevated : ObsidianTheme.surfaceGlass)
                            )
                            .overlay(
                                Capsule().strokeBorder(
                                    selected ? ObsidianTheme.teal.opacity(0.55) : ObsidianTheme.hairline,
                                    lineWidth: 0.85
                                )
                            )
                        }
                        .buttonStyle(.plain)
                    }

                    Button {
                        if model.data?.daemonInstalled == true {
                            model.pickMacAppToProtect()
                        } else {
                            model.activeSheet = .apps
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "plus")
                                .font(.system(size: 10.5, weight: .bold))
                            Text("添加")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .foregroundColor(ObsidianTheme.inkSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6.5)
                        .background(Capsule().fill(ObsidianTheme.surfaceGlass))
                        .overlay(Capsule().strokeBorder(ObsidianTheme.hairline, lineWidth: 0.75))
                    }
                    .buttonStyle(.plain)
                    .disabled(model.actionBusy)
                }
            }
        }
    }

    // 6. Sleek Capsule Controls (Vision Style)
    private func actionCapsules(level: ProtectionLevel) -> some View {
        VStack(spacing: 9) {
            primaryActionButton(level: level)

            HStack(spacing: 8) {
                Button("固定节点") { model.activeSheet = .node }
                    .buttonStyle(GlassCapsuleButtonStyle())
                Button("应用 (\(model.apps.count))") { model.activeSheet = .apps }
                    .buttonStyle(GlassCapsuleButtonStyle())
                Button("进程") { model.activeSheet = .processes }
                    .buttonStyle(GlassCapsuleButtonStyle())
                Button("自检") { model.activeSheet = .tests }
                    .buttonStyle(GlassCapsuleButtonStyle())
            }
        }
    }

    @ViewBuilder
    private func primaryActionButton(level: ProtectionLevel) -> some View {
        if level == .needsDaemon {
            Button {
                model.installDaemon()
            } label: {
                HStack(spacing: 6) {
                    if model.actionBusy { ProgressView().controlSize(.small) }
                    Image(systemName: "lock.shield.fill")
                    Text("安装并启用内核防护服务")
                }
            }
            .buttonStyle(LuminousCapsuleButtonStyle())
            .disabled(model.actionBusy)
        } else if level == .needsNode {
            Button {
                model.activeSheet = .node
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "qrcode.viewfinder")
                    Text("导入固定住宅节点（链接 / 二维码）")
                }
            }
            .buttonStyle(LuminousCapsuleButtonStyle())
        } else if level == .failClosedLocked {
            Button {
                model.resumeFromKillSwitch()
            } label: {
                HStack(spacing: 6) {
                    if model.actionBusy { ProgressView().controlSize(.small) }
                    Image(systemName: "bolt.shield.fill")
                    Text("恢复专用住宅出口")
                }
            }
            .buttonStyle(LuminousCapsuleButtonStyle())
            .disabled(model.actionBusy)
        } else {
            let target = model.selectedApp
            Button {
                model.launchApp(target)
            } label: {
                HStack(spacing: 6) {
                    if model.actionBusy { ProgressView().controlSize(.small) }
                    Image(systemName: "checkmark.shield.fill")
                    Text("安全启动 \(target.name)")
                }
            }
            .buttonStyle(LuminousCapsuleButtonStyle(destructive: level == .unmanagedAlert))
            .disabled(model.actionBusy || level == .degraded)
        }
    }

    // 7. Bottom Whisper Action Bar
    private func whisperFooter(level: ProtectionLevel) -> some View {
        let proxyRunning = model.data?.daemon?.proxy_running == true
        return HStack {
            if proxyRunning {
                Button {
                    model.engageKillSwitch()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "hand.raised.fill")
                            .font(.system(size: 10))
                        Text("紧急断网锁")
                            .font(.system(size: 11.5, weight: .medium))
                    }
                    .foregroundColor(ObsidianTheme.amber.opacity(0.9))
                }
                .buttonStyle(.plain)
                .disabled(model.actionBusy)
            } else if level == .failClosedLocked {
                Text("Fail-Closed · 0 泄漏")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(ObsidianTheme.amber.opacity(0.85))
            } else {
                Text("127.0.0.1:1989 · 零直连")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(ObsidianTheme.inkMuted)
            }

            Spacer()

            HStack(spacing: 12) {
                Button("复测出口") { model.probeExit() }
                    .font(.system(size: 11.5))
                    .foregroundColor(ObsidianTheme.inkSecondary)
                    .buttonStyle(.plain)
                    .disabled(model.actionBusy || !proxyRunning)

                Button("脱敏摘要") { model.copyRedactedSummary() }
                    .font(.system(size: 11.5))
                    .foregroundColor(ObsidianTheme.inkSecondary)
                    .buttonStyle(.plain)
            }
        }
        .padding(.top, 2)
    }

    // MARK: - Dark Glass Secondary Sheets

    @ViewBuilder
    private func sheetContent(for route: SheetRoute) -> some View {
        switch route {
        case .node:
            NodeSheetView(model: model)
        case .apps:
            AppsSheetView(model: model)
        case .processes:
            ProcessesSheetView(model: model)
        case .tests:
            SelfTestSheetView(model: model)
        }
    }
}

// MARK: - Sheet 1: Single Pinned Residential Node

struct NodeSheetView: View {
    @ObservedObject var model: Model
    @State private var dropTargeted = false

    var body: some View {
        ZStack {
            AmbientAuraBackdrop(tint: ObsidianTheme.teal)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SheetTopBar(
                        title: "固定住宅单节点",
                        subtitle: "单 IP 锁定 · 纯本地离线解析 · 密钥仅存 macOS 钥匙串"
                    ) { model.activeSheet = nil }

                    if let s = model.savedSummary {
                        GlassSection(
                            title: "当前锁定节点",
                            icon: "key.fill",
                            trailing: AnyView(
                                Text(s.proto)
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundColor(ObsidianTheme.teal)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Capsule().fill(ObsidianTheme.teal.opacity(0.15)))
                            )
                        ) {
                            GlassMetricRow(label: "备注", value: s.remark)
                            GlassMetricRow(label: "目标地址", value: "\(s.maskedHost):\(s.port)", monospaced: true)
                            GlassMetricRow(label: "传输与加密", value: "\(s.transport) · \(s.tlsLabel)", monospaced: true)
                            if let p = model.lastProbe ?? model.data?.daemon?.last_probe {
                                GlassMetricRow(label: "实测出口", value: "\(p.country) · \(p.displayIP(hideSensitive: model.hideIP)) (\(p.latency_ms)ms)",
                                               valueColor: ObsidianTheme.emerald, monospaced: true)
                            }
                            HStack(spacing: 8) {
                                Button("复测出口 IP") { model.probeExit() }
                                    .buttonStyle(GlassCapsuleButtonStyle(tint: ObsidianTheme.teal, highlighted: true))
                                Button("清除节点") { model.clearSavedNode() }
                                    .buttonStyle(GlassCapsuleButtonStyle(tint: ObsidianTheme.red))
                            }
                            .padding(.top, 4)
                            .disabled(model.actionBusy)
                        }
                    }

                    GlassSection(title: "导入或更换单节点（纯离线）", icon: "qrcode.viewfinder") {
                        Button {
                            model.importFromClipboard()
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "doc.on.clipboard")
                                Text("一键从剪贴板识别（链接或二维码截图）")
                            }
                        }
                        .buttonStyle(LuminousCapsuleButtonStyle())
                        .disabled(model.actionBusy)

                        // Drag & Drop QR Zone
                        Button {
                            model.pickQRImage()
                        } label: {
                            VStack(spacing: 6) {
                                Image(systemName: "qrcode")
                                    .font(.system(size: 22))
                                    .foregroundColor(dropTargeted ? ObsidianTheme.teal : ObsidianTheme.inkSecondary)
                                Text("将小火箭二维码截图拖到这里，或点击选择图片")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundColor(ObsidianTheme.inkPrimary)
                                Text("调用 macOS 原生 Vision 离线识图，绝不上传任何图片或密钥")
                                    .font(.system(size: 10.5))
                                    .foregroundColor(ObsidianTheme.inkMuted)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 16)
                            .background(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(dropTargeted ? ObsidianTheme.teal.opacity(0.14) : Color.white.opacity(0.03))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(
                                        dropTargeted ? ObsidianTheme.teal : ObsidianTheme.hairline,
                                        style: StrokeStyle(lineWidth: 1, dash: [5, 4])
                                    )
                            )
                        }
                        .buttonStyle(.plain)
                        .onDrop(of: [.fileURL, .image, .png, .utf8PlainText], isTargeted: $dropTargeted) { providers in
                            handleDrop(providers)
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text("或粘贴节点分享链接（vless / vmess / trojan / ss / hysteria / hysteria2 / tuic / socks 等）：")
                                .font(.system(size: 11))
                                .foregroundColor(ObsidianTheme.inkSecondary)
                            HStack(spacing: 8) {
                                SecureField("粘贴节点链接…", text: $model.uriInput)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12, design: .monospaced))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7)
                                    .background(RoundedRectangle(cornerRadius: 9).fill(Color.black.opacity(0.35)))
                                    .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(ObsidianTheme.hairline, lineWidth: 0.7))
                                    .onSubmit {
                                        if !model.uriInput.isEmpty { model.importURIString(model.uriInput) }
                                    }
                                Button("导入") {
                                    model.importURIString(model.uriInput)
                                }
                                .buttonStyle(GlassCapsuleButtonStyle(tint: ObsidianTheme.teal, highlighted: true))
                                .frame(width: 68)
                                .disabled(model.uriInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.actionBusy)
                            }
                        }

                        Toggle(isOn: Binding(
                            get: { model.bypassVPNTunnel },
                            set: { model.toggleBypassVPN($0) }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("绕过小火箭隧道直出物理网卡（推荐，防套娃）")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundColor(ObsidianTheme.inkPrimary)
                                Text("专用代理直接从物理网卡（如 Wi-Fi en0）连接节点，开关小火箭完全不影响受保护应用。")
                                    .font(.system(size: 10.5))
                                    .foregroundColor(ObsidianTheme.inkMuted)
                            }
                        }
                        .toggleStyle(.switch)
                        .tint(ObsidianTheme.teal)
                        .padding(.top, 2)
                    }
                }
                .padding(20)
            }
        }
        .frame(width: 440, height: 600)
        .preferredColorScheme(.dark)
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        for p in providers {
            if p.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                p.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                    if let data = item as? Data, let url = URL(dataRepresentation: data, relativeTo: nil) {
                        DispatchQueue.main.async { model.importQRFile(url) }
                    } else if let url = item as? URL {
                        DispatchQueue.main.async { model.importQRFile(url) }
                    }
                }
                return true
            }
            if p.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
                p.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { data, _ in
                    if let data, let img = NSImage(data: data) {
                        DispatchQueue.main.async { model.importQRImage(img) }
                    }
                }
                return true
            }
            if p.hasItemConformingToTypeIdentifier(UTType.utf8PlainText.identifier) {
                p.loadItem(forTypeIdentifier: UTType.utf8PlainText.identifier, options: nil) { item, _ in
                    if let data = item as? Data, let str = String(data: data, encoding: .utf8) {
                        DispatchQueue.main.async { model.importURIString(str) }
                    } else if let str = item as? String {
                        DispatchQueue.main.async { model.importURIString(str) }
                    }
                }
                return true
            }
        }
        return false
    }
}

// MARK: - Sheet 2: Multi-App Allowlist Manager

struct AppsSheetView: View {
    @ObservedObject var model: Model

    var body: some View {
        ZStack {
            AmbientAuraBackdrop(tint: ObsidianTheme.teal)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SheetTopBar(
                        title: "受保护应用白名单",
                        subtitle: "所有白名单应用共享同一内核组锁 (_egressnet) 与固定住宅出口"
                    ) { model.activeSheet = nil }

                    Button {
                        model.pickMacAppToProtect()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "plus.app.fill")
                            Text("添加其他 Mac 应用（自动校验 Apple 签名）")
                        }
                    }
                    .buttonStyle(LuminousCapsuleButtonStyle())
                    .disabled(model.actionBusy || model.data?.daemonInstalled != true)

                    GlassSection(title: "已登记应用（\(model.apps.count)）", icon: "square.stack.3d.up.fill") {
                        ForEach(model.apps) { app in
                            let count = model.data?.coverage.confinedCount(for: app.bundle_id) ?? 0
                            let unmanaged = model.data?.coverage.hasUnmanaged(for: app.bundle_id) ?? false
                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(app.name)
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundColor(ObsidianTheme.inkPrimary)
                                        if app.builtin {
                                            Text("37 组件门禁")
                                                .font(.system(size: 9.5, weight: .semibold))
                                                .foregroundColor(ObsidianTheme.teal)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Capsule().fill(ObsidianTheme.teal.opacity(0.16)))
                                        }
                                        if app.is_chromium {
                                            Text("Chromium")
                                                .font(.system(size: 9.5, design: .monospaced))
                                                .foregroundColor(ObsidianTheme.inkMuted)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Capsule().fill(Color.white.opacity(0.06)))
                                        }
                                    }
                                    Text("Team \(app.team_id) · \(unmanaged ? "发现未受控实例" : (count > 0 ? "运行中 (\(count) 进程已锁)" : "待启动"))")
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundColor(unmanaged ? ObsidianTheme.red : (count > 0 ? ObsidianTheme.emerald : ObsidianTheme.inkMuted))
                                }
                                Spacer()
                                Button("启动") {
                                    model.selectedBundleId = app.bundle_id
                                    model.activeSheet = nil
                                    model.launchApp(app)
                                }
                                .buttonStyle(GlassCapsuleButtonStyle(tint: ObsidianTheme.teal, highlighted: true))
                                .frame(width: 58)
                                .disabled(model.actionBusy || model.data?.daemon?.proxy_running != true)

                                if !app.builtin {
                                    Button {
                                        model.removeApp(app)
                                    } label: {
                                        Image(systemName: "trash")
                                            .font(.system(size: 11.5))
                                            .foregroundColor(ObsidianTheme.red.opacity(0.85))
                                            .frame(width: 28, height: 28)
                                            .background(Circle().fill(ObsidianTheme.red.opacity(0.12)))
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(model.actionBusy)
                                }
                            }
                            .padding(.vertical, 4)
                            if app.id != model.apps.last?.id {
                                Divider().overlay(ObsidianTheme.hairline)
                            }
                        }
                    }

                    GlassSection(title: "安全说明", icon: "info.circle") {
                        Text("• 仅允许添加 /Applications 或 ~/Applications 下具有有效 Apple Developer TeamIdentifier 签名的应用。\n• 白名单由 root 守护独占管理，普通进程无法篡改。\n• 请始终从 EgressLock 启动这些应用，不要从 Dock 直接点开原版图标。")
                            .font(.system(size: 11.5))
                            .foregroundColor(ObsidianTheme.inkSecondary)
                            .lineSpacing(3)
                    }
                }
                .padding(20)
            }
        }
        .frame(width: 450, height: 470)
        .preferredColorScheme(.dark)
    }
}

// MARK: - Sheet 3: Live Kernel Process & Boundary Inspector

struct ProcessesSheetView: View {
    @ObservedObject var model: Model

    var body: some View {
        let cov = model.data?.coverage
        ZStack {
            AmbientAuraBackdrop(tint: cov?.hasUnmanagedDesktop == true ? ObsidianTheme.red : ObsidianTheme.teal)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SheetTopBar(
                        title: "实时进程与连接核验",
                        subtitle: "直接读取内核 GID、Apple 签名哈希与 127.0.0.1:1989 套接字"
                    ) { model.activeSheet = nil }

                    GlassSection(
                        title: "进程清单（\(cov?.rows.count ?? 0)）",
                        icon: "cpu",
                        trailing: AnyView(
                            Button {
                                model.refresh()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundColor(ObsidianTheme.inkSecondary)
                            }
                            .buttonStyle(.plain)
                        )
                    ) {
                        if let rows = cov?.rows, !rows.isEmpty {
                            HStack {
                                Text("进程与内核组")
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                Text("签名").frame(width: 38)
                                Text("1989").frame(width: 36)
                                Text("本机").frame(width: 34)
                                Text("外网").frame(width: 34)
                            }
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(ObsidianTheme.inkMuted)

                            Divider().overlay(ObsidianTheme.hairline)

                            ForEach(rows) { row in
                                let isBridge = row.name == "chrome-native-host"
                                HStack(alignment: .center, spacing: 4) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(row.name)
                                            .font(.system(size: 12, weight: .medium))
                                            .foregroundColor(ObsidianTheme.inkPrimary)
                                            .lineLimit(1)
                                        Text(row.confined
                                             ? "_egressnet 已锁 · PID \(String(row.id))"
                                             : "gid=\(row.gid.map(String.init) ?? "?") \(isBridge ? "桥接边界" : "未受控！") · PID \(String(row.id))")
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundColor(row.confined ? ObsidianTheme.emerald : (isBridge ? ObsidianTheme.amber : ObsidianTheme.red))
                                    }
                                    .frame(maxWidth: .infinity, alignment: .leading)

                                    Text(row.signed == true ? "匹配" : (row.signed == false ? "异常" : "—"))
                                        .font(.system(size: 10.5, weight: .medium))
                                        .foregroundColor(row.signed == true ? ObsidianTheme.emerald : ObsidianTheme.amber)
                                        .frame(width: 38)

                                    Text(row.viaProxy.map(String.init) ?? "—")
                                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                        .foregroundColor((row.viaProxy ?? 0) > 0 ? ObsidianTheme.teal : ObsidianTheme.inkSecondary)
                                        .frame(width: 36)

                                    Text(row.otherLocal.map(String.init) ?? "—")
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundColor(ObsidianTheme.inkSecondary)
                                        .frame(width: 34)

                                    Text(row.nonLocal.map(String.init) ?? "—")
                                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                        .foregroundColor((row.nonLocal ?? 0) > 0 ? ObsidianTheme.red : ObsidianTheme.inkSecondary)
                                        .frame(width: 34)
                                }
                                .padding(.vertical, 3)
                            }
                        } else {
                            Text("当前没有运行中的受保护应用进程。")
                                .font(.system(size: 12))
                                .foregroundColor(ObsidianTheme.inkMuted)
                                .padding(.vertical, 8)
                        }
                    }

                    GlassSection(title: "诚实边界说明", icon: "checkmark.seal") {
                        Text("• 内核硬阻断：受控进程树（含所有子进程、渲染器、孤儿进程）的一切 IPv4/IPv6 TCP·UDP 直连、代理自身直连与 1989 端口抢占。\n• 仅监测/需配合：请勿从 Dock 直接打开受保护应用；Chrome 独立桥接进程、系统代查 DNS 及点击链接外跳浏览器不在单应用拦截范围内。")
                            .font(.system(size: 11.5))
                            .foregroundColor(ObsidianTheme.inkSecondary)
                            .lineSpacing(3)
                    }
                }
                .padding(20)
            }
        }
        .frame(width: 470, height: 550)
        .preferredColorScheme(.dark)
    }
}

// MARK: - Sheet 4: 7-Check Live Kernel Self-Test & Daemon Maintenance

struct SelfTestSheetView: View {
    @ObservedObject var model: Model

    var body: some View {
        ZStack {
            AmbientAuraBackdrop(tint: ObsidianTheme.teal)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SheetTopBar(
                        title: "内核防泄漏实时自检",
                        subtitle: "纯本地离线验证 7 项内核 PF 规则与双栈阻断，耗时约 1.5 秒"
                    ) { model.activeSheet = nil }

                    Button {
                        model.runSelfTest()
                    } label: {
                        HStack(spacing: 6) {
                            if model.testing { ProgressView().controlSize(.small) }
                            Image(systemName: "play.fill")
                            Text(model.testing ? "正在执行内核自检…" : "运行 7 项实时内核自检")
                        }
                    }
                    .buttonStyle(LuminousCapsuleButtonStyle())
                    .disabled(model.testing || model.data?.daemonInstalled != true)

                    GlassSection(
                        title: "验证清单",
                        icon: "checklist",
                        trailing: AnyView(
                            Group {
                                if let rep = model.testReport {
                                    Text(rep.ok ? "7/7 全部通过" : "存在异常")
                                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                        .foregroundColor(rep.ok ? ObsidianTheme.emerald : ObsidianTheme.red)
                                }
                            }
                        )
                    ) {
                        ForEach(EgressCheckDefinition.all) { def in
                            let res = model.testReport?.checks?.first(where: { $0.id == def.id })
                            HStack(alignment: .top, spacing: 9) {
                                Image(systemName: res == nil ? "circle" : (res!.ok ? "checkmark.circle.fill" : "xmark.circle.fill"))
                                    .font(.system(size: 13))
                                    .foregroundColor(res == nil ? ObsidianTheme.inkMuted : (res!.ok ? ObsidianTheme.emerald : ObsidianTheme.red))
                                    .padding(.top, 1)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(def.label)
                                        .font(.system(size: 12, weight: .semibold))
                                        .foregroundColor(ObsidianTheme.inkPrimary)
                                    Text(res?.detail ?? def.detail)
                                        .font(.system(size: 11))
                                        .foregroundColor(ObsidianTheme.inkSecondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer()
                                Text(res == nil ? "待测" : (res!.ok ? "通过" : "失败"))
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundColor(res == nil ? ObsidianTheme.inkMuted : (res!.ok ? ObsidianTheme.emerald : ObsidianTheme.red))
                            }
                            .padding(.vertical, 3)
                        }
                    }

                    GlassSection(title: "内核服务维护", icon: "gearshape") {
                        HStack(spacing: 8) {
                            Button(model.data?.daemonInstalled == true ? "重新安装/修复服务" : "安装内核服务") {
                                model.installDaemon()
                            }
                            .buttonStyle(GlassCapsuleButtonStyle(tint: ObsidianTheme.teal, highlighted: true))

                            if model.data?.daemonInstalled == true {
                                Button("彻底卸载并还原 PF") {
                                    model.uninstallDaemon()
                                }
                                .buttonStyle(GlassCapsuleButtonStyle(tint: ObsidianTheme.red))
                            }
                        }
                        .disabled(model.actionBusy)
                    }
                }
                .padding(20)
            }
        }
        .frame(width: 470, height: 620)
        .preferredColorScheme(.dark)
    }
}
