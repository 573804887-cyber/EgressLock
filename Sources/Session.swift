import Foundation

struct LinkCounts: Codable {
    let proxy: Int
    let otherLocal: Int
    let otherNetwork: Int

    static func observed(_ report: CoverageReport) -> Self? {
        let rows = report.rows.filter { $0.viaProxy != nil && $0.otherLocal != nil && $0.nonLocal != nil }
        guard !rows.isEmpty else { return nil }
        return Self(
            proxy: rows.compactMap(\.viaProxy).reduce(0, +),
            otherLocal: rows.compactMap(\.otherLocal).reduce(0, +),
            otherNetwork: rows.compactMap(\.nonLocal).reduce(0, +)
        )
    }
}

enum ProtectionLevel: String, Codable {
    case unmanagedAlert
    case protected
    case failClosedLocked
    case readyToLaunch
    case needsNode
    case needsDaemon
    case degraded

    var eyebrow: String {
        switch self {
        case .unmanagedAlert: return "UNMANAGED INSTANCE ALERT"
        case .protected: return "KERNEL LOCK ACTIVE"
        case .failClosedLocked: return "FAIL-CLOSED LOCKDOWN"
        case .readyToLaunch: return "READY TO LAUNCH"
        case .needsNode: return "PINNED NODE REQUIRED"
        case .needsDaemon: return "KERNEL SERVICE REQUIRED"
        case .degraded: return "PROTECTION DEGRADED"
        }
    }

    var headline: String {
        switch self {
        case .unmanagedAlert: return "发现未受控进程"
        case .protected: return "安全运行中"
        case .failClosedLocked: return "已紧急断网"
        case .readyToLaunch: return "已就绪 · 待启动"
        case .needsNode: return "请导入固定出口"
        case .needsDaemon: return "需启用内核锁"
        case .degraded: return "防护状态异常"
        }
    }

    var badgeText: String {
        switch self {
        case .unmanagedAlert: return "需退出重开"
        case .protected: return "受控保护中"
        case .failClosedLocked: return "零泄漏锁定"
        case .readyToLaunch: return "待受控启动"
        case .needsNode: return "未设固定 IP"
        case .needsDaemon: return "未安装服务"
        case .degraded: return "通道异常"
        }
    }

    var symbol: String {
        switch self {
        case .unmanagedAlert: return "exclamationmark.shield.fill"
        case .protected: return "checkmark.shield.fill"
        case .failClosedLocked: return "lock.slash.fill"
        case .readyToLaunch: return "shield.lefthalf.filled"
        case .needsNode: return "link.badge.plus"
        case .needsDaemon: return "shield.slash"
        case .degraded: return "exclamationmark.triangle.fill"
        }
    }
}

struct Snapshot: Codable {
    let daemonInstalled: Bool
    let daemon: DaemonStatus?
    let apps: [RegisteredApp]
    let coverage: CoverageReport
    let links: LinkCounts?
    let time: Date

    static func read() -> Self {
        let installed = DaemonClient.isInstalled
        let daemonStatus = DaemonClient.status()
        let registered: [RegisteredApp]
        if let dApps = daemonStatus?.apps, !dApps.isEmpty {
            registered = dApps
        } else if FileManager.default.fileExists(atPath: "/Applications/Claude.app") {
            registered = [.defaultClaude]
        } else {
            registered = []
        }
        let report = CoverageReport.read(apps: registered)
        return Self(
            daemonInstalled: installed,
            daemon: daemonStatus,
            apps: registered,
            coverage: report,
            links: LinkCounts.observed(report),
            time: Date()
        )
    }

    var level: ProtectionLevel {
        if coverage.hasUnmanagedDesktop {
            return .unmanagedAlert
        }
        guard daemonInstalled else {
            return .needsDaemon
        }
        guard let d = daemon, d.pf_active else {
            return .degraded
        }
        if d.proxy_paused == true {
            return .failClosedLocked
        }
        guard d.node_configured else {
            return .needsNode
        }
        guard d.proxy_running && d.proxy_gid_matches else {
            return .failClosedLocked
        }
        if coverage.signedMismatch || coverage.unknownCount > 0 {
            return .degraded
        }
        if coverage.hasConfinedDesktop {
            return .protected
        }
        return .readyToLaunch
    }

    var timeText: String {
        time.formatted(date: .omitted, time: .standard)
    }

    // Preview fixtures for deterministic offline visual testing (--preview)
    static func previewFixture(mode: String) -> Self {
        let claude = RegisteredApp.defaultClaude
        let cursor = RegisteredApp(
            bundle_id: "com.todesktop.230313mzl4w4u92",
            name: "Cursor",
            app_path: "/Applications/Cursor.app",
            exec_path: "/Applications/Cursor.app/Contents/MacOS/Cursor",
            contents_prefix: "/Applications/Cursor.app/Contents/",
            team_id: "VDXQ22DGB9",
            is_chromium: true,
            builtin: false
        )
        let apps = [claude, cursor]
        let probe = ExitProbeResult(ok: true, latency_ms: 420, country: "US", exit_ip: "198.51.100.42", masked_ip: "198.51.*.*", checked_at: Int(Date().timeIntervalSince1970))
        let isKilled = (mode == "killed")
        let isAlert = (mode == "alert")
        let daemon = DaemonStatus(
            ok: true,
            daemon_version: "1.0.0",
            anchor: "com.apple/000.egresslock",
            pf_active: true,
            pf_rule_count: 15,
            entry_port: 1989,
            egressnet_gid: 502,
            egressproxy_gid: 503,
            proxy_running: !isKilled,
            proxy_paused: isKilled,
            proxy_pid: isKilled ? nil : 49084,
            proxy_gid_matches: !isKilled,
            node_configured: true,
            node_proto: "hysteria",
            node_port: 36712,
            node_ip_count: 1,
            bypass_vpn_tunnel: true,
            bound_interface: "en0",
            physical_interface: "en0",
            vpn_tunnel_active: true,
            apps: apps,
            last_error: nil,
            last_probe: probe
        )
        let rows: [CoverageRow]
        if isAlert {
            rows = [
                CoverageRow(id: 52104, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude", relation: "root", signed: true, viaProxy: 0, nonLocal: 3, otherLocal: 0, gid: 20, confined: false),
                CoverageRow(id: 52109, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude Helper", relation: "child", signed: true, viaProxy: 0, nonLocal: 1, otherLocal: 0, gid: 20, confined: false)
            ]
        } else if isKilled {
            rows = [
                CoverageRow(id: 51285, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude", relation: "root", signed: true, viaProxy: 0, nonLocal: 0, otherLocal: 0, gid: 502, confined: true),
                CoverageRow(id: 51301, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude Helper", relation: "child", signed: true, viaProxy: 0, nonLocal: 0, otherLocal: 0, gid: 502, confined: true)
            ]
        } else {
            rows = [
                CoverageRow(id: 51285, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude", relation: "root", signed: true, viaProxy: 0, nonLocal: 0, otherLocal: 0, gid: 502, confined: true),
                CoverageRow(id: 51300, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude Helper", relation: "child", signed: true, viaProxy: 0, nonLocal: 0, otherLocal: 0, gid: 502, confined: true),
                CoverageRow(id: 51301, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude Helper", relation: "child", signed: true, viaProxy: 9, nonLocal: 0, otherLocal: 0, gid: 502, confined: true),
                CoverageRow(id: 51316, appBundleId: claude.bundle_id, appName: "Claude", name: "Claude Helper (Renderer)", relation: "child", signed: true, viaProxy: 0, nonLocal: 0, otherLocal: 0, gid: 502, confined: true),
                CoverageRow(id: 24783, appBundleId: claude.bundle_id, appName: "Claude", name: "chrome-native-host", relation: "independent", signed: true, viaProxy: 0, nonLocal: 0, otherLocal: 0, gid: 20, confined: false)
            ]
        }
        let cov = CoverageReport(rows: rows, stable: true, unknownCount: 0, externalChildren: 0, egressnetGID: 502)
        return Snapshot(
            daemonInstalled: true,
            daemon: daemon,
            apps: apps,
            coverage: cov,
            links: LinkCounts.observed(cov),
            time: Date()
        )
    }
}

struct EgressCheckDefinition: Identifiable {
    let id: String
    let label: String
    let detail: String

    static let all: [EgressCheckDefinition] = [
        .init(id: "control_before", label: "前置正对照（其他软件正常联网）", detail: "验证普通进程可正常连通本机 IPv4/IPv6 TCP 与 UDP 目标。"),
        .init(id: "pf_anchor", label: "内核 PF 双向组锁锚点核验", detail: "验证 com.apple/000.egresslock 规则完整，含 PF_IN 1989 入站防抢占锁。"),
        .init(id: "egressnet_tree", label: "_egressnet 三代进程组继承与全阻断", detail: "验证父/子/被 launchd 领养孙进程均继承 _egressnet，双栈直连送达严格为 0 且 PF 计数命中。"),
        .init(id: "egressproxy_lock", label: "_egressproxy 代理自身禁直连", detail: "验证专用代理组无法直连任何非授权本机或外网 IPv4/IPv6 目标。"),
        .init(id: "singbox_integrity", label: "专用零直连内核校验（sing-box）", detail: "核对内置 sing-box SHA-256 摘要、无 DIRECT 出站及 1989 端口归属。"),
        .init(id: "app_signatures", label: "受保护应用离线签名与兼容门禁", detail: "离线严格校验已登记应用 Apple 签名与 Claude 37 组件权限基线。"),
        .init(id: "control_after", label: "后置正对照（无副作用）", detail: "确认自检结束后普通进程仍可正常联网，不牵连小火箭及其他软件。")
    ]
}
