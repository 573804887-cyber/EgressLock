import CryptoKit
import Darwin
import Foundation

struct RegisteredApp: Codable, Identifiable, Equatable, Hashable {
    let bundle_id: String
    let name: String
    let app_path: String
    let exec_path: String
    let contents_prefix: String
    let team_id: String
    let is_chromium: Bool
    let builtin: Bool

    var id: String { bundle_id }

    static let defaultClaude = RegisteredApp(
        bundle_id: "com.anthropic.claudefordesktop",
        name: "Claude",
        app_path: "/Applications/Claude.app",
        exec_path: "/Applications/Claude.app/Contents/MacOS/Claude",
        contents_prefix: "/Applications/Claude.app/Contents/",
        team_id: "Q6L2SF6YDW",
        is_chromium: true,
        builtin: true
    )
}

struct ExitProbeResult: Codable, Equatable {
    let ok: Bool
    let latency_ms: Int
    let country: String
    let exit_ip: String?
    let masked_ip: String
    let checked_at: Int

    func displayIP(hideSensitive: Bool) -> String {
        if hideSensitive { return masked_ip }
        if let full = exit_ip, !full.isEmpty { return full }
        return masked_ip
    }
}

struct DaemonStatus: Codable, Equatable {
    let ok: Bool
    let daemon_version: String
    let anchor: String
    let pf_active: Bool
    let pf_rule_count: Int
    let entry_port: Int
    let egressnet_gid: Int
    let egressproxy_gid: Int
    let proxy_running: Bool
    let proxy_paused: Bool?
    let proxy_pid: Int?
    let proxy_gid_matches: Bool
    let node_configured: Bool
    let node_proto: String?
    let node_port: Int?
    let node_ip_count: Int
    let bypass_vpn_tunnel: Bool
    let bound_interface: String?
    let physical_interface: String?
    let vpn_tunnel_active: Bool
    let apps: [RegisteredApp]
    let last_error: String?
    let last_probe: ExitProbeResult?
}

struct AppActionResult: Codable {
    let ok: Bool
    let app: RegisteredApp?
    let apps: [RegisteredApp]?
    let error: String?
}

struct LaunchResult: Codable {
    let ok: Bool
    let already_running: Bool?
    let pid: Int?
    let name: String?
    let error: String?
}

struct SelfTestItem: Codable, Identifiable {
    let id: String
    let ok: Bool
    let detail: String
}

struct SelfTestReport: Codable {
    let ok: Bool
    let checks: [SelfTestItem]?
    let error: String?
}

enum DaemonError: LocalizedError {
    case notInstalled
    case unreachable(String)
    case remote(String)
    case integrityFailure(String)

    var errorDescription: String? {
        switch self {
        case .notInstalled:
            return "内核防护服务尚未安装，请先点击「安装内核防护服务」。"
        case .unreachable(let m):
            return "无法连接到内核防护服务：\(m)"
        case .remote(let m):
            return m
        case .integrityFailure(let m):
            return "安装包内守护组件完整性校验失败，已拒绝提权安装：\(m)"
        }
    }
}

/// Client for /private/var/run/egresslock/control.sock (authenticated via LOCAL_PEERCRED).
enum DaemonClient {
    static let socketPath = "/private/var/run/egresslock/control.sock"
    static let plistPath = "/Library/LaunchDaemons/io.egresslock.daemon.plist"
    static let installedUninstaller = "/Library/Application Support/EgressLock/bin/uninstall-daemon.sh"
    static let entryPort = 1989

    static var isInstalled: Bool {
        FileManager.default.fileExists(atPath: plistPath)
    }

    static func status() -> DaemonStatus? {
        guard let data = try? send(["cmd": "status"], timeoutSeconds: 4) else { return nil }
        return try? JSONDecoder().decode(DaemonStatus.self, from: data)
    }

    static func applyNode(_ node: ParsedNode, bypassVPNTunnel: Bool) throws -> DaemonStatus {
        let payload: [String: Any] = [
            "cmd": "apply_node",
            "config": node.singBoxConfig,
            "needs_udp": node.needsUDP,
            "bypass_vpn_tunnel": bypassVPNTunnel
        ]
        let data = try send(payload, timeoutSeconds: 18)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(DaemonStatus.self, from: data)
    }

    static func stopProxy(clearNode: Bool) throws -> DaemonStatus {
        let data = try send(["cmd": "stop_proxy", "clear_node": clearNode], timeoutSeconds: 10)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(DaemonStatus.self, from: data)
    }

    static func resumeProxy() throws -> DaemonStatus {
        let data = try send(["cmd": "resume_proxy"], timeoutSeconds: 18)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(DaemonStatus.self, from: data)
    }

    static func probeExit() throws -> ExitProbeResult {
        let data = try send(["cmd": "probe_exit"], timeoutSeconds: 20)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(ExitProbeResult.self, from: data)
    }

    static func registerApp(path: String) throws -> AppActionResult {
        let data = try send(["cmd": "register_app", "app_path": path], timeoutSeconds: 40)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(AppActionResult.self, from: data)
    }

    static func removeApp(bundleId: String) throws -> AppActionResult {
        let data = try send(["cmd": "remove_app", "bundle_id": bundleId], timeoutSeconds: 10)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(AppActionResult.self, from: data)
    }

    static func launchApp(bundleId: String) throws -> LaunchResult {
        let data = try send(["cmd": "launch_app", "bundle_id": bundleId], timeoutSeconds: 45)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(LaunchResult.self, from: data)
    }

    static func runSelfTest() throws -> SelfTestReport {
        let data = try send(["cmd": "self_test"], timeoutSeconds: 45)
        if let err = extractError(data) { throw DaemonError.remote(err) }
        return try JSONDecoder().decode(SelfTestReport.self, from: data)
    }

    // MARK: - Verified Admin Install / Uninstall

    static func verifyBundledDaemonResources() throws -> URL {
        guard let dir = Bundle.main.resourceURL?.appendingPathComponent("Daemon") else {
            throw DaemonError.integrityFailure("应用包内缺少 Daemon 目录")
        }
        let fm = FileManager.default
        guard (try? dir.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false else {
            throw DaemonError.integrityFailure("Daemon 目录为非法符号链接")
        }
        for (name, expectedHash) in embeddedDaemonFiles {
            let file = dir.appendingPathComponent(name)
            guard fm.fileExists(atPath: file.path),
                  let meta = try? file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
                  meta.isRegularFile == true, meta.isSymbolicLink == false,
                  let bytes = try? Data(contentsOf: file) else {
                throw DaemonError.integrityFailure("缺少文件 \(name)")
            }
            let actual = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
            guard actual == expectedHash else {
                throw DaemonError.integrityFailure("\(name) 摘要不匹配")
            }
        }
        return dir
    }

    static func installDaemon() throws -> String {
        let dir = try verifyBundledDaemonResources()
        let script = dir.appendingPathComponent("install-daemon.sh").path
        return try runAdminShell("/bin/sh " + shellQuote(script))
    }

    static func uninstallDaemon() throws -> String {
        if FileManager.default.fileExists(atPath: installedUninstaller) {
            return try runAdminShell("/bin/sh " + shellQuote(installedUninstaller))
        }
        let dir = try verifyBundledDaemonResources()
        let script = dir.appendingPathComponent("uninstall-daemon.sh").path
        return try runAdminShell("/bin/sh " + shellQuote(script))
    }

    private static func runAdminShell(_ command: String) throws -> String {
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"\(escaped)\" with administrator privileges"
        guard let appleScript = NSAppleScript(source: source) else {
            throw DaemonError.remote("无法初始化系统授权脚本")
        }
        var errInfo: NSDictionary?
        let desc = appleScript.executeAndReturnError(&errInfo)
        if let errInfo {
            let num = (errInfo[NSAppleScript.errorNumber] as? Int) ?? 0
            if num == -128 { throw DaemonError.remote("已取消管理员授权。") }
            let msg = (errInfo[NSAppleScript.errorMessage] as? String) ?? "管理员执行失败"
            throw DaemonError.remote(msg)
        }
        return desc.stringValue ?? "OK"
    }

    private static func shellQuote(_ path: String) -> String {
        "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: - Low-level AF_UNIX JSON RPC

    private static func send(_ object: [String: Any], timeoutSeconds: Int) throws -> Data {
        guard FileManager.default.fileExists(atPath: socketPath) else {
            throw isInstalled ? DaemonError.unreachable("控制通道未就绪，守护可能正在启动") : DaemonError.notInstalled
        }
        var reqData = try JSONSerialization.data(withJSONObject: object, options: [])
        reqData.append(0x0A)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw DaemonError.unreachable("socket 创建失败") }
        defer { close(fd) }

        var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw DaemonError.unreachable("socket 路径过长")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in pathBytes.enumerated() { raw[i] = b }
            raw[pathBytes.count] = 0
        }
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, len)
            }
        }
        guard rc == 0 else {
            throw DaemonError.unreachable(String(cString: strerror(errno)))
        }

        try reqData.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = Darwin.write(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent)
                if n <= 0 { throw DaemonError.unreachable("写入守护失败") }
                sent += n
            }
        }

        var response = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while response.count < 262_144 {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                throw DaemonError.unreachable("读取守护超时或失败 (\(errno))")
            }
            if n == 0 { break }
            response.append(buf, count: n)
            if response.contains(0x0A) { break }
        }
        guard !response.isEmpty else { throw DaemonError.unreachable("守护返回空响应") }
        return response
    }

    private static func extractError(_ data: Data) -> String? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        if (obj["ok"] as? Bool) == false {
            return (obj["error"] as? String) ?? "未知守护错误"
        }
        return nil
    }
}
