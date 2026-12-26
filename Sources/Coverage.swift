import Darwin
import Foundation
import Security

/// Live kernel process & socket inspection across ALL registered apps (N1-v2 group-verified).
/// Never relies on argv/env; checks kernel pbi_gid / pbi_rgid / pbi_svgid / cdhash / 127.0.0.1:1989 sockets directly.
struct CoverageRow: Codable, Identifiable, Equatable {
    let id: Int
    let appBundleId: String
    let appName: String
    let name: String
    let relation: String
    let signed: Bool?
    let viaProxy: Int?
    let nonLocal: Int?
    let otherLocal: Int?
    var gid: Int? = nil
    var confined: Bool = false
    var origin: String? = nil
    var removedImage: Bool = false
}

struct CoverageReport: Codable {
    let rows: [CoverageRow]
    let stable: Bool
    let unknownCount: Int
    let externalChildren: Int
    let egressnetGID: Int?

    static let entryPort: UInt16 = 1989

    var confinedCount: Int { rows.filter(\.confined).count }
    var unconfinedDesktopRows: [CoverageRow] {
        rows.filter { !$0.confined && $0.name != "chrome-native-host" }
    }
    var unconfinedBridgeRows: [CoverageRow] {
        rows.filter { !$0.confined && $0.name == "chrome-native-host" }
    }
    var hasUnmanagedDesktop: Bool { !unconfinedDesktopRows.isEmpty }
    var hasConfinedDesktop: Bool { rows.contains { $0.confined && $0.name != "chrome-native-host" } }
    var signedMismatch: Bool { rows.contains { $0.signed == false } }

    func rows(for bundleId: String) -> [CoverageRow] {
        rows.filter { $0.appBundleId == bundleId }
    }

    func confinedCount(for bundleId: String) -> Int {
        rows.filter { $0.appBundleId == bundleId && $0.confined && $0.name != "chrome-native-host" }.count
    }

    func hasUnmanaged(for bundleId: String) -> Bool {
        rows.contains { $0.appBundleId == bundleId && !$0.confined && $0.name != "chrome-native-host" }
    }

    static func lookupEgressnetGID() -> Int? {
        guard let gr = getgrnam("_egressnet") else { return nil }
        let gid = Int(gr.pointee.gr_gid)
        return gid > 500 ? gid : nil
    }

    struct Instance: Equatable {
        let appBundleId: String
        let appName: String
        let execPath: String
        let teamId: String
        let path: String
        let parent: Int
        let seconds: UInt64
        let micros: UInt64
        let gid: Int?
        let gidUniform: Bool
    }

    struct Table {
        var members: [Int: Instance] = [:]
        var all: [Int: Int] = [:]
        var incomplete = false
        var unresolved = Set<Int>()
        var removed = Set<Int>()

        var outside: Set<Int> {
            Set(all.compactMap { id, ppid in
                members[ppid] != nil && members[id] == nil ? id : nil
            })
        }

        func relation(_ id: Int) -> String {
            var seen = Set<Int>()
            var next = id
            while let member = members[next] {
                guard seen.insert(next).inserted, member.seconds != 0 else { return "unknown" }
                if member.path == member.execPath { return next == id ? "root" : "child" }
                guard let parent = members[member.parent], parent.appBundleId == member.appBundleId else {
                    return all[member.parent] == nil ? "unknown" : "independent"
                }
                guard (parent.seconds, parent.micros) <= (member.seconds, member.micros) else { return "unknown" }
                next = member.parent
            }
            return "unknown"
        }
    }

    private static func matchApp(_ path: Substring, in apps: [RegisteredApp]) -> RegisteredApp? {
        for app in apps {
            if path.hasPrefix(app.contents_prefix) {
                return app
            }
        }
        return nil
    }

    private static func table(apps: [RegisteredApp]) -> Table? {
        guard !apps.isEmpty else { return Table() }
        let ps = Process(), pipe = Pipe()
        ps.executableURL = URL(fileURLWithPath: "/bin/ps")
        ps.arguments = ["-axww", "-o", "pid=,ppid=,comm="]
        ps.environment = ["PATH": "/bin:/usr/bin", "LC_ALL": "C"]
        ps.standardOutput = pipe
        ps.standardInput = FileHandle.nullDevice
        ps.standardError = FileHandle.nullDevice
        do { try ps.run() } catch { return nil }
        let lines = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        ps.waitUntilExit()
        guard ps.terminationStatus == 0, !lines.isEmpty else { return nil }

        var t = Table()
        for line in lines.split(separator: "\n") {
            let parts = line.split(maxSplits: 2, whereSeparator: { $0.isWhitespace })
            guard parts.count == 3, let pid = Int32(parts[0]), let ppid = Int(parts[1]) else { continue }
            t.all[Int(pid)] = ppid
            let path = parts[2].drop(while: { $0.isWhitespace })
            guard let app = matchApp(path, in: apps) else { continue }

            var info = proc_bsdinfo()
            var addr = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
            let n = UInt32(addr.count)
            let valid = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size
                && info.pbi_pid == UInt32(pid) && Int(info.pbi_ppid) == ppid && info.pbi_start_tvsec > 0
            let canonical = URL(fileURLWithPath: String(path)).resolvingSymlinksInPath().path
            let missingPath = valid && canonical.hasPrefix(app.contents_prefix) && proc_pidpath(pid, &addr, n) <= 0
            let verified = valid && canonical.hasPrefix(app.contents_prefix) && !missingPath
                && URL(fileURLWithPath: String(cString: addr)).resolvingSymlinksInPath().path == canonical
            if !verified {
                t.incomplete = true
                t.unresolved.insert(Int(pid))
                if missingPath { t.removed.insert(Int(pid)) }
            }
            let uniform = valid && info.pbi_gid == info.pbi_rgid && info.pbi_gid == info.pbi_svgid
            t.members[Int(pid)] = Instance(
                appBundleId: app.bundle_id,
                appName: app.name,
                execPath: app.exec_path,
                teamId: app.team_id,
                path: canonical,
                parent: ppid,
                seconds: valid ? info.pbi_start_tvsec : 0,
                micros: valid ? info.pbi_start_tvusec : 0,
                gid: valid ? Int(info.pbi_gid) : nil,
                gidUniform: uniform
            )
        }
        return t.all.isEmpty ? nil : t
    }

    private static func signature(_ pid: Int, _ path: String, expectedTeam: String) -> Bool? {
        let flags = SecCSFlags(rawValue: 0)
        let url = URL(fileURLWithPath: path)
        guard url.resolvingSymlinksInPath().path == path else { return nil }
        var guest: SecCode?, disk: SecStaticCode?, metadata: CFDictionary?
        let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, flags, &guest) == errSecSuccess, let guest,
              SecStaticCodeCreateWithPath(url as CFURL, flags, &disk) == errSecSuccess, let disk,
              SecCodeCopySigningInformation(disk, SecCSFlags(rawValue: kSecCSSigningInformation), &metadata) == errSecSuccess,
              let info = metadata as? [String: Any],
              let hash = info[kSecCodeInfoUnique as String] as? Data, hash.count == 20,
              let diskTeam = info[kSecCodeInfoTeamIdentifier as String] as? String else { return nil }
        guard diskTeam == expectedTeam else { return false }
        let hex = hash.map { String(format: "%02x", $0) }.joined()
        let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeam)\" and cdhash H\"\(hex)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, flags, &requirement) == errSecSuccess,
              let requirement else { return nil }
        switch SecCodeCheckValidity(guest, flags, requirement) {
        case errSecSuccess: return true
        case errSecCSReqFailed, errSecCSSignatureFailed, errSecCSSignatureInvalid, errSecCSUnsigned: return false
        default: return nil
        }
    }

    struct Counts {
        var via = 0, local = 0, remote = 0
        mutating func record(_ socket: socket_info) {
            guard socket.soi_family == AF_INET || socket.soi_family == AF_INET6 else { return }
            let peer: in_sockinfo
            if socket.soi_kind == SOCKINFO_TCP && socket.soi_protocol == IPPROTO_TCP {
                let tcp = socket.soi_proto.pri_tcp
                guard tcp.tcpsi_state == TSI_S_ESTABLISHED else { return }
                peer = tcp.tcpsi_ini
            } else if socket.soi_kind == SOCKINFO_IN && socket.soi_protocol == IPPROTO_UDP {
                peer = socket.soi_proto.pri_in
            } else { return }
            let port = UInt16(bigEndian: UInt16(truncatingIfNeeded: peer.insi_fport))
            guard port > 0 else { return }
            let a = withUnsafeBytes(of: peer.insi_faddr.ina_6) { Array($0) }
            let ipv4 = socket.soi_family == AF_INET || peer.insi_vflag == INI_IPV4 ||
                (a.prefix(10).allSatisfy { $0 == 0 } && a[10] == 255 && a[11] == 255)
            if ipv4 {
                guard a.suffix(4).contains(where: { $0 != 0 }) else { return }
                if a.suffix(4).elementsEqual([127, 0, 0, 1]) && port == CoverageReport.entryPort {
                    via += 1
                } else if a[12] == 127 { local += 1 }
                else { remote += 1 }
            } else {
                guard a.contains(where: { $0 != 0 }) else { return }
                if a.prefix(15).allSatisfy({ $0 == 0 }) && a[15] == 1 { local += 1 }
                else { remote += 1 }
            }
        }
    }

    private static func sockets(_ pid: Int32) -> Counts? {
        let n = Int(proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0))
        let stride = MemoryLayout<proc_fdinfo>.stride
        guard n > 0, n < 4 * 1024 * 1024 else { return nil }
        var fds = Array(repeating: proc_fdinfo(), count: n / stride + 64)
        let capacity = Int32(fds.count * stride)
        let bytes = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, capacity) }
        guard bytes > 0, bytes < capacity, Int(bytes) % stride == 0 else { return nil }
        var counts = Counts()
        for fd in fds.prefix(Int(bytes) / stride) where fd.proc_fdtype == PROX_FDTYPE_SOCKET {
            var s = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.stride)
            guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &s, size) == size else { return nil }
            counts.record(s.psi)
        }
        return counts
    }

    struct Observation {
        let signed: Bool?
        let counts: Counts?
    }

    static func combine(_ start: Table, _ end: Table, _ info: [Int: Observation],
                        egressnetGID: Int? = lookupEgressnetGID()) -> Self {
        let ids = Set(start.members.keys).union(end.members.keys)
        let stable = !start.incomplete && !end.incomplete && start.members == end.members
            && start.outside == end.outside && start.removed.isEmpty && end.removed.isEmpty
        var unknown = 0
        var rows: [CoverageRow] = []
        for id in ids.sorted() {
            guard let instance = end.members[id] ?? start.members[id] else { continue }
            let same = instance.seconds > 0 && start.members[id] == end.members[id]
            let rel = same && start.relation(id) == end.relation(id) ? end.relation(id) : "unknown"
            let removed = same && start.removed.contains(id) && end.removed.contains(id)
            let entry = same && !start.unresolved.contains(id) && !end.unresolved.contains(id)
                && !removed ? info[id] : nil
            let confined = same && instance.gidUniform && egressnetGID != nil && instance.gid == egressnetGID
            if rel == "unknown" || entry?.signed == nil || entry?.counts == nil || instance.gid == nil { unknown += 1 }
            rows.append(CoverageRow(
                id: id,
                appBundleId: instance.appBundleId,
                appName: instance.appName,
                name: URL(fileURLWithPath: instance.path).lastPathComponent,
                relation: rel,
                signed: entry?.signed,
                viaProxy: entry?.counts?.via,
                nonLocal: entry?.counts?.remote,
                otherLocal: entry?.counts?.local,
                gid: instance.gid,
                confined: confined,
                origin: instance.parent == 1 ? "system" : nil,
                removedImage: removed
            ))
        }
        return Self(rows: rows, stable: stable, unknownCount: unknown,
                    externalChildren: end.outside.count, egressnetGID: egressnetGID)
    }

    static func read(apps: [RegisteredApp]) -> Self {
        let effectiveApps = apps.isEmpty
            ? (FileManager.default.fileExists(atPath: "/Applications/Claude.app") ? [.defaultClaude] : [])
            : apps
        let gid = lookupEgressnetGID()
        let missing = Self(rows: [], stable: false, unknownCount: 0, externalChildren: 0, egressnetGID: gid)
        guard let start = table(apps: effectiveApps) else { return missing }
        var observations: [Int: Observation] = [:]
        for (pid, member) in start.members where member.seconds > 0 && !start.unresolved.contains(pid) {
            observations[pid] = Observation(
                signed: signature(pid, member.path, expectedTeam: member.teamId),
                counts: sockets(Int32(pid))
            )
        }
        guard let end = table(apps: effectiveApps) else { return missing }
        return combine(start, end, observations, egressnetGID: gid)
    }
}
