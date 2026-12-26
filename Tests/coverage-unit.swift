import Darwin
import Foundation

let embeddedDaemonFiles: [String: String] = [:]

@main
struct CoverageUnit {
    typealias C = CoverageReport

    static func main() {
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

        var table = C.Table()
        func item(_ id: Int, _ parent: Int, _ app: RegisteredApp, _ relPath: String, gid: Int? = 502, uniform: Bool = true) {
            table.members[id] = C.Instance(
                appBundleId: app.bundle_id,
                appName: app.name,
                execPath: app.exec_path,
                teamId: app.team_id,
                path: app.contents_prefix + relPath,
                parent: parent,
                seconds: UInt64(id),
                micros: 2,
                gid: gid,
                gidUniform: uniform
            )
            table.all[id] = parent
        }

        table.all[1] = 0
        table.all[9] = 1
        item(10, 1, claude, "MacOS/Claude", gid: 502)
        item(11, 10, claude, "Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", gid: 502)
        item(12, 11, claude, "Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)", gid: 502)
        item(13, 9, claude, "Helpers/chrome-native-host", gid: 20)
        item(30, 1, cursor, "MacOS/Cursor", gid: 502)
        item(31, 30, cursor, "Frameworks/Cursor Helper", gid: 502)
        table.all[20] = 12

        precondition(table.relation(10) == "root")
        precondition(table.relation(11) == "child")
        precondition(table.relation(12) == "child")
        precondition(table.relation(13) == "independent")
        precondition(table.relation(30) == "root")
        precondition(table.relation(31) == "child")
        precondition(table.outside == [20])

        let obs = table.members.mapValues { _ in C.Observation(signed: true, counts: C.Counts()) }
        let ok = C.combine(table, table, obs, egressnetGID: 502)
        precondition(ok.stable && ok.unknownCount == 0 && ok.rows.count == 6 && ok.externalChildren == 1)
        precondition(ok.confinedCount == 5)
        precondition(ok.confinedCount(for: claude.bundle_id) == 3)
        precondition(ok.confinedCount(for: cursor.bundle_id) == 2)
        precondition(!ok.hasUnmanagedDesktop)
        precondition(ok.unconfinedBridgeRows.count == 1)

        // Non-uniform gid (e.g. rgid != egid) must NEVER count as confined
        var mixedGID = table
        mixedGID.members[30] = C.Instance(
            appBundleId: cursor.bundle_id, appName: cursor.name, execPath: cursor.exec_path, teamId: cursor.team_id,
            path: cursor.exec_path, parent: 1, seconds: 30, micros: 2, gid: 502, gidUniform: false
        )
        let mixedRep = C.combine(mixedGID, mixedGID, obs, egressnetGID: 502)
        precondition(mixedRep.rows.first { $0.id == 30 }?.confined == false)
        precondition(mixedRep.hasUnmanaged(for: cursor.bundle_id))
        precondition(!mixedRep.hasUnmanaged(for: claude.bundle_id))
        precondition(mixedRep.hasUnmanagedDesktop)

        // PID reuse detection
        var changed = table
        changed.members[12] = C.Instance(
            appBundleId: claude.bundle_id, appName: claude.name, execPath: claude.exec_path, teamId: claude.team_id,
            path: claude.contents_prefix + "renderer", parent: 11, seconds: 12, micros: 3, gid: 502, gidUniform: true
        )
        let reused = C.combine(table, changed, obs, egressnetGID: 502)
        precondition(!reused.stable && reused.unknownCount == 1)
        precondition(reused.rows.contains { $0.id == 12 && $0.signed == nil && !$0.confined })

        // Socket classification: ONLY 127.0.0.1:1989 counts as viaProxy
        var counts = C.Counts()
        func record(_ address: String, _ port: UInt16, udp: Bool = false, state: Int32 = TSI_S_ESTABLISHED) {
            let family = address.contains(":") ? AF_INET6 : AF_INET
            var s = socket_info(), peer = in_sockinfo()
            s.soi_family = family
            peer.insi_fport = Int32(port.bigEndian)
            if family == AF_INET {
                var a = in_addr()
                precondition(inet_pton(family, address, &a) == 1)
                peer.insi_faddr.ina_46.i46a_addr4 = a
            } else {
                var a = in6_addr()
                precondition(inet_pton(family, address, &a) == 1)
                peer.insi_faddr.ina_6 = a
            }
            if udp {
                s.soi_protocol = IPPROTO_UDP
                s.soi_kind = Int32(SOCKINFO_IN)
                s.soi_proto.pri_in = peer
            } else {
                s.soi_protocol = IPPROTO_TCP
                s.soi_kind = Int32(SOCKINFO_TCP)
                s.soi_proto.pri_tcp.tcpsi_ini = peer
                s.soi_proto.pri_tcp.tcpsi_state = state
            }
            counts.record(s)
        }
        record("0.0.0.0", 0, udp: true)
        record("::", 0, udp: true)
        record("127.0.0.1", 1989, state: TSI_S_LISTEN)
        record("127.0.0.1", 1989)
        record("::ffff:127.0.0.1", 1989)
        record("127.0.0.1", 8889)
        record("127.0.0.1", 1089)
        record("::1", 1989)
        record("198.51.100.9", 443, udp: true)
        record("2001:db8::1", 443)
        precondition(counts.via == 2 && counts.local == 3 && counts.remote == 2)
        print("PASS EgressLock multi-app coverage, _egressnet gid confinement, and 1989-only socket tests")
    }
}
