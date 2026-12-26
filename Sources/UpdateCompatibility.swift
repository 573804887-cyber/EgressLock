import CryptoKit
import Darwin
import Foundation
import Security

/// Read-only static update triage before every confined Claude Desktop launch.
/// Never caches trust across launches; re-verifies full bundle snapshot, offline strict
/// nested Apple signature (Team Q6L2SF6YDW), Electron major version, component layout,
/// and per-binary entitlements hash on every check.
enum UpdateCompatibility {
    enum Verdict: String, Error {
        case candidate = "签名、组件结构与权限均符合已复核基线，可安全启动"
        case signature = "签名未通过，已暂停启动"
        case version = "版本异常或跨未复核主版本，已暂停启动"
        case engine = "Electron 框架跨代变化，需要复核"
        case layout = "程序入口或组件文件增删变化，需要复核"
        case permissions = "组件签名身份或权限（Entitlements）变化，需要复核"
        case changed = "检查期间文件发生变化（可能正在更新写盘），请稍后重试"
        case unavailable = "无法完整读取 /Applications/Claude.app，请确认已安装"
    }

    struct Sample {
        var version, build, engine: String
        var layout, permissions: String
        var codeHash: Data
        var componentHashes: String

        var verdict: Verdict {
            guard version == build, let v = numbers(version) else { return .version }
            let supportedMajor =
                (v[0] == 19 && !v.lexicographicallyPrecedes([19, 39161, 4])) ||
                (v[0] == 20 && !v.lexicographicallyPrecedes([20, 3155, 1]))
            guard supportedMajor else { return .version }
            guard let e = numbers(engine), e[0] == 45 else { return .engine }
            guard let expected = profiles[layout] else { return .layout }
            guard permissions == expected else { return .permissions }
            guard codeHash.count == 20, componentHashes.count == 64 else { return .signature }
            return .candidate
        }

        func sameBuild(as other: Sample) -> Bool {
            verdict == .candidate && other.verdict == .candidate &&
            version == other.version && engine == other.engine && codeHash == other.codeHash &&
            layout == other.layout && componentHashes == other.componentHashes
        }
    }

    private static let profiles = [
        // 36 native files (Claude 19.39161.4 baseline).
        "347b14dc44ea6a6076d5f47298676e72ed1b72a4b73834100d2ee1612716266f":
            "9478f6fb58ca215ada4267e9949bace632d120cd44b103543340d9077558dfbb",
        // 37 native files (Claude 19.56994.1 & 20.3155.1; Electron 45.8.2; Team Q6L2SF6YDW).
        "058ec30b0b91926fb66ddee86576f70d82cb5cb4f5f2eb670aa8dafbcb290ff1":
            "b68279d0ccfc0f15250e905e5f6090a2af61fcef1737e05368dc0ee4bfb5f69b"
    ]
    private static let team = "Q6L2SF6YDW"
    private static let identifier = "com.anthropic.claudefordesktop"
    private static let main = "Contents/MacOS/Claude"
    private static let electron = "Contents/Frameworks/Electron Framework.framework/Versions/A/Resources/Info.plist"

    private static func numbers(_ s: String) -> [Int]? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        let values = parts.compactMap { Int($0) }
        guard values.count == 3, values.allSatisfy({ $0 >= 0 }),
              values.map(String.init).joined(separator: ".") == s else { return nil }
        return values
    }

    struct Report {
        let verdict: Verdict
        let version: String?
        var label: String { version.map { "Claude \($0)" } ?? "Claude 更新复核" }
        var note: String {
            verdict == .candidate
                ? "常规小版本更新若未增删组件且未变更权限将自动放行；每次启动前即时离线重算。"
                : "检测到未复核的结构、权限或签名变化，受控启动前将自动拦截并暂停。"
        }
    }

    static func report(_ app: URL = URL(fileURLWithPath: "/Applications/Claude.app", isDirectory: true)) -> Report {
        do {
            let sample = try inspect(app)
            return Report(verdict: sample.verdict, version: sample.verdict == .version ? nil : sample.version)
        } catch let error as Verdict {
            return Report(verdict: error, version: nil)
        } catch { return Report(verdict: .unavailable, version: nil) }
    }

    static func review(_ app: URL) -> Verdict { report(app).verdict }

    private struct Entry: Equatable {
        let mode: mode_t
        let device: dev_t
        let inode: ino_t
        let size, modified, changed: Int64
        let target: String
        var kind: mode_t { mode & S_IFMT }
    }

    private static func canonical(_ url: URL) throws -> String {
        guard let path = realpath(url.path, nil) else { throw Verdict.unavailable }
        defer { free(path) }
        return String(cString: path)
    }

    private static func snapshot(_ app: URL) throws -> [String: Entry] {
        let fm = FileManager.default
        guard app.isFileURL, app.lastPathComponent == "Claude.app",
              try canonical(app) == app.path else { throw Verdict.unavailable }
        var result = [String: Entry]()
        var pending = [""]
        var total: Int64 = 0
        var consoleStat = stat()
        let consoleUID: uid_t = (stat("/dev/console", &consoleStat) == 0 && consoleStat.st_uid >= 501)
            ? consoleStat.st_uid : getuid()
        while let path = pending.popLast() {
            let url = path.isEmpty ? app : app.appendingPathComponent(path)
            var s = stat()
            guard result.count < 4096, lstat(url.path, &s) == 0,
                  s.st_uid == 0 || s.st_uid == getuid() || (geteuid() == 0 && s.st_uid == consoleUID),
                  s.st_mode & 0o6000 == 0,
                  path != "" || s.st_mode & S_IFMT == S_IFDIR else { throw Verdict.unavailable }
            var target = ""
            if s.st_mode & S_IFMT == S_IFLNK {
                target = try fm.destinationOfSymbolicLink(atPath: url.path)
                guard !target.isEmpty, !target.hasPrefix("/"), !target.split(separator: "/").contains("..")
                else { throw Verdict.unavailable }
            } else {
                guard s.st_mode & 0o022 == 0 else { throw Verdict.unavailable }
                switch s.st_mode & S_IFMT {
                case S_IFDIR:
                    let names = try fm.contentsOfDirectory(atPath: url.path)
                    guard pending.count + names.count + result.count < 4096 else { throw Verdict.unavailable }
                    pending += names.map { path.isEmpty ? $0 : path + "/" + $0 }
                case S_IFREG:
                    guard s.st_nlink == 1, s.st_size >= 0, s.st_size < 1 << 30 else { throw Verdict.unavailable }
                    total += s.st_size
                    guard total < 1 << 30 else { throw Verdict.unavailable }
                default: throw Verdict.unavailable
                }
            }
            let row = Entry(mode: s.st_mode, device: s.st_dev, inode: s.st_ino, size: s.st_size,
                            modified: Int64(s.st_mtimespec.tv_sec) &* 1_000_000_000 &+ Int64(s.st_mtimespec.tv_nsec),
                            changed: Int64(s.st_ctimespec.tv_sec) &* 1_000_000_000 &+ Int64(s.st_ctimespec.tv_nsec),
                            target: target)
            guard result.updateValue(row, forKey: path) == nil else { throw Verdict.unavailable }
        }
        for (path, row) in result where !row.target.isEmpty {
            let resolved = try canonical(app.appendingPathComponent(path))
            guard resolved.hasPrefix(app.path + "/")
            else { throw Verdict.unavailable }
        }
        return result
    }

    private static func signedCode(_ url: URL) throws -> SecStaticCode {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code
        else { throw Verdict.signature }
        return code
    }

    private static func verify(_ app: URL) throws {
        let text = """
        anchor apple generic and identifier "\(identifier)" and certificate leaf[subject.OU] = "\(team)"
        and certificate 1[field.1.2.840.113635.100.6.2.6] exists
        and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
        """
        var requirement: SecRequirement?
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode |
                             kSecCSStrictValidate | kSecCSRestrictSymlinks).union(.noNetworkAccess)
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecStaticCodeCheckValidity(try signedCode(app), flags, requirement) == errSecSuccess
        else { throw Verdict.signature }
    }

    private static func signing(_ url: URL) throws -> (String, String, String, String, Data) {
        var raw: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(try signedCode(url), flags, &raw) == errSecSuccess,
              let info = raw as? [String: Any],
              let id = info[kSecCodeInfoIdentifier as String] as? String, !id.isEmpty,
              let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String, !teamID.isEmpty,
              let mode = info[kSecCodeInfoFlags as String] as? NSNumber,
              let hash = info[kSecCodeInfoUnique as String] as? Data, hash.count == 20
        else { throw Verdict.signature }
        let entitlements = info[kSecCodeInfoEntitlementsDict as String]
        guard entitlements != nil || info[kSecCodeInfoEntitlements as String] == nil
        else { throw Verdict.permissions }
        return (id, teamID, mode.stringValue, try digest(entitlements ?? [String: Any]()), hash)
    }

    private static func digest(_ object: Any) throws -> String {
        guard JSONSerialization.isValidJSONObject(object) else { throw Verdict.unavailable }
        let bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        return SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    private static func isNative(_ url: URL) throws -> Bool {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let data = try handle.read(upToCount: 4), data.count == 4 else { return false }
        let magic = data.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        return [0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcafebabf].contains(magic) ||
               [0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcafebabf].contains(magic.byteSwapped)
    }

    static func inspect(_ app: URL) throws -> Sample {
        let before = try snapshot(app)
        try verify(app)
        var layout = [[String]](), permissions = [[String]](), hashes = [[String]]()
        var version = "", build = "", engine = "", codeHash = Data()
        for path in before.keys.sorted() {
            guard let row = before[path] else { throw Verdict.changed }
            let url = app.appendingPathComponent(path)
            if !row.target.isEmpty { layout.append([path, "link", row.target]); continue }
            if row.kind == S_IFDIR {
                if ["app", "framework", "xpc", "appex", "plugin", "bundle"].contains(url.pathExtension) {
                    layout.append([path, "bundle"])
                }
                continue
            }
            if url.lastPathComponent == "Info.plist" {
                guard row.size < 1 << 20,
                      let info = try PropertyListSerialization.propertyList(from: Data(contentsOf: url),
                                          format: nil) as? [String: Any] else { throw Verdict.unavailable }
                let id = info["CFBundleIdentifier"] as? String ?? ""
                let exe = info["CFBundleExecutable"] as? String ?? ""
                layout.append([path, id, exe])
                if path == "Contents/Info.plist" {
                    guard id == identifier, exe == "Claude" else { throw Verdict.signature }
                    version = info["CFBundleShortVersionString"] as? String ?? ""
                    build = info["CFBundleVersion"] as? String ?? ""
                }
                if path == electron { engine = info["CFBundleVersion"] as? String ?? "" }
            }
            let native = try isNative(url)
            let executable = row.mode & 0o111 != 0
            if native || executable || ["dylib", "node", "so"].contains(url.pathExtension) {
                layout.append([path, native ? "native" : "other", executable ? "x" : "-"])
                if native {
                    let (id, signer, flags, rights, hash) = try signing(url)
                    permissions.append([path, id, signer, flags, rights])
                    hashes.append([path, hash.base64EncodedString()])
                    if path == main {
                        guard executable, id == identifier, signer == team else { throw Verdict.signature }
                        codeHash = hash
                    }
                }
            }
        }
        guard try snapshot(app) == before else { throw Verdict.changed }
        return Sample(version: version, build: build, engine: engine, layout: try digest(layout),
                      permissions: try digest(permissions), codeHash: codeHash,
                      componentHashes: try digest(hashes))
    }
}
