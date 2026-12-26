import AppKit
import CoreImage
import Foundation
import Security
import Vision

/// Offline single-node share-link & QR code parser + zero-DIRECT sing-box JSON generator.
/// Credentials stay strictly in macOS Keychain and in-memory JSON piped to egresslockd; never written to disk.
enum NodeParseError: LocalizedError {
    case emptyInput
    case unsupportedScheme(String)
    case malformedURI(String)
    case missingField(String)
    case qrNotFound
    case imageUnreadable

    var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "请输入节点分享链接或选择包含二维码的图片。"
        case .unsupportedScheme(let s):
            return "暂不支持该节点协议：\(s)（支持 vless / vmess / trojan / ss / hysteria / hysteria2 / tuic / anytls / socks / http）。"
        case .malformedURI(let why):
            return "节点链接格式无法解析：\(why)"
        case .missingField(let field):
            return "节点缺少必要字段：\(field)"
        case .qrNotFound:
            return "未在图片中识别到有效的二维码。"
        case .imageUnreadable:
            return "无法读取该图片文件。"
        }
    }
}

struct NodeSummary: Codable, Equatable {
    let proto: String
    let maskedHost: String
    let port: Int
    let remark: String
    let transport: String
    let tlsLabel: String
    let insecureTLS: Bool
    let isDomain: Bool
}

struct ParsedNode {
    let rawURI: String
    let proto: String
    let server: String
    let port: Int
    let remark: String
    let needsUDP: Bool
    let summary: NodeSummary
    let singBoxConfig: [String: Any]
}

enum NodeConfig {
    static let allowedProtocols: Set<String> = [
        "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "anytls", "socks", "http"
    ]

    static func parse(uri raw: String) throws -> ParsedNode {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw NodeParseError.emptyInput }
        guard let schemeEnd = trimmed.range(of: "://") else {
            throw NodeParseError.malformedURI("缺少协议头（如 vless://、vmess://、trojan://、ss://、hysteria://、hysteria2://）")
        }
        let scheme = String(trimmed[..<schemeEnd.lowerBound]).lowercased()
        let rest = String(trimmed[schemeEnd.upperBound...])
        switch scheme {
        case "vless": return try parseVLESS(raw: trimmed, rest: rest)
        case "vmess": return try parseVMess(raw: trimmed, rest: rest)
        case "trojan": return try parseTrojan(raw: trimmed, rest: rest)
        case "ss": return try parseShadowsocks(raw: trimmed, rest: rest)
        case "hysteria", "hy": return try parseHysteria1(raw: trimmed, rest: rest)
        case "hysteria2", "hy2": return try parseHysteria2(raw: trimmed, rest: rest)
        case "tuic": return try parseTUIC(raw: trimmed, rest: rest)
        case "anytls": return try parseAnyTLS(raw: trimmed, rest: rest)
        case "socks", "socks5": return try parseSocks(raw: trimmed, rest: rest)
        case "http", "https": return try parseHTTP(raw: trimmed, rest: rest, defaultTLS: scheme == "https")
        default: throw NodeParseError.unsupportedScheme(scheme)
        }
    }

    // MARK: - QR Code Offline Decoding (Vision + CoreImage fallback, 100% local)

    static func decodeQR(from image: NSImage) throws -> String {
        if let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) {
            return try decodeQR(cgImage: cg)
        }
        guard let tiff = image.tiffRepresentation,
              let rep = NSBitmapImageRep(data: tiff),
              let cgImage = rep.cgImage else {
            throw NodeParseError.imageUnreadable
        }
        return try decodeQR(cgImage: cgImage)
    }

    static func decodeQR(fromFile url: URL) throws -> String {
        guard let image = NSImage(contentsOf: url) else {
            throw NodeParseError.imageUnreadable
        }
        return try decodeQR(from: image)
    }

    static func decodeQR(cgImage: CGImage) throws -> String {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
        try? handler.perform([request])
        if let obs = request.results {
            for item in obs {
                if let payload = item.payloadStringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !payload.isEmpty {
                    return payload
                }
            }
        }
        let ciImage = CIImage(cgImage: cgImage)
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        if let features = detector?.features(in: ciImage) as? [CIQRCodeFeature] {
            for feat in features {
                if let payload = feat.messageString?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !payload.isEmpty {
                    return payload
                }
            }
        }
        throw NodeParseError.qrNotFound
    }

    // MARK: - Protocol Parsers

    private static func parseVLESS(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        guard let atIdx = main.lastIndex(of: "@") else {
            throw NodeParseError.malformedURI("VLESS 缺少 UUID@地址")
        }
        let uuid = percentDecode(String(main[..<atIdx]))
        guard !uuid.isEmpty else { throw NodeParseError.missingField("UUID") }
        let (host, port) = try parseHostPort(String(main[main.index(after: atIdx)...]))
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "VLESS 节点")

        var ob: [String: Any] = [
            "type": "vless",
            "tag": "node",
            "server": host,
            "server_port": port,
            "uuid": uuid
        ]
        if let flow = nonEmpty(q["flow"]) ?? (q["xtls"] == "2" ? "xtls-rprx-vision" : nil) {
            ob["flow"] = flow
        }
        let sec = (q["security"] ?? "").lowercased()
        let isReality = sec == "reality" || nonEmpty(q["pbk"]) != nil
        let tlsOn = isReality || sec == "tls" || q["tls"] == "1" || q["tls"] == "true"
        let insecure = truthy(q["allowinsecure"] ?? q["insecure"])
        var tlsLabel = "无 TLS"
        if tlsOn {
            var tls: [String: Any] = ["enabled": true]
            if let sni = nonEmpty(q["sni"]) ?? nonEmpty(q["peer"]) ?? (isIP(host) ? nil : host) {
                tls["server_name"] = sni
            }
            if insecure { tls["insecure"] = true }
            if let alpn = splitALPN(q["alpn"]) { tls["alpn"] = alpn }
            if let fp = nonEmpty(q["fp"]) ?? (isReality ? "chrome" : nil) {
                tls["utls"] = ["enabled": true, "fingerprint": fp]
            }
            if isReality {
                guard let pbk = nonEmpty(q["pbk"]) else { throw NodeParseError.missingField("Reality pbk 公钥") }
                var reality: [String: Any] = ["enabled": true, "public_key": pbk]
                if let sid = nonEmpty(q["sid"]) { reality["short_id"] = sid }
                tls["reality"] = reality
                tlsLabel = "REALITY"
            } else {
                tlsLabel = insecure ? "TLS (跳过验签)" : "TLS"
            }
            ob["tls"] = tls
        }

        let net = (q["type"] ?? q["obfs"] ?? "tcp").lowercased()
        let (transportObj, transportLabel) = buildTransport(net: net, q: q)
        if let transportObj { ob["transport"] = transportObj }

        return makeParsed(raw: raw, proto: "vless", host: host, port: port, remark: remark,
                          transport: transportLabel, tlsLabel: tlsLabel, insecure: insecure,
                          needsUDP: false, outbound: ob)
    }

    private static func parseVMess(raw: String, rest: String) throws -> ParsedNode {
        let (head, query, frag) = splitURI(rest)
        if let decoded = decodeBase64String(head),
           let data = decoded.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let add = stringValue(obj["add"]), !add.isEmpty {
            guard let port = intValue(obj["port"]), (1...65535).contains(port) else {
                throw NodeParseError.missingField("VMess port")
            }
            guard let uuid = stringValue(obj["id"]), !uuid.isEmpty else {
                throw NodeParseError.missingField("VMess id")
            }
            let remark = nonEmpty(stringValue(obj["ps"])) ?? resolvedRemark(frag: frag, query: [:], fallback: "VMess 节点")
            let scy = nonEmpty(stringValue(obj["scy"])) ?? "auto"
            let aid = intValue(obj["aid"]) ?? 0
            var ob: [String: Any] = [
                "type": "vmess",
                "tag": "node",
                "server": add,
                "server_port": port,
                "uuid": uuid,
                "security": scy,
                "alter_id": aid
            ]
            let tlsFlag = (stringValue(obj["tls"]) ?? "").lowercased()
            let tlsOn = tlsFlag == "tls" || tlsFlag == "1" || tlsFlag == "true"
            let insecure = truthy(stringValue(obj["skip-cert-verify"]) ?? stringValue(obj["allowInsecure"]))
            var tlsLabel = "无 TLS"
            if tlsOn {
                var tls: [String: Any] = ["enabled": true]
                if let sni = nonEmpty(stringValue(obj["sni"])) ?? nonEmpty(stringValue(obj["host"])) ?? (isIP(add) ? nil : add) {
                    tls["server_name"] = sni
                }
                if insecure { tls["insecure"] = true }
                if let fp = nonEmpty(stringValue(obj["fp"])) {
                    tls["utls"] = ["enabled": true, "fingerprint": fp]
                }
                if let alpn = splitALPN(stringValue(obj["alpn"])) { tls["alpn"] = alpn }
                ob["tls"] = tls
                tlsLabel = insecure ? "TLS (跳过验签)" : "TLS"
            }
            let net = (stringValue(obj["net"]) ?? "tcp").lowercased()
            let qMap: [String: String] = [
                "path": stringValue(obj["path"]) ?? "",
                "host": stringValue(obj["host"]) ?? "",
                "servicename": stringValue(obj["path"]) ?? ""
            ]
            let (transportObj, transportLabel) = buildTransport(net: net, q: qMap)
            if let transportObj { ob["transport"] = transportObj }
            return makeParsed(raw: raw, proto: "vmess", host: add, port: port, remark: remark,
                              transport: transportLabel, tlsLabel: tlsLabel, insecure: insecure,
                              needsUDP: false, outbound: ob)
        }

        guard let decoded = decodeBase64String(head),
              let atIdx = decoded.lastIndex(of: "@") else {
            throw NodeParseError.malformedURI("无法解码 VMess Base64 内容")
        }
        let cred = String(decoded[..<atIdx])
        let hostPortStr = String(decoded[decoded.index(after: atIdx)...])
        let (host, port) = try parseHostPort(hostPortStr)
        let credParts = cred.split(separator: ":", maxSplits: 1).map(String.init)
        let cipher = credParts.count == 2 && !credParts[0].isEmpty ? credParts[0] : "auto"
        let uuid = credParts.count == 2 ? credParts[1] : cred
        guard !uuid.isEmpty else { throw NodeParseError.missingField("VMess UUID") }
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "VMess 节点")
        let aid = Int(q["alterid"] ?? "0") ?? 0

        var ob: [String: Any] = [
            "type": "vmess",
            "tag": "node",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "security": cipher,
            "alter_id": aid
        ]
        let tlsOn = truthy(q["tls"])
        let insecure = truthy(q["allowinsecure"] ?? q["insecure"])
        var tlsLabel = "无 TLS"
        if tlsOn {
            var tls: [String: Any] = ["enabled": true]
            if let sni = nonEmpty(q["peer"]) ?? nonEmpty(q["sni"]) ?? (isIP(host) ? nil : host) {
                tls["server_name"] = sni
            }
            if insecure { tls["insecure"] = true }
            if let alpn = splitALPN(q["alpn"]) { tls["alpn"] = alpn }
            ob["tls"] = tls
            tlsLabel = insecure ? "TLS (跳过验签)" : "TLS"
        }
        let obfs = (q["obfs"] ?? "none").lowercased()
        let net = obfs == "websocket" ? "ws" : obfs == "grpc" ? "grpc" : obfs == "http" ? "http" : "tcp"
        var tq = q
        if tq["host"] == nil, let op = nonEmpty(q["obfsparam"]) { tq["host"] = op }
        let (transportObj, transportLabel) = buildTransport(net: net, q: tq)
        if let transportObj { ob["transport"] = transportObj }

        return makeParsed(raw: raw, proto: "vmess", host: host, port: port, remark: remark,
                          transport: transportLabel, tlsLabel: tlsLabel, insecure: insecure,
                          needsUDP: false, outbound: ob)
    }

    private static func parseTrojan(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        guard let atIdx = main.lastIndex(of: "@") else {
            throw NodeParseError.malformedURI("Trojan 缺少密码@地址")
        }
        let password = percentDecode(String(main[..<atIdx]))
        guard !password.isEmpty else { throw NodeParseError.missingField("Trojan 密码") }
        let (host, port) = try parseHostPort(String(main[main.index(after: atIdx)...]))
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "Trojan 节点")
        let insecure = truthy(q["allowinsecure"] ?? q["insecure"])

        var tls: [String: Any] = ["enabled": true]
        if let sni = nonEmpty(q["sni"]) ?? nonEmpty(q["peer"]) ?? (isIP(host) ? nil : host) {
            tls["server_name"] = sni
        }
        if insecure { tls["insecure"] = true }
        if let fp = nonEmpty(q["fp"]) { tls["utls"] = ["enabled": true, "fingerprint": fp] }
        if let alpn = splitALPN(q["alpn"]) { tls["alpn"] = alpn }

        var ob: [String: Any] = [
            "type": "trojan",
            "tag": "node",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": tls
        ]
        let net = (q["type"] ?? q["obfs"] ?? "tcp").lowercased()
        let (transportObj, transportLabel) = buildTransport(net: net, q: q)
        if let transportObj { ob["transport"] = transportObj }

        return makeParsed(raw: raw, proto: "trojan", host: host, port: port, remark: remark,
                          transport: transportLabel, tlsLabel: insecure ? "TLS (跳过验签)" : "TLS",
                          insecure: insecure, needsUDP: false, outbound: ob)
    }

    private static func parseShadowsocks(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "Shadowsocks 节点")

        let method: String
        let password: String
        let host: String
        let port: Int

        if let atIdx = main.lastIndex(of: "@") {
            let userInfoRaw = String(main[..<atIdx])
            let hostPart = String(main[main.index(after: atIdx)...])
            (host, port) = try parseHostPort(hostPart)
            let userInfo = decodeBase64String(percentDecode(userInfoRaw)) ?? percentDecode(userInfoRaw)
            guard let colon = userInfo.firstIndex(of: ":") else {
                throw NodeParseError.malformedURI("Shadowsocks 缺少加密方式与密码")
            }
            method = String(userInfo[..<colon])
            password = String(userInfo[userInfo.index(after: colon)...])
        } else {
            guard let decoded = decodeBase64String(main),
                  let atIdx = decoded.lastIndex(of: "@") else {
                throw NodeParseError.malformedURI("Shadowsocks Base64 解码失败")
            }
            let userInfo = String(decoded[..<atIdx])
            let hostPart = String(decoded[decoded.index(after: atIdx)...])
            (host, port) = try parseHostPort(hostPart)
            guard let colon = userInfo.firstIndex(of: ":") else {
                throw NodeParseError.malformedURI("Shadowsocks 缺少加密方式与密码")
            }
            method = String(userInfo[..<colon])
            password = String(userInfo[userInfo.index(after: colon)...])
        }
        guard !method.isEmpty, !password.isEmpty else {
            throw NodeParseError.missingField("Shadowsocks 加密方式或密码")
        }

        let ob: [String: Any] = [
            "type": "shadowsocks",
            "tag": "node",
            "server": host,
            "server_port": port,
            "method": method,
            "password": password
        ]
        return makeParsed(raw: raw, proto: "shadowsocks", host: host, port: port, remark: remark,
                          transport: "TCP/UDP", tlsLabel: method, insecure: false,
                          needsUDP: true, outbound: ob)
    }

    private static func parseHysteria1(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        let q = parseQuery(query)
        let host: String
        let port: Int
        var authFromUserInfo: String? = nil
        if let atIdx = main.lastIndex(of: "@") {
            authFromUserInfo = percentDecode(String(main[..<atIdx]))
            (host, port) = try parseHostPort(String(main[main.index(after: atIdx)...]))
        } else {
            (host, port) = try parseHostPort(main)
        }
        let remark = resolvedRemark(frag: frag, query: q, fallback: "Hysteria 节点")
        let insecure = truthy(q["insecure"] ?? q["allowinsecure"])

        let upMbps = parseMbps(q["upmbps"] ?? q["up_mbps"] ?? q["up"]) ?? 50
        let downMbps = parseMbps(q["downmbps"] ?? q["down_mbps"] ?? q["down"]) ?? 200

        var tls: [String: Any] = ["enabled": true]
        if let sni = nonEmpty(q["peer"]) ?? nonEmpty(q["sni"]) ?? (isIP(host) ? nil : host) {
            tls["server_name"] = sni
        }
        if insecure { tls["insecure"] = true }
        if let alpn = splitALPN(q["alpn"]) { tls["alpn"] = alpn }

        var ob: [String: Any] = [
            "type": "hysteria",
            "tag": "node",
            "server": host,
            "server_port": port,
            "up_mbps": max(1, upMbps),
            "down_mbps": max(1, downMbps),
            "tls": tls
        ]
        if let authStr = nonEmpty(q["auth"]) ?? nonEmpty(authFromUserInfo) {
            ob["auth_str"] = authStr
        }
        if let obfsParam = nonEmpty(q["obfsparam"]) ?? nonEmpty(q["obfs-password"]) {
            ob["obfs"] = obfsParam
        } else if let obfsVal = nonEmpty(q["obfs"]),
                  !["none", "xplus", "udp"].contains(obfsVal.lowercased()) {
            ob["obfs"] = obfsVal
        }
        if let rwConn = Int(q["recv_window_conn"] ?? ""), rwConn > 0 {
            ob["recv_window_conn"] = rwConn
        }
        if let rw = Int(q["recv_window"] ?? ""), rw > 0 {
            ob["recv_window"] = rw
        }
        return makeParsed(raw: raw, proto: "hysteria", host: host, port: port, remark: remark,
                          transport: "QUIC/UDP", tlsLabel: insecure ? "TLS (跳过验签)" : "TLS",
                          insecure: insecure, needsUDP: true, outbound: ob)
    }

    private static func parseMbps(_ raw: String?) -> Int? {
        guard let t = nonEmpty(raw) else { return nil }
        let digits = t.prefix { $0.isNumber }
        guard !digits.isEmpty, let v = Int(digits), v > 0 else { return nil }
        return v
    }

    private static func parseHysteria2(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        guard let atIdx = main.lastIndex(of: "@") else {
            throw NodeParseError.malformedURI("Hysteria2 缺少密码@地址")
        }
        let password = percentDecode(String(main[..<atIdx]))
        guard !password.isEmpty else { throw NodeParseError.missingField("Hysteria2 密码") }
        let (host, port) = try parseHostPort(String(main[main.index(after: atIdx)...]))
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "Hysteria2 节点")
        let insecure = truthy(q["insecure"] ?? q["allowinsecure"])

        var tls: [String: Any] = ["enabled": true]
        if let sni = nonEmpty(q["sni"]) ?? nonEmpty(q["peer"]) ?? (isIP(host) ? nil : host) {
            tls["server_name"] = sni
        }
        if insecure { tls["insecure"] = true }

        var ob: [String: Any] = [
            "type": "hysteria2",
            "tag": "node",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": tls
        ]
        if let obfs = nonEmpty(q["obfs"]), obfs.lowercased() == "salamander",
           let obfsPw = nonEmpty(q["obfs-password"]) {
            ob["obfs"] = ["type": "salamander", "password": obfsPw]
        }
        return makeParsed(raw: raw, proto: "hysteria2", host: host, port: port, remark: remark,
                          transport: "QUIC/UDP", tlsLabel: insecure ? "TLS (跳过验签)" : "TLS",
                          insecure: insecure, needsUDP: true, outbound: ob)
    }

    private static func parseTUIC(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        guard let atIdx = main.lastIndex(of: "@") else {
            throw NodeParseError.malformedURI("TUIC 缺少 uuid:password@地址")
        }
        let cred = percentDecode(String(main[..<atIdx]))
        guard let colon = cred.firstIndex(of: ":") else {
            throw NodeParseError.malformedURI("TUIC 缺少 uuid:password")
        }
        let uuid = String(cred[..<colon])
        let password = String(cred[cred.index(after: colon)...])
        let (host, port) = try parseHostPort(String(main[main.index(after: atIdx)...]))
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "TUIC 节点")
        let insecure = truthy(q["allowinsecure"] ?? q["insecure"] ?? q["allow_insecure"])

        var tls: [String: Any] = ["enabled": true]
        if let sni = nonEmpty(q["sni"]) ?? nonEmpty(q["peer"]) ?? (isIP(host) ? nil : host) {
            tls["server_name"] = sni
        }
        if insecure { tls["insecure"] = true }
        if let alpn = splitALPN(q["alpn"]) { tls["alpn"] = alpn }

        var ob: [String: Any] = [
            "type": "tuic",
            "tag": "node",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "password": password,
            "tls": tls
        ]
        if let cc = nonEmpty(q["congestion_control"]) { ob["congestion_control"] = cc }
        if let urm = nonEmpty(q["udp_relay_mode"]) { ob["udp_relay_mode"] = urm }

        return makeParsed(raw: raw, proto: "tuic", host: host, port: port, remark: remark,
                          transport: "QUIC/UDP", tlsLabel: insecure ? "TLS (跳过验签)" : "TLS",
                          insecure: insecure, needsUDP: true, outbound: ob)
    }

    private static func parseAnyTLS(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        guard let atIdx = main.lastIndex(of: "@") else {
            throw NodeParseError.malformedURI("AnyTLS 缺少密码@地址")
        }
        let password = percentDecode(String(main[..<atIdx]))
        let (host, port) = try parseHostPort(String(main[main.index(after: atIdx)...]))
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "AnyTLS 节点")
        let insecure = truthy(q["insecure"] ?? q["allowinsecure"])
        var tls: [String: Any] = ["enabled": true]
        if let sni = nonEmpty(q["sni"]) ?? nonEmpty(q["peer"]) ?? (isIP(host) ? nil : host) {
            tls["server_name"] = sni
        }
        if insecure { tls["insecure"] = true }
        if let alpn = splitALPN(q["alpn"]) { tls["alpn"] = alpn }
        let ob: [String: Any] = [
            "type": "anytls",
            "tag": "node",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": tls
        ]
        return makeParsed(raw: raw, proto: "anytls", host: host, port: port, remark: remark,
                          transport: "TCP", tlsLabel: insecure ? "TLS (跳过验签)" : "TLS",
                          insecure: insecure, needsUDP: false, outbound: ob)
    }

    private static func parseSocks(raw: String, rest: String) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: "SOCKS5 节点")
        let (user, pass, host, port) = try parseUserPassHostPort(main)
        var ob: [String: Any] = [
            "type": "socks",
            "tag": "node",
            "server": host,
            "server_port": port,
            "version": "5"
        ]
        if let user, !user.isEmpty { ob["username"] = user }
        if let pass, !pass.isEmpty { ob["password"] = pass }
        return makeParsed(raw: raw, proto: "socks", host: host, port: port, remark: remark,
                          transport: "SOCKS5", tlsLabel: "明文/直连隧道", insecure: false,
                          needsUDP: false, outbound: ob)
    }

    private static func parseHTTP(raw: String, rest: String, defaultTLS: Bool) throws -> ParsedNode {
        let (main, query, frag) = splitURI(rest)
        let q = parseQuery(query)
        let remark = resolvedRemark(frag: frag, query: q, fallback: defaultTLS ? "HTTPS 节点" : "HTTP 节点")
        let (user, pass, host, port) = try parseUserPassHostPort(main)
        let tlsOn = defaultTLS || truthy(q["tls"])
        let insecure = truthy(q["allowinsecure"] ?? q["insecure"])
        var ob: [String: Any] = [
            "type": "http",
            "tag": "node",
            "server": host,
            "server_port": port
        ]
        if let user, !user.isEmpty { ob["username"] = user }
        if let pass, !pass.isEmpty { ob["password"] = pass }
        if tlsOn {
            var tls: [String: Any] = ["enabled": true]
            if let sni = nonEmpty(q["sni"]) ?? nonEmpty(q["peer"]) ?? (isIP(host) ? nil : host) {
                tls["server_name"] = sni
            }
            if insecure { tls["insecure"] = true }
            ob["tls"] = tls
        }
        return makeParsed(raw: raw, proto: "http", host: host, port: port, remark: remark,
                          transport: tlsOn ? "HTTPS" : "HTTP",
                          tlsLabel: tlsOn ? (insecure ? "TLS (跳过验签)" : "TLS") : "无 TLS",
                          insecure: insecure, needsUDP: false, outbound: ob)
    }

    // MARK: - Helpers

    private static func buildTransport(net: String, q: [String: String]) -> ([String: Any]?, String) {
        switch net {
        case "ws", "websocket":
            var t: [String: Any] = ["type": "ws"]
            if let path = nonEmpty(q["path"]) { t["path"] = path }
            if let host = nonEmpty(q["host"]) ?? nonEmpty(q["obfsparam"]) {
                t["headers"] = ["Host": host]
            }
            return (t, "WebSocket")
        case "grpc":
            var t: [String: Any] = ["type": "grpc"]
            if let svc = nonEmpty(q["servicename"]) ?? nonEmpty(q["path"]) {
                t["service_name"] = svc
            }
            return (t, "gRPC")
        case "httpupgrade":
            var t: [String: Any] = ["type": "httpupgrade"]
            if let path = nonEmpty(q["path"]) { t["path"] = path }
            if let host = nonEmpty(q["host"]) { t["host"] = host }
            return (t, "HTTPUpgrade")
        case "h2", "http":
            var t: [String: Any] = ["type": "http"]
            if let path = nonEmpty(q["path"]) { t["path"] = path }
            if let host = nonEmpty(q["host"]) { t["host"] = [host] }
            return (t, "HTTP/2")
        default:
            return (nil, "TCP")
        }
    }

    private static func makeParsed(raw: String, proto: String, host: String, port: Int, remark: String,
                                   transport: String, tlsLabel: String, insecure: Bool,
                                   needsUDP: Bool, outbound: [String: Any]) -> ParsedNode {
        let cfg: [String: Any] = [
            "log": ["level": "warn", "timestamp": true],
            "inbounds": [[
                "type": "mixed",
                "tag": "egress-in",
                "listen": "127.0.0.1",
                "listen_port": 1989
            ]],
            "outbounds": [outbound],
            "route": ["final": "node"]
        ]
        let summary = NodeSummary(
            proto: proto.uppercased(),
            maskedHost: maskHost(host),
            port: port,
            remark: remark,
            transport: transport,
            tlsLabel: tlsLabel,
            insecureTLS: insecure,
            isDomain: !isIP(host)
        )
        return ParsedNode(rawURI: raw, proto: proto, server: host, port: port, remark: remark,
                          needsUDP: needsUDP, summary: summary, singBoxConfig: cfg)
    }

    private static func splitURI(_ rest: String) -> (String, String, String) {
        var main = rest
        var frag = ""
        if let hash = main.firstIndex(of: "#") {
            frag = String(main[main.index(after: hash)...])
            main = String(main[..<hash])
        }
        var query = ""
        if let qm = main.firstIndex(of: "?") {
            query = String(main[main.index(after: qm)...])
            main = String(main[..<qm])
        }
        if main.hasSuffix("/") { main.removeLast() }
        return (main, query, frag)
    }

    private static func parseQuery(_ query: String) -> [String: String] {
        var result: [String: String] = [:]
        guard !query.isEmpty else { return result }
        for part in query.split(separator: "&") {
            let kv = part.split(separator: "=", maxSplits: 1)
            let k = percentDecode(String(kv[0])).lowercased()
            let v = kv.count == 2 ? percentDecode(String(kv[1])) : ""
            if !k.isEmpty { result[k] = v }
        }
        return result
    }

    private static func parseHostPort(_ raw: String) throws -> (String, Int) {
        var s = raw
        if let slash = s.firstIndex(of: "/") { s = String(s[..<slash]) }
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else {
                throw NodeParseError.malformedURI("IPv6 地址缺少 ]")
            }
            let host = String(s[s.index(after: s.startIndex)..<close])
            let after = s[s.index(after: close)...]
            guard after.hasPrefix(":"), let port = Int(after.dropFirst()), (1...65535).contains(port) else {
                throw NodeParseError.malformedURI("IPv6 端口无效")
            }
            return (host, port)
        }
        guard let colon = s.lastIndex(of: ":") else {
            throw NodeParseError.malformedURI("缺少端口")
        }
        let host = String(s[..<colon]).trimmingCharacters(in: .whitespaces)
        let portStr = String(s[s.index(after: colon)...])
        guard !host.isEmpty, let port = Int(portStr), (1...65535).contains(port) else {
            throw NodeParseError.malformedURI("主机或端口无效")
        }
        return (host, port)
    }

    private static func parseUserPassHostPort(_ main: String) throws -> (String?, String?, String, Int) {
        let effective: String
        if !main.contains(":"), let decoded = decodeBase64String(main), decoded.contains(":") {
            effective = decoded
        } else {
            effective = main
        }
        if let atIdx = effective.lastIndex(of: "@") {
            let left = String(effective[..<atIdx])
            let right = String(effective[effective.index(after: atIdx)...])
            let (host, port) = try parseHostPort(right)
            let cred = decodeBase64String(left) ?? percentDecode(left)
            if let colon = cred.firstIndex(of: ":") {
                let u = String(cred[..<colon])
                let p = String(cred[cred.index(after: colon)...])
                return (u.isEmpty ? nil : u, p.isEmpty ? nil : p, host, port)
            }
            return (cred.isEmpty ? nil : cred, nil, host, port)
        }
        let (host, port) = try parseHostPort(effective)
        return (nil, nil, host, port)
    }

    private static func resolvedRemark(frag: String, query: [String: String], fallback: String) -> String {
        if let r = nonEmpty(percentDecode(frag)) { return r }
        if let r = nonEmpty(query["remarks"]) ?? nonEmpty(query["remark"]) { return r }
        return fallback
    }

    private static func decodeBase64String(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem != 0 { s += String(repeating: "=", count: 4 - rem) }
        guard let data = Data(base64Encoded: s, options: [.ignoreUnknownCharacters]),
              let str = String(data: data, encoding: .utf8) else { return nil }
        return str
    }

    private static func percentDecode(_ s: String) -> String {
        s.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? s
    }

    private static func nonEmpty(_ s: String?) -> String? {
        guard let t = s?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        return t
    }

    private static func truthy(_ s: String?) -> Bool {
        guard let t = s?.lowercased() else { return false }
        return t == "1" || t == "true" || t == "yes"
    }

    private static func splitALPN(_ s: String?) -> [String]? {
        guard let t = nonEmpty(s) else { return nil }
        let items = t.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return items.isEmpty ? nil : items
    }

    private static func stringValue(_ v: Any?) -> String? {
        if let s = v as? String { return s }
        if let n = v as? NSNumber { return n.stringValue }
        return nil
    }

    private static func intValue(_ v: Any?) -> Int? {
        if let i = v as? Int { return i }
        if let n = v as? NSNumber { return n.intValue }
        if let s = v as? String { return Int(s.trimmingCharacters(in: .whitespaces)) }
        return nil
    }

    static func isIP(_ host: String) -> Bool {
        var addr4 = in_addr()
        var addr6 = in6_addr()
        return inet_pton(AF_INET, host, &addr4) == 1 || inet_pton(AF_INET6, host, &addr6) == 1
    }

    static func maskHost(_ host: String) -> String {
        if host.contains(".") && isIP(host) {
            let parts = host.split(separator: ".")
            if parts.count == 4 { return "\(parts[0]).\(parts[1]).*.*" }
        }
        if host.contains(":") && isIP(host) {
            let parts = host.split(separator: ":")
            return parts.prefix(2).joined(separator: ":") + ":*"
        }
        let labels = host.split(separator: ".")
        if labels.count >= 2 {
            let first = labels[0]
            let head = first.prefix(2)
            return "\(head)***.\(labels.dropFirst().joined(separator: "."))"
        }
        return "***"
    }
}

/// Secure macOS Keychain storage for the single pinned node URI (never writes plaintext secrets to disk).
enum NodeKeychain {
    private static let service = "io.egresslock.node"
    private static let account = "active-node-uri"

    @discardableResult
    static func save(_ uri: String) -> Bool {
        let data = Data(uri.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    static func load() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func clear() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}
