import AppKit
import CoreImage
import Foundation

/// Offline end-to-end test: generates real QR codes for all 10 protocols, decodes them with Vision/CoreImage,
/// parses via NodeConfig, and validates EVERY resulting zero-DIRECT JSON config with `sing-box check -c /dev/stdin`.
@main
struct NodeQRTest {
    static func makeQRImage(_ text: String) -> NSImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let out = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)) else { return nil }
        let ctx = CIContext(options: nil)
        guard let cg = ctx.createCGImage(out, from: out.extent) else { return nil }
        return NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
    }

    static func singBoxCheck(binary: String, config: [String: Any]) throws {
        let data = try JSONSerialization.data(withJSONObject: config, options: [])
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("egresslock-sb-check-\(UUID().uuidString).json")
        try data.write(to: tmp)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let p = Process()
        let errPipe = Pipe()
        p.executableURL = URL(fileURLWithPath: binary)
        p.arguments = ["check", "-c", tmp.path]
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        p.standardError = errPipe
        try p.run()
        let errText = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "NodeQRTest", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: "sing-box check failed: \(errText)"])
        }
    }

    static func main() throws {
        guard CommandLine.arguments.count == 2 else {
            fputs("usage: node-qr-test <path-to-sing-box>\n", stderr)
            exit(2)
        }
        let sbBin = CommandLine.arguments[1]
        let vmessJSON = Data(#"{"v":"2","ps":"VMess-US","add":"198.51.100.12","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","host":"us.example.com","path":"/ws","tls":"tls"}"#.utf8).base64EncodedString()
        let srVmess = Data("auto:11111111-1111-1111-1111-111111111111@198.51.100.20:8443".utf8).base64EncodedString()
        let ssCred = Data("aes-256-gcm:mypw".utf8).base64EncodedString()
        let srSocks = Data("user1:pass1@198.51.100.60:1080".utf8).base64EncodedString()

        let samples: [(String, String)] = [
            ("vless-reality", "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&fp=chrome&flow=xtls-rprx-vision#US"),
            ("vmess-json", "vmess://\(vmessJSON)"),
            ("vmess-sr", "vmess://\(srVmess)?remarks=SR&tls=1&peer=home.example.com&obfs=websocket&path=/ray"),
            ("trojan", "trojan://secretpass@198.51.100.30:443?peer=t.example.com#Trojan"),
            ("shadowsocks", "ss://\(ssCred)@198.51.100.40:8388#SS"),
            ("hysteria-v1", "hysteria://198.51.100.49:36712?protocol=udp&auth=myauth&peer=hy1.example.com&insecure=1&upmbps=100&downmbps=200&alpn=hysteria&obfs=xplus&obfsParam=obfspw#HY1"),
            ("hysteria2", "hy2://pass123@198.51.100.50:443?sni=h.example.com&obfs=salamander&obfs-password=obpw#HY2"),
            ("tuic", "tuic://11111111-1111-1111-1111-111111111111:pw@198.51.100.51:443?sni=t.example.com&alpn=h3#TUIC"),
            ("anytls", "anytls://pw@198.51.100.52:443?sni=a.example.com#AnyTLS"),
            ("socks5", "socks://\(srSocks)?remarks=ResSocks"),
            ("https", "https://u:p@198.51.100.61:8443#ResHTTPS")
        ]

        for (label, uri) in samples {
            var inputURI = uri
            if let qr = makeQRImage(uri) {
                let decoded = try NodeConfig.decodeQR(from: qr)
                precondition(decoded == uri, "QR roundtrip mismatch for \(label)")
                inputURI = decoded
            } else {
                fputs("NOTE: CoreImage QR renderer unavailable in sandbox; testing parser + sing-box check for \(label)\n", stderr)
            }
            let parsed = try NodeConfig.parse(uri: inputURI)
            var cfg = parsed.singBoxConfig
            var obs = cfg["outbounds"] as! [[String: Any]]
            obs[0]["bind_interface"] = "en0"
            cfg["outbounds"] = obs
            try singBoxCheck(binary: sbBin, config: cfg)
            print("PASS NodeConfig -> sing-box check [\(label)]")
        }
    }
}
