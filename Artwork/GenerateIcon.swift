import AppKit
import CoreGraphics
import Foundation

/// Procedurally renders EgressLock's dark obsidian hardware-glass app icon at exact 1:1 pixel dimensions.
@main
struct GenerateIcon {
    static func renderPNGData(size: Int, scale: Int) throws -> Data {
        let cs = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
        guard let ctx = CGContext(data: nil, width: size, height: size,
                                  bitsPerComponent: 8, bytesPerRow: 0,
                                  space: cs, bitmapInfo: bitmapInfo) else {
            throw NSError(domain: "GenerateIcon", code: 1)
        }
        ctx.setAllowsAntialiasing(true)
        ctx.setShouldAntialias(true)
        let s = CGFloat(size)

        // macOS squircle inset (~8.5% outer breathing margin)
        let inset = s * 0.085
        let rect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
        let radius = rect.width * 0.225
        let clip = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

        ctx.saveGState()
        ctx.addPath(clip)
        ctx.clip()

        // 1. Deep obsidian carbon background gradient
        let bgColors = [
            CGColor(colorSpace: cs, components: [0.10, 0.125, 0.17, 1.0])!,
            CGColor(colorSpace: cs, components: [0.045, 0.055, 0.08, 1.0])!
        ] as CFArray
        if let grad = CGGradient(colorsSpace: cs, colors: bgColors, locations: [0.0, 1.0]) {
            ctx.drawLinearGradient(grad, start: CGPoint(x: s * 0.5, y: rect.maxY),
                                   end: CGPoint(x: s * 0.5, y: rect.minY), options: [])
        }

        // 2. Ambient top-center teal hardware aura
        let auraColors = [
            CGColor(colorSpace: cs, components: [0.17, 0.86, 0.77, 0.42])!,
            CGColor(colorSpace: cs, components: [0.07, 0.48, 0.52, 0.10])!,
            CGColor(colorSpace: cs, components: [0.0, 0.0, 0.0, 0.0])!
        ] as CFArray
        if let radial = CGGradient(colorsSpace: cs, colors: auraColors, locations: [0.0, 0.52, 1.0]) {
            let center = CGPoint(x: s * 0.5, y: rect.maxY - rect.height * 0.16)
            ctx.drawRadialGradient(radial, startCenter: center, startRadius: 0,
                                   endCenter: center, endRadius: rect.width * 0.80, options: [])
        }

        // 3. Precision concentric orbital hairlines
        let c = CGPoint(x: s * 0.5, y: s * 0.5)
        ctx.setStrokeColor(CGColor(colorSpace: cs, components: [0.32, 0.90, 0.83, 0.16])!)
        ctx.setLineWidth(max(1.0, s * 0.0045))
        ctx.addArc(center: c, radius: rect.width * 0.375, startAngle: 0, endAngle: .pi * 2, clockwise: false)
        ctx.strokePath()

        ctx.setStrokeColor(CGColor(colorSpace: cs, components: [0.32, 0.92, 0.84, 0.48])!)
        ctx.setLineWidth(max(1.2, s * 0.0075))
        ctx.setLineCap(.round)
        ctx.addArc(center: c, radius: rect.width * 0.315, startAngle: .pi * 0.16, endAngle: .pi * 0.84, clockwise: false)
        ctx.strokePath()
        ctx.addArc(center: c, radius: rect.width * 0.315, startAngle: .pi * 1.16, endAngle: .pi * 1.84, clockwise: false)
        ctx.strokePath()

        // 4. Center minimal geometric lock emblem
        let bodyW = rect.width * 0.30
        let bodyH = rect.width * 0.225
        let bodyRect = CGRect(x: c.x - bodyW / 2, y: c.y - bodyH * 0.80, width: bodyW, height: bodyH)
        let shackleR = rect.width * 0.098
        let shackleArcY = bodyRect.maxY + bodyH * 0.34

        // Shackle U-path (connected cleanly into lock body)
        let shackle = CGMutablePath()
        shackle.move(to: CGPoint(x: c.x - shackleR, y: bodyRect.maxY - bodyH * 0.05))
        shackle.addLine(to: CGPoint(x: c.x - shackleR, y: shackleArcY))
        shackle.addArc(center: CGPoint(x: c.x, y: shackleArcY), radius: shackleR,
                       startAngle: .pi, endAngle: 0, clockwise: true)
        shackle.addLine(to: CGPoint(x: c.x + shackleR, y: bodyRect.maxY - bodyH * 0.05))

        ctx.setStrokeColor(CGColor(colorSpace: cs, components: [0.90, 0.98, 0.97, 0.96])!)
        ctx.setLineWidth(max(2.0, s * 0.036))
        ctx.setLineCap(.round)
        ctx.addPath(shackle)
        ctx.strokePath()

        // Luminous teal glass lock body
        let lockPath = CGPath(roundedRect: bodyRect, cornerWidth: bodyH * 0.26, cornerHeight: bodyH * 0.26, transform: nil)
        ctx.saveGState()
        ctx.addPath(lockPath)
        ctx.clip()
        let lockGradColors = [
            CGColor(colorSpace: cs, components: [0.24, 0.89, 0.80, 1.0])!,
            CGColor(colorSpace: cs, components: [0.06, 0.56, 0.56, 1.0])!
        ] as CFArray
        if let lg = CGGradient(colorsSpace: cs, colors: lockGradColors, locations: [0.0, 1.0]) {
            ctx.drawLinearGradient(lg, start: CGPoint(x: c.x, y: bodyRect.maxY),
                                   end: CGPoint(x: c.x, y: bodyRect.minY), options: [])
        }
        // Smooth specular glass highlight gradient across top third of lock body
        let sheenColors = [
            CGColor(colorSpace: cs, components: [1.0, 1.0, 1.0, 0.30])!,
            CGColor(colorSpace: cs, components: [1.0, 1.0, 1.0, 0.0])!
        ] as CFArray
        if let sg = CGGradient(colorsSpace: cs, colors: sheenColors, locations: [0.0, 1.0]) {
            ctx.drawLinearGradient(sg, start: CGPoint(x: c.x, y: bodyRect.maxY),
                                   end: CGPoint(x: c.x, y: bodyRect.maxY - bodyH * 0.45), options: [])
        }
        ctx.restoreGState()

        // Crisp keyhole dot + stem
        ctx.setFillColor(CGColor(colorSpace: cs, components: [0.04, 0.06, 0.09, 0.94])!)
        let dotR = bodyH * 0.145
        let dotCenter = CGPoint(x: c.x, y: bodyRect.midY + bodyH * 0.07)
        ctx.fillEllipse(in: CGRect(x: dotCenter.x - dotR, y: dotCenter.y - dotR, width: dotR * 2, height: dotR * 2))
        let stemW = dotR * 0.82
        let stemH = bodyH * 0.29
        let stemRect = CGRect(x: c.x - stemW / 2, y: dotCenter.y - stemH, width: stemW, height: stemH)
        ctx.addPath(CGPath(roundedRect: stemRect, cornerWidth: stemW * 0.4, cornerHeight: stemW * 0.4, transform: nil))
        ctx.fillPath()

        // 5. Crisp inner glass rim highlight
        ctx.addPath(clip)
        ctx.setStrokeColor(CGColor(colorSpace: cs, components: [1.0, 1.0, 1.0, 0.18])!)
        ctx.setLineWidth(max(1.2, s * 0.008))
        ctx.strokePath()

        ctx.restoreGState()

        guard let cgImage = ctx.makeImage() else {
            throw NSError(domain: "GenerateIcon", code: 2)
        }
        let rep = NSBitmapImageRep(cgImage: cgImage)
        rep.size = NSSize(width: size / scale, height: size / scale)
        guard let png = rep.representation(using: .png, properties: [:]) else {
            throw NSError(domain: "GenerateIcon", code: 3)
        }
        return png
    }

    static func buildICNS() throws -> Data {
        // Standard modern macOS PNG-backed .icns OSType table (16px..1024px)
        let entries: [(String, Int, Int)] = [
            ("icp4", 16, 1),
            ("ic11", 32, 2),
            ("icp5", 32, 1),
            ("ic12", 64, 2),
            ("ic07", 128, 1),
            ("ic13", 256, 2),
            ("ic08", 256, 1),
            ("ic14", 512, 2),
            ("ic09", 512, 1),
            ("ic10", 1024, 2),
        ]
        var body = Data()
        for (tag, px, scale) in entries {
            let png = try renderPNGData(size: px, scale: scale)
            body.append(contentsOf: tag.utf8)
            var chunkLen = UInt32(8 + png.count).bigEndian
            withUnsafeBytes(of: &chunkLen) { body.append(contentsOf: $0) }
            body.append(png)
        }
        var file = Data("icns".utf8)
        var totalLen = UInt32(8 + body.count).bigEndian
        withUnsafeBytes(of: &totalLen) { file.append(contentsOf: $0) }
        file.append(body)
        return file
    }

    static func main() throws {
        guard CommandLine.arguments.count == 2 else {
            fputs("usage: GenerateIcon <out.icns | out.png>\n", stderr)
            exit(2)
        }
        let outURL = URL(fileURLWithPath: CommandLine.arguments[1])
        if outURL.pathExtension.lowercased() == "png" {
            let png = try renderPNGData(size: 512, scale: 1)
            try png.write(to: outURL)
        } else {
            let icns = try buildICNS()
            try icns.write(to: outURL)
        }
    }
}
