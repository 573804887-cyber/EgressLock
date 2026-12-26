import Darwin
import Foundation

/// Verifies UpdateCompatibility against a disposable copy of /Applications/Claude.app
/// without touching the original app bundle.
@main
struct CheckUpdates {
    typealias Check = UpdateCompatibility
    static var passed = 0

    static func expect(_ label: String, _ value: Bool) {
        if !value { print("FAIL \(label)"); exit(1) }
        passed += 1
        print("PASS \(label)")
    }

    static func main() {
        guard CommandLine.arguments.count == 2 else { print("fixture argument missing"); exit(2) }
        let copy = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        guard copy.path.range(of: #"^/private/tmp/egress-update-[a-z0-9_]{8}/Claude\.app$"#,
                              options: .regularExpression) != nil,
              let resolved = realpath(copy.path, nil) else { print("invalid fixture path"); exit(2) }
        defer { free(resolved) }
        guard String(cString: resolved) == copy.path else { print("fixture is an alias"); exit(2) }

        do {
            let sample = try Check.inspect(copy)
            print("fixture", sample.version, sample.engine, sample.layout, sample.permissions)
            expect("installed Claude.app passes reviewed baseline", sample.verdict == .candidate)
            let report = Check.report(copy)
            expect("report includes verified version", report.label.contains(sample.version))

            var changed = sample
            changed.version = "20.3199.9"
            changed.build = changed.version
            changed.codeHash = Data(repeating: 0x42, count: 20)
            changed.engine = "45.9.0"
            expect("simulated minor patch with identical layout/permissions auto-passes", changed.verdict == .candidate)
            expect("do not reuse previous build for staging", !sample.sameBuild(as: changed))

            changed = sample
            changed.build = "20.0.0"
            expect("partial update (version != build) rejected", changed.verdict == .version)

            for v in ["19.39161.3", "20.0.0", "21.0.0", "20.3155.1b", "20..1", "20.1.2.3", "20.03155.1", ""] {
                changed.version = v
                changed.build = v
                expect("reject unsupported/malformed version \(v)", changed.verdict == .version)
            }

            changed = sample
            changed.engine = "46.0.0"
            expect("Electron major change pauses launch", changed.verdict == .engine)

            changed = sample
            changed.layout = "unexpected"
            expect("layout change pauses launch", changed.verdict == .layout)

            changed = sample
            changed.permissions = "unexpected"
            expect("permission or identity change pauses launch", changed.verdict == .permissions)

            let fm = FileManager.default
            let link = copy.appendingPathComponent("Contents/bad-link")
            try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "../..")
            expect("escaping symlink rejected", Check.review(copy) == .unavailable)
            try fm.removeItem(at: link)

            let extra = copy.appendingPathComponent("Contents/Helpers/new-process")
            try Data("#!/bin/sh\n".utf8).write(to: extra)
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: extra.path)
            expect("unexpected executable pauses launch", Check.review(copy) != .candidate)
            try fm.removeItem(at: extra)

            print("PASS \(passed) checks")
        } catch {
            print("FAIL fixture", error)
            exit(1)
        }
    }
}
