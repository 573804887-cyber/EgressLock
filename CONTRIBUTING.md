# Contributing to EgressLock

Thank you for your interest in improving **EgressLock**!

## Local Development & Verification

1. Ensure macOS 14+ (Apple Silicon) and Xcode Command Line Tools are installed.
2. Build and run embedded unit tests:
   ```bash
   ./build.sh
   ```
3. Run standalone test suites:
   ```bash
   # Multi-app coverage, _egressnet GID confinement, and :1989 socket tests
   swiftc -swift-version 5 -target arm64-apple-macosx14.0 \
     Sources/DaemonClient.swift Sources/NodeConfig.swift Sources/Coverage.swift \
     Tests/coverage-unit.swift -o /tmp/egress-cov-unit && /tmp/egress-cov-unit

   # All 10 single-node protocol parsers + sing-box schema validation
   swiftc -swift-version 5 -target arm64-apple-macosx14.0 \
     Sources/NodeConfig.swift Tests/node-qr-test.swift \
     -o /tmp/egress-qr-test && /tmp/egress-qr-test Vendor/sing-box/sing-box
   ```
4. Render headless SwiftUI preview screenshots for visual checks:
   ```bash
   ./Release/EgressLock.app/Contents/MacOS/EgressLock --preview ok > /tmp/preview-ok.png
   ```

## Guidelines

- **Keep Fail-Closed Strict**: Never introduce a `DIRECT` or `freedom` outbound fallback in `NodeConfig.swift` or `egresslockd.py`.
- **Keep C Helpers Warning-Free**: `egress_launch.c` and `egress_probe.c` must compile cleanly under `-std=c17 -Wall -Wextra -Werror`.
- **Zero Personal Data**: Never commit real IPs, proxy URIs, local paths, or `Vendor/` / `Release/` artifacts. Use RFC 5737 documentation IPs (`198.51.100.x`, `203.0.113.x`) in tests and fixtures.
- **No Anti-Tamper Hacks**: Do not patch, re-sign, or inject dylibs into target third-party macOS apps.
