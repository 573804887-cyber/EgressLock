# Security Policy

## Threat Model & Design Principles

EgressLock is designed to enforce strict **kernel-level single-IP egress isolation** for selected macOS desktop applications without running a virtual machine or modifying target application binaries.

Key security invariants enforced by code:

1. **Zero Credentials on Disk**: Single-node share URIs are stored exclusively in the user's macOS Keychain (`io.egresslock.node`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). Runtime `sing-box` JSON configurations are piped in memory via `/dev/stdin` and never written to disk.
2. **Root-Verified Allowlist Only**: The privileged helper (`egress-launch`, installed `root:wheel 0700`) never accepts arbitrary executable paths from arguments. It resolves targets strictly from root-owned `/Library/Application Support/EgressLock/allowed-apps.tsv`, populated only after offline `codesign --verify --strict` + Apple Developer `TeamIdentifier` checks.
3. **Pre-Elevation Integrity Manifest**: Before requesting administrator privileges for daemon installation, the GUI verifies SHA-256 digests of all bundled daemon resources against compile-time `embeddedDaemonFiles`.
4. **Pinned Proxy Binary**: Both `build.sh` and `egresslockd.py` verify the exact SHA-256 digest of the official `sing-box` binary before executing it.
5. **Local Socket Peer Authentication**: `/private/var/run/egresslock/control.sock` authenticates every client via XNU `LOCAL_PEERCRED` (`SOL_LOCAL`), accepting requests only from `root` or the active console user.
6. **Zero MITM / Zero Anti-Tamper Modification**: EgressLock never decrypts TLS traffic, never resigns target apps, and never disables Chromium internal sandboxes.

## Out of Scope (Honest Boundaries)

- Applications launched externally (e.g., from Dock, Finder, Spotlight, or external auto-updaters) rather than via EgressLock — EgressLock monitors and raises a live red alert, but macOS PF cannot retroactively move an already-running process into `_egressnet`.
- Independent browser bridge processes spawned outside the confined tree (e.g., Chrome's `chrome-native-host`).
- System-level DNS lookups made by `mDNSResponder` on behalf of OS APIs or external links opened in your default browser.
- Local root compromises (if an attacker already holds `root` on macOS, they control PF and LaunchDaemons directly).

## Reporting a Vulnerability

If you discover a PF bypass, privilege escalation, or credential-handling issue:
- Please open a **GitHub Security Advisory** (private vulnerability report) on this repository rather than a public issue containing exploit details.
- Include your macOS version, exact reproduction steps, and `pfctl -a com.apple/000.egresslock -sr` output (with any personal node IP redacted).
