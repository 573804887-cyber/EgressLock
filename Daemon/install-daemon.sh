#!/bin/sh
# Install EgressLock N1-v2 LaunchDaemon, dedicated groups (_egressnet, _egressproxy),
# and verified helper binaries under /Library/Application Support/EgressLock/.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022

if [ "$(id -u)" != 0 ]; then
    echo "错误：安装内核防护服务需要管理员权限（sudo）。" >&2
    exit 1
fi

SRC_DIR="$(cd -P "$(dirname "$0")" && pwd)"
APP_SUPPORT="/Library/Application Support/EgressLock"
BIN_DIR="$APP_SUPPORT/bin"
MANIFEST="$APP_SUPPORT/install-manifest.json"
PLIST="/Library/LaunchDaemons/io.egresslock.daemon.plist"
LOG_DIR="/private/var/log/egresslock"

CONSOLE_UID="$(stat -f %u /dev/console)"
if [ "$CONSOLE_UID" -lt 501 ]; then
    CONSOLE_UID="${SUDO_UID:-501}"
fi

for f in sing-box egress-launch egress-probe egresslockd.py uninstall-daemon.sh; do
    if [ ! -f "$SRC_DIR/$f" ] || [ -L "$SRC_DIR/$f" ]; then
        echo "错误：缺少必需组件 $SRC_DIR/$f" >&2
        exit 2
    fi
done

PINNED_SB="80e165694161a24acdd538dfe456a8036f19fbb4f19d3e62dbc6860a9dd05e6d"
ACTUAL_SB="$(/usr/bin/shasum -a 256 "$SRC_DIR/sing-box" | /usr/bin/cut -d ' ' -f 1)"
if [ "$ACTUAL_SB" != "$PINNED_SB" ]; then
    echo "错误：sing-box SHA-256 校验失败 ($ACTUAL_SB)" >&2
    exit 3
fi

# Cleanly retire legacy ClaudeGuard daemon if present so port 1989 and PF anchors never overlap
LEGACY_UNINSTALL="/Library/Application Support/ClaudeGuard/bin/uninstall-daemon.sh"
if [ -x "$LEGACY_UNINSTALL" ]; then
    /bin/sh "$LEGACY_UNINSTALL" >/dev/null 2>&1 || true
fi

if /bin/launchctl print system/io.egresslock.daemon >/dev/null 2>&1; then
    /bin/launchctl bootout system "$PLIST" 2>/dev/null || true
    /bin/sleep 0.5
fi

/bin/mkdir -p "$BIN_DIR" "$LOG_DIR"
/usr/sbin/chown -R root:wheel "$APP_SUPPORT" "$LOG_DIR"
/bin/chmod 0755 "$APP_SUPPORT" "$BIN_DIR" "$LOG_DIR"

/usr/bin/python3 -IBS - "$MANIFEST" "$CONSOLE_UID" <<'PY'
import json, os, re, subprocess as sp, sys, uuid
from pathlib import Path

manifest_path = Path(sys.argv[1])
console_uid = int(sys.argv[2])
old = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
old_groups = old.get("groups", {})

def read_group(name):
    r = sp.run(["/usr/bin/dscl", ".", "-read", "/Groups/" + name, "GeneratedUID", "PrimaryGroupID"],
               capture_output=True, text=True)
    if r.returncode != 0 and "eDSRecordNotFound" in (r.stdout + r.stderr):
        return None
    if r.returncode != 0:
        raise RuntimeError(f"dscl failed for {name}: {r.stderr}")
    g = re.search(r"GeneratedUID:\s*([\da-fA-F-]+)", r.stdout)
    i = re.search(r"PrimaryGroupID:\s*(\d+)", r.stdout)
    if not (g and i):
        raise RuntimeError(f"invalid dscl output for {name}")
    return g.group(1).upper(), int(i.group(1))

groups_out = {}
for name in ("_egressnet", "_egressproxy"):
    cur = read_group(name)
    if cur is not None:
        if old_groups.get(name, {}).get("uuid") == cur[0]:
            groups_out[name] = {"uuid": cur[0], "gid": cur[1]}
            continue
        raise RuntimeError(f"检测到外部已存在组 {name}（UUID 不匹配），已停止安装以防误删")
    new_uuid = str(uuid.uuid4()).upper()
    r = sp.run(["/usr/sbin/dseditgroup", "-o", "create", "-n", ".", "-g", new_uuid, name],
               capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"创建组 {name} 失败: {r.stderr}")
    created = read_group(name)
    if not created or created[0] != new_uuid or created[1] <= 500:
        raise RuntimeError(f"核验新建组 {name} 失败")
    groups_out[name] = {"uuid": created[0], "gid": created[1]}

data = {"version": "1.0.0", "console_uid": console_uid, "groups": groups_out}
manifest_path.write_text(json.dumps(data, indent=2) + "\n")
os.chmod(manifest_path, 0o644)
PY

/bin/cp -f "$SRC_DIR/sing-box" "$BIN_DIR/sing-box"
/bin/cp -f "$SRC_DIR/egress-launch" "$BIN_DIR/egress-launch"
/bin/cp -f "$SRC_DIR/egress-probe" "$BIN_DIR/egress-probe"
/bin/cp -f "$SRC_DIR/egresslockd.py" "$BIN_DIR/egresslockd.py"
/bin/cp -f "$SRC_DIR/uninstall-daemon.sh" "$BIN_DIR/uninstall-daemon.sh"

if [ -f "$SRC_DIR/../../MacOS/EgressLock" ] && [ ! -L "$SRC_DIR/../../MacOS/EgressLock" ]; then
    /bin/cp -f "$SRC_DIR/../../MacOS/EgressLock" "$BIN_DIR/egress-check-update"
    /usr/sbin/chown root:wheel "$BIN_DIR/egress-check-update"
    /bin/chmod 0755 "$BIN_DIR/egress-check-update"
fi

/usr/sbin/chown root:wheel "$BIN_DIR/sing-box" "$BIN_DIR/egress-launch" "$BIN_DIR/egress-probe" "$BIN_DIR/egresslockd.py" "$BIN_DIR/uninstall-daemon.sh"
/bin/chmod 0755 "$BIN_DIR/sing-box" "$BIN_DIR/egress-probe" "$BIN_DIR/uninstall-daemon.sh"
/bin/chmod 0700 "$BIN_DIR/egress-launch" "$BIN_DIR/egresslockd.py"

/bin/cat > "$PLIST" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.egresslock.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>-IBS</string>
        <string>/Library/Application Support/EgressLock/bin/egresslockd.py</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/private/var/log/egresslock/daemon.log</string>
    <key>StandardErrorPath</key>
    <string>/private/var/log/egresslock/daemon.log</string>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
EOF
/usr/sbin/chown root:wheel "$PLIST"
/bin/chmod 0644 "$PLIST"

/bin/launchctl bootstrap system "$PLIST"
/bin/launchctl kickstart -k system/io.egresslock.daemon >/dev/null 2>&1 || true

ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if [ -S /private/var/run/egresslock/control.sock ]; then
        ready=1
        break
    fi
    /bin/sleep 0.25
done
if [ "$ready" != 1 ]; then
    echo "错误：守护进程启动超时，请查看 /private/var/log/egresslock/daemon.log" >&2
    exit 4
fi
echo "OK: EgressLock 内核防护服务已激活（PF 锚点 com.apple/000.egresslock）。"
