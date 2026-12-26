#!/bin/sh
# Clean, idempotent uninstaller for EgressLock N1-v2 LaunchDaemon.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

if [ "$(id -u)" != 0 ]; then
    echo "错误：卸载内核防护服务需要管理员权限（sudo）。" >&2
    exit 1
fi

APP_SUPPORT="/Library/Application Support/EgressLock"
MANIFEST="$APP_SUPPORT/install-manifest.json"
PLIST="/Library/LaunchDaemons/io.egresslock.daemon.plist"
RUN_DIR="/private/var/run/egresslock"
LOG_DIR="/private/var/log/egresslock"
ANCHOR="com.apple/000.egresslock"

if [ -f "$PLIST" ]; then
    /bin/launchctl bootout system "$PLIST" 2>/dev/null || true
    /bin/sleep 0.6
    /bin/rm -f "$PLIST"
fi

RULES="$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)"
if [ -n "$RULES" ]; then
    FOREIGN="$(printf '%s\n' "$RULES" | /usr/bin/grep -v 'el-' || true)"
    if [ -z "$FOREIGN" ]; then
        /sbin/pfctl -a "$ANCHOR" -F rules 2>/dev/null || true
    fi
fi

if [ -f "$RUN_DIR/pf.token" ]; then
    TOK="$(/bin/cat "$RUN_DIR/pf.token" 2>/dev/null || true)"
    case "$TOK" in
        ''|*[!0-9]*) ;;
        *) /sbin/pfctl -X "$TOK" 2>/dev/null || true ;;
    esac
fi

if [ -f "$MANIFEST" ]; then
    /usr/bin/python3 -IBS - "$MANIFEST" <<'PY'
import json, re, subprocess as sp, sys
from pathlib import Path

m = json.loads(Path(sys.argv[1]).read_text())
for name in ("_egressproxy", "_egressnet"):
    rec = m.get("groups", {}).get(name)
    if not rec:
        continue
    r = sp.run(["/usr/bin/dscl", ".", "-read", "/Groups/" + name, "GeneratedUID"],
               capture_output=True, text=True)
    if r.returncode != 0:
        continue
    match = re.search(r"GeneratedUID:\s*([\da-fA-F-]+)", r.stdout)
    if match and match.group(1).upper() == str(rec.get("uuid", "")).upper():
        sp.run(["/usr/sbin/dseditgroup", "-o", "delete", "-n", ".", name], check=False)
PY
fi

/bin/rm -rf "$RUN_DIR" "$APP_SUPPORT" "$LOG_DIR"
echo "OK: EgressLock 内核防护服务、PF 锚点与专用系统组已全部干净卸载。"
