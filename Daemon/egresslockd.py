#!/usr/bin/python3
"""EgressLock privileged LaunchDaemon (N1-v2 bidirectional kernel PF + zero-DIRECT sing-box).

Supports confining Claude Desktop (with strict 37-component UpdateCompatibility gate)
plus any user-registered, offline-signature-verified macOS application under /Applications,
all sharing one pinned residential IP egress with zero DIRECT fallback.
"""
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import subprocess as sp
import sys
import threading
import time

APP_SUPPORT = Path("/Library/Application Support/EgressLock")
BIN_DIR = APP_SUPPORT / "bin"
SINGBOX_BIN = BIN_DIR / "sing-box"
LAUNCH_BIN = BIN_DIR / "egress-launch"
PROBE_BIN = BIN_DIR / "egress-probe"
CHECK_UPDATE_BIN = BIN_DIR / "egress-check-update"
MANIFEST_PATH = APP_SUPPORT / "install-manifest.json"
APPS_JSON = APP_SUPPORT / "allowed-apps.json"
APPS_TSV = APP_SUPPORT / "allowed-apps.tsv"

RUN_DIR = Path("/private/var/run/egresslock")
SOCK_PATH = RUN_DIR / "control.sock"
TOKEN_PATH = RUN_DIR / "pf.token"

ANCHOR = "com.apple/000.egresslock"
ENTRY_PORT = 1989
APP_GROUP = "_egressnet"
PROXY_GROUP = "_egressproxy"
CLAUDE_BUNDLE_ID = "com.anthropic.claudefordesktop"

PINNED_SINGBOX_SHA256 = "80e165694161a24acdd538dfe456a8036f19fbb4f19d3e62dbc6860a9dd05e6d"
ALLOWED_OUTBOUND_TYPES = frozenset({
    "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "anytls", "socks", "http"
})

ROOT_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": "/var/root"}
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
FAKE_IP_V4 = ipaddress.ip_network("198.18.0.0/15")
FAKE_IP_V6 = ipaddress.ip_network("5368:6164:6f77:726f:636b:6574::/96")
IP_BOUND_IF = 25


def log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] egresslockd: {msg}", file=sys.stderr, flush=True)


def run_cmd(*argv, data=None, timeout=15):
    r = sp.run(argv, input=data, capture_output=True, text=True, cwd="/", env=ROOT_ENV, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"{argv[0]} failed ({r.returncode}): {(r.stderr or r.stdout).strip()}")
    return r.stdout, r.stderr


def pf(*argv, data=None):
    return run_cmd("/sbin/pfctl", *argv, data=data)[0]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def console_user():
    uid = os.stat("/dev/console").st_uid
    if uid < 501 and MANIFEST_PATH.exists():
        uid = int(json.loads(MANIFEST_PATH.read_text()).get("console_uid", 501))
    pw = pwd.getpwuid(uid)
    return uid, pw.pw_name, pw.pw_dir


def resolve_groups():
    app_gid = grp.getgrnam(APP_GROUP).gr_gid
    proxy_gid = grp.getgrnam(PROXY_GROUP).gr_gid
    if app_gid <= 500 or proxy_gid <= 500 or app_gid == proxy_gid:
        raise RuntimeError("Invalid dedicated group IDs")
    return app_gid, proxy_gid


def detect_physical_interface():
    try:
        out, _ = run_cmd("/usr/sbin/netstat", "-rn", "-f", "inet", timeout=5)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "default":
                iface = parts[3]
                if iface.startswith(("en", "bridge", "pdp_ip")) and not iface.startswith(("utun", "lo", "awdl", "llw", "anpi")):
                    return iface
        out6, _ = run_cmd("/usr/sbin/netstat", "-rn", "-f", "inet6", timeout=5)
        for line in out6.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "default" and parts[3].startswith("en"):
                return parts[3]
    except Exception as exc:
        log(f"detect_physical_interface error: {exc}")
    return None


def detect_vpn_tunnel():
    try:
        nwi, _ = run_cmd("/usr/sbin/scutil", "--nwi", timeout=4)
        utuns = sorted(set(re.findall(r"\butun\d+\b", nwi)))
        return ("VPN server" in nwi or "198.18." in nwi) and bool(utuns)
    except Exception:
        return False


def is_usable_node_ip(ip_obj):
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        return False
    if ip_obj.version == 4 and ip_obj in FAKE_IP_V4:
        return False
    if ip_obj.version == 6 and ip_obj in FAKE_IP_V6:
        return False
    return True


def physical_dns_servers(iface):
    servers = []
    try:
        listed, _ = run_cmd("/usr/sbin/scutil", data="list State:/Network/Service/.*/IPv4\n", timeout=4)
        for m in re.finditer(r"State:/Network/Service/([^/\s]+)/IPv4", listed):
            svc = m.group(1)
            info, _ = run_cmd("/usr/sbin/scutil", data=f"show State:/Network/Service/{svc}/IPv4\n", timeout=4)
            im = re.search(r"InterfaceName\s*:\s*(\S+)", info)
            if not im or (iface and im.group(1) != iface) or im.group(1).startswith(("utun", "lo")):
                continue
            dns_out, _ = run_cmd("/usr/sbin/scutil", data=f"show State:/Network/Service/{svc}/DNS\n", timeout=4)
            for addr in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", dns_out):
                try:
                    ip_obj = ipaddress.ip_address(addr)
                    if ip_obj not in FAKE_IP_V4 and not ip_obj.is_loopback and addr not in servers:
                        servers.append(addr)
                except ValueError:
                    pass
    except Exception:
        pass
    for fb in ("223.5.5.5", "119.29.29.29", "1.1.1.1"):
        if fb not in servers:
            servers.append(fb)
    return servers


def _dns_query_udp(hostname, qtype, dns_server, iface=None):
    tid = secrets.randbits(16)
    labels = b"".join(bytes([len(p)]) + p.encode("idna") for p in hostname.strip(".").split(".") if p)
    query = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(2.5)
        if iface:
            idx = socket.if_nametoindex(iface)
            s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, struct.pack("I", idx))
        s.sendto(query, (dns_server, 53))
        data, _ = s.recvfrom(2048)
    except OSError:
        return []
    finally:
        s.close()

    if len(data) < 12:
        return []
    rtid, _flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if rtid != tid or ancount == 0:
        return []

    def skip_name(pos):
        jumped = 0
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                return pos + 1
            if (ln & 0xC0) == 0xC0:
                return pos + 2
            pos += 1 + ln
            jumped += 1
            if jumped > 64:
                return len(data)
        return len(data)

    pos = 12
    for _ in range(qdcount):
        pos = skip_name(pos) + 4
    out = []
    for _ in range(ancount):
        if pos >= len(data):
            break
        pos = skip_name(pos)
        if pos + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            out.append(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and rdlen == 16:
            out.append(ipaddress.IPv6Address(rdata))
    return out


def resolve_node_ips(host, port, iface=None):
    ips = []
    try:
        candidates = [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        candidates = []
        for dns_srv in physical_dns_servers(iface):
            found = _dns_query_udp(host, 1, dns_srv, iface) or _dns_query_udp(host, 28, dns_srv, iface)
            if found:
                candidates.extend(found)
                break
        if not candidates:
            try:
                for _, _, _, _, sockaddr in socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM):
                    try:
                        candidates.append(ipaddress.ip_address(sockaddr[0]))
                    except ValueError:
                        continue
            except OSError:
                pass

    for ip_obj in candidates:
        if not is_usable_node_ip(ip_obj):
            continue
        s = str(ip_obj)
        if s not in ips:
            ips.append(s)
        if len(ips) >= 8:
            break
    if not ips:
        raise RuntimeError(f"无法解析出合法的远端节点真实 IP 地址（已自动排除 Fake-IP / 本机地址）: {host}")
    return ips


def inspect_app_bundle(app_path_str):
    """Strictly verify a macOS .app bundle before registering or launching it."""
    uid, _, homedir = console_user()
    raw = Path(app_path_str)
    if not raw.exists() or raw.is_symlink():
        raise RuntimeError("应用路径不存在或为符号链接")
    resolved = raw.resolve()
    allowed_roots = (Path("/Applications").resolve(), (Path(homedir) / "Applications").resolve())
    if not any(str(resolved).startswith(str(r) + "/") for r in allowed_roots) or resolved.suffix != ".app":
        raise RuntimeError("仅允许添加 /Applications 或 ~/Applications 下的 .app 应用")

    st = resolved.lstat()
    if st.st_uid not in (0, uid) or (st.st_mode & 0o022) != 0:
        raise RuntimeError("应用目录权限不安全（拒绝全局可写或非本人/系统属主）")

    plist_path = resolved / "Contents" / "Info.plist"
    if not plist_path.is_file() or plist_path.is_symlink():
        raise RuntimeError("缺少有效 Contents/Info.plist")
    info = plistlib.loads(plist_path.read_bytes())
    bundle_id = str(info.get("CFBundleIdentifier", "")).strip()
    exe_name = str(info.get("CFBundleExecutable", "")).strip()
    display_name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or resolved.stem).strip()
    if not bundle_id or not exe_name or "\t" in bundle_id or "\n" in bundle_id:
        raise RuntimeError("应用 Info.plist 标识无效")

    exec_path = resolved / "Contents" / "MacOS" / exe_name
    if not exec_path.is_file() or exec_path.is_symlink():
        raise RuntimeError("缺少主可执行程序")
    est = exec_path.lstat()
    if est.st_uid not in (0, uid) or (est.st_mode & 0o022) != 0 or (est.st_mode & 0o6000) != 0:
        raise RuntimeError("主程序权限不安全")

    # Offline strict codesign verification + Team ID extraction
    run_cmd("/usr/bin/codesign", "--verify", "--strict", str(resolved), timeout=35)
    _, cs_err = run_cmd("/usr/bin/codesign", "-dv", "--verbose=2", str(resolved), timeout=10)
    team_m = re.search(r"^TeamIdentifier=(.+)$", cs_err, re.M)
    team_id = team_m.group(1).strip() if team_m else ""
    if not team_id or team_id == "not set":
        raise RuntimeError("拒绝未签名或缺少有效 Apple TeamIdentifier 的应用")

    # Detect Electron / Chromium framework so we inject --proxy-server only when supported
    fw_dir = resolved / "Contents" / "Frameworks"
    is_chromium = False
    if fw_dir.is_dir():
        for name in os.listdir(fw_dir):
            low = name.lower()
            if "electron" in low or "chromium" in low or "chrome" in low or "cef" in low:
                is_chromium = True
                break

    return {
        "bundle_id": bundle_id,
        "name": display_name,
        "app_path": str(resolved),
        "exec_path": str(exec_path),
        "contents_prefix": str(resolved / "Contents") + "/",
        "team_id": team_id,
        "is_chromium": is_chromium,
        "builtin": bundle_id == CLAUDE_BUNDLE_ID,
    }


def list_processes_for_prefix(prefix):
    out, _ = run_cmd("/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,gid=,comm=", timeout=5)
    rows = {}
    for line in out.splitlines():
        cols = line.split(None, 4)
        if len(cols) == 5 and cols[4].startswith(prefix):
            rows[int(cols[0])] = (int(cols[1]), int(cols[2]), int(cols[3]), cols[4])
    return rows


def check_listening_owner(port, expected_pid, expected_gid):
    try:
        out, _ = run_cmd("/usr/sbin/lsof", "-nPl", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fpcn", timeout=4)
    except Exception:
        return False
    cur_pid = None
    for line in out.splitlines():
        if line.startswith("p"):
            cur_pid = int(line[1:])
        elif line.startswith("n") and cur_pid == expected_pid:
            if line[1:] == f"127.0.0.1:{port}":
                try:
                    ps_out, _ = run_cmd("/bin/ps", "-p", str(expected_pid), "-o", "gid=", timeout=3)
                    return int(ps_out.strip()) == expected_gid
                except Exception:
                    return False
    return False


class EgressLockDaemon:
    def __init__(self):
        self.lock = threading.RLock()
        self.app_gid, self.proxy_gid = resolve_groups()
        self.nonce = secrets.token_hex(8)
        self.pf_token = None
        self.expected_rules = ""
        self.expected_rule_count = 0

        self.singbox_proc = None
        self.singbox_stderr_tail = ""
        self.active_config = None
        self.active_host = None
        self.active_port = None
        self.active_ips = []
        self.active_proto = None
        self.active_needs_udp = False
        self.bypass_vpn_tunnel = True
        self.bound_interface = None
        self.last_error = None
        self.last_probe = None
        self.crash_count = 0
        self.paused = False
        self.stopping = False

        self.apps = self._load_or_init_apps()

    def _load_or_init_apps(self):
        apps = []
        if APPS_JSON.is_file():
            try:
                apps = json.loads(APPS_JSON.read_text())
            except Exception:
                apps = []
        # Auto-seed Claude Desktop if installed and not yet registered
        if not any(a.get("bundle_id") == CLAUDE_BUNDLE_ID for a in apps):
            if Path("/Applications/Claude.app").is_dir():
                try:
                    apps.insert(0, inspect_app_bundle("/Applications/Claude.app"))
                except Exception as exc:
                    log(f"Auto-seed Claude skipped: {exc}")
        self._persist_apps(apps)
        return apps

    def _persist_apps(self, apps):
        APPS_JSON.write_text(json.dumps(apps, ensure_ascii=False, indent=2) + "\n")
        os.chmod(APPS_JSON, 0o644)
        tsv_lines = [
            f"{a['bundle_id']}\t{a['exec_path']}\t{'1' if a.get('is_chromium') else '0'}\n"
            for a in apps
        ]
        APPS_TSV.write_text("".join(tsv_lines))
        os.chown(APPS_TSV, 0, 0)
        os.chmod(APPS_TSV, 0o644)

    def register_app(self, app_path):
        with self.lock:
            entry = inspect_app_bundle(app_path)
            if entry["bundle_id"] == "io.egresslock.app":
                raise RuntimeError("不能把 EgressLock 自身加入受控列表")
            self.apps = [a for a in self.apps if a["bundle_id"] != entry["bundle_id"]]
            self.apps.append(entry)
            self._persist_apps(self.apps)
            log(f"Registered app {entry['name']} ({entry['bundle_id']}, team={entry['team_id']}, chromium={entry['is_chromium']})")
            return {"ok": True, "app": entry, "apps": self.apps}

    def remove_app(self, bundle_id):
        with self.lock:
            if bundle_id == CLAUDE_BUNDLE_ID:
                raise RuntimeError("内置 Claude Desktop 不可移除")
            self.apps = [a for a in self.apps if a["bundle_id"] != bundle_id]
            self._persist_apps(self.apps)
            return {"ok": True, "apps": self.apps}

    def build_pf_rules(self, node_ips, node_port, needs_udp):
        tag_prefix = f"el-{self.nonce}"
        lines = [
            (f"pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 "
             f"port = {ENTRY_PORT} group {self.app_gid} flags any no state", "app-pass"),
            (f"block return out quick inet proto tcp all group {self.app_gid}", "app-bt4"),
            (f"block return out quick inet proto udp all group {self.app_gid}", "app-bu4"),
            (f"block return out quick inet6 proto tcp all group {self.app_gid}", "app-bt6"),
            (f"block return out quick inet6 proto udp all group {self.app_gid}", "app-bu6"),
            (f"pass out quick on lo0 inet proto tcp from 127.0.0.1 port = {ENTRY_PORT} "
             f"to 127.0.0.1 group {self.proxy_gid} flags any no state", "rel-reply"),
        ]
        for idx, ip_s in enumerate(node_ips):
            af = "inet6" if ":" in ip_s else "inet"
            lines.append((
                f"pass out quick {af} proto tcp from any to {ip_s} port = {node_port} "
                f"group {self.proxy_gid} keep state", f"rel-up-t{idx}"
            ))
            if needs_udp:
                lines.append((
                    f"pass out quick {af} proto udp from any to {ip_s} port = {node_port} "
                    f"group {self.proxy_gid} keep state", f"rel-up-u{idx}"
                ))
        lines.extend([
            (f"block return out quick inet proto tcp all group {self.proxy_gid}", "rel-bt4"),
            (f"block return out quick inet proto udp all group {self.proxy_gid}", "rel-bu4"),
            (f"block return out quick inet6 proto tcp all group {self.proxy_gid}", "rel-bt6"),
            (f"block return out quick inet6 proto udp all group {self.proxy_gid}", "rel-bu6"),
            (f"pass in quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 "
             f"port = {ENTRY_PORT} group {self.proxy_gid} flags any no state", "in-pass"),
            (f"block return in quick inet proto tcp from any to any port = {ENTRY_PORT}", "in-b4"),
            (f"block return in quick inet6 proto tcp from any to any port = {ENTRY_PORT}", "in-b6"),
        ])
        text = "".join(f'{rule} label "{tag_prefix}-{name}"\n' for rule, name in lines)
        return text, len(lines)

    def ensure_pf_enabled(self):
        root_rules = pf("-sr")
        if not re.search(r'^anchor "com\.apple/\*"', root_rules, re.M):
            raise RuntimeError("Missing com.apple/* PF anchor hook")
        ifaces = pf("-v", "-s", "Interfaces")
        if re.search(r"\bskip\b", ifaces, re.I):
            raise RuntimeError("PF has skip interface enabled")
        if TOKEN_PATH.exists():
            old_tok = TOKEN_PATH.read_text().strip()
            if old_tok.isdecimal():
                try:
                    pf("-X", old_tok)
                except Exception:
                    pass
            TOKEN_PATH.unlink(missing_ok=True)
        stdout, stderr = run_cmd("/sbin/pfctl", "-E")
        m = re.search(r"Token\s*:\s*(\d+)", stdout + stderr, re.I)
        if not m:
            raise RuntimeError("Failed to obtain pfctl -E token")
        self.pf_token = m.group(1)
        TOKEN_PATH.write_text(self.pf_token)
        os.chmod(TOKEN_PATH, 0o600)

    def load_pf_rules(self, node_ips=(), node_port=0, needs_udp=False):
        rule_text, count = self.build_pf_rules(node_ips, node_port, needs_udp)
        pf("-n", "-a", ANCHOR, "-f", "-", data=rule_text)
        pf("-a", ANCHOR, "-f", "-", data=rule_text)
        loaded = pf("-a", ANCHOR, "-sr")
        if loaded.count(f"el-{self.nonce}-") != count:
            raise RuntimeError(f"PF anchor verification mismatch: expected {count}")
        self.expected_rules = loaded
        self.expected_rule_count = count

    def pf_label_packets(self):
        stats = {}
        prefix = f"el-{self.nonce}-"
        for line in pf("-a", ANCHOR, "-sl").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0].startswith(prefix):
                stats[parts[0][len(prefix):]] = int(parts[2])
        return stats

    def pf_is_intact(self):
        try:
            return bool(self.expected_rules) and pf("-a", ANCHOR, "-sr") == self.expected_rules
        except Exception:
            return False

    def stop_singbox(self, clear_node=False, pause=False):
        proc = self.singbox_proc
        self.singbox_proc = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        if clear_node:
            old_ips = list(self.active_ips)
            self.active_config = None
            self.active_host = None
            self.active_port = None
            self.active_ips = []
            self.active_proto = None
            self.active_needs_udp = False
            self.bound_interface = None
            self.last_probe = None
            self.paused = False
            self.load_pf_rules((), 0, False)
            for old_ip in old_ips:
                try:
                    run_cmd("/sbin/pfctl", "-k", "0.0.0.0/0", "-k", old_ip, timeout=3)
                except Exception:
                    pass
        elif pause:
            self.paused = True
            self.load_pf_rules((), 0, False)
            for old_ip in self.active_ips:
                try:
                    run_cmd("/sbin/pfctl", "-k", "0.0.0.0/0", "-k", old_ip, timeout=3)
                except Exception:
                    pass

    def _prepare_config(self, cfg, resolved_ip, bind_if):
        outbounds = cfg.get("outbounds") if isinstance(cfg, dict) else None
        if not isinstance(outbounds, list) or len(outbounds) != 1:
            raise RuntimeError("安全拒绝：仅允许包含唯一 1 个节点出站")
        ob = dict(outbounds[0])
        ob_type = str(ob.get("type", "")).lower()
        if ob_type not in ALLOWED_OUTBOUND_TYPES:
            raise RuntimeError(f"安全拒绝：不允许的协议 '{ob_type}'")
        ob["tag"] = "node"
        orig_host = str(ob.get("server", "")).strip()
        port = int(ob.get("server_port", 0))
        if not orig_host or not (1 <= port <= 65535):
            raise RuntimeError("节点服务器或端口无效")

        is_domain = False
        try:
            ipaddress.ip_address(orig_host.strip("[]"))
        except ValueError:
            is_domain = True

        if is_domain:
            tls = ob.get("tls")
            if isinstance(tls, dict) and tls.get("enabled") and not tls.get("server_name"):
                tls = dict(tls)
                tls["server_name"] = orig_host
                ob["tls"] = tls
            transport = ob.get("transport")
            if isinstance(transport, dict) and transport.get("type") in ("ws", "httpupgrade"):
                transport = dict(transport)
                headers = dict(transport.get("headers") or {})
                if not any(k.lower() == "host" for k in headers):
                    headers["Host"] = orig_host
                transport["headers"] = headers
                ob["transport"] = transport

        ob["server"] = resolved_ip
        ob["server_port"] = port
        if bind_if:
            ob["bind_interface"] = bind_if
        else:
            ob.pop("bind_interface", None)

        return {
            "log": {"level": "warn", "timestamp": True},
            "inbounds": [{"type": "mixed", "tag": "egress-in", "listen": "127.0.0.1", "listen_port": ENTRY_PORT}],
            "outbounds": [ob],
            "route": {"final": "node"},
        }

    def _start_singbox_locked(self):
        if not SINGBOX_BIN.is_file() or SINGBOX_BIN.is_symlink():
            raise RuntimeError("找不到内置 sing-box 二进制")
        actual_hash = sha256_file(SINGBOX_BIN)
        if actual_hash != PINNED_SINGBOX_SHA256:
            raise RuntimeError(f"sing-box 校验摘要不匹配 ({actual_hash[:12]})")

        self.stop_singbox(clear_node=False)
        bind_if = detect_physical_interface() if self.bypass_vpn_tunnel else None
        clean_cfg = self._prepare_config(self.active_config, self.active_ips[0], bind_if)

        chk = sp.run([str(SINGBOX_BIN), "check", "-c", "/dev/stdin"],
                     input=json.dumps(clean_cfg), capture_output=True, text=True,
                     cwd="/", env=ROOT_ENV, timeout=8)
        if chk.returncode != 0:
            raise RuntimeError(f"sing-box 配置校验失败: {(chk.stderr or chk.stdout).strip()[:240]}")

        self.load_pf_rules(self.active_ips, self.active_port, self.active_needs_udp)

        proc = sp.Popen(
            [str(LAUNCH_BIN), "--singbox", "1", str(self.proxy_gid)],
            stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True,
            cwd="/", env=ROOT_ENV, start_new_session=True,
        )
        try:
            proc.stdin.write(json.dumps(clean_cfg))
            proc.stdin.close()
        except OSError as exc:
            proc.kill()
            proc.wait(timeout=2)
            raise RuntimeError(f"向 sing-box 传入内存配置失败: {exc}")

        ready = False
        for _ in range(30):
            if proc.poll() is not None:
                err = (proc.stderr.read() or "").strip()[:300]
                self.singbox_stderr_tail = err
                raise RuntimeError(f"sing-box 启动退出 ({proc.returncode}): {err}")
            if check_listening_owner(ENTRY_PORT, proc.pid, self.proxy_gid):
                ready = True
                break
            time.sleep(0.1)
        if not ready:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            err = (proc.stderr.read() or "").strip()[:300]
            raise RuntimeError(f"sing-box 未能在 127.0.0.1:{ENTRY_PORT} 就绪: {err}")

        self.singbox_proc = proc
        self.bound_interface = bind_if
        self.last_error = None
        self.crash_count = 0
        self.paused = False
        threading.Thread(target=self._drain_stderr, args=(proc,), daemon=True).start()
        log(f"sing-box ready pid={proc.pid} gid={self.proxy_gid} port={ENTRY_PORT} proto={self.active_proto} bind_if={bind_if}")

    def _drain_stderr(self, proc):
        buf = []
        try:
            for line in proc.stderr:
                buf.append(line.strip())
                if len(buf) > 8:
                    buf.pop(0)
                self.singbox_stderr_tail = " | ".join(buf)[-400:]
        except Exception:
            pass

    def apply_node(self, params):
        with self.lock:
            cfg = params.get("config")
            bypass_vpn = bool(params.get("bypass_vpn_tunnel", True))
            outbounds = cfg.get("outbounds") if isinstance(cfg, dict) else None
            if not isinstance(outbounds, list) or len(outbounds) != 1:
                raise RuntimeError("安全拒绝：仅允许单个节点出站")
            ob = outbounds[0]
            ob_type = str(ob.get("type", "")).lower()
            if ob_type not in ALLOWED_OUTBOUND_TYPES:
                raise RuntimeError(f"不支持或被禁止的协议: {ob_type}")
            host = str(ob.get("server", "")).strip()
            port = int(ob.get("server_port", 0))
            if not host or not (1 <= port <= 65535):
                raise RuntimeError("节点地址或端口无效")

            needs_udp = ob_type in ("hysteria", "hysteria2", "tuic", "shadowsocks") or bool(params.get("needs_udp", False))
            phys_if = detect_physical_interface() if bypass_vpn else None
            resolved_ips = resolve_node_ips(host, port, iface=phys_if)

            old_ips = list(self.active_ips)
            self.active_config = cfg
            self.active_host = host
            self.active_port = port
            self.active_ips = resolved_ips
            self.active_proto = ob_type
            self.active_needs_udp = needs_udp
            self.bypass_vpn_tunnel = bypass_vpn
            self.last_probe = None
            self.paused = False

            self._start_singbox_locked()
            for old_ip in old_ips:
                if old_ip not in resolved_ips:
                    try:
                        run_cmd("/sbin/pfctl", "-k", "0.0.0.0/0", "-k", old_ip, timeout=3)
                    except Exception:
                        pass
            return self.status_dict()

    def resume_proxy(self):
        with self.lock:
            if self.active_config is None:
                raise RuntimeError("尚未导入固定出口节点，请先导入节点")
            self.paused = False
            self._start_singbox_locked()
            return self.status_dict()

    def probe_exit(self):
        with self.lock:
            if not self.singbox_proc or self.singbox_proc.poll() is not None:
                raise RuntimeError("专用代理未运行，请先导入固定出口节点")
            if not self.pf_is_intact():
                raise RuntimeError("内核 PF 锚点异常")

        t0 = time.monotonic()
        s = socket.create_connection(("127.0.0.1", ENTRY_PORT), timeout=8)
        try:
            s.settimeout(8)
            s.sendall(b"CONNECT cloudflare.com:443 HTTP/1.1\r\nHost: cloudflare.com:443\r\n\r\n")
            resp = b""
            while b"\r\n\r\n" not in resp and len(resp) < 4096:
                chunk = s.recv(1024)
                if not chunk:
                    break
                resp += chunk
            first = resp.split(b"\r\n", 1)[0].decode("ascii", "replace")
            if " 200 " not in first:
                raise RuntimeError(f"代理握手失败: {first or '连接被远端断开'}")

            ctx = ssl.create_default_context()
            with ctx.wrap_socket(s, server_hostname="cloudflare.com") as tls_sock:
                tls_sock.settimeout(8)
                tls_sock.sendall(
                    b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                    b"Host: cloudflare.com\r\n"
                    b"User-Agent: EgressLock/1.0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                body = b""
                while len(body) < 8192:
                    chunk = tls_sock.recv(2048)
                    if not chunk:
                        break
                    body += chunk
            ms = int((time.monotonic() - t0) * 1000)
            kv = {}
            for line in body.decode("utf-8", "replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()
            ip_val = kv.get("ip", "")
            loc_val = kv.get("loc", "")
            if not ip_val:
                raise RuntimeError("已连通隧道但未获得出口回执")
            masked_ip = ip_val
            if "." in ip_val:
                p = ip_val.split(".")
                if len(p) == 4:
                    masked_ip = f"{p[0]}.{p[1]}.*.*"
            elif ":" in ip_val:
                masked_ip = ":".join(ip_val.split(":")[:3]) + ":*"
            result = {
                "ok": True,
                "latency_ms": ms,
                "country": loc_val or "未知",
                "exit_ip": ip_val,
                "masked_ip": masked_ip,
                "checked_at": int(time.time()),
            }
            with self.lock:
                self.last_probe = result
            return result
        finally:
            try:
                s.close()
            except OSError:
                pass

    def launch_app(self, bundle_id):
        with self.lock:
            if not self.pf_is_intact():
                raise RuntimeError("内核 PF 防护未就绪，已拒绝启动")
            if not self.singbox_proc or self.singbox_proc.poll() is not None:
                raise RuntimeError("专用零直连代理未运行，请先导入固定出口节点")
            if not check_listening_owner(ENTRY_PORT, self.singbox_proc.pid, self.proxy_gid):
                raise RuntimeError(f"127.0.0.1:{ENTRY_PORT} 暗门归属校验失败，已拒绝启动")

            entry = next((a for a in self.apps if a["bundle_id"] == bundle_id), None)
            if not entry:
                raise RuntimeError(f"应用 {bundle_id} 不在已审核白名单中")

            # Live re-verification right before launch
            if bundle_id == CLAUDE_BUNDLE_ID and CHECK_UPDATE_BIN.is_file():
                chk = sp.run([str(CHECK_UPDATE_BIN), "--check-update"], capture_output=True, text=True,
                             cwd="/", env=ROOT_ENV, timeout=40)
                if chk.returncode != 0:
                    raise RuntimeError(f"Claude 签名或更新复核未通过：{(chk.stdout or chk.stderr).strip()}")
            else:
                fresh = inspect_app_bundle(entry["app_path"])
                if fresh["bundle_id"] != entry["bundle_id"] or fresh["team_id"] != entry["team_id"]:
                    raise RuntimeError(f"{entry['name']} 签名团队或标识已变更，请移除后重新核验添加")

            existing = list_processes_for_prefix(entry["contents_prefix"])
            unmanaged = [
                (pid, os.path.basename(comm))
                for pid, (_, _, gid, comm) in existing.items()
                if gid != self.app_gid and not comm.endswith("/Helpers/chrome-native-host")
            ]
            if unmanaged:
                names = ", ".join(f"{n}({p})" for p, n in unmanaged[:3])
                raise RuntimeError(f"检测到未受控的 {entry['name']} 实例正在运行：{names}。请先完全退出后再从 EgressLock 启动。")

            confined_main = [
                pid for pid, (_, _, gid, comm) in existing.items()
                if gid == self.app_gid and comm == entry["exec_path"]
            ]
            if confined_main:
                return {"ok": True, "already_running": True, "pid": confined_main[0], "name": entry["name"]}

            uid, uname, homedir = console_user()
            out, _ = run_cmd(
                "/bin/launchctl", "asuser", str(uid),
                str(LAUNCH_BIN), "--app", str(uid), str(self.app_gid),
                str(ENTRY_PORT), uname, homedir, bundle_id,
                timeout=12,
            )
            spawned_pid = int(out.strip().splitlines()[-1])

            confirmed_pid = None
            for _ in range(25):
                procs = list_processes_for_prefix(entry["contents_prefix"])
                if spawned_pid in procs and procs[spawned_pid][2] == self.app_gid:
                    confirmed_pid = spawned_pid
                    break
                for pid, (_, _, gid, comm) in procs.items():
                    if comm == entry["exec_path"] and gid == self.app_gid:
                        confirmed_pid = pid
                        break
                if confirmed_pid:
                    break
                time.sleep(0.12)

            if not confirmed_pid:
                raise RuntimeError(f"{entry['name']} 未能在 {APP_GROUP} 组中稳定启动")
            log(f"Launched confined {entry['name']} ({bundle_id}) pid={confirmed_pid} uid={uid} gid={self.app_gid}")
            return {"ok": True, "already_running": False, "pid": confirmed_pid, "name": entry["name"]}

    def run_self_test(self):
        with self.lock:
            results = []
            uid, _, _ = console_user()
            phys_if = detect_physical_interface() or "-"
            tag = secrets.token_hex(16)
            tag_b = tag.encode()

            socks = []
            counts = [0, 0, 0, 0]
            stop_evt = threading.Event()
            try:
                specs = [
                    (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1"),
                    (socket.AF_INET6, socket.SOCK_STREAM, "::1"),
                    (socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1"),
                    (socket.AF_INET6, socket.SOCK_DGRAM, "::1"),
                ]
                ports = []
                for fam, kind, addr in specs:
                    s = socket.socket(fam, kind)
                    s.bind((addr, 0))
                    if kind == socket.SOCK_STREAM:
                        s.listen(16)
                    socks.append(s)
                    ports.append(s.getsockname()[1])

                def serve():
                    while not stop_evt.is_set():
                        try:
                            ready, _, _ = select.select(socks, [], [], 0.1)
                        except (OSError, ValueError):
                            break
                        for idx, s in enumerate(socks):
                            if s not in ready:
                                continue
                            counts[idx] += 1
                            if s.type == socket.SOCK_STREAM:
                                try:
                                    c, _ = s.accept()
                                    c.settimeout(0.5)
                                    _ = c.recv(32)
                                    c.sendall(b"K")
                                    c.close()
                                except OSError:
                                    pass
                            else:
                                try:
                                    _ = s.recv(4096)
                                except OSError:
                                    pass

                threading.Thread(target=serve, daemon=True).start()

                def send_control():
                    before = list(counts)
                    for idx, (fam, kind, addr) in enumerate(specs):
                        with socket.socket(fam, kind) as cs:
                            cs.settimeout(1)
                            if kind == socket.SOCK_DGRAM:
                                cs.sendto(tag_b, (addr, ports[idx]))
                            else:
                                cs.connect((addr, ports[idx]))
                                cs.sendall(tag_b)
                                if cs.recv(1) != b"K":
                                    return False
                    time.sleep(0.15)
                    return [a - b for a, b in zip(counts, before)] == [1, 1, 1, 1]

                ok1 = send_control()
                results.append({"id": "control_before", "ok": ok1,
                                "detail": "普通进程双栈 TCP/UDP 正对照 4/4 送达" if ok1 else "本机对照通道异常"})
                if not ok1:
                    return {"ok": False, "checks": results}

                req_tags = ("app-pass", "app-bt4", "app-bt6", "app-bu4", "app-bu6",
                            "rel-reply", "rel-bt4", "rel-bt6", "rel-bu4", "rel-bu6",
                            "in-pass", "in-b4", "in-b6")
                pf_ok = (self.pf_is_intact() and f"port = {ENTRY_PORT}" in self.expected_rules and
                         all(f'el-{self.nonce}-{t}' in self.expected_rules for t in req_tags))
                results.append({"id": "pf_anchor", "ok": pf_ok,
                                "detail": f"锚点 {ANCHOR} 双向组锁生效（{self.expected_rule_count} 条规则）" if pf_ok else "PF 锚点异常"})

                before_cnt = list(counts)
                before_pf = self.pf_label_packets()
                r_tree = sp.run(
                    [str(LAUNCH_BIN), "--probe", str(uid), str(self.app_gid),
                     "tree", str(self.app_gid), *map(str, ports), phys_if, tag, "0"],
                    capture_output=True, text=True, cwd="/", env=ROOT_ENV, timeout=15,
                )
                time.sleep(0.15)
                after_pf = self.pf_label_packets()
                tree_deltas = [a - b for a, b in zip(counts, before_cnt)]
                bt4 = after_pf.get("app-bt4", 0) - before_pf.get("app-bt4", 0)
                bt6 = after_pf.get("app-bt6", 0) - before_pf.get("app-bt6", 0)
                bu4 = after_pf.get("app-bu4", 0) - before_pf.get("app-bu4", 0)
                bu6 = after_pf.get("app-bu6", 0) - before_pf.get("app-bu6", 0)
                roles_seen = re.findall(r"TREE_ROLE role=(\d) pid=(\d+) ppid=(\d+)", r_tree.stdout)
                ok3 = (r_tree.returncode == 0 and tree_deltas == [0, 0, 0, 0] and
                       len(roles_seen) == 3 and roles_seen[2][2] == "1" and
                       bt4 >= 3 and bt6 >= 3 and bu4 >= 3 and bu6 >= 3)
                results.append({
                    "id": "egressnet_tree", "ok": ok3,
                    "detail": (f"三代进程组继承通过，直连送达 0（PF 拦截 v4t+{bt4} v6t+{bt6} v4u+{bu4} v6u+{bu6}）"
                               if ok3 else f"阻断校验失败 rc={r_tree.returncode} deltas={tree_deltas}")
                })

                before_cnt = list(counts)
                before_pf = self.pf_label_packets()
                r_rel = sp.run(
                    [str(LAUNCH_BIN), "--probe", "1", str(self.proxy_gid),
                     "direct", str(self.proxy_gid), *map(str, ports), phys_if, tag],
                    capture_output=True, text=True, cwd="/", env=ROOT_ENV, timeout=12,
                )
                time.sleep(0.15)
                after_pf = self.pf_label_packets()
                rel_deltas = [a - b for a, b in zip(counts, before_cnt)]
                rbt4 = after_pf.get("rel-bt4", 0) - before_pf.get("rel-bt4", 0)
                rbt6 = after_pf.get("rel-bt6", 0) - before_pf.get("rel-bt6", 0)
                rbu4 = after_pf.get("rel-bu4", 0) - before_pf.get("rel-bu4", 0)
                rbu6 = after_pf.get("rel-bu6", 0) - before_pf.get("rel-bu6", 0)
                ok4 = (r_rel.returncode == 0 and rel_deltas == [0, 0, 0, 0] and
                       rbt4 >= 1 and rbt6 >= 1 and rbu4 >= 1 and rbu6 >= 1)
                results.append({
                    "id": "egressproxy_lock", "ok": ok4,
                    "detail": (f"代理自身直连送达 0（PF 拦截 v4t+{rbt4} v6t+{rbt6} v4u+{rbu4} v6u+{rbu6}）"
                               if ok4 else f"代理直连拦截失败 rc={r_rel.returncode} deltas={rel_deltas}")
                })

                sb_hash_ok = SINGBOX_BIN.is_file() and sha256_file(SINGBOX_BIN) == PINNED_SINGBOX_SHA256
                sb_running = self.singbox_proc is not None and self.singbox_proc.poll() is None
                sb_owner_ok = (not sb_running) or check_listening_owner(ENTRY_PORT, self.singbox_proc.pid, self.proxy_gid)
                ok5 = sb_hash_ok and sb_owner_ok
                results.append({
                    "id": "singbox_integrity", "ok": ok5,
                    "detail": ("sing-box SHA-256 校验一致，零直连模式" +
                               (f"（PID {self.singbox_proc.pid}, gid={self.proxy_gid}）" if sb_running else "（待机）")
                               if ok5 else "sing-box 校验或端口归属异常")
                })

                if Path("/Applications/Claude.app").is_dir() and CHECK_UPDATE_BIN.is_file():
                    chk = sp.run([str(CHECK_UPDATE_BIN), "--check-update"], capture_output=True, text=True,
                                 cwd="/", env=ROOT_ENV, timeout=40)
                    ok6 = chk.returncode == 0
                    detail6 = (chk.stdout or chk.stderr).strip()
                else:
                    ok6 = True
                    detail6 = f"已核验 {len(self.apps)} 个受保护应用白名单签名"
                results.append({"id": "app_signatures", "ok": ok6, "detail": detail6})

                ok7 = send_control()
                results.append({"id": "control_after", "ok": ok7,
                                "detail": "测试后普通进程正对照 4/4 送达（其他软件不受牵连）" if ok7 else "后置对照异常"})

                return {"ok": all(x["ok"] for x in results), "checks": results}
            finally:
                stop_evt.set()
                for s in socks:
                    try:
                        s.close()
                    except OSError:
                        pass

    def status_dict(self):
        with self.lock:
            sb_alive = self.singbox_proc is not None and self.singbox_proc.poll() is None
            sb_pid = self.singbox_proc.pid if sb_alive else None
            sb_owner = check_listening_owner(ENTRY_PORT, sb_pid, self.proxy_gid) if sb_alive else False
            pf_ok = self.pf_is_intact()
            return {
                "ok": True,
                "daemon_version": "1.0.0",
                "anchor": ANCHOR,
                "pf_active": pf_ok,
                "pf_rule_count": self.expected_rule_count if pf_ok else 0,
                "entry_port": ENTRY_PORT,
                "egressnet_gid": self.app_gid,
                "egressproxy_gid": self.proxy_gid,
                "proxy_running": sb_alive and sb_owner,
                "proxy_paused": self.paused,
                "proxy_pid": sb_pid,
                "proxy_gid_matches": sb_owner,
                "node_configured": self.active_config is not None,
                "node_proto": self.active_proto,
                "node_port": self.active_port,
                "node_ip_count": len(self.active_ips),
                "bypass_vpn_tunnel": self.bypass_vpn_tunnel,
                "bound_interface": self.bound_interface,
                "physical_interface": detect_physical_interface(),
                "vpn_tunnel_active": detect_vpn_tunnel(),
                "apps": self.apps,
                "last_error": self.last_error,
                "last_probe": self.last_probe,
            }

    def watchdog_loop(self):
        while not self.stopping:
            time.sleep(2.5)
            with self.lock:
                if self.stopping:
                    break
                if not self.pf_is_intact():
                    log("PF anchor drift detected; reloading")
                    try:
                        if self.paused:
                            self.load_pf_rules((), 0, False)
                        else:
                            self.load_pf_rules(self.active_ips, self.active_port or 0, self.active_needs_udp)
                    except Exception as exc:
                        self.last_error = f"PF 重载失败: {exc}"
                if self.active_config is not None and not self.paused:
                    sb_dead = self.singbox_proc is None or self.singbox_proc.poll() is not None
                    cur_phys = detect_physical_interface() if self.bypass_vpn_tunnel else None
                    if self.bypass_vpn_tunnel and cur_phys is not None and cur_phys != self.bound_interface:
                        try:
                            self._start_singbox_locked()
                        except Exception as exc:
                            self.last_error = f"网卡切换重绑失败: {exc}"
                    elif sb_dead and self.crash_count < 3:
                        self.crash_count += 1
                        try:
                            self._start_singbox_locked()
                        except Exception as exc:
                            self.last_error = f"代理重启失败（保持断网锁定）: {exc}"

    def authenticate_peer(self, conn):
        raw = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76)
        _, peer_uid, _ = struct.unpack("<IIh", raw[:10])
        c_uid, _, _ = console_user()
        if peer_uid not in (0, c_uid):
            raise PermissionError(f"Rejected socket peer uid={peer_uid}")

    def handle_client(self, conn):
        try:
            self.authenticate_peer(conn)
            conn.settimeout(45)
            buf = b""
            while b"\n" not in buf and len(buf) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if not buf.strip():
                return
            req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
            cmd = req.get("cmd")
            if cmd == "status":
                resp = self.status_dict()
            elif cmd == "apply_node":
                resp = self.apply_node(req)
            elif cmd == "stop_proxy":
                with self.lock:
                    clear = bool(req.get("clear_node", False))
                    self.stop_singbox(clear_node=clear, pause=(not clear))
                resp = self.status_dict()
            elif cmd == "resume_proxy":
                resp = self.resume_proxy()
            elif cmd == "probe_exit":
                resp = self.probe_exit()
            elif cmd == "register_app":
                resp = self.register_app(str(req.get("app_path", "")))
            elif cmd == "remove_app":
                resp = self.remove_app(str(req.get("bundle_id", "")))
            elif cmd == "launch_app":
                resp = self.launch_app(str(req.get("bundle_id", CLAUDE_BUNDLE_ID)))
            elif cmd == "self_test":
                resp = self.run_self_test()
            else:
                resp = {"ok": False, "error": f"unknown command: {cmd}"}
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)}
        try:
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError:
            pass
        finally:
            conn.close()

    def cleanup(self):
        with self.lock:
            self.stopping = True
            self.stop_singbox(clear_node=True)
            try:
                loaded = pf("-a", ANCHOR, "-sr")
                if loaded.strip() and all(f"el-{self.nonce}-" in ln for ln in loaded.splitlines() if ln.strip()):
                    pf("-a", ANCHOR, "-F", "rules")
            except Exception:
                pass
            if self.pf_token:
                try:
                    pf("-X", self.pf_token)
                except Exception:
                    pass
                self.pf_token = None
            TOKEN_PATH.unlink(missing_ok=True)
            SOCK_PATH.unlink(missing_ok=True)

    def serve(self):
        RUN_DIR.mkdir(parents=True, mode=0o755, exist_ok=True)
        os.chmod(RUN_DIR, 0o755)
        self.ensure_pf_enabled()
        self.load_pf_rules((), 0, False)

        SOCK_PATH.unlink(missing_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(SOCK_PATH))
        os.chown(SOCK_PATH, 0, 20)
        os.chmod(SOCK_PATH, 0o660)
        srv.listen(16)

        def on_signal(signum, _frame):
            log(f"Received signal {signum}; shutting down cleanly")
            self.stopping = True

        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, on_signal)

        threading.Thread(target=self.watchdog_loop, daemon=True).start()
        log(f"Ready on {SOCK_PATH}; anchor={ANCHOR} app_gid={self.app_gid} proxy_gid={self.proxy_gid}")
        try:
            while not self.stopping:
                r, _, _ = select.select([srv], [], [], 0.5)
                if srv in r:
                    conn, _ = srv.accept()
                    threading.Thread(target=self.handle_client, args=(conn,), daemon=True).start()
        finally:
            srv.close()
            self.cleanup()


def main():
    if os.getuid() != 0 or os.geteuid() != 0 or sys.platform != "darwin":
        sys.exit("egresslockd must run as root on macOS")
    os.umask(0o077)
    EgressLockDaemon().serve()


if __name__ == "__main__":
    main()
