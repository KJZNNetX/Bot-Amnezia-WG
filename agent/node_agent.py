#!/usr/bin/env python3
"""
agent/node_agent.py — Лёгкий mTLS Node-Agent для удалённых VPN-нод (RU и др.).

Работает только на чистом Python 3.10+ stdlib (нулевые внешние зависимости):
- Обязательная двусторонняя TLS-аутентификация (mTLS: CERT_REQUIRED)
- Опциональная фильтрация по IP управляющего сервера (ALLOWED_CLIENT_IP)
- Строгий белый список операций: без произвольного shell-выполнения
"""

from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any

AGENT_VERSION = "1.1.0"

BIND_HOST = os.getenv("AGENT_BIND_HOST", "0.0.0.0")
BIND_PORT = int(os.getenv("AGENT_BIND_PORT", "9443"))
CA_CERT = os.getenv("AGENT_CA_CERT", "/etc/vpn-node-agent/certs/ca.crt")
SERVER_CERT = os.getenv("AGENT_SERVER_CERT", "/etc/vpn-node-agent/certs/ru-agent.crt")
SERVER_KEY = os.getenv("AGENT_SERVER_KEY", "/etc/vpn-node-agent/certs/ru-agent.key")
ALLOWED_CLIENT_IP = os.getenv("AGENT_ALLOWED_CLIENT_IP", "").strip()
USE_SUDO = os.getenv("AGENT_USE_SUDO", "true").lower() in ("1", "true", "yes")
VPN_SUBNET = ipaddress.ip_network(os.getenv("VPN_SUBNET", "10.8.0.0/16"), strict=False)

ALLOWED_CONTAINERS = frozenset(
    c.strip()
    for c in os.getenv("AGENT_ALLOWED_CONTAINERS", "amnezia-awg2,amnezia-awg,xray,3x-ui").split(",")
    if c.strip()
)
ALLOWED_SERVICES = frozenset({"xray", "awg-monitor", "dnsmasq", "x-ui"})
ALLOWED_SPEEDS = frozenset({"10", "30", "50", "100", "max", "punish"})
PING_HOSTS = ("8.8.8.8", "1.1.1.1", "77.88.8.8", "telegram.org", "instagram.com")

_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,16}$")
_PUBKEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,44}={0,2}$")
_WG_CMD_RE = frozenset({"awg", "wg"})
_MAX_BODY_BYTES = 16384

_cpu_lock = threading.Lock()
_prev_cpu: tuple[int, int] | None = None


def _cmd_prefix() -> list[str]:
    return ["sudo", "-n"] if (USE_SUDO and os.geteuid() != 0) else []


def _run(argv: list[str], timeout: int = 12) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def _read_cpu_pair() -> tuple[int, int]:
    with open("/proc/stat", "r", encoding="utf-8") as f:
        parts = f.readline().split()
    vals = [int(x) for x in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    return sum(vals), idle


def collect_metrics() -> dict[str, Any]:
    global _prev_cpu
    with _cpu_lock:
        if _prev_cpu is None:
            t1, i1 = _read_cpu_pair()
            time.sleep(0.1)
            t2, i2 = _read_cpu_pair()
        else:
            t1, i1 = _prev_cpu
            t2, i2 = _read_cpu_pair()
        _prev_cpu = (t2, i2)

    dt = max(1, t2 - t1)
    di = max(0, i2 - i1)
    cpu_pct = round((1.0 - (di / dt)) * 100.0, 1)

    meminfo: dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            k, v = line.split(":", 1)
            meminfo[k.strip()] = int(v.strip().split()[0])
    mem_total_kb = meminfo.get("MemTotal", 0)
    mem_avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
    mem_used_kb = max(0, mem_total_kb - mem_avail_kb)
    ram_used = round(mem_used_kb / (1024 * 1024), 1)
    ram_total = round(mem_total_kb / (1024 * 1024), 1)
    ram_pct = round((mem_used_kb / mem_total_kb) * 100.0, 1) if mem_total_kb > 0 else 0.0

    with open("/proc/uptime", "r", encoding="utf-8") as f:
        uptime_sec = float(f.read().split()[0])
    h = int(uptime_sec // 3600)
    m = int((uptime_sec % 3600) // 60)
    uptime_str = f"{h // 24}д {h % 24}ч {m}м" if h >= 24 else f"{h}ч {m}м"

    net_recv = 0
    net_sent = 0
    eth0_found = False
    with open("/proc/net/dev", "r", encoding="utf-8") as f:
        for line in f.readlines()[2:]:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            iface = iface.strip()
            cols = rest.split()
            if len(cols) < 10 or iface == "lo":
                continue
            rx, tx = int(cols[0]), int(cols[8])
            if iface == "eth0":
                net_recv, net_sent = rx, tx
                eth0_found = True
                break
            net_recv += rx
            net_sent += tx
    if not eth0_found and net_recv == 0 and net_sent == 0:
        pass

    st = os.statvfs("/")
    disk_total_b = st.f_blocks * st.f_frsize
    disk_used_b = (st.f_blocks - st.f_bavail) * st.f_frsize
    disk_used = round(disk_used_b / (1024**3), 1)
    disk_total = round(disk_total_b / (1024**3), 1)
    disk_pct = round((disk_used_b / disk_total_b) * 100.0, 1) if disk_total_b > 0 else 0.0

    return {
        "cpu": str(cpu_pct),
        "ram": ram_pct,
        "ram_used": ram_used,
        "ram_total": ram_total,
        "uptime": uptime_str,
        "net_recv": net_recv,
        "net_sent": net_sent,
        "disk": disk_pct,
        "disk_used": disk_used,
        "disk_total": disk_total,
    }


def _ping_one(host: str) -> str:
    try:
        res = _run(["ping", "-c", "1", "-W", "1", "-q", host], timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "rtt " in line or "round-trip" in line:
                    avg = line.split("=")[1].strip().split("/")[1]
                    return avg
    except Exception:
        pass
    return "timeout"


def collect_ping() -> list[str]:
    with ThreadPoolExecutor(max_workers=len(PING_HOSTS)) as pool:
        return list(pool.map(_ping_one, PING_HOSTS))


def _docker_inspect_status(container: str) -> str:
    if container not in ALLOWED_CONTAINERS:
        return "forbidden"
    try:
        res = _run(_cmd_prefix() + ["docker", "inspect", "--format", "{{.State.Status}}", container], timeout=4)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip().splitlines()[0].strip()
    except Exception:
        pass
    return "stopped"


def _systemd_status(service: str) -> str:
    if service not in ALLOWED_SERVICES:
        return "forbidden"
    try:
        res = _run(["systemctl", "is-active", service], timeout=3)
        return res.stdout.strip() or "inactive"
    except Exception:
        return "inactive"


def collect_monitor(se_host: str = "") -> dict[str, Any]:
    xray_pid = "?"
    xray_ok = False
    for cname in ("xray", "3x-ui"):
        if cname not in ALLOWED_CONTAINERS:
            continue
        res = _run(_cmd_prefix() + ["docker", "inspect", "-f", "{{.State.Pid}}", cname], timeout=4)
        out = res.stdout.strip()
        if res.returncode == 0 and out.isdigit() and out != "0":
            xray_pid = out
            xray_ok = True
            break
    if not xray_ok:
        res = _run(["pgrep", "-x", "xray"], timeout=3)
        if res.returncode == 0 and res.stdout.strip():
            xray_pid = res.stdout.strip().splitlines()[0].strip()
            xray_ok = True

    conn_sw = 0
    try:
        clean_se = re.sub(r"[^0-9a-fA-F.:]", "", (se_host or "").split("@")[-1].strip())
        if clean_se:
            res = _run(["ss", "-tnH", "state", "established", "dst", f"{clean_se}:443"], timeout=4)
        else:
            res = _run(["ss", "-tnH", "state", "established", "(", "dport", "=", ":443", "or", "sport", "=", ":443", ")"], timeout=4)
        if res.returncode == 0:
            conn_sw = len([l for l in res.stdout.splitlines() if l.strip()])
    except Exception:
        pass

    return {"xray_ok": xray_ok, "xray_pid": xray_pid, "conn_sw": conn_sw}


def _validate_vpn_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.version == 4 and addr in VPN_SUBNET
    except ValueError:
        return False


def _tc_apply(container: str, iface: str, ip: str, speed: str) -> tuple[int, str, str]:
    if container not in ALLOWED_CONTAINERS:
        return 403, "", "Container not allowed"
    if not _IFACE_RE.fullmatch(iface):
        return 400, "", "Invalid interface"
    if not _validate_vpn_ip(ip):
        return 400, "", "Invalid VPN IP"
    if speed not in ALLOWED_SPEEDS:
        return 400, "", "Invalid speed"

    octets = [int(x) for x in ip.split(".")]
    class_id = f"{octets[2]:02x}{octets[3]:02x}".lstrip("0") or "1"
    hex_ip = "".join(f"{o:02x}" for o in octets)
    ingress_prio = int(class_id, 16)

    if speed != "max":
        rate = "1kbit" if speed == "punish" else f"{speed}mbit"
        burst = "16k" if speed == "punish" else "500k"
        egress_cmd = (
            f"if ! tc qdisc show dev {iface} | grep -q htb; then "
            f"tc qdisc add dev {iface} root handle 1: htb default 9999 r2q 100 2>/dev/null || true; "
            f"fi; "
            f"tc class replace dev {iface} parent 1: classid 1:1 htb rate 1000mbit burst 500k cburst 500k quantum 200000 2>/dev/null || true; "
            f"tc class replace dev {iface} parent 1:1 classid 1:9999 htb rate 1000mbit ceil 1000mbit burst 500k cburst 500k quantum 200000 2>/dev/null || true; "
            f"tc class replace dev {iface} parent 1:1 classid 1:{class_id} htb rate {rate} ceil {rate} burst {burst} cburst {burst} quantum 25000; "
            f"if ! tc filter show dev {iface} 2>/dev/null | grep -q {hex_ip}; then "
            f"tc filter add dev {iface} protocol ip parent 1:0 prio 1 u32 match ip dst {ip}/32 flowid 1:{class_id}; "
            f"fi"
        )
        ingress_cmd = (
            f"tc qdisc add dev {iface} handle ffff: ingress 2>/dev/null || true; "
            f"tc filter del dev {iface} parent ffff: protocol ip prio {ingress_prio} 2>/dev/null || true; "
            f"tc filter add dev {iface} parent ffff: protocol ip prio {ingress_prio} u32 match ip src {ip}/32 "
            f"police rate {rate} burst {burst} mtu 64k drop"
        )
        cmd_str = f"{egress_cmd}; {ingress_cmd}"
    else:
        cmd_str = (
            f"tc filter del dev {iface} protocol ip parent 1:0 prio 1 u32 match ip dst {ip}/32 2>/dev/null || true; "
            f"tc class del dev {iface} classid 1:{class_id} 2>/dev/null || true; "
            f"tc filter del dev {iface} parent ffff: protocol ip prio {ingress_prio} 2>/dev/null || true"
        )

    res = _run(_cmd_prefix() + ["docker", "exec", container, "sh", "-c", cmd_str], timeout=15)
    return res.returncode, res.stdout, res.stderr


def handle_vpn_op(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    op = str(payload.get("op", ""))
    container = str(payload.get("container", "amnezia-awg2"))
    if container not in ALLOWED_CONTAINERS:
        return 403, {"ok": False, "error": "Container not allowed"}

    wg_cmd = str(payload.get("wg_cmd", "awg"))
    if wg_cmd not in _WG_CMD_RE:
        return 400, {"ok": False, "error": "Invalid wg_cmd"}

    iface = str(payload.get("iface", "awg0"))
    if not _IFACE_RE.fullmatch(iface):
        return 400, {"ok": False, "error": "Invalid iface"}

    prefix = _cmd_prefix() + ["docker", "exec", container]

    if op == "show_all_dump":
        res = _run(prefix + [wg_cmd, "show", "all", "dump"], timeout=12)
    elif op == "show_dump":
        res = _run(prefix + [wg_cmd, "show", iface, "dump"], timeout=12)
    elif op == "show_allowed_ips":
        res = _run(prefix + [wg_cmd, "show", iface, "allowed-ips"], timeout=12)
    elif op == "read_clients_table":
        res = _run(prefix + ["cat", "/opt/amnezia/awg/clientsTable"], timeout=8)
    elif op == "remove_peer":
        pubkey = str(payload.get("pubkey", ""))
        if not _PUBKEY_RE.fullmatch(pubkey):
            return 400, {"ok": False, "error": "Invalid WireGuard public key"}
        res = _run(prefix + [wg_cmd, "set", iface, "peer", pubkey, "remove"], timeout=10)
    elif op == "quick_save":
        res = _run(prefix + [f"{wg_cmd}-quick", "save", iface], timeout=10)
    elif op == "tc_qdisc_show":
        res = _run(prefix + ["tc", "qdisc", "show", "dev", iface], timeout=8)
    elif op == "tc_apply":
        rc, out, err = _tc_apply(container, iface, str(payload.get("ip", "")), str(payload.get("speed", "")))
        return (200 if rc in (0, 200) or rc == 0 else 400), {"ok": rc == 0, "returncode": rc, "stdout": out, "stderr": err}
    else:
        return 400, {"ok": False, "error": "Unknown op"}

    return 200, {"ok": res.returncode == 0, "returncode": res.returncode, "stdout": res.stdout, "stderr": res.stderr}


class NodeAgentHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _send_json(self, code: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        status_text = self.responses.get(code, ("OK",))[0]
        head = (
            f"HTTP/1.1 {code} {status_text}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(raw)}\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode("latin-1")
        self.wfile.write(head + raw)
        self.wfile.flush()

    def _check_client(self) -> bool:
        if ALLOWED_CLIENT_IP and self.client_address[0] != ALLOWED_CLIENT_IP:
            self._send_json(403, {"ok": False, "error": "Client IP rejected"})
            return False
        return True

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
            return None
        if length < 0 or length > _MAX_BODY_BYTES:
            self._send_json(413, {"ok": False, "error": "Payload too large"})
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON object expected")
            return data
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON"})
            return None

    def do_GET(self) -> None:
        if not self._check_client():
            return
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {"ok": True, "version": AGENT_VERSION})
        elif path == "/metrics":
            self._send_json(200, {"ok": True, "metrics": collect_metrics()})
        elif path == "/ping":
            self._send_json(200, {"ok": True, "results": collect_ping()})
        elif path.startswith("/monitor"):
            se_host = ""
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("se_host="):
                        se_host = kv.split("=", 1)[1]
            self._send_json(200, {"ok": True, **collect_monitor(se_host)})
        elif path == "/services":
            container = "amnezia-awg2"
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("container="):
                        cand = kv.split("=", 1)[1]
                        if cand in ALLOWED_CONTAINERS:
                            container = cand
            with ThreadPoolExecutor(max_workers=4) as pool:
                f_cont = pool.submit(_docker_inspect_status, container)
                f_xray = pool.submit(_docker_inspect_status, "xray")
                f_dns = pool.submit(_systemd_status, "dnsmasq")
                f_mon = pool.submit(_systemd_status, "awg-monitor")
                cont_st = f_cont.result()
                xray_st = f_xray.result()
                dns_st = f_dns.result()
                mon_st = f_mon.result()
            if xray_st == "stopped":
                xray_st = _systemd_status("xray")
            self._send_json(200, {
                "ok": True,
                "container": cont_st,
                "xray": xray_st,
                "dnsmasq": dns_st,
                "awg_monitor": mon_st,
            })
        else:
            self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        if not self._check_client():
            return
        path = self.path.split("?", 1)[0]
        payload = self._read_json()
        if payload is None:
            return

        if path == "/vpn-op":
            code, resp = handle_vpn_op(payload)
            self._send_json(code, resp)
        elif path == "/service/restart":
            container = str(payload.get("container", "")).strip()
            service = str(payload.get("service", "")).strip()
            if container:
                if container not in ALLOWED_CONTAINERS:
                    self._send_json(403, {"ok": False, "error": "Container not allowed"})
                    return
                if _docker_inspect_status(container) != "stopped":
                    res = _run(_cmd_prefix() + ["docker", "restart", container], timeout=25)
                    self._send_json(200 if res.returncode == 0 else 500, {"ok": res.returncode == 0})
                    return
            if service:
                if service not in ALLOWED_SERVICES:
                    self._send_json(403, {"ok": False, "error": "Service not allowed"})
                    return
                res = _run(_cmd_prefix() + ["systemctl", "restart", service], timeout=20)
                self._send_json(200 if res.returncode == 0 else 500, {"ok": res.returncode == 0})
                return
            self._send_json(400, {"ok": False, "error": "Target required"})
        elif path == "/system/reboot":
            subprocess.Popen(_cmd_prefix() + ["systemctl", "reboot"])
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"ok": False, "error": "Not found"})


class _MTLSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return sock, addr


def main() -> None:
    if not (os.path.exists(CA_CERT) and os.path.exists(SERVER_CERT) and os.path.exists(SERVER_KEY)):
        print("FATAL: mTLS certificates missing", file=sys.stderr)
        sys.exit(1)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=SERVER_CERT, keyfile=SERVER_KEY)
    ctx.load_verify_locations(cafile=CA_CERT)
    ctx.verify_mode = ssl.CERT_REQUIRED

    httpd = _MTLSServer((BIND_HOST, BIND_PORT), NodeAgentHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    def _shutdown(_sig: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
