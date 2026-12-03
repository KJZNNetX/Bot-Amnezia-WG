"""
webapp/routers/servers.py — Управление службами и действиями над серверами (рестарт контейнеров, 3x-ui, xray, ботов, перезагрузка, ping).
"""
import os
import re
import shlex
import subprocess
import threading
import time

from fastapi import APIRouter, Depends, HTTPException

from config import cfg, logger
from database import log_audit
from vpn.agent_client import agent_request, has_agent
from vpn.transport import _SSH_BASE_OPTS, run_ssh_cmd
from vpn_engine import auto_apply_qos
from webapp.auth import require_admin

router = APIRouter(tags=["servers"])

_dangerous_action_lock = threading.Lock()
_dangerous_action_ts: dict[str, float] = {}
_DANGEROUS_COOLDOWN = 30  # секунд между опасными действиями
_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")


def _check_dangerous_cooldown(action_key: str) -> bool:
    """Возвращает True если действие разрешено (прошло достаточно времени)."""
    with _dangerous_action_lock:
        last = _dangerous_action_ts.get(action_key, 0)
        if time.time() - last < _DANGEROUS_COOLDOWN:
            return False
        _dangerous_action_ts[action_key] = time.time()
        return True


def _safe_container_name(name: str) -> str:
    clean = (name or "amnezia-awg2").strip()
    if not _CONTAINER_NAME_RE.match(clean):
        raise HTTPException(status_code=400, detail="Invalid container name")
    return clean


def _resolve_target(side: str) -> tuple[dict | None, bool, bool]:
    """Находит описание ноды и определяет её роль (RU / SE)."""
    side_u = side.upper()
    target = next(
        (
            c for c in cfg.vpn_containers
            if (c.get("id") and c["id"].upper() == side_u)
            or (c.get("alias") and c["alias"].upper() == side_u)
            or (c.get("id") and side_u in c["id"].upper())
            or (c.get("alias") and side_u in c["alias"].upper())
        ),
        None,
    )
    alias_u = (target.get("alias") or "").upper() if target else ""
    cid_u = (target.get("id") or "").upper() if target else ""
    is_ru = (side_u == "RU" or "RU" in side_u or "RU" in alias_u or "RU" in cid_u or "🇷🇺" in alias_u)
    is_se = (side_u == "SE" or "SE" in side_u or "SE" in alias_u or "SE" in cid_u or "🇸🇪" in alias_u)
    return target, is_ru, is_se


def _run_host_cmd(target: dict | None, cmd: str, use_sudo: bool = False) -> str | None:
    """Выполняет безопасную команду на локальном или удалённом хосте ноды."""
    full_cmd = f"sudo {cmd}" if (use_sudo and target and target.get("host") != "local") else cmd
    if not target or target.get("host") == "local":
        try:
            argv = ["sudo", "sh", "-c", cmd] if use_sudo else ["sh", "-c", cmd]
            res = subprocess.run(argv, capture_output=True, text=True, timeout=8)
            return res.stdout.strip() if res.returncode == 0 else None
        except Exception:
            return None
    user = target.get("user") or "root"
    port = str(target.get("port") or "22")
    return run_ssh_cmd(target["host"], port, full_cmd, timeout=8, user=user)


def _ssh_exec_list(host: str, port: str, user: str, remote_cmd: str) -> None:
    dest = f"{user}@{host}" if user and "@" not in host else host
    subprocess.run(["ssh", *_SSH_BASE_OPTS, "-p", str(port), dest, remote_cmd], timeout=15)


def _is_active_local(service: str) -> str:
    try:
        return subprocess.check_output(["systemctl", "is-active", service], text=True, timeout=3).strip()
    except Exception:
        return "inactive"


def _docker_status_local(container: str) -> str | None:
    try:
        out = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.State.Status}}", container],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=4,
        ).strip()
        return out or None
    except Exception:
        return None


def _restart_docker_or_systemd(target: dict | None, container: str, systemd_unit: str) -> None:
    """Перезапускает Docker-контейнер если он существует на хосте, иначе systemd-службу."""
    c_quoted = shlex.quote(container)
    u_quoted = shlex.quote(systemd_unit)
    if not target or target.get("host") == "local":
        if _docker_status_local(container) is not None:
            subprocess.run(["docker", "restart", container], timeout=20)
        else:
            subprocess.run(["sudo", "systemctl", "restart", systemd_unit], timeout=15)
        return
    if has_agent(target):
        agent_request(target, "POST", "/service/restart", {"container": container, "service": systemd_unit}, timeout=25)
        return
    user = target.get("user") or "root"
    sudo_cmd = f"if sudo docker inspect {c_quoted} >/dev/null 2>&1; then sudo docker restart {c_quoted}; else sudo systemctl restart {u_quoted}; fi"
    _ssh_exec_list(target["host"], str(target.get("port") or 22), user, sudo_cmd)


@router.get("/api/server/{side}/services")
async def get_server_services_endpoint(side: str, admin=Depends(require_admin)):
    target, is_ru, is_se = _resolve_target(side)
    services = []

    if target and target.get("host") != "local" and has_agent(target):
        c_name = _safe_container_name(target.get("name") or "amnezia-awg2")
        ag_srv = agent_request(target, "GET", f"/services?container={c_name}", timeout=6) or {}
        st = ag_srv.get("container") or "stopped"
        services.append({
            "name": f"AmneziaWG ({c_name})",
            "status": st,
            "action": "restart_container",
            "action_label": "🔄 Рестарт" if st == "running" else "🔄 Запуск",
        })
        if is_ru:
            xray_st = ag_srv.get("xray") or "unknown"
            services.append({"name": "Xray Bridge (RU)", "status": xray_st, "action": "restart_xray", "action_label": "🔄 Рестарт"})
            dns_st = ag_srv.get("dnsmasq")
            if dns_st and dns_st != "inactive":
                services.append({"name": "DNS (dnsmasq)", "status": dns_st, "action": None, "action_label": None})
        return {"ok": True, "side": side, "services": services}

    if target:
        c_name = _safe_container_name(target.get("name") or "amnezia-awg2")
        if target.get("host") == "local":
            st = _docker_status_local(c_name) or "stopped"
        else:
            out = _run_host_cmd(target, f"sudo docker inspect --format '{{{{.State.Status}}}}' {shlex.quote(c_name)} 2>/dev/null || echo stopped")
            st = (out.splitlines()[0].strip() if out else "") or "stopped"
        services.append({
            "name": f"AmneziaWG ({c_name})",
            "status": st,
            "action": "restart_container",
            "action_label": "🔄 Рестарт" if st == "running" else "🔄 Запуск",
        })

    is_local_target = bool(target and target.get("host") == "local")

    if is_local_target:
        xui_docker = _docker_status_local("3x-ui")
        xui_st = xui_docker if xui_docker is not None else _is_active_local("x-ui")
        if xui_st != "inactive":
            services.append({"name": "3X-UI (VLESS)", "status": xui_st, "action": "restart_xui", "action_label": "🔄 Рестарт"})

        xray_docker = _docker_status_local("xray")
        xray_st = xray_docker if xray_docker is not None else _is_active_local("xray")
        if xray_st != "inactive" or is_ru:
            services.append({"name": "Xray Core", "status": xray_st, "action": "restart_xray", "action_label": "🔄 Рестарт"})

        for bot_svc in ("vpn-bot", "msk_bot"):
            bst = _is_active_local(bot_svc)
            if bst != "inactive":
                services.append({"name": f"Telegram-бот ({bot_svc})", "status": bst, "action": "restart_bot", "action_label": "🔄 Рестарт"})
                break

        cf_st = _is_active_local("cloudflared")
        if cf_st != "inactive":
            services.append({"name": "Cloudflare Tunnel", "status": cf_st, "action": None, "action_label": None})

    elif is_ru and target:
        out = _run_host_cmd(
            target,
            "sudo docker inspect --format '{{.State.Status}}' xray 2>/dev/null || systemctl is-active xray 2>/dev/null || echo inactive; "
            "systemctl is-active dnsmasq 2>/dev/null || echo inactive",
        )
        lines = out.splitlines() if out else []
        xray_st = lines[0].strip() if lines else "unknown"
        services.append({"name": "Xray Bridge (RU)", "status": xray_st, "action": "restart_xray", "action_label": "🔄 Рестарт"})
        if len(lines) > 1 and lines[1].strip() != "inactive":
            services.append({"name": "DNS (dnsmasq)", "status": lines[1].strip(), "action": None, "action_label": None})

    elif is_se:
        if target:
            out = _run_host_cmd(
                target,
                "sudo docker inspect --format '{{.State.Status}}' 3x-ui 2>/dev/null || systemctl is-active x-ui 2>/dev/null || echo inactive; "
                "pgrep -f xray-linux-amd64 >/dev/null && echo running || echo stopped",
            )
            lines = out.splitlines() if out else []
            if lines:
                services.append({"name": "3X-UI (VLESS Reality)", "status": lines[0].strip(), "action": "restart_xui", "action_label": "🔄 Рестарт"})
            if len(lines) > 1:
                services.append({"name": "Xray Core (SE Node)", "status": lines[1].strip(), "action": "restart_xui", "action_label": "🔄 Рестарт"})
        elif not cfg.se_host:
            services.append({"name": "Службы SE", "status": "не настроен SE_HOST", "action": None, "action_label": None})
        else:
            out = run_ssh_cmd(
                cfg.se_host,
                str(cfg.se_ssh_port),
                "sudo docker inspect --format '{{.State.Status}}' 3x-ui 2>/dev/null || systemctl is-active x-ui 2>/dev/null || echo inactive; "
                "ss -uln | grep -q 27174 && echo running || echo stopped; "
                "pgrep -f xray-linux-amd64 >/dev/null && echo running || echo stopped",
                timeout=6,
                user=cfg.se_user or "root",
            )
            if out:
                lines = out.splitlines()
                xui_st = lines[0].strip() if len(lines) > 0 else "unknown"
                awg_st = lines[1].strip() if len(lines) > 1 else "stopped"
                xray_st = lines[2].strip() if len(lines) > 2 else "stopped"
                services.append({"name": "3X-UI (VLESS Reality)", "status": xui_st, "action": "restart_xui", "action_label": "🔄 Рестарт"})
                services.append({"name": "AmneziaWG (awg2)", "status": awg_st, "action": "restart_xui", "action_label": "🔄 Рестарт"})
                services.append({"name": "Xray Core (SE Node)", "status": xray_st, "action": "restart_xui", "action_label": "🔄 Рестарт"})
            else:
                services.append({"name": "Службы SE", "status": "нет связи по SSH", "action": None, "action_label": None})

    return {"ok": True, "side": side, "services": services}


@router.post("/api/server/{side}/{action}")
async def server_action(side: str, action: str, admin=Depends(require_admin)):
    target, is_ru, is_se = _resolve_target(side)
    if not target and not is_ru and not is_se:
        raise HTTPException(status_code=400, detail="Unknown server")

    if action not in ("restart_container", "reboot", "ping", "restart_xui", "restart_xray", "restart_bot"):
        raise HTTPException(status_code=400, detail="Unknown action")

    if action in ("restart_container", "reboot", "restart_xui", "restart_xray", "restart_bot"):
        if not _check_dangerous_cooldown(f"{side}_{action}"):
            raise HTTPException(status_code=429, detail="Подождите 30 секунд перед повторным действием")

    admin_id = admin["id"]

    if action == "restart_container":
        if target:
            c_name = _safe_container_name(target["name"])

            def _restart_cont():
                if target["host"] == "local":
                    subprocess.run(["docker", "restart", c_name], timeout=20)
                elif has_agent(target):
                    agent_request(target, "POST", "/service/restart", {"container": c_name}, timeout=25)
                else:
                    user = target.get("user") or "root"
                    _ssh_exec_list(
                        target["host"],
                        str(target.get("port") or 22),
                        user,
                        f"sudo docker restart {shlex.quote(c_name)}",
                    )
                time.sleep(3)
                auto_apply_qos()

            threading.Thread(target=_restart_cont, daemon=True).start()
            log_audit(f"RESTART_CONTAINER_{c_name}", None, f"server={target['alias']}", admin_id)
            return {"ok": True, "msg": f"Контейнер {c_name} на {target['alias']} перезапускается (~5 сек)"}
        if is_se and cfg.se_host:
            threading.Thread(
                target=lambda: _restart_docker_or_systemd(
                    {"host": cfg.se_host, "port": cfg.se_ssh_port, "user": cfg.se_user},
                    "3x-ui",
                    "x-ui",
                ),
                daemon=True,
            ).start()
            log_audit("RESTART_SE_SERVICES", None, "3x-ui", admin_id)
            return {"ok": True, "msg": "Служба 3X-UI на SE перезапускается (~3 сек)"}

    elif action == "reboot":
        if target:
            if target["host"] == "local":
                subprocess.Popen(["sudo", "reboot"])
            elif has_agent(target):
                agent_request(target, "POST", "/system/reboot", {}, timeout=10)
            else:
                user = target.get("user") or "root"
                dest = f"{user}@{target['host']}" if user and "@" not in target["host"] else target["host"]
                subprocess.Popen(["ssh", *_SSH_BASE_OPTS, "-p", str(target.get("port") or 22), dest, "sudo reboot"])
            log_audit(f"REBOOT_{target['alias']}", None, f"side={side}", admin_id)
            return {"ok": True, "msg": f"Сервер {target['alias']} уходит в перезагрузку"}

    elif action == "restart_xui":
        if target:
            threading.Thread(
                target=lambda: _restart_docker_or_systemd(target, "3x-ui", "x-ui"),
                daemon=True,
            ).start()
            log_audit("RESTART_3XUI", None, f"server={target['alias']}", admin_id)
            return {"ok": True, "msg": f"3X-UI на {target['alias']} перезапускается (~3 сек)"}
        if is_se and cfg.se_host:
            threading.Thread(
                target=lambda: _restart_docker_or_systemd(
                    {"host": cfg.se_host, "port": cfg.se_ssh_port, "user": cfg.se_user},
                    "3x-ui",
                    "x-ui",
                ),
                daemon=True,
            ).start()
            log_audit("RESTART_3XUI", None, f"host={cfg.se_host}", admin_id)
            return {"ok": True, "msg": "3X-UI на SE перезапускается (~3 сек)"}
        return {"ok": False, "msg": "3X-UI не настроен на этой ноде"}

    elif action == "restart_xray":
        threading.Thread(
            target=lambda: _restart_docker_or_systemd(target, "xray", "xray"),
            daemon=True,
        ).start()
        srv_label = target["alias"] if target else "local"
        log_audit("RESTART_XRAY", None, f"server={srv_label}", admin_id)
        return {"ok": True, "msg": f"Xray на {srv_label} перезапускается (~3 сек)"}

    elif action == "restart_bot":
        if target and target.get("host") != "local":
            return {"ok": False, "msg": "Telegram-бот работает на управляющем сервере (local)"}
        service_name = "msk_bot" if os.path.exists("/etc/systemd/system/msk_bot.service") else "vpn-bot"
        threading.Thread(
            target=lambda: (time.sleep(1), subprocess.run(["sudo", "systemctl", "restart", service_name], timeout=15)),
            daemon=True,
        ).start()
        log_audit("RESTART_BOT", None, f"service={service_name}", admin_id)
        return {"ok": True, "msg": f"Telegram бот ({service_name}) перезапускается (~2 сек)"}

    elif action == "ping":
        target_host = (cfg.se_host or "1.1.1.1") if is_se else "8.8.8.8"
        try:
            res = subprocess.run(["ping", "-c", "2", "-W", "2", target_host], capture_output=True, text=True, timeout=6)
            return {"ok": True, "msg": f"Пинг до {target_host}:\n" + (res.stdout or res.stderr)}
        except Exception as e:
            logger.warning(f"Ping failed: {e}")
            return {"ok": False, "msg": "Ошибка выполнения ping"}

    return {"ok": False, "msg": "Действие не выполнено"}
