"""
webapp/routers/subscribers.py — Управление абонентами: список, карточка, конфиги, скорость, продление, создание, удаление.
"""
import os
import re
import shlex
from datetime import datetime

import telebot
from fastapi import APIRouter, Depends, HTTPException

from config import cfg, logger
from database import (
    bind_tg_to_ip,
    clear_billing_notified,
    delete_user,
    extend_paid_until,
    get_all_users,
    get_user,
    get_user_by_ip,
    get_user_config,
    log_audit,
    remove_pending_tg_user,
    save_user_config,
    update_user_field,
)
from vpn_engine import (
    apply_limit,
    auto_apply_qos,
    delete_peer,
    run_vpn_cmd,
    sanitize_alias,
    sync_db_with_vpn_peers,
    validate_vpn_ip,
)
from webapp.auth import require_admin
from webapp.metrics import _async_vpn_stats, invalidate_cache
from webapp.schemas import (
    BindPayload,
    BulkActionPayload,
    CreateUserPayload,
    ExtendPayload,
    RenamePayload,
    SpeedPayload,
)
from webapp.utils import (
    _build_client_conf,
    _clean_host,
    _delete_conf_files,
    _generate_qr_b64,
    _save_conf_to_file,
    conf_to_amnezia_vpn_link,
)

router = APIRouter(tags=["subscribers"])
_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/=]{40,64}$")


def _validate_ip_param(raw_ip: str) -> str:
    """Нормализует IP (дефисы -> точки) и проверяет принадлежность к VPN-подсети."""
    ip = raw_ip.replace("-", ".").strip()
    if not validate_vpn_ip(ip):
        raise HTTPException(status_code=400, detail="Invalid IP")
    return ip


def _format_paid_status(paid: str) -> tuple[str, int | None]:
    """Форматирует срок оплаты для отображения и возвращает количество оставшихся дней."""
    if not paid:
        return "", None
    try:
        exp = datetime.fromisoformat(paid)
        if exp.year >= 2099:
            return "♾️ Бессрочно", None
        dl = (exp - datetime.now()).days
        if dl < 0:
            return f"🔴 Просрочен ({abs(dl)} дн.)", dl
        if dl <= 3:
            return f"🟡 {exp.strftime('%d.%m.%Y')} ({dl} дн.)", dl
        return f"🟢 {exp.strftime('%d.%m.%Y')} ({dl} дн.)", dl
    except Exception:
        return paid[:10], None


def _invalidate_all_caches() -> None:
    """Мгновенно сбрасывает кэши в памяти (metrics и peers)."""
    try:
        from vpn.peers import invalidate_stats_cache
        invalidate_stats_cache()
    except Exception:
        pass
    try:
        invalidate_cache(["users", "vpn_stats", "dashboard"])
    except Exception:
        pass


def _resolve_target_container(server_hint: str = "", server_name: str = "") -> dict | None:
    """Подбирает VPN-контейнер по имени или алиасу сервера."""
    if server_name and server_hint:
        for c in cfg.vpn_containers:
            if c.get("name") == server_name and c.get("alias") == server_hint:
                return c
    if server_hint:
        for c in cfg.vpn_containers:
            alias = c.get("alias", "")
            if alias == server_hint or c.get("id") == server_hint or c.get("name") == server_name:
                return c
            if ("RU" in server_hint and "RU" in alias) or ("SE" in server_hint and "SE" in alias):
                return c
    return cfg.vpn_containers[0] if cfg.vpn_containers else None


def _compute_wg_pubkey(target_cont: dict, priv_key: str) -> str:
    """Безопасно вычисляет публичный ключ WireGuard/AmneziaWG без инъекций в shell."""
    clean_key = priv_key.strip()
    if not _WG_KEY_RE.match(clean_key):
        raise ValueError("Invalid WireGuard private key format")
    res = run_vpn_cmd(
        target_cont,
        ["sh", "-c", f"printf '%s\\n' {shlex.quote(clean_key)} | awg pubkey"],
        capture=True,
        timeout=10,
    )
    pub = res.stdout.strip() if res and res.returncode == 0 else ""
    if not pub or not _WG_KEY_RE.match(pub):
        raise ValueError("Could not compute public key")
    return pub


@router.get("/api/users")
async def users_list(admin=Depends(require_admin)):
    stats = await _async_vpn_stats()
    db = get_all_users()
    result = []
    seen_ips = set()

    for u in stats:
        ip = u.get("ip")
        if not ip:
            continue
        seen_ips.add(ip)
        server_alias = u.get("server_alias") or "Неизвестно"

        db_data = db.get(ip, {})
        alias = db_data.get("alias") or u.get("db_alias") or "Новый пользователь"
        speed_limit = db_data.get("speed_limit") or u.get("speed_limit") or "max"
        paid = db_data.get("paid_until", "") or ""
        paid_display, days_left = _format_paid_status(paid)

        result.append({
            "ip": ip,
            "alias": alias,
            "server": server_alias,
            "online_emoji": u.get("online_emoji", "⚫"),
            "last_seen": u.get("last_seen", "Офлайн"),
            "downloaded": u.get("downloaded", "0 Б"),
            "uploaded": u.get("uploaded", "0 Б"),
            "total_bytes": u.get("total_bytes", 0),
            "speed_limit": speed_limit,
            "tg_id": db_data.get("tg_user_id"),
            "paid_until": paid,
            "paid_display": paid_display,
            "days_left": days_left,
            "handshake_ts": u.get("handshake_ts", 0),
            "endpoint": u.get("endpoint", "(none)"),
        })

    for ip, db_data in db.items():
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        server_alias = db_data.get("protocol") or "Неизвестно"
        paid = db_data.get("paid_until", "") or ""
        paid_display, days_left = _format_paid_status(paid)

        result.append({
            "ip": ip,
            "alias": db_data.get("alias") or "Новый пользователь",
            "server": server_alias,
            "online_emoji": "⚫",
            "last_seen": "Никогда",
            "downloaded": "0 Б",
            "uploaded": "0 Б",
            "total_bytes": 0,
            "speed_limit": db_data.get("speed_limit") or "max",
            "tg_id": db_data.get("tg_user_id"),
            "paid_until": paid,
            "paid_display": paid_display,
            "days_left": days_left,
            "handshake_ts": 0,
            "endpoint": "(none)",
        })
    return result


@router.get("/api/user/{ip}")
async def user_detail(ip: str, server: str = "", admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)
    user = get_user_by_ip(ip)
    stats = await _async_vpn_stats()
    stat = None
    if server:
        stat = next(
            (
                s for s in stats
                if s["ip"] == ip
                and (
                    s.get("server_alias") == server
                    or server in s.get("server_alias", "")
                    or s.get("server_alias", "") in server
                )
            ),
            None,
        )
    if not stat:
        stat = next((s for s in stats if s["ip"] == ip), None)
    if not user and not stat:
        raise HTTPException(status_code=404, detail="User not found")

    paid = (user["paid_until"] if user and "paid_until" in user.keys() else "") or ""
    paid_display, days_left = _format_paid_status(paid)

    return {
        "ip": ip,
        "alias": user["alias"] if user and "alias" in user.keys() else "",
        "server": server or (stat["server_alias"] if stat else (user["protocol"] if user and "protocol" in user.keys() else "")),
        "online_emoji": stat["online_emoji"] if stat else "⚫",
        "last_seen": stat["last_seen"] if stat else "Неизвестно",
        "downloaded": stat["downloaded"] if stat else "—",
        "uploaded": stat["uploaded"] if stat else "—",
        "speed_limit": user["speed_limit"] if user and "speed_limit" in user.keys() else "max",
        "tg_id": user["tg_user_id"] if user and "tg_user_id" in user.keys() else None,
        "paid_until": paid,
        "paid_display": paid_display,
        "days_left": days_left,
        "handshake_ts": stat.get("handshake_ts", 0) if stat else 0,
        "endpoint": stat.get("endpoint", "(none)") if stat else "(none)",
    }


@router.get("/api/user/{ip}/config")
async def get_user_conf_endpoint(ip: str, server: str = "", admin=Depends(require_admin)):
    """Возвращает выданный .conf файл абонента с учётом сервера (SE / RU)."""
    ip = _validate_ip_param(ip)
    user_row = get_user(ip)
    target_server = server or (user_row["protocol"] if user_row and "protocol" in user_row.keys() else "")
    user = dict(user_row) if user_row else {"alias": "Абонент", "protocol": target_server or "VPN"}

    conf_text = ""
    conf_dir = os.path.join(cfg.data_dir, "configs")

    if os.path.exists(conf_dir) and server:
        srv_key = "SE" if "SE" in server.upper() else ("RU" if "RU" in server.upper() else "")
        if srv_key:
            for fname in os.listdir(conf_dir):
                if fname.startswith(f"{ip}_") and srv_key in fname.upper() and fname.endswith(".conf"):
                    try:
                        with open(os.path.join(conf_dir, fname), encoding="utf-8") as f:
                            conf_text = f.read()
                            break
                    except Exception:
                        pass

    if not conf_text and not server and os.path.exists(conf_dir):
        for fname in os.listdir(conf_dir):
            if fname.startswith(f"{ip}_") and fname.endswith(".conf"):
                try:
                    with open(os.path.join(conf_dir, fname), encoding="utf-8") as f:
                        conf_text = f.read()
                        break
                except Exception:
                    pass

    if not conf_text:
        conf_text = get_user_config(ip)

    link = ""
    if conf_text:
        link = conf_to_amnezia_vpn_link(conf_text, user.get("alias", "Абонент"), target_server or user.get("protocol", "VPN"))

    qr_conf = _generate_qr_b64(conf_text) if conf_text else ""
    qr_link = _generate_qr_b64(link) if link else ""

    return {
        "ok": True,
        "has_config": bool(conf_text),
        "conf": conf_text or "",
        "link": link,
        "qr_conf": qr_conf,
        "qr_link": qr_link,
        "ip": ip,
        "alias": user.get("alias", "Абонент"),
        "protocol": target_server or user.get("protocol", ""),
    }


@router.post("/api/user/{ip}/config/regenerate")
async def regenerate_user_conf(ip: str, server: str = "", admin=Depends(require_admin)):
    """Перевыпускает ключи и конфиг для абонента на соответствующем сервере."""
    ip = _validate_ip_param(ip)
    user_row = get_user(ip)
    if not user_row:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    user = dict(user_row)

    target_cont = _resolve_target_container(server or user.get("protocol", ""))
    if not target_cont:
        raise HTTPException(status_code=400, detail="VPN server not found")

    def run_cmd(cmd_args: list[str]) -> str:
        res = run_vpn_cmd(target_cont, cmd_args, capture=True, timeout=15)
        if not res or res.returncode != 0:
            err = res.stderr.strip() if res and res.stderr else "timeout or connection failed"
            raise RuntimeError(f"Command failed on {target_cont.get('alias')}: {' '.join(cmd_args)} -> {err}")
        return res.stdout.strip()

    try:
        priv_key = run_cmd(["awg", "genkey"])
        pub_key = _compute_wg_pubkey(target_cont, priv_key)

        dump = run_cmd(["awg", "show", target_cont["iface"], "dump"])
        for line in dump.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) >= 4:
                old_pub = parts[0].strip()
                ips = [p.split("/")[0].strip() for p in parts[3].split(",")]
                if ip in ips and _WG_KEY_RE.match(old_pub):
                    run_cmd(["awg", "set", target_cont["iface"], "peer", old_pub, "remove"])
                    break

        awg_conf = run_cmd(["cat", f"/opt/amnezia/awg/{target_cont['iface']}.conf"])
        server_pub = ""
        pub_res = run_vpn_cmd(target_cont, ["cat", "/opt/amnezia/awg/wireguard_server_public_key.key"], capture=True, timeout=5)
        if pub_res and pub_res.returncode == 0 and pub_res.stdout.strip():
            server_pub = pub_res.stdout.strip()
        else:
            server_priv_m = re.search(r"PrivateKey\s*=\s*(\S+)", awg_conf)
            if server_priv_m:
                server_pub = _compute_wg_pubkey(target_cont, server_priv_m.group(1))
        if not server_pub:
            raise HTTPException(status_code=500, detail="Could not retrieve server public key")

        server_psk = None
        psk_res = run_vpn_cmd(target_cont, ["cat", "/opt/amnezia/awg/wireguard_psk.key"], capture=True, timeout=5)
        if psk_res and psk_res.returncode == 0 and psk_res.stdout.strip():
            server_psk = psk_res.stdout.strip()

        if server_psk:
            try:
                run_cmd(["awg", "set", target_cont["iface"], "peer", pub_key, "preshared-key", "/opt/amnezia/awg/wireguard_psk.key", "allowed-ips", f"{ip}/32"])
            except Exception:
                run_cmd(["awg", "set", target_cont["iface"], "peer", pub_key, "allowed-ips", f"{ip}/32"])
        else:
            run_cmd(["awg", "set", target_cont["iface"], "peer", pub_key, "allowed-ips", f"{ip}/32"])

        conf_file = f"/opt/amnezia/awg/{target_cont['iface']}.conf"
        run_cmd(["awg-quick", "save", conf_file])

        clean_host = _clean_host(target_cont["host"])
        new_conf = _build_client_conf(ip, priv_key, awg_conf, server_pub, clean_host, psk=server_psk)
        save_user_config(ip, new_conf)
        _save_conf_to_file(ip, user.get("alias", "client"), new_conf, target_cont.get("alias", ""))

        deep_link = conf_to_amnezia_vpn_link(new_conf, user.get("alias", "client"), target_cont.get("alias", "VPN"))
        qr_conf = _generate_qr_b64(new_conf)
        qr_link = _generate_qr_b64(deep_link)

        log_audit("REGENERATE_CONFIG", ip, f"server={target_cont.get('alias')}", admin["id"])
        return {
            "ok": True,
            "conf": new_conf,
            "link": deep_link,
            "qr_conf": qr_conf,
            "qr_link": qr_link,
            "ip": ip,
            "alias": user.get("alias"),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Ошибка перевыпуска конфига для {ip}: {e}")
        raise HTTPException(status_code=500, detail="Не удалось перевыпустить конфиг на сервере") from None


@router.post("/api/user/{ip}/speed")
async def set_speed(ip: str, payload: SpeedPayload, admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)
    if payload.speed not in cfg.allowed_speeds:
        raise HTTPException(status_code=400, detail="Invalid speed")
    user = get_user_by_ip(ip)
    server = user["protocol"] if user and "protocol" in user.keys() else ""
    apply_limit(ip, payload.speed, server)
    update_user_field(ip, "speed_limit", payload.speed)
    _invalidate_all_caches()
    log_audit("SET_SPEED", ip, f"speed={payload.speed},via=webapp", admin["id"])
    return {"ok": True}


@router.post("/api/user/{ip}/bind")
async def bind_user(ip: str, payload: BindPayload, admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)

    target_tg_id = payload.tg_id
    if payload.target_ip:
        target_ip_clean = _validate_ip_param(payload.target_ip)
        target_user = get_user_by_ip(target_ip_clean)
        if not target_user or not target_user["tg_user_id"]:
            raise HTTPException(status_code=400, detail="У выбранного абонента нет привязанного Telegram аккаунта")
        target_tg_id = target_user["tg_user_id"]
        if target_user["paid_until"]:
            update_user_field(ip, "paid_until", target_user["paid_until"])

    if not target_tg_id or target_tg_id <= 0:
        raise HTTPException(status_code=400, detail="Не указан TG ID или абонент для объединения")

    bind_tg_to_ip(ip, int(target_tg_id))
    try:
        remove_pending_tg_user(int(target_tg_id))
    except Exception:
        pass
    _invalidate_all_caches()
    log_audit("BIND", ip, f"tg_id={target_tg_id},via=webapp", admin["id"])
    return {"ok": True, "tg_id": target_tg_id}


@router.post("/api/user/{ip}/unbind")
async def unbind_user(ip: str, admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)
    update_user_field(ip, "tg_user_id", None)
    _invalidate_all_caches()
    log_audit("UNBIND", ip, "via=webapp", admin["id"])
    return {"ok": True}


@router.post("/api/user/{ip}/rename")
async def rename_user(ip: str, payload: RenamePayload, admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)
    clean = sanitize_alias(payload.alias)
    update_user_field(ip, "alias", clean)
    _invalidate_all_caches()
    log_audit("RENAME", ip, f"alias={clean},via=webapp", admin["id"])
    return {"ok": True, "alias": clean}


@router.post("/api/user/{ip}/extend")
async def extend_user(ip: str, payload: ExtendPayload, admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)

    if payload.lifetime:
        update_user_field(ip, "paid_until", "2099-12-31 23:59:59")
        user = get_user_by_ip(ip)
        if user and user["tg_user_id"]:
            clear_billing_notified(user["tg_user_id"])
        _invalidate_all_caches()
        log_audit("EXTEND", ip, "lifetime=true,via=webapp", admin["id"])
        return {"ok": True, "paid_until": "2099-12-31 23:59:59"}
    if payload.date:
        try:
            d = datetime.strptime(payload.date.strip(), "%Y-%m-%d")
            new_date = d.strftime("%Y-%m-%d 23:59:59")
            update_user_field(ip, "paid_until", new_date)
            user = get_user_by_ip(ip)
            if user and user["tg_user_id"]:
                clear_billing_notified(user["tg_user_id"])
            _invalidate_all_caches()
            log_audit("EXTEND", ip, f"exact_date={new_date},via=webapp", admin["id"])
            return {"ok": True, "paid_until": new_date}
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date format") from None

    new_date = extend_paid_until(ip, payload.days)
    _invalidate_all_caches()
    log_audit("EXTEND", ip, f"days={payload.days},new={new_date},via=webapp", admin["id"])
    return {"ok": True, "paid_until": new_date}


@router.post("/api/users/sync")
async def sync_users(admin=Depends(require_admin)):
    res = sync_db_with_vpn_peers()
    auto_apply_qos()
    _invalidate_all_caches()
    log_audit("SYNC_PEERS", None, f"added={res.get('added', 0)},cleaned={res.get('cleaned', 0)}", admin["id"])
    return {
        "ok": True,
        "added": res.get("added", 0),
        "cleaned": res.get("cleaned", 0),
        "total": res.get("total_active", res.get("total", 0)),
    }


@router.post("/api/users/bulk")
async def users_bulk_action(payload: BulkActionPayload, admin=Depends(require_admin)):
    success = 0
    errors = 0

    if payload.action == "message":
        text = str(payload.data.get("text", "")).strip()
        if not text or len(text) > 4000:
            raise HTTPException(status_code=400, detail="Текст сообщения должен быть от 1 до 4000 символов")
        bot = telebot.TeleBot(cfg.token)
        seen_tg = set()
        for raw_ip in payload.ips:
            clean_ip = raw_ip.replace("-", ".").strip()
            if not validate_vpn_ip(clean_ip):
                errors += 1
                continue
            user = get_user_by_ip(clean_ip)
            tid = user["tg_user_id"] if user and user["tg_user_id"] else None
            if tid and tid not in seen_tg:
                seen_tg.add(tid)
                try:
                    bot.send_message(tid, text)
                    success += 1
                except Exception:
                    errors += 1
            elif not tid:
                errors += 1

        log_audit("BULK_MSG", None, f"to {len(payload.ips)} users,ok={success}", admin["id"])
        return {"ok": True, "msg": f"Успешно: {success}, Ошибок: {errors}"}

    if payload.action == "speed":
        speed = str(payload.data.get("speed", "max")).strip()
        if speed not in cfg.allowed_speeds:
            raise HTTPException(status_code=400, detail="Invalid speed")

    for raw_ip in payload.ips:
        clean_ip = raw_ip.replace("-", ".").strip()
        if not validate_vpn_ip(clean_ip):
            errors += 1
            continue
        try:
            if payload.action == "extend":
                days = int(payload.data.get("days", 0))
                if not (-9999 <= days <= 3650):
                    errors += 1
                    continue
                if days == 0:
                    update_user_field(clean_ip, "paid_until", "2099-12-31 23:59:59")
                    user = get_user_by_ip(clean_ip)
                    if user and user["tg_user_id"]:
                        clear_billing_notified(user["tg_user_id"])
                else:
                    extend_paid_until(clean_ip, days)
                success += 1
            elif payload.action == "delete":
                user = get_user_by_ip(clean_ip)
                server = user["protocol"] if user and "protocol" in user.keys() else ""
                delete_peer(clean_ip, server)
                _delete_conf_files(clean_ip, server)
                delete_user(clean_ip)
                success += 1
            elif payload.action == "speed":
                speed = str(payload.data.get("speed", "max")).strip()
                user = get_user_by_ip(clean_ip)
                server = user["protocol"] if user and "protocol" in user.keys() else ""
                update_user_field(clean_ip, "speed_limit", speed)
                apply_limit(clean_ip, speed, server)
                success += 1
        except Exception:
            errors += 1

    _invalidate_all_caches()
    log_audit("BULK_ACTION", None, f"Action '{payload.action}' on {len(payload.ips)} users (ok={success},err={errors})", admin["id"])
    return {"ok": True, "msg": f"Выполнено: {success}, Ошибок: {errors}"}


@router.post("/api/user/{ip}/delete")
async def delete_user_endpoint(ip: str, server: str = "", admin=Depends(require_admin)):
    ip = _validate_ip_param(ip)
    user = get_user_by_ip(ip)
    target_server = server or (user["protocol"] if user and "protocol" in user.keys() else "")
    delete_peer(ip, target_server)
    _delete_conf_files(ip, target_server)
    delete_user(ip)
    _invalidate_all_caches()
    log_audit("DELETE_PEER", ip, f"server={target_server},via=webapp", admin["id"])
    return {"ok": True}


@router.get("/api/vpn_containers")
async def get_vpn_containers(admin=Depends(require_admin)):
    return [c for c in cfg.vpn_containers if c.get("name")]


@router.post("/api/user/create")
async def create_user(payload: CreateUserPayload, admin=Depends(require_admin)):
    target_cont = _resolve_target_container(payload.server_alias, payload.server_name)
    if not target_cont:
        raise HTTPException(status_code=400, detail="Server not found")

    def run_cmd(cmd_args: list[str]) -> str:
        res = run_vpn_cmd(target_cont, cmd_args, capture=True, timeout=15)
        if not res or res.returncode != 0:
            err = res.stderr.strip() if res and res.stderr else "timeout or connection failed"
            raise RuntimeError(f"Command failed on {target_cont.get('alias')}: {' '.join(cmd_args)} -> {err}")
        return res.stdout.strip()

    try:
        priv_key = run_cmd(["awg", "genkey"])
        pub_key = _compute_wg_pubkey(target_cont, priv_key)
    except Exception as e:
        logger.error(f"Error generating keys for peer: {e}")
        raise HTTPException(status_code=500, detail="Не удалось сгенерировать ключи на VPN-сервере") from None

    try:
        used_ips = set()
        try:
            db_all = get_all_users()
            used_ips.update(db_all.keys())
        except Exception as e:
            logger.debug(f"Could not read db users for IP allocation: {e}")

        awg_conf = run_cmd(["cat", f"/opt/amnezia/awg/{target_cont['iface']}.conf"])
        server_addr_match = re.search(r"Address\s*=\s*([0-9\.]+)/", awg_conf)
        if not server_addr_match:
            raise HTTPException(status_code=500, detail="Could not find server subnet address")
        server_ip = server_addr_match.group(1)
        base_ip = ".".join(server_ip.split(".")[:3])

        dump = run_cmd(["awg", "show", target_cont["iface"], "dump"])
        for line in dump.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) >= 4:
                for ip_str in parts[3].split(","):
                    ip_clean = ip_str.split("/")[0].strip()
                    if ip_clean and ip_clean != "(none)":
                        used_ips.add(ip_clean)

        new_ip = None
        for i in range(2, 254):
            test_ip = f"{base_ip}.{i}"
            if test_ip != server_ip and test_ip not in used_ips:
                new_ip = test_ip
                break

        if not new_ip:
            raise HTTPException(status_code=500, detail="No free IPs in subnet")

        server_psk = None
        psk_res = run_vpn_cmd(target_cont, ["cat", "/opt/amnezia/awg/wireguard_psk.key"], capture=True, timeout=5)
        if psk_res and psk_res.returncode == 0 and psk_res.stdout.strip():
            server_psk = psk_res.stdout.strip()

        if server_psk:
            try:
                run_cmd(["awg", "set", target_cont["iface"], "peer", pub_key, "preshared-key", "/opt/amnezia/awg/wireguard_psk.key", "allowed-ips", f"{new_ip}/32"])
            except Exception:
                run_cmd(["awg", "set", target_cont["iface"], "peer", pub_key, "allowed-ips", f"{new_ip}/32"])
        else:
            run_cmd(["awg", "set", target_cont["iface"], "peer", pub_key, "allowed-ips", f"{new_ip}/32"])

        conf_file = f"/opt/amnezia/awg/{target_cont['iface']}.conf"
        run_cmd(["awg-quick", "save", conf_file])

        server_pub = ""
        pub_res = run_vpn_cmd(target_cont, ["cat", "/opt/amnezia/awg/wireguard_server_public_key.key"], capture=True, timeout=5)
        if pub_res and pub_res.returncode == 0 and pub_res.stdout.strip():
            server_pub = pub_res.stdout.strip()
        else:
            server_priv_m = re.search(r"PrivateKey\s*=\s*(\S+)", awg_conf)
            if server_priv_m:
                server_pub = _compute_wg_pubkey(target_cont, server_priv_m.group(1))
        if not server_pub:
            raise HTTPException(status_code=500, detail="Could not retrieve server public key")

        clean_host = _clean_host(target_cont["host"])
        raw_alias = sanitize_alias(payload.alias)
        user_alias = raw_alias if raw_alias != "Без имени" else f"Абонент {new_ip.split('.')[-1]}"
        srv_alias = target_cont.get("alias", payload.server_alias)

        update_user_field(new_ip, "alias", user_alias)
        update_user_field(new_ip, "protocol", srv_alias)
        update_user_field(new_ip, "speed_limit", "max")
        if payload.tg_id:
            bind_tg_to_ip(new_ip, payload.tg_id)
            try:
                remove_pending_tg_user(payload.tg_id)
            except Exception:
                pass
        if payload.days > 0:
            extend_paid_until(new_ip, payload.days)

        client_conf_text = _build_client_conf(new_ip, priv_key, awg_conf, server_pub, clean_host, psk=server_psk)
        save_user_config(new_ip, client_conf_text)
        _save_conf_to_file(new_ip, user_alias, client_conf_text, srv_alias)
        _invalidate_all_caches()

        deep_link = conf_to_amnezia_vpn_link(client_conf_text, user_alias, srv_alias)
        qr_conf = _generate_qr_b64(client_conf_text)
        qr_link = _generate_qr_b64(deep_link)

        log_audit("CREATE_USER", new_ip, f"alias={user_alias},server={srv_alias},days={payload.days}", admin["id"])
        return {
            "ok": True,
            "link": deep_link,
            "conf": client_conf_text,
            "qr_conf": qr_conf,
            "qr_link": qr_link,
            "ip": new_ip,
            "alias": user_alias,
            "server": srv_alias,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error creating user: {e}")
        raise HTTPException(status_code=500, detail="Не удалось создать профиль на VPN-сервере") from None
