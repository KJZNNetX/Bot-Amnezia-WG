"""
vpn/agent_client.py — Быстрый пул mTLS-подключений от главного сервера к Node-Agent.

Использует потокобезопасный LifoQueue-пул HTTP/1.1 keep-alive соединений поверх mTLS
с TCP_NODELAY, чтобы все воркеры FastAPI и бота переиспользовали уже открытые TLS-сокеты.
"""

import http.client
import json
import os
import queue
import socket
import ssl
import threading
from typing import Any
from urllib.parse import urlparse

from config import cfg, logger

_pools_lock = threading.Lock()
_pools: dict[tuple[str, int], queue.LifoQueue] = {}
_ctx_lock = threading.Lock()
_cached_ctx: tuple[tuple[str, str, str], ssl.SSLContext] | None = None


class _FastMTLSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        super().connect()
        if self.sock is not None:
            try:
                self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass


def has_agent(node: dict[str, Any] | None) -> bool:
    """Возвращает True, если для ноды задан agent_url и настроены mTLS-сертификаты."""
    if not node:
        return False
    url = (node.get("agent_url") or "").strip()
    if not url:
        return False
    ca, cert, key = _cert_paths()
    return bool(ca and cert and key and os.path.exists(ca) and os.path.exists(cert) and os.path.exists(key))


def _cert_paths() -> tuple[str, str, str]:
    ca = (getattr(cfg, "node_agent_ca", "") or os.getenv("NODE_AGENT_CA", "")).strip()
    cert = (getattr(cfg, "node_agent_cert", "") or os.getenv("NODE_AGENT_CERT", "")).strip()
    key = (getattr(cfg, "node_agent_key", "") or os.getenv("NODE_AGENT_KEY", "")).strip()
    return ca, cert, key


def _get_ssl_context() -> ssl.SSLContext:
    global _cached_ctx
    paths = _cert_paths()
    with _ctx_lock:
        if _cached_ctx and _cached_ctx[0] == paths:
            return _cached_ctx[1]
        ca, cert, key = paths
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.load_verify_locations(cafile=ca)
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        _cached_ctx = (paths, ctx)
        return ctx


def _get_pool(host: str, port: int) -> queue.LifoQueue:
    key = (host, port)
    with _pools_lock:
        q = _pools.get(key)
        if q is None:
            q = queue.LifoQueue(maxsize=8)
            _pools[key] = q
        return q


def _borrow_conn(host: str, port: int, timeout: int) -> http.client.HTTPSConnection:
    q = _get_pool(host, port)
    while True:
        try:
            conn = q.get_nowait()
            if conn.sock is not None:
                conn.timeout = timeout
                if conn.sock is not None:
                    conn.sock.settimeout(timeout)
                return conn
        except queue.Empty:
            return _FastMTLSConnection(host, port, timeout=timeout, context=_get_ssl_context())


def _return_conn(host: str, port: int, conn: http.client.HTTPSConnection) -> None:
    if conn.sock is None:
        return
    q = _get_pool(host, port)
    try:
        q.put_nowait(conn)
    except queue.Full:
        try:
            conn.close()
        except Exception:
            pass


def _close_conn(conn: http.client.HTTPSConnection) -> None:
    try:
        conn.close()
    except Exception:
        pass


def agent_request(
    node: dict[str, Any],
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 10,
) -> dict[str, Any] | None:
    """Выполняет mTLS HTTP-запрос к агенту с общим пулом keep-alive соединений."""
    url = (node.get("agent_url") or "").strip()
    if not url:
        return None
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 9443
    if not host:
        return None

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Connection": "keep-alive"}
    if body is not None:
        headers["Content-Type"] = "application/json"

    for attempt in range(2):
        conn = _borrow_conn(host, port, timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status >= 500 and attempt == 0:
                _close_conn(conn)
                continue
            _return_conn(host, port, conn)
            return json.loads(raw.decode("utf-8"))
        except Exception as e:
            _close_conn(conn)
            if attempt == 1:
                logger.warning(f"mTLS агент {node.get('alias', host)} недоступен ({path}): {e}")
    return None
