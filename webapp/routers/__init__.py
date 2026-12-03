"""
webapp/routers — Модульные роутеры FastAPI для WebApp админ-панели.
"""
from .auth import router as auth_router
from .broadcast import router as broadcast_router
from .client import router as client_router
from .dashboard import router as dashboard_router
from .servers import router as servers_router
from .settings import router as settings_router
from .subscribers import router as subscribers_router
from .tickets import router as tickets_router
from .waiting_room import router as waiting_room_router

__all__ = [
    "auth_router",
    "broadcast_router",
    "client_router",
    "dashboard_router",
    "servers_router",
    "settings_router",
    "subscribers_router",
    "tickets_router",
    "waiting_room_router",
]
