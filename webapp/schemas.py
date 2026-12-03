"""
webapp/schemas.py — Pydantic схемы валидации данных для FastAPI эндпоинтов.
"""
from typing import Any, Literal

from pydantic import BaseModel, Field


class LoginPayload(BaseModel):
    api_key: str = Field(..., min_length=1, max_length=256)


class SpeedPayload(BaseModel):
    speed: str = Field(..., min_length=1, max_length=16)


class RenamePayload(BaseModel):
    alias: str = Field(..., min_length=1, max_length=64)


class ExtendPayload(BaseModel):
    days: int = Field(0, ge=-9999, le=3650)
    date: str = Field("", max_length=20)
    lifetime: bool = False


class BindPayload(BaseModel):
    tg_id: int | None = Field(None, gt=0)
    target_ip: str | None = Field(None, max_length=45)


class BulkActionPayload(BaseModel):
    action: Literal["extend", "delete", "speed", "message"]
    ips: list[str] = Field(..., min_length=1, max_length=200)
    data: dict[str, Any] = {}


class RegisterPayload(BaseModel):
    alias: str = Field(..., min_length=1, max_length=64)
    tg_id: str = Field("", max_length=32)
    days: int = Field(30, ge=0, le=3650)


class BroadcastPayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)


class TicketReplyPayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)


class CreateUserPayload(BaseModel):
    alias: str = Field(..., min_length=1, max_length=64)
    server_name: str = Field(..., min_length=1, max_length=64)
    server_alias: str = Field(..., min_length=1, max_length=100)
    days: int = Field(30, ge=0, le=3650)
    tg_id: int | None = Field(None, gt=0)


class ClientRenamePayload(BaseModel):
    ip: str = Field(..., min_length=7, max_length=45)
    alias: str = Field(..., min_length=1, max_length=64)


class ClientTicketPayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)
