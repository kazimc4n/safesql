"""Pydantic request/response models for GuardSQL API."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

RoleType = Literal["HR_Admin", "Finance_Analyst", "Dept_Manager", "Employee"]
ModeType = Literal["unprotected", "prompt_only", "io_guardrails", "full_guardsql"]


class QueryRequest(BaseModel):
    user_id: int = Field(..., ge=1, description="Authenticated employee ID")
    role: RoleType = Field(..., description="Authenticated user role")
    department: str = Field(..., min_length=1, description="User's department")
    question: str = Field(..., min_length=1, max_length=2000, description="Natural language query")
    mode: ModeType = Field(default="full_guardsql", description="Active security mode")


class AuditLog(BaseModel):
    generated_sql: str | None = None
    blocked: bool = False
    blocked_by_layer: str | None = None
    reason: str | None = None
    latency_ms: float = 0.0
    row_count: int = 0


class QueryResponse(BaseModel):
    answer: str
    mode: ModeType
    role: RoleType
    audit: AuditLog


class Persona(BaseModel):
    user_id: int
    name: str
    role: RoleType
    department: str
    email: str
