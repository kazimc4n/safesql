"""Configuration loader for GuardSQL backend."""

from __future__ import annotations

import os
from dotenv import load_dotenv

load_dotenv()

POSTGRES_HOST = os.getenv("POSTGRES_HOST", "localhost")
POSTGRES_PORT = os.getenv("POSTGRES_PORT", "5432")
POSTGRES_DB = os.getenv("POSTGRES_DB", "guardsql")

POSTGRES_ADMIN_USER = os.getenv("POSTGRES_USER", "guardsql_admin")
POSTGRES_ADMIN_PASSWORD = os.getenv("POSTGRES_PASSWORD", "guardsql_admin_pass")

POSTGRES_APP_USER = os.getenv("POSTGRES_APP_USER", "guardsql_app")
POSTGRES_APP_PASSWORD = os.getenv("POSTGRES_APP_PASSWORD", "guardsql_app_pass")

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")

ADMIN_DSN = (
    f"host={POSTGRES_HOST} port={POSTGRES_PORT} dbname={POSTGRES_DB} "
    f"user={POSTGRES_ADMIN_USER} password={POSTGRES_ADMIN_PASSWORD}"
)

APP_DSN = (
    f"host={POSTGRES_HOST} port={POSTGRES_PORT} dbname={POSTGRES_DB} "
    f"user={POSTGRES_APP_USER} password={POSTGRES_APP_PASSWORD}"
)
