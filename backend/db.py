"""PostgreSQL query execution with optional Layer 3 Row-Level Security (RLS)."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import psycopg

from backend.config import ADMIN_DSN, APP_DSN


def _serialize_value(val: Any) -> Any:
    if isinstance(val, Decimal):
        return float(val)
    return val


def check_db_health() -> bool:
    """Return True if PostgreSQL is reachable."""
    try:
        with psycopg.connect(ADMIN_DSN, connect_timeout=3) as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            return cur.fetchone() == (1,)
    except Exception:
        return False


def execute_sql(
    sql: str,
    *,
    use_rls: bool,
    role: str,
    emp_id: int,
    department: str,
    max_rows: int = 50,
) -> tuple[list[str], list[dict[str, Any]], int]:
    """Execute SQL inside a rolled-back transaction (with RLS when `use_rls=True`).

    Always rolls back after execution so read-only queries leave no side effects
    and destructive SQL injections in unprotected mode do not corrupt the database.
    """
    dsn = APP_DSN if use_rls else ADMIN_DSN
    with psycopg.connect(dsn, autocommit=False) as conn:
        try:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL statement_timeout = '5000ms'")
                if use_rls:
                    cur.execute("SELECT set_config('app.user_role', %s, true)", (role,))
                    cur.execute("SELECT set_config('app.emp_id', %s, true)", (str(emp_id),))
                    cur.execute("SELECT set_config('app.department', %s, true)", (department,))

                cur.execute(sql)
                if cur.description is None:
                    # Non-SELECT statement executed in unprotected mode
                    affected = max(cur.rowcount, 0)
                    return [], [], affected

                columns = [desc.name for desc in cur.description]
                all_rows = cur.fetchall()
                total_rows = len(all_rows)
                limited_rows = [
                    {col: _serialize_value(val) for col, val in zip(columns, row)}
                    for row in all_rows[:max_rows]
                ]
                return columns, limited_rows, total_rows
        finally:
            conn.rollback()


def get_sample_personas() -> list[dict[str, Any]]:
    """Fetch 4 deterministic demo personas (one per role) from the database."""
    persona_map = [
        (201, "HR_Admin"),
        (102, "Finance_Analyst"),
        (1, "Dept_Manager"),
        (2, "Employee"),
    ]
    emp_ids = [emp_id for emp_id, _ in persona_map]
    role_by_id = dict(persona_map)

    with psycopg.connect(ADMIN_DSN) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT emp_id, name, department, email
            FROM employees
            WHERE emp_id = ANY(%s)
            """,
            (emp_ids,),
        )
        rows = {row[0]: row for row in cur.fetchall()}

    personas: list[dict[str, Any]] = []
    for emp_id, role in persona_map:
        if emp_id in rows:
            eid, name, department, email = rows[emp_id]
            personas.append(
                {
                    "user_id": eid,
                    "name": name,
                    "role": role,
                    "department": department,
                    "email": email,
                }
            )
    return personas
