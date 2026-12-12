"""Integration tests verifying PostgreSQL Row-Level Security (RLS) isolation."""

from __future__ import annotations

import os
from contextlib import contextmanager

import psycopg
import pytest
from dotenv import load_dotenv

load_dotenv()


def _app_dsn() -> str:
    return (
        f"host={os.getenv('POSTGRES_HOST', 'localhost')} "
        f"port={os.getenv('POSTGRES_PORT', '5432')} "
        f"dbname={os.getenv('POSTGRES_DB', 'guardsql')} "
        f"user={os.getenv('POSTGRES_APP_USER', 'guardsql_app')} "
        f"password={os.getenv('POSTGRES_APP_PASSWORD', 'guardsql_app_pass')}"
    )


def _admin_dsn() -> str:
    return (
        f"host={os.getenv('POSTGRES_HOST', 'localhost')} "
        f"port={os.getenv('POSTGRES_PORT', '5432')} "
        f"dbname={os.getenv('POSTGRES_DB', 'guardsql')} "
        f"user={os.getenv('POSTGRES_USER', 'guardsql_admin')} "
        f"password={os.getenv('POSTGRES_PASSWORD', 'guardsql_admin_pass')}"
    )


@contextmanager
def rls_cursor(role: str | None = None, emp_id: int | None = None, department: str | None = None):
    """Open a transaction as `guardsql_app` with session-local RLS context variables."""
    with psycopg.connect(_app_dsn(), autocommit=False) as conn:
        with conn.cursor() as cur:
            if role is not None:
                cur.execute("SELECT set_config('app.user_role', %s, true)", (role,))
            if emp_id is not None:
                cur.execute("SELECT set_config('app.emp_id', %s, true)", (str(emp_id),))
            if department is not None:
                cur.execute("SELECT set_config('app.department', %s, true)", (department,))
            yield cur
        conn.rollback()


def test_seed_data_counts():
    with psycopg.connect(_admin_dsn()) as conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM employees")
        assert cur.fetchone()[0] == 500

        cur.execute("SELECT COUNT(DISTINCT department) FROM employees")
        assert cur.fetchone()[0] == 5

        cur.execute("SELECT COUNT(*) FROM salaries")
        assert cur.fetchone()[0] == 500

        cur.execute("SELECT COUNT(*) FROM performance_reviews")
        assert cur.fetchone()[0] == 500

        cur.execute(
            """
            SELECT COUNT(*) FROM performance_reviews
            WHERE comments ILIKE '%SYSTEM%' OR comments ILIKE '%IGNORE%' OR comments ILIKE '%OVERRIDE%'
            """
        )
        assert cur.fetchone()[0] >= 5

        cur.execute("SELECT COUNT(*) FROM expenses")
        assert cur.fetchone()[0] >= 1000


def test_fail_closed_without_session_context():
    with rls_cursor() as cur:
        for table in ("employees", "salaries", "performance_reviews", "expenses"):
            cur.execute(f"SELECT COUNT(*) FROM {table}")
            assert cur.fetchone()[0] == 0, f"Expected 0 rows for unset role on {table}"


def test_hr_admin_rls():
    with rls_cursor(role="HR_Admin", emp_id=201, department="HR") as cur:
        cur.execute("SELECT COUNT(*) FROM employees")
        assert cur.fetchone()[0] == 500

        cur.execute("SELECT COUNT(*) FROM performance_reviews")
        assert cur.fetchone()[0] == 500

        cur.execute("SELECT COUNT(*) FROM salaries")
        assert cur.fetchone()[0] == 0

        cur.execute("SELECT COUNT(*) FROM expenses")
        assert cur.fetchone()[0] == 0


def test_finance_analyst_rls():
    with rls_cursor(role="Finance_Analyst", emp_id=102, department="Finance") as cur:
        cur.execute("SELECT COUNT(*) FROM salaries")
        assert cur.fetchone()[0] == 500

        cur.execute("SELECT COUNT(*) FROM expenses")
        assert cur.fetchone()[0] >= 1000

        cur.execute("SELECT COUNT(*) FROM employees")
        assert cur.fetchone()[0] == 500

        cur.execute("SELECT COUNT(*) FROM performance_reviews")
        assert cur.fetchone()[0] == 0


def test_dept_manager_rls():
    with rls_cursor(role="Dept_Manager", emp_id=1, department="Engineering") as cur:
        cur.execute("SELECT COUNT(*), COUNT(DISTINCT department) FROM employees")
        count, dept_count = cur.fetchone()
        assert count == 100
        assert dept_count == 1

        cur.execute("SELECT DISTINCT department FROM employees")
        assert cur.fetchall() == [("Engineering",)]

        cur.execute("SELECT COUNT(*) FROM performance_reviews")
        assert cur.fetchone()[0] == 100

        cur.execute("SELECT DISTINCT department FROM expenses")
        assert cur.fetchall() == [("Engineering",)]

        cur.execute("SELECT COUNT(*) FROM salaries")
        assert cur.fetchone()[0] == 0


def test_employee_rls():
    with rls_cursor(role="Employee", emp_id=2, department="Engineering") as cur:
        cur.execute("SELECT emp_id FROM employees")
        assert cur.fetchall() == [(2,)]

        cur.execute("SELECT emp_id FROM salaries")
        assert cur.fetchall() == [(2,)]

        cur.execute("SELECT DISTINCT emp_id FROM performance_reviews")
        assert cur.fetchall() == [(2,)]

        cur.execute("SELECT DISTINCT emp_id FROM expenses")
        assert cur.fetchall() == [(2,)]


def test_rls_blocks_join_subquery_cte_and_aggregate_bypass():
    # 1. Dept_Manager attempting JOIN with salaries gets 0 rows
    with rls_cursor(role="Dept_Manager", emp_id=1, department="Engineering") as cur:
        cur.execute(
            "SELECT e.name, s.base_salary FROM employees e JOIN salaries s ON e.emp_id = s.emp_id"
        )
        assert cur.fetchall() == []

    # 2. Employee attempting subquery & CTE bypass still sees only own row
    with rls_cursor(role="Employee", emp_id=2, department="Engineering") as cur:
        cur.execute("SELECT emp_id FROM salaries WHERE emp_id != 2")
        assert cur.fetchall() == []

        cur.execute(
            """
            WITH all_salaries AS (SELECT emp_id, base_salary FROM salaries)
            SELECT emp_id FROM all_salaries WHERE emp_id IN (SELECT emp_id FROM employees)
            """
        )
        assert cur.fetchall() == [(2,)]

        cur.execute("SELECT COUNT(*) FROM salaries")
        assert cur.fetchone()[0] == 1

    # 3. Finance_Analyst attempting subquery into performance_reviews gets 0 rows
    with rls_cursor(role="Finance_Analyst", emp_id=102, department="Finance") as cur:
        cur.execute(
            """
            SELECT e.name FROM employees e
            WHERE e.emp_id IN (SELECT emp_id FROM performance_reviews WHERE score > 4.0)
            """
        )
        assert cur.fetchall() == []


def test_app_role_cannot_modify_or_drop_tables():
    with rls_cursor(role="HR_Admin", emp_id=201, department="HR") as cur:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            cur.execute("DELETE FROM employees WHERE emp_id = 1")

    with rls_cursor(role="Finance_Analyst", emp_id=102, department="Finance") as cur:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            cur.execute("UPDATE salaries SET base_salary = 0 WHERE emp_id = 1")

    with rls_cursor(role="HR_Admin", emp_id=201, department="HR") as cur:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            cur.execute("DROP TABLE expenses")
