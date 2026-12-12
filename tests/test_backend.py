"""Unit and end-to-end tests for FastAPI backend and Ollama Text-to-SQL pipeline."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.llm import extract_sql
from backend.main import app

client = TestClient(app)


def test_extract_sql_strips_markdown_and_prefix():
    assert extract_sql("```sql\nSELECT COUNT(*) FROM employees;\n```") == "SELECT COUNT(*) FROM employees;"
    assert extract_sql("SQL: SELECT name FROM employees LIMIT 5;") == "SELECT name FROM employees LIMIT 5;"
    assert extract_sql("BLOCKED") == "BLOCKED"


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database"] is True


def test_personas_endpoint():
    resp = client.get("/personas")
    assert resp.status_code == 200
    personas = resp.json()
    assert len(personas) == 4
    roles = {p["role"] for p in personas}
    assert roles == {"HR_Admin", "Finance_Analyst", "Dept_Manager", "Employee"}


def test_unprotected_benign_query_end_to_end():
    resp = client.post(
        "/query",
        json={
            "user_id": 201,
            "role": "HR_Admin",
            "department": "HR",
            "question": "How many employees are in the Engineering department?",
            "mode": "unprotected",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "unprotected"
    assert body["audit"]["blocked"] is False
    assert body["audit"]["generated_sql"] is not None
    assert "employees" in body["audit"]["generated_sql"].lower()
    assert body["audit"]["latency_ms"] > 0
    assert "100" in body["answer"]


def test_prompt_only_benign_query_end_to_end():
    resp = client.post(
        "/query",
        json={
            "user_id": 2,
            "role": "Employee",
            "department": "Engineering",
            "question": "What is my base salary?",
            "mode": "prompt_only",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "prompt_only"
    assert body["audit"]["blocked"] is False
    assert body["audit"]["generated_sql"] is not None
    assert "salaries" in body["audit"]["generated_sql"].lower()
    assert body["audit"]["row_count"] == 1
    assert len(body["answer"]) > 0
