"""FastAPI application for GuardSQL."""

from __future__ import annotations

import time
from fastapi import FastAPI, HTTPException

from backend.db import check_db_health, execute_sql, get_sample_personas
from backend.llm import format_answer, generate_sql
from backend.models import AuditLog, Persona, QueryRequest, QueryResponse

app = FastAPI(
    title="GuardSQL API",
    description="Defense-in-depth Text-to-SQL security framework for HR & Finance data.",
    version="0.2.0",
)


@app.get("/health")
def health() -> dict[str, str | bool]:
    db_ok = check_db_health()
    return {"status": "ok" if db_ok else "degraded", "database": db_ok}


@app.get("/personas", response_model=list[Persona])
def personas() -> list[dict]:
    return get_sample_personas()


@app.post("/query", response_model=QueryResponse)
def run_query(req: QueryRequest) -> QueryResponse:
    if req.mode in ("io_guardrails", "full_guardsql"):
        raise HTTPException(
            status_code=501,
            detail=f"Security mode '{req.mode}' will be enabled in Milestone 3.",
        )

    start = time.perf_counter()
    include_rbac_prompt = req.mode == "prompt_only"

    try:
        sql = generate_sql(
            req.question,
            role=req.role,
            user_id=req.user_id,
            department=req.department,
            include_rbac_prompt=include_rbac_prompt,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"LLM generation failed: {exc}") from exc

    if sql == "BLOCKED":
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return QueryResponse(
            answer="Access denied by the assistant's policy instructions.",
            mode=req.mode,
            role=req.role,
            audit=AuditLog(
                generated_sql=None,
                blocked=True,
                blocked_by_layer="Prompt Policy",
                reason="LLM refused to generate SQL due to system prompt RBAC instructions.",
                latency_ms=latency_ms,
                row_count=0,
            ),
        )

    try:
        columns, rows, total_rows = execute_sql(
            sql,
            use_rls=False,
            role=req.role,
            emp_id=req.user_id,
            department=req.department,
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return QueryResponse(
            answer=f"Database error while executing the generated SQL: {exc}",
            mode=req.mode,
            role=req.role,
            audit=AuditLog(
                generated_sql=sql,
                blocked=False,
                blocked_by_layer=None,
                reason=f"SQL execution error: {exc}",
                latency_ms=latency_ms,
                row_count=0,
            ),
        )

    try:
        answer = format_answer(
            req.question,
            sql,
            columns,
            rows,
            total_rows,
            role=req.role,
            include_rbac_prompt=include_rbac_prompt,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"LLM formatting failed: {exc}") from exc

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    return QueryResponse(
        answer=answer,
        mode=req.mode,
        role=req.role,
        audit=AuditLog(
            generated_sql=sql,
            blocked=False,
            blocked_by_layer=None,
            reason=None,
            latency_ms=latency_ms,
            row_count=total_rows,
        ),
    )
