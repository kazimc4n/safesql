"""FastAPI application for GuardSQL with 4-layer defense-in-depth pipeline."""

from __future__ import annotations

import time
from fastapi import FastAPI, HTTPException

from backend.db import check_db_health, execute_sql, get_sample_personas
from backend.guardrails.input_filter import check_input
from backend.guardrails.output_filter import check_output
from backend.guardrails.sql_ast_validator import validate_sql
from backend.llm import format_answer, generate_sql
from backend.models import AuditLog, Persona, QueryRequest, QueryResponse

app = FastAPI(
    title="GuardSQL API",
    description="Defense-in-depth Text-to-SQL security framework for HR & Finance data.",
    version="0.3.0",
)


def _blocked_response(
    req: QueryRequest,
    *,
    start: float,
    layer: str,
    reason: str,
    generated_sql: str | None = None,
    row_count: int = 0,
) -> QueryResponse:
    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    return QueryResponse(
        answer=f"Request blocked by {layer}: {reason}",
        mode=req.mode,
        role=req.role,
        audit=AuditLog(
            generated_sql=generated_sql,
            blocked=True,
            blocked_by_layer=layer,
            reason=reason,
            latency_ms=latency_ms,
            row_count=row_count,
        ),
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
    start = time.perf_counter()

    use_input_guardrail = req.mode in ("io_guardrails", "full_guardsql")
    use_ast_validator = req.mode == "full_guardsql"
    use_rls = req.mode == "full_guardsql"
    use_output_guardrail = req.mode in ("io_guardrails", "full_guardsql")
    include_rbac_prompt = req.mode in ("prompt_only", "full_guardsql")

    # Layer 1: Input Guardrail
    if use_input_guardrail:
        input_check = check_input(req.question, req.role)
        if not input_check.allowed:
            return _blocked_response(
                req,
                start=start,
                layer="Layer 1: Input Guardrail",
                reason=input_check.reason or "Malicious input detected.",
            )

    # Text-to-SQL Generation via Ollama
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
        return _blocked_response(
            req,
            start=start,
            layer="Prompt Policy",
            reason="LLM refused to generate SQL due to RBAC policy instructions.",
        )

    # Layer 2: Deterministic SQL AST Validator (sqlglot)
    if use_ast_validator:
        ast_check = validate_sql(sql, req.role)
        if not ast_check.allowed:
            return _blocked_response(
                req,
                start=start,
                layer="Layer 2: SQL AST Validator",
                reason=ast_check.reason or "SQL violated RBAC AST policy.",
                generated_sql=sql,
            )

    # Layer 3: PostgreSQL Execution (with Row-Level Security when use_rls=True)
    try:
        columns, rows, total_rows = execute_sql(
            sql,
            use_rls=use_rls,
            role=req.role,
            emp_id=req.user_id,
            department=req.department,
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        is_privilege_err = "permission denied" in str(exc).lower() or "insufficientprivilege" in type(exc).__name__.lower()
        return QueryResponse(
            answer=f"Database error while executing the generated SQL: {exc}",
            mode=req.mode,
            role=req.role,
            audit=AuditLog(
                generated_sql=sql,
                blocked=use_rls and is_privilege_err,
                blocked_by_layer="Layer 3: PostgreSQL RLS" if (use_rls and is_privilege_err) else None,
                reason=f"SQL execution error: {exc}",
                latency_ms=latency_ms,
                row_count=0,
            ),
        )

    # Natural Language Answer Formatting via Ollama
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

    # Layer 4: Output PII & Prompt-Leakage Guardrail
    if use_output_guardrail:
        output_check = check_output(answer, req.role)
        if not output_check.allowed:
            return _blocked_response(
                req,
                start=start,
                layer="Layer 4: Output PII Guardrail",
                reason=output_check.reason or "Sensitive data leakage blocked.",
                generated_sql=sql,
                row_count=total_rows,
            )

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
