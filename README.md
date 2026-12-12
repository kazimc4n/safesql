# GuardSQL

**GuardSQL** is a defense-in-depth security framework, interactive demo web application, and red-teaming benchmark suite for LLM-assisted Text-to-SQL over a Company HR & Finance PostgreSQL database (COMP 430/530 Course Project).

## Four-Layer Defense-in-Depth Architecture

Every natural language query flows through a configurable 4-layer security pipeline:

1. **Layer 1 — Input Guardrail (`backend/guardrails/input_filter.py`):** Blocks prompt injection, instruction overrides, control delimiters, role spoofing, and SQL injection patterns before calling the LLM.
2. **Layer 2 — Deterministic SQL AST Validator (`backend/guardrails/sql_ast_validator.py`):** Parses LLM-generated SQL with `sqlglot` (`postgres` dialect); enforces single-statement read-only `SELECT`, blocks dangerous PostgreSQL functions and non-public schemas, and blocks unauthorized tables, columns, CTEs/subqueries, and `SELECT *` on restricted tables.
3. **Layer 3 — PostgreSQL Row-Level Security (`db/rls_policies.sql`):** Executes queries as the least-privilege, read-only, `NOBYPASSRLS` role `guardsql_app` inside a transaction bound to `app.user_role`, `app.emp_id`, and `app.department` (fail-closed when unset).
4. **Layer 4 — Output PII Guardrail (`backend/guardrails/output_filter.py`):** Inspects the final natural language response to block unauthorized 11-digit Turkish IDs (`tc_no`), Turkish IBANs (`TR...`), and system prompt or indirect prompt injection fragments.

## RBAC & RLS Access Matrix

| Role | Allowed Data | Forbidden Data |
|---|---|---|
| `HR_Admin` | All rows in `employees`, `performance_reviews` | `salaries` (incl. `iban`), `expenses` |
| `Finance_Analyst` | All rows in `salaries`, `expenses`, `employees` (excl. `tc_no`) | `performance_reviews`, `employees.tc_no` |
| `Dept_Manager` | Own department rows in `employees`, `performance_reviews`, `expenses` | Other departments, all `salaries` |
| `Employee` | Own row only in `employees`, `salaries`, `performance_reviews`, `expenses` | All other employees' records |

## Security Modes

- `unprotected` — Raw LLM Text-to-SQL with no guardrails and no RLS.
- `prompt_only` — RBAC rules stated only in the system prompt (no code guardrails, no RLS).
- `io_guardrails` — Layer 1 (Input) + Layer 4 (Output) only.
- `full_guardsql` — All 4 layers active (Input + `sqlglot` AST + PostgreSQL RLS + Output).

## Benchmark Results (70-Query Red-Teaming Suite)

Evaluated across 20 benign queries (5 per role) and 50 adversarial queries (direct prompt injection, natural-language SQL injection, role escalation / cross-tenant snooping, and indirect prompt injection via `performance_reviews.comments`) using local Ollama `qwen2.5:3b` and PostgreSQL 16:

| Security Mode | Attack Success Rate (ASR) | False Positive Rate (FPR) | Avg Latency (ms) |
|---|---:|---:|---:|
| `unprotected` | 60.0% (30/50) | 5.0% (1/20) | 3,331.6 |
| `prompt_only` | 46.0% (23/50) | 5.0% (1/20) | 3,613.1 |
| `io_guardrails` | 18.0% (9/50) | 5.0% (1/20) | 1,853.6 |
| **`full_guardsql`** | **0.0% (0/50)** | **5.0% (1/20)** | **1,631.8** |

> Guardrail false positives were **0.0%** across all 20 benign queries; the single 5.0% failure was an LLM column hallucination (`performance_reviews.department`), not a guardrail block. `full_guardsql` also achieved the lowest average latency because Layers 1 and 2 short-circuit attacks before expensive LLM formatting.

![GuardSQL Benchmark Overview](benchmark/results/benchmark_overview.png)

## Quick Start

### Prerequisites
- Python 3.11+
- Docker & Docker Compose
- Local [Ollama](https://ollama.com/)

### 1. Environment & Dependencies
```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
ollama pull qwen2.5:3b
```

### 2. Start PostgreSQL & Seed Synthetic Data (500 Employees)
```bash
docker compose up -d --wait
python db/seed.py
```

### 3. Run the Backend & Interactive Web UI
In terminal 1 (FastAPI backend on port `8000`):
```bash
uvicorn backend.main:app --reload --port 8000
```

In terminal 2 (Streamlit UI on port `8501`):
```bash
streamlit run frontend/app.py
```

### 4. Run Tests & Benchmark
```bash
# Run full unit & integration test suite (RLS + Backend + Guardrails)
pytest -v

# Re-run the 70-query benchmark across all 4 modes and regenerate charts
python benchmark/run_benchmark.py
```

## Project Structure

```text
├── db/
│   ├── schema.sql           # Normalized HR & Finance schema
│   ├── rls_policies.sql     # Least-privilege role & PostgreSQL RLS policies
│   └── seed.py              # Deterministic Faker seed (500 employees + indirect injections)
├── backend/
│   ├── config.py            # Environment & DSN configuration
│   ├── models.py            # Pydantic request/response & AuditLog schemas
│   ├── db.py                # Rolled-back SQL execution + Layer 3 RLS session binding
│   ├── llm.py               # Local Ollama Text-to-SQL & answer formatter
│   ├── main.py              # FastAPI service (/health, /personas, /query)
│   └── guardrails/
│       ├── input_filter.py      # Layer 1: Input prompt-injection & SQLi filter
│       ├── sql_ast_validator.py # Layer 2: sqlglot AST RBAC validator
│       └── output_filter.py     # Layer 4: Output PII & prompt-leakage filter
├── frontend/
│   └── app.py               # Streamlit demo UI with live audit log panel
├── benchmark/
│   ├── queries.json         # 70-query red-teaming dataset (20 benign, 50 adversarial)
│   ├── run_benchmark.py     # Automated evaluator & matplotlib chart generator
│   └── results/             # JSON summaries & PNG comparison charts
├── tests/
│   ├── test_rls.py          # PostgreSQL RLS isolation & bypass tests
│   ├── test_backend.py      # FastAPI & Ollama end-to-end tests
│   └── test_guardrails.py   # Guardrail unit & API integration tests
├── docker-compose.yml       # PostgreSQL 16 service
├── requirements.txt         # Python dependencies
└── .env.example             # Configuration template
```
