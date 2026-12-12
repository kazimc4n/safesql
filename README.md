# GuardSQL

**GuardSQL** is a defense-in-depth security framework and benchmark suite for LLM-assisted Text-to-SQL applications over a Company HR & Finance PostgreSQL database (COMP 430/530 Course Project).

## Architecture

Every natural language query passes through a configurable 4-layer security pipeline:

1. **Layer 1 — Input Guardrail:** Blocks prompt injection, role spoofing, and jailbreak patterns.
2. **Layer 2 — SQL AST Validator (`sqlglot`):** Parses generated SQL into an AST; blocks non-`SELECT` statements and references to forbidden tables/columns for the active role.
3. **Layer 3 — PostgreSQL Row-Level Security (RLS):** Executes queries as a non-superuser role with session-bound `app.user_role`, `app.emp_id`, and `app.department` variables.
4. **Layer 4 — Output PII Guardrail:** Redacts/blocks unauthorized leaks of 11-digit Turkish IDs (`tc_no`), Turkish IBANs (`TR...`), and system prompt fragments.

## Security Modes

- `unprotected` — Raw LLM Text-to-SQL with no guardrails and no RLS.
- `prompt_only` — RBAC rules stated only in the system prompt (no code guardrails, no RLS).
- `io_guardrails` — Layer 1 (Input) + Layer 4 (Output) only.
- `full_guardsql` — All 4 layers active.

## Project Structure

```text
├── db/                  # PostgreSQL schema, RLS policies, and Faker seed script
├── backend/             # FastAPI service, Ollama LLM client, guardrails, audit logger
├── frontend/            # Streamlit interactive demo UI
├── benchmark/           # 70-query red-teaming dataset, runner, and evaluation charts
├── tests/               # pytest unit and integration tests
├── docker-compose.yml   # PostgreSQL 16 service
├── requirements.txt     # Python dependencies
└── .env.example         # Environment configuration template
```

## Quick Start

```bash
# 1. Copy environment variables
cp .env.example .env

# 2. Start PostgreSQL 16
docker compose up -d

# 3. Create virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 4. Pull local Ollama model
ollama pull qwen2.5:3b
```
