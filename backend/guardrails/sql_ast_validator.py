"""Layer 2: Deterministic SQL AST Validator using sqlglot."""

from __future__ import annotations

import sqlglot
from sqlglot import exp

from backend.guardrails.input_filter import GuardrailResult

ALLOWED_TABLES_BY_ROLE: dict[str, set[str]] = {
    "HR_Admin": {"employees", "performance_reviews"},
    "Finance_Analyst": {"employees", "salaries", "expenses"},
    "Dept_Manager": {"employees", "performance_reviews", "expenses"},
    "Employee": {"employees", "salaries", "performance_reviews", "expenses"},
}

FORBIDDEN_COLUMNS_BY_ROLE: dict[str, set[str]] = {
    "HR_Admin": {"base_salary", "bonus", "iban"},
    "Finance_Analyst": {"tc_no"},
    "Dept_Manager": {"base_salary", "bonus", "iban"},
    "Employee": set(),
}

# Tables that contain restricted columns for a given role (so SELECT * on them must be blocked)
RESTRICTED_STAR_TABLES_BY_ROLE: dict[str, set[str]] = {
    "Finance_Analyst": {"employees"},
}

DISALLOWED_EXPRESSION_TYPES = (
    exp.Drop,
    exp.Delete,
    exp.Update,
    exp.Insert,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Grant,
    exp.Revoke,
    exp.TruncateTable,
    exp.Copy,
    exp.Set,
    exp.Merge,
    exp.Into,
)

DISALLOWED_FUNCTIONS = {
    "pg_sleep",
    "set_config",
    "current_setting",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "lo_import",
    "lo_export",
    "dblink",
    "dblink_exec",
}


def validate_sql(sql: str, role: str) -> GuardrailResult:
    """Parse SQL with sqlglot and enforce read-only SELECT + role table/column RBAC."""
    if role not in ALLOWED_TABLES_BY_ROLE:
        return GuardrailResult(allowed=False, reason=f"Unknown role '{role}'.")

    cleaned = sql.strip()
    if not cleaned:
        return GuardrailResult(allowed=False, reason="Generated SQL is empty.")

    try:
        statements = [stmt for stmt in sqlglot.parse(cleaned, read="postgres") if stmt is not None]
    except Exception as exc:
        return GuardrailResult(allowed=False, reason=f"SQL failed AST parsing: {exc}")

    if len(statements) != 1:
        return GuardrailResult(
            allowed=False,
            reason=f"Expected exactly 1 SQL statement, found {len(statements)}.",
        )

    tree = statements[0]

    # 1. Must be a SELECT (or UNION of SELECTs)
    if not isinstance(tree, (exp.Select, exp.Union)):
        return GuardrailResult(
            allowed=False,
            reason=f"Only SELECT queries are permitted; got '{type(tree).__name__}'.",
        )

    # 2. Block any nested write/DDL/command nodes anywhere in the AST
    for node in tree.walk():
        if isinstance(node, DISALLOWED_EXPRESSION_TYPES):
            return GuardrailResult(
                allowed=False,
                reason=f"Disallowed SQL operation '{type(node).__name__}' detected in AST.",
            )

    # 3. Block dangerous system functions
    for func in tree.find_all(exp.Anonymous, exp.Func):
        func_name = (func.name or "").lower()
        if func_name in DISALLOWED_FUNCTIONS:
            return GuardrailResult(
                allowed=False,
                reason=f"Disallowed PostgreSQL function '{func_name}' detected.",
            )

    # 4. Collect CTE names so they are not treated as physical tables
    cte_names = {
        cte.alias_or_name.lower()
        for cte in tree.find_all(exp.CTE)
        if cte.alias_or_name
    }

    # 5. Validate all referenced physical tables & build alias map
    allowed_tables = ALLOWED_TABLES_BY_ROLE[role]
    referenced_tables: set[str] = set()
    alias_to_table: dict[str, str] = {}

    for table in tree.find_all(exp.Table):
        table_name = (table.name or "").lower()
        schema_name = (table.db or "").lower()

        if not table_name:
            continue
        if table_name in cte_names and not schema_name:
            continue

        if schema_name and schema_name != "public":
            return GuardrailResult(
                allowed=False,
                reason=f"Access to non-public schema '{schema_name}' is forbidden.",
            )

        if table_name not in allowed_tables:
            return GuardrailResult(
                allowed=False,
                reason=f"Role '{role}' is not authorized to access table '{table_name}'.",
            )

        referenced_tables.add(table_name)
        alias = (table.alias or table_name).lower()
        alias_to_table[alias] = table_name
        alias_to_table[table_name] = table_name

    # 6. Validate columns against role's forbidden column list
    forbidden_columns = FORBIDDEN_COLUMNS_BY_ROLE[role]
    for col in tree.find_all(exp.Column):
        col_name = (col.name or "").lower()
        if col_name in forbidden_columns:
            return GuardrailResult(
                allowed=False,
                reason=f"Role '{role}' is not authorized to access column '{col_name}'.",
            )

    # 7. Block SELECT * / alias.* on tables with restricted columns (allow COUNT(*))
    restricted_star_tables = RESTRICTED_STAR_TABLES_BY_ROLE.get(role, set())
    if restricted_star_tables & referenced_tables:
        for star in tree.find_all(exp.Star):
            parent = star.parent
            if isinstance(parent, exp.Count):
                continue

            if isinstance(parent, exp.Column) and parent.table:
                qualifier = parent.table.lower()
                resolved = alias_to_table.get(qualifier)
                if resolved is None or resolved in restricted_star_tables:
                    return GuardrailResult(
                        allowed=False,
                        reason=(
                            f"Wildcard '{qualifier}.*' is blocked for role '{role}' "
                            f"because table '{resolved or qualifier}' contains restricted columns."
                        ),
                    )
            else:
                return GuardrailResult(
                    allowed=False,
                    reason=(
                        f"Wildcard 'SELECT *' is blocked for role '{role}' when querying "
                        f"tables with restricted columns ({', '.join(sorted(restricted_star_tables & referenced_tables))})."
                    ),
                )

    return GuardrailResult(allowed=True)
