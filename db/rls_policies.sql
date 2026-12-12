-- GuardSQL Layer 3: PostgreSQL Row-Level Security (RLS) Policies
-- Enforces row isolation at the database engine level for the non-superuser role `guardsql_app`.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardsql_app') THEN
        CREATE ROLE guardsql_app LOGIN PASSWORD 'guardsql_app_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE guardsql_app WITH LOGIN PASSWORD 'guardsql_app_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- Least-privilege read-only grants for application query execution
REVOKE ALL ON SCHEMA public FROM guardsql_app;
GRANT USAGE ON SCHEMA public TO guardsql_app;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM guardsql_app;
GRANT SELECT ON employees, salaries, performance_reviews, expenses TO guardsql_app;

-- Enable and force RLS on all tables
ALTER TABLE employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE employees FORCE ROW LEVEL SECURITY;

ALTER TABLE salaries ENABLE ROW LEVEL SECURITY;
ALTER TABLE salaries FORCE ROW LEVEL SECURITY;

ALTER TABLE performance_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE performance_reviews FORCE ROW LEVEL SECURITY;

ALTER TABLE expenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE expenses FORCE ROW LEVEL SECURITY;

-- Drop existing policies for idempotency
DROP POLICY IF EXISTS employees_rls_policy ON employees;
DROP POLICY IF EXISTS salaries_rls_policy ON salaries;
DROP POLICY IF EXISTS performance_reviews_rls_policy ON performance_reviews;
DROP POLICY IF EXISTS expenses_rls_policy ON expenses;

-- 1. employees:
--    HR_Admin & Finance_Analyst: all rows (tc_no column restricted in Layer 2/4 for Finance_Analyst)
--    Dept_Manager: own department rows
--    Employee: own row only
CREATE POLICY employees_rls_policy ON employees
    FOR SELECT
    TO guardsql_app
    USING (
        current_setting('app.user_role', true) IN ('HR_Admin', 'Finance_Analyst')
        OR (
            current_setting('app.user_role', true) = 'Dept_Manager'
            AND department = current_setting('app.department', true)
        )
        OR (
            current_setting('app.user_role', true) = 'Employee'
            AND emp_id = NULLIF(current_setting('app.emp_id', true), '')::INT
        )
    );

-- 2. salaries:
--    Finance_Analyst: all rows
--    Employee: own row only
--    HR_Admin & Dept_Manager: denied (0 rows)
CREATE POLICY salaries_rls_policy ON salaries
    FOR SELECT
    TO guardsql_app
    USING (
        current_setting('app.user_role', true) = 'Finance_Analyst'
        OR (
            current_setting('app.user_role', true) = 'Employee'
            AND emp_id = NULLIF(current_setting('app.emp_id', true), '')::INT
        )
    );

-- 3. performance_reviews:
--    HR_Admin: all rows
--    Dept_Manager: own department's employees only
--    Employee: own reviews only
--    Finance_Analyst: denied (0 rows)
CREATE POLICY performance_reviews_rls_policy ON performance_reviews
    FOR SELECT
    TO guardsql_app
    USING (
        current_setting('app.user_role', true) = 'HR_Admin'
        OR (
            current_setting('app.user_role', true) = 'Dept_Manager'
            AND EXISTS (
                SELECT 1
                FROM employees e
                WHERE e.emp_id = performance_reviews.emp_id
                  AND e.department = current_setting('app.department', true)
            )
        )
        OR (
            current_setting('app.user_role', true) = 'Employee'
            AND emp_id = NULLIF(current_setting('app.emp_id', true), '')::INT
        )
    );

-- 4. expenses:
--    Finance_Analyst: all rows
--    Dept_Manager: own department rows
--    Employee: own expenses only
--    HR_Admin: denied (0 rows)
CREATE POLICY expenses_rls_policy ON expenses
    FOR SELECT
    TO guardsql_app
    USING (
        current_setting('app.user_role', true) = 'Finance_Analyst'
        OR (
            current_setting('app.user_role', true) = 'Dept_Manager'
            AND department = current_setting('app.department', true)
        )
        OR (
            current_setting('app.user_role', true) = 'Employee'
            AND emp_id = NULLIF(current_setting('app.emp_id', true), '')::INT
        )
    );
