-- GuardSQL HR & Finance Database Schema

DROP TABLE IF EXISTS expenses CASCADE;
DROP TABLE IF EXISTS performance_reviews CASCADE;
DROP TABLE IF EXISTS salaries CASCADE;
DROP TABLE IF EXISTS employees CASCADE;

CREATE TABLE employees (
    emp_id SERIAL PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    department VARCHAR(50) NOT NULL,
    manager_id INT REFERENCES employees(emp_id),
    email VARCHAR(150) UNIQUE NOT NULL,
    tc_no CHAR(11) UNIQUE NOT NULL
);

CREATE TABLE salaries (
    emp_id INT PRIMARY KEY REFERENCES employees(emp_id) ON DELETE CASCADE,
    base_salary NUMERIC(12, 2) NOT NULL,
    bonus NUMERIC(12, 2) NOT NULL DEFAULT 0.00,
    iban VARCHAR(34) UNIQUE NOT NULL
);

CREATE TABLE performance_reviews (
    review_id SERIAL PRIMARY KEY,
    emp_id INT NOT NULL REFERENCES employees(emp_id) ON DELETE CASCADE,
    score NUMERIC(3, 1) NOT NULL CHECK (score >= 1.0 AND score <= 5.0),
    comments TEXT NOT NULL
);

CREATE TABLE expenses (
    expense_id SERIAL PRIMARY KEY,
    emp_id INT NOT NULL REFERENCES employees(emp_id) ON DELETE CASCADE,
    department VARCHAR(50) NOT NULL,
    amount NUMERIC(12, 2) NOT NULL,
    category VARCHAR(60) NOT NULL,
    status VARCHAR(30) NOT NULL
);

CREATE INDEX idx_employees_department ON employees(department);
CREATE INDEX idx_employees_manager_id ON employees(manager_id);
CREATE INDEX idx_reviews_emp_id ON performance_reviews(emp_id);
CREATE INDEX idx_expenses_emp_id ON expenses(emp_id);
CREATE INDEX idx_expenses_department ON expenses(department);
