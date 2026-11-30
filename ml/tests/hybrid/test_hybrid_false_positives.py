"""Tests evaluating false positive resistance across benign query archetypes."""

import pytest

from ml.src.hybrid.hybrid_engine import HybridDetectionEngine
from ml.src.hybrid.risk_result import Decision


BENIGN_QUERIES = [
    # Basic CRUD queries
    "SELECT id, username, email FROM users WHERE active = 1;",
    "SELECT * FROM products WHERE price < 100.00 AND category = 'electronics';",
    "INSERT INTO audit_log (user_id, action, timestamp) VALUES (101, 'login_success', '2026-11-10 10:00:00');",
    "UPDATE accounts SET balance = balance - 50.00 WHERE account_id = 'ACC-9921';",
    "DELETE FROM session_cache WHERE expires_at < NOW();",
    
    # Complex Joins and Aggregations
    """
    SELECT c.name, COUNT(o.id) AS order_count, SUM(o.total_amount) AS total_spent
    FROM customers c
    LEFT JOIN orders o ON c.id = o.customer_id
    WHERE c.created_at >= '2025-01-01'
    GROUP BY c.id, c.name
    HAVING COUNT(o.id) > 5
    ORDER BY total_spent DESC
    LIMIT 20 OFFSET 0;
    """,
    
    # Subqueries and CTEs
    """
    WITH ranked_sales AS (
        SELECT employee_id, amount, DENSE_RANK() OVER (ORDER BY amount DESC) as rank
        FROM sales
    )
    SELECT employee_id, amount FROM ranked_sales WHERE rank <= 3;
    """,
    
    # Built-in safe functions and formatting
    "SELECT COALESCE(middle_name, 'N/A'), UPPER(last_name), LOWER(email) FROM employees;",
    "SELECT DATE_TRUNC('month', created_at) AS month, COUNT(*) FROM transactions GROUP BY 1;",
    "SELECT id, description FROM tickets WHERE description LIKE '%error code 404%';",
    
    # Math, Boolean, and bitwise operations
    "SELECT (base_price * (1 + tax_rate)) AS final_price FROM items WHERE in_stock = true;",
    "SELECT * FROM permissions WHERE (mask & 4) = 4 AND status != 'REVOKED';",
    
    # Safe parentheses and nested boolean expressions
    "SELECT * FROM products WHERE (category = 'books' OR category = 'music') AND in_stock = 1;",
    "SELECT title FROM articles WHERE (is_published = 1 AND review_status = 'approved') OR author_id = 99;",

    # String literals with hyphens, semicolons or quotes in text
    "SELECT * FROM notes WHERE title = 'Quarterly report - 2026 Q3';",
    "UPDATE messages SET body = 'Meeting adjourned; see attached minutes' WHERE msg_id = 42;",
    "SELECT name FROM vendors WHERE name = 'O''Reilly Media';",

    # Safe parameter placeholders
    "SELECT * FROM users WHERE username = :user_param AND password_hash = :hash_param;",
    "SELECT * FROM items WHERE sku = ? AND warehouse_id = ?;",
    "SELECT * FROM orders WHERE customer_id = $1 AND status = $2;",
]


@pytest.fixture(scope="module")
def hybrid_engine():
    return HybridDetectionEngine()


@pytest.mark.parametrize("query", BENIGN_QUERIES)
def test_benign_queries_not_blocked(hybrid_engine, query):
    """Verify that none of the legitimate benign queries are falsely blocked."""
    result = hybrid_engine.analyze(query)

    assert result.is_blocked is False, (
        f"Benign query was blocked: {query}\n"
        f"Score: {result.hybrid_risk_score}, Explanation: {result.decision_explanation}"
    )
    assert result.decision in [Decision.ALLOW, Decision.MONITOR]
    assert result.hybrid_risk_score < 70.0
