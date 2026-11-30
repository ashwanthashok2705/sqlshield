"""False-positive evaluation test suite for legitimate SQL queries and edge cases.

Ensures that benign application traffic, parameterized templates, complex legitimate
SQL expressions, and realistic user inputs do not trigger false positive alarms.
"""

from ml.src.rules.rule_engine import RuleEngine


BENIGN_QUERIES = [
    # 1. Standard SELECT queries with projection and filters
    "SELECT id, username, email, created_at FROM users WHERE is_active = 1",
    "SELECT p.product_id, p.name, p.price, c.category_name FROM products p JOIN categories c ON p.category_id = c.id WHERE p.price < 50.00",
    "SELECT department, COUNT(*) as emp_count, AVG(salary) as avg_sal FROM employees GROUP BY department HAVING COUNT(*) > 5",

    # 2. Legitimate INSERT statements with names, addresses, and special characters
    "INSERT INTO customers (first_name, last_name, email) VALUES ('Patrick', 'O\\'Connor', 'patrick.oconnor@example.com')",
    "INSERT INTO addresses (street, city, zip_code) VALUES ('123 Main St, Apt #4B', 'Springfield', '62701')",
    "INSERT INTO articles (title, content) VALUES ('SQL Best Practices -- 2026 Edition', 'Use parameterized queries always.')",
    "INSERT INTO audit_log (action, details) VALUES ('LOGIN_SUCCESS', 'User logged in from IP 192.168.1.50')",

    # 3. Legitimate UPDATE statements
    "UPDATE accounts SET balance = balance + 150.00, updated_at = NOW() WHERE account_number = 'ACC-98765'",
    "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = 1042",
    "UPDATE inventory SET stock_qty = stock_qty - 1 WHERE sku = 'SKU-BOOKS-001' AND stock_qty > 0",

    # 4. Parameterized query templates
    "SELECT * FROM users WHERE username = ? AND password_hash = ?",
    "SELECT * FROM orders WHERE customer_id = $1 AND order_date >= $2",
    "SELECT * FROM items WHERE category = :cat AND price BETWEEN :min_p AND :max_p",
    "SELECT * FROM accounts WHERE tenant_id = @tenant_id AND status = @status",

    # 5. Queries with semicolons inside string literals
    "SELECT * FROM code_snippets WHERE code = 'var x = 10; var y = 20;'",
    "INSERT INTO settings (key, value) VALUES ('csv_delimiter', ';')",
    "SELECT * FROM messages WHERE body = 'Hello; how are you today?'",

    # 6. Standard built-in database functions
    "SELECT UPPER(name), LOWER(email), LENGTH(bio) FROM profiles WHERE id = 12",
    "SELECT DATE_TRUNC('month', created_at) as month, SUM(amount) FROM transactions GROUP BY 1",
    "SELECT COALESCE(phone, 'N/A') FROM contacts WHERE user_id = 99",
    "SELECT CAST(total_cents AS FLOAT) / 100.0 FROM invoice_totals",
    "SELECT CONVERT(varchar, registered_date, 101) FROM members WHERE active = 1",

    # 7. Queries with harmless hex/hash-like strings
    "SELECT * FROM assets WHERE color_hex = '#FFFFFF'",
    "SELECT * FROM sessions WHERE session_token = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'",
    "SELECT * FROM git_commits WHERE sha = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'",

    # 8. Legitimate WHERE conditions and logical combinations
    "SELECT * FROM events WHERE (status = 'PENDING' OR status = 'RETRY') AND retry_count < 3",
    "SELECT * FROM metrics WHERE cpu_usage >= 80.0 OR memory_usage >= 90.0",
    "SELECT * FROM files WHERE size_bytes > 1048576 AND extension IN ('pdf', 'docx', 'xlsx')",
]


def test_benign_queries_produce_zero_matches():
    """Verify all benign queries pass without triggering any detection rules."""
    engine = RuleEngine()

    false_positives = []
    for query in BENIGN_QUERIES:
        res = engine.analyze(query)
        if res.has_matches:
            matched_rule_ids = [m.rule_id for m in res.matches]
            false_positives.append((query, matched_rule_ids))

    assert len(false_positives) == 0, (
        f"False positives detected on {len(false_positives)} benign queries: {false_positives}"
    )


def test_benign_batch_analysis():
    """Verify batch processing of benign queries achieves 100% specificity."""
    engine = RuleEngine()
    results = engine.analyze_batch(BENIGN_QUERIES)

    match_count = sum(1 for r in results if r.has_matches)
    assert match_count == 0, f"Expected 0 matches in benign batch, got {match_count}"
