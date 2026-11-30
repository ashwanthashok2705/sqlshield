"""Integration and Unit Tests for Rule Information API (GET /api/v1/rules)."""

from fastapi.testclient import TestClient


def test_get_rules_catalog(client: TestClient) -> None:
    """Verify rules catalog returns all 15 registered deterministic detection rules."""
    response = client.get("/api/v1/rules")
    assert response.status_code == 200
    data = response.json()

    assert data["total_rules"] == 15
    assert len(data["rules"]) == 15
    assert data["enabled_rules"] == 15

    # Check required fields for each rule
    for rule in data["rules"]:
        assert "rule_id" in rule
        assert "rule_name" in rule
        assert "description" in rule
        assert "severity" in rule
        assert "category" in rule
        assert "is_enabled" in rule
        assert "supported_dbms" in rule

        # Crucial security check: Ensure raw regex patterns are not exposed
        assert "pattern" not in rule
        assert "regex" not in rule
        assert "compiled_patterns" not in rule

    # Check some well-known rule IDs exist
    rule_ids = {r["rule_id"] for r in data["rules"]}
    assert "RULE-SQLI-001" in rule_ids
    assert "RULE-SQLI-002" in rule_ids
    assert "RULE-SQLI-004" in rule_ids
    assert "RULE-SQLI-005" in rule_ids
