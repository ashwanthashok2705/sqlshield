"""Rule Catalog and Metadata Schemas."""


from pydantic import BaseModel, Field


class RuleMetadataSchema(BaseModel):
    """Public non-sensitive metadata for a deterministic detection rule."""

    rule_id: str = Field(..., description="Unique rule identifier (e.g. RULE-SQLI-001)")
    rule_name: str = Field(..., description="Descriptive human-readable rule name")
    category: str = Field(..., description="Functional detection category")
    severity: str = Field(..., description="Severity level: CRITICAL, HIGH, MEDIUM, LOW")
    confidence: float = Field(..., description="Engineering confidence factor (0.0 to 1.0)")
    dbms_scope: list[str] = Field(..., description="Target database systems (e.g. ['ANY'], ['MYSQL'])")
    description: str = Field(..., description="High-level description of the attack pattern detected")
    enabled: bool = Field(default=True, description="Whether the rule is currently active in the detection catalog")
    is_enabled: bool = Field(default=True, description="Alias for enabled status")
    supported_dbms: list[str] | None = Field(default=None, description="Alias for dbms_scope")


class RuleCatalogResponse(BaseModel):
    """Full deterministic rule catalog response."""

    total_rules: int = Field(..., description="Total number of registered detection rules in catalog")
    enabled_rules: int = Field(default=15, description="Total number of active detection rules in catalog")
    rules: list[RuleMetadataSchema] = Field(..., description="List of rule metadata entries")
