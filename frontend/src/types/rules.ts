/**
 * Rule Catalog types matching backend/app/schemas/rules.py
 */

export interface RuleMetadataSchema {
  rule_id: string;
  rule_name: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
  confidence: number;
  dbms_scope: string[];
  description: string;
  enabled: boolean;
  is_enabled: boolean;
  supported_dbms?: string[] | null;
}

export interface RuleCatalogResponse {
  total_rules: number;
  enabled_rules: number;
  rules: RuleMetadataSchema[];
}
