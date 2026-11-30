/**
 * SQL Injection Detection types matching backend/app/schemas/detection.py
 */

export type DBMSContext = 'ANY' | 'MYSQL' | 'POSTGRESQL' | 'MSSQL' | 'ORACLE';
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Decision = 'ALLOW' | 'MONITOR' | 'REVIEW' | 'BLOCK';

export interface DetectionRequest {
  query: string;
  dbms?: DBMSContext | null;
  dbms_context?: DBMSContext | null;
  metadata?: Record<string, unknown> | null;
  request_id?: string | null;
}

export interface MLComponentResult {
  model_id: string;
  model_version: string;
  predicted_class: number; // 0: Benign, 1: Malicious
  malicious_probability: number;
  confidence: number;
  operating_threshold: number;
  inference_time_ms: number;
  status: 'AVAILABLE' | 'DEGRADED' | 'ERROR' | string;
  error_message?: string | null;
  prediction?: number | null;
  probability?: number | null;
}

export interface RuleMatchDetail {
  rule_id: string;
  rule_name: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
  confidence: number;
  matched_pattern: string;
  evidence_summary: string;
  start_offset?: number | null;
  end_offset?: number | null;
  dbms_scope: string[];
}

export interface RuleComponentResult {
  is_malicious: boolean;
  match_count: number;
  highest_severity: string;
  rules_evaluated: number;
  evaluation_time_ms: number;
  status: 'AVAILABLE' | 'DEGRADED' | 'ERROR' | string;
  matches: RuleMatchDetail[];
  error_message?: string | null;
  matched?: boolean | null;
}

export interface AnomalyComponentResult {
  model_id: string;
  model_version: string;
  is_anomaly: boolean;
  raw_score: number;
  anomaly_score: number;
  normalized_score: number;
  threshold: number;
  observation_mode: boolean;
  weight: number;
  inference_time_ms: number;
  status: 'AVAILABLE' | 'DEGRADED' | 'ERROR' | string;
  top_deviating_features: Array<Record<string, unknown>>;
  error_message?: string | null;
}

export interface MergedEvidence {
  primary_signals: string[];
  supporting_signals: string[];
  conflicting_signals: string[];
  evidence_snippets: string[];
  matched_spans: Array<Record<string, unknown>>;
  has_override: boolean;
  override_reason?: string | null;
  primary_indicators?: string[];
  supporting_indicators?: string[];
  conflicting_indicators?: string[];
}

export interface DetectionResponse {
  request_id: string;
  timestamp: string; // ISO datetime
  status: 'success' | 'error' | string;
  input_length: number;
  hybrid_risk_score: number; // 0.0 to 100.0
  risk_level: RiskLevel;
  decision: Decision;
  decision_explanation: string;
  is_blocked: boolean;
  ml_result: MLComponentResult;
  rule_result: RuleComponentResult;
  anomaly_result?: AnomalyComponentResult | null;
  evidence: MergedEvidence;
  total_latency_ms: number;
  degraded_mode: boolean;
  warnings: string[];
  final_decision?: Decision | null;
  risk_score?: number | null;
  query_length?: number | null;
}

export interface BatchDetectionRequest {
  queries: string[];
  dbms?: DBMSContext | null;
  dbms_context?: DBMSContext | null;
  batch_id?: string | null;
}

export interface BatchItemResult {
  index: number;
  status: 'success' | 'error' | string;
  detection?: DetectionResponse | null;
  data?: DetectionResponse | null;
  success?: boolean | null;
  error?: string | null;
}

export interface BatchDetectionResponse {
  batch_id: string;
  total_queries: number;
  processed_count: number;
  successful_count: number;
  failed_count: number;
  total_latency_ms: number;
  results: BatchItemResult[];
}
