/**
 * Detection History types matching backend/app/schemas/history.py
 */

import { Decision } from './detection';

export interface DetectionHistoryItem {
  id: string; // UUID string
  request_id: string | null;
  user_id: string | null;
  input_hash: string;
  input_type: string;
  input_length: number;
  prediction: string;
  ml_confidence: number;
  rule_score: number;
  anomaly_score: number | null;
  risk_score: number;
  decision: Decision | string;
  matched_rules?: {
    rule_ids?: string[];
    match_count?: number;
    highest_severity?: string;
    [key: string]: unknown;
  } | null;
  model_version: string;
  policy_version: string;
  latency_ms: number;
  created_at: string; // ISO datetime
}

export interface DetectionHistoryDetail extends DetectionHistoryItem {
  raw_sample_redacted: string;
  explanation_summary?: Record<string, unknown> | null;
  client_ip_hash?: string | null;
}

export interface DetectionHistoryListResponse {
  items: DetectionHistoryItem[];
  total: number;
  page: number;
  size: number;
  pages: number;
}
