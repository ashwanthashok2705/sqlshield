/**
 * SHAP Explainability types matching backend/app/schemas/explain.py
 */

export interface ExplainRequest {
  query: string;
  top_k?: number;
}

export interface FeatureAttribution {
  feature_name: string;
  feature_value: number;
  shap_value: number;
  direction: 'push_malicious' | 'push_benign' | string;
  contribution?: string | null;
}

export interface ExplainResponse {
  query: string;
  predicted_class: number;
  malicious_probability: number;
  explained_target: string;
  decision_margin: number;
  base_value: number;
  additivity_delta: number;
  top_positive_features: FeatureAttribution[];
  top_negative_features: FeatureAttribution[];
  human_readable_explanation: string;
  status: 'AVAILABLE' | 'DEGRADED' | 'ERROR' | string;
  inference_time_ms: number;
  semantics_note: string;
  actual_decision?: string | null;
  calibrated_probability?: number | null;
  explained_output_type?: string | null;
  shap_decision_margin?: number | null;
  human_readable_summary?: string | null;
}
