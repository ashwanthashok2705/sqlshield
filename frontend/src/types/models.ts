/**
 * Model and Detection Engine metadata types matching backend/app/schemas/models.py
 */

export interface ModelMetadataSchema {
  model_name: string;
  model_version: string;
  model_type: string;
  description: string;
  training_dataset?: string | null;
  feature_dimension?: number | null;
  operating_threshold?: number | null;
  status: 'AVAILABLE' | 'DEGRADED' | 'UNAVAILABLE' | string;
  metrics?: Record<string, unknown> | null;
  contamination?: number | null;
  observation_mode?: boolean | null;
  rule_count?: number | null;
}

export interface ModelInfoResponse {
  platform_version: string;
  components: Record<string, ModelMetadataSchema>;
  models?: ModelMetadataSchema[] | null;
}
