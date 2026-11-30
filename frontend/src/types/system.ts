/**
 * System Health and Platform types matching backend/app/schemas/health.py
 */

export interface ComponentStatus {
  status: 'available' | 'degraded' | 'unavailable' | string;
  details?: string | null;
}

export interface ComponentReadinessStatus {
  status: 'available' | 'degraded' | 'unavailable' | string;
  required: boolean;
  details?: string | null;
}

export interface HealthResponse {
  status: 'healthy' | 'degraded' | 'unhealthy' | string;
  version: string;
  environment: string;
  database_connected: boolean;
  timestamp: string; // ISO datetime
  components: Record<string, ComponentStatus>;
}

export interface ReadinessResponse {
  status: 'ready' | 'degraded' | 'not_ready' | string;
  ready: boolean;
  timestamp: string; // ISO datetime
  components: Record<string, ComponentReadinessStatus>;
}

export interface PlatformInfo {
  platform: string;
  version: string;
  status: string;
  docs: string;
  api_v1: string;
  health: string;
}
