/**
 * Audit Log types matching backend/app/schemas/audit.py
 */

export interface AuditLogItem {
  id: string; // UUID string
  actor_id: string | null;
  action: string;
  entity_type: string;
  entity_id: string;
  details?: Record<string, unknown> | null;
  ip_address?: string | null;
  timestamp: string; // ISO datetime
}

export interface AuditLogListResponse {
  items: AuditLogItem[];
  total: number;
  page: number;
  size: number;
  pages: number;
}
