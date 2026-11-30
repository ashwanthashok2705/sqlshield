import { apiClient } from './apiClient';

type Quantiles = { count: number; p50_ms: number | null; p95_ms: number | null; p99_ms: number | null };
export interface MonitoringSummary {
  status: 'available' | 'partial';
  source: 'process_retained_events';
  instance_id: string;
  generated_at: string;
  window_seconds: number;
  coverage: { process_age_seconds: number; capacity: number; evicted_total: number; window_truncated: boolean; metrics_failures: number; durable: false; gateway_delivery: string };
  detection: { requests: number; completed: number; normal: number; sql_injection: number; failures: number; degraded: number; error_rate: number | null; decisions: Record<'ALLOW' | 'MONITOR' | 'REVIEW' | 'BLOCK', number> };
  gateway: { protected_requests: number; permitted: number; monitored: number; denied: number; errors: number; error_rate: number | null; execution_succeeded: number; execution_failed: number; execution_unknown: number; context_rejected: number };
  security: { authentication_failures: number; authorization_failures: number; validation_failures: number; audit_failures: number; http_requests: number };
  latency: Record<'detection' | 'enforcement' | 'operation' | 'http_request' | 'gateway_overhead', Quantiles>;
  health: Record<string, string | boolean | null>;
  alerts: { status: 'available' | 'unavailable'; items: { name: string; status: string; severity: string; samples: number; rate: number | null }[] };
  events_total: number;
  events: { event_id: string; timestamp: string; kind: string; source: string; decision: string | null; outcome: string | null; execution: string | null }[];
}

const kinds = ['detection_received', 'detection_completed', 'detection_failed', 'gateway_decision', 'operation_completed', 'operation_failed', 'execution_unknown', 'context_rejected', 'authentication_failure', 'authorization_failure', 'validation_failure', 'component_degraded', 'audit_failure', 'audit_intent', 'api_request'];
const alertNames = ['block_rate', 'review_rate', 'detector_unavailable', 'degradation', 'gateway_timeout_rate', 'authentication_failures', 'enforcement_error_rate', 'audit_failures'];
const count = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const rate = (value: unknown) => value === null || (typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1);
const uuid = (value: unknown) => typeof value === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);

/** Reject partial/invalid API contracts. Never display a server exception or raw response. */
export function parseMonitoring(value: unknown): MonitoringSummary {
  const d = value as MonitoringSummary;
  try {
    if (!d || !['available', 'partial'].includes(d.status) || d.source !== 'process_retained_events' || !uuid(d.instance_id) || !Number.isFinite(Date.parse(d.generated_at)) || !count(d.window_seconds) || d.window_seconds < 1 || d.window_seconds > 3600) throw new Error();
    if (!d.coverage || !['process_age_seconds', 'capacity', 'evicted_total', 'metrics_failures'].every(k => count(d.coverage[k as keyof typeof d.coverage])) || typeof d.coverage.window_truncated !== 'boolean' || d.coverage.durable !== false || d.coverage.gateway_delivery !== 'optional_operator_bridge') throw new Error();
    if (!['requests', 'completed', 'normal', 'sql_injection', 'failures', 'degraded'].every(k => count(d.detection[k as keyof typeof d.detection])) || !rate(d.detection.error_rate)) throw new Error();
    if (!['ALLOW', 'MONITOR', 'REVIEW', 'BLOCK'].every(k => count(d.detection.decisions[k as keyof typeof d.detection.decisions]))) throw new Error();
    if (!['protected_requests', 'permitted', 'monitored', 'denied', 'errors', 'execution_succeeded', 'execution_failed', 'execution_unknown', 'context_rejected'].every(k => count(d.gateway[k as keyof typeof d.gateway])) || !rate(d.gateway.error_rate)) throw new Error();
    if (!['authentication_failures', 'authorization_failures', 'validation_failures', 'audit_failures', 'http_requests'].every(k => count(d.security[k as keyof typeof d.security]))) throw new Error();
    for (const name of ['detection', 'enforcement', 'operation', 'http_request', 'gateway_overhead'] as const) {
      const q = d.latency[name];
      if (!count(q.count) || ![q.p50_ms, q.p95_ms, q.p99_ms].every(v => v === null || (count(v) && v <= 60000))) throw new Error();
    }
    const healthNames = ['api', 'supervised_ml', 'rule_engine', 'isolation_forest', 'shap_explainer', 'hybrid_engine', 'database', 'gateway_connectivity', 'audit_persistence', 'metrics'];
    if (!healthNames.every(k => ['available', 'degraded', 'unavailable', 'unknown'].includes(String(d.health[k]))) || !(d.health.detector_ready === null || typeof d.health.detector_ready === 'boolean') || Object.keys(d.health).some(k => ![...healthNames, 'detector_ready'].includes(k))) throw new Error();
    if (!['available', 'unavailable'].includes(d.alerts.status) || !Array.isArray(d.alerts.items) || d.alerts.items.length > 8 || d.alerts.items.some(a => !alertNames.includes(a.name) || !['active', 'resolved', 'pending', 'unknown'].includes(a.status) || !['warning', 'critical'].includes(a.severity) || !count(a.samples) || !rate(a.rate))) throw new Error();
    if (!count(d.events_total) || !Array.isArray(d.events) || d.events.length > 100 || d.events.some(e => !uuid(e.event_id) || !Number.isFinite(Date.parse(e.timestamp)) || !kinds.includes(e.kind) || !['backend', 'gateway'].includes(e.source) || ![null, 'ALLOW', 'MONITOR', 'REVIEW', 'BLOCK'].includes(e.decision) || ![null, 'PERMIT', 'DENY', 'HOLD', 'UNAVAILABLE'].includes(e.outcome) || ![null, 'NOT_STARTED', 'SUCCEEDED', 'FAILED', 'UNKNOWN'].includes(e.execution))) throw new Error();
    return d;
  } catch { throw new Error('Monitoring response unavailable'); }
}

export const monitoringService = {
  async summary(windowSeconds: number, signal?: AbortSignal) {
    const response = await apiClient.get<unknown>('/monitoring/summary', { params: { window_seconds: windowSeconds, limit: 20 }, signal });
    return parseMonitoring(response.data);
  },
};
