import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MonitoringPage, metric } from '../pages/dashboard/MonitoringPage';
import { parseMonitoring } from '../services/monitoringService';
import { apiClient } from '../services/apiClient';
import { hasPermission } from '../utils/rbac';
import { Role } from '../types/rbac';

const auth = vi.hoisted(() => ({ allowed: true }));
vi.mock('../context/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => auth.allowed }) }));

function fixture() {
  const q = { count: 1, p50_ms: 10, p95_ms: 10, p99_ms: 10 };
  return {
    status: 'available', source: 'process_retained_events', instance_id: '77933af8-a3e3-4b38-9fce-bc15d46451ca', generated_at: new Date().toISOString(), window_seconds: 300,
    coverage: { process_age_seconds: 70, capacity: 10000, evicted_total: 0, window_truncated: false, metrics_failures: 0, durable: false, gateway_delivery: 'optional_operator_bridge' },
    detection: { requests: 1, completed: 1, normal: 0, sql_injection: 1, failures: 0, degraded: 0, error_rate: 0, decisions: { ALLOW: 0, MONITOR: 0, REVIEW: 0, BLOCK: 1 } },
    gateway: { protected_requests: 0, permitted: 0, monitored: 0, denied: 0, errors: 0, error_rate: null, execution_succeeded: 0, execution_failed: 0, execution_unknown: 0, context_rejected: 0 },
    security: { authentication_failures: 0, authorization_failures: 0, validation_failures: 0, audit_failures: 0, http_requests: 1 },
    latency: { detection: q, enforcement: { count: 0, p50_ms: null, p95_ms: null, p99_ms: null }, operation: q, http_request: q, gateway_overhead: q },
    health: { api: 'available', detector_ready: false, supervised_ml: 'unavailable', rule_engine: 'available', isolation_forest: 'unknown', shap_explainer: 'unknown', hybrid_engine: 'unknown', database: 'unknown', gateway_connectivity: 'unknown', audit_persistence: 'unknown', metrics: 'available' },
    alerts: { status: 'available', items: [{ name: 'block_rate', status: 'unknown', severity: 'warning', samples: 1, rate: 1 }] },
    events_total: 1,
    events: [{ event_id: 'd0832e39-4704-4d62-aa76-fb4b671a9078', timestamp: new Date().toISOString(), kind: 'detection_completed', source: 'backend', decision: 'BLOCK', outcome: null, execution: null }],
  };
}

beforeEach(() => { vi.restoreAllMocks(); auth.allowed = true; });

describe('Operations monitoring', () => {
  it('rejects hostile event markup without rendering it', async () => {
    const data = fixture();
    data.events[0].kind = '<img src=x onerror=alert(1)>';
    vi.spyOn(apiClient, 'get').mockResolvedValue({ data });
    render(<MonitoringPage />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Monitoring API unavailable');
    expect(document.querySelector('img')).toBeNull();
    expect(screen.queryByText(/onerror/)).not.toBeInTheDocument();
  });
  it('aborts on unmount and ignores a late response without polling', async () => {
    let finish!: (value: unknown) => void;
    const get = vi.spyOn(apiClient, 'get').mockReturnValue(new Promise(resolve => { finish = resolve; }));
    const view = render(<MonitoringPage />);
    const options = get.mock.calls[0][1];
    expect(options?.signal?.aborted).toBe(false);
    view.unmount();
    expect(options?.signal?.aborted).toBe(true);
    finish({ data: fixture() });
    await Promise.resolve();
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('ignores a stale response after the selected window changes', async () => {
    let finish!: (value: unknown) => void;
    const get = vi.spyOn(apiClient, 'get').mockReturnValueOnce(new Promise(resolve => { finish = resolve; })).mockResolvedValueOnce({ data: fixture() });
    render(<MonitoringPage />);
    fireEvent.change(screen.getByLabelText('Time window'), { target: { value: '60' } });
    await screen.findByText('BLOCK: 1');
    const stale = fixture(); stale.detection.decisions.BLOCK = 999;
    finish({ data: stale });
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    expect(screen.queryByText('BLOCK: 999')).not.toBeInTheDocument();
    expect(get.mock.calls[0][1]?.signal?.aborted).toBe(true);
  });
  it('renders actual API values and separates recommendations from enforcement', async () => {
    const get = vi.spyOn(apiClient, 'get').mockResolvedValue({ data: fixture() });
    render(<MonitoringPage />);
    expect(await screen.findByText('BLOCK: 1')).toBeInTheDocument();
    expect(screen.getByText('Denied or held: 0')).toBeInTheDocument();
    expect(screen.getByText(/BLOCK is a recommendation/)).toBeInTheDocument();
    expect(screen.getByText(/Permission does not prove/)).toBeInTheDocument();
    expect(screen.getByText(/Window: 300 seconds/)).toBeInTheDocument();
    expect(screen.getByText('detector_ready: false')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith('/monitoring/summary', expect.objectContaining({ params: { window_seconds: 300, limit: 20 } }));
  });

  it('shows loading without fabricated measurements', () => {
    vi.spyOn(apiClient, 'get').mockReturnValue(new Promise(() => {}));
    render(<MonitoringPage />);
    expect(screen.getByRole('status')).toHaveTextContent('Loading');
    expect(screen.queryByText('BLOCK: 0')).not.toBeInTheDocument();
  });

  it('shows empty retained events', async () => {
    const data = fixture(); data.events_total = 0; data.events = [];
    vi.spyOn(apiClient, 'get').mockResolvedValue({ data });
    render(<MonitoringPage />);
    expect(await screen.findByText('No observed events in this window.')).toBeInTheDocument();
  });

  it('shows stale timestamps', async () => {
    const data = fixture(); data.generated_at = new Date(Date.now() - 120000).toISOString();
    vi.spyOn(apiClient, 'get').mockResolvedValue({ data });
    render(<MonitoringPage />);
    expect(await screen.findByText(/Stale monitoring data/)).toBeInTheDocument();
  });

  it.each([401, 403, 503])('handles status %s without displaying server messages', async status => {
    vi.spyOn(apiClient, 'get').mockRejectedValue({ isAxiosError: true, response: { status, data: { detail: 'SYNTHETIC_PRIVATE' } } });
    render(<MonitoringPage />);
    expect(await screen.findByRole('alert')).toHaveTextContent(status === 401 ? 'Unauthorized' : status === 403 ? 'Forbidden' : 'unavailable');
    expect(screen.queryByText(/SYNTHETIC_PRIVATE/)).not.toBeInTheDocument();
  });

  it('retains prior data as stale after network failure', async () => {
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({ data: fixture() }).mockRejectedValueOnce(new Error('SYNTHETIC_PRIVATE'));
    render(<MonitoringPage />);
    await screen.findByText('BLOCK: 1');
    fireEvent.click(screen.getByText('Refresh monitoring'));
    expect(await screen.findByText(/Stale monitoring data/)).toBeInTheDocument();
    expect(screen.getByText('BLOCK: 1')).toBeInTheDocument();
  });

  it('clears retained privileged metrics after forbidden refresh', async () => {
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({ data: fixture() }).mockRejectedValueOnce({ isAxiosError: true, response: { status: 403 } });
    render(<MonitoringPage />);
    await screen.findByText('BLOCK: 1');
    fireEvent.click(screen.getByText('Refresh monitoring'));
    await screen.findByText(/Forbidden/);
    expect(screen.queryByText('BLOCK: 1')).not.toBeInTheDocument();
  });

  it('shows partial evaluator failure', async () => {
    const data = fixture(); data.status = 'partial'; data.alerts = { status: 'unavailable', items: [] };
    vi.spyOn(apiClient, 'get').mockResolvedValue({ data });
    render(<MonitoringPage />);
    expect(await screen.findByText(/Partial monitoring coverage/)).toBeInTheDocument();
    expect(screen.getByText('Alert evaluator unavailable')).toBeInTheDocument();
  });

  it('changes bounded window with a fresh request', async () => {
    const get = vi.spyOn(apiClient, 'get').mockResolvedValue({ data: fixture() });
    render(<MonitoringPage />);
    await screen.findByText('BLOCK: 1');
    fireEvent.change(screen.getByLabelText('Time window'), { target: { value: '60' } });
    await waitFor(() => expect(get).toHaveBeenLastCalledWith('/monitoring/summary', expect.objectContaining({ params: { window_seconds: 60, limit: 20 } })));
  });

  it.each(['admin', 'analyst', 'developer', 'ml_engineer', 'viewer'] as Role[])('respects existing audit permission for %s', async role => {
    auth.allowed = hasPermission(role, 'audit:view');
    const get = vi.spyOn(apiClient, 'get').mockResolvedValue({ data: fixture() });
    render(<MonitoringPage />);
    if (auth.allowed) await screen.findByText('BLOCK: 1');
    else { expect(screen.getByRole('alert')).toHaveTextContent('Forbidden'); expect(get).not.toHaveBeenCalled(); }
  });

  it('formats missing and measured latency distinctly', () => {
    expect(metric(null, ' ms')).toBe('Not measured'); expect(metric(0, ' ms')).toBe('0 ms');
  });

  it.each(['health', 'gateway', 'detection', 'latency', 'alerts'])('rejects partial API response missing %s', key => {
    const data = fixture() as Record<string, unknown>; delete data[key];
    expect(() => parseMonitoring(data)).toThrow('Monitoring response unavailable');
  });

  it('rejects unknown metadata, invalid metrics, and unsafe event strings', () => {
    const data = fixture(); data.events[0].kind = 'SYNTHETIC_PRIVATE';
    expect(() => parseMonitoring(data)).toThrow();
    const bad = fixture(); bad.latency.detection.p95_ms = Infinity;
    expect(() => parseMonitoring(bad)).toThrow();
    const health = fixture(); Object.assign(health.health, { SYNTHETIC_PRIVATE: 'available' });
    expect(() => parseMonitoring(health)).toThrow();
  });
});
