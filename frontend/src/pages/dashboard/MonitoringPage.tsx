import React, { useEffect, useState } from 'react';
import axios from 'axios';
import { useAuth } from '../../context/AuthContext';
import { monitoringService, MonitoringSummary } from '../../services/monitoringService';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';

export const metric = (value: number | null, unit = '') => value === null ? 'Not measured' : `${value.toLocaleString()}${unit}`;

export const MonitoringPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const allowed = hasPermission('audit:view');
  const [data, setData] = useState<MonitoringSummary | null>(null);
  const [windowSeconds, setWindow] = useState(300);
  const [refresh, setRefresh] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!allowed) { setData(null); setLoading(false); return; }
    const abort = new AbortController();
    let active = true;
    setLoading(true); setError(null);
    monitoringService.summary(windowSeconds, abort.signal).then(result => {
      if (active) { setData(result); setNow(Date.now()); }
    }).catch((err: unknown) => {
      if (!active) return;
      const status = axios.isAxiosError(err) ? err.response?.status : undefined;
      if (status === 401 || status === 403) setData(null);
      setError(status === 401 ? 'Unauthorized. Sign in again.' : status === 403 ? 'Forbidden. Audit permission required.' : 'Monitoring API unavailable. Retained data may be stale.');
    }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; abort.abort(); };
  }, [allowed, windowSeconds, refresh]);
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 15000); return () => clearInterval(timer); }, []);
  if (!allowed) return <p role="alert">Forbidden. Audit permission required.</p>;
  const stale = data && (error !== null || now - Date.parse(data.generated_at) > 60000);
  return <div className="sq-monitoring" aria-label="Operations monitoring">
    <PageHeader title="Operations monitoring" subtitle="Detection decisions, gateway enforcement, and execution outcomes are separate measurements." breadcrumbs={[{ label: "Workspace" }, { label: "Monitoring" }]}/>
    <div className="sq-toolbar">
    <label>Time window <select value={windowSeconds} onChange={e => { setData(null); setWindow(Number(e.target.value)); }}>
      <option value={60}>1 minute</option><option value={300}>5 minutes</option><option value={3600}>1 hour</option>
    </select></label>{' '}
    <button onClick={() => setRefresh(v => v + 1)} disabled={loading}>Refresh monitoring</button></div>
    {loading && <p role="status">Loading monitoring…</p>}
    {error && <p role="alert" className="sq-notice sq-error">{error}</p>}
    {data && <>
      <p className="sq-meta">Source: process retained events · Window: {data.window_seconds} seconds · Updated {new Date(data.generated_at).toLocaleTimeString()}</p>
      <p className="sq-meta">Instance: {data.instance_id}. Process age: {data.coverage.process_age_seconds} seconds. Memory only; gateway delivery is optional.</p>
      {stale && <p role="status">Stale monitoring data. Refresh to obtain current measurements.</p>}
      {(data.status === 'partial' || data.coverage.window_truncated || data.coverage.metrics_failures > 0) && <p role="alert">Partial monitoring coverage. Counts may be incomplete.</p>}
      {data.gateway.protected_requests === 0 && <p className="sq-notice">No gateway events delivered in this window. This does not establish zero protected activity; check the operator bridge and collection window.</p>}
      {data.events_total === 0 && <p>No observed events in this window.</p>}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 20, marginTop: 24 }}>
        <Card><h2>Detection activity</h2><p>Inputs received: {data.detection.requests}</p><p>Normal predictions: {data.detection.normal}</p><p>SQL injection predictions: {data.detection.sql_injection}</p><p>Failures: {data.detection.failures} · Degraded: {data.detection.degraded}</p>
          <h3>Detector decisions</h3>{Object.entries(data.detection.decisions).filter(([key]) => ['ALLOW', 'MONITOR', 'REVIEW', 'BLOCK'].includes(key)).map(([key, count]) => <p key={key}>{key}: {count}</p>)}
          <p>BLOCK is a recommendation, not proof of prevention.</p></Card>
        <Card><h2>Gateway enforcement</h2><p>Protected requests observed: {data.gateway.protected_requests}</p><p>Permitted: {data.gateway.permitted} · Monitored: {data.gateway.monitored}</p><p>Denied or held: {data.gateway.denied}</p><p>Error rate: {data.gateway.error_rate === null ? 'Not measured' : `${(data.gateway.error_rate * 100).toFixed(1)}%`}</p>
          <h3>Protected execution</h3><p>Succeeded: {data.gateway.execution_succeeded} · Failed: {data.gateway.execution_failed} · Unknown: {data.gateway.execution_unknown}</p><p>Permission does not prove successful execution. Missing gateway events do not prove zero activity.</p></Card>
        <Card><h2>Latency</h2>{(['detection', 'enforcement', 'operation', 'http_request', 'gateway_overhead'] as const).map(name => <p key={name}>{name}: p50 {metric(data.latency[name].p50_ms, ' ms')}, p95 {metric(data.latency[name].p95_ms, ' ms')}, p99 {metric(data.latency[name].p99_ms, ' ms')} ({data.latency[name].count} samples)</p>)}<p>Enforcement includes detector round trip. Gateway overhead excludes the detector client call and includes required audit acknowledgement when configured. Timings end before optional sink delivery.</p></Card>
        <Card><h2>Component health</h2>{Object.entries(data.health).map(([name, value]) => <p key={name}>{name}: {value === null ? 'unknown' : String(value)}</p>)}<p>Database and connectivity are unknown without a probe. Liveness alone is not detection readiness.</p></Card>
        <Card><h2>Security signals</h2><p>Authentication failures: {data.security.authentication_failures}</p><p>Authorization failures: {data.security.authorization_failures}</p><p>Validation failures: {data.security.validation_failures}</p><p>Persistence failures: {data.security.audit_failures}</p></Card>
        <Card><h2>Operational alerts</h2>{data.alerts.status === 'unavailable' ? <p role="alert">Alert evaluator unavailable</p> : data.alerts.items.map(a => <p key={a.name}>{a.name}: {a.status} ({a.severity}, {a.samples} samples)</p>)}<p>Evaluated on read. Unknown means insufficient evidence, not resolved.</p></Card>
      </div>
      <h2 style={{ marginTop: 28 }}>Recent safe events</h2>
      <div className="sq-table-wrap"><table><caption>Latest 20 retained events; no request payloads</caption><thead><tr><th>Time</th><th>Source</th><th>Event</th><th>Decision</th><th>Enforcement</th><th>Execution</th></tr></thead><tbody>{data.events.map(e => <tr key={e.event_id}><td>{new Date(e.timestamp).toLocaleTimeString()}</td><td>{e.source}</td><td>{e.kind}</td><td>{e.decision ?? '—'}</td><td>{e.outcome ?? '—'}</td><td>{e.execution ?? '—'}</td></tr>)}</tbody></table></div>
    </>}
  </div>;
};
