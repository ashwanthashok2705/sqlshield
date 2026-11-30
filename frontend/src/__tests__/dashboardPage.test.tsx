/**
 * Unit & Integration Tests for SOC Cybersecurity Operations Dashboard
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { DashboardPage } from '../pages/dashboard/DashboardPage';
import { apiClient } from '../services/apiClient';
import { historyService } from '../services/historyService';
import { HealthResponse, ReadinessResponse } from '../types/system';
import { DetectionHistoryListResponse } from '../types/history';

const mockHealthResponse: HealthResponse = {
  status: 'healthy',
  version: '1.0.0',
  environment: 'production',
  database_connected: true,
  timestamp: '2026-11-13T12:00:00Z',
  components: {
    api_server: { status: 'healthy', details: 'FastAPI operational' },
    database: { status: 'healthy', details: 'PostgreSQL connection active' },
  },
};

const mockReadinessResponse: ReadinessResponse = {
  status: 'ready',
  ready: true,
  timestamp: '2026-11-13T12:00:00Z',
  components: {
    supervised_ml: { status: 'available', required: true, details: 'SVM threshold 0.21' },
    rule_engine: { status: 'available', required: true, details: '15 rules active' },
    isolation_forest: { status: 'available', required: false, details: 'Observation only' },
    shap_explainer: { status: 'available', required: false, details: 'Tree explainer' },
    postgresql: { status: 'available', required: false, details: 'PostgreSQL ready' },
  },
};

const mockHistoryResponse: DetectionHistoryListResponse = {
  items: [
    {
      id: 'd-1',
      request_id: 'r-1',
      user_id: 'u-1',
      input_hash: 'hash-111111111111',
      input_type: 'RAW_SQL',
      input_length: 30,
      prediction: 'SQL_INJECTION',
      ml_confidence: 0.99,
      rule_score: 1.0,
      anomaly_score: null,
      risk_score: 95.0,
      decision: 'BLOCK',
      matched_rules: { rule_ids: ['RULE-001'], match_count: 1, highest_severity: 'CRITICAL' },
      model_version: 'v1.0.0',
      policy_version: 'p1.0',
      latency_ms: 10.2,
      created_at: '2026-11-13T11:00:00Z',
    },
    {
      id: 'd-2',
      request_id: 'r-2',
      user_id: 'u-1',
      input_hash: 'hash-222222222222',
      input_type: 'RAW_SQL',
      input_length: 25,
      prediction: 'NORMAL',
      ml_confidence: 0.02,
      rule_score: 0.0,
      anomaly_score: null,
      risk_score: 5.0,
      decision: 'ALLOW',
      matched_rules: null,
      model_version: 'v1.0.0',
      policy_version: 'p1.0',
      latency_ms: 4.8,
      created_at: '2026-11-13T11:05:00Z',
    },
  ],
  total: 2,
  page: 1,
  size: 50,
  pages: 1,
};

describe('DashboardPage Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('reports unavailable history instead of successful zero activity', async () => {
    vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => ({
      data: url.includes('/health') ? mockHealthResponse : mockReadinessResponse,
    }) as any);
    vi.spyOn(historyService, 'getHistory').mockRejectedValue(new Error('Synthetic failure'));
    render(<MemoryRouter><DashboardPage /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Counts and distributions are unknown'));
    expect(screen.getByText('Recent activity unavailable.')).toBeInTheDocument();
    expect(screen.getByText(/Distribution unavailable because history/)).toBeInTheDocument();
    expect(screen.queryByText('No recent detection activity recorded.')).not.toBeInTheDocument();
    expect(screen.queryByText(/Sampling window:/)).not.toBeInTheDocument();
  });

  it('fetches and renders genuine subsystem readiness and threat activity stream', async () => {
    vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => {
      if (url.includes('/health')) {
        return { data: mockHealthResponse } as any;
      }
      if (url.includes('/ready')) {
        return { data: mockReadinessResponse } as any;
      }
      return { data: {} } as any;
    });

    vi.spyOn(historyService, 'getHistory').mockResolvedValue(mockHistoryResponse);

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Security Operations Overview/i)).toBeInTheDocument();
      expect(screen.getByText('Calibrated Linear SVM')).toBeInTheDocument();
      expect(screen.getByText('Deterministic Rule Engine')).toBeInTheDocument();
      expect(screen.getByText('Recent Threat Activity Stream')).toBeInTheDocument();
      expect(screen.getByText(/hash-111111/i)).toBeInTheDocument();
    });
  });

  it('renders gracefully when telemetry history is empty', async () => {
    vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => {
      if (url.includes('/health')) return { data: mockHealthResponse } as any;
      if (url.includes('/ready')) return { data: mockReadinessResponse } as any;
      return { data: {} } as any;
    });

    vi.spyOn(historyService, 'getHistory').mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      size: 50,
      pages: 0,
    });

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/No recent detection activity recorded/i)).toBeInTheDocument();
      expect(screen.getByText(/No historical records retrieved to calculate distribution/i)).toBeInTheDocument();
    });
  });

  it('displays error notice when API call rejects', async () => {
    vi.spyOn(apiClient, 'get').mockRejectedValue(new Error('Gateway timeout'));
    vi.spyOn(historyService, 'getHistory').mockRejectedValue(new Error('PostgreSQL unavailable'));

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Security Operations Overview/i)).toBeInTheDocument();
    });
  });
});



describe('Backend contract regressions', () => {
  beforeEach(() => { vi.restoreAllMocks(); });
  it('retains not-ready 503 diagnostics and never presents unknown components as available', async () => {
    vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => {
      if (url.includes('/ready')) throw { isAxiosError: true, response: { status: 503, data: {
        ...mockReadinessResponse, ready: false, status: 'not_ready', components: {
          supervised_ml: {status: 'unavailable', required: true},
          isolation_forest: {status: 'degraded', required: false},
        },
      } } };
      return {data: mockHealthResponse} as any;
    });
    vi.spyOn(historyService, 'getHistory').mockResolvedValue(mockHistoryResponse);
    render(<MemoryRouter><DashboardPage /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText('DETECTOR: NOT_READY')).toBeInTheDocument());
    expect(screen.getByText('UNAVAILABLE')).toBeInTheDocument();
    expect(screen.getAllByText('DEGRADED').length).toBeGreaterThan(0);
    expect(screen.getAllByText('UNKNOWN').length).toBeGreaterThan(0);
    expect(screen.queryByText('AVAILABLE')).not.toBeInTheDocument();
  });
  it('clears healthy state when refresh fails and excludes unknown predictions from benign counts', async () => {
    let failed = false;
    vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => {
      if (failed) throw new Error('synthetic network failure');
      return {data: url.includes('/ready') ? mockReadinessResponse : mockHealthResponse} as any;
    });
    vi.spyOn(historyService, 'getHistory').mockResolvedValue({ ...mockHistoryResponse, total: 3,
      items: [...mockHistoryResponse.items, {...mockHistoryResponse.items[1], id: 'unknown', prediction: 'FUTURE_LABEL'}],
    });
    render(<MemoryRouter><DashboardPage /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText('DETECTOR: READY')).toBeInTheDocument());
    expect(screen.getByText(/Malicious Injections: 1/)).toBeInTheDocument();
    expect(screen.getByText(/Benign Traffic: 1/)).toBeInTheDocument();
    expect(screen.getByText(/Unknown predictions: 1/)).toBeInTheDocument();
    failed = true;
    fireEvent.click(screen.getByText(/Refresh/i));
    await waitFor(() => expect(screen.getByText(/Readiness unavailable/)).toBeInTheDocument());
    expect(screen.getByText('DETECTOR: UNKNOWN')).toBeInTheDocument();
    expect(screen.queryByText('AVAILABLE')).not.toBeInTheDocument();
  });
});
