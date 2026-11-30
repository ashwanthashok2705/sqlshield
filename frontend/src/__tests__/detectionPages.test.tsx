/**
 * Unit & Integration Tests for Detection Playground & Batch Detection
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { DetectionPage } from '../pages/detection/DetectionPage';
import { BatchDetectionPage } from '../pages/detection/BatchDetectionPage';
import { detectionService } from '../services/detectionService';
import * as ToastContextModule from '../context/ToastContext';
import { DetectionResponse, BatchDetectionResponse } from '../types/detection';

const mockDetectionResult: DetectionResponse = {
  request_id: 'req-12345678',
  timestamp: '2026-11-13T12:00:00Z',
  status: 'success',
  input_length: 32,
  hybrid_risk_score: 98.95,
  risk_level: 'CRITICAL',
  decision: 'BLOCK',
  decision_explanation: 'High confidence malicious injection with critical rule match.',
  is_blocked: true,
  ml_result: {
    model_id: 'calibrated_linear_svm',
    model_version: 'v1.0.0',
    predicted_class: 1,
    malicious_probability: 0.985,
    confidence: 0.985,
    operating_threshold: 0.21,
    inference_time_ms: 4.2,
    status: 'AVAILABLE',
  },
  rule_result: {
    is_malicious: true,
    match_count: 1,
    highest_severity: 'CRITICAL',
    rules_evaluated: 15,
    evaluation_time_ms: 1.8,
    status: 'AVAILABLE',
    matches: [
      {
        rule_id: 'RULE-001',
        rule_name: 'Tautology / Boolean Always-True',
        category: 'BOOLEAN_BASED',
        severity: 'CRITICAL',
        confidence: 1.0,
        matched_pattern: "' OR '1'='1",
        evidence_summary: 'Detects boolean tautology injection',
        dbms_scope: ['ANY'],
      },
    ],
  },
  anomaly_result: {
    model_id: 'isolation_forest',
    model_version: 'v1.0.0',
    is_anomaly: false,
    raw_score: -0.12,
    anomaly_score: 0.12,
    normalized_score: 0.12,
    threshold: 0.0,
    observation_mode: true,
    weight: 0.0,
    inference_time_ms: 2.1,
    status: 'AVAILABLE',
    top_deviating_features: [],
  },
  evidence: {
    primary_signals: ['RULE-001'],
    supporting_signals: ['SVM Probability 0.985'],
    conflicting_signals: [],
    evidence_snippets: ["' OR '1'='1"],
    matched_spans: [],
    has_override: false,
  },
  total_latency_ms: 8.1,
  degraded_mode: false,
  warnings: [],
};

const mockBatchResult: BatchDetectionResponse = {
  batch_id: 'batch-test-123',
  total_queries: 2,
  processed_count: 2,
  successful_count: 2,
  failed_count: 0,
  total_latency_ms: 14.5,
  results: [
    {
      index: 0,
      status: 'success',
      detection: {
        ...mockDetectionResult,
        hybrid_risk_score: 95.0,
        decision: 'BLOCK',
        risk_level: 'CRITICAL',
      },
    },
    {
      index: 1,
      status: 'success',
      detection: {
        ...mockDetectionResult,
        hybrid_risk_score: 5.0,
        decision: 'ALLOW',
        risk_level: 'LOW',
        rule_result: {
          ...mockDetectionResult.rule_result,
          is_malicious: false,
          match_count: 0,
          highest_severity: 'NONE',
          matches: [],
        },
        ml_result: {
          ...mockDetectionResult.ml_result,
          predicted_class: 0,
          malicious_probability: 0.02,
        },
      },
    },
  ],
};

describe('Detection Operations Pages', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(ToastContextModule, 'useToast').mockReturnValue({
      toasts: [],
      addToast: vi.fn(),
      removeToast: vi.fn(),
      showSuccess: vi.fn(),
      showError: vi.fn(),
      showWarning: vi.fn(),
      showInfo: vi.fn(),
    });
  });

  describe('DetectionPage Component', () => {
    it('renders SQL query editor, character counter, and sample attack buttons', () => {
      render(
        <MemoryRouter>
          <DetectionPage />
        </MemoryRouter>
      );
      expect(screen.getByRole('heading', { name: /Detection Playground/i })).toBeInTheDocument();
      expect(screen.getByPlaceholderText(/Enter SQL statement or payload/i)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Evaluate Query/i })).toBeInTheDocument();
      expect(screen.getByText(/Auth Bypass/i)).toBeInTheDocument();
    });

    it('populates query when sample attack preset button is clicked', () => {
      render(
        <MemoryRouter>
          <DetectionPage />
        </MemoryRouter>
      );
      const tautologyBtn = screen.getByText(/Auth Bypass/i);
      fireEvent.click(tautologyBtn);
      const textarea = screen.getByPlaceholderText(/Enter SQL statement or payload/i) as HTMLTextAreaElement;
      expect(textarea.value).toContain("' OR '1'='1");
    });

    it('submits query and displays risk meter and telemetry breakdown on success', async () => {
      vi.spyOn(detectionService, 'detectSingle').mockResolvedValueOnce(mockDetectionResult);

      render(
        <MemoryRouter>
          <DetectionPage />
        </MemoryRouter>
      );

      const textarea = screen.getByPlaceholderText(/Enter SQL statement or payload/i);
      fireEvent.change(textarea, { target: { value: "admin' OR '1'='1' --" } });

      const submitBtn = screen.getByRole('button', { name: /Evaluate Query/i });
      fireEvent.click(submitBtn);

      await waitFor(() => {
        expect(screen.getByText('RULE-001')).toBeInTheDocument();
        expect(screen.getByText('Tautology / Boolean Always-True')).toBeInTheDocument();
        expect(screen.getByText(/Supervised SVM/i)).toBeInTheDocument();
      });
    });
  });

  describe('BatchDetectionPage Component', () => {
    it('renders batch input area with 100 queries limit and sample batch loader', () => {
      render(
        <MemoryRouter>
          <BatchDetectionPage />
        </MemoryRouter>
      );
      expect(screen.getByRole('heading', { name: /Batch Query Evaluation/i })).toBeInTheDocument();
      expect(screen.getByText('Load Sample Batch')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /Evaluate 0 Queries/i })).toBeInTheDocument();
    });

    it('loads sample queries and displays batch results table on submission', async () => {
      vi.spyOn(detectionService, 'detectBatch').mockResolvedValueOnce(mockBatchResult);

      render(
        <MemoryRouter>
          <BatchDetectionPage />
        </MemoryRouter>
      );

      const loadSampleBtn = screen.getByText('Load Sample Batch');
      fireEvent.click(loadSampleBtn);

      const analyzeBtn = screen.getByRole('button', { name: /Evaluate \d+ Queries/i });
      fireEvent.click(analyzeBtn);

      await waitFor(() => {
        expect(screen.getByText(/Total Evaluated/i)).toBeInTheDocument();
        expect(screen.getByText(/Blocked \(Critical\)/i)).toBeInTheDocument();
        expect(screen.getByText(/Batch Item Results/i)).toBeInTheDocument();
      });
    });
  });
});
