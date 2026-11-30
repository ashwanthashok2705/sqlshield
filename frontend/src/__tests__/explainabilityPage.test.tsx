/**
 * Unit & Integration Tests for SHAP Explainability Studio
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ExplainabilityPage } from '../pages/explain/ExplainabilityPage';
import { explainService } from '../services/explainService';
import * as ToastContextModule from '../context/ToastContext';
import { ExplainResponse } from '../types/explain';

const mockExplainResponse: ExplainResponse = {
  query: "SELECT * FROM users WHERE '1'='1';",
  predicted_class: 1,
  malicious_probability: 0.982,
  explained_target: 'decision_margin',
  decision_margin: 2.45,
  base_value: -1.82,
  additivity_delta: 0.0,
  top_positive_features: [
    {
      feature_name: "ngram ' or '1'='1",
      shap_value: 1.85,
      feature_value: 1.0,
      direction: 'push_malicious',
    },
    {
      feature_name: 'keyword or',
      shap_value: 0.95,
      feature_value: 1.0,
      direction: 'push_malicious',
    },
  ],
  top_negative_features: [
    {
      feature_name: 'regular select statement',
      shap_value: -0.35,
      feature_value: 1.0,
      direction: 'push_benign',
    },
  ],
  human_readable_explanation: 'Strong tautological boolean features push decision margin towards malicious.',
  status: 'AVAILABLE',
  inference_time_ms: 18.2,
  semantics_note: 'Uncalibrated ensemble decision margin',
};

describe('ExplainabilityPage Component', () => {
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

  it('renders SHAP query input, explanation banner, and controls', () => {
    render(
      <MemoryRouter>
        <ExplainabilityPage />
      </MemoryRouter>
    );

    expect(screen.getByText('SHAP Explainability Studio')).toBeInTheDocument();
    expect(
      screen.getByPlaceholderText(/Enter SQL statement for SHAP feature attribution/i)
    ).toBeInTheDocument();
    expect(screen.getByText('Compute Attributions')).toBeInTheDocument();
  });

  it('computes SHAP explanation and displays waterfall feature attribution bars', async () => {
    vi.spyOn(explainService, 'getExplanation').mockResolvedValue(mockExplainResponse);

    render(
      <MemoryRouter>
        <ExplainabilityPage />
      </MemoryRouter>
    );

    const textarea = screen.getByPlaceholderText(/Enter SQL statement for SHAP feature attribution/i);
    fireEvent.change(textarea, { target: { value: "SELECT * FROM users WHERE '1'='1';" } });

    const computeBtn = screen.getByText('Compute Attributions');
    fireEvent.click(computeBtn);

    await waitFor(() => {
      expect(screen.getByText("ngram ' or '1'='1")).toBeInTheDocument();
      expect(screen.getByText('keyword or')).toBeInTheDocument();
      expect(screen.getByText('regular select statement')).toBeInTheDocument();
      expect(screen.getByText('+1.8500')).toBeInTheDocument();
    });
  });
});
