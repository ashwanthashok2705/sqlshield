/**
 * Unit & Integration Tests for Detection Rules Catalog & ML Models Architecture Pages
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { RulesPage } from '../pages/rules/RulesPage';
import { ModelsPage } from '../pages/models/ModelsPage';
import { catalogService } from '../services/catalogService';
import { RuleCatalogResponse } from '../types/rules';
import { ModelInfoResponse } from '../types/models';
import * as ToastContextModule from '../context/ToastContext';

const mockRuleCatalog: RuleCatalogResponse = {
  total_rules: 2,
  enabled_rules: 2,
  rules: [
    {
      rule_id: 'RULE-001',
      rule_name: 'Tautology / Boolean Always-True',
      category: 'BOOLEAN_BASED',
      severity: 'CRITICAL',
      confidence: 1.0,
      dbms_scope: ['POSTGRESQL', 'MYSQL'],
      description: 'Detects boolean expressions that evaluate to always true (e.g., OR 1=1).',
      enabled: true,
      is_enabled: true,
    },
    {
      rule_id: 'RULE-002',
      rule_name: 'Union-Based Query Injection',
      category: 'UNION_BASED',
      severity: 'CRITICAL',
      confidence: 1.0,
      dbms_scope: ['POSTGRESQL', 'MYSQL'],
      description: 'Detects UNION SELECT statements aimed at leaking unauthorized database columns.',
      enabled: true,
      is_enabled: true,
    },
  ],
};

const mockModelInfo: ModelInfoResponse = {
  platform_version: '1.0.0',
  components: {
    supervised_ml: {
      model_name: 'Calibrated Linear SVM',
      model_version: 'svm-v1.0.0',
      model_type: 'LinearSVC + CalibratedClassifierCV',
      description: 'Supervised Linear SVM with Platt calibration',
      operating_threshold: 0.21,
      status: 'AVAILABLE',
      metrics: {
        accuracy: 0.9984,
        precision: 0.9982,
        recall: 0.9986,
      },
    },
    rule_engine: {
      model_name: 'Deterministic Heuristic Rule Engine',
      model_version: 'rules-v1.0.0',
      model_type: 'Regex + AST Pattern Engine',
      description: '15 Deterministic attack signature rules',
      rule_count: 15,
      status: 'AVAILABLE',
    },
    isolation_forest: {
      model_name: 'Isolation Forest Anomaly Detector',
      model_version: 'iforest-v1.0.0',
      model_type: 'IsolationForest',
      description: 'Unsupervised isolation forest baseline',
      contamination: 0.05,
      observation_mode: true,
      status: 'AVAILABLE',
    },
  },
};

const stableToast = {
  toasts: [],
  addToast: vi.fn(),
  removeToast: vi.fn(),
  showSuccess: vi.fn(),
  showError: vi.fn(),
  showWarning: vi.fn(),
  showInfo: vi.fn(),
};

describe('Rules & Models Architecture Pages', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(ToastContextModule, 'useToast').mockReturnValue(stableToast);
  });

  describe('RulesPage Component', () => {
    it('fetches and renders the catalog of deterministic detection rules', async () => {
      vi.spyOn(catalogService, 'getRuleCatalog').mockResolvedValue(mockRuleCatalog);

      render(
        <MemoryRouter>
          <RulesPage />
        </MemoryRouter>
      );

      expect(screen.getByText('Detection Rule Catalog')).toBeInTheDocument();

      await waitFor(() => {
        expect(screen.getByText('RULE-001')).toBeInTheDocument();
        expect(screen.getByText('Tautology / Boolean Always-True')).toBeInTheDocument();
        expect(screen.getByText('RULE-002')).toBeInTheDocument();
        expect(screen.getByText('Union-Based Query Injection')).toBeInTheDocument();
      });
    });
  });

  describe('ModelsPage Component', () => {
    it('fetches and renders hybrid pipeline parameters, SVM details, and offline evaluation metrics', async () => {
      vi.spyOn(catalogService, 'getModelInfo').mockResolvedValue(mockModelInfo);

      render(
        <MemoryRouter>
          <ModelsPage />
        </MemoryRouter>
      );

      expect(screen.getByText('Model & Engine Architecture')).toBeInTheDocument();

      await waitFor(() => {
        expect(screen.getByText(/S_hybrid = min/)).toBeInTheDocument();
        expect(screen.getByText(/Platt Calibrated/i)).toBeInTheDocument();
        expect(screen.getByText(/Passive Observation Mode/i)).toBeInTheDocument();
      });
    });
  });
});
