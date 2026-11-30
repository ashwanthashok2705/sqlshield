/**
 * Unit & Integration Tests for Detection History and Forensic Detail Views
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { HistoryPage } from '../pages/history/HistoryPage';
import { DetectionDetailPage } from '../pages/history/DetectionDetailPage';
import { historyService } from '../services/historyService';
import * as AuthContextModule from '../context/AuthContext';
import * as ToastContextModule from '../context/ToastContext';
import { DetectionHistoryListResponse, DetectionHistoryDetail } from '../types/history';

const mockHistoryResponse: DetectionHistoryListResponse = {
  items: [
    {
      id: '11111111-1111-1111-1111-111111111111',
      request_id: 'req-001',
      user_id: '00000000-0000-0000-0000-000000000001',
      input_hash: 'abcdef1234567890abcdef1234567890abcdef1234567890',
      input_type: 'RAW_SQL',
      input_length: 45,
      prediction: 'SQL_INJECTION',
      ml_confidence: 0.99,
      rule_score: 1.0,
      anomaly_score: -0.3,
      risk_score: 99.0,
      decision: 'BLOCK',
      matched_rules: {
        rule_ids: ['RULE-001'],
        match_count: 1,
        highest_severity: 'CRITICAL',
      },
      model_version: 'svm-v1.0.0',
      policy_version: 'p1.0',
      latency_ms: 8.5,
      created_at: '2026-11-13T10:00:00Z',
    },
  ],
  total: 1,
  page: 1,
  size: 20,
  pages: 1,
};

const mockDetailResponse: DetectionHistoryDetail = {
  ...mockHistoryResponse.items[0],
  raw_sample_redacted: "SELECT * FROM users WHERE id = '1' [REDACTED]",
  client_ip_hash: 'hmac_sha256_ip_hash_sample',
};

describe('History & Forensics Pages', () => {
  beforeEach(() => {
    vi.restoreAllMocks();

    vi.spyOn(AuthContextModule, 'useAuth').mockReturnValue({
      user: {
        id: 'admin-id',
        username: 'admin',
        email: 'admin@sqlshield.internal',
        role: 'admin',
        is_active: true,
        full_name: 'Admin User',
        last_login_at: null,
        created_at: '2026-11-01T00:00:00Z',
      },
      isAuthenticated: true,
      isLoading: false,
      error: null,
      login: vi.fn(),
      logout: vi.fn(),
      refreshProfile: vi.fn(),
      clearError: vi.fn(),
      hasPermission: vi.fn().mockReturnValue(true),
      hasAnyPermission: vi.fn().mockReturnValue(true),
      hasAllPermissions: vi.fn().mockReturnValue(true),
      hasRole: vi.fn().mockReturnValue(true),
    });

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

  describe('HistoryPage Component', () => {
    it('renders history table with records and filter controls', async () => {
      vi.spyOn(historyService, 'getHistory').mockResolvedValueOnce(mockHistoryResponse);

      render(
        <MemoryRouter>
          <HistoryPage />
        </MemoryRouter>
      );

      expect(screen.getByText('Threat & Detection History')).toBeInTheDocument();

      await waitFor(() => {
        expect(screen.getByText('abcdef1234567890...')).toBeInTheDocument();
        expect(screen.getByText('99.0')).toBeInTheDocument();
      });
    });

    it('opens confirmation modal when delete is triggered by admin', async () => {
      vi.spyOn(historyService, 'getHistory').mockResolvedValue(mockHistoryResponse);

      render(
        <MemoryRouter>
          <HistoryPage />
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(screen.getByTitle('Delete record (Admin only)')).toBeInTheDocument();
      });

      const deleteBtn = screen.getByTitle('Delete record (Admin only)');
      fireEvent.click(deleteBtn);

      expect(screen.getByText('Confirm Record Deletion')).toBeInTheDocument();
    });
  });

  describe('DetectionDetailPage Component', () => {
    it('fetches and displays deep forensic evidence for a specific detection UUID', async () => {
      vi.spyOn(historyService, 'getDetectionDetail').mockResolvedValueOnce(mockDetailResponse);

      render(
        <MemoryRouter initialEntries={['/history/11111111-1111-1111-1111-111111111111']}>
          <Routes>
            <Route path="/history/:id" element={<DetectionDetailPage />} />
          </Routes>
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(screen.getByText(/Forensic Inspection:/i)).toBeInTheDocument();
        expect(screen.getByText(/SELECT \* FROM users WHERE/i)).toBeInTheDocument();
        expect(screen.getByText('hmac_sha256_ip_hash_sample')).toBeInTheDocument();
      });
    });
  });
});
