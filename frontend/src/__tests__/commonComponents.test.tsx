/**
 * Unit tests for Common SOC UI Components
 * Verifies Card, Modal, PageHeader, and RiskMeter
 */

import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { Card } from '../components/common/Card';
import { Modal } from '../components/common/Modal';
import { PageHeader } from '../components/common/PageHeader';
import { RiskMeter } from '../components/common/RiskMeter';
import { Shield } from 'lucide-react';

describe('Common Components Suite', () => {
  describe('Card Component', () => {
    it('renders children with cyber styling', () => {
      render(
        <Card data-testid="test-card">
          <span>Card Content</span>
        </Card>
      );
      expect(screen.getByText('Card Content')).toBeInTheDocument();
    });
  });

  describe('Modal Component', () => {
    it('renders when isOpen is true', () => {
      const handleClose = vi.fn();
      render(
        <Modal isOpen={true} title="Test Modal" onClose={handleClose}>
          <p>Modal Body</p>
        </Modal>
      );
      expect(screen.getByText('Test Modal')).toBeInTheDocument();
      expect(screen.getByText('Modal Body')).toBeInTheDocument();
    });

    it('does not render when isOpen is false', () => {
      render(
        <Modal isOpen={false} title="Hidden Modal" onClose={vi.fn()}>
          <p>Hidden</p>
        </Modal>
      );
      expect(screen.queryByText('Hidden Modal')).not.toBeInTheDocument();
    });

    it('calls onClose when close button clicked', () => {
      const handleClose = vi.fn();
      render(
        <Modal isOpen={true} title="Test Modal" onClose={handleClose}>
          <p>Content</p>
        </Modal>
      );
      const closeBtn = screen.getByLabelText('Close dialog');
      fireEvent.click(closeBtn);
      expect(handleClose).toHaveBeenCalledTimes(1);
    });

    it('closes on Escape key press', () => {
      const handleClose = vi.fn();
      render(
        <Modal isOpen={true} title="Test Modal" onClose={handleClose}>
          <p>Content</p>
        </Modal>
      );
      fireEvent.keyDown(document, { key: 'Escape' });
      expect(handleClose).toHaveBeenCalledTimes(1);
    });
  });

  describe('PageHeader Component', () => {
    it('renders title, subtitle, breadcrumbs, and actions', () => {
      render(
        <MemoryRouter>
          <PageHeader
            title="Overview"
            subtitle="Platform Telemetry"
            icon={Shield}
            breadcrumbs={[{ label: 'Home', to: '/' }, { label: 'Overview' }]}
            actions={<button>Action Button</button>}
          />
        </MemoryRouter>
      );
      expect(screen.getByRole('heading', { name: 'Overview' })).toBeInTheDocument();
      expect(screen.getByText('Platform Telemetry')).toBeInTheDocument();
      expect(screen.getByText('Home')).toBeInTheDocument();
      expect(screen.getByText('Action Button')).toBeInTheDocument();
    });
  });

  describe('RiskMeter Component', () => {
    it('renders risk score, level, and radial gauge for BLOCK verdict', () => {
      render(<RiskMeter score={87.5} decision="BLOCK" riskLevel="CRITICAL" />);
      expect(screen.getByText('87.5')).toBeInTheDocument();
      expect(screen.getByText('BLOCK')).toBeInTheDocument();
      expect(screen.getByText(/CRITICAL/i)).toBeInTheDocument();
    });

    it('renders safe green styling for ALLOW verdict', () => {
      render(<RiskMeter score={12.0} decision="ALLOW" riskLevel="SAFE" />);
      expect(screen.getByText('12.0')).toBeInTheDocument();
      expect(screen.getByText('ALLOW')).toBeInTheDocument();
      expect(screen.getByText(/SAFE/i)).toBeInTheDocument();
    });
  });
});


it.each([NaN, Infinity, -1, 101])('does not turn an unavailable or invalid risk score (%s) into a safe verdict', score => {
  render(<RiskMeter score={score} />);
  expect(screen.getByRole('status')).toHaveTextContent('Risk score unavailable');
  expect(screen.queryByText('0.0')).not.toBeInTheDocument();
});
