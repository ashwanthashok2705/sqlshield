import React from 'react';

export type StatusValue =
  | 'healthy'
  | 'degraded'
  | 'offline'
  | 'unhealthy'
  | 'initialized'
  | 'available'
  | 'unavailable'
  | 'ready'
  | 'not_ready'
  | 'ALLOW'
  | 'MONITOR'
  | 'REVIEW'
  | 'BLOCK'
  | string;

interface StatusBadgeProps {
  status: StatusValue;
  label?: string;
  size?: 'sm' | 'md';
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status, label, size = 'md' }) => {
  const getColors = () => {
    const normalized = (status || '').toLowerCase();
    switch (normalized) {
      case 'healthy':
      case 'available':
      case 'ready':
      case 'allow':
        return {
          bg: 'rgba(16, 185, 129, 0.12)',
          border: 'rgba(16, 185, 129, 0.3)',
          text: '#047857',
          dot: '#059669',
          glow: '0 0 8px rgba(16, 185, 129, 0.5)',
        };
      case 'initialized':
        return {
          bg: 'rgba(59, 130, 246, 0.12)',
          border: 'rgba(59, 130, 246, 0.3)',
          text: '#4338CA',
          dot: '#4338CA',
          glow: '0 0 8px rgba(59, 130, 246, 0.5)',
        };
      case 'monitor':
      case 'degraded':
      case 'review':
        return {
          bg: 'rgba(245, 158, 11, 0.12)',
          border: 'rgba(245, 158, 11, 0.3)',
          text: '#92400E',
          dot: '#B45309',
          glow: '0 0 8px rgba(245, 158, 11, 0.5)',
        };
      case 'offline':
      case 'unhealthy':
      case 'unavailable':
      case 'not_ready':
      case 'block':
      default:
        return {
          bg: 'rgba(244, 63, 94, 0.12)',
          border: 'rgba(244, 63, 94, 0.3)',
          text: '#B91C1C',
          dot: '#DC2626',
          glow: '0 0 8px rgba(244, 63, 94, 0.5)',
        };
    }
  };

  const colors = getColors();
  const displayLabel = label || status.toUpperCase();

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        padding: size === 'sm' ? '2px 8px' : '4px 12px',
        borderRadius: '9999px',
        backgroundColor: colors.bg,
        border: `1px solid ${colors.border}`,
        color: colors.text,
        fontSize: size === 'sm' ? '0.75rem' : '0.8125rem',
        fontWeight: 600,
        letterSpacing: '0.03em',
        fontFamily: 'var(--font-mono)',
        textTransform: 'uppercase',
      }}
    >
      <span
        style={{
          width: '6px',
          height: '6px',
          borderRadius: '50%',
          backgroundColor: colors.dot,
          boxShadow: 'none',
        }}
      />
      {displayLabel}
    </span>
  );
};
