/**
 * Reusable SOC Cyber Card Component
 */

import React from 'react';

export interface CardProps {
  title?: React.ReactNode;
  subtitle?: string;
  icon?: React.ReactNode;
  headerAction?: React.ReactNode;
  children: React.ReactNode;
  footer?: React.ReactNode;
  style?: React.CSSProperties;
  className?: string;
  glow?: 'cyan' | 'rose' | 'emerald' | 'amber' | 'none';
  noPadding?: boolean;
}

export const Card: React.FC<CardProps> = ({
  title,
  subtitle,
  icon,
  headerAction,
  children,
  footer,
  style,
  className = '',
  glow = 'none',
  noPadding = false,
}) => {
  const getGlowShadow = () => {
    switch (glow) {
      case 'cyan':
        return 'var(--glow-cyan)';
      case 'rose':
        return 'var(--glow-rose)';
      case 'emerald':
        return 'var(--glow-emerald)';
      case 'amber':
        return 'var(--glow-amber)';
      default:
        return '0 2px 5px rgba(20,33,61,.04)';
    }
  };

  return (
    <div className={`sq-card ${className}`}
      style={{
        backgroundColor: 'var(--bg-secondary)',
        borderRadius: 'var(--radius-md)',
        border: '1px solid var(--border-subtle)',
        boxShadow: getGlowShadow(),
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
        transition: 'border-color 0.2s ease, box-shadow 0.2s ease',
        ...style,
      }}
    >
      {(title || headerAction) && (
        <div className="sq-card-header"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '16px 20px',
            borderBottom: '1px solid var(--border-subtle)',
            backgroundColor: 'rgba(255, 255, 255, 0.015)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            {icon && <div>{icon}</div>}
            <div>
              {typeof title === 'string' ? (
                <h3
                  style={{
                    fontSize: '0.9375rem',
                    fontWeight: 700,
                    color: 'var(--text-primary)',
                    letterSpacing: '-0.01em',
                  }}
                >
                  {title}
                </h3>
              ) : (
                title
              )}
              {subtitle && (
                <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                  {subtitle}
                </p>
              )}
            </div>
          </div>
          {headerAction && <div>{headerAction}</div>}
        </div>
      )}

      <div
        style={{
          padding: noPadding ? '0' : '20px',
          flex: 1,
        }}
      >
        {children}
      </div>

      {footer && (
        <div
          style={{
            padding: '12px 20px',
            borderTop: '1px solid var(--border-subtle)',
            backgroundColor: 'rgba(255, 255, 255, 0.02)',
          }}
        >
          {footer}
        </div>
      )}
    </div>
  );
};

export default Card;
