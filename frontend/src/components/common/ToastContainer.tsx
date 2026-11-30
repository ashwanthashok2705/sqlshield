/**
 * Toast Notifications Container
 * Renders SOC dark-themed notifications with cyan/rose/emerald/amber accents.
 */

import React from 'react';
import { useToast, ToastType } from '../../context/ToastContext';
import { CheckCircle2, AlertTriangle, XCircle, Info, X } from 'lucide-react';

const getToastStyles = (type: ToastType) => {
  switch (type) {
    case 'success':
      return {
        borderColor: 'rgba(16, 185, 129, 0.4)',
        background: '#FFFFFF',
        iconColor: '#059669',
        titleColor: '#047857',
      };
    case 'error':
      return {
        borderColor: 'rgba(244, 63, 94, 0.4)',
        background: '#FFFFFF',
        iconColor: '#DC2626',
        titleColor: '#B91C1C',
      };
    case 'warning':
      return {
        borderColor: 'rgba(245, 158, 11, 0.4)',
        background: '#FFFFFF',
        iconColor: '#B45309',
        titleColor: '#92400E',
      };
    case 'info':
    default:
      return {
        borderColor: 'rgba(79, 70, 229, 0.4)',
        background: '#FFFFFF',
        iconColor: '#4F46E5',
        titleColor: '#4338CA',
      };
  }
};

const renderIcon = (type: ToastType) => {
  const size = 18;
  switch (type) {
    case 'success':
      return <CheckCircle2 size={size} color="#059669" />;
    case 'error':
      return <XCircle size={size} color="#DC2626" />;
    case 'warning':
      return <AlertTriangle size={size} color="#B45309" />;
    case 'info':
    default:
      return <Info size={size} color="#4F46E5" />;
  }
};

export const ToastContainer: React.FC = () => {
  const { toasts, removeToast } = useToast();

  if (toasts.length === 0) return null;

  return (
    <div
      style={{
        position: 'fixed',
        bottom: '24px',
        right: '24px',
        zIndex: 9999,
        display: 'flex',
        flexDirection: 'column',
        gap: '10px',
        maxWidth: '420px',
        width: 'calc(100% - 48px)',
        pointerEvents: 'none',
      }}
    >
      {toasts.map((toast) => {
        const styles = getToastStyles(toast.type);
        return (
          <div
            key={toast.id}
            role="alert"
            style={{
              pointerEvents: 'auto',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '12px',
              padding: '12px 16px',
              borderRadius: 'var(--radius-md)',
              border: `1px solid ${styles.borderColor}`,
              background: styles.background,
              backdropFilter: 'blur(12px)',
              boxShadow: '0 8px 24px rgba(20,33,61,.12)',
              color: 'var(--text-primary)',
              animation: 'slideInRight 0.25s cubic-bezier(0.16, 1, 0.3, 1)',
            }}
          >
            <div style={{ flexShrink: 0, marginTop: '2px' }}>
              {renderIcon(toast.type)}
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              {toast.title && (
                <div
                  style={{
                    fontSize: '0.8125rem',
                    fontWeight: 700,
                    color: styles.titleColor,
                    marginBottom: '2px',
                  }}
                >
                  {toast.title}
                </div>
              )}
              <div
                style={{
                  fontSize: '0.8125rem',
                  color: 'var(--text-secondary)',
                  lineHeight: 1.4,
                  wordBreak: 'break-word',
                }}
              >
                {toast.message}
              </div>
            </div>
            <button
              onClick={() => removeToast(toast.id)}
              aria-label="Close notification"
              style={{
                flexShrink: 0,
                background: 'transparent',
                border: 'none',
                color: 'var(--text-muted)',
                cursor: 'pointer',
                padding: '2px',
                borderRadius: '4px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <X size={14} />
            </button>
          </div>
        );
      })}
    </div>
  );
};
