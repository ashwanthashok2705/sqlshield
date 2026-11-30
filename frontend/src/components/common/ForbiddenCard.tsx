/**
 * 403 Forbidden Access Card
 * Displayed when an authenticated user lacks the required RBAC permissions.
 */

import React from 'react';
import { ShieldAlert, ArrowLeft } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { getRoleDisplayName } from '../../utils/rbac';

interface ForbiddenCardProps {
  requiredPermission?: string;
  message?: string;
}

export const ForbiddenCard: React.FC<ForbiddenCardProps> = ({
  requiredPermission,
  message,
}) => {
  const navigate = useNavigate();
  const { user } = useAuth();

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        minHeight: '400px',
        padding: '32px',
      }}
    >
      <div
        style={{
          maxWidth: '520px',
          width: '100%',
          backgroundColor: 'var(--bg-secondary)',
          border: '1px solid rgba(244, 63, 94, 0.3)',
          borderRadius: 'var(--radius-lg)',
          padding: '36px',
          textAlign: 'center',
          boxShadow: '0 20px 40px rgba(0, 0, 0, 0.6), 0 0 30px rgba(244, 63, 94, 0.1)',
        }}
      >
        <div
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            width: '64px',
            height: '64px',
            borderRadius: '50%',
            backgroundColor: 'rgba(244, 63, 94, 0.12)',
            border: '1px solid rgba(244, 63, 94, 0.4)',
            marginBottom: '20px',
            boxShadow: 'var(--glow-rose)',
          }}
        >
          <ShieldAlert size={32} color="#DC2626" />
        </div>

        <h2
          style={{
            fontSize: '1.5rem',
            fontWeight: 800,
            color: 'var(--text-primary)',
            marginBottom: '10px',
            letterSpacing: '-0.02em',
          }}
        >
          403 – Access Restricted
        </h2>

        <p
          style={{
            fontSize: '0.875rem',
            color: 'var(--text-secondary)',
            lineHeight: 1.6,
            marginBottom: '20px',
          }}
        >
          {message ||
            'Your current security role does not have authorization to access this operational capability.'}
        </p>

        {user && (
          <div
            style={{
              padding: '12px 16px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid var(--border-subtle)',
              marginBottom: '24px',
              textAlign: 'left',
              fontSize: '0.8125rem',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
              <span style={{ color: 'var(--text-muted)' }}>Authenticated User:</span>
              <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{user.username}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
              <span style={{ color: 'var(--text-muted)' }}>Assigned Role:</span>
              <span style={{ color: '#4F46E5', fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                {getRoleDisplayName(user.role)} ({user.role})
              </span>
            </div>
            {requiredPermission && (
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted)' }}>Required Permission:</span>
                <span style={{ color: '#B91C1C', fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                  {requiredPermission}
                </span>
              </div>
            )}
          </div>
        )}

        <button
          onClick={() => navigate(-1)}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '10px 20px',
            borderRadius: 'var(--radius-sm)',
            backgroundColor: 'rgba(255, 255, 255, 0.05)',
            border: '1px solid var(--border-subtle)',
            color: 'var(--text-primary)',
            fontSize: '0.875rem',
            fontWeight: 600,
            cursor: 'pointer',
            transition: 'all 0.2s ease',
          }}
        >
          <ArrowLeft size={16} />
          <span>Return to Previous View</span>
        </button>
      </div>
    </div>
  );
};
