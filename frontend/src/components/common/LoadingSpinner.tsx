/**
 * Glowing SOC Loading Spinner
 */

import React from 'react';
import { Loader2 } from 'lucide-react';

interface LoadingSpinnerProps {
  size?: number;
  message?: string;
  fullScreen?: boolean;
}

export const LoadingSpinner: React.FC<LoadingSpinnerProps> = ({
  size = 32,
  message = 'Authenticating with SQLShield...',
  fullScreen = false,
}) => {
  const content = (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: '14px',
        padding: '24px',
      }}
    >
      <div
        style={{
          position: 'relative',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
        }}
      >
        <Loader2
          size={size}
          color="#4F46E5"
          style={{
            animation: 'spin 1s linear infinite',
            filter: 'none',
          }}
        />
      </div>
      {message && (
        <span
          style={{
            fontSize: '0.8125rem',
            color: 'var(--text-secondary)',
            fontWeight: 500,
            letterSpacing: '0.02em',
          }}
        >
          {message}
        </span>
      )}
    </div>
  );

  if (fullScreen) {
    return (
      <div
        style={{
          position: 'fixed',
          inset: 0,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          backgroundColor: 'var(--bg-primary)',
          zIndex: 9998,
        }}
      >
        {content}
      </div>
    );
  }

  return content;
};
