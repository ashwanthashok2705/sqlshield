/**
 * Radial Risk Gauge Component
 * Visualizes hybrid risk score (0-100) and decision thresholds using an SVG radial meter.
 */

import React from 'react';
import { Decision, RiskLevel } from '../../types/detection';

export interface RiskMeterProps {
  score: number; // 0.0 to 100.0
  decision?: Decision | string;
  riskLevel?: RiskLevel | string;
  size?: number; // width & height in px, default 200
  showDetails?: boolean;
}

export const RiskMeter: React.FC<RiskMeterProps> = ({
  score,
  decision,
  riskLevel,
  size = 200,
  showDetails = true,
}) => {
  if (!Number.isFinite(score) || score < 0 || score > 100) {
    return <div role="status">Risk score unavailable</div>;
  }
  const clampedScore = Math.max(0, Math.min(100, isNaN(score) ? 0 : score));

  // Determine color based on backend Phase 6 thresholds
  // ALLOW: < 20
  // MONITOR: 20 - 39.99
  // REVIEW: 40 - 69.99
  // BLOCK: >= 70
  const getColor = (s: number) => {
    if (s >= 70) return '#DC2626'; // Rose / Block
    if (s >= 40) return '#C2410C'; // Orange / Review
    if (s >= 20) return '#B45309'; // Amber / Monitor
    return '#059669'; // Emerald / Allow
  };

  const currentColor = getColor(clampedScore);

  // SVG Gauge calculations (240 degree arc from 150 deg to 390 deg)
  const strokeWidth = 14;
  const radius = (size - strokeWidth * 2) / 2;
  const center = size / 2;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 0.75; // 270 degree arc
  const totalArcLength = circumference * arcFraction;
  const filledLength = (clampedScore / 100) * totalArcLength;

  // Arc start angle is 135 deg, rotating to 405 deg
  const startAngle = 135;

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        position: 'relative',
        width: size,
      }}
    >
      <svg role="img" aria-label={`Risk score ${clampedScore} out of 100`}
        width={size}
        height={size * 0.85}
        viewBox={`0 0 ${size} ${size * 0.9}`}
        style={{ overflow: 'visible' }}
      >
        {/* Glow filter */}
        <defs>
          <filter id={`glow-${clampedScore}`} x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feComposite in="SourceGraphic" in2="blur" operator="over" />
          </filter>
        </defs>

        {/* Background Track Arc */}
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke="#E2E8F0"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={`${totalArcLength} ${circumference}`}
          transform={`rotate(${startAngle} ${center} ${center})`}
        />

        {/* Threshold Markers (20%, 40%, 70%) */}
        {[20, 40, 70].map((threshold) => {
          const angleDeg = startAngle + (threshold / 100) * (arcFraction * 360);
          const angleRad = (angleDeg * Math.PI) / 180;
          const tickR1 = radius - strokeWidth / 2 - 2;
          const tickR2 = radius + strokeWidth / 2 + 2;
          const x1 = center + tickR1 * Math.cos(angleRad);
          const y1 = center + tickR1 * Math.sin(angleRad);
          const x2 = center + tickR2 * Math.cos(angleRad);
          const y2 = center + tickR2 * Math.sin(angleRad);
          return (
            <line
              key={threshold}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke="rgba(255, 255, 255, 0.3)"
              strokeWidth={1.5}
            />
          );
        })}

        {/* Dynamic Colored Filled Arc */}
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke={currentColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={`${filledLength} ${circumference}`}
          transform={`rotate(${startAngle} ${center} ${center})`}
          
          style={{
            transition: 'stroke-dasharray 0.8s cubic-bezier(0.4, 0, 0.2, 1), stroke 0.4s ease',
          }}
        />

        {/* Center Text Container */}
        <g transform={`translate(${center}, ${center - 8})`}>
          <text
            textAnchor="middle"
            dominantBaseline="central"
            style={{
              fontSize: size * 0.2,
              fontWeight: 800,
              fontFamily: 'var(--font-mono)',
              fill: 'var(--text-primary)',
            }}
          >
            {clampedScore.toFixed(1)}
          </text>
          <text
            y={size * 0.12}
            textAnchor="middle"
            dominantBaseline="central"
            style={{
              fontSize: '0.8125rem',
              fontWeight: 600,
              fill: 'var(--text-muted)',
              textTransform: 'uppercase',
              letterSpacing: '0.05em',
            }}
          >
            / 100 Risk
          </text>
        </g>
      </svg>

      {/* Decision Pill & Risk Level under the gauge */}
      {showDetails && (decision || riskLevel) && (
        <div
          style={{
            marginTop: '-10px',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: '4px',
          }}
        >
          {decision && (
            <div
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                padding: '4px 12px',
                borderRadius: '9999px',
                backgroundColor: `${currentColor}18`,
                border: `1px solid ${currentColor}60`,
                color: currentColor,
                fontSize: '0.8125rem',
                fontWeight: 700,
                fontFamily: 'var(--font-mono)',
                letterSpacing: '0.05em',
                textTransform: 'uppercase',
              }}
            >
              {decision}
            </div>
          )}
          {riskLevel && (
            <span
              style={{
                fontSize: '0.8125rem',
                fontWeight: 600,
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
              }}
            >
              {riskLevel} Risk
            </span>
          )}
        </div>
      )}
    </div>
  );
};

export default RiskMeter;
