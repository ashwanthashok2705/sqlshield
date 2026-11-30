/**
 * Risk and Decision Styling Utilities
 */

import { Decision } from '../types/detection';

export interface BadgeStyle {
  label: string;
  color: string;
  bg: string;
  border: string;
}

export const getDecisionBadgeStyle = (decision?: string | Decision): BadgeStyle => {
  switch (decision) {
    case 'BLOCK':
      return {
        label: 'BLOCK',
        color: '#B91C1C',
        bg: 'rgba(244, 63, 94, 0.12)',
        border: 'rgba(244, 63, 94, 0.3)',
      };
    case 'REVIEW':
      return {
        label: 'REVIEW',
        color: '#C2410C',
        bg: 'rgba(249, 115, 22, 0.12)',
        border: 'rgba(249, 115, 22, 0.3)',
      };
    case 'MONITOR':
      return {
        label: 'MONITOR',
        color: '#B45309',
        bg: 'rgba(245, 158, 11, 0.12)',
        border: 'rgba(245, 158, 11, 0.3)',
      };
    case 'ALLOW':
      return {
        label: 'ALLOW',
        color: '#047857',
        bg: 'rgba(16, 185, 129, 0.12)',
        border: 'rgba(16, 185, 129, 0.3)',
      };
    default:
      return {
        label: decision || 'UNKNOWN',
        color: '#64748B',
        bg: 'rgba(148, 163, 184, 0.12)',
        border: 'rgba(148, 163, 184, 0.3)',
      };
  }
};

export const getRiskLevelFromScore = (score: number): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN' => {
  if (!Number.isFinite(score) || score < 0 || score > 100) return 'UNKNOWN';
  if (score < 20) return 'LOW';
  if (score < 50) return 'MEDIUM';
  if (score < 75) return 'HIGH';
  return 'CRITICAL';
};

export const getRiskLevelBadgeStyle = (levelOrScore: string | number): BadgeStyle => {
  const level =
    typeof levelOrScore === 'number'
      ? getRiskLevelFromScore(levelOrScore)
      : (levelOrScore?.toUpperCase() as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'SAFE');

  switch (level) {
    case 'CRITICAL':
      return {
        label: 'CRITICAL',
        color: '#B91C1C',
        bg: 'rgba(244, 63, 94, 0.12)',
        border: 'rgba(244, 63, 94, 0.3)',
      };
    case 'HIGH':
      return {
        label: 'HIGH',
        color: '#C2410C',
        bg: 'rgba(249, 115, 22, 0.12)',
        border: 'rgba(249, 115, 22, 0.3)',
      };
    case 'MEDIUM':
      return {
        label: 'MEDIUM',
        color: '#B45309',
        bg: 'rgba(245, 158, 11, 0.12)',
        border: 'rgba(245, 158, 11, 0.3)',
      };
    case 'LOW':
      return {
        label: 'LOW',
        color: '#4338CA',
        bg: 'rgba(59, 130, 246, 0.12)',
        border: 'rgba(59, 130, 246, 0.3)',
      };
    case 'SAFE':
      return {
        label: 'SAFE',
        color: '#047857',
        bg: 'rgba(16, 185, 129, 0.12)',
        border: 'rgba(16, 185, 129, 0.3)',
      };
    default:
      return { label: 'UNKNOWN', color: '#64748B', bg: 'transparent', border: 'transparent' };
  }
};
