import {describe, it, expect} from 'vitest';
import {getRiskLevelFromScore, getRiskLevelBadgeStyle} from '../utils/risk';

describe('Backend risk-category boundaries', () => {
  it.each([[0,'LOW'],[19.99,'LOW'],[20,'MEDIUM'],[49.99,'MEDIUM'],[50,'HIGH'],[74.99,'HIGH'],[75,'CRITICAL'],[100,'CRITICAL']] as const)(
    '%s maps to %s', (score, category) => expect(getRiskLevelFromScore(score)).toBe(category));
  it.each([NaN, Infinity, -1, 101])('invalid score %s is unknown', score => {
    expect(getRiskLevelFromScore(score)).toBe('UNKNOWN');
    expect(getRiskLevelBadgeStyle(score).label).toBe('UNKNOWN');
  });
});
