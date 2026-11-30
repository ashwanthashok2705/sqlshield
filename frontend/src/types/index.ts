/**
 * SQLShield Centralized Type Exports
 */

export * from './rbac';
export * from './auth';
export * from './user';
export * from './detection';
export * from './history';
export * from './audit';
export * from './explain';
export * from './rules';
export * from './models';
export * from './system';

// Aliases for backward compatibility with initial Phase 1 scaffold
export type DecisionType = import('./detection').Decision;
export type SeverityType = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type UserRole = import('./rbac').Role;
