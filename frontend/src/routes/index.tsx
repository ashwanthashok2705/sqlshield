/**
 * SQLShield Centralized Application Routes (React Router v6)
 *
 * Implements:
 * 1. Public authentication routes (/login)
 * 2. ProtectedRoute application shell wrappers
 * 3. Granular RBAC PermissionRoute guards matching backend matrix
 * 4. Distinct 403 Forbidden and 404 Not Found fallback handling
 */

import React from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';

// Layout & Guards
import { AppShell } from '../components/layout/AppShell';
import { ProtectedRoute } from '../components/layout/ProtectedRoute';
import { PermissionRoute } from '../components/layout/PermissionRoute';

// Pages
import { LoginPage } from '../pages/auth/LoginPage';
import { DashboardPage } from '../pages/dashboard/DashboardPage';
import { MonitoringPage } from '../pages/dashboard/MonitoringPage';
import { DetectionPage } from '../pages/detection/DetectionPage';
import { BatchDetectionPage } from '../pages/detection/BatchDetectionPage';
import { HistoryPage } from '../pages/history/HistoryPage';
import { DetectionDetailPage } from '../pages/history/DetectionDetailPage';
import { ExplainabilityPage } from '../pages/explain/ExplainabilityPage';
import { RulesPage } from '../pages/rules/RulesPage';
import { ModelsPage } from '../pages/models/ModelsPage';
import { UsersPage } from '../pages/admin/UsersPage';
import { AuditLogsPage } from '../pages/admin/AuditLogsPage';
import { ProfilePage } from '../pages/profile/ProfilePage';
import { NotFoundPage } from '../pages/error/NotFoundPage';
import { ForbiddenPage } from '../pages/error/ForbiddenPage';

export const AppRoutes: React.FC = () => {
  return (
    <Routes>
      {/* Public Authentication Route */}
      <Route path="/login" element={<LoginPage />} />

      {/* Authenticated Application Shell */}
      <Route
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        {/* Default route redirect to dashboard */}
        <Route index element={<Navigate to="/dashboard" replace />} />

        {/* Dashboard Overview - accessible to all authenticated roles */}
        <Route path="dashboard" element={<DashboardPage />} />
        <Route path="monitoring" element={<PermissionRoute requiredPermission="audit:view"><MonitoringPage /></PermissionRoute>} />

        {/* Detection Playground - requires 'detection:submit' (blocked for viewer) */}
        <Route
          path="detection"
          element={
            <PermissionRoute requiredPermission="detection:submit">
              <DetectionPage />
            </PermissionRoute>
          }
        />

        {/* Batch Detection - requires 'detection:submit' (blocked for viewer) */}
        <Route
          path="detection/batch"
          element={
            <PermissionRoute requiredPermission="detection:submit">
              <BatchDetectionPage />
            </PermissionRoute>
          }
        />

        {/* Detection History List - requires 'detection:view_all' or 'detection:view_own' */}
        <Route
          path="history"
          element={
            <PermissionRoute
              requiredPermissions={['detection:view_all', 'detection:view_own']}
            >
              <HistoryPage />
            </PermissionRoute>
          }
        />

        {/* Detection Record Forensic Detail - requires 'detection:view_all' or 'detection:view_own' */}
        <Route
          path="history/:id"
          element={
            <PermissionRoute
              requiredPermissions={['detection:view_all', 'detection:view_own']}
            >
              <DetectionDetailPage />
            </PermissionRoute>
          }
        />

        {/* SHAP Explainability Studio - requires 'explanation:view' (admin, analyst, ml_engineer) */}
        <Route
          path="explain"
          element={
            <PermissionRoute requiredPermission="explanation:view">
              <ExplainabilityPage />
            </PermissionRoute>
          }
        />

        {/* Rule Catalog - viewable by all authenticated users */}
        <Route path="rules" element={<RulesPage />} />

        {/* Model Performance & Metadata - requires 'model:view' */}
        <Route
          path="models"
          element={
            <PermissionRoute requiredPermission="model:view">
              <ModelsPage />
            </PermissionRoute>
          }
        />

        {/* User Account Administration - requires 'users:manage' (Admin only) */}
        <Route
          path="admin/users"
          element={
            <PermissionRoute requiredPermission="users:manage" allowedRoles={['admin']}>
              <UsersPage />
            </PermissionRoute>
          }
        />

        {/* Security Audit Trail - requires 'audit:view' (Admin and Analyst) */}
        <Route
          path="admin/audit-logs"
          element={
            <PermissionRoute requiredPermission="audit:view" allowedRoles={['admin', 'analyst']}>
              <AuditLogsPage />
            </PermissionRoute>
          }
        />

        {/* User Profile Settings - accessible to all authenticated users */}
        <Route path="profile" element={<ProfilePage />} />

        {/* Direct Forbidden display route */}
        <Route path="forbidden" element={<ForbiddenPage />} />

        {/* Catch-all 404 inside application shell */}
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
};

export default AppRoutes;
