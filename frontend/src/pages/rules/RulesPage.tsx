/**
 * Detection Rule Catalog Page
 * Searchable, filterable catalog of all 15 deterministic detection rules.
 */

import React, { useState, useEffect, useCallback } from 'react';
import {
  BookOpen,
  Search,
  RefreshCw,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { Card } from '../../components/common/Card';
import { LoadingSpinner } from '../../components/common/LoadingSpinner';
import { useToast } from '../../context/ToastContext';
import { catalogService } from '../../services/catalogService';
import { RuleMetadataSchema, RuleCatalogResponse } from '../../types/rules';
import { extractErrorMessage } from '../../utils/errors';

export const RulesPage: React.FC = () => {
  const { showError } = useToast();

  const [catalog, setCatalog] = useState<RuleCatalogResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');

  const fetchCatalog = useCallback(async () => {
    try {
      setIsRefreshing(true);
      const data = await catalogService.getRuleCatalog();
      setCatalog(data);
    } catch (err: unknown) {
      const msg = extractErrorMessage(err, 'Failed to fetch detection rule catalog.');
      showError(msg, 'Catalog Error');
    } finally {
      setIsLoading(false);
      setIsRefreshing(false);
    }
  }, [showError]);

  useEffect(() => {
    fetchCatalog();
  }, [fetchCatalog]);

  const rules = catalog?.rules || [];

  // Extract unique categories for filter
  const categories = Array.from(new Set(rules.map((r) => r.category))).sort();

  // Filter rules
  const filteredRules = rules.filter((rule: RuleMetadataSchema) => {
    const matchesSearch =
      searchQuery === '' ||
      rule.rule_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      rule.rule_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      rule.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      rule.category.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesSeverity =
      severityFilter === 'ALL' || rule.severity.toUpperCase() === severityFilter;

    const matchesCategory =
      categoryFilter === 'ALL' || rule.category === categoryFilter;

    return matchesSearch && matchesSeverity && matchesCategory;
  });

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return { color: '#B91C1C', bg: 'rgba(244, 63, 94, 0.12)', border: 'rgba(244, 63, 94, 0.3)' };
      case 'HIGH':
        return { color: '#C2410C', bg: 'rgba(249, 115, 22, 0.12)', border: 'rgba(249, 115, 22, 0.3)' };
      case 'MEDIUM':
        return { color: '#B45309', bg: 'rgba(245, 158, 11, 0.12)', border: 'rgba(245, 158, 11, 0.3)' };
      case 'LOW':
      default:
        return { color: '#4F46E5', bg: 'rgba(79, 70, 229, 0.12)', border: 'rgba(79, 70, 229, 0.3)' };
    }
  };

  return (
    <div data-testid="rules-page" style={{ maxWidth: '1440px', margin: '0 auto' }}>
      <PageHeader
        title="Detection Rule Catalog"
        subtitle="15 deterministic regex heuristic rules with zero false-positive prioritization"
        icon={BookOpen}
        breadcrumbs={[
          { label: 'Knowledge & Architecture', to: '/models' },
          { label: 'Rule Catalog' },
        ]}
        actions={
          <button
            onClick={fetchCatalog}
            disabled={isRefreshing}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '8px 14px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: 'rgba(255, 255, 255, 0.05)',
              border: '1px solid var(--border-subtle)',
              color: 'var(--text-secondary)',
              fontSize: '0.8125rem',
              cursor: isRefreshing ? 'wait' : 'pointer',
            }}
          >
            <RefreshCw size={14} style={{ animation: isRefreshing ? 'spin 1s linear infinite' : 'none' }} />
            <span>Refresh</span>
          </button>
        }
      />

      {/* Summary KPI Ribbon */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
          gap: '14px',
          marginBottom: '20px',
        }}
      >
        <div
          style={{
            padding: '16px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: 'var(--bg-secondary)',
            border: '1px solid var(--border-subtle)',
          }}
        >
          <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
            Registered Rules
          </span>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, color: 'var(--text-primary)', marginTop: '2px' }}>
            {catalog?.total_rules || 15}
          </div>
          <div style={{ fontSize: '0.8125rem', color: '#047857', marginTop: '2px' }}>
            100% Active & Enabled
          </div>
        </div>

        <div
          style={{
            padding: '16px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: 'rgba(244, 63, 94, 0.04)',
            border: '1px solid rgba(244, 63, 94, 0.2)',
          }}
        >
          <span style={{ fontSize: '0.8125rem', color: '#B91C1C', textTransform: 'uppercase', fontWeight: 700 }}>
            Critical Severity
          </span>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#B91C1C', marginTop: '2px' }}>
            {rules.filter((r) => r.severity.toUpperCase() === 'CRITICAL').length}
          </div>
          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
            High-confidence attacks
          </div>
        </div>

        <div
          style={{
            padding: '16px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: 'rgba(249, 115, 22, 0.04)',
            border: '1px solid rgba(249, 115, 22, 0.2)',
          }}
        >
          <span style={{ fontSize: '0.8125rem', color: '#C2410C', textTransform: 'uppercase', fontWeight: 700 }}>
            High Severity
          </span>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#C2410C', marginTop: '2px' }}>
            {rules.filter((r) => r.severity.toUpperCase() === 'HIGH').length}
          </div>
          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
            Structural exploits
          </div>
        </div>

        <div
          style={{
            padding: '16px',
            borderRadius: 'var(--radius-md)',
            backgroundColor: 'rgba(245, 158, 11, 0.04)',
            border: '1px solid rgba(245, 158, 11, 0.2)',
          }}
        >
          <span style={{ fontSize: '0.8125rem', color: '#B45309', textTransform: 'uppercase', fontWeight: 700 }}>
            Medium Severity
          </span>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, color: '#B45309', marginTop: '2px' }}>
            {rules.filter((r) => r.severity.toUpperCase() === 'MEDIUM').length}
          </div>
          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
            Heuristic signatures
          </div>
        </div>
      </div>

      {/* Filter Toolbar Card */}
      <Card style={{ marginBottom: '24px' }} noPadding>
        <div
          style={{
            padding: '16px 20px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '16px',
          }}
        >
          {/* Search Box */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '10px',
              padding: '6px 14px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: '#F8FAFC',
              border: '1px solid var(--border-medium)',
              minWidth: '280px',
              flex: 1,
            }}
          >
            <Search size={16} color="var(--text-muted)" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search rule ID, name, description, or category..."
              style={{
                backgroundColor: 'transparent',
                border: 'none',
                color: 'var(--text-primary)',
                fontSize: '0.8125rem',
                outline: 'none',
                width: '100%',
              }}
            />
          </div>

          {/* Severity Filter Chips */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>Severity:</span>
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'].map((sev) => (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                style={{
                  padding: '5px 10px',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.8125rem',
                  fontWeight: 600,
                  border:
                    severityFilter === sev
                      ? '1px solid #4F46E5'
                      : '1px solid var(--border-subtle)',
                  backgroundColor:
                    severityFilter === sev ? 'rgba(79, 70, 229, 0.15)' : 'transparent',
                  color: severityFilter === sev ? '#4F46E5' : 'var(--text-secondary)',
                  cursor: 'pointer',
                }}
              >
                {sev}
              </button>
            ))}
          </div>

          {/* Category Dropdown Filter */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>Category:</span>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              style={{
                backgroundColor: 'var(--bg-primary)',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--text-primary)',
                padding: '4px 10px',
                fontSize: '0.8125rem',
              }}
            >
              <option value="ALL">All Categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Card>

      {/* Rules Grid */}
      {isLoading ? (
        <div style={{ padding: '60px 20px', display: 'flex', justifyContent: 'center' }}>
          <LoadingSpinner size={32} message="Loading detection rule catalog..." />
        </div>
      ) : filteredRules.length === 0 ? (
        <div
          style={{
            padding: '60px 20px',
            textAlign: 'center',
            backgroundColor: 'var(--bg-secondary)',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-subtle)',
          }}
        >
          <BookOpen size={36} color="var(--text-muted)" style={{ margin: '0 auto 12px' }} />
          <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--text-primary)' }}>
            No Matching Rules
          </h3>
          <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '4px' }}>
            No detection rules match your current search and severity filters.
          </p>
        </div>
      ) : (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
            gap: '20px',
          }}
        >
          {filteredRules.map((rule) => {
            const badge = getSeverityBadge(rule.severity);
            const dbmsList = rule.dbms_scope && rule.dbms_scope.length > 0 ? rule.dbms_scope : ['ANY'];

            return (
              <Card
                key={rule.rule_id}
                title={
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span
                      style={{
                        padding: '2px 8px',
                        borderRadius: '4px',
                        backgroundColor: 'rgba(79, 70, 229, 0.1)',
                        border: '1px solid rgba(79, 70, 229, 0.3)',
                        color: '#4F46E5',
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.8125rem',
                        fontWeight: 700,
                      }}
                    >
                      {rule.rule_id}
                    </span>
                    <span style={{ fontSize: '0.9375rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                      {rule.rule_name}
                    </span>
                  </div>
                }
                headerAction={
                  <span
                    style={{
                      padding: '2px 8px',
                      borderRadius: '4px',
                      backgroundColor: badge.bg,
                      border: `1px solid ${badge.border}`,
                      color: badge.color,
                      fontSize: '0.8125rem',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                    }}
                  >
                    {rule.severity}
                  </span>
                }
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {/* Category & Confidence Ribbon */}
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span
                      style={{
                        fontSize: '0.8125rem',
                        padding: '2px 6px',
                        borderRadius: '4px',
                        backgroundColor: 'rgba(255, 255, 255, 0.05)',
                        color: 'var(--text-secondary)',
                        fontFamily: 'var(--font-mono)',
                      }}
                    >
                      Category: {rule.category}
                    </span>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                      Confidence: <strong>{(rule.confidence * 100).toFixed(0)}%</strong>
                    </span>
                  </div>

                  {/* Technical Description */}
                  <p
                    style={{
                      fontSize: '0.8125rem',
                      color: 'var(--text-secondary)',
                      lineHeight: '1.5',
                      minHeight: '48px',
                    }}
                  >
                    {rule.description}
                  </p>

                  {/* DBMS Scope */}
                  <div>
                    <span
                      style={{
                        fontSize: '0.8125rem',
                        color: 'var(--text-muted)',
                        textTransform: 'uppercase',
                        display: 'block',
                        marginBottom: '4px',
                      }}
                    >
                      Target DBMS Scope:
                    </span>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                      {dbmsList.map((dbms) => (
                        <span
                          key={dbms}
                          style={{
                            fontSize: '0.8125rem',
                            fontFamily: 'var(--font-mono)',
                            padding: '2px 6px',
                            borderRadius: '3px',
                            backgroundColor: 'rgba(79, 70, 229, 0.05)',
                            border: '1px solid rgba(79, 70, 229, 0.15)',
                            color: '#4338CA',
                          }}
                        >
                          {dbms}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default RulesPage;
