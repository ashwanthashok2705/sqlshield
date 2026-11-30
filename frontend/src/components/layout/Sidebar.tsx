/**
 * SOC Navigation Sidebar
 * Provides permission-filtered navigation using React Router NavLink.
 */

import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  Terminal,
  Files,
  History,
  BrainCircuit,
  BookOpen,
  Cpu,
  Users,
  ShieldCheck,
  UserCheck,
  LucideIcon,
  X,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { Permission } from '../../types/rbac';

export interface SidebarProps {
  isCollapsed?: boolean;
  isMobileOpen?: boolean;
  onCloseMobile?: () => void;
}

interface NavItemConfig {
  to: string;
  label: string;
  icon: LucideIcon;
  permission?: Permission;
  permissions?: Permission[];
  adminOnly?: boolean;
}

interface NavSectionConfig {
  title: string;
  items: NavItemConfig[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  isCollapsed = false,
  isMobileOpen = false,
  onCloseMobile,
}) => {
  const { hasPermission, hasAnyPermission, user } = useAuth();

  const sections: NavSectionConfig[] = [
    {
      title: 'SOC Operations',
      items: [
        {
          to: '/dashboard',
          label: 'Overview Dashboard',
          icon: LayoutDashboard,
        },
        {
          to: '/monitoring',
          label: 'Operations Monitoring',
          icon: ShieldCheck,
          permission: 'audit:view',
        },
        {
          to: '/detection',
          label: 'Detection Playground',
          icon: Terminal,
          permission: 'detection:submit',
        },
        {
          to: '/detection/batch',
          label: 'Batch Evaluation',
          icon: Files,
          permission: 'detection:submit',
        },
        {
          to: '/history',
          label: 'Threat History',
          icon: History,
          permissions: ['detection:view_all', 'detection:view_own'],
        },
        {
          to: '/explain',
          label: 'SHAP Explainability',
          icon: BrainCircuit,
          permission: 'explanation:view',
        },
      ],
    },
    {
      title: 'Knowledge & Architecture',
      items: [
        {
          to: '/rules',
          label: 'Rule Catalog',
          icon: BookOpen,
        },
        {
          to: '/models',
          label: 'Model Architecture',
          icon: Cpu,
          permission: 'model:view',
        },
      ],
    },
    {
      title: 'Security Administration',
      items: [
        {
          to: '/admin/users',
          label: 'User Management',
          icon: Users,
          permission: 'users:manage',
        },
        {
          to: '/admin/audit-logs',
          label: 'Security Audit Trail',
          icon: ShieldCheck,
          permission: 'audit:view',
        },
      ],
    },
    {
      title: 'Account',
      items: [
        {
          to: '/profile',
          label: 'Profile Settings',
          icon: UserCheck,
        },
      ],
    },
  ];

  // Helper to test if item is visible for current user's role
  const isItemVisible = (item: NavItemConfig): boolean => {
    if (item.adminOnly && user?.role !== 'admin') {
      return false;
    }
    if (item.permission && !hasPermission(item.permission)) {
      return false;
    }
    if (item.permissions && !hasAnyPermission(item.permissions)) {
      return false;
    }
    return true;
  };

  return <>
    {isMobileOpen && <button className="sq-backdrop" aria-label="Close navigation" onClick={onCloseMobile}/>}
    <aside id="primary-navigation" aria-label="Primary navigation" className={`sq-sidebar ${isCollapsed ? 'collapsed' : ''} ${isMobileOpen ? 'mobile-open' : ''}`} onKeyDown={e => {
        if (e.key === 'Escape') onCloseMobile?.();
        if (isMobileOpen && e.key === 'Tab') {
          const controls = e.currentTarget.querySelectorAll<HTMLElement>('a[href],button:not([disabled])');
          const first = controls[0], last = controls[controls.length - 1];
          if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last?.focus(); }
          else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus(); }
        }
      }}>
      {isMobileOpen && <button autoFocus className="sq-mobile-close" aria-label="Close navigation" onClick={onCloseMobile}><X size={20}/></button>}
      {sections.map(section => {
        const visible = section.items.filter(isItemVisible);
        if (!visible.length) return null;
        return <React.Fragment key={section.title}>
          {!isCollapsed && <h2 className="sq-nav-heading">{section.title}</h2>}
          <nav aria-label={section.title}>{visible.map(item => { const Icon = item.icon;
            return <NavLink end={item.to === '/detection'} key={item.to} to={item.to} title={item.label} aria-label={isCollapsed ? item.label : undefined} className={({ isActive }) => `sq-nav-link ${isActive ? 'active' : ''}`} onClick={() => { if (isMobileOpen) onCloseMobile?.(); }}><Icon size={18}/>{!isCollapsed && <span>{item.label}</span>}</NavLink>;
          })}</nav>
        </React.Fragment>;
      })}
      {!isCollapsed && <div className="sq-sidebar-foot"><strong>{user?.full_name || user?.username}</strong>{user?.role}<br/>SQLShield · Isolated security workspace</div>}
    </aside>
  </>;
};
export default Sidebar;
