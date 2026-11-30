import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Menu, LogOut, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { fetchHealth } from '../../services/api';
import { getRoleDisplayName } from '../../utils/rbac';
export interface HeaderProps { onToggleSidebar?: () => void; isSidebarCollapsed?: boolean; }
export const Header: React.FC<HeaderProps> = ({ onToggleSidebar, isSidebarCollapsed }) => {
 const { user, logout } = useAuth();
 const navigate = useNavigate();
 const { showInfo, showError } = useToast();
 const [leaving, setLeaving] = useState(false);
 const check = useCallback(async () => {
  // Preserve the existing periodic health probe without exposing header telemetry.
  try { await fetchHealth(); } catch { /* Monitoring pages retain their own error/coverage states. */ }
 }, []);
 useEffect(() => { check(); const id = setInterval(check, 30000); return () => clearInterval(id); }, [check]);
 const signOut = async () => {
  setLeaving(true);
  try { await logout(); showInfo('You have successfully logged out.', 'Session Ended'); }
  catch { showError('Logout encountered an error, local session cleared.', 'Logout'); }
  finally { setLeaving(false); navigate('/login', { replace: true }); }
 };
 return <header className="sq-header">
  <div className="sq-header-left">
   <button onClick={onToggleSidebar} aria-label="Toggle navigation menu" aria-controls="primary-navigation" aria-expanded={!isSidebarCollapsed}><Menu size={18}/></button>
   <Link to="/dashboard" className="sq-brand"><span className="sq-brand-mark"><ShieldCheck size={22}/></span>SQLShield</Link>
   <span className="sq-header-label">Security workspace</span>
  </div>
  <div className="sq-header-right">
   {user && <Link className="sq-user" to="/profile" title="View User Account Profile">{user.full_name || user.username}<small>{getRoleDisplayName(user.role)}</small></Link>}
   {user && <button onClick={signOut} disabled={leaving} aria-label="Sign out of SQLShield" title="Sign out of SQLShield"><LogOut size={17}/></button>}
  </div>
 </header>;
};
export default Header;
