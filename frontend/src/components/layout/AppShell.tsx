/**
 * Application Shell Layout
 * Combines Header, Permission-filtered Sidebar, Main Route Outlet, and Toast notifications.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Outlet } from 'react-router-dom';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import { ToastContainer } from '../common/ToastContainer';

export const AppShell: React.FC = () => {
  const [isCollapsed, setIsCollapsed] = useState<boolean>(false);
  const [isMobileOpen, setIsMobileOpen] = useState<boolean>(false);
  const [isMobileScreen, setIsMobileScreen] = useState<boolean>(false);

  // Monitor screen width
  useEffect(() => {
    const handleResize = () => {
      const isMobile = window.innerWidth < 768;
      setIsMobileScreen(isMobile);
      if (!isMobile) {
        setIsMobileOpen(false);
      }
    };
    handleResize();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  const handleToggleSidebar = useCallback(() => {
    if (isMobileScreen) {
      setIsMobileOpen((prev) => !prev);
    } else {
      setIsCollapsed((prev) => !prev);
    }
  }, [isMobileScreen]);

  const handleCloseMobile = useCallback(() => {
    setIsMobileOpen(false);
  }, []);

  return <div className="sq-shell">
    <a className="sq-skip" href="#main-content">Skip to main content</a>
    <Header onToggleSidebar={handleToggleSidebar} isSidebarCollapsed={isMobileScreen ? !isMobileOpen : isCollapsed}/>
    <div className="sq-workspace">
      <Sidebar isCollapsed={!isMobileScreen && isCollapsed} isMobileOpen={isMobileScreen && isMobileOpen} onCloseMobile={handleCloseMobile}/>
      <main id="main-content" tabIndex={-1} className="sq-main"><Outlet/></main>
    </div><ToastContainer/>
  </div>;
};
export default AppShell;
