import React, { useEffect, useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  GitBranch,
  Bug,
  ClipboardCheck,
  Settings,
  LogOut,
  Menu,
  X,
} from 'lucide-react';
import { useAuth } from '@/auth/AuthContext';
import { cn } from '@/lib/utils';

function Wordmark() {
  return (
    <div className="flex items-center gap-2.5">
      <img src="/logo.png" alt="" className="h-7 w-7 rounded-md border border-slate-700 object-cover" />
      <div className="leading-tight">
        <div className="font-display text-[15px] font-semibold tracking-tight text-white">Muster</div>
        <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-slate-500">SBOM · Remediation</div>
      </div>
    </div>
  );
}

export function Layout({ children }: { children: React.ReactNode }) {
  const { user, isSecurityAdmin, logout } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  // Close the mobile sheet on navigation.
  useEffect(() => setMenuOpen(false), [location.pathname]);
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMenuOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [menuOpen]);

  const navItems = [
    { to: '/', label: 'Overview', icon: LayoutDashboard, show: true },
    { to: '/repositories', label: 'Repositories', icon: GitBranch, show: true },
    { to: '/vulnerabilities', label: 'Findings', icon: Bug, show: true },
    { to: '/reports', label: 'Team reports', icon: ClipboardCheck, show: true },
    { to: '/admin', label: 'Settings', icon: Settings, show: isSecurityAdmin },
  ].filter((i) => i.show);

  const nav = (
    <nav aria-label="Primary" className="flex-1 space-y-0.5 p-3">
      {navItems.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === '/'}
            className={({ isActive }) =>
              cn(
                'relative flex items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-sm transition-colors duration-150',
                isActive
                  ? 'bg-slate-900 font-medium text-white before:absolute before:inset-y-1.5 before:left-0 before:w-0.5 before:rounded-full before:bg-indigo-500'
                  : 'text-slate-400 hover:bg-slate-900/70 hover:text-slate-100'
              )
            }
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{item.label}</span>
          </NavLink>
        );
      })}
    </nav>
  );

  const account = user && (
    <div className="space-y-3 border-t border-slate-800 p-4">
      <div className="min-w-0">
        <div className="truncate text-sm font-medium text-slate-100">{user.displayName}</div>
        <div className="truncate text-xs text-slate-500">{user.email}</div>
        <div className="mt-2 flex flex-wrap gap-1">
          {user.roles.map((r) => (
            <span
              key={r}
              className="rounded border border-slate-700 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-slate-400"
            >
              {r}
            </span>
          ))}
        </div>
      </div>
      <button
        onClick={() => void logout()}
        className="flex w-full items-center gap-2 whitespace-nowrap rounded-md px-2 py-1.5 text-xs text-slate-400 transition-colors duration-150 hover:bg-slate-900 hover:text-slate-100 cursor-pointer"
      >
        <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
        Sign out
      </button>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 lg:flex">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[60] focus:rounded-md focus:bg-slate-900 focus:px-3 focus:py-2 focus:text-sm"
      >
        Skip to content
      </a>

      {/* Desktop side rail */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-slate-800 bg-slate-950 lg:flex">
        <div className="border-b border-slate-800 px-4 py-4">
          <Wordmark />
        </div>
        {nav}
        {account}
      </aside>

      {/* Mobile / tablet top bar */}
      <header className="sticky top-0 z-40 flex items-center justify-between border-b border-slate-800 bg-slate-950 px-4 py-3 lg:hidden">
        <Wordmark />
        <button
          onClick={() => setMenuOpen((o) => !o)}
          aria-expanded={menuOpen}
          aria-controls="mobile-nav"
          aria-label={menuOpen ? 'Close navigation' : 'Open navigation'}
          className="rounded-md border border-slate-800 p-2 text-slate-300 hover:bg-slate-900 cursor-pointer"
        >
          {menuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </header>
      {menuOpen && (
        <div id="mobile-nav" className="fixed inset-x-0 bottom-0 top-[57px] z-30 flex flex-col bg-slate-950 lg:hidden">
          {nav}
          {account}
        </div>
      )}

      <main id="main" className="min-w-0 flex-1">
        <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-10 lg:py-8">{children}</div>
      </main>
    </div>
  );
}
