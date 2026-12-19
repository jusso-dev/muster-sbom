import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  ShieldAlert,
  LayoutDashboard,
  GitBranch,
  Bug,
  ClipboardCheck,
  Settings,
  LogOut,
  Shield,
} from 'lucide-react';
import { useAuth } from '@/auth/AuthContext';
import { Badge, Button } from '@/components/ui/primitives';
import { cn } from '@/lib/utils';

export function Layout({ children }: { children: React.ReactNode }) {
  const { user, isSecurityAdmin, logout } = useAuth();

  const navItems = [
    { to: '/', label: 'Dashboard', icon: LayoutDashboard, show: true },
    { to: '/repositories', label: 'Repositories & SBOMs', icon: GitBranch, show: true },
    { to: '/vulnerabilities', label: 'Vulnerabilities & Intel', icon: Bug, show: true },
    { to: '/reports', label: 'Assigned Reports', icon: ClipboardCheck, show: true },
    { to: '/admin', label: 'Admin Settings', icon: Settings, show: isSecurityAdmin },
  ];

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800/80 bg-slate-900/50">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-4">
          <img
            src="/logo.png"
            alt="Muster logo"
            className="h-9 w-9 rounded-lg border border-indigo-500/40 object-cover shadow-sm"
          />
          <div>
            <div className="text-sm font-bold tracking-tight text-white">Muster</div>
            <div className="text-[11px] text-slate-400">Azure DevOps Supply Chain</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {navItems
            .filter((i) => i.show)
            .map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    cn(
                      'flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                      isActive
                        ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/30'
                        : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                    )
                  }
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
        </nav>

        {user && (
          <div className="border-t border-slate-800 p-4 space-y-3">
            <div className="flex items-start gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-slate-800 text-xs font-semibold text-indigo-300">
                {user.displayName.slice(0, 2).toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <div className="truncate text-xs font-semibold text-slate-100">{user.displayName}</div>
                <div className="truncate text-[11px] text-slate-400">{user.email}</div>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {user.roles.map((r) => (
                    <Badge key={r} className="text-[10px] py-0 px-1.5 bg-indigo-500/10 text-indigo-300 border-indigo-500/30">
                      <Shield className="h-2.5 w-2.5" />
                      {r}
                    </Badge>
                  ))}
                </div>
              </div>
            </div>
            <Button variant="outline" size="sm" className="w-full" onClick={() => void logout()}>
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </Button>
          </div>
        )}
      </aside>

      <main className="flex-1 overflow-x-hidden">
        <div className="mx-auto max-w-7xl p-6 lg:p-8">{children}</div>
      </main>
    </div>
  );
}
