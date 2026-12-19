import React, { createContext, useContext, useEffect, useState } from 'react';
import { api } from '@/api/client';
import type { AuthConfig, CurrentUser } from '@/api/types';

interface AuthContextValue {
  user: CurrentUser | null;
  authConfig: AuthConfig | null;
  loading: boolean;
  loginDev: (personaKey: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  hasRole: (...roles: string[]) => boolean;
  isSecurityAdmin: boolean;
  isSecurityAnalyst: boolean;
  canAssignReports: boolean;
  canManageTeam: boolean;
  canContribute: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = async () => {
    try {
      const cfg = await api.getAuthConfig();
      setAuthConfig(cfg);
      try {
        const me = await api.getMe();
        setUser(me);
      } catch {
        setUser(null);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const loginDev = async (personaKey: string) => {
    const me = await api.devLogin(personaKey);
    setUser(me);
  };

  const logout = async () => {
    const res = await api.logout();
    setUser(null);
    if (res.message?.startsWith('http')) {
      window.location.href = res.message;
    }
  };

  const hasRole = (...roles: string[]) =>
    Boolean(user && roles.some((r) => user.roles.includes(r)));

  const isSecurityAdmin = hasRole('SecurityAdmin');
  const isSecurityAnalyst = hasRole('SecurityAnalyst');
  const canAssignReports = isSecurityAdmin || isSecurityAnalyst;
  const canManageTeam = canAssignReports || hasRole('TeamLead');
  const canContribute = canManageTeam || hasRole('TeamMember');

  return (
    <AuthContext.Provider
      value={{
        user,
        authConfig,
        loading,
        loginDev,
        logout,
        refresh,
        hasRole,
        isSecurityAdmin,
        isSecurityAnalyst,
        canAssignReports,
        canManageTeam,
        canContribute,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
