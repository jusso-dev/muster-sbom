import { useState } from 'react';
import { ShieldAlert, KeyRound, FlaskConical, ArrowRight } from 'lucide-react';
import { useAuth } from '@/auth/AuthContext';
import { Badge, Button, Card } from '@/components/ui/primitives';

export function LoginPage() {
  const { authConfig, loginDev } = useAuth();
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleDevLogin = async (key: string) => {
    setBusyKey(key);
    setError(null);
    try {
      await loginDev(key);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Sign-in failed');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-slate-950 via-slate-900 to-indigo-950/40 p-6">
      <div className="w-full max-w-2xl space-y-6">
        <div className="text-center space-y-2.5">
          <img
            src="/logo.png"
            alt="Muster logo"
            className="mx-auto h-16 w-16 rounded-2xl border border-indigo-500/40 object-cover shadow-lg shadow-indigo-500/15"
          />
          <h1 className="text-3xl font-bold tracking-tight text-white">Muster</h1>
          <p className="text-sm text-slate-400">
            Continuous SBOM Generation, Threat Intelligence Enrichment & Team Remediation for Azure DevOps
          </p>
        </div>

        {error && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
            {error}
          </div>
        )}

        <Card className="p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Microsoft Entra ID Single Sign-On</h2>
              <p className="text-xs text-slate-400">
                Authenticate via SAML 2.0 with automatic Entra ID group-to-role authorization.
              </p>
            </div>
            <Badge className={authConfig?.samlConfigured ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-amber-500/15 text-amber-300 border-amber-500/30'}>
              {authConfig?.samlConfigured ? 'SAML Ready' : 'Not Configured'}
            </Badge>
          </div>
          <Button
            size="lg"
            className="w-full"
            disabled={!authConfig?.samlConfigured}
            onClick={() => {
              if (authConfig?.samlLoginUrl) window.location.href = authConfig.samlLoginUrl;
            }}
          >
            <KeyRound className="h-4 w-4" />
            Sign in with Microsoft Entra ID (SAML 2.0)
          </Button>
          {authConfig?.samlMetadataUrl && (
            <p className="text-center text-xs text-slate-500">
              SP Metadata XML:{' '}
              <a
                href={authConfig.samlMetadataUrl}
                target="_blank"
                rel="noreferrer"
                className="text-indigo-400 hover:underline"
              >
                {authConfig.samlMetadataUrl}
              </a>
            </p>
          )}
        </Card>

        {authConfig?.devModeEnabled && (
          <Card className="border-amber-500/30 bg-amber-950/10 p-6 space-y-4">
            <div className="flex items-center gap-2 text-amber-300">
              <FlaskConical className="h-4 w-4" />
              <h2 className="text-sm font-semibold uppercase tracking-wide">
                Local Development Mode (Disabled in Production)
              </h2>
            </div>
            <p className="text-xs text-slate-400">
              Select a mock Microsoft Entra ID persona with pre-mapped security groups to test RBAC & team scoping:
            </p>
            <div className="grid grid-cols-1 gap-2.5">
              {authConfig.devPersonas.map((p) => (
                <button
                  key={p.key}
                  disabled={busyKey !== null}
                  onClick={() => void handleDevLogin(p.key)}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/90 px-4 py-3 text-left transition hover:border-indigo-500/50 hover:bg-slate-800/80 cursor-pointer disabled:opacity-50"
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-white">{p.displayName}</span>
                      {p.roles.map((r) => (
                        <Badge key={r} className="bg-indigo-500/15 text-indigo-300 border-indigo-500/30 text-[10px]">
                          {r}
                        </Badge>
                      ))}
                    </div>
                    <p className="text-xs text-slate-400">{p.description}</p>
                  </div>
                  <ArrowRight className="h-4 w-4 text-slate-400 shrink-0 ml-3" />
                </button>
              ))}
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
