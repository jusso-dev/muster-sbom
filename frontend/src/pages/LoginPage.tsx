import { useState } from 'react';
import { KeyRound, FlaskConical, ArrowRight } from 'lucide-react';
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
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto grid min-h-screen max-w-6xl grid-cols-1 gap-10 px-5 py-10 sm:px-8 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] lg:items-center lg:gap-16">
        <section className="space-y-6">
          <div className="flex items-center gap-2.5">
            <img src="/logo.png" alt="" className="h-9 w-9 rounded-md border border-slate-700 object-cover" />
            <span className="font-display text-lg font-semibold tracking-tight text-white">Muster</span>
          </div>
          <h1 className="max-w-xl text-4xl font-semibold leading-[1.05] text-white sm:text-5xl">
            Every dependency, every repo, one owner.
          </h1>
          <p className="max-w-lg text-[15px] leading-relaxed text-slate-400">
            Muster builds CycloneDX and SPDX SBOMs from your Azure DevOps repositories, ranks findings with CISA KEV,
            EPSS and live exploitation intel, and routes each one to the team that has to fix it.
          </p>
          <dl className="grid max-w-lg grid-cols-1 gap-x-6 gap-y-3 border-t border-slate-800 pt-5 text-sm sm:grid-cols-2">
            <div>
              <dt className="font-mono text-[11px] uppercase tracking-[0.06em] text-slate-500">Access</dt>
              <dd className="mt-0.5 text-slate-300">Entra ID groups map to roles and teams</dd>
            </div>
            <div>
              <dt className="font-mono text-[11px] uppercase tracking-[0.06em] text-slate-500">Isolation</dt>
              <dd className="mt-0.5 text-slate-300">Teams only see projects granted to them</dd>
            </div>
          </dl>
        </section>

        <section className="space-y-4">
          {error && (
            <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
              {error}
            </div>
          )}

          <Card className="space-y-5 p-6">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 className="text-base font-semibold text-white">Sign in</h2>
                <p className="mt-1 text-sm text-slate-400">Single sign-on with Microsoft Entra ID (SAML 2.0).</p>
              </div>
              <Badge className={authConfig?.samlConfigured ? 'shrink-0 border-emerald-500/30 bg-emerald-500/10 text-emerald-300' : 'shrink-0 border-amber-500/30 bg-amber-500/10 text-amber-300'}>
                {authConfig?.samlConfigured ? 'SAML ready' : 'Not configured'}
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
              <KeyRound className="h-4 w-4" aria-hidden="true" />
              Sign in with Microsoft Entra ID
            </Button>
            {authConfig?.samlMetadataUrl && (
              <p className="text-xs text-slate-500">
                Service provider metadata:{' '}
                <a
                  href={authConfig.samlMetadataUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="break-all font-mono text-indigo-300 underline-offset-2 hover:underline"
                >
                  {authConfig.samlMetadataUrl}
                </a>
              </p>
            )}
          </Card>

          {authConfig?.devModeEnabled && (
            <Card className="space-y-4 border-amber-500/30 p-6">
              <div className="flex items-center gap-2 text-amber-300">
                <FlaskConical className="h-4 w-4" aria-hidden="true" />
                <h2 className="text-sm font-semibold">Local Development Mode (Disabled in Production)</h2>
              </div>
              <p className="text-xs text-slate-400">
                Sign in as a mock Entra ID persona to test role mapping and team scoping.
              </p>
              <div className="divide-y divide-slate-800 overflow-hidden rounded-lg border border-slate-800">
                {authConfig.devPersonas.map((p) => (
                  <button
                    key={p.key}
                    disabled={busyKey !== null}
                    onClick={() => void handleDevLogin(p.key)}
                    className="group flex w-full items-center justify-between gap-3 bg-slate-950 px-4 py-3 text-left transition-colors duration-150 hover:bg-slate-900 cursor-pointer disabled:cursor-wait disabled:opacity-60"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-white">{p.displayName}</span>
                        {p.roles.map((r) => (
                          <span key={r} className="rounded border border-slate-700 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-slate-400">
                            {r}
                          </span>
                        ))}
                      </div>
                      <p className="text-xs text-slate-500">{busyKey === p.key ? 'Signing in…' : p.description}</p>
                    </div>
                    <ArrowRight className="h-4 w-4 shrink-0 text-slate-500 transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-indigo-300" aria-hidden="true" />
                  </button>
                ))}
              </div>
            </Card>
          )}
        </section>
      </div>
    </div>
  );
}
